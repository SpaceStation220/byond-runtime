//! What the patches share: finding BYOND, checking its code, and writing it.

use byond_catalog::linux::CATALOG;
use byond_scan::{Module, Recipe, resolve_recipe};
use retour::RawDetour;
use std::{
	cell::OnceCell,
	ffi::c_void,
	mem, slice,
	sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
};

/// Builds the checked-build list accepted by default.
pub const CHECKED_BUILD: u32 = 1687;
pub const CHECKED_BUILDS: &[u32] = &[1687, 1694];

/// The opcode of a `call rel32`.
pub const CALL: u8 = 0xE8;
/// The opcode of a `jmp rel32`.
pub const JMP: u8 = 0xE9;
/// The opcode of a 1-byte `nop`.
pub const NOP: u8 = 0x90;

/// Shared install context passed to every patch during [`crate::install`].
/// Resolves BYOND's module, build, `obj_type_table`, and library pin lazily so
/// a run with every patch `off` touches nothing, while enabled patches reuse
/// one scan copy instead of reopening the library 18 times.
pub struct InstallCtx {
	byond: OnceCell<Result<(Module, u32), String>>,
	obj_type_table: OnceCell<Result<usize, String>>,
}

impl InstallCtx {
	pub fn new() -> Self {
		Self {
			byond: OnceCell::new(),
			obj_type_table: OnceCell::new(),
		}
	}

	pub fn byond(&self) -> Result<(&Module, u32), String> {
		match self.byond.get_or_init(byond_module) {
			Ok((module, build)) => Ok((module, *build)),
			Err(err) => Err(err.clone()),
		}
	}

	pub fn checked_byond(&self, patch: &str) -> Result<(&Module, u32), String> {
		let (module, build) = self.byond()?;
		require_checked_build(build, patch)?;
		Ok((module, build))
	}

	pub fn resolve(&self, catalog: &'static [Recipe], name: &str) -> Result<usize, String> {
		let (module, build) = self.byond()?;
		resolve(module, build, catalog, name)
	}

	/// Resolves a recipe in `CATALOG` whose anchor depends on `obj_type_table`.
	pub fn resolve_from_ott(&self, name: &str) -> Result<usize, String> {
		let (module, build) = self.byond()?;
		let ott = match self
			.obj_type_table
			.get_or_init(|| resolve(module, build, CATALOG, "obj_type_table"))
		{
			Ok(addr) => *addr,
			Err(err) => return Err(err.clone()),
		};
		resolve_with(module, build, CATALOG, name, |dep| {
			(dep == "obj_type_table").then_some(ott)
		})
	}

	pub fn pin_library(&self) -> Result<(), String> {
		pin_library()
	}
}

/// BYOND's module, and which 516 build it is.
pub fn byond_module() -> Result<(Module, u32), String> {
	let (version, build) =
		byond_scan::version().map_err(|err| format!("BYOND version unreadable: {err}"))?;
	if version != 516 {
		return Err(format!(
			"only BYOND 516 is supported, not {version}.{build}"
		));
	}
	let module = Module::current().map_err(|err| format!("BYOND module not found: {err}"))?;
	Ok((module, build))
}

/// For the patches whose replacement bytes were checked on specific builds.
/// Setting `BYOND_SPEEDUPS_ALLOW_FORWARD=1` opts into running per-patch stock
/// checks on newer 516 builds during CI testing.
fn require_checked_build_with_forward(
	build: u32,
	patch: &str,
	allow_forward: bool,
) -> Result<(), String> {
	if CHECKED_BUILDS.contains(&build) || allow_forward {
		return Ok(());
	}
	Err(format!(
		"{patch}: only checked on 516.{CHECKED_BUILDS:?}, not 516.{build}"
	))
}

pub fn require_checked_build(build: u32, patch: &str) -> Result<(), String> {
	let allow_forward = std::env::var("BYOND_SPEEDUPS_ALLOW_FORWARD").as_deref() == Ok("1");
	require_checked_build_with_forward(build, patch, allow_forward)
}

/// An on/off switch from the environment or `byond-runtime.toml`. Unset means
/// on.
pub fn switch_on(var: &str) -> Result<bool, String> {
	let cfg = crate::config::load()?;
	let env_val = std::env::var(var).ok();
	crate::config::resolve_switch_on(var, env_val.as_deref(), cfg)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
	Off,
	On,
	/// Runs BYOND's own code too and compares the answers.
	Check,
}

impl Mode {
	pub const fn as_str(self) -> &'static str {
		match self {
			Self::Off => "off",
			Self::On => "on",
			Self::Check => "check",
		}
	}
}

/// An on/check/off switch from the environment or `byond-runtime.toml`. Unset
/// means on.
pub fn mode(var: &str) -> Result<Mode, String> {
	let cfg = crate::config::load()?;
	let env_val = std::env::var(var).ok();
	crate::config::resolve_mode(var, env_val.as_deref(), cfg)
}

pub fn resolve_with(
	module: &Module,
	build: u32,
	catalog: &'static [Recipe],
	name: &str,
	lookup: impl Fn(&str) -> Option<usize>,
) -> Result<usize, String> {
	let recipe = catalog
		.iter()
		.find(|recipe| recipe.name == name && recipe.versions.contains(build))
		.ok_or_else(|| format!("{name} has no recipe checked on 516.{build}"))?;
	resolve_recipe(module, recipe, lookup).map_err(|err| format!("{name}: {err}"))
}

pub fn resolve(
	module: &Module,
	build: u32,
	catalog: &'static [Recipe],
	name: &str,
) -> Result<usize, String> {
	resolve_with(module, build, catalog, name, |_| None)
}

/// Live bytes of BYOND's code, not the scanner's copy.
pub fn live(address: usize, len: usize) -> &'static [u8] {
	// SAFETY: only called on addresses inside BYOND's mapped code.
	unsafe { slice::from_raw_parts(address as *const u8, len) }
}

/// The 4-byte little-endian immediate or address operand at `address` in live
/// code.
pub fn operand(address: usize) -> usize {
	let bytes = live(address, 4);
	u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize
}

/// Refuses unless the live code is exactly `stock`, so a hook somebody else
/// already put there never gets copied or overwritten.
pub fn expect_stock(address: usize, stock: &[u8], what: &str) -> Result<(), String> {
	if live(address, stock.len()) == stock {
		return Ok(());
	}
	Err(format!(
		"{what} at {address:#x} is not BYOND's stock code (already patched by something else?)"
	))
}

/// [`expect_stock`] for a mask in the catalog's notation, where `??` matches
/// any byte.
pub fn expect_mask(address: usize, mask: &str, what: &str) -> Result<(), String> {
	let tokens: Vec<&str> = mask.split_whitespace().collect();
	let matches = live(address, tokens.len())
		.iter()
		.zip(&tokens)
		.all(|(byte, token)| *token == "??" || u8::from_str_radix(token, 16) == Ok(*byte));
	if matches {
		return Ok(());
	}
	Err(format!(
		"{what} at {address:#x} is not BYOND's stock code (already patched by something else?)"
	))
}

/// The target of the `jcc` (short or near) or short `jmp` at `site`.
pub fn branch_target(site: usize) -> usize {
	let bytes = live(site, 6);
	match bytes[0] {
		0x0F => (site as u32)
			.wrapping_add(6)
			.wrapping_add(u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]))
			as usize,
		_ => (site as i64 + 2 + i64::from(bytes[1] as i8)) as usize,
	}
}

/// The target of the `call`/`jmp rel32` at `site`, as the live code has it.
pub fn rel32_target(site: usize) -> usize {
	let displacement = operand(site + 1) as u32;
	(site as u32).wrapping_add(5).wrapping_add(displacement) as usize
}

/// The displacement a 5-byte `call`/`jmp` at `site` needs to reach `target`.
pub fn rel32(site: usize, target: usize) -> [u8; 4] {
	(target as u32)
		.wrapping_sub((site as u32).wrapping_add(5))
		.to_le_bytes()
}

/// Every `opcode rel32` in BYOND's code that lands on `target`, from the
/// scanner's copy: BYOND's bytes as they were before anything in this library
/// wrote. Every byte offset, not just instruction starts; on 1687 the calls it
/// finds are exactly IDA's set.
pub fn branch_sites(module: &Module, opcode: u8, target: usize) -> Vec<usize> {
	let copy = module.range();
	let start = module.range_start();
	module
		.executable_ranges()
		.iter()
		.flat_map(|range| {
			let bytes = copy
				.get(range.start - start..range.end - start)
				.unwrap_or_default();
			bytes.windows(5).enumerate().filter_map(move |(i, window)| {
				let site = range.start + i;
				let displacement = u32::from_le_bytes([window[1], window[2], window[3], window[4]]);
				let to = (site as u32).wrapping_add(5).wrapping_add(displacement) as usize;
				(window[0] == opcode && to == target).then_some(site)
			})
		})
		.collect()
}

/// [`branch_sites`], refusing unless it finds exactly the `pinned` count read
/// on [`CHECKED_BUILD`].
pub fn pinned_branch_sites(
	module: &Module,
	opcode: u8,
	target: usize,
	pinned: usize,
	what: &str,
) -> Result<Vec<usize>, String> {
	let sites = branch_sites(module, opcode, target);
	if sites.len() != pinned {
		return Err(format!(
			"{what}: {} sites, 516.{CHECKED_BUILD} has {pinned}",
			sites.len()
		));
	}
	Ok(sites)
}

pub fn write_code(address: usize, bytes: &[u8]) -> Result<(), String> {
	// SAFETY: BYOND's own code, made writable for the length of the copy.
	unsafe {
		let _guard = region::protect_with_handle(
			address as *const u8,
			bytes.len(),
			region::Protection::READ_WRITE_EXECUTE,
		)
		.map_err(|err| format!("could not make {address:#x} writable: {err}"))?;
		std::ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len());
	}
	Ok(())
}

/// Rewrites the displacement of the `call`/`jmp` at `site`.
pub fn point_call_at(site: usize, target: usize) -> Result<(), String> {
	write_code(site + 1, &rel32(site, target))
}

/// Writes a 5-byte `opcode rel32` (`CALL` or `JMP`) at `site`, padding any
/// remaining bytes up to `len` with `0x90` NOPs.
pub fn write_rel32_branch(
	site: usize,
	opcode: u8,
	target: usize,
	len: usize,
) -> Result<(), String> {
	debug_assert!(len >= 5);
	let mut buf = vec![NOP; len];
	buf[0] = opcode;
	buf[1..5].copy_from_slice(&rel32(site, target));
	write_code(site, &buf)
}

/// Detours `target` onto `hook` and stores the trampoline in `original`. The
/// trampoline is stored before the detour is live, since the hook calls
/// through it at once.
pub fn detour(
	target: usize,
	hook: usize,
	original: &AtomicUsize,
	what: &str,
) -> Result<(), String> {
	// SAFETY: `target` is the stock function, checked by the caller's install;
	// `hook` has its signature.
	let detour = unsafe { RawDetour::new(target as *const (), hook as *const ()) }
		.map_err(|err| format!("could not build the {what} detour: {err}"))?;
	original.store(detour.trampoline() as *const () as usize, Relaxed);
	// SAFETY: as above.
	unsafe { detour.enable() }
		.map_err(|err| format!("could not enable the {what} detour: {err}"))?;
	// dropping a `RawDetour` takes it off, and this one stays
	mem::forget(detour);
	Ok(())
}

/// Code built at run time, for the stubs that cannot be Rust functions: a
/// shared library cannot hold an absolute address of its own statics in its
/// code, and every stub has to jump back to an address found at run time.
pub struct StubPage {
	page: region::Allocation,
	code: Vec<u8>,
}

impl StubPage {
	pub fn new() -> Result<Self, String> {
		let page = region::alloc(1, region::Protection::READ_WRITE)
			.map_err(|err| format!("could not allocate a page for stubs: {err}"))?;
		Ok(Self {
			page,
			code: Vec::new(),
		})
	}

	fn next(&self) -> usize {
		self.page.as_ptr::<u8>() as usize + self.code.len()
	}

	/// Appends `parts` and returns where they start.
	pub fn push_code(&mut self, parts: &[&[u8]]) -> usize {
		let start = self.next();
		for part in parts {
			self.code.extend_from_slice(part);
		}
		start
	}

	/// Appends `parts` followed by `jmp back`, and returns where it starts.
	pub fn push(&mut self, parts: &[&[u8]], back: usize) -> usize {
		let start = self.push_code(parts);
		let jmp = self.next();
		self.code.push(JMP);
		self.code.extend_from_slice(&rel32(jmp, back));
		start
	}

	/// Copies the stubs in and makes the page executable. It is never freed:
	/// BYOND's code points into it from here on.
	pub fn finish(mut self) -> Result<(), String> {
		let base = self.page.as_mut_ptr::<u8>();
		// SAFETY: a fresh writable page, and the stubs are a few hundred bytes.
		unsafe {
			std::ptr::copy_nonoverlapping(self.code.as_ptr(), base, self.code.len());
			region::protect(base, self.page.len(), region::Protection::READ_EXECUTE)
				.map_err(|err| format!("could not make the stub page executable: {err}"))?;
		}
		mem::forget(self.page);
		Ok(())
	}

	#[cfg(test)]
	pub fn bytes(&self) -> &[u8] {
		&self.code
	}
}

/// BYOND unloads a `call_ext` library on a reboot. Patched code points into
/// this library (and its install state lives here), so it stays loaded.
pub fn pin_library() -> Result<(), String> {
	static PINNED: AtomicBool = AtomicBool::new(false);
	if PINNED.load(Relaxed) {
		return Ok(());
	}
	// SAFETY: `dladdr` and `dlopen` on this library's own path.
	unsafe {
		let mut info: libc::Dl_info = mem::zeroed();
		if libc::dladdr(pin_library as *const c_void, &mut info) == 0 {
			return Err("could not find this library's own path to keep it loaded".to_owned());
		}
		if libc::dlopen(info.dli_fname, libc::RTLD_NOW | libc::RTLD_NODELETE).is_null() {
			return Err("could not keep this library loaded".to_owned());
		}
	}
	PINNED.store(true, Relaxed);
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::require_checked_build_with_forward;

	#[test]
	fn checked_builds_and_forward_flag() {
		assert!(require_checked_build_with_forward(1687, "test", false).is_ok());
		assert!(require_checked_build_with_forward(1694, "test", false).is_ok());
		assert!(require_checked_build_with_forward(1695, "test", false).is_err());
		assert!(require_checked_build_with_forward(1695, "test", true).is_ok());
	}
}

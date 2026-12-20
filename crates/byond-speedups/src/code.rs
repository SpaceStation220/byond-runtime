//! What the patches share: finding BYOND, checking its code, and writing it.

use byond_scan::{Module, Recipe, resolve_recipe};
use retour::RawDetour;
use std::{
	ffi::c_void,
	mem, slice,
	sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

/// The build every exact-byte check in the code patches was read on.
pub const CHECKED_BUILD: u32 = 1687;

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

/// For the patches whose replacement bytes were checked on one build only.
pub fn require_checked_build(build: u32, patch: &str) -> Result<(), String> {
	if build == CHECKED_BUILD {
		return Ok(());
	}
	Err(format!(
		"{patch}: only checked on 516.{CHECKED_BUILD}, not 516.{build}"
	))
}

/// An on/off switch from the environment. Unset means on.
pub fn switch_on(var: &str) -> Result<bool, String> {
	let value = std::env::var(var).unwrap_or_default();
	match value.as_str() {
		"" | "on" => Ok(true),
		"off" => Ok(false),
		other => Err(format!("{var} must be on or off, not {other:?}")),
	}
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
	Off,
	On,
	/// Runs BYOND's own code too and compares the answers.
	Check,
}

/// An on/check/off switch from the environment. Unset means on.
pub fn mode(var: &str) -> Result<Mode, String> {
	let value = std::env::var(var).unwrap_or_default();
	match value.as_str() {
		"" | "on" => Ok(Mode::On),
		"check" => Ok(Mode::Check),
		"off" => Ok(Mode::Off),
		other => Err(format!("{var} must be on, check or off, not {other:?}")),
	}
}

pub fn resolve(
	module: &Module,
	build: u32,
	catalog: &'static [Recipe],
	name: &str,
) -> Result<usize, String> {
	let recipe = catalog
		.iter()
		.find(|recipe| recipe.name == name && recipe.versions.contains(build))
		.ok_or_else(|| format!("{name} has no recipe checked on 516.{build}"))?;
	resolve_recipe(module, recipe, |_| None).map_err(|err| format!("{name}: {err}"))
}

/// Live bytes of BYOND's code, not the scanner's copy.
pub fn live(address: usize, len: usize) -> &'static [u8] {
	// SAFETY: only called on addresses inside BYOND's mapped code.
	unsafe { slice::from_raw_parts(address as *const u8, len) }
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
	let bytes = live(site + 1, 4);
	let displacement = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
	(site as u32).wrapping_add(5).wrapping_add(displacement) as usize
}

/// The displacement a 5-byte `call`/`jmp` at `site` needs to reach `target`.
pub fn rel32(site: usize, target: usize) -> [u8; 4] {
	(target as u32)
		.wrapping_sub((site as u32).wrapping_add(5))
		.to_le_bytes()
}

/// The opcode of a `call rel32`.
pub const CALL: u8 = 0xE8;
/// The opcode of a `jmp rel32`.
pub const JMP: u8 = 0xE9;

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
		self.code.push(0xE9);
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
	Ok(())
}

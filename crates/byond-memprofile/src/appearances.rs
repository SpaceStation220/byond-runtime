// SPDX-License-Identifier: MPL-2.0
//! Identical appearances share a record, so count the pool once.

mod breakdown;
pub(crate) mod report;

use crate::bytes::{APPEARANCE_BASE, TABLE_SLOT_BYTES};
pub(crate) use breakdown::Attachments;
pub use breakdown::Breakdown;
#[cfg(target_os = "linux")]
use byond_catalog::linux::{AUXTOOLS_CATALOG, JIT_CATALOG, RECORDER_CATALOG};
#[cfg(target_os = "windows")]
use byond_catalog::windows::{AUXTOOLS_CATALOG, JIT_CATALOG, RECORDER_CATALOG};
use byond_heap::{debug_line, raw_types::Value};
use byond_scan::{Module, resolve_recipe, validation::is_aligned_writable};
use std::{ffi::c_char, sync::OnceLock};

const NONE: u32 = 0xFFFF;
type GetMisc = unsafe extern "C" fn(u32) -> *const u8;
type ToStringFn = unsafe extern "C" fn(*const Value, *mut c_char, *mut u32) -> bool;

struct Symbols {
	manager: usize,
	turfs: Option<[usize; 3]>,
	misc: Option<GetMisc>,
	to_string: Option<ToStringFn>,
}

// Cache only the global's address because the manager belongs to the world.
static SYMBOLS: OnceLock<Option<Symbols>> = OnceLock::new();

pub(crate) fn init() {
	SYMBOLS.get_or_init(|| {
		let (516, build) = byond_scan::version().ok()? else {
			return None;
		};
		let module = Module::current().ok()?;
		let lookup = |name: &str| {
			let recipe = RECORDER_CATALOG
				.iter()
				.chain(JIT_CATALOG)
				.chain(AUXTOOLS_CATALOG)
				.find(|r| r.name == name && r.versions.contains(build))?;
			resolve_recipe(&module, recipe, |_| None)
				.inspect_err(|err| debug_line!("scan: {name} failed: {err}"))
				.ok()
		};
		let global = |name| lookup(name).filter(|&addr| is_aligned_writable(&module, addr));
		let manager = global("appearance_manager")?;
		let turfs = match (
			global("map_cell_count"),
			global("map_cell_to_turf_slot"),
			global("turf_slot_table"),
		) {
			(Some(count), Some(cells), Some(slots)) => Some([count, cells, slots]),
			_ => None,
		};
		// SAFETY: The misc lookup takes one id on both platforms.
		// Byond_ToString takes a borrowed CByondValue and caller-owned output.
		let misc = lookup("get_misc_by_id")
			.filter(|&addr| module.is_executable(addr))
			.map(|addr| unsafe { std::mem::transmute::<usize, GetMisc>(addr) });
		let to_string = module
			.find_export(c"Byond_ToString")
			.map(|addr| unsafe { std::mem::transmute::<usize, ToStringFn>(addr) });
		Some(Symbols {
			manager,
			turfs,
			misc,
			to_string,
		})
	});
}

fn symbols() -> Option<&'static Symbols> {
	SYMBOLS.get()?.as_ref()
}

/// Only the resource form of an icon can be formatted without invoking DM code.
pub(crate) unsafe fn icon_name(id: u32) -> Option<String> {
	let convert = symbols()?.to_string?;
	let icon = Value {
		tag: 0x0C,
		data: id,
	};
	let mut buf = [0u8; 1024];
	let mut len = buf.len() as u32;
	// Ignore the result and length: Linux 516.1687 takes the length from the
	// previous format_text call, so it can be too long or even fail the call.
	// Either way the name itself lands in buf with its NUL.
	// SAFETY: The id came from a live appearance. buf is len bytes.
	unsafe { convert(&icon, buf.as_mut_ptr().cast(), &mut len) };
	let end = buf.iter().position(|&b| b == 0)?;
	if end == 0 {
		return None;
	}
	Some(String::from_utf8_lossy(&buf[..end]).into_owned())
}

#[derive(Debug, Clone, Copy, Default)]
pub struct AppearanceStats {
	pub live: u64,
	pub live_bytes: u64,
	pub unused_bytes: u64,
	pub id_table_bytes: u64,
}

impl AppearanceStats {
	fn from_pool(live: u32, chunks: u32, per_chunk: u32, ids: u32) -> Option<Self> {
		let slots = chunks.checked_mul(per_chunk)?;
		if per_chunk != 256 || live > slots || live > ids {
			return None;
		}
		Some(Self {
			live: u64::from(live),
			live_bytes: u64::from(live) * APPEARANCE_BASE,
			unused_bytes: u64::from(slots - live) * APPEARANCE_BASE,
			id_table_bytes: u64::from(ids) * TABLE_SLOT_BYTES,
		})
	}

	#[must_use]
	pub fn total_bytes(self) -> u64 {
		self.live_bytes + self.unused_bytes + self.id_table_bytes
	}
}

/// # Safety
/// Call on the BYOND thread while the world is quiescent.
pub(crate) unsafe fn read() -> Option<AppearanceStats> {
	let address = symbols()?.manager;
	// SAFETY: The catalog resolves a pointer-sized global on 32-bit BYOND.
	let manager = unsafe { (address as *const *const u8).read() };
	if manager.is_null() {
		return None;
	}
	// SAFETY: These aligned fields precede the default appearance on both
	// platforms in 516.1687.
	// The id table grows independently of the pool.
	let field = |offset| unsafe { manager.add(offset).cast::<u32>().read() };
	let live = field(36);
	let chunks = field(40);
	let per_chunk = field(52);
	let ids = field(68);
	AppearanceStats::from_pool(live, chunks, per_chunk, ids)
}

#[cfg(test)]
mod tests {
	use super::AppearanceStats;
	use crate::{
		bytes::APPEARANCE_BASE,
		snapshot::{Snapshot, diff},
	};

	#[test]
	fn freeing_records_can_leave_the_pool_and_id_table_allocated() {
		let before = Snapshot {
			appearances: AppearanceStats::from_pool(300, 2, 256, 8192),
			..Snapshot::default()
		};
		let after = Snapshot {
			appearances: AppearanceStats::from_pool(1, 2, 256, 8192),
			..Snapshot::default()
		};
		let stats = after.appearances.unwrap();
		assert_eq!(stats.live_bytes, APPEARANCE_BASE);
		assert_eq!(stats.unused_bytes, 511 * APPEARANCE_BASE);
		assert_eq!(stats.total_bytes(), 512 * APPEARANCE_BASE + 32_768);
		let change = diff(&before, &after).appearances.unwrap();
		assert_eq!(change.count, -299);
		assert_eq!(change.bytes, 0);
		assert!(diff(&after, &Snapshot::default()).appearances.is_none());
	}
}

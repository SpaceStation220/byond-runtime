// SPDX-License-Identifier: MPL-2.0

//! Shared BYOND memory access, layout constants, table lookups, and game-thread
//! identification for 516.1687 on 32-bit Linux.

use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

/// Sentinel for "no id" in BYOND's appearance, turf slot, and atom id fields.
pub const NO_ID: u32 = 0xFFFF;

/// Common BYOND value tags.
pub const TAG_NULL: u8 = 0x00;
pub const TAG_TURF: u8 = 0x01;
pub const TAG_OBJ: u8 = 0x02;
pub const TAG_MOB: u8 = 0x03;
pub const TAG_AREA: u8 = 0x04;
pub const TAG_STRING: u8 = 0x06;
pub const TAG_MOB_TYPE: u8 = 0x08;
pub const TAG_OBJ_TYPE: u8 = 0x09;
pub const TAG_TURF_TYPE: u8 = 0x0A;
pub const TAG_AREA_TYPE: u8 = 0x0B;
pub const TAG_ICON: u8 = 0x0C;
pub const TAG_IMAGE: u8 = 0x0D;
pub const TAG_LIST: u8 = 0x0F;
pub const TAG_APPEARANCE: u8 = 0x3A;
pub const TAG_IMAGE_TYPE: u8 = 0x3F;

/// `AppearanceManager` table pointer and capacity offsets (516.1687 Linux).
pub const APP_MGR_TABLE: usize = 0x40;
pub const APP_MGR_CAP: usize = 0x44;
/// `BYOND_Appearance` flags word offset (bit 0 = opaque, 0x200 = dir set,
/// 0x20000 = dir override).
pub const APP_FLAGS: usize = 0x48;

/// Common `/obj` and `/mob` field offsets (516.1687 Linux).
pub const ATOM_LOC_TAG: usize = 0x00;
pub const ATOM_LOC_DATA: usize = 0x04;
pub const ATOM_NEXT: usize = 0x48;
pub const ATOM_VIS_REV: usize = 0x5C;
pub const ATOM_APP_ID: usize = 0x64;
pub const ATOM_SERIAL: usize = 0xA0;

/// `pthread_self()` of the thread that ran install (DreamDaemon's game thread).
/// Uses `pthread_self` rather than `gettid` so hot-path checks avoid a syscall.
static GAME_THREAD: AtomicUsize = AtomicUsize::new(0);

#[inline]
pub fn this_thread() -> usize {
	// SAFETY: `pthread_self` has no preconditions.
	unsafe { libc::pthread_self() as usize }
}

pub fn init_game_thread() {
	GAME_THREAD.store(this_thread(), Relaxed);
}

#[inline]
pub fn on_game_thread() -> bool {
	this_thread() == GAME_THREAD.load(Relaxed)
}

/// # Safety
/// `address` is readable memory holding a `T`.
#[inline]
pub unsafe fn read<T: Copy>(address: usize) -> T {
	// SAFETY: as the caller promises.
	unsafe { (address as *const T).read_unaligned() }
}

/// # Safety
/// `address` is writable memory holding a `T`.
#[inline]
pub unsafe fn write<T: Copy>(address: usize, value: T) {
	// SAFETY: as the caller promises.
	unsafe { (address as *mut T).write_unaligned(value) }
}

/// Bounds-checked lookup in a BYOND global pointer table (`T **table`, `u32
/// count`). Returns `None` if `id >= count`, `table == 0`, or the entry is
/// null.
///
/// # Safety
/// `table_ptr_addr` and `count_addr` point to live BYOND table globals.
#[inline]
pub unsafe fn table_entry(table_ptr_addr: usize, count_addr: usize, id: u32) -> Option<usize> {
	// SAFETY: bounds-checked against BYOND's table count.
	unsafe {
		let count: u32 = read(count_addr);
		if id >= count {
			return None;
		}
		let table: usize = read(table_ptr_addr);
		if table == 0 {
			return None;
		}
		let entry: usize = read(table + 4 * id as usize);
		(entry != 0).then_some(entry)
	}
}

/// Bounds-checked lookup of `app_id` in `appearance_manager`.
///
/// # Safety
/// `appearance_manager_addr` points to BYOND's `appearance_manager` global.
#[inline]
pub unsafe fn lookup_appearance(appearance_manager_addr: usize, app_id: u32) -> Option<usize> {
	// SAFETY: bounds-checked against `AppearanceManager.cap`.
	unsafe {
		let mgr: usize = read(appearance_manager_addr);
		if mgr == 0 {
			return None;
		}
		let cap: u32 = read(mgr + APP_MGR_CAP);
		if app_id >= cap {
			return None;
		}
		let table: usize = read(mgr + APP_MGR_TABLE);
		if table == 0 {
			return None;
		}
		let app: usize = read(table + 4 * app_id as usize);
		(app != 0).then_some(app)
	}
}

// SPDX-License-Identifier: MPL-2.0

//! BYOND runtime queries for `pathfind`: resolving mover/target coordinates,
//! checking single-turf passability, and scanning tiles for pixel movers.

use super::{
	Bail, Targets, Value,
	astar::SearchSpec,
	tracy::{LOC_PATHFIND_PIXEL_SCAN, LOC_PATHFIND_TILE_CHECK, TracyZone},
};
use crate::byond::{TAG_MOB, TAG_OBJ, TAG_TURF};

const MAX_LOC_HOPS: u32 = 32;

unsafe fn atom_loc(t: &Targets, tag: u8, id: u32) -> Option<Value> {
	// SAFETY: table/count pointers are BYOND's own globals.
	unsafe {
		let (count, table) = match tag {
			TAG_OBJ => (*t.obj_count, *t.obj_table),
			TAG_MOB => (*t.mob_count, *t.mob_table),
			_ => return None,
		};
		if id >= count || table.is_null() {
			return None;
		}
		let atom = *table.add(id as usize);
		if atom.is_null() {
			return None;
		}
		Some(*atom)
	}
}

unsafe fn resolve_trg_turf(t: &Targets, mut val: Value) -> Option<Value> {
	for _ in 0..MAX_LOC_HOPS {
		let tag = val.tag as u8;
		if tag == TAG_TURF {
			return Some(val);
		}
		if tag == TAG_OBJ || tag == TAG_MOB {
			// SAFETY: caller is on the game thread.
			val = unsafe { atom_loc(t, tag, val.data)? };
		} else {
			return None;
		}
	}
	None
}

pub(super) unsafe fn check_tile_passable(
	t: &Targets,
	turf_id: u32,
	ref_tag: u8,
	ref_id: u32,
	trg_tag: u8,
	trg_id: u32,
) -> Result<bool, Bail> {
	// SAFETY: BYOND single-turf helpers and contents iterator are plain cdecl
	// on the game thread.
	unsafe {
		let passable = {
			let _zone = TracyZone::open(LOC_PATHFIND_TILE_CHECK);
			match ref_tag {
				TAG_OBJ => (t.obj_can_enter)(TAG_TURF as u32, turf_id, ref_id, 1) != 0,
				TAG_MOB => (t.mob_blocked)(TAG_TURF as u32, turf_id, ref_id, 1) == 0,
				_ => return Err(Bail::Other),
			}
		};
		if !passable {
			return Ok(false);
		}
		let _scan_zone = TracyZone::open(LOC_PATHFIND_PIXEL_SCAN);
		let mut iter_buf = [0u8; 48];
		(t.iter_init)(iter_buf.as_mut_ptr(), TAG_TURF as u32, turf_id);
		let mut item = Value { tag: 0, data: 0 };
		while (t.iter_next)(iter_buf.as_mut_ptr(), &mut item, 0) != 0 {
			let item_tag = item.tag as u8;
			if (item_tag == ref_tag && item.data == ref_id)
				|| (item_tag == trg_tag && item.data == trg_id)
			{
				continue;
			}
			if (t.atom_is_pixel)(item_tag as u32, item.data, 0) {
				return Err(Bail::Pixel);
			}
		}
		Ok(true)
	}
}

pub(super) unsafe fn try_build_spec(
	t: &Targets,
	ref_val: Value,
	trg_val: Value,
	min_tiles: i16,
	speed: f32,
) -> Result<Option<SearchSpec>, Bail> {
	if speed != 0.0 {
		return Err(Bail::Other);
	}
	let ref_tag = ref_val.tag as u8;
	let trg_tag = trg_val.tag as u8;
	if ref_tag != TAG_OBJ && ref_tag != TAG_MOB {
		return Err(Bail::Other);
	}
	if trg_tag != TAG_TURF && trg_tag != TAG_OBJ && trg_tag != TAG_MOB {
		return Err(Bail::Other);
	}
	// SAFETY: game-thread calls into BYOND's globals and helpers.
	unsafe {
		if (t.atom_is_pixel)(ref_tag as u32, ref_val.data, 0) {
			return Err(Bail::Pixel);
		}
		if (trg_tag == TAG_OBJ || trg_tag == TAG_MOB)
			&& (t.atom_is_pixel)(trg_tag as u32, trg_val.data, 0)
		{
			return Err(Bail::Pixel);
		}
		let am = *t.appearance_manager;
		if am.is_null() {
			return Err(Bail::Other);
		}
		let icon_w = *(am.add(0x434) as *const u16) as i32;
		let icon_h = *(am.add(0x43A) as *const u16) as i32;
		let min_scale = *(am.add(0x43C) as *const u16) as i32;
		if icon_w <= 0 || icon_w != icon_h || icon_w != min_scale {
			return Err(Bail::Other);
		}
		let ref_loc = atom_loc(t, ref_tag, ref_val.data).ok_or(Bail::Other)?;
		if ref_loc.tag as u8 != TAG_TURF {
			return Err(Bail::Other);
		}
		let trg_turf = resolve_trg_turf(t, trg_val).ok_or(Bail::Other)?;

		let (mut sx, mut sy, mut sz) = (0u16, 0u16, 0u16);
		let (mut tx, mut ty, mut tz) = (0u16, 0u16, 0u16);
		if (t.coords_from_turf)(ref_loc.tag, ref_loc.data, &mut sx, &mut sy, &mut sz) == 0 {
			return Err(Bail::Other);
		}
		if (t.coords_from_turf)(trg_turf.tag, trg_turf.data, &mut tx, &mut ty, &mut tz) == 0 {
			return Err(Bail::Other);
		}
		let maxx = *t.world_maxx as i32;
		let maxy = *t.world_maxy as i32;
		let maxz = *t.world_maxz as i32;
		if maxx <= 0 || maxy <= 0 || maxz <= 0 {
			return Err(Bail::Other);
		}
		if sz != tz || (sz as i32) >= maxz {
			return Ok(None);
		}

		let (sx, sy, sz) = (sx as i32, sy as i32, sz as i32);
		let (tx, ty) = (tx as i32, ty as i32);
		let cheb0 = (tx - sx).abs().max((ty - sy).abs());
		let dist0_px = if cheb0 == 0 { -1 } else { (cheb0 - 1) * icon_w };
		let min_px = (min_tiles as i32) * icon_w;
		if min_px > dist0_px {
			return Ok(None);
		}

		let view_owner = *(am.add(0x0C) as *const *const u8);
		if view_owner.is_null() {
			return Err(Bail::Other);
		}
		let world_view_x = *(view_owner.add(0x60) as *const u16) as i32;
		if world_view_x == 0 {
			return Ok(None);
		}
		let max_tiles = (2 * world_view_x - 1) as i16 as i32;
		let inflate_tiles = if dist0_px > max_tiles * icon_w {
			let inf = (cheb0 - 1) - max_tiles;
			if inf * icon_w > u16::MAX as i32 {
				return Err(Bail::Other);
			}
			inf
		} else {
			0
		};
		Ok(Some(SearchSpec {
			sx,
			sy,
			sz,
			tx,
			ty,
			t_min_x: tx - inflate_tiles,
			t_max_x: tx + inflate_tiles,
			t_min_y: ty - inflate_tiles,
			t_max_y: ty + inflate_tiles,
			min_tiles,
			maxx,
			maxy,
		}))
	}
}

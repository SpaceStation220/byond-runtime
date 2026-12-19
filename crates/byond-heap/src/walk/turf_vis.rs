//! A turf's `vis_contents` and `vis_locs`, from the cell-tracking nodes.
//!
//! These live in the *other* per-cell hash table: `turfs.rs` walks the 24-byte
//! var nodes, this walks the 48 or 52-byte tracking nodes that hang off
//! `cell_image_tracking_buckets`. Both tables are sized by the same mask, which
//! is why the bucket count comes from there. A tracking node exists for any
//! turf that has had contents, images, animations or visibility set, so this
//! reaches turfs `walk_turfs` never sees.
//!
//! Only the node's head is read (`CellTrackingNode`): everything past
//! `vis_locs` moved between builds.

use super::{
	HeapVisitor, Holder, HolderKind, MIN_PLAUSIBLE_PTR, VisField,
	turfs::{MAX_TURF_CHAIN_LEN, NodeClaim, TurfBudget, bucket_count_from_mask},
	walk_vis_vector,
};
use crate::{globals, raw_types::CellTrackingNode};
use std::{mem::offset_of, ops::Range};

/// How many buckets the cell-tracking table has, or `None` when it is
/// unavailable on this build, not allocated yet, or its size fails the sanity
/// check.
///
/// # Safety
///
/// See the module-level safety contract in [`crate::walk`]: symbols resolved,
/// BYOND quiescent.
pub unsafe fn turf_vis_bucket_count() -> Option<usize> {
	if !globals::turf_vis_available() || (*globals::cell_image_tracking_buckets()).is_null() {
		return None;
	}
	bucket_count_from_mask()
}

/// Walk every cell-tracking node's `vis_contents` and `vis_locs`.
///
/// # Safety
///
/// See the module-level safety contract in [`crate::walk`]: symbols resolved,
/// BYOND quiescent.
pub unsafe fn walk_turf_vis(visitor: &mut impl HeapVisitor) {
	let t = std::time::Instant::now();
	if let Some(count) = turf_vis_bucket_count() {
		walk_turf_vis_range(0..count, &TurfBudget::new(), visitor);
	}
	debug_line!("scan turf vis: {}ms", t.elapsed().as_millis());
}

/// Walk the buckets in `buckets`, drawing nodes from `budget`. No `table_done`:
/// the turf table already reported its stats, and a tracking node is not a
/// turf.
///
/// # Safety
///
/// See the module-level safety contract in [`crate::walk`]: symbols resolved,
/// BYOND quiescent. `buckets` must lie within `0..turf_vis_bucket_count()`,
/// which must have returned `Some`.
pub unsafe fn walk_turf_vis_range(
	buckets: Range<usize>,
	budget: &TurfBudget,
	visitor: &mut impl HeapVisitor,
) {
	let table = *globals::cell_image_tracking_buckets();
	let mut claim = NodeClaim::new(budget);
	for i in buckets {
		walk_bucket_chain(*table.add(i), &mut claim, visitor);
	}
}

/// One bucket's chain, with the guards `turfs.rs` uses for its own: a bogus
/// pointer drops the bucket, and the chain cap and the shared budget bound a
/// cycle.
unsafe fn walk_bucket_chain(
	head: *const CellTrackingNode,
	claim: &mut NodeClaim<'_>,
	visitor: &mut impl HeapVisitor,
) {
	let mut cur = head;
	let mut steps = 0u32;
	while !cur.is_null() {
		if (cur as usize) < MIN_PLAUSIBLE_PTR {
			debug_line!("walk_turf_vis: bogus chain pointer {cur:p}; dropping bucket");
			return;
		}
		if steps >= MAX_TURF_CHAIN_LEN || !claim.take_one() {
			debug_line!("walk_turf_vis: chain budget exhausted; dropping rest of bucket");
			return;
		}
		steps += 1;

		let node = &*cur;
		let holder = Holder {
			kind: HolderKind::Turf,
			id: node.cell,
			type_id: u32::MAX,
		};
		let base = cur as *const u8;
		walk_vis_vector(
			base,
			offset_of!(CellTrackingNode, vis_contents),
			VisField::Contents,
			&holder,
			visitor,
		);
		walk_vis_vector(
			base,
			offset_of!(CellTrackingNode, vis_locs),
			VisField::Locs,
			&holder,
			visitor,
		);
		cur = node.next;
	}
}

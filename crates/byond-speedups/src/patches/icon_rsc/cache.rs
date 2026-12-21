// SPDX-License-Identifier: MPL-2.0

//! O(1) LRU + TTL cache replacing `IconManager`'s 1,000-entry RB-tree and
//! linear eviction scan in `sub_427F10`.

use rustc_hash::FxHashMap;
use std::borrow::Borrow;

/// Matches BYOND's `if (a2[59] > 0x3E8u)` cap and `time(NULL) - 600` TTL.
const MAX_ENTRIES: usize = 1000;
const TTL_SECS: i64 = 600;
const NONE: u32 = u32::MAX;

#[derive(Clone, PartialEq, Eq, Hash)]
struct KeyBox(Box<[u8]>);

impl Borrow<[u8]> for KeyBox {
	#[inline]
	fn borrow(&self) -> &[u8] {
		&self.0
	}
}

struct Node {
	key: KeyBox,
	rsc_id: u32,
	touched_at: i64,
	prev: u32,
	next: u32,
}

/// Fixed-cap O(1) LRU cache with 600-second TTL eviction from the oldest tail.
///
/// Lookup borrows `&[u8]` without allocating. Eviction walks only already
/// expired tail nodes (amortized O(1) per insert) and pops at most one live
/// oldest entry when above `MAX_ENTRIES`, replacing stock BYOND's O(1000)
/// full-list scan on every miss past 1,000 entries.
pub(super) struct OpRscCache {
	map: FxHashMap<KeyBox, u32>,
	nodes: Vec<Option<Node>>,
	free: Vec<u32>,
	head: u32,
	tail: u32,
}

impl OpRscCache {
	pub fn new() -> Self {
		Self {
			map: FxHashMap::with_capacity_and_hasher(MAX_ENTRIES + 16, Default::default()),
			nodes: Vec::with_capacity(MAX_ENTRIES + 16),
			free: Vec::new(),
			head: NONE,
			tail: NONE,
		}
	}

	pub fn clear(&mut self) {
		self.map.clear();
		self.nodes.clear();
		self.free.clear();
		self.head = NONE;
		self.tail = NONE;
	}

	/// Looks up `ops` without allocating. On hit, updates `touched_at`, moves
	/// the node to the MRU head, and returns the cached `rsc_id`.
	pub fn get(&mut self, ops: &[u8], now: i64) -> Option<u32> {
		let idx = *self.map.get(ops)?;
		let rsc_id = {
			let node = self.nodes[idx as usize].as_mut()?;
			node.touched_at = now;
			node.rsc_id
		};
		self.move_to_head(idx);
		Some(rsc_id)
	}

	/// Inserts `(ops, rsc_id)`, evicting expired tail entries and keeping size
	/// bounded at `MAX_ENTRIES + 1` (matching stock's `count > 1000` trigger
	/// before inserting a new entry).
	pub fn insert(&mut self, ops: &[u8], rsc_id: u32, now: i64) {
		if let Some(&idx) = self.map.get(ops) {
			if let Some(node) = self.nodes[idx as usize].as_mut() {
				node.rsc_id = rsc_id;
				node.touched_at = now;
			}
			self.move_to_head(idx);
			return;
		}

		// Stock checks `count > 1000` before inserting: expire entries older
		// than 600s from the LRU tail, then drop the single oldest if still
		// above 1000.
		if self.map.len() > MAX_ENTRIES {
			let cutoff = now - TTL_SECS;
			while self.tail != NONE {
				let tail_idx = self.tail;
				let expired = self.nodes[tail_idx as usize]
					.as_ref()
					.is_some_and(|n| n.touched_at < cutoff);
				if !expired {
					break;
				}
				self.remove_node(tail_idx);
			}
			if self.map.len() > MAX_ENTRIES && self.tail != NONE {
				self.remove_node(self.tail);
			}
		}

		let key = KeyBox(ops.into());
		let node = Node {
			key: key.clone(),
			rsc_id,
			touched_at: now,
			prev: NONE,
			next: self.head,
		};
		let idx = if let Some(slot) = self.free.pop() {
			self.nodes[slot as usize] = Some(node);
			slot
		} else {
			let slot = self.nodes.len() as u32;
			self.nodes.push(Some(node));
			slot
		};

		if self.head != NONE {
			if let Some(old_head) = self.nodes[self.head as usize].as_mut() {
				old_head.prev = idx;
			}
		} else {
			self.tail = idx;
		}
		self.head = idx;
		self.map.insert(key, idx);
	}

	fn move_to_head(&mut self, idx: u32) {
		if self.head == idx {
			return;
		}
		let (prev, next) = match self.nodes[idx as usize].as_ref() {
			Some(n) => (n.prev, n.next),
			None => return,
		};
		if prev != NONE
			&& let Some(p) = self.nodes[prev as usize].as_mut()
		{
			p.next = next;
		}
		if next != NONE {
			if let Some(n) = self.nodes[next as usize].as_mut() {
				n.prev = prev;
			}
		} else {
			self.tail = prev;
		}
		let old_head = self.head;
		if let Some(h) = self.nodes[old_head as usize].as_mut() {
			h.prev = idx;
		}
		if let Some(cur) = self.nodes[idx as usize].as_mut() {
			cur.prev = NONE;
			cur.next = old_head;
		}
		self.head = idx;
	}

	fn remove_node(&mut self, idx: u32) {
		let Some(node) = self.nodes[idx as usize].take() else {
			return;
		};
		self.map.remove(&node.key);
		if node.prev != NONE {
			if let Some(p) = self.nodes[node.prev as usize].as_mut() {
				p.next = node.next;
			}
		} else {
			self.head = node.next;
		}
		if node.next != NONE {
			if let Some(n) = self.nodes[node.next as usize].as_mut() {
				n.prev = node.prev;
			}
		} else {
			self.tail = node.prev;
		}
		self.free.push(idx);
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn lru_evicts_oldest_and_respects_ttl() {
		let mut cache = OpRscCache::new();
		for i in 0..(MAX_ENTRIES + 1) as u32 {
			cache.insert(&i.to_le_bytes(), i + 10, 1000);
		}
		// Touch key 0 so key 1 becomes the oldest.
		assert_eq!(cache.get(&0u32.to_le_bytes(), 1001), Some(10));
		// Inserting a new entry evicts key 1, not key 0.
		cache.insert(&9999u32.to_le_bytes(), 777, 1002);
		assert_eq!(cache.get(&0u32.to_le_bytes(), 1002), Some(10));
		assert_eq!(cache.get(&1u32.to_le_bytes(), 1002), None);
		assert_eq!(cache.get(&9999u32.to_le_bytes(), 1002), Some(777));

		// Jump past TTL: all entries touched at 1000..=1002 expire on next
		// over-cap insert.
		cache.insert(&8888u32.to_le_bytes(), 888, 2000);
		assert_eq!(cache.get(&0u32.to_le_bytes(), 2000), None);
		assert_eq!(cache.get(&8888u32.to_le_bytes(), 2000), Some(888));
	}
}

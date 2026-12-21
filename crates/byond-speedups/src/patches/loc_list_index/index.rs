// Copyright (c) 2026, Greytide Worldwide
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice,
//    this list of conditions and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright notice,
//    this list of conditions and the following disclaimer in the documentation
//    and/or other materials provided with the distribution.
// 3. Neither the name of the copyright holder nor the names of its contributors
//    may be used to endorse or promote products derived from this software
//    without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
// AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
// ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
// LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
// CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
// SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
// CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
// ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
// POSSIBILITY OF SUCH DAMAGE.

//! Pure hash-set tracking of the vector `view()`/`range()` is currently
//! building.

use rustc_hash::FxHashSet;

/// `TRACKED` when no vector is: never a `&data`.
pub(super) const NONE: usize = usize::MAX;

/// The vector the set holds: where its data pointer and count are kept, and
/// what they were when the set last saw them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Seen {
	pub pdata: usize,
	pub pcount: usize,
	pub data: usize,
	pub count: u32,
}

/// A value as the scans compare it: the type byte and the data word.
pub(super) fn key([ty, value]: [u32; 2]) -> u64 {
	(u64::from(ty as u8) << 32) | u64::from(value)
}

#[derive(Default)]
pub(super) struct Index {
	pub seen: Option<Seen>,
	pub keys: FxHashSet<u64>,
}

impl Index {
	/// Points the set at `now`, refilling it from `values` (the vector's
	/// contents) unless it already holds exactly that vector. True when it
	/// refilled.
	pub fn track(&mut self, now: Seen, values: &[[u32; 2]]) -> bool {
		if self.seen == Some(now) {
			return false;
		}
		self.keys.clear();
		self.keys.extend(values.iter().copied().map(key));
		self.seen = Some(now);
		true
	}

	/// After `add_to_loc_list` appended `value` to the vector that was
	/// `before` and is `after` now, `stored` being its new last value (`None`
	/// if the count did not grow by one). The set follows the vector only if
	/// it held `before` and the append put `value` at the end.
	pub fn appended(
		&mut self,
		before: Seen,
		after: Seen,
		stored: Option<[u32; 2]>,
		value: [u32; 2],
	) {
		if self.seen != Some(before) || stored != Some(value) {
			self.seen = None;
			return;
		}
		self.keys.insert(key(value));
		self.seen = Some(after);
	}

	/// The `&data` the append filter watches.
	pub fn tracked(&self) -> usize {
		self.seen.map_or(NONE, |seen| seen.pdata)
	}
}

#[cfg(test)]
mod tests {
	use super::{Index, Seen, key};

	fn seen(data: usize, count: u32) -> Seen {
		Seen {
			pdata: 0x100,
			pcount: 0x104,
			data,
			count,
		}
	}

	#[test]
	fn a_moved_or_resized_vector_is_read_again() {
		let mut index = Index::default();
		// an obj and a mob with the same id
		let values = [[2, 10], [3, 10]];
		assert!(index.track(seen(0x1000, 2), &values));
		assert!(!index.track(seen(0x1000, 2), &values));
		let grown = [[2, 10], [3, 10], [2, 11]];
		assert!(index.track(seen(0x1000, 3), &grown));
		assert!(index.keys.contains(&key([2, 11])));
		// a mob with an obj's id is a different value
		assert!(!index.keys.contains(&key([3, 11])));
		assert!(index.track(seen(0x2000, 3), &grown));
	}

	#[test]
	fn an_append_that_does_not_continue_the_vector_lets_it_go() {
		let mut index = Index::default();
		index.track(seen(0x1000, 2), &[[2, 10], [3, 10]]);
		index.appended(seen(0x1000, 2), seen(0x3000, 3), Some([2, 11]), [2, 11]);
		assert_eq!(index.seen, Some(seen(0x3000, 3)));
		assert!(index.keys.contains(&key([2, 11])));

		// another vector in the same slot
		index.appended(seen(0x5000, 7), seen(0x5000, 8), Some([2, 12]), [2, 12]);
		assert_eq!(index.seen, None);

		// an append that did not grow the vector
		index.track(seen(0x1000, 2), &[[2, 10], [3, 10]]);
		index.appended(seen(0x1000, 2), seen(0x1000, 2), None, [2, 13]);
		assert_eq!(index.seen, None);
	}
}

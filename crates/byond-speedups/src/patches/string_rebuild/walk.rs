//! Reads the string tree back in order, which is the order BYOND's rebuild
//! sorts every string into.

use std::ffi::{CStr, c_char};

/// The front of BYOND's `StringEntry`. Only
/// ever read through a pointer, so the real 32 bytes need not be spelled out.
#[repr(C)]
pub struct StringEntry {
	pub text: *const c_char,
	pub id: u32,
	pub left: *const StringEntry,
	pub right: *const StringEntry,
}

/// Why a rebuild went to BYOND's own sort.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fallback {
	/// Slot 0 is missing, or has a left link. The root hangs off its right
	/// link.
	BadSentinel,
	/// A node's id is 0 or past the table.
	BadId,
	/// A node's table slot holds something else: the string was freed.
	DeadNode,
	/// More visits than the table has slots, so the links loop.
	CapHit,
	/// A node has no text pointer.
	NullText,
	/// A node's text is not greater than the one before it.
	NotIncreasing,
	/// The walk is fine, but BYOND's loop collected another number of strings.
	CountMismatch,
	/// The sort ran with no walk before it.
	NoWalk,
}

impl Fallback {
	pub const ALL: [Self; 8] = [
		Self::BadSentinel,
		Self::BadId,
		Self::DeadNode,
		Self::CapHit,
		Self::NullText,
		Self::NotIncreasing,
		Self::CountMismatch,
		Self::NoWalk,
	];

	pub const fn name(self) -> &'static str {
		match self {
			Self::BadSentinel => "bad_sentinel",
			Self::BadId => "bad_id",
			Self::DeadNode => "dead_node",
			Self::CapHit => "cap_hit",
			Self::NullText => "null_text",
			Self::NotIncreasing => "not_increasing",
			Self::CountMismatch => "count_mismatch",
			Self::NoWalk => "no_walk",
		}
	}
}

/// The ids BYOND's rebuild would collect, in the order its sort would put them:
/// every live string with text, ascending by `strcmp`. Any doubt gives `Err`.
///
/// A node is only followed once its id has been checked against the table, so
/// a freed entry is turned away before its text is read. The entry block itself
/// is still read to get that id.
///
/// # Safety
/// `table` must be BYOND's `byond_strings` array of `len` slots, and every
/// non-null pointer in it and in the tree must point at readable entry memory.
pub unsafe fn walk(table: *const *const StringEntry, len: u32) -> Result<Vec<u32>, Fallback> {
	let sentinel = unsafe { *table };
	if sentinel.is_null() || unsafe { !(*sentinel).left.is_null() } {
		return Err(Fallback::BadSentinel);
	}

	let mut ids = Vec::with_capacity(len as usize);
	let mut stack: Vec<*const StringEntry> = Vec::new();
	let mut visited = 0u32;
	let mut previous: Option<&[u8]> = None;
	let mut current = unsafe { (*sentinel).right };
	loop {
		while !current.is_null() {
			visited += 1;
			if visited >= len {
				return Err(Fallback::CapHit);
			}
			let id = unsafe { (*current).id };
			if id == 0 || id >= len {
				return Err(Fallback::BadId);
			}
			if unsafe { *table.add(id as usize) } != current {
				return Err(Fallback::DeadNode);
			}
			stack.push(current);
			current = unsafe { (*current).left };
		}
		let Some(node) = stack.pop() else {
			return Ok(ids);
		};
		let text = unsafe { (*node).text };
		if text.is_null() {
			return Err(Fallback::NullText);
		}
		let text = unsafe { CStr::from_ptr(text) }.to_bytes();
		// BYOND's collection loop leaves out empty text
		if !text.is_empty() {
			if previous.is_some_and(|previous| previous >= text) {
				return Err(Fallback::NotIncreasing);
			}
			previous = Some(text);
			ids.push(unsafe { (*node).id });
		}
		current = unsafe { (*node).right };
	}
}

#[cfg(test)]
mod tests {
	use super::{Fallback, StringEntry, walk};
	use std::ffi::CString;

	/// A fake string table. The entries are never added to once the table
	/// holds their addresses, so they stay put.
	struct Fixture {
		// the entries point into these
		_texts: Vec<CString>,
		entries: Vec<StringEntry>,
		table: Vec<*const StringEntry>,
	}

	impl Fixture {
		/// Slot 0 is the sentinel, with empty text; slot `n` holds `texts[n -
		/// 1]`.
		fn new(texts: &[&str]) -> Self {
			let texts: Vec<CString> = std::iter::once("")
				.chain(texts.iter().copied())
				.map(|text| CString::new(text).unwrap())
				.collect();
			let entries: Vec<StringEntry> = texts
				.iter()
				.enumerate()
				.map(|(id, text)| StringEntry {
					text: text.as_ptr(),
					id: id as u32,
					left: std::ptr::null(),
					right: std::ptr::null(),
				})
				.collect();
			let table = entries.iter().map(|e| e as *const StringEntry).collect();
			Self {
				_texts: texts,
				entries,
				table,
			}
		}

		fn at(&self, id: usize) -> *const StringEntry {
			&self.entries[id]
		}

		fn set_left(&mut self, id: usize, child: usize) {
			self.entries[id].left = self.at(child);
		}

		fn set_right(&mut self, id: usize, child: usize) {
			self.entries[id].right = self.at(child);
		}

		fn walk(&self) -> Result<Vec<u32>, Fallback> {
			unsafe { walk(self.table.as_ptr(), self.table.len() as u32) }
		}
	}

	#[test]
	fn a_right_chain_comes_back_in_order() {
		// strings made in increasing order: the shape that trips the rebuild
		let mut fixture = Fixture::new(&["a", "b", "c", "d"]);
		fixture.set_right(0, 1);
		fixture.set_right(1, 2);
		fixture.set_right(2, 3);
		fixture.set_right(3, 4);
		assert_eq!(fixture.walk(), Ok(vec![1, 2, 3, 4]));
	}

	#[test]
	fn a_balanced_tree_comes_back_in_order() {
		// ids deliberately not in text order: c is the root, ids 3 / 1 / 2
		let mut fixture = Fixture::new(&["b", "d", "c", "a"]);
		fixture.set_right(0, 3);
		fixture.set_left(3, 1);
		fixture.set_right(3, 2);
		fixture.set_left(1, 4);
		assert_eq!(fixture.walk(), Ok(vec![4, 1, 3, 2]));
	}

	#[test]
	fn empty_text_is_left_out_but_its_children_are_not() {
		let mut fixture = Fixture::new(&["a", "", "c"]);
		fixture.set_right(0, 2);
		fixture.set_left(2, 1);
		fixture.set_right(2, 3);
		assert_eq!(fixture.walk(), Ok(vec![1, 3]));
	}

	#[test]
	fn a_misordered_tree_is_refused() {
		let mut fixture = Fixture::new(&["a", "b"]);
		// "b" hangs off the left of "a"
		fixture.set_right(0, 1);
		fixture.set_left(1, 2);
		assert_eq!(fixture.walk(), Err(Fallback::NotIncreasing));
	}

	#[test]
	fn duplicate_text_is_refused() {
		let mut fixture = Fixture::new(&["a", "a"]);
		fixture.set_right(0, 1);
		fixture.set_right(1, 2);
		assert_eq!(fixture.walk(), Err(Fallback::NotIncreasing));
	}

	#[test]
	fn a_freed_slot_is_refused_before_its_text_is_read() {
		let mut fixture = Fixture::new(&["a", "b"]);
		fixture.set_right(0, 1);
		fixture.set_right(1, 2);
		fixture.table[2] = std::ptr::null();
		// a freed entry's text pointer is garbage; the slot check has to come
		// first
		fixture.entries[2].text = std::ptr::null();
		assert_eq!(fixture.walk(), Err(Fallback::DeadNode));
	}

	#[test]
	fn a_slot_holding_another_entry_is_refused() {
		let mut fixture = Fixture::new(&["a", "b"]);
		fixture.set_right(0, 1);
		fixture.set_right(1, 2);
		fixture.table[2] = fixture.at(1);
		assert_eq!(fixture.walk(), Err(Fallback::DeadNode));
	}

	#[test]
	fn an_id_past_the_table_is_refused() {
		let mut fixture = Fixture::new(&["a"]);
		fixture.set_right(0, 1);
		fixture.entries[1].id = 99;
		assert_eq!(fixture.walk(), Err(Fallback::BadId));
	}

	#[test]
	fn a_loop_is_cut_off() {
		let mut fixture = Fixture::new(&["a", "b"]);
		fixture.set_right(0, 1);
		fixture.set_left(1, 1);
		assert_eq!(fixture.walk(), Err(Fallback::CapHit));
	}

	#[test]
	fn a_sentinel_with_a_left_link_is_refused() {
		let mut fixture = Fixture::new(&["a"]);
		fixture.set_left(0, 1);
		assert_eq!(fixture.walk(), Err(Fallback::BadSentinel));
	}

	#[test]
	fn text_order_is_unsigned_bytes_like_strcmp() {
		// 0xC3 is above every ASCII byte, so it sorts last
		let mut fixture = Fixture::new(&["z", "\u{e9}"]);
		fixture.set_right(0, 1);
		fixture.set_right(1, 2);
		assert_eq!(fixture.walk(), Ok(vec![1, 2]));
	}
}

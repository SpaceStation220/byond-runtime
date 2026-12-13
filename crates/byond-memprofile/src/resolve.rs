//! Turning BYOND string and typepath ids into text, without minting a `String`
//! per lookup.
//!
//! # Why this is a trait and not two closures
//!
//! Every formatter here used to take a `resolve_string` *and* a
//! `resolve_typepath` closure, threaded by hand through about thirty
//! signatures. That is two parameters saying one thing - "here is how to read
//! the world's name tables" - and they were only ever passed together.
//!
//! The shape also forced an allocation. `Fn(u32) -> Option<String>` can only
//! answer with an owned `String`, so a list dump minted several per row and
//! dropped them again. On a four-million-row dump that is tens of millions of
//! `malloc`/`free` pairs. It is not peak memory - each one is freed almost
//! immediately - but it is heap *fragmentation*, and in a 32-bit DreamDaemon
//! fragmentation is what makes the next big request fail. That is the failure
//! this whole crate is built around.
//!
//! So the trait's primary methods append to a buffer the caller owns and
//! reuses, and [`Resolver::string`] / [`Resolver::typepath`] stay for the cold
//! callers that genuinely need an owned value - a JSON row field, which has to
//! own its text either way.
//!
//! # Do not "simplify" this back to closures
//!
//! It would compile, every test would pass, and the dump path would go back to
//! allocating per name with nothing to show it.

use std::fmt::Write as _;

use crate::census::{TYPE_ID_CLIENT, TYPE_ID_NONE, TYPE_ID_TURF};

/// How to read the world's string and typepath tables.
///
/// Implementors must **append nothing on failure**. Every caller falls back by
/// writing a placeholder onto the same buffer, so a partial write would leave
/// half a name in front of it.
pub trait Resolver {
	/// Compiled icons have filenames. Runtime icons can have only an id.
	fn icon(&self, _id: u32) -> Option<String> {
		None
	}

	/// Append the interned string for `id`. `false` means no such string, and
	/// nothing was written.
	fn string_into(&self, id: u32, out: &mut String) -> bool;

	/// Append the typepath for `type_id`. `false` means no such typepath, and
	/// nothing was written.
	fn typepath_into(&self, type_id: u32, out: &mut String) -> bool;

	/// [`Resolver::string_into`] into a fresh `String`.
	///
	/// For callers that have to own the result anyway - a JSON row field.
	/// Prefer the `_into` form anywhere the text is about to be written
	/// straight out.
	fn string(&self, id: u32) -> Option<String> {
		let mut out = String::new();
		self.string_into(id, &mut out).then_some(out)
	}

	/// [`Resolver::typepath_into`] into a fresh `String`. Same caveat.
	fn typepath(&self, type_id: u32) -> Option<String> {
		let mut out = String::new();
		self.typepath_into(type_id, &mut out).then_some(out)
	}
}

/// A `Resolver` over BYOND's live tables.
///
/// Zero-sized: the tables are reached through `byond_heap::globals`, so there
/// is nothing to carry.
#[derive(Debug, Clone, Copy)]
pub struct Live;

impl Resolver for Live {
	fn icon(&self, id: u32) -> Option<String> {
		// SAFETY: The live resolver runs synchronously inside a DM export.
		unsafe { crate::appearances::icon_name(id) }
	}

	fn string_into(&self, id: u32, out: &mut String) -> bool {
		// SAFETY: every export that builds one of these is called from DM, so
		// BYOND is quiescent and is not reallocating the string table.
		unsafe { byond_heap::resolve::resolve_string_into(id, out) }
	}

	fn typepath_into(&self, type_id: u32, out: &mut String) -> bool {
		// SAFETY: as above.
		unsafe { byond_heap::resolve::resolve_typepath_into(type_id, out) }
	}
}

/// A `Resolver` built from a pair of plain functions, for tests.
///
/// The fake worlds answer from a `match`, so they have nothing to gain from the
/// in-place form - this adapter lets them stay two-line `fn`s instead of each
/// growing a hand-written impl.
#[derive(Debug, Clone, Copy)]
pub struct Pair<S, T> {
	pub string: S,
	pub typepath: T,
}

impl<S, T> Resolver for Pair<S, T>
where
	S: Fn(u32) -> Option<String>,
	T: Fn(u32) -> Option<String>,
{
	fn string_into(&self, id: u32, out: &mut String) -> bool {
		let Some(text) = (self.string)(id) else {
			return false;
		};
		out.push_str(&text);
		true
	}

	fn typepath_into(&self, type_id: u32, out: &mut String) -> bool {
		let Some(text) = (self.typepath)(type_id) else {
			return false;
		};
		out.push_str(&text);
		true
	}
}

/// Append the name of a typepath, or the honest stand-in for one of the three
/// kinds that has none.
///
/// The three sentinels are the whole reason this is not a bare
/// [`Resolver::typepath_into`] call: an image carries no `ObjTypepath` at all,
/// a client is not an object type, and a turf's typepath lives on the map cell
/// rather than on the var-tracking node the walk visits. Printing `?type_N` for
/// any of them would read as a resolution failure instead of a fact about
/// BYOND.
pub fn type_name_into(out: &mut String, type_id: u32, resolver: &impl Resolver) {
	let sentinel = match type_id {
		TYPE_ID_NONE => Some("/image (no typepath)"),
		TYPE_ID_CLIENT => Some("/client (no typepath)"),
		TYPE_ID_TURF => Some("/turf (no typepath)"),
		_ => None,
	};
	if let Some(name) = sentinel {
		out.push_str(name);
		return;
	}
	if !resolver.typepath_into(type_id, out) {
		push_unresolved(out, "type", type_id);
	}
}

/// [`type_name_into`] into a fresh `String`, for the JSON rows that own theirs.
#[must_use]
pub fn type_name(type_id: u32, resolver: &impl Resolver) -> String {
	let mut out = String::new();
	type_name_into(&mut out, type_id, resolver);
	out
}

/// `?kind_1234` - what a name that did not resolve renders as.
///
/// One helper rather than a `format!` at each site, because the shape of these
/// is load-bearing: they are how a reader tells "the walk found something the
/// string table does not know about" from an ordinary name, and three sites
/// spelling it three ways would make that unreadable.
///
/// Written in place rather than through `format!`, and that is not a
/// micro-optimisation: a run where the string table did not resolve at all
/// takes this branch for **every name on every row**. `report::exclusions`
/// prints "the string table" for exactly that case, and it is real on Linux and
/// on any build whose census recipes miss. Allocating per name there would put
/// the churn back precisely on the run that can least afford it.
pub fn push_unresolved(out: &mut String, kind: &str, id: u32) {
	// `String`'s `fmt::Write` cannot fail.
	let _ = write!(out, "?{kind}_{id}");
}

#[cfg(test)]
mod tests {
	use super::*;

	fn resolver() -> impl Resolver {
		Pair {
			string: |id| (id == 1).then(|| "name".to_string()),
			typepath: |id| (id == 7).then(|| "/datum/thing".to_string()),
		}
	}

	#[test]
	fn a_failed_lookup_leaves_the_buffer_exactly_as_it_found_it() {
		// The contract every fallback in this crate depends on. A partial write
		// here would put half a name in front of the `?type_9` that replaces
		// it, and the result would still look like a plausible label.
		let r = resolver();
		let mut out = String::from("prefix ");
		assert!(!r.string_into(999, &mut out));
		assert!(!r.typepath_into(999, &mut out));
		assert_eq!(out, "prefix ");
	}

	#[test]
	fn resolved_names_append_rather_than_replace() {
		let r = resolver();
		let mut out = String::from("prefix ");
		assert!(r.string_into(1, &mut out));
		assert_eq!(out, "prefix name");
	}

	#[test]
	fn the_owned_forms_agree_with_the_in_place_ones() {
		// Two ways to ask the same question is two chances to answer
		// differently, and the JSON export uses one while the text export
		// uses the other.
		let r = resolver();
		for id in [0, 1, 7, 999] {
			let mut into = String::new();
			assert_eq!(r.string_into(id, &mut into).then_some(into), r.string(id));
			let mut into = String::new();
			assert_eq!(
				r.typepath_into(id, &mut into).then_some(into),
				r.typepath(id)
			);
		}
	}

	#[test]
	fn the_three_untyped_kinds_say_so_rather_than_reading_as_a_lookup_failure() {
		let r = resolver();
		assert_eq!(type_name(TYPE_ID_NONE, &r), "/image (no typepath)");
		assert_eq!(type_name(TYPE_ID_CLIENT, &r), "/client (no typepath)");
		assert_eq!(type_name(TYPE_ID_TURF, &r), "/turf (no typepath)");
		assert_eq!(type_name(7, &r), "/datum/thing");
		assert_eq!(type_name(8, &r), "?type_8");
	}
}

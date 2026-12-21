//! BYOND rebuilds its string tree balanced once one lookup misses 1001 times.
//! 80% to 83% of that is `sort_string_indices` sorting every string by text,
//! although the tree being thrown away already holds them in that order.
//!
//! So the rebuild is wrapped: before it runs, the old tree is read back in
//! order (`walk`). The one call to the sort inside the rebuild is pointed at a
//! shim that, when the walk is trustworthy, copies the walk's order over the
//! array instead of sorting. Everything else the rebuild does stays BYOND's
//! own.
//!
//! The walk is only used when it is the order BYOND's sort would produce:
//! strictly increasing text, every node a live slot, and as many ids as BYOND's
//! own collection loop found. Otherwise the real sort runs.
#![cfg_attr(
	not(all(target_os = "linux", target_arch = "x86")),
	allow(
		dead_code,
		reason = "the patch is Linux 32-bit only; the walk still builds so its tests run \
		          everywhere"
	)
)]

#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod install;
mod stats;
mod walk;

#[cfg(all(target_os = "linux", target_arch = "x86"))]
pub use install::install;
pub use stats::summary;

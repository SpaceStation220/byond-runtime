//! The wire types.
//!
//! Deliberately separate from [`crate::census`]'s structs. `OwnerSite`,
//! `OwnerEdge` and `ListEntry` carry `const` size assertions because a real
//! world has millions of each inside a 32-bit process, and a `#[derive]` that
//! tempted someone to add a field there would cost tens of megabytes.
//! `datum_refscanner::resolve::ResolvedRow` splits the same way and for the
//! same reason.
//!
//! Every numeric field follows the string rule in the [module note](super) -
//! read it before adding one.

use serde::Serialize;

use super::exact;

/// One typepath's instances.
#[derive(Debug, Clone, Serialize)]
pub struct TypeRow {
	pub typepath: String,
	#[serde(serialize_with = "exact::serialize_u64")]
	pub count: u64,
	#[serde(serialize_with = "exact::serialize_u64")]
	pub self_bytes: u64,
	/// False where the text report prints `not costed`, i.e. `self_bytes` is
	/// `"0"` because nothing charged this row rather than because it is free.
	/// Off Windows that is every row - no formula is verified there. On Windows
	/// every kind now has a traced base size, so this is a guard against the
	/// next kind that does not rather than a state the walk reaches today.
	pub costed: bool,
}

/// Which storage class holds a list.
///
/// A bare discriminant, not a tagged object. The resolved chain in `owner`
/// already carries the content; this is here so a consumer can *filter* without
/// re-parsing an arrow string. Spelling it out as an object would mean defining
/// a wire format for `raw_types::Value`, a `{tag, data}` union whose `data`
/// means something different per tag - a new contract for no gain.
#[must_use]
pub fn site_tag(site: Option<&crate::census::OwnerSite>) -> &'static str {
	use crate::census::OwnerSite;
	match site {
		None => "orphan",
		Some(OwnerSite::Var { .. }) => "var",
		Some(OwnerSite::Global { .. }) => "global",
		Some(OwnerSite::ListIndex { .. }) => "list_index",
		Some(OwnerSite::ListAssoc { .. }) => "list_assoc",
		Some(OwnerSite::ClientSlot { .. }) => "client_slot",
		Some(OwnerSite::AlistValue { .. }) => "alist_value",
		Some(OwnerSite::ProcSlot { .. }) => "proc_slot",
		Some(OwnerSite::VisVector { .. }) => "vis_vector",
	}
}

/// One list, named by whoever holds it.
#[derive(Debug, Clone, Serialize)]
pub struct ListRow {
	#[serde(serialize_with = "exact::serialize_u32")]
	pub list_id: u32,
	/// The rendered ownership chain, e.g.
	/// `/datum/reagents::reagent_list -> [3] -> assoc["cached"]`, or `list#42`
	/// for an orphan.
	pub owner: String,
	pub owner_site: &'static str,
	#[serde(serialize_with = "exact::serialize_u32")]
	pub length: u32,
	#[serde(serialize_with = "exact::serialize_u32")]
	pub allocated: u32,
	/// How many holders BYOND's list header claims.
	///
	/// Stays a `u32` on the wire, but the census stores it in a `u16` to keep
	/// `ListEntry` at 16 bytes, so anything past 65,535 arrives here as exactly
	/// 65,535. Saturated rather than wrapped, so "1" always means one holder -
	/// see `census::ListEntry::ref_count`.
	pub ref_count: u32,
	pub assoc_nodes: u32,
	#[serde(serialize_with = "exact::serialize_u64")]
	pub bytes: u64,
	pub capacity_sane: bool,
	/// One of `walked`, `empty`, `no_vector`, `length_absurd`,
	/// `over_capacity` - see [`ListWalkStatus`].
	///
	/// This replaced a `contents_walked` bool rather than joining it. The bool
	/// is `walk_status != "walked"`, and a JSONL dump of a four-million-list
	/// world pays about 96 MB to repeat it.
	pub walk_status: &'static str,
}

/// Every list one `type::var` pair holds, summed across all instances.
///
/// The view the per-list rows structurally cannot give: those cap at a couple
/// of thousand sorted by size, so a var with 8,000 instances of 2 KiB each is
/// 16 MiB that shows up nowhere.
/// There is deliberately no `owner` field. It used to carry
/// `format!("{typepath}::{var}")` - a third `String` per row saying nothing the
/// two fields beside it do not, minted for every one of the thousands of pairs
/// a world has, on every export. A consumer that wants the joined form builds
/// it from `typepath` and `var`; the text report's own version of that join is
/// `report::push_var_pair`.
#[derive(Debug, Clone, Serialize)]
pub struct ListGroupRow {
	pub typepath: String,
	pub var: String,
	/// Lists rolled up, nested ones included.
	#[serde(serialize_with = "exact::serialize_u64")]
	pub lists: u64,
	/// How many instances hold one directly. Can exceed what `bytes` accounts
	/// for - a list held twice has a holder but no attributable owner.
	#[serde(serialize_with = "exact::serialize_u64")]
	pub direct_lists: u64,
	/// Elements across every walked list in the group. Corrupt slots contribute
	/// nothing here rather than their claimed length.
	#[serde(serialize_with = "exact::serialize_u64")]
	pub elements: u64,
	#[serde(serialize_with = "exact::serialize_u64")]
	pub assoc_nodes: u64,
	#[serde(serialize_with = "exact::serialize_u64")]
	pub bytes: u64,
	/// How many empty lists this pair is answerable for: the larger of
	/// `empty_direct` and `empty_lists`, and the number `empty_groups` is
	/// ordered by.
	///
	/// Shipped rather than left for the panel to compute, because a consumer
	/// re-deriving it is a consumer that can silently rank rows differently
	/// from the array it was handed. Neither counter alone sees every row -
	/// see the two edge cases on `VarTotals::empty_rank`.
	#[serde(serialize_with = "exact::serialize_u64")]
	pub empty_rank: u64,
	/// Empty lists rolled up, nested ones included - the empty counterpart of
	/// `lists`. Zero against a non-zero `empty_direct` means they are held more
	/// than once, so no single holder could be charged.
	#[serde(serialize_with = "exact::serialize_u64")]
	pub empty_lists: u64,
	/// How many instances hold an empty list directly. Refcount-independent,
	/// like `direct_lists`, so this is the column that answers "which var has
	/// the most empty lists" without a caveat attached.
	#[serde(serialize_with = "exact::serialize_u64")]
	pub empty_direct: u64,
	/// Bytes from the rolled-up empties. Can read `"0"` against a non-zero
	/// `empty_direct` for the same reason `bytes` can against `direct_lists`.
	#[serde(serialize_with = "exact::serialize_u64")]
	pub empty_bytes: u64,
	/// Elements those empties still have room for. Non-zero means lists left
	/// holding a vector remnant - typically 4 slots, from having been emptied
	/// an element at a time rather than in one `Cut()`.
	#[serde(serialize_with = "exact::serialize_u64")]
	pub empty_capacity: u64,
}

/// One var name's `VarArrayEntry` rows.
#[derive(Debug, Clone, Serialize)]
pub struct VarRow {
	pub name: String,
	#[serde(serialize_with = "exact::serialize_u64")]
	pub count: u64,
	#[serde(serialize_with = "exact::serialize_u64")]
	pub bytes: u64,
}

/// Bytes charged to one typepath by the refcount-1 approximation.
#[derive(Debug, Clone, Serialize)]
pub struct RetainedRow {
	pub typepath: String,
	#[serde(serialize_with = "exact::serialize_u64")]
	pub bytes: u64,
}

/// List bytes, attributed.
///
/// The text report spells the five give-up buckets as fake typepath rows
/// (`<shared>`, `<globals>`, ...) because it has one column to work with. Here
/// they are named keys, so nobody has to know that a typepath cannot start with
/// `<`.
#[derive(Debug, Clone, Serialize)]
pub struct RetainedReport {
	pub by_type: Vec<RetainedRow>,
	pub by_type_truncated: bool,
	/// Flattened, so this object's shape on the wire is exactly what it was
	/// before the grouped list view needed the same five numbers.
	#[serde(flatten)]
	pub unattributed: Unattributed,
}

/// Everything the refcount-1 approximation could not pin on a holder.
///
/// One definition, two surfaces: the census payload's `retained` object
/// flattens it, and the lists payload carries it beside the grouped rows. Both
/// views are summaries of the same attribution pass, and a report that showed
/// the rows without saying what fell outside them would read as complete when
/// it is not.
#[derive(Debug, Clone, Serialize)]
pub struct Unattributed {
	/// Held more than once, so ownership is genuinely ambiguous. This is the
	/// number the approximation gives up on.
	#[serde(serialize_with = "exact::serialize_u64")]
	pub shared_bytes: u64,
	#[serde(serialize_with = "exact::serialize_u64")]
	pub global_bytes: u64,
	#[serde(serialize_with = "exact::serialize_u64")]
	pub alist_bytes: u64,
	#[serde(serialize_with = "exact::serialize_u64")]
	pub orphan_bytes: u64,
	/// Chains that ran past the hop cap.
	#[serde(serialize_with = "exact::serialize_u64")]
	pub deep_bytes: u64,
	/// The five above, summed - everything that could not be pinned on a
	/// typepath.
	#[serde(serialize_with = "exact::serialize_u64")]
	pub unattributed_bytes: u64,
}

/// The honesty section, structured. Every total in a report is partial, and
/// these keys say how.
#[derive(Debug, Clone, Serialize)]
pub struct Footer {
	#[serde(serialize_with = "exact::serialize_u64")]
	pub table_pointer_bytes: u64,
	/// Follows the run, not the source tree - see
	/// [`crate::report::exclusions`].
	pub exclusions: String,
	/// Where a list can hide such that it reads as an orphan. Follows the run
	/// rather than the source tree - the turf and alist walks are conditional.
	pub orphan_sources: String,
	/// Counted, but with no bytes charged. A guard against the next kind that
	/// ships without a traced base size - nothing reaches this today, since
	/// area and client got theirs on 2026-08-02.
	#[serde(serialize_with = "exact::serialize_u64")]
	pub uncosted_instances: u64,
	/// Whether byte formulas are available on this platform.
	pub bytes_available: bool,
	pub image_base_verified: bool,
	pub turfs_walked: bool,
	pub alists_walked: bool,
	/// Table pointer arrays plus every conditionally-walked storage class -
	/// see [`crate::report::format_storage`] for the text equivalent.
	pub storage: Vec<StorageRow>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub appearance_details: Option<crate::appearances::report::Summary>,
}

/// One row of the `storage` array - see [`Footer::storage`].
#[derive(Debug, Clone, Serialize)]
pub struct StorageRow {
	pub label: &'static str,
	#[serde(serialize_with = "exact::serialize_u64")]
	pub bytes: u64,
	/// Live count backing `bytes` - records, nodes, or frames, whichever the
	/// row is about. `0` for `table_pointer_arrays`, which has no such count.
	#[serde(serialize_with = "exact::serialize_u64")]
	pub count: u64,
	/// Whether the pass that would have filled this row actually ran. `bytes`
	/// and `count` are both `0` either way, so this is what tells "walked and
	/// found nothing" apart from "never walked".
	pub walked: bool,
	/// Only the appearance row splits its total into these three parts.
	#[serde(flatten)]
	pub appearance: Option<AppearanceBreakdown>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AppearanceBreakdown {
	#[serde(serialize_with = "exact::serialize_u64")]
	pub live_bytes: u64,
	#[serde(serialize_with = "exact::serialize_u64")]
	pub unused_bytes: u64,
	#[serde(serialize_with = "exact::serialize_u64")]
	pub id_table_bytes: u64,
}

/// One entry of the base-size legend - see [`crate::legend`].
///
/// `bytes` is a plain number, not one of the exact strings the module note
/// mandates. Every value is a compile-time constant under two thousand, so it
/// is "small structural" by that table's own split, and a legend that made its
/// reader run `text2num()` would be ceremony rather than precision.
#[derive(Debug, Clone, Serialize)]
pub struct BaseSizeRow {
	pub label: &'static str,
	pub bytes: u64,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub note: Option<&'static str>,
}

/// The whole legend. One key so the envelope stays an object rather than
/// flattening an array into it, which `serde` cannot do anyway.
#[derive(Debug, Clone, Serialize)]
pub struct BaseSizesPayload {
	pub sizes: Vec<BaseSizeRow>,
}

/// One typepath's movement between two censuses.
#[derive(Debug, Clone, Serialize)]
pub struct DiffRow {
	pub typepath: String,
	#[serde(serialize_with = "exact::serialize_u64")]
	pub count_before: u64,
	#[serde(serialize_with = "exact::serialize_u64")]
	pub count_after: u64,
	#[serde(serialize_with = "exact::serialize_i64")]
	pub count_change: i64,
	#[serde(serialize_with = "exact::serialize_u64")]
	pub bytes_before: u64,
	#[serde(serialize_with = "exact::serialize_u64")]
	pub bytes_after: u64,
	#[serde(serialize_with = "exact::serialize_i64")]
	pub bytes_change: i64,
}

/// One row of BYOND's `objects` section, as this crate computes it.
#[derive(Debug, Clone, Serialize)]
pub struct CompatRow {
	pub label: &'static str,
	#[serde(serialize_with = "exact::serialize_u64")]
	pub bytes: u64,
	#[serde(serialize_with = "exact::serialize_u64")]
	pub count: u64,
}

// ---------- headers and payloads -------------------------------------------
//
// Every payload is a header flattened next to its row arrays. The header alone
// is what a JSONL dump writes as line 1, so the totals are declared exactly
// once and the two write shapes cannot drift apart on a rename.

/// What the walk knows about the list table without having resolved a single
/// owner.
///
/// Split out of [`ListsHeader`] rather than duplicated, because a census whose
/// owner graph did not fit still knows every one of these and should still
/// report them - see [`CensusWithoutOwnersPayload`]. Two parallel definitions
/// would drift on the first rename, and the drift would be invisible: both
/// payloads would still serialize, just with different key names for the same
/// number.
#[derive(Debug, Clone, Serialize)]
pub struct ListCounts {
	#[serde(serialize_with = "exact::serialize_usize")]
	pub lists_total: usize,
	#[serde(serialize_with = "exact::serialize_u64")]
	pub list_bytes: u64,
	/// Slots that failed the walk's sanity guards and were never read - the
	/// three failure counts in `skipped`, summed. Non-zero is a coverage gap,
	/// not a small world.
	///
	/// Empty lists are **not** in here. They were until the breakdown below
	/// existed, which meant a healthy world reported hundreds of thousands of
	/// them as corruption.
	#[serde(serialize_with = "exact::serialize_usize")]
	pub unwalked_lists: usize,
	pub skipped: SkipCounts,
	/// Every list-typed value the walk found, across every storage class.
	///
	/// A measure of the world's size, **not** of how close the census came to
	/// its edge ceiling. Those stopped being the same number when the census
	/// started dropping every named-root reference after the first one per list
	/// (`census::CensusVisitor::is_duplicate_root`) - a global list held by
	/// eight thousand datums adds eight thousand here and one to what is
	/// stored. The stored count is not exported; `memprofile_get_debug` prints
	/// both.
	///
	/// This is the one number that stays true when the edge list *did*
	/// overflow, which is why it sits here rather than beside the attribution
	/// fields. A world too big to attribute is exactly the world where "how
	/// many list references does it actually have" is the question being
	/// asked.
	#[serde(serialize_with = "exact::serialize_u64")]
	pub list_references: u64,
	/// What every empty list costs: a 24-byte header each, plus any vector
	/// capacity they kept. `skipped.empty` says how many there are; this says
	/// why anyone should care.
	///
	/// Excludes the 4-byte list-table pointer slot each of them also occupies,
	/// exactly as `list_bytes` always has - that lives in
	/// `footer.table_pointer_bytes`.
	#[serde(serialize_with = "exact::serialize_u64")]
	pub empty_bytes: u64,
	/// Of `empty_bytes`, the part that is retained vector capacity rather than
	/// header - what a freshly-made empty list would not have cost.
	#[serde(serialize_with = "exact::serialize_u64")]
	pub empty_capacity_bytes: u64,
	/// Empty lists with a non-zero `allocated`: cleared, rather than born
	/// empty. The half worth going to look at.
	#[serde(serialize_with = "exact::serialize_usize")]
	pub empty_with_capacity: usize,
	/// Elements those lists still have room for.
	#[serde(serialize_with = "exact::serialize_u64")]
	pub empty_capacity_slots: u64,
}

/// The lists section's totals: [`ListCounts`] plus everything that needs the
/// owner graph.
///
/// The four fields added here are the ones a degraded census has to **omit**
/// rather than zero. `orphan_lists: 0` is not "no orphans", it is an owner
/// claim about every list in the world, made by a census that resolved no
/// owners at all.
#[derive(Debug, Clone, Serialize)]
pub struct ListsHeader {
	#[serde(flatten)]
	pub counts: ListCounts,
	/// Lists no named root reaches. A large count is either a real leak or a
	/// storage class the walk misses - see `footer.orphan_sources`.
	#[serde(serialize_with = "exact::serialize_usize")]
	pub orphan_lists: usize,
	/// Distinct `type::var` pairs holding at least one list.
	#[serde(serialize_with = "exact::serialize_usize")]
	pub groups_total: usize,
	/// Empty lists a named `type::var` holds directly, summed over *every*
	/// pair rather than over the capped rows below. `skipped.empty` minus this
	/// is how many are held by no named var - nested in another list, in a
	/// global, or orphaned. Summed here so a truncated page cannot make that
	/// gap look bigger than it is.
	#[serde(serialize_with = "exact::serialize_u64")]
	pub empty_attributed: u64,
	/// Pairs holding at least one empty list - how many rows `empty_groups`
	/// has before its cap. `groups_total` counts every pair, so it would
	/// overstate this badly on a world where most vars hold no empties.
	#[serde(serialize_with = "exact::serialize_usize")]
	pub empty_groups_total: usize,
}

/// Every list, split by what the walk did with it.
///
/// Nested rather than four more sibling keys: `empty` sitting next to
/// `unwalked_lists` is exactly the confusion this replaced.
#[derive(Debug, Clone, Serialize)]
pub struct SkipCounts {
	#[serde(serialize_with = "exact::serialize_usize")]
	pub walked: usize,
	/// `length == 0`. Normal, and usually the bulk of a world.
	#[serde(serialize_with = "exact::serialize_usize")]
	pub empty: usize,
	/// Claims a length but points at no storage.
	#[serde(serialize_with = "exact::serialize_usize")]
	pub no_vector: usize,
	/// Length past 8 million - reading it would run off the allocation.
	#[serde(serialize_with = "exact::serialize_usize")]
	pub length_absurd: usize,
	/// `length > allocated`: caught mid-resize, or corrupt.
	#[serde(serialize_with = "exact::serialize_usize")]
	pub over_capacity: usize,
}

/// The lists section on its own.
#[derive(Debug, Clone, Serialize)]
pub struct ListsPayload {
	#[serde(flatten)]
	pub header: ListsHeader,
	pub lists: Vec<ListRow>,
	pub lists_truncated: bool,
	/// The same lists, rolled up by the var holding them. Computed over the
	/// whole census rather than over `lists` above - rolling up a page that was
	/// already capped at 2,000 rows sorted by size would answer a different
	/// question, and answer it wrongly.
	pub list_groups: Vec<ListGroupRow>,
	pub list_groups_truncated: bool,
	/// The same `type::var` rows, filtered to pairs holding at least one empty
	/// list and ordered by how many - the question `list_groups` structurally
	/// cannot answer, because it sorts by bytes and cuts the tail, and a var
	/// holding two hundred bare 24-byte empties lives in exactly that tail.
	///
	/// A second array rather than a re-ordering: `list_groups` is contracted to
	/// be biggest-first, the text report and two tests depend on that, and one
	/// cap cannot serve two orderings. The filter keeps this array much
	/// smaller, so the overlap between them costs little.
	///
	/// Deliberately absent from the JSONL dump. That runs uncapped, so its
	/// `list_group` lines already carry every pair with all four empty columns,
	/// and a second copy would duplicate megabytes to say nothing new.
	pub empty_groups: Vec<ListGroupRow>,
	pub empty_groups_truncated: bool,
	/// What the rollup could not charge to any row.
	pub unattributed: Unattributed,
}

/// The var histogram's totals.
#[derive(Debug, Clone, Serialize)]
pub struct VarsHeader {
	#[serde(serialize_with = "exact::serialize_u64")]
	pub var_rows_total: u64,
	#[serde(serialize_with = "exact::serialize_u64")]
	pub var_bytes: u64,
	#[serde(serialize_with = "exact::serialize_usize")]
	pub vars_total: usize,
}

/// The var histogram on its own.
#[derive(Debug, Clone, Serialize)]
pub struct VarsPayload {
	#[serde(flatten)]
	pub header: VarsHeader,
	pub vars: Vec<VarRow>,
	pub vars_truncated: bool,
}

/// Everything a census knows except the rows themselves.
#[derive(Debug, Clone, Serialize)]
pub struct CensusHeader {
	#[serde(serialize_with = "exact::serialize_u64")]
	pub total_instances: u64,
	#[serde(serialize_with = "exact::serialize_u64")]
	pub total_self_bytes: u64,
	#[serde(serialize_with = "exact::serialize_usize")]
	pub types_total: usize,
	#[serde(flatten)]
	pub lists: ListsHeader,
	#[serde(flatten)]
	pub vars: VarsHeader,
	pub retained: RetainedReport,
	pub footer: Footer,
}

/// The whole census.
#[derive(Debug, Clone, Serialize)]
pub struct CensusPayload {
	#[serde(flatten)]
	pub header: CensusHeader,
	pub types: Vec<TypeRow>,
	pub types_truncated: bool,
	pub lists: Vec<ListRow>,
	pub lists_truncated: bool,
	pub vars: Vec<VarRow>,
	pub vars_truncated: bool,
}

/// The census minus everything that needs an owner graph.
///
/// # Why this is a type rather than a `CensusPayload` with empty vectors
///
/// Because `lists: []` reads as "this world has no lists" and `orphan_lists: 0`
/// reads as "every list has an owner", and both are false. A census that ran
/// out of room for its edge list still counted the whole heap - it just cannot
/// say who holds anything - so the honest shape is one that carries the counts
/// and **omits** the attributions, rather than one that zeroes them. That is
/// the same call `report::format_without_owners` makes on the text side, and
/// this is its structured twin.
///
/// It goes back as `ok: true`, deliberately. This is a partial answer, not a
/// failure: the typepath breakdown, the var histogram and the storage block are
/// exactly as true here as in a healthy census, and on a world big enough to
/// trip the ceiling they are usually what someone came for. A consumer tells
/// the two apart by [`Self::owners_unavailable`] being present.
#[derive(Debug, Clone, Serialize)]
pub struct CensusWithoutOwnersPayload {
	/// Why the lists and retained sections are not here. Present only in this
	/// shape, so it doubles as the flag that says which shape arrived.
	pub owners_unavailable: String,
	#[serde(serialize_with = "exact::serialize_u64")]
	pub total_instances: u64,
	#[serde(serialize_with = "exact::serialize_u64")]
	pub total_self_bytes: u64,
	#[serde(serialize_with = "exact::serialize_usize")]
	pub types_total: usize,
	#[serde(flatten)]
	pub list_counts: ListCounts,
	#[serde(flatten)]
	pub var_totals: VarsHeader,
	pub footer: Footer,
	pub types: Vec<TypeRow>,
	pub types_truncated: bool,
	pub vars: Vec<VarRow>,
	pub vars_truncated: bool,
}

/// What moved since the previous call.
#[derive(Debug, Clone, Serialize)]
pub struct DiffPayload {
	/// True when there was nothing to compare against - the first call, or the
	/// first after `memprofile_clear()`. Every number below is zero and means
	/// nothing; call again.
	///
	/// Named for the absence rather than the act, because *every* call records
	/// a baseline. A `baseline_recorded: false` on the second call would be
	/// literally untrue.
	pub no_baseline: bool,
	#[serde(serialize_with = "exact::serialize_i64")]
	pub list_count_change: i64,
	#[serde(serialize_with = "exact::serialize_i64")]
	pub list_bytes_change: i64,
	/// Both null when either census could not read the pool or there is no
	/// baseline.
	pub appearance_count_change: Option<String>,
	pub appearance_bytes_change: Option<String>,
	#[serde(serialize_with = "exact::serialize_usize")]
	pub types_total: usize,
	pub types: Vec<DiffRow>,
	pub types_truncated: bool,
}

/// This crate's `objects` arithmetic next to BYOND's own.
#[derive(Debug, Clone, Serialize)]
pub struct CompatPayload {
	pub memprofile: Vec<CompatRow>,
	/// False when BYOND's three report symbols did not resolve - always so off
	/// Windows. A fabricated report would defeat the point of diffing.
	pub byond_available: bool,
	/// BYOND's report verbatim, left as the prose it is. Parsing it into rows
	/// would be a second, fragile contract, and this export exists precisely to
	/// diff *against* that prose.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub byond_raw: Option<String>,
}

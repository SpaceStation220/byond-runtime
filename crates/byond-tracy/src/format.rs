//! Encoding for `.utracy` v3. The spec is `docs/utracy_v3.md` in rtracy3, and
//! rtracy3 reads it independently, so a change here needs a change there.

use crate::{
	clock::Calibration,
	zones::{EndReason, EngineLoc, Event, Loc, Record, ZoneKind},
};
use std::{
	collections::HashMap,
	io::{self, Write},
};

pub const MAGIC: &[u8; 8] = b"utracydm";
pub const VERSION: u32 = 3;
pub const CHUNK_TARGET: usize = 1024 * 1024;
const COMPRESSION_LEVEL: i32 = 3;

const TAG_PROC_CATALOG: u8 = 1;
const TAG_ZONE_BEGIN: u8 = 2;
const TAG_ZONE_END: u8 = 3;
const TAG_FRAME_MARK: u8 = 4;
const TAG_GAP: u8 = 5;
const TAG_END_OF_CAPTURE: u8 = 6;
const TAG_THREAD_CONTEXT: u8 = 7;
const TAG_THREAD_NAME: u8 = 8;
const TAG_MESSAGE: u8 = 9;
const TAG_PLOT_CONFIG: u8 = 10;
const TAG_PLOT_SAMPLE: u8 = 11;
const TAG_SECTION_SETUP: u8 = 12;
const TAG_SECTION_ENTER: u8 = 13;
const TAG_SECTION_LEAVE: u8 = 14;
const TAG_EXTERNAL_NAME: u8 = 15;

const REASON_CUT: u8 = 4;
/// `u32 loc_id, u8 kind, u64 incl, u64 self, u32 zones`.
const TOTALS_ROW_LEN: usize = 25;
pub const NO_LINE: u32 = u32::MAX;

/// BYOND's own thread, which a reader assumes until told otherwise.
pub const GAME_THREAD_ID: u32 = 1;

pub struct CaptureInfo {
	pub byond_version: u32,
	pub byond_build: u32,
	/// `None` when the profiler is not linked into dmeow.
	pub dmeow: Option<DmeowBuild>,
}

#[derive(Clone, Copy)]
pub struct DmeowBuild {
	/// The commit dmeow was built from, as its debug log's `git_commit` gives
	/// it.
	pub commit: &'static str,
	/// Unix seconds.
	pub built_at: u64,
}

pub struct CatalogEntry {
	pub proc_id: u32,
	pub path: Vec<u8>,
	/// Empty when unknown.
	pub file: Vec<u8>,
	pub line: u32,
}

/// How loud a message is. The values are Tracy's own levels, which is what
/// rtracy turns into the color the message log shows.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Severity {
	Trace = 0,
	Debug = 1,
	Info = 2,
	Warning = 3,
	Error = 4,
	Fatal = 5,
}

/// How Tracy labels a plot's y axis. The values are Tracy's own
/// `PlotFormatType`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum PlotFormat {
	Number = 0,
	Memory = 1,
	Percentage = 2,
}

/// Bit 0 draws the plot as steps rather than a line, bit 1 fills under it.
pub const PLOT_STEPS: u8 = 1;
pub const PLOT_FILL: u8 = 2;

#[derive(Clone, Copy)]
pub enum StopReason {
	Stopped,
	Shutdown,
}

pub fn header(info: &CaptureInfo, calibration: &Calibration) -> Vec<u8> {
	let version = env!("CARGO_PKG_VERSION").as_bytes();
	let mut out = Vec::new();
	out.extend_from_slice(MAGIC);
	out.extend_from_slice(&VERSION.to_le_bytes());
	let header_len_at = out.len();
	out.extend_from_slice(&0u32.to_le_bytes());
	out.extend_from_slice(&calibration.ns_per_tsc.to_le_bytes());
	out.extend_from_slice(&calibration.resolution_ns.to_le_bytes());
	out.extend_from_slice(&calibration.epoch_unix_ns.to_le_bytes());
	out.extend_from_slice(&calibration.epoch_tsc.to_le_bytes());
	out.extend_from_slice(&info.byond_version.to_le_bytes());
	out.extend_from_slice(&info.byond_build.to_le_bytes());
	out.push(if cfg!(windows) { 0 } else { 1 });
	out.push(u8::from(info.dmeow.is_some()));
	put_bytes(&mut out, version);
	let (commit, built_at) = info
		.dmeow
		.map_or(("", 0), |dmeow| (dmeow.commit, dmeow.built_at));
	put_bytes(&mut out, commit.as_bytes());
	out.extend_from_slice(&built_at.to_le_bytes());
	// chunk_totals: every chunk carries its table
	out.push(1);
	let header_len = out.len() as u32;
	out[header_len_at..header_len_at + 4].copy_from_slice(&header_len.to_le_bytes());
	out
}

/// Longer than `u16::MAX` bytes gets cut there. No real proc path or file name
/// comes close.
fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
	let len = bytes.len().min(usize::from(u16::MAX));
	out.extend_from_slice(&(len as u16).to_le_bytes());
	out.extend_from_slice(&bytes[..len]);
}

struct OpenZone {
	loc_id: u32,
	kind: u8,
	began: u64,
	/// Inclusive ticks of the zones nested directly inside it so far.
	children: u64,
}

/// One location's row in a chunk's table.
#[derive(Default)]
struct Totals {
	incl: u64,
	self_ticks: u64,
	zones: u32,
}

/// One chunk's worth of records, plus the running timestamp every delta is
/// measured against. It goes back to zero at each chunk, so a chunk still
/// stands alone after a crash cuts the file.
///
/// It also adds up every zone as it closes, so a reader that only wants
/// per-location totals reads the chunk's table instead of replaying it.
pub struct Records {
	pub bytes: Vec<u8>,
	last_ts: u64,
	/// The thread the last ThreadContext named.
	thread: u32,
	/// Per thread, outlives the chunk: a zone can close chunks after it began.
	open: HashMap<u32, Vec<OpenZone>>,
	/// This chunk's table, keyed by `(loc_id, kind)`.
	totals: HashMap<(u32, u8), Totals>,
}

impl Records {
	fn with_capacity(capacity: usize) -> Self {
		Self {
			bytes: Vec::with_capacity(capacity),
			last_ts: 0,
			thread: GAME_THREAD_ID,
			open: HashMap::new(),
			totals: HashMap::new(),
		}
	}

	pub fn is_empty(&self) -> bool {
		self.bytes.is_empty()
	}

	fn zone_closed(&mut self, ts: u64) {
		let Some(stack) = self.open.get_mut(&self.thread) else {
			return;
		};
		let Some(zone) = stack.pop() else {
			return;
		};
		let incl = ts.saturating_sub(zone.began);
		if let Some(parent) = stack.last_mut() {
			parent.children += incl;
		}
		let row = self.totals.entry((zone.loc_id, zone.kind)).or_default();
		row.incl += incl;
		row.self_ticks += incl.saturating_sub(zone.children);
		row.zones += 1;
	}

	fn close_thread(&mut self, ts: u64) {
		while self
			.open
			.get(&self.thread)
			.is_some_and(|stack| !stack.is_empty())
		{
			self.zone_closed(ts);
		}
	}

	/// Sorted so one capture always writes the same bytes.
	fn take_table(&mut self) -> Vec<u8> {
		let mut rows: Vec<_> = self.totals.drain().collect();
		rows.sort_unstable_by_key(|&((loc_id, kind), _)| (kind, loc_id));
		let mut table = Vec::with_capacity(rows.len() * TOTALS_ROW_LEN);
		for ((loc_id, kind), row) in rows {
			table.extend_from_slice(&loc_id.to_le_bytes());
			table.push(kind);
			table.extend_from_slice(&row.incl.to_le_bytes());
			table.extend_from_slice(&row.self_ticks.to_le_bytes());
			table.extend_from_slice(&row.zones.to_le_bytes());
		}
		table
	}

	/// Wrapping, never checked: the writer sorts each drain pass by thread, so
	/// a switch to a compile worker can step backwards in time.
	fn put_ts(&mut self, ts: u64) {
		let delta = ts.wrapping_sub(self.last_ts) as i64;
		self.bytes
			.extend_from_slice(vint64::signed::encode(delta).as_ref());
		self.last_ts = ts;
	}

	pub fn catalog_entry(&mut self, entry: &CatalogEntry) {
		self.bytes.push(TAG_PROC_CATALOG);
		self.bytes.extend_from_slice(&entry.proc_id.to_le_bytes());
		put_bytes(&mut self.bytes, &entry.path);
		put_bytes(&mut self.bytes, &entry.file);
		self.bytes.extend_from_slice(&entry.line.to_le_bytes());
	}

	pub fn event(&mut self, event: &Event) {
		match event.record {
			Record::Begin { loc, kind } => {
				let loc_id = match loc {
					Loc::Proc(id) => id.index(),
					Loc::External(id) => id,
					Loc::Engine(EngineLoc::ServerTick) => 0,
					Loc::Engine(EngineLoc::SendMaps) => 1,
					Loc::Engine(EngineLoc::DmeowCompile) => 2,
					Loc::Engine(EngineLoc::DmeowEmit) => 3,
					Loc::Engine(EngineLoc::DmeowOptimize) => 4,
					Loc::Engine(EngineLoc::DmeowCodegen) => 5,
					Loc::Engine(EngineLoc::SendMapsClient) => 6,
					Loc::Engine(EngineLoc::SendClientAtomDeltas) => 7,
					Loc::Engine(EngineLoc::SendClientMobChanges) => 8,
					Loc::Engine(EngineLoc::SendClientTurfmap) => 9,
					Loc::Engine(EngineLoc::SendClientAnimations) => 10,
					Loc::Engine(EngineLoc::SendMapsThreadDispatch) => 11,
					Loc::Engine(EngineLoc::EraseRef) => 12,
					Loc::Engine(EngineLoc::EraseImageRef) => 13,
					Loc::Engine(EngineLoc::ScanMem) => 14,
					Loc::Engine(EngineLoc::RebalanceStrings) => 15,
					Loc::Engine(EngineLoc::ReplayTick) => 16,
					Loc::Engine(EngineLoc::ReplayAtoms) => 17,
					Loc::Engine(EngineLoc::ReplayTurfs) => 18,
					Loc::Engine(EngineLoc::ReplayVis) => 19,
					Loc::Engine(EngineLoc::ReplayClients) => 20,
					Loc::Engine(EngineLoc::ReplayAnimations) => 21,
					Loc::Engine(EngineLoc::TurfSlotGc) => 22,
					Loc::Engine(EngineLoc::PathfindStepDir) => 23,
					Loc::Engine(EngineLoc::PathfindSetup) => 24,
					Loc::Engine(EngineLoc::PathfindTileCheck) => 25,
					Loc::Engine(EngineLoc::PathfindPixelScan) => 26,
					Loc::Engine(EngineLoc::PathfindFallback) => 27,
					Loc::Engine(EngineLoc::JsonEncode) => 28,
					Loc::Engine(EngineLoc::JsonDecode) => 29,
					Loc::Engine(EngineLoc::MapChangesConsume) => 30,
					Loc::Engine(EngineLoc::MapDeletedImages) => 31,
					Loc::Engine(EngineLoc::MapHudUpdate) => 32,
					Loc::Engine(EngineLoc::MapStatpanel) => 33,
					Loc::Engine(EngineLoc::MapClientPrep) => 34,
					Loc::Engine(EngineLoc::MapWorkerCallbacks) => 35,
					Loc::Engine(EngineLoc::MapUpdateChunks) => 36,
					Loc::Engine(EngineLoc::MapChangedTurfs) => 37,
					Loc::Engine(EngineLoc::MapTurfChunkInfo) => 38,
					Loc::Engine(EngineLoc::MapVisCheck) => 39,
					Loc::Engine(EngineLoc::MapTurfLoop) => 40,
				};
				let kind = match kind {
					ZoneKind::Interpreted => 0,
					ZoneKind::Resumed => 1,
					ZoneKind::Jit => 2,
					ZoneKind::Engine => 3,
					ZoneKind::Compile => 4,
					ZoneKind::External => 5,
				};
				self.bytes.push(TAG_ZONE_BEGIN);
				self.put_ts(event.ts);
				self.bytes.extend_from_slice(&loc_id.to_le_bytes());
				self.bytes.push(kind);
				self.open.entry(self.thread).or_default().push(OpenZone {
					loc_id,
					kind,
					began: event.ts,
					children: 0,
				});
			}
			Record::End { reason } => {
				let reason = match reason {
					EndReason::Normal => 0,
					EndReason::RuntimeError => 1,
					EndReason::Restarted => 2,
					EndReason::Deopted => 3,
				};
				self.zone_end(event.ts, reason);
			}
			Record::FrameMark => {
				self.bytes.push(TAG_FRAME_MARK);
				self.put_ts(event.ts);
			}
			Record::Gap {
				ts_start,
				dropped,
				frames_dropped,
			} => {
				self.bytes.push(TAG_GAP);
				self.put_ts(ts_start);
				self.put_ts(event.ts);
				self.bytes.extend_from_slice(&dropped.to_le_bytes());
				self.bytes.extend_from_slice(&frames_dropped.to_le_bytes());
				// the spec has a reader close this thread's zones at ts_start
				self.close_thread(ts_start);
			}
		}
	}

	fn zone_end(&mut self, ts: u64, reason: u8) {
		self.bytes.push(TAG_ZONE_END);
		self.put_ts(ts);
		self.bytes.push(reason);
		self.zone_closed(ts);
	}

	/// Every record after this one belongs to `thread_id`, until the next one.
	pub fn thread_context(&mut self, thread_id: u32) {
		self.bytes.push(TAG_THREAD_CONTEXT);
		self.bytes.extend_from_slice(&thread_id.to_le_bytes());
		self.thread = thread_id;
	}

	pub fn thread_name(&mut self, thread_id: u32, name: &str) {
		self.bytes.push(TAG_THREAD_NAME);
		self.bytes.extend_from_slice(&thread_id.to_le_bytes());
		put_bytes(&mut self.bytes, name.as_bytes());
	}

	/// Names an external-call zone id before the first zone that uses it. Like
	/// the plot and section setups it carries no timestamp, and the strings are
	/// raw bytes because a DM string is not necessarily UTF-8.
	pub fn external_name(&mut self, id: u32, library: &[u8], function: &[u8]) {
		self.bytes.push(TAG_EXTERNAL_NAME);
		self.bytes.extend_from_slice(&id.to_le_bytes());
		put_bytes(&mut self.bytes, library);
		put_bytes(&mut self.bytes, function);
	}

	/// A log line pinned to the timeline. The text rides inline: the proc
	/// catalog is written up front, and a message arrives mid-capture saying
	/// something nobody knew in advance.
	pub fn message(&mut self, ts: u64, severity: Severity, text: &str) {
		self.bytes.push(TAG_MESSAGE);
		self.put_ts(ts);
		self.bytes.push(severity as u8);
		put_bytes(&mut self.bytes, text.as_bytes());
	}

	/// Carries no timestamp on purpose, so it can be written ahead of the first
	/// sample without disturbing the chunk's running value.
	pub fn plot_config(
		&mut self,
		plot_id: u16,
		format: PlotFormat,
		flags: u8,
		color: u32,
		name: &str,
	) {
		self.bytes.push(TAG_PLOT_CONFIG);
		self.bytes.extend_from_slice(&plot_id.to_le_bytes());
		self.bytes.push(format as u8);
		self.bytes.push(flags);
		self.bytes.extend_from_slice(&color.to_le_bytes());
		put_bytes(&mut self.bytes, name.as_bytes());
	}

	pub fn plot_sample(&mut self, ts: u64, plot_id: u16, value: f64) {
		self.bytes.push(TAG_PLOT_SAMPLE);
		self.put_ts(ts);
		self.bytes.extend_from_slice(&plot_id.to_le_bytes());
		self.bytes.extend_from_slice(&value.to_le_bytes());
	}

	/// Also carries no timestamp, same reason as [`Records::plot_config`].
	pub fn section_setup(&mut self, category: u16, name: &str) {
		self.bytes.push(TAG_SECTION_SETUP);
		self.bytes.extend_from_slice(&category.to_le_bytes());
		put_bytes(&mut self.bytes, name.as_bytes());
	}

	pub fn section_enter(&mut self, ts: u64, section_id: u32, category: u16, text: &str) {
		self.bytes.push(TAG_SECTION_ENTER);
		self.put_ts(ts);
		self.bytes.extend_from_slice(&section_id.to_le_bytes());
		self.bytes.extend_from_slice(&category.to_le_bytes());
		put_bytes(&mut self.bytes, text.as_bytes());
	}

	pub fn section_leave(&mut self, ts: u64, section_id: u32) {
		self.bytes.push(TAG_SECTION_LEAVE);
		self.put_ts(ts);
		self.bytes.extend_from_slice(&section_id.to_le_bytes());
	}

	pub fn cut(&mut self, ts: u64) {
		self.zone_end(ts, REASON_CUT);
	}

	pub fn end_of_capture(&mut self, ts: u64, total_dropped: u64, reason: StopReason) {
		self.bytes.push(TAG_END_OF_CAPTURE);
		self.put_ts(ts);
		self.bytes.extend_from_slice(&total_dropped.to_le_bytes());
		self.bytes.push(match reason {
			StopReason::Stopped => 0,
			StopReason::Shutdown => 1,
		});
		// a reader closes whatever is still open here, on every thread
		let threads: Vec<u32> = self.open.keys().copied().collect();
		let current = self.thread;
		for thread in threads {
			self.thread = thread;
			self.close_thread(ts);
		}
		self.thread = current;
	}
}

/// Records go into `raw`, and [`Chunks::write`] turns them into one chunk. The
/// framing matches dmeow_log's batches (dmeow-log's `src/format.rs`)
/// minus the magic and record count.
pub struct Chunks<W> {
	pub out: W,
	pub raw: Records,
	compressor: zstd::bulk::Compressor<'static>,
}

impl<W: Write> Chunks<W> {
	pub fn new(out: W) -> io::Result<Self> {
		let mut compressor = zstd::bulk::Compressor::new(COMPRESSION_LEVEL)?;
		compressor.include_checksum(true)?;
		compressor.include_contentsize(true)?;
		Ok(Self {
			out,
			raw: Records::with_capacity(CHUNK_TARGET * 2),
			compressor,
		})
	}

	/// Hands the output to `f` and carries on with whatever it returns. Taking
	/// it by value is what lets `f` close a file before moving it.
	pub fn map_out<T>(self, f: impl FnOnce(W) -> io::Result<(W, T)>) -> io::Result<(Self, T)> {
		let (out, extra) = f(self.out)?;
		Ok((Self { out, ..self }, extra))
	}

	pub fn write_if_full(&mut self) -> io::Result<()> {
		if self.raw.bytes.len() < CHUNK_TARGET {
			return Ok(());
		}
		self.write()
	}

	pub fn write(&mut self) -> io::Result<()> {
		if self.raw.bytes.is_empty() {
			return Ok(());
		}
		let compressed = self.compressor.compress(&self.raw.bytes)?;
		let table = self.raw.take_table();
		// a chunk where no zone closed, like the catalog's, has no table frame
		let packed_table = if table.is_empty() {
			Vec::new()
		} else {
			self.compressor.compress(&table)?
		};
		for len in [
			compressed.len(),
			self.raw.bytes.len(),
			packed_table.len(),
			table.len(),
		] {
			self.out.write_all(&(len as u32).to_le_bytes())?;
		}
		self.out.write_all(&compressed)?;
		self.out.write_all(&packed_table)?;
		self.raw.bytes.clear();
		// the next chunk's first timestamp goes in whole, which is what lets a
		// reader start on any chunk
		self.raw.last_ts = 0;
		Ok(())
	}
}

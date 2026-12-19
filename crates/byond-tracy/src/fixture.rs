//! Writes the golden `.utracy` v3 file rtracy's reader is tested against.
//!
//! It drives `format.rs` directly rather than the writer thread, so it is
//! deterministic and can place a Gap exactly where the test wants one. Three
//! chunks, so truncating before the last one is a real truncation.
//!
//! Regenerate into an rtracy3 checkout beside this repo with:
//!
//! ```text
//! BYOND_TRACY_FIXTURE_OUT=../../../rtracy3/tests/fixtures/capture.utracy \
//!   cargo nextest run -p byond-tracy the_fixture
//! ```

use crate::{
	clock::Calibration,
	format::{
		CaptureInfo, CatalogEntry, Chunks, DmeowBuild, NO_LINE, PLOT_FILL, PlotFormat, Severity,
		StopReason,
	},
	zones::{EndReason, EngineLoc, Event, Loc, Record, ZoneKind},
};
use auxtools::ProcId;
use std::{env, fs};

const OUT_VAR: &str = "BYOND_TRACY_FIXTURE_OUT";

fn calibration() -> Calibration {
	Calibration {
		ns_per_tsc: 0.25,
		resolution_ns: 8,
		epoch_unix_ns: 1_770_000_000_000_000_000,
		epoch_tsc: 1_000_000,
	}
}

fn catalog() -> Vec<CatalogEntry> {
	vec![
		CatalogEntry {
			proc_id: 4,
			path: b"/datum/gas_mixture/proc/react".to_vec(),
			file: b"code/gas.dm".to_vec(),
			line: 42,
		},
		CatalogEntry {
			proc_id: 9,
			path: b"/datum/controller/proc/fire".to_vec(),
			file: b"code/fire.dm".to_vec(),
			line: 7,
		},
		// no file marker in its bytecode, so no file and no line
		CatalogEntry {
			proc_id: 12,
			path: b"/global_thing".to_vec(),
			file: Vec::new(),
			line: NO_LINE,
		},
	]
}

/// The worker thread the fixture's compile zones come from.
const WORKER_ID: u32 = 2;
const WORKER_NAME: &str = "dmeow-compile-0";

/// A record as the fixture writes it. The thread ones carry no timestamp, which
/// is the whole reason the first one in the events chunk is a `Name`.
enum Rec {
	Name(u32, &'static str),
	Thread(u32),
	Event(Event),
	Message(u64, Severity, &'static str),
	PlotConfig(u16, PlotFormat, u8, u32, &'static str),
	PlotSample(u64, u16, f64),
	SectionSetup(u16, &'static str),
	SectionEnter(u64, u32, u16, &'static str),
	SectionLeave(u64, u32),
	ExternalName(u32, &'static str, &'static str),
}

fn begin(ts: u64, loc: Loc, kind: ZoneKind) -> Rec {
	Rec::Event(Event {
		ts,
		record: Record::Begin { loc, kind },
	})
}

fn end(ts: u64, reason: EndReason) -> Rec {
	Rec::Event(Event {
		ts,
		record: Record::End { reason },
	})
}

fn mark(ts: u64) -> Rec {
	Rec::Event(Event {
		ts,
		record: Record::FrameMark,
	})
}

fn stage(ts: u64, at: EngineLoc, until: u64) -> [Rec; 2] {
	[
		begin(ts, Loc::Engine(at), ZoneKind::Engine),
		end(until, EndReason::Normal),
	]
}

/// Two ticks, then a Gap that swallows three more, then two ticks after it. The
/// zone open when the ring filled never gets its own end, which is what a
/// reader has to close at the gap's start.
///
/// A compile worker produces a run of its own in the middle, and leaves a zone
/// open that only the end of the capture closes.
fn events() -> Vec<Rec> {
	// `body` closes everything it opens, so the trailing end is the tick's own.
	let tick = |ts, body: Vec<Rec>| {
		let mut out = vec![
			mark(ts),
			begin(ts, Loc::Engine(EngineLoc::ServerTick), ZoneKind::Engine),
		];
		out.extend(body);
		out.push(end(ts + 900, EndReason::Normal));
		out
	};
	// First in the events chunk, and it carries no timestamp, so a reader that
	// takes the first record's time as the trace's zero gets nothing from it.
	// None of these carries a timestamp, and each comes before anything that
	// uses it: a config before its first sample, a category before its first
	// band, a call_ext name before its first zone.
	let mut out = vec![
		Rec::Name(WORKER_ID, WORKER_NAME),
		Rec::PlotConfig(
			0,
			PlotFormat::Percentage,
			PLOT_FILL,
			0x44_aa_88,
			"tick_usage",
		),
		Rec::SectionSetup(0, "dmeow window"),
		Rec::ExternalName(1, "librust_g", "file_write"),
	];
	out.extend(tick(2_000, vec![
		Rec::SectionEnter(2_050, 0, 0, "warmup"),
		Rec::PlotSample(2_060, 0, 31.5),
		begin(2_100, Loc::Proc(ProcId::new(4)), ZoneKind::Interpreted),
		begin(2_200, Loc::Proc(ProcId::new(9)), ZoneKind::Jit),
		begin(2_300, Loc::Proc(ProcId::new(12)), ZoneKind::Resumed),
		end(2_400, EndReason::Normal),
		// the JIT'd body handed its frame back, so the interpreter finishes it
		end(2_500, EndReason::Deopted),
		begin(2_550, Loc::Proc(ProcId::new(9)), ZoneKind::Resumed),
		end(2_600, EndReason::Normal),
		// the shape dmeow's own compile-error messages take
		Rec::Message(2_650, Severity::Error, "dmeow gave up on /global_thing"),
		end(2_700, EndReason::RuntimeError),
		begin(
			2_750,
			Loc::Engine(EngineLoc::DmeowCompile),
			ZoneKind::Engine,
		),
		end(2_800, EndReason::Normal),
	]));
	// this tick never gets its own end: the ring filled while it was open, so
	// a reader has to close it at the gap's start or it stays open forever
	out.push(mark(3_000));
	out.push(begin(
		3_000,
		Loc::Engine(EngineLoc::ServerTick),
		ZoneKind::Engine,
	));
	out.push(begin(
		3_100,
		Loc::Engine(EngineLoc::SendMaps),
		ZoneKind::Engine,
	));
	out.push(end(3_200, EndReason::Normal));
	// open inside the tick when the ring filled, so the gap closes two zones
	// and the inner one's time has to come off the tick's self time. Short, so
	// rtracy's budget test keeps the ranking its comment walks through.
	out.push(begin(
		3_950,
		Loc::Proc(ProcId::new(9)),
		ZoneKind::Interpreted,
	));
	out.push(Rec::Event(Event {
		ts: 8_000,
		record: Record::Gap {
			ts_start: 4_000,
			dropped: 11,
			frames_dropped: 3,
		},
	}));
	out.extend(tick(8_000, vec![
		begin(8_100, Loc::Proc(ProcId::new(4)), ZoneKind::Interpreted),
		begin(8_120, Loc::External(1), ZoneKind::External),
		end(8_140, EndReason::Normal),
		end(8_200, EndReason::Normal),
		// A sleeping proc waking up: a resumed zone with nothing but the tick's
		// engine zone open above it. BYOND restarts the outermost caller it
		// parked, which replays its callee before running anything itself, so
		// the proc that slept is the last of the back-to-back resumed begins.
		begin(8_210, Loc::Proc(ProcId::new(9)), ZoneKind::Resumed),
		begin(8_220, Loc::Proc(ProcId::new(12)), ZoneKind::Resumed),
		end(8_230, EndReason::Normal),
		begin(8_240, Loc::Proc(ProcId::new(4)), ZoneKind::Resumed),
		end(8_250, EndReason::Normal),
		end(8_260, EndReason::Normal),
	]));
	// One build the worker finished, then one it is still inside when the
	// capture stops. Nothing cuts the second: the end of the capture is what
	// closes it.
	out.push(Rec::Thread(WORKER_ID));
	out.push(begin(8_300, Loc::Proc(ProcId::new(9)), ZoneKind::Compile));
	out.extend(stage(8_310, EngineLoc::DmeowEmit, 8_400));
	out.extend(stage(8_400, EngineLoc::DmeowOptimize, 8_500));
	out.extend(stage(8_500, EngineLoc::DmeowCodegen, 8_550));
	out.push(end(8_600, EndReason::Normal));
	// between builds, so it lands under the worker's thread rather than the
	// game thread's
	out.push(Rec::Message(
		8_650,
		Severity::Warning,
		"demoted /datum/controller/proc/fire after 3 deopts",
	));
	out.push(begin(8_700, Loc::Proc(ProcId::new(4)), ZoneKind::Compile));
	out.push(Rec::Thread(crate::format::GAME_THREAD_ID));
	// The warmup band ends and the measure band starts; nothing ever leaves the
	// measure band, so the reader is what has to close it.
	out.extend(tick(9_000, vec![
		Rec::SectionLeave(9_050, 0),
		Rec::SectionEnter(9_060, 1, 0, "measure"),
		Rec::PlotSample(9_070, 0, 82.25),
	]));
	// the stop lands inside this one, so the writer cuts it
	out.push(begin(
		9_950,
		Loc::Proc(ProcId::new(12)),
		ZoneKind::Interpreted,
	));
	out
}

pub(crate) fn build() -> Vec<u8> {
	let info = CaptureInfo {
		byond_version: 516,
		byond_build: 1687,
		dmeow: Some(DmeowBuild {
			commit: "95a07d2091a8+dirty",
			built_at: 1_792_681_080,
		}),
	};
	let mut chunks = Chunks::new(crate::format::header(&info, &calibration())).unwrap();
	for entry in catalog() {
		chunks.raw.catalog_entry(&entry);
	}
	// one chunk for the catalog and one for the events, so a truncation test
	// has a whole chunk to keep
	chunks.write().unwrap();
	for record in events() {
		match record {
			Rec::Name(id, name) => chunks.raw.thread_name(id, name),
			Rec::Thread(id) => chunks.raw.thread_context(id),
			Rec::Event(event) => chunks.raw.event(&event),
			Rec::Message(ts, severity, text) => chunks.raw.message(ts, severity, text),
			Rec::PlotConfig(id, format, flags, color, name) => {
				chunks.raw.plot_config(id, format, flags, color, name);
			}
			Rec::PlotSample(ts, id, value) => chunks.raw.plot_sample(ts, id, value),
			Rec::SectionSetup(category, name) => chunks.raw.section_setup(category, name),
			Rec::SectionEnter(ts, id, category, text) => {
				chunks.raw.section_enter(ts, id, category, text);
			}
			Rec::SectionLeave(ts, id) => chunks.raw.section_leave(ts, id),
			Rec::ExternalName(id, library, function) => {
				chunks
					.raw
					.external_name(id, library.as_bytes(), function.as_bytes());
			}
		}
	}
	chunks.write().unwrap();
	chunks.raw.cut(10_000);
	chunks.raw.end_of_capture(10_000, 11, StopReason::Stopped);
	chunks.write().unwrap();
	chunks.out
}

#[test]
fn the_fixture_builds_and_lands_where_asked() {
	let bytes = build();
	if let Some(path) = env::var_os(OUT_VAR) {
		fs::write(&path, &bytes).unwrap();
		println!("wrote {} bytes to {}", bytes.len(), path.to_string_lossy());
	}
	// the reader on the other side is rtracy's; all this checks is that the
	// generator produced the three chunks it claims to
	let header_len = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
	let mut at = header_len;
	let mut chunks = 0;
	let len_at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
	while at < bytes.len() {
		// the records' frame, then the totals table's
		at += 16 + len_at(at) + len_at(at + 8);
		chunks += 1;
	}
	assert_eq!(at, bytes.len());
	assert_eq!(chunks, 3);
}

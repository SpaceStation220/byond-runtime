//! Drives the recorder and writer without BYOND, then reads the bytes back with
//! a parser written from rtracy3's `docs/utracy_v3.md` alone. Nothing here
//! calls `format.rs`, so a writer bug cannot hide behind a matching reader bug.

use crate::{
	format::{CaptureInfo, CatalogEntry, DmeowBuild, Severity, StopReason},
	split::{SplitFile, part_path},
	writer::Writer,
	zones::{EndReason, EngineLoc, Event, Loc, Record, RecordingState, State, ZoneKind},
};
use auxtools::ProcId;
use rtrb::RingBuffer;
use std::{
	collections::HashMap,
	io::{self, Write},
	sync::{Arc, Mutex},
	thread,
	time::{Duration, Instant},
};

#[derive(Debug, PartialEq)]
enum Parsed {
	Catalog {
		proc_id: u32,
		path: String,
		file: String,
		line: u32,
	},
	Begin {
		loc_id: u32,
		kind: u8,
	},
	End {
		reason: u8,
	},
	FrameMark,
	Gap {
		dropped: u64,
		frames_dropped: u64,
	},
	EndOfCapture {
		total_dropped: u64,
		reason: u8,
	},
	ThreadContext {
		thread_id: u32,
	},
	ThreadName {
		thread_id: u32,
		name: String,
	},
	Message {
		severity: u8,
		text: String,
	},
	PlotConfig {
		plot_id: u16,
		format: u8,
		flags: u8,
		color: u32,
		name: String,
	},
	PlotSample {
		plot_id: u16,
		value: f64,
	},
	SectionSetup {
		category: u16,
		name: String,
	},
	SectionEnter {
		section_id: u32,
		category: u16,
		text: String,
	},
	SectionLeave {
		section_id: u32,
	},
	ExternalName {
		id: u32,
		library: String,
		function: String,
	},
}

struct File {
	version: u32,
	ns_per_tsc: f64,
	/// Absolute, in raw clock ticks. Kept out of `Parsed` so the other tests'
	/// record lists stay free of timestamps.
	frame_mark_ts: Vec<u64>,
	platform: u8,
	dmeow_linked: u8,
	profiler_version: String,
	dmeow_commit: String,
	dmeow_built_at: u64,
	records: Vec<Parsed>,
	chunks: usize,
	truncated: bool,
	/// Every chunk's table added together, by `(loc_id, kind)`.
	tables: HashMap<(u32, u8), Totals>,
	/// The same totals worked out here from the zone records, by the spec's
	/// rule.
	from_records: HashMap<(u32, u8), Totals>,
}

#[derive(Debug, Default, PartialEq)]
struct Totals {
	incl: u64,
	self_ticks: u64,
	zones: u32,
}

/// Open zones per thread, as `(loc_id, kind, began, children)`.
#[derive(Default)]
struct Stacks {
	thread: u32,
	open: HashMap<u32, Vec<(u32, u8, u64, u64)>>,
}

impl Stacks {
	fn close(&mut self, ts: u64, totals: &mut HashMap<(u32, u8), Totals>) {
		let stack = self.open.entry(self.thread).or_default();
		let (loc_id, kind, began, children) = stack.pop().expect("an end with no begin");
		let incl = ts.saturating_sub(began);
		if let Some(parent) = stack.last_mut() {
			parent.3 += incl;
		}
		let row = totals.entry((loc_id, kind)).or_default();
		row.incl += incl;
		row.self_ticks += incl.saturating_sub(children);
		row.zones += 1;
	}

	fn close_thread(&mut self, ts: u64, totals: &mut HashMap<(u32, u8), Totals>) {
		while self
			.open
			.get(&self.thread)
			.is_some_and(|open| !open.is_empty())
		{
			self.close(ts, totals);
		}
	}
}

struct Cursor<'a> {
	rest: &'a [u8],
	/// What the next timestamp delta is measured against. Zero at the start of
	/// every chunk, so each chunk reads on its own.
	last_ts: u64,
}

impl<'a> Cursor<'a> {
	fn new(bytes: &'a [u8]) -> Self {
		Self {
			rest: bytes,
			last_ts: 0,
		}
	}

	fn take(&mut self, n: usize) -> &[u8] {
		let (head, tail) = self.rest.split_at(n);
		self.rest = tail;
		head
	}

	/// A zigzag varint delta against the last timestamp read.
	fn ts(&mut self) -> u64 {
		let delta = vint64::signed::decode(&mut self.rest).unwrap();
		self.last_ts = self.last_ts.wrapping_add(delta as u64);
		self.last_ts
	}

	fn u8(&mut self) -> u8 {
		self.take(1)[0]
	}

	fn u16(&mut self) -> u16 {
		u16::from_le_bytes(self.take(2).try_into().unwrap())
	}

	fn u32(&mut self) -> u32 {
		u32::from_le_bytes(self.take(4).try_into().unwrap())
	}

	fn u64(&mut self) -> u64 {
		u64::from_le_bytes(self.take(8).try_into().unwrap())
	}

	fn string(&mut self) -> String {
		let len = self.u16() as usize;
		String::from_utf8(self.take(len).to_vec()).unwrap()
	}
}

fn parse(bytes: &[u8]) -> File {
	let mut header = Cursor::new(bytes);
	assert_eq!(header.take(8), b"utracydm");
	let version = header.u32();
	let header_len = header.u32() as usize;
	let ns_per_tsc = f64::from_le_bytes(header.take(8).try_into().unwrap());
	assert!(ns_per_tsc > 0.0);
	assert!(header.u64() >= 1, "resolution_ns");
	header.take(8 + 8 + 4 + 4);
	let platform = header.u8();
	let dmeow_linked = header.u8();
	let profiler_version = header.string();
	let dmeow_commit = header.string();
	let dmeow_built_at = header.u64();
	assert_eq!(header.u8(), 1, "chunk_totals");
	assert_eq!(bytes.len() - header.rest.len(), header_len);

	let mut body = Cursor::new(&bytes[header_len..]);
	let mut records = Vec::new();
	let mut frame_mark_ts = Vec::new();
	let mut chunks = 0;
	let mut truncated = false;
	let mut tables = HashMap::new();
	let mut from_records = HashMap::new();
	let mut stacks = Stacks {
		thread: 1,
		..Stacks::default()
	};
	while !body.rest.is_empty() {
		if body.rest.len() < 16 {
			truncated = true;
			break;
		}
		let compressed_len = body.u32() as usize;
		let raw_len = body.u32() as usize;
		let table_len = body.u32() as usize;
		let table_raw_len = body.u32() as usize;
		if body.rest.len() < compressed_len + table_len {
			truncated = true;
			break;
		}
		let raw = zstd::bulk::decompress(body.take(compressed_len), raw_len).unwrap();
		assert_eq!(raw.len(), raw_len);
		if table_len > 0 {
			let table = zstd::bulk::decompress(body.take(table_len), table_raw_len).unwrap();
			assert_eq!(table.len(), table_raw_len);
			let mut table = Cursor::new(&table);
			while !table.rest.is_empty() {
				let row: &mut Totals = tables.entry((table.u32(), table.u8())).or_default();
				row.incl += table.u64();
				row.self_ticks += table.u64();
				row.zones += table.u32();
			}
		}
		// a fresh cursor per chunk, so its running timestamp starts at zero
		let mut raw = Cursor::new(&raw);
		while !raw.rest.is_empty() {
			records.push(match raw.u8() {
				1 => Parsed::Catalog {
					proc_id: raw.u32(),
					path: raw.string(),
					file: raw.string(),
					line: raw.u32(),
				},
				2 => {
					let ts = raw.ts();
					let (loc_id, kind) = (raw.u32(), raw.u8());
					stacks
						.open
						.entry(stacks.thread)
						.or_default()
						.push((loc_id, kind, ts, 0));
					Parsed::Begin { loc_id, kind }
				}
				3 => {
					let ts = raw.ts();
					stacks.close(ts, &mut from_records);
					Parsed::End { reason: raw.u8() }
				}
				4 => {
					frame_mark_ts.push(raw.ts());
					Parsed::FrameMark
				}
				5 => {
					let ts_start = raw.ts();
					let ts_end = raw.ts();
					assert!(ts_start <= ts_end);
					stacks.close_thread(ts_start, &mut from_records);
					Parsed::Gap {
						dropped: raw.u64(),
						frames_dropped: raw.u64(),
					}
				}
				6 => {
					let ts = raw.ts();
					let threads: Vec<u32> = stacks.open.keys().copied().collect();
					for thread in threads {
						stacks.thread = thread;
						stacks.close_thread(ts, &mut from_records);
					}
					Parsed::EndOfCapture {
						total_dropped: raw.u64(),
						reason: raw.u8(),
					}
				}
				7 => {
					stacks.thread = raw.u32();
					Parsed::ThreadContext {
						thread_id: stacks.thread,
					}
				}
				8 => Parsed::ThreadName {
					thread_id: raw.u32(),
					name: raw.string(),
				},
				9 => {
					raw.ts();
					Parsed::Message {
						severity: raw.u8(),
						text: raw.string(),
					}
				}
				10 => Parsed::PlotConfig {
					plot_id: raw.u16(),
					format: raw.u8(),
					flags: raw.u8(),
					color: raw.u32(),
					name: raw.string(),
				},
				11 => {
					raw.ts();
					Parsed::PlotSample {
						plot_id: raw.u16(),
						value: f64::from_le_bytes(raw.take(8).try_into().unwrap()),
					}
				}
				12 => Parsed::SectionSetup {
					category: raw.u16(),
					name: raw.string(),
				},
				13 => {
					raw.ts();
					Parsed::SectionEnter {
						section_id: raw.u32(),
						category: raw.u16(),
						text: raw.string(),
					}
				}
				14 => {
					raw.ts();
					Parsed::SectionLeave {
						section_id: raw.u32(),
					}
				}
				15 => Parsed::ExternalName {
					id: raw.u32(),
					library: raw.string(),
					function: raw.string(),
				},
				tag => panic!("unknown tag {tag}"),
			});
		}
		chunks += 1;
	}
	File {
		version,
		ns_per_tsc,
		frame_mark_ts,
		platform,
		dmeow_linked,
		profiler_version,
		dmeow_commit,
		dmeow_built_at,
		records,
		chunks,
		truncated,
		tables,
		from_records,
	}
}

#[derive(Clone, Default)]
struct SharedBuf(Arc<Mutex<Vec<u8>>>);

impl Write for SharedBuf {
	fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
		self.0.lock().unwrap().extend_from_slice(buf);
		Ok(buf.len())
	}

	fn flush(&mut self) -> io::Result<()> {
		Ok(())
	}
}

fn info() -> CaptureInfo {
	CaptureInfo {
		byond_version: 516,
		byond_build: 1687,
		dmeow: Some(DmeowBuild {
			commit: "0123456789ab+dirty",
			built_at: 1_792_681_080,
		}),
	}
}

fn entry(proc_id: u32) -> CatalogEntry {
	CatalogEntry {
		proc_id,
		path: format!("/datum/thing_number_{proc_id}/proc/act").into_bytes(),
		file: b"code/thing.dm".to_vec(),
		line: proc_id + 10,
	}
}

fn proc_zone(state: &State, id: u32, kind: ZoneKind) -> u64 {
	state.begin(Loc::Proc(ProcId::new(id)), kind)
}

#[test]
fn a_capture_reads_back_with_catalog_zones_and_cut_ends() {
	let buf = SharedBuf::default();
	let (producer, consumer) = RingBuffer::new(1024);
	let catalog = vec![entry(0), CatalogEntry {
		proc_id: 1,
		path: b"/global_one".to_vec(),
		file: Vec::new(),
		line: u32::MAX,
	}];
	let writer = Writer::spawn(buf.clone(), consumer, info(), catalog).unwrap();
	let state = State::new();
	state.start(producer);
	assert!(matches!(state.recording_state(), RecordingState::Armed));
	state.tick_enter();
	assert!(matches!(state.recording_state(), RecordingState::Recording));

	let outer = proc_zone(&state, 7, ZoneKind::Interpreted);
	let maps = state.begin(Loc::Engine(EngineLoc::SendMaps), ZoneKind::Engine);
	state.end(maps, EndReason::Normal);
	let jit = proc_zone(&state, 9, ZoneKind::Jit);
	let resumed = proc_zone(&state, 3, ZoneKind::Resumed);
	state.end(resumed, EndReason::Deopted);
	writer.flush().unwrap();
	let summary = state.stop().unwrap();
	assert_eq!(summary.open_zones, 2);
	writer.finish(summary, StopReason::Stopped).unwrap();
	// both would be written after a stop if the generation check broke
	state.end(jit, EndReason::Normal);
	state.end(outer, EndReason::RuntimeError);

	let file = parse(&buf.0.lock().unwrap());
	assert_eq!(file.version, 3);
	assert_eq!(file.platform, u8::from(!cfg!(windows)));
	assert_eq!(file.dmeow_linked, 1);
	assert_eq!(file.profiler_version, env!("CARGO_PKG_VERSION"));
	assert_eq!(file.dmeow_commit, "0123456789ab+dirty");
	assert_eq!(file.dmeow_built_at, 1_792_681_080);
	assert!(!file.truncated);
	assert_eq!(file.records, vec![
		Parsed::Catalog {
			proc_id: 0,
			path: "/datum/thing_number_0/proc/act".to_owned(),
			file: "code/thing.dm".to_owned(),
			line: 10,
		},
		Parsed::Catalog {
			proc_id: 1,
			path: "/global_one".to_owned(),
			file: String::new(),
			line: u32::MAX,
		},
		Parsed::FrameMark,
		Parsed::Begin { loc_id: 7, kind: 0 },
		Parsed::Begin { loc_id: 1, kind: 3 },
		Parsed::End { reason: 0 },
		Parsed::Begin { loc_id: 9, kind: 2 },
		Parsed::Begin { loc_id: 3, kind: 1 },
		Parsed::End { reason: 3 },
		Parsed::End { reason: 4 },
		Parsed::End { reason: 4 },
		Parsed::EndOfCapture {
			total_dropped: 0,
			reason: 0,
		},
	]);
}

/// The fixture has every way a zone can close: its own end, a cut, a gap with
/// a zone nested under another, and the end of the capture on a worker. Two of
/// those land a chunk after their begin.
#[test]
fn the_chunk_tables_match_the_zone_records() {
	let file = parse(&crate::fixture::build());
	assert!(!file.tables.is_empty());
	// the gap-closed tick has a child, so a parent's self time is really tested
	assert!(
		file.tables
			.values()
			.any(|row| row.self_ticks < row.incl && row.zones > 0)
	);
	assert_eq!(file.tables, file.from_records);
}

/// The file is closed and moved between two chunks, so the old output plus the
/// new one has to read as one capture with nothing lost at the join.
#[test]
fn a_relocated_capture_continues_in_the_new_output() {
	let before = SharedBuf::default();
	let after = SharedBuf::default();
	let (producer, consumer) = RingBuffer::new(1024);
	let writer = Writer::spawn(before.clone(), consumer, info(), vec![entry(0)]).unwrap();
	let state = State::new();
	state.start(producer);
	state.tick_enter();
	let zone = proc_zone(&state, 7, ZoneKind::Interpreted);

	let next = after.clone();
	assert_eq!(writer.relocate(move |_| Ok((next, Ok(None)))), Ok(None));
	let written = before.0.lock().unwrap().len();
	state.end(zone, EndReason::Normal);
	writer
		.finish(state.stop().unwrap(), StopReason::Stopped)
		.unwrap();
	assert_eq!(before.0.lock().unwrap().len(), written);

	let mut bytes = before.0.lock().unwrap().clone();
	bytes.extend_from_slice(&after.0.lock().unwrap());
	assert_eq!(parse(&bytes).records, vec![
		Parsed::Catalog {
			proc_id: 0,
			path: "/datum/thing_number_0/proc/act".to_owned(),
			file: "code/thing.dm".to_owned(),
			line: 10,
		},
		Parsed::FrameMark,
		Parsed::Begin { loc_id: 7, kind: 0 },
		Parsed::End { reason: 0 },
		Parsed::EndOfCapture {
			total_dropped: 0,
			reason: 0,
		},
	]);
}

/// The limit is smaller than the header, so every part boundary lands inside
/// something the writer wrote in one piece.
#[test]
fn a_capture_written_in_parts_reads_back_once_the_parts_are_joined() {
	let dir = std::env::temp_dir().join(format!("byond_tracy_parts_{}", std::process::id()));
	let _ = std::fs::remove_dir_all(&dir);
	std::fs::create_dir_all(&dir).unwrap();
	let base = dir.join("a.utracy");
	let (producer, consumer) = RingBuffer::new(1024);
	let out = SplitFile::create(&base, 64).unwrap();
	let writer = Writer::spawn(out, consumer, info(), vec![entry(0)]).unwrap();
	let state = State::new();
	state.start(producer);
	state.tick_enter();
	let zone = proc_zone(&state, 7, ZoneKind::Interpreted);
	state.end(zone, EndReason::Normal);
	writer
		.finish(state.stop().unwrap(), StopReason::Stopped)
		.unwrap();

	let mut joined = Vec::new();
	let mut parts = 0;
	while let Ok(bytes) = std::fs::read(part_path(&base, parts + 1)) {
		assert!(bytes.len() <= 64);
		joined.extend_from_slice(&bytes);
		parts += 1;
	}
	assert!(parts > 2, "the capture should not fit in two parts");
	assert_eq!(parse(&joined).records, vec![
		Parsed::Catalog {
			proc_id: 0,
			path: "/datum/thing_number_0/proc/act".to_owned(),
			file: "code/thing.dm".to_owned(),
			line: 10,
		},
		Parsed::FrameMark,
		Parsed::Begin { loc_id: 7, kind: 0 },
		Parsed::End { reason: 0 },
		Parsed::EndOfCapture {
			total_dropped: 0,
			reason: 0,
		},
	]);
	let _ = std::fs::remove_dir_all(dir);
}

/// A move to a bad path is the caller's mistake, not the capture's, so the
/// capture has to keep writing to the output it already had.
#[test]
fn a_failed_relocation_leaves_the_capture_recording() {
	let buf = SharedBuf::default();
	let (producer, consumer) = RingBuffer::new(1024);
	let writer = Writer::spawn(buf.clone(), consumer, info(), Vec::new()).unwrap();
	let state = State::new();
	state.start(producer);
	state.tick_enter();
	let zone = proc_zone(&state, 7, ZoneKind::Interpreted);

	let same = buf.clone();
	let refused = writer.relocate(move |_| Ok((same, Err("no such drive".to_owned()))));
	assert_eq!(refused, Err("no such drive".to_owned()));
	state.end(zone, EndReason::Normal);
	writer
		.finish(state.stop().unwrap(), StopReason::Stopped)
		.unwrap();

	assert_eq!(parse(&buf.0.lock().unwrap()).records, vec![
		Parsed::FrameMark,
		Parsed::Begin { loc_id: 7, kind: 0 },
		Parsed::End { reason: 0 },
		Parsed::EndOfCapture {
			total_dropped: 0,
			reason: 0,
		},
	]);
}

/// What breaks when the OS clock is picked is the header's multiplier
/// disagreeing with the clock that stamped the events. The gap between two
/// frame marks is bracketed by `Instant` reads, so sleep jitter cannot fail it
/// but a wrong unit does.
#[test]
fn os_clock_timestamps_convert_to_real_elapsed_time() {
	crate::clock::use_for_test(crate::clock::Source::Os);
	let buf = SharedBuf::default();
	let (producer, consumer) = RingBuffer::new(1024);
	let writer = Writer::spawn(buf.clone(), consumer, info(), Vec::new()).unwrap();
	let state = State::new();
	state.start(producer);
	let outer_start = Instant::now();
	state.tick_enter();
	let inner_start = Instant::now();
	thread::sleep(Duration::from_millis(20));
	let inner_end = Instant::now();
	state.tick_enter();
	let outer_end = Instant::now();
	writer
		.finish(state.stop().unwrap(), StopReason::Stopped)
		.unwrap();

	let file = parse(&buf.0.lock().unwrap());
	let [first, second] = file.frame_mark_ts[..] else {
		panic!("{:?}", file.frame_mark_ts);
	};
	let converted =
		Duration::from_nanos((second.wrapping_sub(first) as f64 * file.ns_per_tsc) as u64);
	let inner = inner_end - inner_start;
	let outer = outer_end - outer_start;
	assert!(
		inner <= converted && converted <= outer,
		"{converted:?} is outside {inner:?}..={outer:?}"
	);
}

/// The trap here is the writer's own bookkeeping: it has to say whose records
/// follow, and it has to switch back before the cut ends and the summary, which
/// are the game thread's.
#[test]
fn a_worker_threads_zones_land_under_its_own_thread() {
	let buf = SharedBuf::default();
	let (producer, consumer) = RingBuffer::new(1024);
	let writer = Writer::spawn(buf.clone(), consumer, info(), vec![entry(4)]).unwrap();
	let state = State::new();
	state.start(producer);
	state.tick_enter();

	// a worker joins the capture already recording, and only between builds
	thread::spawn(|| {
		crate::workers::register_thread("dmeow-compile-0");
		{
			let _build = crate::workers::ProcCompileZone::open(ProcId::new(4));
			let _stage = crate::workers::StageZone::open(crate::workers::Stage::Codegen);
		}
		// still inside this one when the capture stops
		let _building =
			std::mem::ManuallyDrop::new(crate::workers::ProcCompileZone::open(ProcId::new(4)));
	})
	.join()
	.unwrap();

	// never ended, so the writer cuts it
	proc_zone(&state, 4, ZoneKind::Interpreted);
	writer.flush().unwrap();
	let summary = state.stop().unwrap();
	assert_eq!(summary.open_zones, 1);
	writer.finish(summary, StopReason::Stopped).unwrap();

	let file = parse(&buf.0.lock().unwrap());
	assert_eq!(file.records, vec![
		Parsed::Catalog {
			proc_id: 4,
			path: "/datum/thing_number_4/proc/act".to_owned(),
			file: "code/thing.dm".to_owned(),
			line: 14,
		},
		Parsed::FrameMark,
		Parsed::Begin { loc_id: 4, kind: 0 },
		Parsed::ThreadName {
			thread_id: 2,
			name: "dmeow-compile-0".to_owned(),
		},
		Parsed::ThreadContext { thread_id: 2 },
		Parsed::Begin { loc_id: 4, kind: 4 },
		Parsed::Begin { loc_id: 5, kind: 3 },
		Parsed::End { reason: 0 },
		Parsed::End { reason: 0 },
		Parsed::Begin { loc_id: 4, kind: 4 },
		Parsed::ThreadContext { thread_id: 1 },
		Parsed::End { reason: 4 },
		Parsed::EndOfCapture {
			total_dropped: 0,
			reason: 0,
		},
	]);
}

#[test]
fn a_truncated_file_keeps_every_whole_chunk() {
	let buf = SharedBuf::default();
	let (producer, consumer) = RingBuffer::new(16);
	// About 50 bytes a record, so several 1 MiB chunks.
	let catalog = (0..40_000).map(entry).collect();
	let writer = Writer::spawn(buf.clone(), consumer, info(), catalog).unwrap();
	let state = State::new();
	state.start(producer);
	writer
		.finish(state.stop().unwrap(), StopReason::Shutdown)
		.unwrap();

	let bytes = buf.0.lock().unwrap().clone();
	let whole = parse(&bytes);
	assert!(whole.chunks >= 3, "only {} chunks", whole.chunks);
	assert_eq!(whole.records.len(), 40_001);
	assert_eq!(
		whole.records.last(),
		Some(&Parsed::EndOfCapture {
			total_dropped: 0,
			reason: 1,
		})
	);

	// Find where the last chunk, the one holding EndOfCapture, starts by
	// walking the chunk lengths.
	let header_len = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
	let mut last_start = header_len;
	let mut at = header_len;
	let len_at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
	while at < bytes.len() {
		last_start = at;
		// the records' frame, then the totals table's
		at += 16 + len_at(at) + len_at(at + 8);
	}
	let before_last = parse(&bytes[..last_start]);

	for cut in [last_start + 3, last_start + 16 + 10, bytes.len() - 1] {
		let truncated = parse(&bytes[..cut]);
		assert!(truncated.truncated);
		assert_eq!(truncated.chunks, whole.chunks - 1);
		assert_eq!(truncated.records, before_last.records);
		assert!(!truncated.records.contains(&Parsed::EndOfCapture {
			total_dropped: 0,
			reason: 1,
		}));
	}
}

#[test]
fn an_overflow_across_ticks_leaves_one_gap_and_no_orphan_ends() {
	let (producer, mut consumer) = RingBuffer::new(4);
	let state = State::new();
	state.start(producer);
	let mut events: Vec<Event> = Vec::new();
	let mut drain = |consumer: &mut rtrb::Consumer<Event>| {
		events.extend(std::iter::from_fn(|| consumer.pop().ok()));
	};
	let mut ticks = 0;
	let mut tick = || {
		ticks += 1;
		state.tick_enter();
	};

	tick();
	let a = proc_zone(&state, 1, ZoneKind::Interpreted);
	let b = proc_zone(&state, 2, ZoneKind::Interpreted);
	state.end(b, EndReason::Normal);
	// full: this end is the first thing dropped
	state.end(a, EndReason::Normal);
	tick();
	let c = proc_zone(&state, 3, ZoneKind::Interpreted);
	state.end(c, EndReason::Normal);
	tick();
	// the writer catches up, but a zone is open, so recording must not resume
	drain(&mut consumer);
	let d = proc_zone(&state, 4, ZoneKind::Interpreted);
	tick();
	state.end(d, EndReason::Normal);
	tick();
	let e = proc_zone(&state, 5, ZoneKind::Interpreted);
	state.end(e, EndReason::Normal);
	let summary = state.stop().unwrap();
	drain(&mut consumer);

	let gaps: Vec<(u64, u64)> = events
		.iter()
		.filter_map(|event| match event.record {
			Record::Gap {
				dropped,
				frames_dropped,
				..
			} => Some((dropped, frames_dropped)),
			_ => None,
		})
		.collect();
	// end a, begin/end c, begin/end d; the ticks after the drop, the tick
	// after c, and the tick while d was open
	assert_eq!(gaps, vec![(5, 3)]);
	let frames = events
		.iter()
		.filter(|event| matches!(event.record, Record::FrameMark))
		.count() as u64;
	assert_eq!(frames + gaps[0].1, ticks);
	assert_eq!(summary.total_dropped, 5);
	assert!(summary.drops.is_none());

	let mut open = 0;
	for event in &events {
		match event.record {
			Record::Begin { .. } => open += 1,
			Record::End { .. } => {
				assert!(open > 0, "an end with no begin");
				open -= 1;
			}
			Record::Gap { .. } => open = 0,
			Record::FrameMark => {}
		}
	}
	assert_eq!(open, 0);
}

struct FailAfterHeader {
	writes: u32,
}

impl Write for FailAfterHeader {
	fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
		self.writes += 1;
		if self.writes > 1 {
			return Err(io::Error::other("disk full"));
		}
		Ok(buf.len())
	}

	fn flush(&mut self) -> io::Result<()> {
		Ok(())
	}
}

#[test]
fn a_write_error_stops_recording_instead_of_panicking() {
	let (producer, consumer) = RingBuffer::new(64);
	let writer = Writer::spawn(FailAfterHeader { writes: 0 }, consumer, info(), vec![
		entry(0),
	])
	.unwrap();
	let state = State::new();
	state.start(producer);
	state.tick_enter();

	let deadline = Instant::now() + Duration::from_secs(10);
	while writer.error().is_none() {
		assert!(Instant::now() < deadline, "the writer never failed");
		thread::sleep(Duration::from_millis(5));
	}
	assert_eq!(writer.flush().unwrap_err(), "disk full");

	// the thread is gone, so the next tick drops the producer and stops
	thread::sleep(Duration::from_millis(50));
	state.tick_enter();
	assert!(matches!(state.recording_state(), RecordingState::Off));
	assert!(state.stop().is_none());
}

/// A message reaches the capture that was recording when it was made, and no
/// other. Get that wrong and one capture's file carries a timestamp taken
/// against a different capture's clock calibration.
#[test]
fn a_message_only_reaches_the_capture_that_was_recording() {
	crate::workers::mark_game_thread();
	// nothing is recording yet, so this one goes nowhere
	crate::workers::message(Severity::Info, format_args!("before any capture"));

	let run = |text: &str| {
		let buf = SharedBuf::default();
		let (producer, consumer) = RingBuffer::new(1024);
		let writer = Writer::spawn(buf.clone(), consumer, info(), vec![entry(4)]).unwrap();
		let state = State::new();
		state.start(producer);
		state.tick_enter();
		crate::workers::message(Severity::Error, format_args!("{text} {}", 1));
		writer.flush().unwrap();
		let summary = state.stop().unwrap();
		// after the stop, so it belongs to no capture at all
		crate::workers::message(Severity::Info, format_args!("after {text}"));
		writer.finish(summary, StopReason::Stopped).unwrap();
		let bytes = buf.0.lock().unwrap().clone();
		parse(&bytes)
			.records
			.into_iter()
			.filter(|record| matches!(record, Parsed::Message { .. }))
			.collect::<Vec<Parsed>>()
	};

	for text in ["first", "second"] {
		assert_eq!(run(text), vec![Parsed::Message {
			severity: Severity::Error as u8,
			text: format!("{text} 1"),
		}]);
	}
}

/// Past the cap the pushes are thrown away, and the count has to come back out
/// so the writer can say so. Without it a file simply holds fewer messages than
/// the session produced, and nothing about it reads as wrong.
#[test]
fn messages_past_the_cap_are_counted_rather_than_silently_lost() {
	crate::workers::mark_game_thread();
	crate::workers::set_generation(1);
	for at in 0..crate::workers::MAX_MESSAGES + 5 {
		crate::workers::message(Severity::Info, format_args!("{at}"));
	}
	let pending = crate::workers::take();
	crate::workers::set_generation(0);
	assert_eq!(pending.messages.len(), crate::workers::MAX_MESSAGES);
	assert_eq!(pending.messages_dropped, 5);
}

/// Same idea as the message cap, plus the one value Tracy throws away on its
/// own side: a non-finite sample must never take a slot or count as a drop.
#[test]
fn plot_samples_past_the_cap_are_counted_and_non_finite_ones_are_not() {
	crate::workers::mark_game_thread();
	crate::workers::set_generation(1);
	crate::plots::plot("tick_usage", f64::NAN);
	crate::plots::plot("tick_usage", f64::INFINITY);
	for at in 0..crate::plots::MAX_SAMPLES + 3 {
		crate::plots::plot("tick_usage", at as f64);
	}
	let pending = crate::plots::take();
	crate::workers::set_generation(0);
	assert_eq!(pending.samples.len(), crate::plots::MAX_SAMPLES);
	assert_eq!(pending.samples_dropped, 3);
	assert_eq!(pending.samples[0].1.value, 0.0);
}

/// The writer's own ordering job: a plot's config and a category's setup have
/// to reach the file before anything that refers to them, even when the calls
/// came the other way round.
#[test]
fn a_config_reaches_the_file_before_the_sample_that_needed_it() {
	let buf = SharedBuf::default();
	let (producer, consumer) = RingBuffer::new(1024);
	let writer = Writer::spawn(buf.clone(), consumer, info(), vec![entry(4)]).unwrap();
	let state = State::new();
	state.start(producer);
	state.tick_enter();

	crate::workers::mark_game_thread();
	crate::plots::plot("tick_usage", 12.5);
	crate::plots::plot_config("tick_usage", crate::format::PlotFormat::Percentage, 0, 0);
	crate::sections::section("dmeow window", "warmup");
	writer.flush().unwrap();
	let summary = state.stop().unwrap();
	writer.finish(summary, StopReason::Stopped).unwrap();

	let records = parse(&buf.0.lock().unwrap()).records;
	let at = |wanted: &Parsed| {
		records
			.iter()
			.position(|record| record == wanted)
			.unwrap_or_else(|| panic!("{wanted:?} never reached the file"))
	};
	let config = at(&Parsed::PlotConfig {
		plot_id: 0,
		format: crate::format::PlotFormat::Percentage as u8,
		flags: 0,
		color: 0,
		name: "tick_usage".to_owned(),
	});
	let setup = at(&Parsed::SectionSetup {
		category: 0,
		name: "dmeow window".to_owned(),
	});
	let sample = at(&Parsed::PlotSample {
		plot_id: 0,
		value: 12.5,
	});
	let enter = at(&Parsed::SectionEnter {
		section_id: 0,
		category: 0,
		text: "warmup".to_owned(),
	});
	assert!(config < sample, "config at {config}, sample at {sample}");
	assert!(setup < enter, "setup at {setup}, enter at {enter}");
}

/// The game thread interns a name and pushes the zone, and the writer has to
/// get the name into the file once, ahead of the first zone that carries its
/// id. Id 0 is the unnamed fallback and needs a record too.
#[test]
fn an_external_name_reaches_the_file_once_before_its_first_zone() {
	let read = crate::external::intern(b"librust_g", b"file_read");
	let write = crate::external::intern(b"librust_g", b"file_write");
	assert_ne!(read, write);
	assert_eq!(crate::external::intern(b"librust_g", b"file_read"), read);

	let buf = SharedBuf::default();
	let (producer, consumer) = RingBuffer::new(1024);
	let writer = Writer::spawn(buf.clone(), consumer, info(), vec![entry(4)]).unwrap();
	let state = State::new();
	state.start(producer);
	state.tick_enter();
	for id in [read, read, 0] {
		let zone = state.begin(Loc::External(id), ZoneKind::External);
		state.end(zone, EndReason::Normal);
	}
	writer.flush().unwrap();
	let summary = state.stop().unwrap();
	writer.finish(summary, StopReason::Stopped).unwrap();

	let records = parse(&buf.0.lock().unwrap()).records;
	let name_at = |wanted: u32| {
		let named: Vec<_> = records
			.iter()
			.enumerate()
			.filter(
				|(_, record)| matches!(record, Parsed::ExternalName { id, .. } if *id == wanted),
			)
			.collect();
		assert_eq!(named.len(), 1, "name for id {wanted}: {named:?}");
		named[0].0
	};
	let first_begin = |wanted: u32| {
		records
			.iter()
			.position(|record| {
				*record
					== Parsed::Begin {
						loc_id: wanted,
						kind: 5,
					}
			})
			.unwrap_or_else(|| panic!("no zone for id {wanted}"))
	};
	for id in [read, 0] {
		assert!(
			name_at(id) < first_begin(id),
			"id {id} named after its zone"
		);
	}
	assert_eq!(records[name_at(read)], Parsed::ExternalName {
		id: read,
		library: "librust_g".to_owned(),
		function: "file_read".to_owned(),
	});
	assert_eq!(records[name_at(0)], Parsed::ExternalName {
		id: 0,
		library: String::new(),
		function: "call_ext".to_owned(),
	});
}

fn section_shape(pending: &crate::sections::Pending) -> Vec<String> {
	pending
		.events
		.iter()
		.map(|(_, event)| match event {
			crate::sections::SectionEvent::Enter { id, text, .. } => format!("enter {id} {text}"),
			crate::sections::SectionEvent::Leave { id, .. } => format!("leave {id}"),
		})
		.collect()
}

#[test]
fn a_section_switch_leaves_the_old_band_before_entering_the_new_one() {
	crate::workers::mark_game_thread();
	crate::workers::set_generation(1);
	crate::sections::section("dmeow window", "warmup");
	crate::sections::section("dmeow window", "measure");
	crate::sections::section_end("dmeow window");
	let pending = crate::sections::take();
	crate::workers::set_generation(0);
	assert_eq!(section_shape(&pending), [
		"enter 0 warmup",
		"leave 0",
		"enter 1 measure",
		"leave 1"
	]);
}

/// A band left open when a capture ends must not follow the open set into the
/// next one. Tracy files a leave it never saw the enter for as pending and
/// silently hands the next band with that id to it.
#[test]
fn a_band_opened_before_this_capture_never_writes_a_lone_leave() {
	crate::workers::mark_game_thread();
	crate::workers::set_generation(1);
	crate::sections::section("dmeow window", "from the last capture");
	let _ = crate::sections::take();

	crate::workers::set_generation(2);
	crate::sections::section_end("dmeow window");
	let pending = crate::sections::take();
	crate::workers::set_generation(0);
	assert_eq!(section_shape(&pending), Vec::<String>::new());
	// the new capture still has to be told what the category is called
	assert_eq!(pending.setups, vec![(0, "dmeow window".to_owned())]);
}

#[test]
fn map_phases_on_the_game_thread_keep_using_the_game_ring() {
	crate::workers::mark_game_thread();
	let (producer, mut consumer) = RingBuffer::new(16);
	let state = crate::zones::state();
	state.start(producer);
	state.tick_enter();
	let outer = crate::workers::byond_tracy_map_begin(6);
	let inner = crate::workers::byond_tracy_map_begin(9);
	crate::workers::byond_tracy_map_end(inner, 0);
	crate::workers::byond_tracy_map_end(outer, 0);
	assert_eq!(state.depth(), 0);
	state.stop().unwrap();
	assert!(matches!(consumer.pop().unwrap().record, Record::FrameMark));
	assert!(matches!(consumer.pop().unwrap().record, Record::Begin {
		loc: Loc::Engine(EngineLoc::SendMapsClient),
		..
	}));
	assert!(matches!(consumer.pop().unwrap().record, Record::Begin {
		loc: Loc::Engine(EngineLoc::SendClientTurfmap),
		..
	}));
	assert!(matches!(consumer.pop().unwrap().record, Record::End {
		reason: EndReason::Normal
	}));
	assert!(matches!(consumer.pop().unwrap().record, Record::End {
		reason: EndReason::Normal
	}));
	assert!(crate::workers::take().events.is_empty());
}

#[test]
fn map_workers_nest_independently() {
	crate::workers::set_generation(1);
	let barrier = Arc::new(std::sync::Barrier::new(2));
	let workers: Vec<_> = (0..2)
		.map(|_| {
			let barrier = barrier.clone();
			thread::spawn(move || {
				let outer = crate::workers::byond_tracy_map_begin(6);
				barrier.wait();
				let inner = crate::workers::byond_tracy_map_begin(8);
				crate::workers::byond_tracy_map_end(inner, 1);
				crate::workers::byond_tracy_map_end(outer, 0);
			})
		})
		.collect();
	for worker in workers {
		worker.join().unwrap();
	}
	let pending = crate::workers::take();
	assert_eq!(pending.names.len(), 2);
	for (id, _) in &pending.names {
		let events: Vec<_> = pending
			.events
			.iter()
			.filter(|(thread, _)| thread == id)
			.collect();
		assert_eq!(events.len(), 4);
		assert!(matches!(events[0].1.record, Record::Begin {
			loc: Loc::Engine(EngineLoc::SendMapsClient),
			..
		}));
		assert!(matches!(events[1].1.record, Record::Begin {
			loc: Loc::Engine(EngineLoc::SendClientMobChanges),
			..
		}));
		assert!(matches!(events[2].1.record, Record::End {
			reason: EndReason::RuntimeError
		}));
	}
	crate::workers::set_generation(0);
}

#[test]
fn map_worker_overflow_recovers_between_clients_and_restart_clears_the_gap() {
	crate::workers::set_generation(1);
	for _ in 0..(crate::workers::MAX_BUFFERED / 2 - 1) {
		let token = crate::workers::byond_tracy_map_begin(6);
		crate::workers::byond_tracy_map_end(token, 0);
	}
	let outer = crate::workers::byond_tracy_map_begin(6);
	let inner = crate::workers::byond_tracy_map_begin(7);
	crate::workers::byond_tracy_map_end(inner, 0);
	crate::workers::byond_tracy_map_end(outer, 0);
	assert_eq!(
		crate::workers::take().events.len(),
		crate::workers::MAX_BUFFERED
	);
	let token = crate::workers::byond_tracy_map_begin(6);
	crate::workers::byond_tracy_map_end(token, 0);
	let recovered = crate::workers::take();
	assert_eq!(recovered.events.len(), 3);
	assert!(matches!(recovered.events[0].1.record, Record::Gap {
		dropped: 2,
		..
	}));
	let id = recovered.events[0].0;
	crate::workers::set_generation(0);
	crate::workers::set_generation(2);
	let token = crate::workers::byond_tracy_map_begin(6);
	crate::workers::byond_tracy_map_end(token, 0);
	let restarted = crate::workers::take();
	assert_eq!(restarted.names.len(), 1);
	assert_eq!(restarted.events.len(), 2);
	assert!(restarted.events.iter().all(|(thread, _)| *thread == id));
	assert!(matches!(restarted.events[0].1.record, Record::Begin { .. }));
	crate::workers::set_generation(0);
}

#[test]
fn map_subzone_locations_encode_with_expected_ids() {
	crate::workers::mark_game_thread();
	let (producer, consumer) = RingBuffer::new(64);
	let buf = SharedBuf::default();
	let writer = Writer::spawn(buf.clone(), consumer, info(), Vec::new()).unwrap();
	let state = crate::zones::state();
	state.start(producer);
	state.tick_enter();
	for loc in 30..=40 {
		let token = crate::workers::byond_tracy_map_begin(loc);
		crate::workers::byond_tracy_map_end(token, 0);
	}
	let summary = state.stop().unwrap();
	writer.finish(summary, StopReason::Stopped).unwrap();
	let parsed = parse(&buf.0.lock().unwrap());
	let loc_ids: Vec<u32> = parsed
		.records
		.iter()
		.filter_map(|rec| match rec {
			Parsed::Begin {
				loc_id, kind: 3, ..
			} => Some(*loc_id),
			_ => None,
		})
		.collect();
	assert_eq!(loc_ids, (30..=40).collect::<Vec<_>>());
}

#[test]
fn erase_zones_on_the_game_thread_nest_in_the_game_ring() {
	crate::workers::mark_game_thread();
	let (producer, mut consumer) = RingBuffer::new(16);
	let state = crate::zones::state();
	state.start(producer);
	state.tick_enter();
	let erase_ref = crate::workers::byond_tracy_erase_begin(12);
	let image = crate::workers::byond_tracy_erase_begin(13);
	crate::workers::byond_tracy_map_end(image, 0);
	let scan = crate::workers::byond_tracy_erase_begin(14);
	crate::workers::byond_tracy_map_end(scan, 0);
	crate::workers::byond_tracy_map_end(erase_ref, 0);
	assert_eq!(state.depth(), 0);
	state.stop().unwrap();
	assert!(matches!(consumer.pop().unwrap().record, Record::FrameMark));
	assert!(matches!(consumer.pop().unwrap().record, Record::Begin {
		loc: Loc::Engine(EngineLoc::EraseRef),
		..
	}));
	assert!(matches!(consumer.pop().unwrap().record, Record::Begin {
		loc: Loc::Engine(EngineLoc::EraseImageRef),
		..
	}));
	assert!(matches!(consumer.pop().unwrap().record, Record::End {
		reason: EndReason::Normal
	}));
	assert!(matches!(consumer.pop().unwrap().record, Record::Begin {
		loc: Loc::Engine(EngineLoc::ScanMem),
		..
	}));
	assert!(matches!(consumer.pop().unwrap().record, Record::End {
		reason: EndReason::Normal
	}));
	assert!(matches!(consumer.pop().unwrap().record, Record::End {
		reason: EndReason::Normal
	}));
	assert!(crate::workers::take().events.is_empty());
}

// A hard delete can run on a thread nobody registered. It must not touch the
// game thread's depth or push into the shared buffer.
#[test]
fn an_unregistered_thread_records_no_erase_zone() {
	crate::workers::mark_game_thread();
	let (producer, mut consumer) = RingBuffer::new(16);
	let state = crate::zones::state();
	state.start(producer);
	state.tick_enter();
	thread::spawn(|| {
		let token = crate::workers::byond_tracy_erase_begin(12);
		assert_eq!(token, 0);
		crate::workers::byond_tracy_map_end(token, 0);
	})
	.join()
	.unwrap();
	assert_eq!(state.depth(), 0);
	state.stop().unwrap();
	assert!(matches!(consumer.pop().unwrap().record, Record::FrameMark));
	assert!(consumer.pop().is_err());
	assert!(crate::workers::take().events.is_empty());
}

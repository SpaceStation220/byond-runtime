//! Zone bookkeeping shared by the C++ wrappers and dmeow's native calls.
//!
//! Everything here runs on BYOND's game thread only.

use crate::clock;
use auxtools::ProcId;
use rtrb::{Producer, PushError};
use std::cell::{Cell, RefCell};

/// Must match the constants in wrappers.cpp.
#[derive(Clone, Copy)]
pub enum ZoneKind {
	Interpreted,
	/// The scheduler resumed a frame that slept, ran a `spawn` body, or dmeow's
	/// deopt handed a half-run frame to the interpreter. All three arrive with
	/// a context already attached, so nothing here tells them apart.
	Resumed,
	Jit,
	Engine,
	/// dmeow building this proc. Named after the proc from the catalog, the
	/// same way the three kinds above are, but it is compile work rather than
	/// a call.
	Compile,
	/// A `call_ext` into a native library, named by an id from `external.rs`.
	External,
}

#[derive(Clone, Copy)]
pub enum EngineLoc {
	ServerTick,
	SendMaps,
	/// dmeow building a proc, which BYOND would never have paid for. Its own
	/// zone so the proc that triggered the build is not billed for it.
	DmeowCompile,
	/// The three stages of `build_proc`, in the order it runs them.
	DmeowEmit,
	DmeowOptimize,
	DmeowCodegen,
	SendMapsClient,
	SendClientAtomDeltas,
	SendClientMobChanges,
	SendClientTurfmap,
	SendClientAnimations,
	SendMapsThreadDispatch,
	/// Linux 516.1687 sub-phases inside `send_maps` and `send_maps_client`.
	MapChangesConsume,
	MapDeletedImages,
	MapHudUpdate,
	MapStatpanel,
	MapClientPrep,
	MapWorkerCallbacks,
	MapUpdateChunks,
	MapChangedTurfs,
	MapTurfChunkInfo,
	MapVisCheck,
	MapTurfLoop,
	/// A hard delete, and the two stages of it that are separate functions.
	EraseRef,
	EraseImageRef,
	ScanMem,
	/// BYOND rebuilding its string tree balanced. Hooked on Linux only.
	RebalanceStrings,
	/// BYOND freeing the turf slots nothing points at. Hooked on Linux only.
	TurfSlotGc,
	/// BYOND's built-in pathfinder (`pathfind_step_dir`) and the phases of
	/// `byond-speedups`'s flat-grid replacement. Hooked on Linux only.
	PathfindStepDir,
	PathfindSetup,
	PathfindTileCheck,
	PathfindPixelScan,
	PathfindFallback,
	/// BYOND's `json_encode` and `json_decode` builtins.
	JsonEncode,
	JsonDecode,
	/// The replay recorder's per-tick work and its parts. The recorder is a
	/// separate library that opens these through `byond_tracy_replay_begin`.
	ReplayTick,
	ReplayAtoms,
	ReplayTurfs,
	ReplayVis,
	ReplayClients,
	ReplayAnimations,
}

#[derive(Clone, Copy)]
pub enum Loc {
	Proc(ProcId),
	/// An id from `external::intern`, 0 when the name is not known.
	External(u32),
	Engine(EngineLoc),
}

#[derive(Clone, Copy)]
pub enum EndReason {
	Normal,
	RuntimeError,
	/// A native body asked for a whole-proc restart. The interpreter then runs
	/// the proc again as a sibling zone.
	Restarted,
	/// A native body handed the rest of its frame to the interpreter, which
	/// runs as a zone nested inside this one.
	Deopted,
}

#[derive(Clone, Copy)]
pub enum Record {
	Begin {
		loc: Loc,
		kind: ZoneKind,
	},
	End {
		reason: EndReason,
	},
	FrameMark,
	/// Written when recording resumes, so the event's own `ts` is the gap's
	/// end.
	Gap {
		ts_start: u64,
		dropped: u64,
		frames_dropped: u64,
	},
}

#[derive(Clone, Copy)]
pub struct Event {
	pub ts: u64,
	pub record: Record,
}

/// Events thrown away while the ring was full.
#[derive(Clone, Copy)]
pub struct Drops {
	pub ts_start: u64,
	/// Zone begins and ends.
	pub dropped: u64,
	pub frames_dropped: u64,
}

impl Drops {
	fn count(&mut self, record: Record) {
		match record {
			Record::FrameMark => self.frames_dropped += 1,
			Record::Begin { .. } | Record::End { .. } | Record::Gap { .. } => self.dropped += 1,
		}
	}
}

struct Recording {
	producer: Producer<Event>,
	drops: Option<Drops>,
	/// Zone events lost in drop spells that already ended.
	total_dropped: u64,
}

impl Recording {
	/// Never blocks. Once one push fails everything is dropped until
	/// [`Recording::try_resume`], so no end lands without its begin.
	fn push(&mut self, ts: u64, record: Record) {
		if let Some(drops) = &mut self.drops {
			drops.count(record);
			return;
		}
		if let Err(PushError::Full(_)) = self.producer.push(Event { ts, record }) {
			let mut drops = Drops {
				ts_start: ts,
				dropped: 0,
				frames_dropped: 0,
			};
			drops.count(record);
			self.drops = Some(drops);
		}
	}

	/// Only called with no zone open: every zone the dropped events touched has
	/// closed, so the reader can close them all at the gap's start.
	fn try_resume(&mut self, ts: u64) {
		let Some(drops) = self.drops else {
			return;
		};
		// Room for the gap and this tick's frame mark. Only the writer frees
		// slots, so both pushes below succeed.
		if self.producer.slots() < 2 {
			return;
		}
		self.drops = None;
		self.total_dropped += drops.dropped;
		self.push(ts, Record::Gap {
			ts_start: drops.ts_start,
			dropped: drops.dropped,
			frames_dropped: drops.frames_dropped,
		});
	}
}

/// What the writer needs to end a capture's file.
pub struct StopSummary {
	pub ts: u64,
	/// Zones whose begin is in the file and whose end never will be.
	pub open_zones: u32,
	/// Set when the capture stopped mid drop spell.
	pub drops: Option<Drops>,
	pub total_dropped: u64,
}

pub enum RecordingState {
	Off,
	/// Waiting for a tick that starts with nothing running.
	Armed,
	Recording,
}

pub struct State {
	/// Zones open right now, recorded or not. A capture only starts when this
	/// is 0, and only at a tick.
	depth: Cell<u32>,
	/// The capture events belong to, 0 while nothing records. A zone keeps the
	/// value it opened under and only writes its end if that is still current,
	/// so a capture never holds an end without its begin.
	generation: Cell<u64>,
	last_generation: Cell<u64>,
	/// Active native-zone stack while recording, tracking whether each frame
	/// deopted. Up to 64 levels live in `native_deopted_bits` with no `RefCell`
	/// borrow or heap traffic; deeper nesting spills into
	/// `native_deopted_overflow`.
	native_depth: Cell<u32>,
	native_deopted_bits: Cell<u64>,
	native_deopted_overflow: RefCell<Vec<bool>>,
	recording: RefCell<Option<Recording>>,
}

impl State {
	pub const fn new() -> Self {
		Self {
			depth: Cell::new(0),
			generation: Cell::new(0),
			last_generation: Cell::new(0),
			native_depth: Cell::new(0),
			native_deopted_bits: Cell::new(0),
			native_deopted_overflow: RefCell::new(Vec::new()),
			recording: RefCell::new(None),
		}
	}

	fn push_native_deopt(&self) {
		let d = self.native_depth.get();
		self.native_depth.set(d + 1);
		if d < 64 {
			self.native_deopted_bits
				.set(self.native_deopted_bits.get() & !(1u64 << d));
		} else {
			self.native_deopted_overflow.borrow_mut().push(false);
		}
	}

	fn mark_native_deopt(&self) {
		let d = self.native_depth.get();
		if d == 0 {
			return;
		}
		let top = d - 1;
		if top < 64 {
			self.native_deopted_bits
				.set(self.native_deopted_bits.get() | (1u64 << top));
		} else if let Some(slot) = self.native_deopted_overflow.borrow_mut().last_mut() {
			*slot = true;
		}
	}

	fn pop_native_deopt(&self) -> bool {
		let d = self.native_depth.get();
		if d == 0 {
			return false;
		}
		let top = d - 1;
		self.native_depth.set(top);
		if top < 64 {
			(self.native_deopted_bits.get() & (1u64 << top)) != 0
		} else {
			self.native_deopted_overflow.borrow_mut().pop() == Some(true)
		}
	}

	/// Record into `producer` from the next tick that starts with no zone open.
	/// Replaces any capture already running.
	pub fn start(&self, producer: Producer<Event>) {
		self.generation.set(0);
		crate::workers::set_generation(0);
		*self.recording.borrow_mut() = Some(Recording {
			producer,
			drops: None,
			total_dropped: 0,
		});
	}

	/// Stop writing events and drop the ring's producer. `None` if nothing was
	/// recording.
	pub fn stop(&self) -> Option<StopSummary> {
		let recording = self.recording.take()?;
		let armed = self.generation.replace(0) != 0;
		crate::workers::set_generation(0);
		let dropped_now = recording.drops.map_or(0, |drops| drops.dropped);
		Some(StopSummary {
			ts: clock::now(),
			open_zones: if armed { self.depth.get() } else { 0 },
			drops: recording.drops,
			total_dropped: recording.total_dropped + dropped_now,
		})
	}

	pub fn recording_state(&self) -> RecordingState {
		match (&*self.recording.borrow(), self.generation.get()) {
			(None, _) => RecordingState::Off,
			(Some(_), 0) => RecordingState::Armed,
			(Some(_), _) => RecordingState::Recording,
		}
	}

	pub fn depth(&self) -> u32 {
		self.depth.get()
	}

	fn push(&self, record: Record) {
		if let Some(recording) = self.recording.borrow_mut().as_mut() {
			recording.push(clock::now(), record);
		}
	}

	pub fn begin(&self, loc: Loc, kind: ZoneKind) -> u64 {
		self.depth.set(self.depth.get() + 1);
		let generation = self.generation.get();
		if generation != 0 {
			self.push(Record::Begin { loc, kind });
		}
		generation
	}

	pub fn end(&self, token: u64, reason: EndReason) {
		self.depth.set(self.depth.get() - 1);
		if token != 0 && token == self.generation.get() {
			self.push(Record::End { reason });
		}
	}

	pub fn tick_enter(&self) {
		let mut recording = self.recording.borrow_mut();
		let Some(active) = recording.as_mut() else {
			return;
		};
		// The writer thread is gone, which only happens after a write failed.
		if active.producer.is_abandoned() {
			*recording = None;
			self.generation.set(0);
			crate::workers::set_generation(0);
			return;
		}
		let idle = self.depth.get() == 0;
		if self.generation.get() == 0 {
			if !idle {
				return;
			}
			self.last_generation.set(self.last_generation.get() + 1);
			self.generation.set(self.last_generation.get());
			crate::workers::set_generation(self.generation.get());
		}
		let ts = clock::now();
		if idle {
			active.try_resume(ts);
		}
		active.push(ts, Record::FrameMark);
		#[cfg(target_os = "linux")]
		crate::turf_slots::on_tick();
	}
}

pub(crate) struct GameThreadOnly<T>(pub(crate) T);

// SAFETY: BYOND calls every entry point here from its game thread
unsafe impl<T> Sync for GameThreadOnly<T> {}

static STATE: GameThreadOnly<State> = GameThreadOnly(State::new());

pub fn state() -> &'static State {
	&STATE.0
}

/// An open `dmeow compile` zone. dmeow holds one for as long as its own
/// `overhead::Span` does, so the two agree on what counts as build time.
///
/// Nothing unwinds through it: LLVM work is Rust code, and dmeow aborts on a
/// panic.
pub struct CompileZone(u64);

impl CompileZone {
	#[must_use]
	pub fn open() -> Self {
		Self(state().begin(Loc::Engine(EngineLoc::DmeowCompile), ZoneKind::Engine))
	}
}

impl Drop for CompileZone {
	fn drop(&mut self) {
		state().end(self.0, EndReason::Normal);
	}
}

/// How many captures have started recording. A report that spans a change in
/// this was measured with the tracer running, which costs every proc call.
pub fn recordings_begun() -> u64 {
	state().last_generation.get()
}

pub fn is_recording() -> bool {
	state().generation.get() != 0
}

/// Mark the innermost open native zone as handing its frame to the
/// interpreter. dmeow calls this right before it does, from inside that frame,
/// so any native zone its callees opened has already closed.
pub fn note_deopt() {
	let s = state();
	if s.generation.get() != 0 {
		s.mark_native_deopt();
	}
}

#[unsafe(no_mangle)]
extern "C" fn byond_tracy_zone_begin(loc: u32, kind: u8) -> u64 {
	let (loc, kind) = match kind {
		0 => (Loc::Proc(ProcId::new(loc)), ZoneKind::Interpreted),
		1 => (Loc::Proc(ProcId::new(loc)), ZoneKind::Resumed),
		3 if loc == 0 => (Loc::Engine(EngineLoc::ServerTick), ZoneKind::Engine),
		3 if loc == 1 => (Loc::Engine(EngineLoc::SendMaps), ZoneKind::Engine),
		5 => (Loc::External(loc), ZoneKind::External),
		_ => unreachable!("wrappers.cpp only sends kinds 0, 1 and 5, and engine locs 0 and 1"),
	};
	state().begin(loc, kind)
}

#[unsafe(no_mangle)]
extern "C" fn byond_tracy_zone_end(token: u64, unwinding: u8) {
	let reason = match unwinding {
		0 => EndReason::Normal,
		_ => EndReason::RuntimeError,
	};
	state().end(token, reason);
}

#[unsafe(no_mangle)]
extern "C" fn byond_tracy_tick_enter() {
	state().tick_enter();
}

// No cleanup runs if a native body unwinds, and none needs to: the body runs
// under dmeow's call wrapper, a Rust `extern "C"` frame, and a DM runtime error
// crossing that kills the process before any zone could matter.

/// Opens a compiled-proc zone. dmeow calls this right before a compiled body
/// runs and hands the answer back to [`native_exit`].
pub fn native_enter(proc_id: ProcId) -> u64 {
	let s = state();
	let token = s.begin(Loc::Proc(proc_id), ZoneKind::Jit);
	if token != 0 {
		s.push_native_deopt();
	}
	token
}

/// Closes the zone [`native_enter`] opened. `handled` is false when the body
/// gave up and the interpreter reruns the call.
pub fn native_exit(_proc_id: ProcId, handled: bool, token: u64) {
	let s = state();
	if token == 0 {
		s.depth.set(s.depth.get() - 1);
		return;
	}
	let deopted = s.pop_native_deopt();
	let reason = match (handled, deopted) {
		(false, _) => EndReason::Restarted,
		(true, true) => EndReason::Deopted,
		(true, false) => EndReason::Normal,
	};
	s.end(token, reason);
}

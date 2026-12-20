//! Cross-thread recording state: zones from threads that are not BYOND's game
//! thread, and messages from any thread.
//!
//! dmeow builds procs on worker threads. Their events cannot go through the
//! game thread's ring, which has one producer by construction, so they land in
//! a shared buffer the writer swaps out on each pass instead. Map-send workers
//! use this buffer too; their phases nest independently on each thread.
//!
//! Messages share that buffer, because their text will not fit through a ring
//! of fixed-size elements. So the game thread does take this lock, but only
//! when dmeow makes a decision worth logging - never on a proc call.

use crate::{
	clock,
	format::{GAME_THREAD_ID, Severity},
	zones::{self, Drops, EndReason, EngineLoc, Event, Loc, Record, ZoneKind},
};
use auxtools::ProcId;
use std::{
	cell::RefCell,
	sync::{
		Mutex,
		atomic::{AtomicU64, Ordering},
	},
};

/// Events every worker together may have waiting. Ten map workers on a 150-200
/// player server push ~16 events per client per tick (~3,200/tick), so this
/// leaves room for several ticks while the writer compresses a chunk.
pub(crate) const MAX_BUFFERED: usize = 32768;
/// Messages waiting for the writer. Losing one loses information and nothing
/// else - unlike a zone begin, which would leave a zone open forever - so past
/// this they are counted and thrown away.
pub(crate) const MAX_MESSAGES: usize = 1024;

pub struct Message {
	pub ts: u64,
	pub severity: Severity,
	pub text: String,
}

struct Registry {
	/// Waiting for the writer, each tagged with the thread that pushed it.
	buffered: Vec<(u32, Event)>,
	messages: Vec<(u32, Message)>,
	messages_dropped: u64,
	names: Vec<(u32, String)>,
	/// Names the capture running now has not written yet.
	unwritten: Vec<u32>,
	next_id: u32,
}

static REGISTRY: Mutex<Registry> = Mutex::new(Registry {
	buffered: Vec::new(),
	messages: Vec::new(),
	messages_dropped: 0,
	names: Vec::new(),
	unwritten: Vec::new(),
	next_id: GAME_THREAD_ID + 1,
});

/// The game thread's recording generation, mirrored here so a worker can read
/// it without touching game-thread state. 0 while nothing records.
static GENERATION: AtomicU64 = AtomicU64::new(0);

/// Called by the game thread when a capture starts recording, and again with 0
/// when it stops.
pub fn set_generation(generation: u64) {
	GENERATION.store(generation, Ordering::Relaxed);
	if generation == 0 {
		return;
	}
	let mut registry = REGISTRY.lock().unwrap();
	// A worker only looks at the generation between builds, so it keeps pushing
	// for a while after a capture stops. Those events carry that capture's
	// timestamps and must not reach this one. Every name has to be written
	// again too, or Tracy has no name for a thread registered last time.
	registry.buffered.clear();
	registry.messages.clear();
	registry.messages_dropped = 0;
	registry.unwritten = registry.names.iter().map(|(id, _)| *id).collect();
	drop(registry);
	crate::plots::reset();
	crate::sections::reset();
}

/// The recording generation every cross-thread producer gates on. 0 while
/// nothing records.
pub(crate) fn generation() -> u64 {
	GENERATION.load(Ordering::Relaxed)
}

/// What one of the writer's passes takes. Every part comes out under the same
/// lock, so a name is always written before any zone from the thread it names.
pub struct Pending {
	pub names: Vec<(u32, String)>,
	pub events: Vec<(u32, Event)>,
	pub messages: Vec<(u32, Message)>,
	pub messages_dropped: u64,
}

pub fn take() -> Pending {
	let mut registry = REGISTRY.lock().unwrap();
	let unwritten = std::mem::take(&mut registry.unwritten);
	let names = unwritten
		.iter()
		.filter_map(|wanted| {
			registry
				.names
				.iter()
				.find(|(id, _)| id == wanted)
				.map(|(id, name)| (*id, name.clone()))
		})
		.collect();
	Pending {
		names,
		events: std::mem::take(&mut registry.buffered),
		messages: std::mem::take(&mut registry.messages),
		messages_dropped: std::mem::take(&mut registry.messages_dropped),
	}
}

/// Pin a log line to the timeline at the moment it is called, under whichever
/// thread called it. It reads the recording flag before formatting anything,
/// so a caller pays one relaxed load while no capture is running.
pub fn message(severity: Severity, args: std::fmt::Arguments<'_>) {
	if GENERATION.load(Ordering::Relaxed) == 0 {
		return;
	}
	// a thread nobody registered has no Tracy row to pin a message to
	let Some(thread) = current_thread_id() else {
		return;
	};
	let ts = clock::now();
	let text = args.to_string();
	let mut registry = REGISTRY.lock().unwrap();
	if registry.messages.len() >= MAX_MESSAGES {
		registry.messages_dropped += 1;
		return;
	}
	registry
		.messages
		.push((thread, Message { ts, severity, text }));
}

pub(crate) fn current_thread_id() -> Option<u32> {
	ROLE.with_borrow(|role| match role {
		Role::Unknown => None,
		Role::Game => Some(GAME_THREAD_ID),
		Role::Worker(worker) => Some(worker.id),
	})
}

struct Worker {
	id: u32,
	/// Zones open right now, recorded or not, so a capture is joined and left
	/// between builds rather than inside one.
	depth: u32,
	generation: u64,
	recording: bool,
	/// Set while events are being thrown away because the buffer filled.
	drops: Option<Drops>,
}

impl Worker {
	fn sync(&mut self) {
		let generation = GENERATION.load(Ordering::Relaxed);
		if generation == self.generation {
			return;
		}
		self.generation = generation;
		self.recording = generation != 0;
		self.drops = None;
	}

	/// Never blocks for long. Once one push is dropped everything is until
	/// [`Worker::try_resume`], so no end lands without its begin.
	fn push(&mut self, registry: &mut Registry, ts: u64, record: Record) {
		if let Some(drops) = &mut self.drops {
			drops.dropped += 1;
			return;
		}
		if registry.buffered.len() >= MAX_BUFFERED {
			self.drops = Some(Drops {
				ts_start: ts,
				dropped: 1,
				frames_dropped: 0,
			});
			return;
		}
		registry.buffered.push((self.id, Event { ts, record }));
	}

	/// Only called with no zone open on this thread, so every zone the dropped
	/// events touched has closed.
	fn try_resume(&mut self, registry: &mut Registry, ts: u64) {
		let Some(drops) = self.drops else {
			return;
		};
		// Room for the gap and the begin about to follow it.
		if registry.buffered.len() + 2 > MAX_BUFFERED {
			return;
		}
		self.drops = None;
		self.push(registry, ts, Record::Gap {
			ts_start: drops.ts_start,
			dropped: drops.dropped,
			frames_dropped: 0,
		});
	}
}

enum Role {
	/// A thread nothing registered, which produces no zones.
	Unknown,
	Game,
	Worker(Worker),
}

thread_local! {
	static ROLE: RefCell<Role> = const { RefCell::new(Role::Unknown) };
}

/// What [`end`] needs to close what [`begin`] opened.
#[derive(Clone, Copy)]
enum Token {
	Off,
	Game(u64),
	Worker,
}

fn begin(loc: Loc, kind: ZoneKind) -> Token {
	ROLE.with_borrow_mut(|role| match role {
		Role::Unknown => Token::Off,
		Role::Game => Token::Game(zones::state().begin(loc, kind)),
		Role::Worker(worker) => {
			if worker.depth == 0 {
				worker.sync();
			}
			worker.depth += 1;
			if !worker.recording {
				return Token::Worker;
			}
			let ts = clock::now();
			let mut registry = REGISTRY.lock().unwrap();
			if worker.depth == 1 {
				worker.try_resume(&mut registry, ts);
			}
			worker.push(&mut registry, ts, Record::Begin { loc, kind });
			Token::Worker
		}
	})
}

fn end(token: Token, reason: EndReason) {
	match token {
		Token::Off => {}
		Token::Game(generation) => zones::state().end(generation, reason),
		// `recording` cannot have changed since the begin: it only moves at
		// depth 0, and this zone has held the depth above it the whole time.
		Token::Worker => ROLE.with_borrow_mut(|role| {
			let Role::Worker(worker) = role else {
				return;
			};
			worker.depth -= 1;
			if !worker.recording {
				return;
			}
			let ts = clock::now();
			let mut registry = REGISTRY.lock().unwrap();
			worker.push(&mut registry, ts, Record::End { reason });
		}),
	}
}

/// Let this thread produce zones under `name`, from the next capture that
/// starts recording or from the one running now. Called once per worker.
pub fn register_thread(name: &str) {
	let id = {
		let mut registry = REGISTRY.lock().unwrap();
		let id = registry.next_id;
		registry.next_id += 1;
		registry.names.push((id, name.to_owned()));
		registry.unwritten.push(id);
		id
	};
	ROLE.set(Role::Worker(Worker {
		id,
		depth: 0,
		generation: 0,
		recording: false,
		drops: None,
	}));
}

/// BYOND's thread, so the zones below reach the same state the interpreter's
/// zones do and nest inside them.
pub fn mark_game_thread() {
	ROLE.set(Role::Game);
}

/// dmeow building `proc_id`, on whichever thread is doing the building.
pub struct ProcCompileZone(Token);

impl ProcCompileZone {
	#[must_use]
	pub fn open(proc_id: ProcId) -> Self {
		Self(begin(Loc::Proc(proc_id), ZoneKind::Compile))
	}
}

impl Drop for ProcCompileZone {
	fn drop(&mut self) {
		end(self.0, EndReason::Normal);
	}
}

#[derive(Clone, Copy)]
pub enum Stage {
	Emit,
	Optimize,
	Codegen,
}

/// One stage of a build, nested inside the zone for the proc being built.
pub struct StageZone(Token);

impl StageZone {
	#[must_use]
	pub fn open(stage: Stage) -> Self {
		let loc = match stage {
			Stage::Emit => EngineLoc::DmeowEmit,
			Stage::Optimize => EngineLoc::DmeowOptimize,
			Stage::Codegen => EngineLoc::DmeowCodegen,
		};
		Self(begin(Loc::Engine(loc), ZoneKind::Engine))
	}
}

impl Drop for StageZone {
	fn drop(&mut self) {
		end(self.0, EndReason::Normal);
	}
}

// C++ owns the scope so BYOND's exceptions never unwind through a Rust frame.
#[unsafe(no_mangle)]
pub(crate) extern "C" fn byond_tracy_map_begin(loc: u32) -> u64 {
	let loc = match loc {
		6 => EngineLoc::SendMapsClient,
		7 => EngineLoc::SendClientAtomDeltas,
		8 => EngineLoc::SendClientMobChanges,
		9 => EngineLoc::SendClientTurfmap,
		10 => EngineLoc::SendClientAnimations,
		11 => EngineLoc::SendMapsThreadDispatch,
		30 => EngineLoc::MapChangesConsume,
		31 => EngineLoc::MapDeletedImages,
		32 => EngineLoc::MapHudUpdate,
		33 => EngineLoc::MapStatpanel,
		34 => EngineLoc::MapClientPrep,
		35 => EngineLoc::MapWorkerCallbacks,
		36 => EngineLoc::MapUpdateChunks,
		37 => EngineLoc::MapChangedTurfs,
		38 => EngineLoc::MapTurfChunkInfo,
		39 => EngineLoc::MapVisCheck,
		40 => EngineLoc::MapTurfLoop,
		_ => unreachable!("map wrappers only send engine locations 6..=11 and 30..=40"),
	};
	if current_thread_id().is_none() {
		register_thread("BYOND map worker");
	}
	match begin(Loc::Engine(loc), ZoneKind::Engine) {
		Token::Off => 0,
		Token::Worker => 1,
		Token::Game(generation) => generation + 2,
	}
}

// A hard delete can start on a thread nobody registered, so unlike the map
// phases this does not register one: an unknown thread records nothing.
#[unsafe(no_mangle)]
pub(crate) extern "C" fn byond_tracy_erase_begin(loc: u32) -> u64 {
	let loc = match loc {
		12 => EngineLoc::EraseRef,
		13 => EngineLoc::EraseImageRef,
		14 => EngineLoc::ScanMem,
		15 => EngineLoc::RebalanceStrings,
		22 => EngineLoc::TurfSlotGc,
		23 => EngineLoc::PathfindStepDir,
		28 => EngineLoc::JsonEncode,
		29 => EngineLoc::JsonDecode,
		_ => unreachable!("erase wrappers only send engine locations 12..=15, 22, 23, 28 and 29"),
	};
	match begin(Loc::Engine(loc), ZoneKind::Engine) {
		Token::Off => 0,
		Token::Worker => 1,
		Token::Game(generation) => generation + 2,
	}
}

/// Looked up by name from `byond-speedups` to open sub-zones inside its
/// replaced hooks. Unknown location numbers return 0 so a newer speedups build
/// stays safe beside an older profiler.
#[unsafe(no_mangle)]
pub extern "C" fn byond_tracy_speedups_begin(loc: u32) -> u64 {
	let loc = match loc {
		23 => EngineLoc::PathfindStepDir,
		24 => EngineLoc::PathfindSetup,
		25 => EngineLoc::PathfindTileCheck,
		26 => EngineLoc::PathfindPixelScan,
		27 => EngineLoc::PathfindFallback,
		_ => return 0,
	};
	match begin(Loc::Engine(loc), ZoneKind::Engine) {
		Token::Off => 0,
		Token::Worker => 1,
		Token::Game(generation) => generation + 2,
	}
}

/// Takes what [`byond_tracy_speedups_begin`] returned.
#[unsafe(no_mangle)]
pub extern "C" fn byond_tracy_speedups_end(token: u64) {
	byond_tracy_map_end(token, 0);
}

/// Looked up by name from the replay recorder, a separate library, so the
/// name, the location numbers and the token meaning are an ABI. A location this
/// build does not know opens nothing, so a newer recorder can sit beside an
/// older profiler. Not registering the thread means anything but the game
/// thread records nothing.
#[unsafe(no_mangle)]
pub extern "C" fn byond_tracy_replay_begin(loc: u32) -> u64 {
	let loc = match loc {
		16 => EngineLoc::ReplayTick,
		17 => EngineLoc::ReplayAtoms,
		18 => EngineLoc::ReplayTurfs,
		19 => EngineLoc::ReplayVis,
		20 => EngineLoc::ReplayClients,
		21 => EngineLoc::ReplayAnimations,
		_ => return 0,
	};
	match begin(Loc::Engine(loc), ZoneKind::Engine) {
		Token::Off => 0,
		Token::Worker => 1,
		Token::Game(generation) => generation + 2,
	}
}

/// Takes what [`byond_tracy_replay_begin`] returned.
#[unsafe(no_mangle)]
pub extern "C" fn byond_tracy_replay_end(token: u64) {
	byond_tracy_map_end(token, 0);
}

#[unsafe(no_mangle)]
pub(crate) extern "C" fn byond_tracy_map_end(token: u64, unwinding: u8) {
	let token = match token {
		0 => Token::Off,
		1 => Token::Worker,
		generation => Token::Game(generation - 2),
	};
	let reason = match unwinding {
		0 => EndReason::Normal,
		_ => EndReason::RuntimeError,
	};
	end(token, reason);
}

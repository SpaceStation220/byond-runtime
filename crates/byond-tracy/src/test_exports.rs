//! What the DM harness in dmeow's `test/tests/tracy.dm` drives: start a
//! capture, then read back the zones one test proc produced, as text a DM
//! `ASSERT_EQ` can compare.
//!
//! Events go through the same ring a file capture uses, but this thread reads
//! it back itself instead of a writer. Nothing else should call these.

use crate::{
	external,
	zones::{self, EndReason, EngineLoc, Event, Loc, Record, ZoneKind},
};
use auxtools::Byond;
use rtrb::{Consumer, RingBuffer};
use std::{
	cell::RefCell,
	ffi::{CStr, CString, c_char, c_int},
};

/// Far more than one test case records between takes.
const RING_EVENTS: usize = 1 << 16;

thread_local! {
	static RETURN: RefCell<CString> = RefCell::new(CString::default());
	static CONSUMER: RefCell<Option<Consumer<Event>>> = const { RefCell::new(None) };
	/// Whether each zone still open at the end of the last take was printed,
	/// so an end lands on the right begin across takes.
	static OPEN: RefCell<Vec<bool>> = const { RefCell::new(Vec::new()) };
}

fn byond_return(text: String) -> *const c_char {
	RETURN.with(|cell| {
		*cell.borrow_mut() = CString::new(text).unwrap_or_default();
		cell.borrow().as_ptr()
	})
}

// call_ext(dll, "byond_tracy_test_start")()
// Records from the next tick that starts with nothing running, so the caller
// has to sleep before anything shows up.
#[unsafe(no_mangle)]
pub extern "C" fn byond_tracy_test_start(
	_argc: c_int,
	_argv: *const *const c_char,
) -> *const c_char {
	let (producer, consumer) = RingBuffer::new(RING_EVENTS);
	zones::state().start(producer);
	CONSUMER.with(|cell| *cell.borrow_mut() = Some(consumer));
	OPEN.with(|open| open.borrow_mut().clear());
	byond_return(String::new())
}

// call_ext(dll, "byond_tracy_test_take")(prefix)
// Every zone recorded since the last take whose name starts with `prefix`,
// oldest first, then forgets them. A proc's name is its auxtools path, `/a` for
// a global proc, the two engine zones are `server_tick` and `send_maps`, and a
// `call_ext` is the function name it called.
// `i:/a{ j:/b{ }deopt }` is an interpreted `a` calling a native `b` that
// deopted. Kinds: i interpreted,
// r resumed, j native, e engine, c compile, x call_ext. Ends: `}` normal,
// `}err`, `}restart`, `}deopt`.
#[unsafe(no_mangle)]
pub extern "C" fn byond_tracy_test_take(argc: c_int, argv: *const *const c_char) -> *const c_char {
	let prefix = match argc {
		0 => String::new(),
		_ => unsafe { CStr::from_ptr(*argv) }
			.to_string_lossy()
			.into_owned(),
	};
	let events: Vec<Event> = CONSUMER.with(|cell| {
		let mut cell = cell.borrow_mut();
		let Some(consumer) = cell.as_mut() else {
			return Vec::new();
		};
		std::iter::from_fn(|| consumer.pop().ok()).collect()
	});
	let text = OPEN.with(|open| render(&events, &prefix, &mut open.borrow_mut()));
	byond_return(text)
}

// call_ext(dll, "byond_tracy_test_depth")()
// Zones open right now, recorded or not.
#[unsafe(no_mangle)]
pub extern "C" fn byond_tracy_test_depth(
	_argc: c_int,
	_argv: *const *const c_char,
) -> *const c_char {
	byond_return(zones::state().depth().to_string())
}

fn render(events: &[Event], prefix: &str, open: &mut Vec<bool>) -> String {
	let mut out = Vec::new();
	for event in events {
		match event.record {
			Record::Begin { loc, kind } => {
				let path = match loc {
					Loc::Proc(id) => Byond::try_new()
						.ok()
						.and_then(|byond| byond.proc_by_id(id))
						.map(|found| found.path().to_owned()),
					Loc::External(id) => {
						Some(String::from_utf8_lossy(&external::name_of(id).1).into_owned())
					}
					Loc::Engine(EngineLoc::ServerTick) => Some("server_tick".to_owned()),
					Loc::Engine(EngineLoc::SendMaps) => Some("send_maps".to_owned()),
					Loc::Engine(EngineLoc::DmeowCompile) => Some("dmeow compile".to_owned()),
					Loc::Engine(EngineLoc::DmeowEmit) => Some("dmeow emit".to_owned()),
					Loc::Engine(EngineLoc::DmeowOptimize) => Some("dmeow optimize".to_owned()),
					Loc::Engine(EngineLoc::DmeowCodegen) => Some("dmeow codegen".to_owned()),
					Loc::Engine(EngineLoc::SendMapsClient) => Some("map client send".to_owned()),
					Loc::Engine(EngineLoc::SendClientAtomDeltas) => {
						Some("map atom changes".to_owned())
					}
					Loc::Engine(EngineLoc::SendClientMobChanges) => {
						Some("map mob changes".to_owned())
					}
					Loc::Engine(EngineLoc::SendClientTurfmap) => {
						Some("map turfmap updates".to_owned())
					}
					Loc::Engine(EngineLoc::SendClientAnimations) => {
						Some("map animations".to_owned())
					}
					Loc::Engine(EngineLoc::SendMapsThreadDispatch) => {
						Some("map worker dispatch and wait".to_owned())
					}
					Loc::Engine(EngineLoc::MapChangesConsume) => {
						Some("map changes consume".to_owned())
					}
					Loc::Engine(EngineLoc::MapDeletedImages) => {
						Some("map deleted images".to_owned())
					}
					Loc::Engine(EngineLoc::MapHudUpdate) => Some("map hud update".to_owned()),
					Loc::Engine(EngineLoc::MapStatpanel) => Some("map statpanel".to_owned()),
					Loc::Engine(EngineLoc::MapClientPrep) => Some("map client prep".to_owned()),
					Loc::Engine(EngineLoc::MapWorkerCallbacks) => {
						Some("map worker callbacks".to_owned())
					}
					Loc::Engine(EngineLoc::MapUpdateChunks) => Some("map update chunks".to_owned()),
					Loc::Engine(EngineLoc::MapChangedTurfs) => Some("map changed turfs".to_owned()),
					Loc::Engine(EngineLoc::MapTurfChunkInfo) => {
						Some("map turf chunk info".to_owned())
					}
					Loc::Engine(EngineLoc::MapVisCheck) => Some("map vis check".to_owned()),
					Loc::Engine(EngineLoc::MapTurfLoop) => Some("map turf loop".to_owned()),
					Loc::Engine(EngineLoc::EraseRef) => Some("erase_ref".to_owned()),
					Loc::Engine(EngineLoc::EraseImageRef) => Some("erase_image_ref".to_owned()),
					Loc::Engine(EngineLoc::ScanMem) => Some("scan_mem".to_owned()),
					Loc::Engine(EngineLoc::RebalanceStrings) => {
						Some("rebalance_strings".to_owned())
					}
					Loc::Engine(EngineLoc::TurfSlotGc) => Some("turf_slot_gc".to_owned()),
					Loc::Engine(EngineLoc::PathfindStepDir) => Some("pathfind_step_dir".to_owned()),
					Loc::Engine(EngineLoc::PathfindSetup) => Some("pathfind setup".to_owned()),
					Loc::Engine(EngineLoc::PathfindTileCheck) => {
						Some("pathfind tile check".to_owned())
					}
					Loc::Engine(EngineLoc::PathfindPixelScan) => {
						Some("pathfind pixel scan".to_owned())
					}
					Loc::Engine(EngineLoc::PathfindFallback) => {
						Some("pathfind fallback".to_owned())
					}
					Loc::Engine(EngineLoc::JsonEncode) => Some("json_encode".to_owned()),
					Loc::Engine(EngineLoc::JsonDecode) => Some("json_decode".to_owned()),
					Loc::Engine(EngineLoc::ReplayTick) => Some("replay tick".to_owned()),
					Loc::Engine(EngineLoc::ReplayAtoms) => Some("replay atoms".to_owned()),
					Loc::Engine(EngineLoc::ReplayTurfs) => Some("replay turfs".to_owned()),
					Loc::Engine(EngineLoc::ReplayVis) => Some("replay vis_contents".to_owned()),
					Loc::Engine(EngineLoc::ReplayClients) => Some("replay clients".to_owned()),
					Loc::Engine(EngineLoc::ReplayAnimations) => {
						Some("replay animations".to_owned())
					}
				};
				let path = path.filter(|path| path.starts_with(prefix));
				open.push(path.is_some());
				let Some(path) = path else {
					continue;
				};
				let kind = match kind {
					ZoneKind::Interpreted => "i",
					ZoneKind::Resumed => "r",
					ZoneKind::Jit => "j",
					ZoneKind::Engine => "e",
					ZoneKind::Compile => "c",
					ZoneKind::External => "x",
				};
				out.push(format!("{kind}:{path}{{"));
			}
			// An empty stack means the begin came before the capture's start.
			Record::End { reason } => {
				if open.pop() != Some(true) {
					continue;
				}
				out.push(
					match reason {
						EndReason::Normal => "}",
						EndReason::RuntimeError => "}err",
						EndReason::Restarted => "}restart",
						EndReason::Deopted => "}deopt",
					}
					.to_owned(),
				);
			}
			Record::FrameMark => {}
			// every zone open before it is over
			Record::Gap { .. } => open.clear(),
		}
	}
	out.join(" ")
}

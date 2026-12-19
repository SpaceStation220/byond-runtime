//! The DM-facing controls: start, flush, stop and status for a capture to a
//! `.utracy` file. `byond_tracy.dm` wraps these.

use crate::{
	clock,
	format::{
		CaptureInfo, CatalogEntry, DmeowBuild, NO_LINE, PLOT_FILL, PLOT_STEPS, PlotFormat,
		StopReason,
	},
	install, plots, sections,
	split::{Output, SplitFile},
	writer::{Relocated, Writer},
	zones::{self, Event, RecordingState},
};
use auxtools::{Byond, ProcId};
use rtrb::RingBuffer;
use std::{
	cell::RefCell,
	ffi::{CStr, CString, c_char, c_int},
	fs::{self, File},
	io,
	path::{Path, PathBuf},
	sync::OnceLock,
	time::{SystemTime, UNIX_EPOCH},
};

const DEFAULT_RING_MIB: usize = 64;
const DBG_FILE: u32 = 0x84;
const DBG_LINE: u32 = 0x85;

static DMEOW: OnceLock<DmeowBuild> = OnceLock::new();

struct Capture {
	path: PathBuf,
	ring_capacity: usize,
	/// `None` once the capture ended.
	writer: Option<Writer<Output>>,
	stop_reason: Option<&'static str>,
	total_dropped: u64,
	high_water: usize,
	error: Option<String>,
}

thread_local! {
	static CAPTURE: RefCell<Option<Capture>> = const { RefCell::new(None) };
	static RETURN: RefCell<CString> = RefCell::new(CString::default());
}

pub(crate) fn byond_return(text: String) -> *const c_char {
	RETURN.with(|cell| {
		*cell.borrow_mut() = CString::new(text).unwrap_or_default();
		cell.borrow().as_ptr()
	})
}

pub(crate) fn arg(argc: c_int, argv: *const *const c_char, index: usize) -> String {
	if index >= argc as usize {
		return String::new();
	}
	unsafe { CStr::from_ptr(*argv.add(index)) }
		.to_string_lossy()
		.into_owned()
}

/// dmeow calls this from its init, so the header can say JIT zones may appear
/// and which dmeow build they came from. `built_at` is unix seconds.
pub fn note_linked_into_dmeow(commit: &'static str, built_at: u64) {
	let _ = DMEOW.set(DmeowBuild { commit, built_at });
}

/// Ends the capture with `reason` if its writer is still running. On a write
/// failure the writer already stored why.
fn end(capture: &mut Capture, reason: StopReason, reason_name: &'static str) {
	let Some(writer) = capture.writer.take() else {
		return;
	};
	capture.high_water = writer.high_water();
	let summary = zones::state().stop();
	let result = match summary {
		Some(summary) => {
			capture.total_dropped = summary.total_dropped;
			writer.finish(summary, reason)
		}
		None => Err(writer
			.error()
			.unwrap_or_else(|| "recording stopped on its own".to_owned())),
	};
	match result {
		Ok(()) => capture.stop_reason = Some(reason_name),
		Err(err) => {
			capture.stop_reason = Some("writer_error");
			capture.error = Some(err);
		}
	}
}

/// Notices a writer that failed since the last call.
fn reap(capture: &mut Capture) {
	if capture
		.writer
		.as_ref()
		.is_some_and(|writer| writer.error().is_some())
	{
		end(capture, StopReason::Stopped, "writer_error");
	}
}

fn with_capture<T>(f: impl FnOnce(&mut Option<Capture>) -> T) -> T {
	CAPTURE.with(|cell| {
		let mut capture = cell.borrow_mut();
		if let Some(capture) = capture.as_mut() {
			reap(capture);
		}
		f(&mut capture)
	})
}

fn proc_catalog() -> Vec<CatalogEntry> {
	// no token means auxtools never started, so there are no procs to name
	let Ok(byond) = Byond::try_new() else {
		return Vec::new();
	};
	(0..)
		.map_while(|id| byond.proc_by_id(ProcId::new(id)))
		.map(|proc| {
			let line = match *unsafe { proc.bytecode_ref() } {
				[DBG_FILE, _, DBG_LINE, line, ..] => line,
				_ => NO_LINE,
			};
			CatalogEntry {
				proc_id: proc.id().index(),
				path: proc.path().as_bytes().to_vec(),
				file: proc
					.file_name()
					.map(|name| name.to_bytes())
					.unwrap_or_default(),
				line,
			}
		})
		.collect()
}

pub(crate) fn default_path() -> String {
	let unix_ms = SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.map_or(0, |since| since.as_millis());
	format!("data/profiler/{unix_ms}.utracy")
}

pub(crate) fn is_running() -> bool {
	with_capture(|capture| {
		capture
			.as_ref()
			.is_some_and(|capture| capture.writer.is_some())
	})
}

pub(crate) fn start_capture(
	path: String,
	ring_mib: String,
	split_mib: String,
) -> Result<(), String> {
	if is_running() {
		return Err("a capture is already running".to_owned());
	}
	clock::source()?;
	let ring_mib = match ring_mib.as_str() {
		"" => DEFAULT_RING_MIB,
		text => text
			.parse::<usize>()
			.ok()
			.filter(|&mib| mib > 0)
			.ok_or_else(|| format!("ring size {text:?} is not a positive number of MiB"))?,
	};
	let split_limit = match split_mib.as_str() {
		"" => None,
		text => Some(
			text.parse::<u64>()
				.ok()
				.filter(|&mib| mib > 0)
				.and_then(|mib| mib.checked_mul(1024 * 1024))
				.ok_or_else(|| format!("split size {text:?} is not a positive number of MiB"))?,
		),
	};
	let path = match path.as_str() {
		"" => PathBuf::from(default_path()),
		text => PathBuf::from(text),
	};
	if let Some(parent) = path
		.parent()
		.filter(|parent| !parent.as_os_str().is_empty())
	{
		fs::create_dir_all(parent).map_err(|err| format!("{}: {err}", parent.display()))?;
	}
	let output = match split_limit {
		None => File::create_new(&path).map(Output::Whole),
		Some(limit) => SplitFile::create(&path, limit).map(Output::Split),
	}
	.map_err(|err| format!("{}: {err}", path.display()))?;

	let (byond_version, byond_build) = auxtools::internals::version::get();
	let info = CaptureInfo {
		byond_version,
		byond_build,
		dmeow: DMEOW.get().copied(),
	};
	// 4096 MiB already overflows a 32-bit usize
	let ring_capacity = ring_mib
		.checked_mul(1024 * 1024)
		.ok_or_else(|| format!("a {ring_mib} MiB ring does not fit in memory"))?
		/ size_of::<Event>();
	// rtrb has no fallible constructor, so a size the process cannot allocate
	// still aborts here
	let (producer, consumer) = RingBuffer::new(ring_capacity);
	let writer = Writer::spawn(output, consumer, info, proc_catalog())
		.map_err(|err| format!("could not start the writer thread: {err}"))?;
	zones::state().start(producer);

	with_capture(|capture| {
		*capture = Some(Capture {
			path,
			ring_capacity,
			writer: Some(writer),
			stop_reason: None,
			total_dropped: 0,
			high_water: 0,
			error: None,
		});
	});
	Ok(())
}

// call_ext(dll, "byond_tracy_start")(path, ring_mib, split_mib)
// All optional, "" for the default. `path` defaults to
// `data/profiler/<unix ms>.utracy` and is never overwritten. `ring_mib` is the
// memory for events waiting to be written, 64 by default. `split_mib` writes
// `<path>.001`, `.002`, ... instead of one file, each under that many MiB;
// "" keeps one file. Recording begins at the next tick that starts with no proc
// running. Returns "" or why it failed.
#[unsafe(no_mangle)]
pub extern "C" fn byond_tracy_start(argc: c_int, argv: *const *const c_char) -> *const c_char {
	let result = start_capture(arg(argc, argv, 0), arg(argc, argv, 1), arg(argc, argv, 2));
	byond_return(result.err().unwrap_or_default())
}

pub(crate) fn flush_capture() -> Result<(), String> {
	with_capture(
		|capture| match capture.as_ref().and_then(|capture| capture.writer.as_ref()) {
			Some(writer) => writer.flush(),
			None => Err("no capture is running".to_owned()),
		},
	)
}

// call_ext(dll, "byond_tracy_flush")()
// Blocks until every event recorded before the call is written. Returns "" or
// why it failed.
#[unsafe(no_mangle)]
pub extern "C" fn byond_tracy_flush(_argc: c_int, _argv: *const *const c_char) -> *const c_char {
	byond_return(flush_capture().err().unwrap_or_default())
}

fn copy_file(from: &Path, to: &Path) -> io::Result<()> {
	let mut source = File::open(from)?;
	// create_new keeps "never overwritten" true for the copy too
	let mut target = File::create_new(to)?;
	io::copy(&mut source, &mut target)
		.map(drop)
		.map_err(|copy_err| match fs::remove_file(to) {
			Ok(()) => copy_err,
			Err(remove_err) => io::Error::new(
				copy_err.kind(),
				format!(
					"{copy_err}, and the partial copy at {} could not be deleted: {remove_err}",
					to.display()
				),
			),
		})
}

/// A rename that fails (another drive, usually) falls back to a copy. `Ok`
/// with a note means the file did move but the old copy is still there.
pub(crate) fn move_path(from: &Path, to: &Path) -> Relocated {
	let rename_err = match fs::rename(from, to) {
		Ok(()) => return Ok(None),
		Err(err) => err,
	};
	if let Err(copy_err) = copy_file(from, to) {
		return Err(format!(
			"{}: could not rename ({rename_err}) or copy ({copy_err})",
			to.display()
		));
	}
	Ok(fs::remove_file(from).err().map(|err| {
		format!(
			"moved to {}, but could not delete {}: {err}",
			to.display(),
			from.display()
		)
	}))
}

/// Runs on the writer thread, which is why nothing else holds the file. It is
/// closed before the move because Windows will not rename an open one. A move
/// that fails reopens the old path so the capture carries on there.
fn move_file(file: File, from: &Path, to: &Path) -> io::Result<(File, Relocated)> {
	drop(file);
	let relocated = move_path(from, to);
	let at = if relocated.is_ok() { to } else { from };
	Ok((File::options().append(true).open(at)?, relocated))
}

pub(crate) fn move_capture(path: String) -> Result<(), String> {
	with_capture(|capture| {
		let Some(capture) = capture.as_mut() else {
			return Err("no capture is running".to_owned());
		};
		let Some(writer) = capture.writer.as_ref() else {
			return Err("no capture is running".to_owned());
		};
		if path.is_empty() {
			return Err("a path is required".to_owned());
		}
		let to = PathBuf::from(path);
		if to.exists() {
			return Err(format!("{}: already exists", to.display()));
		}
		if let Some(parent) = to.parent().filter(|parent| !parent.as_os_str().is_empty()) {
			fs::create_dir_all(parent).map_err(|err| format!("{}: {err}", parent.display()))?;
		}
		let (from, target) = (capture.path.clone(), to.clone());
		let moved = writer.relocate(move |output| match output {
			Output::Whole(file) => {
				move_file(file, &from, &target).map(|(file, moved)| (Output::Whole(file), moved))
			}
			Output::Split(split) => split
				.move_to(&target)
				.map(|(split, moved)| (Output::Split(split), moved)),
		})?;
		capture.path = to;
		moved.map_or(Ok(()), Err)
	})
}

// call_ext(dll, "byond_tracy_move")(path)
// Writes out everything recorded so far, moves the file (every part, for a
// split capture) to `path` and keeps recording there. Works across drives.
// `path` is never overwritten. Returns "" or why it failed; a failed move
// leaves the capture running at its old path.
#[unsafe(no_mangle)]
pub extern "C" fn byond_tracy_move(argc: c_int, argv: *const *const c_char) -> *const c_char {
	byond_return(move_capture(arg(argc, argv, 0)).err().unwrap_or_default())
}

pub(crate) fn stop_capture() -> Result<(), String> {
	with_capture(|capture| {
		let Some(capture) = capture.as_mut().filter(|capture| capture.writer.is_some()) else {
			return Err("no capture is running".to_owned());
		};
		end(capture, StopReason::Stopped, "stopped");
		capture.error.clone().map_or(Ok(()), Err)
	})
}

// call_ext(dll, "byond_tracy_stop")()
// Cuts the zones still open, finishes the file, and blocks until it is written.
// The hooks stay in, so a later start works. Returns "" or why it failed.
#[unsafe(no_mangle)]
pub extern "C" fn byond_tracy_stop(_argc: c_int, _argv: *const *const c_char) -> *const c_char {
	byond_return(stop_capture().err().unwrap_or_default())
}

// call_ext(dll, "byond_tracy_status")()
// JSON: state ("idle", "armed", "recording", "stopped"), path, clock ("tsc",
// "os", or null when BYOND_TRACY_CLOCK is bad), stop_reason ("stopped",
// "shutdown", "writer_error" or null), dropped, ring_capacity and
// ring_high_water (both in events), writer_error, skipped_hooks, and on Linux
// turf_slots: the last turf slot hash sample (slots, median, p90, max,
// mean_walk, sample_us) plus gc_runs, the turf_slot_gc runs seen so far.
#[unsafe(no_mangle)]
pub extern "C" fn byond_tracy_status(_argc: c_int, _argv: *const *const c_char) -> *const c_char {
	#[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
	let mut status = with_capture(|capture| {
		let Some(capture) = capture.as_ref() else {
			return serde_json::json!({
				"state": "idle",
				"skipped_hooks": install::skipped_hooks(),
			});
		};
		let (state, high_water) = match &capture.writer {
			None => ("stopped", capture.high_water),
			Some(writer) => {
				let state = match zones::state().recording_state() {
					RecordingState::Armed => "armed",
					RecordingState::Recording => "recording",
					// only a failed writer gets here, and reap caught that
					RecordingState::Off => "stopped",
				};
				(state, writer.high_water())
			}
		};
		serde_json::json!({
			"state": state,
			"path": capture.path.display().to_string(),
			"clock": clock::source().ok().map(clock::Source::name),
			"stop_reason": capture.stop_reason,
			"dropped": capture.total_dropped,
			"ring_capacity": capture.ring_capacity,
			"ring_high_water": high_water,
			"writer_error": capture.error,
			"skipped_hooks": install::skipped_hooks(),
		})
	});
	#[cfg(target_os = "linux")]
	{
		status["turf_slots"] = crate::turf_slots::status();
	}
	byond_return(status.to_string())
}

/// DM hands every argument over as text, and its numbers are floats, so a
/// color or a flag arrives spelled like `16711680` or `1`.
fn number(text: &str, what: &str) -> Result<f64, String> {
	text.trim()
		.parse::<f64>()
		.ok()
		.filter(|value| value.is_finite())
		.ok_or_else(|| format!("{what} {text:?} is not a finite number"))
}

// call_ext(dll, "byond_tracy_plot")(name, value)
// Graphs `value` against `name` under the timeline. Returns "" or why it
// failed. Does nothing while no capture is recording.
#[unsafe(no_mangle)]
pub extern "C" fn byond_tracy_plot(argc: c_int, argv: *const *const c_char) -> *const c_char {
	let name = arg(argc, argv, 0);
	let result = number(&arg(argc, argv, 1), "value").map(|value| plots::plot(&name, value));
	byond_return(result.err().unwrap_or_default())
}

// call_ext(dll, "byond_tracy_plot_config")(name, format, steps, fill, color)
// How a plot is drawn. `format` is "number", "memory" or "percentage"; `steps`
// and `fill` are 0 or 1; `color` is 0xRRGGBB, 0 letting Tracy pick. Returns ""
// or why it failed.
#[unsafe(no_mangle)]
pub extern "C" fn byond_tracy_plot_config(
	argc: c_int,
	argv: *const *const c_char,
) -> *const c_char {
	let name = arg(argc, argv, 0);
	let result = (|| {
		let format = match arg(argc, argv, 1).as_str() {
			"" | "number" => PlotFormat::Number,
			"memory" => PlotFormat::Memory,
			"percentage" => PlotFormat::Percentage,
			other => {
				return Err(format!(
					"format {other:?} is not number, memory or percentage"
				));
			}
		};
		let flag =
			|at, what| number(&arg(argc, argv, at), what).map(|value| u8::from(value != 0.0));
		let flags = (flag(2, "steps")? * PLOT_STEPS) | (flag(3, "fill")? * PLOT_FILL);
		let color = number(&arg(argc, argv, 4), "color")? as u32;
		plots::plot_config(&name, format, flags, color);
		Ok(())
	})();
	byond_return(result.err().unwrap_or_default())
}

// call_ext(dll, "byond_tracy_section")(category, text)
// Leaves whatever band `category` holds and enters one labelled `text`.
#[unsafe(no_mangle)]
pub extern "C" fn byond_tracy_section(argc: c_int, argv: *const *const c_char) -> *const c_char {
	sections::section(&arg(argc, argv, 0), &arg(argc, argv, 1));
	byond_return(String::new())
}

// call_ext(dll, "byond_tracy_section_end")(category)
// Ends `category`'s live band without starting another.
#[unsafe(no_mangle)]
pub extern "C" fn byond_tracy_section_end(
	argc: c_int,
	argv: *const *const c_char,
) -> *const c_char {
	sections::section_end(&arg(argc, argv, 0));
	byond_return(String::new())
}

/// World shutdown or reboot. Without this the last second of events never
/// reaches the file.
pub fn shutdown() {
	with_capture(|capture| {
		if let Some(capture) = capture.as_mut() {
			end(capture, StopReason::Shutdown, "shutdown");
		}
	});
}

#[cfg(test)]
mod tests {
	use super::*;
	use std::{env, io::Write, process};

	fn scratch(name: &str) -> PathBuf {
		let dir = env::temp_dir().join(format!("byond_tracy_move_{}_{name}", process::id()));
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		dir
	}

	fn open_for_append(path: &Path) -> File {
		File::options().append(true).open(path).unwrap()
	}

	#[test]
	fn a_moved_file_keeps_its_bytes_and_keeps_growing() {
		let dir = scratch("moved");
		let (from, to) = (dir.join("a.utracy"), dir.join("b.utracy"));
		fs::write(&from, b"head").unwrap();

		let (mut file, relocated) = move_file(open_for_append(&from), &from, &to).unwrap();
		file.write_all(b"tail").unwrap();

		assert_eq!(relocated, Ok(None));
		assert_eq!(fs::read(&to).unwrap(), b"headtail");
		assert!(!from.exists());
		let _ = fs::remove_dir_all(dir);
	}

	/// The parent of `to` does not exist, so the rename and the copy both fail.
	#[test]
	fn a_failed_move_keeps_growing_the_old_file() {
		let dir = scratch("failed");
		let (from, to) = (dir.join("a.utracy"), dir.join("nope").join("b.utracy"));
		fs::write(&from, b"head").unwrap();

		let (mut file, relocated) = move_file(open_for_append(&from), &from, &to).unwrap();
		file.write_all(b"tail").unwrap();

		assert!(relocated.is_err());
		assert_eq!(fs::read(&from).unwrap(), b"headtail");
		assert!(!to.exists());
		let _ = fs::remove_dir_all(dir);
	}

	/// The fallback for a rename that cannot cross drives, which no test here
	/// can force through `move_file`.
	#[test]
	fn copying_never_overwrites_a_file_already_there() {
		let dir = scratch("copied");
		let (from, to, taken) = (dir.join("a"), dir.join("b"), dir.join("c"));
		fs::write(&from, b"head").unwrap();
		fs::write(&taken, b"mine").unwrap();

		copy_file(&from, &to).unwrap();
		let refused = copy_file(&from, &taken).unwrap_err();

		assert_eq!(fs::read(&to).unwrap(), b"head");
		assert_eq!(refused.kind(), io::ErrorKind::AlreadyExists);
		assert_eq!(fs::read(&taken).unwrap(), b"mine");
		let _ = fs::remove_dir_all(dir);
	}
}

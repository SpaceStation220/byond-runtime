use log::{Level, Log, Metadata, Record};
use parking_lot::Mutex;
use std::{
	collections::VecDeque,
	fmt::{Arguments, Write as _},
	sync::OnceLock,
};
// Only the Windows sink uses these - on Linux `output_debug_text` is an
// `eprintln!` and importing them unconditionally warns.
#[cfg(windows)]
use std::{ffi::CString, os::raw::c_char};

const DEBUG_CAPACITY: usize = 200;
const DEFAULT_LOG_TARGET: &str = "byond_heap";

/// Line prefix for the debug buffer. Each consumer cdylib statically links its
/// own copy of this crate, so this is per-DLL state - `datum_refscanner` sets
/// it to its own name at init and keeps the exact `refscanner_get_debug` output
/// shape it had before this code moved out of it.
static LOG_TARGET: OnceLock<&'static str> = OnceLock::new();

/// Name this tool in every debug line. First call wins; later calls are
/// ignored, so a consumer can call it unconditionally at init.
pub fn set_target(target: &'static str) {
	let _ = LOG_TARGET.set(target);
}

fn log_target() -> &'static str {
	LOG_TARGET.get().copied().unwrap_or(DEFAULT_LOG_TARGET)
}

#[cfg(windows)]
unsafe extern "system" {
	fn OutputDebugStringA(lp_output_string: *const c_char);
}

pub static LOGGER: HeapLogger = HeapLogger {
	buffer: Mutex::new(DebugBuffer::new()),
};

pub struct HeapLogger {
	buffer: Mutex<DebugBuffer>,
}

impl Log for HeapLogger {
	fn enabled(&self, metadata: &Metadata<'_>) -> bool {
		metadata.level() <= Level::Debug
	}

	fn log(&self, record: &Record<'_>) {
		if !self.enabled(record.metadata()) {
			return;
		}

		let line = format!("{}: {}", log_target(), record.args());
		let debug_text = line.replace('\0', "?") + "\n";
		self.buffer.lock().push(line);
		output_debug_text(debug_text);
	}

	fn flush(&self) {}
}

pub fn debug(arguments: Arguments<'_>) {
	let metadata = Metadata::builder()
		.level(Level::Debug)
		.target(log_target())
		.build();
	if !LOGGER.enabled(&metadata) {
		return;
	}

	let record = Record::builder().metadata(metadata).args(arguments).build();
	LOGGER.log(&record);
}

pub fn drain() -> Option<String> {
	LOGGER.buffer.lock().drain()
}

pub fn clear() {
	LOGGER.buffer.lock().clear();
}

fn output_debug_text(debug_text: String) {
	#[cfg(windows)]
	if let Ok(cstr) = CString::new(debug_text) {
		unsafe {
			OutputDebugStringA(cstr.as_ptr());
		}
	}
	#[cfg(not(windows))]
	eprint!("{debug_text}");
}

struct DebugBuffer {
	lines: VecDeque<String>,
}

impl DebugBuffer {
	const fn new() -> Self {
		Self {
			lines: VecDeque::new(),
		}
	}

	fn push(&mut self, line: String) {
		if self.lines.len() == DEBUG_CAPACITY {
			self.lines.pop_front();
		}
		self.lines.push_back(line);
	}

	fn drain(&mut self) -> Option<String> {
		if self.lines.is_empty() {
			return None;
		}

		let mut output = String::new();
		for line in self.lines.drain(..) {
			let _ = writeln!(output, "{line}");
		}
		Some(output)
	}

	fn clear(&mut self) {
		self.lines.clear();
	}
}

#[cfg(test)]
mod tests {
	use super::{DEBUG_CAPACITY, DEFAULT_LOG_TARGET, DebugBuffer, HeapLogger};
	use log::{Level, Log, Record};
	use parking_lot::Mutex;

	#[test]
	fn debug_buffer_keeps_the_newest_lines_in_order() {
		let mut buffer = DebugBuffer::new();
		for index in 0..DEBUG_CAPACITY + 3 {
			buffer.push(format!("line {index}"));
		}

		let output = buffer.drain().unwrap();
		let lines: Vec<&str> = output.lines().collect();
		assert_eq!(lines.len(), DEBUG_CAPACITY);
		assert_eq!(lines.first(), Some(&"line 3"));
		assert_eq!(lines.last(), Some(&"line 202"));
		assert!(buffer.drain().is_none());
	}

	#[test]
	fn clearing_discards_buffered_lines() {
		let mut buffer = DebugBuffer::new();
		buffer.push("line".to_string());
		buffer.clear();

		assert!(buffer.drain().is_none());
	}

	#[test]
	fn logger_preserves_the_debug_export_line_shape() {
		let logger = HeapLogger {
			buffer: Mutex::new(DebugBuffer::new()),
		};
		logger.log(
			&Record::builder()
				.level(Level::Debug)
				.args(format_args!("message {}", 7))
				.build(),
		);

		// `set_target` is a process-wide OnceLock, so this asserts the default
		// rather than racing whichever test called it first. The `<target>:
		// <line>` shape is the part `refscanner_get_debug` actually depends
		// on.
		assert_eq!(
			logger.buffer.lock().drain().as_deref(),
			Some(format!("{DEFAULT_LOG_TARGET}: message 7\n").as_str())
		);
	}
}

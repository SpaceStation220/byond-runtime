//! Raw timestamps, and the calibration a capture header needs to turn them into
//! nanoseconds. They come from the TSC unless `BYOND_TRACY_CLOCK=os` or
//! `byond-runtime.toml`'s `[tracy] clock = "os"` asks for the OS monotonic
//! clock. `calibrate` is copied from dmeow's `runtime/timer.rs`; dmeow depends
//! on this crate, so it cannot go the other way.

use serde::Deserialize;
use std::{
	env::{self, VarError},
	fs, io,
	path::Path,
	sync::OnceLock,
	time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const CALIBRATION: Duration = Duration::from_millis(50);
const OVERRIDE: &str = "BYOND_TRACY_CLOCK";
const CONFIG_FILE: &str = "byond-runtime.toml";

#[derive(Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct RuntimeConfig {
	#[serde(default)]
	tracy: TracyConfig,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct TracyConfig {
	clock: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
	/// `_rdtsc`, calibrated against `Instant`.
	Tsc,
	/// `Instant` in nanoseconds: `CLOCK_MONOTONIC` on Linux, which reads
	/// kvm-clock on a KVM guest, and QPC on Windows.
	Os,
}

impl Source {
	pub fn name(self) -> &'static str {
		match self {
			Source::Tsc => "tsc",
			Source::Os => "os",
		}
	}
}

/// Picked on the first read and never again, so every timestamp in the process
/// comes from one clock. A mid-process switch put an event stamped on the other
/// clock at the front of a capture, and Tracy dropped every zone after it.
static SOURCE: OnceLock<Result<Source, String>> = OnceLock::new();

pub fn source() -> Result<Source, &'static str> {
	match SOURCE.get_or_init(pick) {
		Ok(source) => Ok(*source),
		Err(err) => Err(err),
	}
}

fn pick() -> Result<Source, String> {
	let env_val = match env::var(OVERRIDE) {
		Ok(value) => Some(value),
		Err(VarError::NotPresent) => None,
		Err(VarError::NotUnicode(_)) => {
			return Err(format!("{OVERRIDE} is set but is not valid UTF-8"));
		}
	};
	let cfg = load_config_from_path(Path::new(CONFIG_FILE))?;
	resolve_clock(env_val.as_deref(), &cfg)
}

fn load_config_from_path(path: &Path) -> Result<TracyConfig, String> {
	let text = match fs::read_to_string(path) {
		Ok(text) => text,
		Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(TracyConfig::default()),
		Err(err) => return Err(format!("{}: {err}", path.display())),
	};
	parse_config(&text).map_err(|err| format!("{}: {err}", path.display()))
}

fn parse_config(text: &str) -> Result<TracyConfig, toml::de::Error> {
	let root: RuntimeConfig = toml::from_str(text)?;
	Ok(root.tracy)
}

fn resolve_clock(env_val: Option<&str>, cfg: &TracyConfig) -> Result<Source, String> {
	match env_val {
		Some("tsc") => Ok(Source::Tsc),
		Some("os") => Ok(Source::Os),
		Some("") | None => match cfg.clock.as_deref() {
			None | Some("") | Some("tsc") => Ok(Source::Tsc),
			Some("os") => Ok(Source::Os),
			Some(other) => Err(format!(
				"{CONFIG_FILE}: tracy.clock must be tsc or os, not {other:?}"
			)),
		},
		Some(_) => Err(format!("{OVERRIDE} is set but is not tsc or os")),
	}
}

#[cfg(test)]
pub fn use_for_test(source: Source) {
	SOURCE.set(Ok(source)).unwrap();
}

#[inline]
pub fn now() -> u64 {
	match source() {
		Ok(Source::Os) => os_now(),
		// a bad override stops every capture from starting, so what this reads
		// then never reaches a file
		Ok(Source::Tsc) | Err(_) => {
			// SAFETY: this crate only builds for i686, and every x86 CPU BYOND
			// runs on has had RDTSC since the Pentium
			unsafe { std::arch::x86::_rdtsc() }
		}
	}
}

/// Correct everywhere, and on a KVM guest usually served without entering the
/// kernel, but still slower than RDTSC. On a VM whose OS clock sits on HPET or
/// the ACPI timer a read costs around a microsecond, so every recorded proc
/// call gets that much slower.
fn os_now() -> u64 {
	static EPOCH: OnceLock<Instant> = OnceLock::new();
	EPOCH.get_or_init(Instant::now).elapsed().as_nanos() as u64
}

pub struct Calibration {
	pub ns_per_tsc: f64,
	pub resolution_ns: u64,
	pub epoch_unix_ns: u64,
	pub epoch_tsc: u64,
}

/// Spins for 50ms on the TSC, so it runs on the writer thread and never on
/// BYOND's.
pub fn calibrate() -> Calibration {
	let ns_per_tsc = match source() {
		Ok(Source::Os) => 1.0,
		Ok(Source::Tsc) | Err(_) => {
			let wall_start = Instant::now();
			let tsc_start = now();
			while wall_start.elapsed() < CALIBRATION {
				std::hint::spin_loop();
			}
			let elapsed_ns = wall_start.elapsed().as_nanos() as f64;
			let ticks = now().wrapping_sub(tsc_start).max(1) as f64;
			elapsed_ns / ticks
		}
	};

	let mut best = u64::MAX;
	let mut previous = now();
	for _ in 0..2_000 {
		let current = now();
		let delta = current.wrapping_sub(previous);
		previous = current;
		if delta > 0 {
			best = best.min(delta);
		}
	}
	let resolution_ns = ((best as f64 * ns_per_tsc) as u64).max(1);

	let epoch_unix_ns = SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.map_or(0, |since| since.as_nanos() as u64);
	Calibration {
		ns_per_tsc,
		resolution_ns,
		epoch_unix_ns,
		epoch_tsc: now(),
	}
}

#[cfg(test)]
mod tests {
	use super::{Source, load_config_from_path, parse_config, resolve_clock};
	use std::path::Path;

	#[test]
	fn missing_file_defaults_to_tsc() {
		let cfg = load_config_from_path(Path::new("nonexistent-byond-runtime-tracy.toml")).unwrap();
		assert_eq!(resolve_clock(None, &cfg).unwrap(), Source::Tsc);
	}

	#[test]
	fn parses_tracy_clock_and_ignores_speedups_section() {
		let cfg = parse_config(
			r#"
			[speedups]
			procshare = "off"

			[tracy]
			clock = "os"
			"#,
		)
		.unwrap();
		assert_eq!(resolve_clock(None, &cfg).unwrap(), Source::Os);
		assert_eq!(resolve_clock(Some(""), &cfg).unwrap(), Source::Os);
		assert_eq!(resolve_clock(Some("tsc"), &cfg).unwrap(), Source::Tsc);
	}

	#[test]
	fn ignores_unknown_keys_and_rejects_bad_clock() {
		let cfg = parse_config("[trcay]\nclock = \"os\"\n[tracy]\nfuture-key = true\n").unwrap();
		assert_eq!(resolve_clock(None, &cfg).unwrap(), Source::Tsc);
		let bad = parse_config("[tracy]\nclock = \"hpet\"\n").unwrap();
		assert!(resolve_clock(None, &bad).is_err());
	}
}

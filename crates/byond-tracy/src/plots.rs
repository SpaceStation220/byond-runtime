//! Plot samples and their configs, waiting for the writer.
//!
//! A plot is a number graphed under the timeline. Callers name it with a
//! string; the name is interned to a small id here so the file carries the
//! string once and DM stores nothing.

use crate::{
	clock,
	format::{PLOT_FILL, PlotFormat},
	workers,
};
use std::sync::{Mutex, MutexGuard};

/// Samples waiting for the writer. Losing one loses a point on a graph and
/// nothing else, so past this they are counted and thrown away.
pub(crate) const MAX_SAMPLES: usize = 1024;
/// Distinct plot names one process may ever use. Names come from DM, so an
/// accidentally unique name per tick would otherwise grow this forever.
const MAX_PLOTS: usize = 256;

struct Plot {
	name: String,
	format: PlotFormat,
	flags: u8,
	color: u32,
}

pub struct Sample {
	pub ts: u64,
	pub plot_id: u16,
	pub value: f64,
}

struct Registry {
	plots: Vec<Plot>,
	/// Configs the capture running now has not written yet.
	unwritten: Vec<u16>,
	samples: Vec<(u32, Sample)>,
	samples_dropped: u64,
}

static REGISTRY: Mutex<Registry> = Mutex::new(Registry {
	plots: Vec::new(),
	unwritten: Vec::new(),
	samples: Vec::new(),
	samples_dropped: 0,
});

/// A new capture has to be told about every plot again, and must never see the
/// samples the last one left behind.
pub(crate) fn reset() {
	let mut registry = REGISTRY.lock().unwrap();
	registry.samples.clear();
	registry.samples_dropped = 0;
	registry.unwritten = (0..registry.plots.len() as u16).collect();
}

/// What one of the writer's passes takes.
pub struct Pending {
	pub configs: Vec<(u16, PlotFormat, u8, u32, String)>,
	pub samples: Vec<(u32, Sample)>,
	pub samples_dropped: u64,
}

pub fn take() -> Pending {
	let mut registry = REGISTRY.lock().unwrap();
	let unwritten = std::mem::take(&mut registry.unwritten);
	let configs = unwritten
		.iter()
		.filter_map(|&id| {
			let plot = registry.plots.get(usize::from(id))?;
			Some((id, plot.format, plot.flags, plot.color, plot.name.clone()))
		})
		.collect();
	Pending {
		configs,
		samples: std::mem::take(&mut registry.samples),
		samples_dropped: std::mem::take(&mut registry.samples_dropped),
	}
}

/// A linear scan rather than a map: `MAX_PLOTS` is small, and plots are called
/// a handful of times a tick at most.
///
/// `None` once `MAX_PLOTS` distinct names have been handed out.
fn intern(registry: &mut MutexGuard<'_, Registry>, name: &str) -> Option<u16> {
	if let Some(at) = registry.plots.iter().position(|plot| plot.name == name) {
		return Some(at as u16);
	}
	if registry.plots.len() >= MAX_PLOTS {
		return None;
	}
	let id = registry.plots.len() as u16;
	registry.plots.push(Plot {
		name: name.to_owned(),
		format: PlotFormat::Number,
		flags: PLOT_FILL,
		color: 0,
	});
	registry.unwritten.push(id);
	Some(id)
}

/// Graph `value` against `name` at the moment of the call. A non-finite value
/// is dropped: Tracy throws those away on its own side, so writing one only
/// costs bytes.
///
/// One producer per plot. Samples for one name have to arrive in increasing
/// time order, and the file says so - Tracy appends them without sorting.
pub fn plot(name: &str, value: f64) {
	if workers::generation() == 0 || !value.is_finite() {
		return;
	}
	let Some(thread) = workers::current_thread_id() else {
		return;
	};
	let mut registry = REGISTRY.lock().unwrap();
	let Some(plot_id) = intern(&mut registry, name) else {
		return;
	};
	if registry.samples.len() >= MAX_SAMPLES {
		registry.samples_dropped += 1;
		return;
	}
	// under the lock, so two threads cannot stamp their samples out of order
	let ts = clock::now();
	registry
		.samples
		.push((thread, Sample { ts, plot_id, value }));
}

/// How `name` is drawn. Without this a plot is a filled line of plain numbers
/// in a color Tracy picks.
pub fn plot_config(name: &str, format: PlotFormat, flags: u8, color: u32) {
	if workers::generation() == 0 {
		return;
	}
	let mut registry = REGISTRY.lock().unwrap();
	let Some(id) = intern(&mut registry, name) else {
		return;
	};
	let Some(plot) = registry.plots.get_mut(usize::from(id)) else {
		return;
	};
	plot.format = format;
	plot.flags = flags;
	plot.color = color;
	if !registry.unwritten.contains(&id) {
		registry.unwritten.push(id);
	}
}

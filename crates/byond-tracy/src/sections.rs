//! Section bands and their categories, waiting for the writer.
//!
//! A section is a named band drawn above the zones: which A/B window was live,
//! which subsystem was firing. Each category is one row of bands, and the API
//! is a switch rather than raw enter/leave, so a caller stores no ids and the
//! open set lives here.

use crate::{clock, workers};
use std::sync::{Mutex, MutexGuard};

/// Enters and leaves waiting for the writer. Losing one loses a band, and the
/// reader refuses a leave whose enter it never saw, so a drop cannot leave a
/// band open on the wrong id.
pub(crate) const MAX_EVENTS: usize = 1024;
/// Distinct category names one process may ever use.
const MAX_CATEGORIES: usize = 64;

pub enum SectionEvent {
	Enter {
		ts: u64,
		id: u32,
		category: u16,
		text: String,
	},
	Leave {
		ts: u64,
		id: u32,
	},
}

struct Registry {
	categories: Vec<String>,
	/// Setups the capture running now has not written yet.
	unwritten: Vec<u16>,
	/// The live band per category, by section id.
	open: Vec<(u16, u32)>,
	next_id: u32,
	events: Vec<(u32, SectionEvent)>,
	events_dropped: u64,
}

static REGISTRY: Mutex<Registry> = Mutex::new(Registry {
	categories: Vec::new(),
	unwritten: Vec::new(),
	open: Vec::new(),
	next_id: 0,
	events: Vec::new(),
	events_dropped: 0,
});

/// Clearing `open` is what stops a band entered before this capture started
/// from writing a leave with no enter.
pub(crate) fn reset() {
	let mut registry = REGISTRY.lock().unwrap();
	registry.events.clear();
	registry.events_dropped = 0;
	registry.open.clear();
	registry.next_id = 0;
	registry.unwritten = (0..registry.categories.len() as u16).collect();
}

/// What one of the writer's passes takes.
pub struct Pending {
	pub setups: Vec<(u16, String)>,
	pub events: Vec<(u32, SectionEvent)>,
	pub events_dropped: u64,
}

pub fn take() -> Pending {
	let mut registry = REGISTRY.lock().unwrap();
	let unwritten = std::mem::take(&mut registry.unwritten);
	let setups = unwritten
		.iter()
		.filter_map(|&id| Some((id, registry.categories.get(usize::from(id))?.clone())))
		.collect();
	Pending {
		setups,
		events: std::mem::take(&mut registry.events),
		events_dropped: std::mem::take(&mut registry.events_dropped),
	}
}

/// `None` once `MAX_CATEGORIES` distinct names have been handed out.
fn intern(registry: &mut MutexGuard<'_, Registry>, name: &str) -> Option<u16> {
	if let Some(at) = registry.categories.iter().position(|held| held == name) {
		return Some(at as u16);
	}
	if registry.categories.len() >= MAX_CATEGORIES {
		return None;
	}
	let id = registry.categories.len() as u16;
	registry.categories.push(name.to_owned());
	registry.unwritten.push(id);
	Some(id)
}

/// Pushes the leave for whatever band `category` holds, if any. The caller has
/// already checked there is room.
fn leave_open(registry: &mut MutexGuard<'_, Registry>, thread: u32, category: u16, ts: u64) {
	let Some(at) = registry.open.iter().position(|(held, _)| *held == category) else {
		return;
	};
	let (_, id) = registry.open.swap_remove(at);
	registry
		.events
		.push((thread, SectionEvent::Leave { ts, id }));
}

/// Leave whatever band `category` holds and enter a new one labelled `text`.
///
/// Bands in one category cannot nest, since entering a second one ends the
/// first. Different categories overlap freely.
pub fn section(category: &str, text: &str) {
	if workers::generation() == 0 {
		return;
	}
	let Some(thread) = workers::current_thread_id() else {
		return;
	};
	let mut registry = REGISTRY.lock().unwrap();
	let Some(category) = intern(&mut registry, category) else {
		return;
	};
	// Room for the leave and the enter together, so a half-applied switch never
	// leaves the open set disagreeing with the file.
	if registry.events.len() + 2 > MAX_EVENTS {
		registry.events_dropped += 1;
		return;
	}
	let ts = clock::now();
	leave_open(&mut registry, thread, category, ts);
	let id = registry.next_id;
	registry.next_id += 1;
	registry.open.push((category, id));
	registry.events.push((thread, SectionEvent::Enter {
		ts,
		id,
		category,
		text: text.to_owned(),
	}));
}

/// End `category`'s live band without starting another.
pub fn section_end(category: &str) {
	if workers::generation() == 0 {
		return;
	}
	let Some(thread) = workers::current_thread_id() else {
		return;
	};
	let mut registry = REGISTRY.lock().unwrap();
	let Some(category) = intern(&mut registry, category) else {
		return;
	};
	if registry.events.len() >= MAX_EVENTS {
		registry.events_dropped += 1;
		return;
	}
	let ts = clock::now();
	leave_open(&mut registry, thread, category, ts);
}

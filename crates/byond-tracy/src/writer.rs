//! The thread that owns a capture's file: drains the ring, packs records into
//! zstd chunks, and writes them. BYOND's thread never touches the disk.

use crate::{
	clock, external,
	format::{
		self, CaptureInfo, CatalogEntry, Chunks, GAME_THREAD_ID, Records, Severity, StopReason,
	},
	plots,
	sections::{self, SectionEvent},
	workers,
	zones::{Event, Loc, Record, StopSummary},
};
use rtrb::Consumer;
use std::{
	collections::HashSet,
	io::{self, Write},
	sync::{
		Arc, Mutex,
		atomic::{AtomicUsize, Ordering},
		mpsc::{self, Receiver, RecvTimeoutError, Sender},
	},
	thread,
	time::{Duration, Instant},
};

const DRAIN_INTERVAL: Duration = Duration::from_millis(1);
/// A quiet capture still reaches the disk this often, so a crash loses at most
/// this much.
const IDLE_WRITE: Duration = Duration::from_secs(1);

/// What a relocation reports. `Ok(Some(why))` means the file did move and
/// something minor was left behind; `Err` means it did not move.
pub type Relocated = Result<Option<String>, String>;

type Relocate<W> = Box<dyn FnOnce(W) -> io::Result<(W, Relocated)> + Send>;

enum Control<W> {
	Flush(Sender<()>),
	Relocate(Relocate<W>, Sender<Relocated>),
	Finish(StopSummary, StopReason, Sender<()>),
}

#[derive(Default)]
struct Shared {
	error: Mutex<Option<String>>,
	high_water: AtomicUsize,
}

pub struct Writer<W> {
	control: Sender<Control<W>>,
	shared: Arc<Shared>,
	thread: Option<thread::JoinHandle<()>>,
}

impl<W: Write + Send + 'static> Writer<W> {
	/// The thread writes the header, then the whole catalog, then events.
	pub fn spawn(
		out: W,
		consumer: Consumer<Event>,
		info: CaptureInfo,
		catalog: Vec<CatalogEntry>,
	) -> io::Result<Self> {
		let (control, receiver) = mpsc::channel();
		let shared = Arc::new(Shared::default());
		let thread_shared = Arc::clone(&shared);
		let thread = thread::Builder::new()
			.name("byond_tracy writer".to_owned())
			.spawn(move || {
				if let Err(err) = run(out, consumer, &info, catalog, &receiver, &thread_shared) {
					*thread_shared.error.lock().unwrap() = Some(err.to_string());
				}
			})?;
		Ok(Self {
			control,
			shared,
			thread: Some(thread),
		})
	}

	/// Returns once everything pushed before the call has been handed to the
	/// OS.
	pub fn flush(&self) -> Result<(), String> {
		let (reply, done) = mpsc::channel();
		self.request(Control::Flush(reply), &done)
	}

	/// Writes out everything so far, then runs `move_out` on the output. It
	/// returns the output to carry on with, so a failed move can hand back the
	/// old one. An `Err` from it ends the capture, since nothing is left to
	/// write to; the inner `Relocated` is the move's own answer and recording
	/// goes on.
	pub fn relocate(
		&self,
		move_out: impl FnOnce(W) -> io::Result<(W, Relocated)> + Send + 'static,
	) -> Relocated {
		let (reply, done) = mpsc::channel();
		if self
			.control
			.send(Control::Relocate(Box::new(move_out), reply))
			.is_ok()
			&& let Ok(relocated) = done.recv()
		{
			return relocated;
		}
		Err(self
			.error()
			.unwrap_or_else(|| "the writer thread exited".to_owned()))
	}

	/// Write the end of the file and wait for the thread to exit.
	pub fn finish(mut self, summary: StopSummary, reason: StopReason) -> Result<(), String> {
		let (reply, done) = mpsc::channel();
		let result = self.request(Control::Finish(summary, reason, reply), &done);
		if let Some(thread) = self.thread.take() {
			let _ = thread.join();
		}
		result
	}

	fn request(&self, message: Control<W>, done: &Receiver<()>) -> Result<(), String> {
		// Either fails only once the thread exited, and it only exits early
		// after storing an error.
		if self.control.send(message).is_ok() && done.recv().is_ok() {
			return Ok(());
		}
		Err(self
			.error()
			.unwrap_or_else(|| "the writer thread exited".to_owned()))
	}

	pub fn error(&self) -> Option<String> {
		self.shared.error.lock().unwrap().clone()
	}

	/// Most events ever waiting in the ring at once.
	pub fn high_water(&self) -> usize {
		self.shared.high_water.load(Ordering::Relaxed)
	}
}

fn run<W: Write>(
	out: W,
	mut consumer: Consumer<Event>,
	info: &CaptureInfo,
	catalog: Vec<CatalogEntry>,
	control: &Receiver<Control<W>>,
	shared: &Shared,
) -> io::Result<()> {
	let calibration = clock::calibrate();
	let mut out = out;
	out.write_all(&format::header(info, &calibration))?;

	let mut chunks = Chunks::new(out)?;
	for entry in &catalog {
		chunks.raw.catalog_entry(entry);
		chunks.write_if_full()?;
	}
	chunks.write()?;
	drop(catalog);

	// Errors while a request waits are stored here, before its reply sender
	// drops, so the caller reads the real error rather than none yet.
	let store = |err: &io::Error| *shared.error.lock().unwrap() = Some(err.to_string());
	let mut last_write = Instant::now();
	// Records belong to the game thread until a ThreadContext says otherwise.
	let mut current = GAME_THREAD_ID;
	let mut named = HashSet::new();
	loop {
		let message = control.recv_timeout(DRAIN_INTERVAL);
		drain(&mut consumer, &mut chunks, shared, &mut current, &mut named).inspect_err(store)?;
		match message {
			Ok(Control::Flush(reply)) => {
				chunks
					.write()
					.and_then(|()| chunks.out.flush())
					.inspect_err(store)?;
				last_write = Instant::now();
				let _ = reply.send(());
			}
			Ok(Control::Relocate(move_out, reply)) => {
				chunks
					.write()
					.and_then(|()| chunks.out.flush())
					.inspect_err(store)?;
				// Only an output that cannot be handed back at all ends the
				// capture. A failed move comes back through `reply`.
				let (moved, relocated) = chunks.map_out(move_out).inspect_err(store)?;
				chunks = moved;
				last_write = Instant::now();
				let _ = reply.send(relocated);
			}
			Ok(Control::Finish(summary, reason, reply)) => {
				finish(&mut chunks.raw, &summary, reason, current);
				chunks
					.write()
					.and_then(|()| chunks.out.flush())
					.inspect_err(store)?;
				let _ = reply.send(());
				return Ok(());
			}
			Err(RecvTimeoutError::Timeout) => {
				if !chunks.raw.is_empty() && last_write.elapsed() >= IDLE_WRITE {
					chunks.write()?;
					last_write = Instant::now();
				}
			}
			// The Writer was dropped without finishing. Keep what we have.
			Err(RecvTimeoutError::Disconnected) => {
				chunks.write()?;
				return chunks.out.flush();
			}
		}
	}
}

fn drain<W: Write>(
	consumer: &mut Consumer<Event>,
	chunks: &mut Chunks<W>,
	shared: &Shared,
	current: &mut u32,
	named: &mut HashSet<u32>,
) -> io::Result<()> {
	let available = consumer.slots();
	shared.high_water.fetch_max(available, Ordering::Relaxed);
	if available > 0 {
		switch_to(&mut chunks.raw, current, GAME_THREAD_ID);
	}
	// Only what is there now, so a busy game thread cannot keep this loop from
	// ever getting back to a flush or finish request.
	for event in (0..available).map_while(|_| consumer.pop().ok()) {
		// The game thread interned the name before it pushed this zone, so the
		// table already has it.
		if let Record::Begin {
			loc: Loc::External(id),
			..
		} = event.record
			&& named.insert(id)
		{
			let (library, function) = external::name_of(id);
			chunks.raw.external_name(id, &library, &function);
		}
		chunks.raw.event(&event);
		chunks.write_if_full()?;
	}
	drain_shared(chunks, current)
}

/// Everything the game thread's ring cannot carry: worker zones, messages,
/// plot samples and section bands. Sorted by thread so one ThreadContext
/// covers a run of records rather than one event.
fn drain_shared<W: Write>(chunks: &mut Chunks<W>, current: &mut u32) -> io::Result<()> {
	let mut pending = workers::take();
	let mut plots = plots::take();
	let mut sections = sections::take();
	for (id, name) in pending.names {
		chunks.raw.thread_name(id, &name);
		chunks.write_if_full()?;
	}
	// Both carry no timestamp and go first, so a config always precedes its
	// first sample and a category always precedes its first band.
	for (id, format, flags, color, name) in plots.configs {
		chunks.raw.plot_config(id, format, flags, color, &name);
		chunks.write_if_full()?;
	}
	for (id, name) in sections.setups {
		chunks.raw.section_setup(id, &name);
		chunks.write_if_full()?;
	}
	pending.events.sort_by_key(|(id, _)| *id);
	for (id, event) in pending.events {
		switch_to(&mut chunks.raw, current, id);
		chunks.raw.event(&event);
		chunks.write_if_full()?;
	}
	// Order against the events above does not matter: a message's timestamp
	// reaches Tracy whole rather than against the zone before it.
	for (id, message) in pending.messages {
		switch_to(&mut chunks.raw, current, id);
		chunks
			.raw
			.message(message.ts, message.severity, &message.text);
		chunks.write_if_full()?;
	}
	// Samples for one plot are already in increasing time order, and this keeps
	// them that way: the vector comes out in push order.
	for (id, sample) in plots.samples {
		switch_to(&mut chunks.raw, current, id);
		chunks
			.raw
			.plot_sample(sample.ts, sample.plot_id, sample.value);
		chunks.write_if_full()?;
	}
	for (id, event) in sections.events {
		switch_to(&mut chunks.raw, current, id);
		match event {
			SectionEvent::Enter {
				ts,
				id,
				category,
				text,
			} => chunks.raw.section_enter(ts, id, category, &text),
			SectionEvent::Leave { ts, id } => chunks.raw.section_leave(ts, id),
		}
		chunks.write_if_full()?;
	}
	// Without this a thinned-out log reads as a quiet session.
	let dropped = [
		(std::mem::take(&mut pending.messages_dropped), "messages"),
		(std::mem::take(&mut plots.samples_dropped), "plot samples"),
		(std::mem::take(&mut sections.events_dropped), "sections"),
	];
	for (count, what) in dropped.into_iter().filter(|(count, _)| *count > 0) {
		switch_to(&mut chunks.raw, current, GAME_THREAD_ID);
		chunks.raw.message(
			clock::now(),
			Severity::Warning,
			&format!("byond_tracy threw away {count} {what}"),
		);
		chunks.write_if_full()?;
	}
	Ok(())
}

fn switch_to(raw: &mut Records, current: &mut u32, thread_id: u32) {
	if *current == thread_id {
		return;
	}
	raw.thread_context(thread_id);
	*current = thread_id;
}

fn finish(raw: &mut Records, summary: &StopSummary, reason: StopReason, mut current: u32) {
	// The cuts below and the summary are the game thread's, and the last run
	// drained may not have been.
	switch_to(raw, &mut current, GAME_THREAD_ID);
	match summary.drops {
		// The gap closes every open zone itself.
		Some(drops) => raw.event(&Event {
			ts: summary.ts,
			record: Record::Gap {
				ts_start: drops.ts_start,
				dropped: drops.dropped,
				frames_dropped: drops.frames_dropped,
			},
		}),
		None => (0..summary.open_zones).for_each(|_| raw.cut(summary.ts)),
	}
	raw.end_of_capture(summary.ts, summary.total_dropped, reason);
}

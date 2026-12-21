// SPDX-License-Identifier: MPL-2.0

//! Flat tile-grid A* search, reusable workspace, and check-mode path verifier.

use super::{Bail, Targets, Value, byond_bridge::check_tile_passable};
use std::{cmp::Ordering, collections::BinaryHeap, ffi::c_void};

const NODE_CAP: u32 = 1000;
const MAX_WINDOW: i32 = 257;

const STATE_UNSEEN: u8 = 0;
const STATE_OPEN: u8 = 1;
const STATE_CLOSED: u8 = 2;

const PASS_UNKNOWN: u8 = 0;
const PASS_OPEN: u8 = 1;
const PASS_BLOCKED: u8 = 2;

pub struct SearchSpec {
	pub sx: i32,
	pub sy: i32,
	pub sz: i32,
	pub tx: i32,
	pub ty: i32,
	pub t_min_x: i32,
	pub t_max_x: i32,
	pub t_min_y: i32,
	pub t_max_y: i32,
	pub min_tiles: i16,
	pub maxx: i32,
	pub maxy: i32,
}

#[derive(Clone, Copy)]
struct Cell {
	epoch: u32,
	g: u16,
	state: u8,
	pass: u8,
	parent_dir: u8,
}

impl Default for Cell {
	fn default() -> Self {
		Self {
			epoch: 0,
			g: u16::MAX,
			state: STATE_UNSEEN,
			pass: PASS_UNKNOWN,
			parent_dir: 0,
		}
	}
}

#[derive(Clone, Copy)]
struct HeapNode {
	f: f32,
	h: f32,
	g: u16,
	x: i16,
	y: i16,
}

impl PartialEq for HeapNode {
	fn eq(&self, other: &Self) -> bool {
		self.f.to_bits() == other.f.to_bits() && self.h.to_bits() == other.h.to_bits()
	}
}

impl Eq for HeapNode {}

impl PartialOrd for HeapNode {
	fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
		Some(self.cmp(other))
	}
}

impl Ord for HeapNode {
	fn cmp(&self, other: &Self) -> Ordering {
		// BinaryHeap is a max-heap; reverse so smallest f (then smallest h)
		// pops first.
		other
			.f
			.total_cmp(&self.f)
			.then_with(|| other.h.total_cmp(&self.h))
	}
}

pub struct Workspace {
	cells: Vec<Cell>,
	epoch: u32,
	heap: BinaryHeap<HeapNode>,
	pub path_buf: Vec<u8>,
}

impl Workspace {
	pub const fn new() -> Self {
		Self {
			cells: Vec::new(),
			epoch: 0,
			heap: BinaryHeap::new(),
			path_buf: Vec::new(),
		}
	}

	fn prepare(&mut self, len: usize) -> u32 {
		if self.heap.capacity() == 0 {
			self.heap.reserve(256);
		}
		if self.path_buf.capacity() == 0 {
			self.path_buf.reserve(64);
		}
		if self.cells.len() < len {
			self.cells.resize(len, Cell::default());
		}
		self.epoch = self.epoch.wrapping_add(1);
		if self.epoch == 0 {
			for cell in &mut self.cells {
				cell.epoch = 0;
			}
			self.epoch = 1;
		}
		self.heap.clear();
		self.path_buf.clear();
		self.epoch
	}
}

#[inline]
fn dir_delta(dir: u8) -> (i32, i32) {
	let dx = if (dir & 4) != 0 {
		1
	} else if (dir & 8) != 0 {
		-1
	} else {
		0
	};
	let dy = if (dir & 1) != 0 {
		1
	} else if (dir & 2) != 0 {
		-1
	} else {
		0
	};
	(dx, dy)
}

#[inline]
fn cheb_to_box(x: i32, y: i32, min_x: i32, max_x: i32, min_y: i32, max_y: i32) -> i32 {
	let dx = if x < min_x {
		min_x - x
	} else if x > max_x {
		x - max_x
	} else {
		0
	};
	let dy = if y < min_y {
		min_y - y
	} else if y > max_y {
		y - max_y
	} else {
		0
	};
	dx.max(dy)
}

#[inline]
fn heuristic(x: i32, y: i32, tx: i32, ty: i32, cheb: i32) -> f32 {
	if cheb == 0 {
		-1.0e20
	} else {
		let dx = (x - tx) as f32;
		let dy = (y - ty) as f32;
		(dx * dx + dy * dy).sqrt()
	}
}

pub(super) unsafe fn run_astar(
	t: &Targets,
	this_ptr: *mut c_void,
	ref_val: Value,
	trg_val: Value,
	spec: &SearchSpec,
	ws: &mut Workspace,
) -> Result<(), Bail> {
	let ref_tag = ref_val.tag as u8;
	let trg_tag = trg_val.tag as u8;

	// Clamp workspace window to the map, centered on start when the map is
	// wider than MAX_WINDOW.
	let win_w = spec.maxx.min(MAX_WINDOW);
	let win_h = spec.maxy.min(MAX_WINDOW);
	let win_x0 = if spec.maxx <= MAX_WINDOW {
		0
	} else {
		(spec.sx - MAX_WINDOW / 2).clamp(0, spec.maxx - win_w)
	};
	let win_y0 = if spec.maxy <= MAX_WINDOW {
		0
	} else {
		(spec.sy - MAX_WINDOW / 2).clamp(0, spec.maxy - win_h)
	};

	let mut best_dir: u8 = 0;
	if spec.sx < spec.t_min_x {
		best_dir |= 4;
	} else if spec.sx > spec.t_max_x {
		best_dir |= 8;
	}
	if spec.sy < spec.t_min_y {
		best_dir |= 1;
	} else if spec.sy > spec.t_max_y {
		best_dir |= 2;
	}
	// SAFETY: updates `this_ptr + 0x30` with 8 shuffled directions, matching
	// stock.
	let dirs = unsafe {
		(t.shuffle_dirs)(this_ptr, best_dir as u32);
		let mut d = [0u8; 8];
		std::ptr::copy_nonoverlapping((this_ptr as *const u8).add(0x30), d.as_mut_ptr(), 8);
		d
	};

	let epoch = ws.prepare((win_w * win_h) as usize);
	let idx = |x: i32, y: i32| -> usize { ((y - win_y0) * win_w + (x - win_x0)) as usize };

	let s_idx = idx(spec.sx, spec.sy);
	ws.cells[s_idx] = Cell {
		epoch,
		g: 0,
		state: STATE_OPEN,
		pass: PASS_OPEN,
		parent_dir: 0,
	};
	let start_cheb = cheb_to_box(
		spec.sx,
		spec.sy,
		spec.t_min_x,
		spec.t_max_x,
		spec.t_min_y,
		spec.t_max_y,
	);
	let start_h = heuristic(spec.sx, spec.sy, spec.tx, spec.ty, start_cheb);
	ws.heap.push(HeapNode {
		f: start_h,
		h: start_h,
		g: 0,
		x: spec.sx as i16,
		y: spec.sy as i16,
	});

	let mut closed_count = 0u32;
	let mut best_closed = (spec.sx, spec.sy, start_h);
	let mut goal_pos: Option<(i32, i32)> = None;
	let z_base = spec.sz * spec.maxy;

	while let Some(node) = ws.heap.pop() {
		let x = node.x as i32;
		let y = node.y as i32;
		let c_idx = idx(x, y);
		let cur = ws.cells[c_idx];
		if cur.state == STATE_CLOSED || node.g > cur.g {
			continue;
		}

		let cheb = cheb_to_box(x, y, spec.t_min_x, spec.t_max_x, spec.t_min_y, spec.t_max_y);
		if spec.min_tiles >= 0 && cheb <= spec.min_tiles as i32 {
			goal_pos = Some((x, y));
			break;
		}
		if closed_count >= NODE_CAP {
			break;
		}
		ws.cells[c_idx].state = STATE_CLOSED;
		closed_count += 1;
		if node.h < best_closed.2 {
			best_closed = (x, y, node.h);
		}

		let ng = node.g + 1;
		for &dir in &dirs {
			let (dx, dy) = dir_delta(dir);
			let nx = x + dx;
			let ny = y + dy;
			if nx < 0 || nx >= spec.maxx || ny < 0 || ny >= spec.maxy {
				continue;
			}
			if nx < win_x0 || nx >= win_x0 + win_w || ny < win_y0 || ny >= win_y0 + win_h {
				return Err(Bail::Other);
			}
			let n_idx = idx(nx, ny);
			let n_cell = &mut ws.cells[n_idx];
			if n_cell.epoch != epoch {
				*n_cell = Cell {
					epoch,
					g: u16::MAX,
					state: STATE_UNSEEN,
					pass: PASS_UNKNOWN,
					parent_dir: 0,
				};
			}
			if n_cell.state == STATE_CLOSED {
				continue;
			}
			if n_cell.pass == PASS_UNKNOWN {
				let turf_id = (nx + spec.maxx * (ny + z_base)) as u32;
				// SAFETY: game-thread passability check.
				let ok = unsafe {
					check_tile_passable(t, turf_id, ref_tag, ref_val.data, trg_tag, trg_val.data)?
				};
				n_cell.pass = if ok { PASS_OPEN } else { PASS_BLOCKED };
			}
			if n_cell.pass == PASS_BLOCKED {
				continue;
			}
			if ng < n_cell.g {
				n_cell.g = ng;
				n_cell.parent_dir = dir;
				n_cell.state = STATE_OPEN;
				let n_cheb = cheb_to_box(
					nx,
					ny,
					spec.t_min_x,
					spec.t_max_x,
					spec.t_min_y,
					spec.t_max_y,
				);
				let nh = heuristic(nx, ny, spec.tx, spec.ty, n_cheb);
				ws.heap.push(HeapNode {
					f: ng as f32 + nh,
					h: nh,
					g: ng,
					x: nx as i16,
					y: ny as i16,
				});
			}
		}
	}

	let (mut cx, mut cy) = goal_pos.unwrap_or((best_closed.0, best_closed.1));
	while cx != spec.sx || cy != spec.sy {
		let dir = ws.cells[idx(cx, cy)].parent_dir;
		if dir == 0 {
			ws.path_buf.clear();
			break;
		}
		ws.path_buf.push(dir);
		let (dx, dy) = dir_delta(dir);
		cx -= dx;
		cy -= dy;
	}
	ws.path_buf.reverse();
	Ok(())
}

pub(super) fn verify_check_mode(
	spec: Option<&SearchSpec>,
	fast_path: &[u8],
	stock_dir: i32,
	stock_path: Option<&[u8]>,
) -> bool {
	let fast_nonempty = !fast_path.is_empty();
	let stock_nonempty = match stock_path {
		Some(sp) => !sp.is_empty(),
		None => stock_dir != 0,
	};
	if fast_nonempty != stock_nonempty {
		return false;
	}
	let (Some(spec), Some(sp)) = (spec, stock_path) else {
		return true;
	};
	if !fast_nonempty {
		return true;
	}
	let walk = |steps: &[u8]| -> (i32, i32) {
		let (mut x, mut y) = (spec.sx, spec.sy);
		for &d in steps {
			let (dx, dy) = dir_delta(d);
			x += dx;
			y += dy;
		}
		(x, y)
	};
	let (fx, fy) = walk(fast_path);
	let (sx, sy) = walk(sp);
	let f_cheb = cheb_to_box(
		fx,
		fy,
		spec.t_min_x,
		spec.t_max_x,
		spec.t_min_y,
		spec.t_max_y,
	);
	let s_cheb = cheb_to_box(
		sx,
		sy,
		spec.t_min_x,
		spec.t_max_x,
		spec.t_min_y,
		spec.t_max_y,
	);
	let s_reached = spec.min_tiles >= 0 && s_cheb <= spec.min_tiles as i32;
	let f_reached = spec.min_tiles >= 0 && f_cheb <= spec.min_tiles as i32;
	if s_reached {
		f_reached && fast_path.len() <= sp.len()
	} else {
		let fh = heuristic(fx, fy, spec.tx, spec.ty, f_cheb);
		let sh = heuristic(sx, sy, spec.tx, spec.ty, s_cheb);
		f_reached || fh <= sh + 1e-3
	}
}

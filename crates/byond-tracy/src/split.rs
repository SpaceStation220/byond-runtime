//! A capture's output that rolls over into numbered files (`x.utracy.001`,
//! `.002`, ...) so no single file passes a size limit. The parts are the exact
//! bytes of the one file a capture would have been, cut wherever the limit
//! lands, so `cat`-ing them in order gives back a normal `.utracy`.

use crate::{capture::move_path, writer::Relocated};
use std::{
	ffi::OsString,
	fs::{self, File},
	io::{self, Write},
	path::{Path, PathBuf},
};

pub enum Output {
	Whole(File),
	Split(SplitFile),
}

impl Write for Output {
	fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
		match self {
			Self::Whole(file) => file.write(buf),
			Self::Split(split) => split.write(buf),
		}
	}

	fn flush(&mut self) -> io::Result<()> {
		match self {
			Self::Whole(file) => file.flush(),
			Self::Split(split) => split.flush(),
		}
	}
}

pub struct SplitFile {
	base: PathBuf,
	limit: u64,
	part: u32,
	file: File,
	written: u64,
}

pub fn part_path(base: &Path, part: u32) -> PathBuf {
	let mut name = OsString::from(base);
	name.push(format!(".{part:03}"));
	PathBuf::from(name)
}

impl SplitFile {
	/// Makes part 1 right away, so a path that is taken fails the start rather
	/// than the first write.
	pub fn create(base: &Path, limit: u64) -> io::Result<Self> {
		Ok(Self {
			base: base.to_owned(),
			limit,
			part: 1,
			file: File::create_new(part_path(base, 1))?,
			written: 0,
		})
	}

	/// Moves every part to `to`'s name and carries on writing the open one
	/// there. A move that fails leaves the parts, and the writing, where they
	/// were. Only an `Err` here (the open part cannot be reopened) ends the
	/// capture.
	pub fn move_to(self, to: &Path) -> io::Result<(Self, Relocated)> {
		let Self {
			base,
			limit,
			part,
			file,
			written,
		} = self;
		// Windows will not rename an open file
		drop(file);
		let relocated = move_parts(&base, to, part);
		let now = if relocated.is_ok() { to } else { &base };
		let file = File::options()
			.append(true)
			.open(part_path(now, part))
			.map_err(|err| match &relocated {
				Err(why) => {
					io::Error::new(err.kind(), format!("{err}, after a failed move: {why}"))
				}
				Ok(_) => err,
			})?;
		let moved = Self {
			base: now.to_owned(),
			limit,
			part,
			file,
			written,
		};
		Ok((moved, relocated))
	}
}

/// The first `<base>.NNN` already on disk, if any. Any number counts, not just
/// the parts being moved: a stray `.004` would make the next rollover fail and
/// get joined into the capture by `cat`.
fn existing_part(base: &Path) -> io::Result<Option<PathBuf>> {
	let dir = base
		.parent()
		.filter(|dir| !dir.as_os_str().is_empty())
		.unwrap_or(Path::new("."));
	let Some(stem) = base.file_name().and_then(|name| name.to_str()) else {
		return Ok(None);
	};
	for entry in fs::read_dir(dir)? {
		let entry = entry?;
		let name = entry.file_name();
		let number = name
			.to_str()
			.and_then(|name| name.strip_prefix(stem))
			.and_then(|rest| rest.strip_prefix('.'));
		if number
			.is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
		{
			return Ok(Some(entry.path()));
		}
	}
	Ok(None)
}

fn move_parts(base: &Path, to: &Path, last: u32) -> Relocated {
	match existing_part(to) {
		Ok(None) => {}
		Ok(Some(taken)) => return Err(format!("{}: already exists", taken.display())),
		Err(err) => return Err(format!("{}: {err}", to.display())),
	}
	let mut notes = Vec::new();
	for moved in 1..=last {
		let why = match move_path(&part_path(base, moved), &part_path(to, moved)) {
			Ok(note) => {
				notes.extend(note);
				continue;
			}
			Err(why) => why,
		};
		let stranded: Vec<String> = (1..moved)
			.filter_map(|done| {
				let (new, old) = (part_path(to, done), part_path(base, done));
				put_back(&new, &old)
					.err()
					.map(|err| format!("{} should be {}: {err}", new.display(), old.display()))
			})
			.collect();
		if stranded.is_empty() {
			return Err(why);
		}
		return Err(format!(
			"{why}; could not put the earlier parts back, rename these before joining the parts: \
			 {}",
			stranded.join("; ")
		));
	}
	Ok((!notes.is_empty()).then(|| notes.join("; ")))
}

/// A part whose old copy survived a cross-drive move (the delete failed) goes
/// back by deleting the new copy, since a copy cannot overwrite it.
fn put_back(new: &Path, old: &Path) -> Result<(), String> {
	if old.exists() {
		return fs::remove_file(new).map_err(|err| err.to_string());
	}
	move_path(new, old).map(drop)
}

impl Write for SplitFile {
	fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
		if buf.is_empty() {
			return Ok(0);
		}
		// Rolling over only when there is a byte for the new part keeps a
		// capture that ends exactly on the limit from leaving an empty last
		// part.
		if self.written >= self.limit {
			let next = self.part + 1;
			self.file = File::create_new(part_path(&self.base, next))?;
			self.part = next;
			self.written = 0;
		}
		let room = usize::try_from(self.limit - self.written).unwrap_or(usize::MAX);
		let wrote = self.file.write(&buf[..buf.len().min(room)])?;
		self.written += wrote as u64;
		Ok(wrote)
	}

	fn flush(&mut self) -> io::Result<()> {
		self.file.flush()
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use std::{env, fs, process};

	/// Writes of every awkward size across a few boundaries, once ending
	/// mid-part and once exactly on the limit.
	#[test]
	fn parts_join_back_into_the_stream_and_none_passes_the_limit() {
		let dir = env::temp_dir().join(format!("byond_tracy_split_{}", process::id()));
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let limit = 100u64;

		for (name, total) in [("ragged", 457usize), ("exact", 300)] {
			let stream: Vec<u8> = (0..total).map(|at| (at % 251) as u8).collect();
			let base = dir.join(format!("{name}.utracy"));
			let mut out = SplitFile::create(&base, limit).unwrap();
			let mut rest = &stream[..];
			for size in [1, 99, 100, 101, 7].into_iter().cycle() {
				if rest.is_empty() {
					break;
				}
				let (now, later) = rest.split_at(size.min(rest.len()));
				out.write_all(now).unwrap();
				rest = later;
			}
			drop(out);

			let mut joined = Vec::new();
			let mut parts = 0;
			while let Ok(bytes) = fs::read(part_path(&base, parts + 1)) {
				assert!(bytes.len() as u64 <= limit);
				assert!(!bytes.is_empty(), "an empty part was left behind");
				joined.extend_from_slice(&bytes);
				parts += 1;
			}
			assert_eq!(joined, stream, "{name}");
			assert_eq!(u64::from(parts), (total as u64).div_ceil(limit), "{name}");
		}
		let _ = fs::remove_dir_all(dir);
	}

	fn scratch(name: &str) -> PathBuf {
		let dir = env::temp_dir().join(format!("byond_tracy_split_{}_{name}", process::id()));
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		dir
	}

	fn joined(base: &Path, limit: u64) -> Vec<u8> {
		let mut all = Vec::new();
		let mut part = 1;
		while let Ok(bytes) = fs::read(part_path(base, part)) {
			assert!(bytes.len() as u64 <= limit);
			all.extend_from_slice(&bytes);
			part += 1;
		}
		all
	}

	#[test]
	fn moved_parts_join_back_and_rollover_follows_the_new_name() {
		let dir = scratch("moved");
		let (old, new) = (dir.join("old.utracy"), dir.join("new.utracy"));
		let stream: Vec<u8> = (0..400).map(|at| (at % 251) as u8).collect();
		let mut out = SplitFile::create(&old, 100).unwrap();
		out.write_all(&stream[..250]).unwrap();

		let (mut out, relocated) = out.move_to(&new).unwrap();
		out.write_all(&stream[250..]).unwrap();
		drop(out);

		assert_eq!(relocated, Ok(None));
		assert_eq!(joined(&new, 100), stream);
		assert!(!part_path(&new, 5).exists());
		assert!(joined(&old, 100).is_empty());
		let _ = fs::remove_dir_all(dir);
	}

	/// The part above the open one is the case a check of only the moved
	/// parts would miss.
	#[test]
	fn a_taken_part_name_refuses_the_whole_move() {
		let dir = scratch("taken");
		let (old, new) = (dir.join("old.utracy"), dir.join("new.utracy"));
		let stream: Vec<u8> = (0..400).map(|at| (at % 251) as u8).collect();
		let mut out = SplitFile::create(&old, 100).unwrap();
		out.write_all(&stream[..250]).unwrap();
		fs::write(part_path(&new, 4), b"mine").unwrap();

		let (mut out, relocated) = out.move_to(&new).unwrap();
		out.write_all(&stream[250..]).unwrap();
		drop(out);

		assert!(relocated.unwrap_err().contains("already exists"));
		assert_eq!(joined(&old, 100), stream);
		assert!(!part_path(&new, 1).exists());
		assert_eq!(fs::read(part_path(&new, 4)).unwrap(), b"mine");
		let _ = fs::remove_dir_all(dir);
	}

	#[test]
	fn a_part_that_cannot_move_puts_the_earlier_ones_back() {
		let dir = scratch("putback");
		let (old, new) = (dir.join("old.utracy"), dir.join("new.utracy"));
		let stream: Vec<u8> = (0..300).map(|at| (at % 251) as u8).collect();
		let mut out = SplitFile::create(&old, 100).unwrap();
		out.write_all(&stream[..250]).unwrap();
		fs::remove_file(part_path(&old, 2)).unwrap();

		let (mut out, relocated) = out.move_to(&new).unwrap();
		out.write_all(&stream[250..]).unwrap();
		drop(out);

		assert!(relocated.is_err());
		assert_eq!(fs::read(part_path(&old, 1)).unwrap(), &stream[..100]);
		assert_eq!(fs::read(part_path(&old, 3)).unwrap(), &stream[200..]);
		assert!(!part_path(&new, 1).exists());
		let _ = fs::remove_dir_all(dir);
	}
}

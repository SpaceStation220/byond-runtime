use byond_scan::{AddressRange, Module};
use goblin::{
	elf::{
		header::{EI_CLASS, EI_DATA, ELFCLASS32, ELFDATA2LSB, ELFMAG, SELFMAG},
		program_header::{PF_W, PF_X, PT_LOAD},
	},
	elf32::{
		header::{Header as ElfHeader, SIZEOF_EHDR},
		program_header::{ProgramHeader, SIZEOF_PHDR},
	},
};
use std::{
	ffi::{CStr, CString},
	fs::File,
};

#[cfg(target_os = "windows")]
unsafe extern "system" {
	fn LoadLibraryExA(name: *const std::ffi::c_char, file: usize, flags: u32) -> usize;
	fn GetLastError() -> u32;
}

#[cfg(target_os = "windows")]
const LOAD_WITH_ALTERED_SEARCH_PATH: u32 = 0x8;

pub(crate) fn windows(path: &str) -> (Module, &'static str) {
	#[cfg(target_os = "windows")]
	{
		let c = CString::new(path).unwrap();
		let handle = unsafe { LoadLibraryExA(c.as_ptr(), 0, LOAD_WITH_ALTERED_SEARCH_PATH) };
		if handle == 0 {
			let err = unsafe { GetLastError() };
			panic!(
				"LoadLibraryExA failed for {path} (GetLastError = {err}); needs the 32-bit DLL + \
				 its siblings"
			);
		}
		(
			Module::current().expect("BYOND module not resolved after load"),
			"live LoadLibraryExA",
		)
	}
	#[cfg(not(target_os = "windows"))]
	{
		let _ = path;
		panic!("verifying a .dll needs a Windows host (LoadLibraryExA)");
	}
}

pub(crate) fn linux(path: &str, live: bool) -> (Module, &'static str) {
	if live {
		#[cfg(target_os = "linux")]
		{
			let c = CString::new(path).unwrap();
			let handle = unsafe { libc::dlopen(c.as_ptr(), libc::RTLD_NOW) };
			if handle.is_null() {
				let detail = unsafe {
					let error = libc::dlerror();
					if error.is_null() {
						"unknown loader error".into()
					} else {
						std::ffi::CStr::from_ptr(error)
							.to_string_lossy()
							.into_owned()
					}
				};
				panic!(
					"dlopen failed for {path}: {detail}; ensure LD_LIBRARY_PATH includes the \
					 BYOND bin directory. A bare libbyond.so may still need symbols normally \
					 supplied by DreamDaemon"
				);
			}
			return (
				Module::current().expect("libbyond.so not resolved after dlopen"),
				"live dlopen",
			);
		}
		#[cfg(not(target_os = "linux"))]
		panic!("--live for a .so needs a Linux host (dlopen); drop --live to map offline");
	}
	(map_elf_offline(path), "offline ELF map")
}

fn map_elf_offline(path: &str) -> Module {
	let mut elf_file = File::open(path).unwrap_or_else(|e| panic!("open {path}: {e}"));
	let header =
		ElfHeader::from_fd(&mut elf_file).unwrap_or_else(|e| panic!("{path}: invalid ELF: {e}"));
	assert_eq!(
		&header.e_ident[..SELFMAG],
		ELFMAG,
		"{path}: not an ELF file"
	);
	assert_eq!(
		header.e_ident[EI_CLASS], ELFCLASS32,
		"{path}: not ELFCLASS32 (need the 32-bit .so)"
	);
	assert_eq!(
		header.e_ident[EI_DATA], ELFDATA2LSB,
		"{path}: not little-endian ELF (need the i686 .so)"
	);
	assert_eq!(
		usize::from(header.e_ehsize),
		SIZEOF_EHDR,
		"{path}: invalid ELF32 header size"
	);
	assert_eq!(
		usize::from(header.e_phentsize),
		SIZEOF_PHDR,
		"{path}: invalid ELF32 program-header size"
	);
	let program_headers = ProgramHeader::from_fd(
		&mut elf_file,
		u64::from(header.e_phoff),
		usize::from(header.e_phnum),
	)
	.unwrap_or_else(|e| panic!("{path}: invalid ELF program headers: {e}"));

	let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("read {path}: {e}"));
	let file: &'static [u8] = Box::leak(bytes.into_boxed_slice());
	let mut executable = Vec::new();
	let mut writable = Vec::new();
	let mut scan_segment = None;
	for ph in program_headers {
		if ph.p_type != PT_LOAD {
			continue;
		}
		let p_offset = ph.p_offset as usize;
		let p_vaddr = ph.p_vaddr as usize;
		let p_filesz = ph.p_filesz as usize;
		let p_memsz = ph.p_memsz as usize;
		if ph.p_flags & PF_X != 0 {
			executable.push(AddressRange::new(p_vaddr, p_filesz));
			scan_segment.get_or_insert((p_offset, p_vaddr, p_filesz));
		}
		if ph.p_flags & PF_W != 0 {
			writable.push(AddressRange::new(p_vaddr, p_memsz));
		}
	}
	let (p_offset, p_vaddr, p_filesz) =
		scan_segment.unwrap_or_else(|| panic!("{path}: no executable PT_LOAD segment found"));
	let segment_end = p_offset
		.checked_add(p_filesz)
		.filter(|&end| end <= file.len())
		.unwrap_or_else(|| panic!("{path}: executable PT_LOAD segment exceeds the file"));
	let segment = &file[p_offset..segment_end];
	Module::from_parts_with_ranges(
		0,
		p_vaddr,
		segment,
		Box::leak(executable.into_boxed_slice()),
		Box::leak(writable.into_boxed_slice()),
	)
	.with_exports(elf_exports(path, file))
}

fn elf_exports(path: &str, file: &'static [u8]) -> &'static [(&'static CStr, usize)] {
	let elf = goblin::elf::Elf::parse(file)
		.unwrap_or_else(|e| panic!("{path}: cannot parse ELF for exports: {e}"));
	let mut exports: Vec<(&'static CStr, usize)> = elf
		.dynsyms
		.iter()
		.filter(|symbol| symbol.st_value != 0)
		.filter_map(|symbol| {
			let name = elf.dynstrtab.get_at(symbol.st_name)?;
			let name: &'static CStr = Box::leak(Box::new(CString::new(name).ok()?));
			Some((name, symbol.st_value as usize))
		})
		.collect();
	exports.sort_by(|a, b| a.0.cmp(b.0));
	exports.dedup_by(|a, b| a.0 == b.0);
	assert!(
		!exports.is_empty(),
		"{path}: .dynsym parsed but yielded no exports"
	);
	Box::leak(exports.into_boxed_slice())
}

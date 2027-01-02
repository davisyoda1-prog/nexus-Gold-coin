//! ELF File Loader for RISC-V 32-bit Executables
//!
//! This module provides functionality to load and parse ELF (Executable and Linkable Format)
//! files specifically for RISC-V 32-bit architecture. It implements a Harvard architecture
//! model, separating instruction and data memory.
//!
//! # Key Features
//!
//! - Parses RISC-V 32-bit ELF files
//! - Implements Harvard architecture separation (instruction vs data memory)
//! - Supports loading from various sources (files, in-memory bytes)
//! - Extracts program instructions, entry point, base address, and initial memory images
//!
//! # Main Components
//!
//! - `ElfFile`: Struct representing a parsed ELF file, containing:
//!   - Instructions (as 32-bit words)
//!   - Program entry point
//!   - Program base address
//!   - Read-only memory image (ROM)
//!   - Read-write memory image (RAM)
//!
//! - `ElfFile::from_bytes`: Allows creation of `ElfFile` from raw bytes
//! - `ElfFile::from_path`: Allows creation of `ElfFile` from a file path
//!
//! # Usage
//!
//! ```rust
//! use nexus_vm::elf::ElfFile;
//!
//! // Load from raw bytes
//! fn load_elf(elf_data: &[u8]) -> Result<ElfFile, Box<dyn std::error::Error>> {
//!     let elf_file = ElfFile::from_bytes(elf_data)?;
//!     Ok(elf_file)
//! }
//!
//! // Load from file path
//! let elf_file = ElfFile::from_path("test/fib_10.elf");
//! ```
//!
//! # Note
//!
//! This loader is designed for little-endian RISC-V 32-bit executables and implements
//! a Harvard architecture model. Ensure your ELF files are compatible with these specifications.

use crate::{elf::parser, error::VMError, memory::MemorySegmentImage};

use elf::{endian::LittleEndian, ElfBytes};
use std::fs;
use std::io::Read;
use std::path::Path;

use super::{error::ParserError, parser::ParsedElfData};
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
pub struct ElfFile {
    /// The instructions of the program encoded as 32-bits.
    pub instructions: Vec<u32>,

    /// The entrypoint of the program.
    pub entry: u32,

    /// The base address of the program.
    pub base: u32,

    /// Initial read only memory image.
    pub rom_image: MemorySegmentImage,

    /// Initial read write memory image containing global and initialized data.
    pub ram_image: MemorySegmentImage,

    /// Nexus-specific metadata embedded in the ELF file.
    pub nexus_metadata: Vec<u32>,
}

impl ElfFile {
    pub fn new(
        instructions: Vec<u32>,
        entry: u32,
        base: u32,
        rom_image: MemorySegmentImage,
        ram_image: MemorySegmentImage,
        nexus_metadata: Vec<u32>,
    ) -> Self {
        ElfFile {
            instructions,
            entry,
            base,
            rom_image,
            ram_image,
            nexus_metadata,
        }
    }

    pub fn get_instructions(&self, address: usize, n: usize) -> Option<&[u32]> {
        let end = address.checked_add(n)?;
        self.instructions.get(address..end)
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self, VMError> {
        Self::parse_bytes(data, false, usize::MAX, usize::MAX)
    }

    /// Parse an ELF received from an untrusted peer using fixed resource limits.
    ///
    /// Limits: 16 MiB file bytes, 1024 program/section headers each, 8 MiB cumulative
    /// word-rounded LOAD/NOTE memory (including BSS and repeated segments), 8 MiB
    /// per data-image address span (including gaps), 16 Mi word/section checks, and
    /// 16 MiB section-count times section-name-table bytes (bounding name scans/hashing).
    /// Trusted SDK callers can continue using `from_bytes` without these policy limits.
    pub fn from_bytes_untrusted(data: &[u8]) -> Result<Self, VMError> {
        if data.len() > parser::MAX_UNTRUSTED_FILE_BYTES {
            return Err(ParserError::ResourceLimitExceeded("file bytes").into());
        }
        Self::parse_bytes(
            data,
            true,
            parser::MAX_UNTRUSTED_IMAGE_BYTES as usize,
            usize::MAX,
        )
    }

    pub fn from_bytes_bounded(
        data: &[u8],
        max_decoded_bytes: usize,
        max_instructions: usize,
    ) -> Result<Self, VMError> {
        if data.len() > parser::MAX_UNTRUSTED_FILE_BYTES {
            return Err(ParserError::ResourceLimitExceeded("file bytes").into());
        }
        Self::parse_bytes(data, true, max_decoded_bytes, max_instructions)
    }

    fn parse_bytes(
        data: &[u8],
        untrusted: bool,
        max_decoded_bytes: usize,
        max_instructions: usize,
    ) -> Result<Self, VMError> {
        let elf =
            ElfBytes::<LittleEndian>::minimal_parse(data).map_err(Into::<ParserError>::into)?;

        parser::validate_elf_header(&elf.ehdr)?;

        let entry = elf
            .ehdr
            .e_entry
            .try_into()
            .map_err(|_| ParserError::InvalidEntryPointOffset)?;

        let parsed_elf_data: ParsedElfData = if untrusted {
            parser::parse_segments_untrusted_bounded(
                &elf,
                data,
                max_decoded_bytes,
                max_instructions,
            )?
        } else {
            parser::parse_segments(&elf, data)?
        };

        Ok(ElfFile {
            instructions: parsed_elf_data.instructions,
            entry,
            base: parsed_elf_data.base_address as u32,
            rom_image: parsed_elf_data.readonly_memory,
            ram_image: parsed_elf_data.writable_memory,
            nexus_metadata: parsed_elf_data.nexus_metadata,
        })
    }

    pub fn from_path<P: AsRef<Path> + ?Sized>(path: &P) -> Result<Self, VMError> {
        let data = fs::read(path.as_ref()).map_err(Into::<ParserError>::into)?;
        Self::from_bytes(data.as_slice())
    }

    /// File-backed equivalent of `from_bytes_untrusted`, with a bounded read.
    pub fn from_path_untrusted<P: AsRef<Path> + ?Sized>(path: &P) -> Result<Self, VMError> {
        let file = fs::File::open(path.as_ref()).map_err(Into::<ParserError>::into)?;
        let mut data = Vec::new();
        file.take(parser::MAX_UNTRUSTED_FILE_BYTES as u64 + 1)
            .read_to_end(&mut data)
            .map_err(Into::<ParserError>::into)?;
        Self::from_bytes_untrusted(&data)
    }
}

#[cfg(test)]
mod tests {
    use nexus_common::constants::ELF_TEXT_START;

    use crate::{memory::MemorySegmentImage, read_testing_elf_from_path};

    use super::*;
    use std::fs::File;
    use std::io::Write;

    const CONTENT_OFFSET: usize = 0x10000;

    // Small ELF32 files whose headers can declare arbitrarily large memory images.
    fn elf_with_segments(segments: &[(u32, u32, u32)], readonly: bool) -> Vec<u8> {
        fn put16(data: &mut [u8], at: usize, value: u16) {
            data[at..at + 2].copy_from_slice(&value.to_le_bytes());
        }
        fn put32(data: &mut [u8], at: usize, value: u32) {
            data[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        let names: &[u8] = if readonly {
            b"\0.text\0.rodata\0.shstrtab\0"
        } else {
            b"\0.text\0.data\0.shstrtab\0"
        };
        let names_offset = CONTENT_OFFSET + segments.len() * 4;
        let sections_offset = (names_offset + names.len()).next_multiple_of(4);
        let mut data = vec![0; sections_offset + 4 * 40];
        data[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
        put16(&mut data, 16, elf::abi::ET_EXEC);
        put16(&mut data, 18, elf::abi::EM_RISCV);
        put32(&mut data, 20, 1);
        put32(&mut data, 24, segments[0].1);
        put32(&mut data, 28, 52);
        put32(&mut data, 32, sections_offset as u32);
        put16(&mut data, 40, 52);
        put16(&mut data, 42, 32);
        put16(&mut data, 44, segments.len() as u16);
        put16(&mut data, 46, 40);
        put16(&mut data, 48, 4);
        put16(&mut data, 50, 3);
        for (index, &(flags, address, size)) in segments.iter().enumerate() {
            let header = 52 + index * 32;
            put32(&mut data, header, elf::abi::PT_LOAD);
            put32(&mut data, header + 4, (CONTENT_OFFSET + index * 4) as u32);
            put32(&mut data, header + 8, address);
            put32(&mut data, header + 16, 4.min(size));
            put32(&mut data, header + 20, size);
            put32(&mut data, header + 24, flags);
            put32(&mut data, header + 28, 4);
            put32(&mut data, CONTENT_OFFSET + index * 4, 0x13);
        }
        data[names_offset..names_offset + names.len()].copy_from_slice(names);
        for (index, name) in [(1, 1), (2, 7)] {
            let header = sections_offset + index * 40;
            put32(&mut data, header, name);
            put32(&mut data, header + 4, elf::abi::SHT_PROGBITS);
            put32(&mut data, header + 16, CONTENT_OFFSET as u32);
            put32(&mut data, header + 20, segments.len() as u32 * 4);
        }
        let header = sections_offset + 3 * 40;
        put32(&mut data, header, if readonly { 15 } else { 13 });
        put32(&mut data, header + 4, elf::abi::SHT_STRTAB);
        put32(&mut data, header + 16, names_offset as u32);
        put32(&mut data, header + 20, names.len() as u32);
        data
    }

    fn assert_resource_error(data: &[u8], budget: &str) {
        let error = match ElfFile::from_bytes_untrusted(data) {
            Ok(_) => panic!("untrusted ELF unexpectedly accepted"),
            Err(error) => error,
        };
        assert!(
            matches!(error.source, crate::error::VMErrorKind::ElfError(
                ParserError::ResourceLimitExceeded(actual)) if actual == budget),
            "{error}"
        );
    }

    #[test]
    fn untrusted_sparse_images_are_bounded_before_gap_filling() {
        for readonly in [false, true] {
            let data = elf_with_segments(
                &[
                    (elf::abi::PF_X, 0x8000, 4),
                    (elf::abi::PF_R, 0x1000, 4),
                    (elf::abi::PF_R, 0x8000_1000, 4),
                ],
                readonly,
            );
            assert_resource_error(&data, "memory image span");
        }
    }

    #[test]
    fn untrusted_executable_sections_do_not_expand_data_images() {
        for code_name in [b".text", b".init", b".fini"] {
            for readonly in [false, true] {
                let mut data = elf_with_segments(
                    &[
                        (elf::abi::PF_X, 0x8000, 4),
                        (elf::abi::PF_X, 0x8000_1000, 4),
                        (elf::abi::PF_R, 0x1000, 4),
                    ],
                    readonly,
                );
                let name_offset = CONTENT_OFFSET + 3 * 4 + 1;
                data[name_offset..name_offset + 5].copy_from_slice(code_name);
                let trusted = ElfFile::from_bytes(&data).unwrap();
                let bounded = ElfFile::from_bytes_untrusted(&data).unwrap();
                assert_eq!(bounded.instructions, vec![0x13, 0x13]);
                assert_eq!(bounded.instructions, trusted.instructions);
                assert_eq!(
                    bounded.rom_image.as_byte_slice(),
                    trusted.rom_image.as_byte_slice()
                );
                assert_eq!(
                    bounded.ram_image.as_byte_slice(),
                    trusted.ram_image.as_byte_slice()
                );
                assert_eq!(
                    bounded.rom_image.len_bytes() + bounded.ram_image.len_bytes(),
                    4
                );
            }
        }
    }

    #[test]
    fn untrusted_nonexecutable_init_and_fini_still_expand_data_images() {
        for code_name in [b".init", b".fini"] {
            let mut data = elf_with_segments(
                &[
                    (elf::abi::PF_X, 0x8000, 4),
                    (elf::abi::PF_R, 0x1000, 4),
                    (elf::abi::PF_R, 0x8000_1000, 4),
                ],
                false,
            );
            let name_offset = CONTENT_OFFSET + 3 * 4 + 1;
            data[name_offset..name_offset + 5].copy_from_slice(code_name);
            assert_resource_error(&data, "memory image span");
        }
    }

    #[test]
    fn untrusted_huge_bss_and_cumulative_segments_are_bounded() {
        let huge_bss = elf_with_segments(&[(elf::abi::PF_X, 0x8000, 8 * 1024 * 1024 + 1)], false);
        assert_resource_error(&huge_bss, "segment bytes");
        let cumulative = elf_with_segments(
            &[
                (elf::abi::PF_X, 0x8000, 4 * 1024 * 1024 + 4),
                (elf::abi::PF_R, 0x1000000, 4 * 1024 * 1024 + 4),
            ],
            false,
        );
        assert_resource_error(&cumulative, "segment bytes");
        let repeated = elf_with_segments(&vec![(elf::abi::PF_X, 0x8000, 8196); 1024], false);
        assert_resource_error(&repeated, "segment bytes");
    }

    #[test]
    fn untrusted_header_and_section_work_are_bounded() {
        let headers = elf_with_segments(&vec![(elf::abi::PF_X, 0x8000, 4); 1025], false);
        assert_resource_error(&headers, "header count");
        let work = elf_with_segments(&[(elf::abi::PF_X, 0x8000, 8 * 1024 * 1024)], false);
        // More than eight sections makes the word/section budget exceed 16 Mi checks.
        let section_offset = u32::from_le_bytes(work[32..36].try_into().unwrap()) as usize;
        let mut work = work;
        work.resize(section_offset + 9 * 40, 0);
        work[48..50].copy_from_slice(&9u16.to_le_bytes());
        assert_resource_error(&work, "section checks");
    }

    #[test]
    fn untrusted_segment_and_section_overflow_return_typed_errors() {
        let address = elf_with_segments(&[(elf::abi::PF_X, 0xffff_fffc, 4)], false);
        let mut offset = elf_with_segments(&[(elf::abi::PF_X, 0x8000, 4)], false);
        offset[56..60].copy_from_slice(&0xffff_fffcu32.to_le_bytes());
        let mut section = elf_with_segments(&[(elf::abi::PF_X, 0x8000, 4)], false);
        let section_offset = u32::from_le_bytes(section[32..36].try_into().unwrap()) as usize;
        section[section_offset + 40 + 16..section_offset + 40 + 20]
            .copy_from_slice(&0xffff_fffcu32.to_le_bytes());
        for parse in [ElfFile::from_bytes_untrusted] {
            for (data, expected) in [(&address, 0), (&offset, 1), (&section, 2)] {
                let error = match parse(data) {
                    Ok(_) => panic!("overflowing ELF unexpectedly accepted"),
                    Err(error) => error,
                };
                assert!(
                    matches!(
                        (&error.source, expected),
                        (
                            crate::error::VMErrorKind::ElfError(ParserError::InvalidSegmentAddress),
                            0
                        ) | (
                            crate::error::VMErrorKind::ElfError(
                                ParserError::SegmentSizeExceedsMemorySize
                            ),
                            1
                        ) | (
                            crate::error::VMErrorKind::ElfError(ParserError::InvalidSectionOffset(
                                _
                            )),
                            2
                        )
                    ),
                    "{error}"
                );
            }
        }
    }

    #[test]
    fn untrusted_file_budget_and_invalid_section_names_are_typed_errors() {
        assert_resource_error(&vec![0; parser::MAX_UNTRUSTED_FILE_BYTES + 1], "file bytes");
        let mut data = elf_with_segments(&[(elf::abi::PF_X, 0x8000, 4)], false);
        let section_offset = u32::from_le_bytes(data[32..36].try_into().unwrap()) as usize;
        data[section_offset + 40..section_offset + 44].copy_from_slice(&u32::MAX.to_le_bytes());
        let error = match ElfFile::from_bytes_untrusted(&data) {
            Ok(_) => panic!("invalid section name unexpectedly accepted"),
            Err(error) => error,
        };
        assert!(matches!(
            error.source,
            crate::error::VMErrorKind::ElfError(ParserError::ELFError(_))
        ));
        let mut names = elf_with_segments(&[(elf::abi::PF_X, 0x8000, 4)], false);
        let section_offset = u32::from_le_bytes(names[32..36].try_into().unwrap()) as usize;
        names.resize(CONTENT_OFFSET + 4 + 5 * 1024 * 1024, 0);
        names[section_offset + 3 * 40 + 20..section_offset + 3 * 40 + 24]
            .copy_from_slice(&(5u32 * 1024 * 1024).to_le_bytes());
        assert_resource_error(&names, "section name bytes");
    }

    #[test]
    fn trusted_parser_keeps_existing_header_policy() {
        let mut segments = vec![(elf::abi::PF_X, 0x8000, 0); 1025];
        segments[0].2 = 4;
        let data = elf_with_segments(&segments, false);
        assert_resource_error(&data, "header count");
        assert_eq!(ElfFile::from_bytes(&data).unwrap().instructions, vec![0x13]);
    }

    #[test]
    fn untrusted_legitimate_elf_preserves_images_and_gap_filling() {
        let data = elf_with_segments(
            &[
                (elf::abi::PF_X, 0x8000, 4),
                (elf::abi::PF_R, 0x1000, 4),
                (elf::abi::PF_R, 0x1008, 4),
            ],
            false,
        );
        let trusted = ElfFile::from_bytes(&data).unwrap();
        let bounded = ElfFile::from_bytes_untrusted(&data).unwrap();
        assert_eq!(bounded.instructions, vec![0x13]);
        assert_eq!(bounded.entry, trusted.entry);
        assert_eq!(bounded.base, trusted.base);
        assert_eq!(
            bounded.ram_image.as_byte_slice(),
            trusted.ram_image.as_byte_slice()
        );
        assert_eq!(bounded.ram_image.len_bytes(), 12);
        assert_eq!(&bounded.ram_image.as_byte_slice()[4..8], &[0; 4]);
        let fixture = crate::read_testing_binary_from_path!("/test/fib_10.elf");
        let trusted = ElfFile::from_bytes(&fixture).unwrap();
        let bounded = ElfFile::from_bytes_untrusted(&fixture).unwrap();
        #[cfg(not(target_arch = "wasm32"))]
        {
            let bounded_path = ElfFile::from_path_untrusted(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/test/fib_10.elf"
            ))
            .unwrap();
            assert_eq!(bounded_path.instructions, bounded.instructions);
        }
        assert_eq!(bounded.instructions, trusted.instructions);
        assert_eq!(
            bounded.rom_image.as_byte_slice(),
            trusted.rom_image.as_byte_slice()
        );
        assert_eq!(
            bounded.ram_image.as_byte_slice(),
            trusted.ram_image.as_byte_slice()
        );
    }

    #[allow(dead_code)]
    fn write_instruction_to_file(instructions: &[u32], file_path: &str) {
        let mut file = File::create(file_path).unwrap();
        for &instruction in instructions {
            file.write_all(&instruction.to_le_bytes()).unwrap();
        }
    }

    #[allow(dead_code)]
    fn write_memory_to_file(memory: &MemorySegmentImage, file_path: &str) {
        let mut file = File::create(file_path).unwrap();
        file.write_all(memory.as_byte_slice()).unwrap();
    }

    #[allow(dead_code)]
    fn debug_elf_file(elf: &ElfFile, file_path: &str) {
        dbg!(elf.instructions.len());
        dbg!(elf.entry);
        dbg!(elf.base);
        dbg!(elf.ram_image.len_bytes());
        dbg!(elf.rom_image.len_bytes());

        // Write elf.instructions to a file
        write_instruction_to_file(&elf.instructions, &format!("{file_path}.inst.bin"));

        // Write elf.memory_image to a file
        write_memory_to_file(&elf.ram_image, &format!("{file_path}.mem.bin"));

        // Write elf.readonly_memory_image to a file
        write_memory_to_file(&elf.rom_image, &format!("{file_path}.rom.bin"));
    }

    #[test]
    fn test_parse_elf_files() {
        // Use llvm-objdump to find what these numbers should be
        const FILE_PATH: &str = "/test/fib_10.elf";
        const ENTRY_POINT: u32 = ELF_TEXT_START;
        const BASE_ADDRESS: u32 = ELF_TEXT_START;
        const NUMBER_OF_INSTRUCTIONS: usize = 1449;

        // Have to use a string literal here due to dumb macro rules.
        let elf = read_testing_elf_from_path!("/test/fib_10.elf");

        assert_eq!(
            elf.entry, ENTRY_POINT,
            "Incorrect entrypoint for {FILE_PATH}"
        );
        assert_eq!(
            elf.base, BASE_ADDRESS,
            "Incorrect base address for {FILE_PATH}"
        );

        assert_eq!(elf.instructions.len(), NUMBER_OF_INSTRUCTIONS);
    }
}

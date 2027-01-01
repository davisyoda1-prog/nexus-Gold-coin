//! The core crate is intended to provide a unified API for access to the zkvm that can be consumed as needed
//! by the various demand- and supply-side components, such as the network orchestrator, the SDK, and the CLI.

/// RISC-V processing
pub mod nvm {
    pub use nexus_vm::{
        elf::{ElfError, ElfFile},
        emulator::View,
        error::VMError,
        trace::{bb_trace, k_trace, BBTrace, UniformTrace},
    };
    use thiserror::Error;
    pub mod internals {
        pub use nexus_vm::emulator::{
            convert_instruction, elf_into_program_info, io_entries_into_vec, map_into_io_entries,
            slice_into_io_entries, LinearEmulator, LinearMemoryLayout, MemoryInitializationEntry,
            ProgramInfo, PublicOutputEntry,
        };
    }

    #[derive(Debug, Error)]
    pub enum ViewError {
        #[error("invalid memory layout: {0}")]
        InvalidMemoryLayout(&'static str),
        #[error("memory layout arithmetic overflow")]
        Overflow,
    }

    /// Reconstruct the public execution view required to verify a proof, validating
    /// untrusted layout invariants without panicking.
    pub fn try_view_from_expected(
        memory_layout: &internals::LinearMemoryLayout,
        expected_public_input: &[u8],
        expected_exit_code: u32,
        expected_public_output: &[u8],
        expected_elf: &ElfFile,
        expected_ad: &[u8],
    ) -> Result<View, ViewError> {
        validate_layout(
            memory_layout,
            expected_public_input,
            expected_public_output,
            expected_elf,
            expected_ad,
        )?;

        let emulator = internals::LinearEmulator::default();
        let instructions = expected_elf
            .instructions
            .iter()
            .map(|instruction| {
                internals::convert_instruction(&emulator.executor.instruction_executor, instruction)
            })
            .collect();
        let converted_elf = ElfFile {
            instructions,
            ..expected_elf.clone()
        };
        let program_memory = internals::elf_into_program_info(&converted_elf, memory_layout);
        let input_len_u32 =
            u32::try_from(expected_public_input.len()).map_err(|_| ViewError::Overflow)?;
        let padded_input_len = expected_public_input
            .len()
            .checked_next_multiple_of(nexus_vm::WORD_SIZE)
            .ok_or(ViewError::Overflow)?;
        let mut padded_input = Vec::with_capacity(nexus_vm::WORD_SIZE + padded_input_len);
        padded_input.extend_from_slice(&input_len_u32.to_le_bytes());
        padded_input.extend_from_slice(expected_public_input);
        padded_input.resize(nexus_vm::WORD_SIZE + padded_input_len, 0);
        let input_memory = internals::slice_into_io_entries::<internals::MemoryInitializationEntry>(
            memory_layout.public_input_start(),
            &padded_input,
        );
        let ro_initial_memory =
            internals::slice_into_io_entries::<internals::MemoryInitializationEntry>(
                memory_layout.public_input_address_location(),
                &[
                    memory_layout.public_input_start().to_le_bytes(),
                    memory_layout.exit_code().to_le_bytes(),
                ]
                .concat(),
            )
            .iter()
            .chain(
                internals::map_into_io_entries::<internals::MemoryInitializationEntry>(
                    &expected_elf.rom_image,
                )
                .iter(),
            )
            .copied()
            .collect();
        let rw_initial_memory = internals::map_into_io_entries::<
            internals::MemoryInitializationEntry,
        >(&expected_elf.ram_image);
        let exit_code = internals::slice_into_io_entries::<internals::PublicOutputEntry>(
            memory_layout.exit_code(),
            &expected_exit_code.to_le_bytes(),
        );
        let output_memory = internals::slice_into_io_entries::<internals::PublicOutputEntry>(
            memory_layout.public_output_start(),
            expected_public_output,
        );
        let static_memory_size = expected_elf
            .rom_image
            .len_bytes()
            .checked_add(expected_elf.ram_image.len_bytes())
            .ok_or(ViewError::Overflow)?;
        let tracked_ram_size = checked_tracked_ram_size(memory_layout, static_memory_size)?;

        Ok(View::new(
            &Some(*memory_layout),
            &Vec::new(),
            &program_memory,
            &ro_initial_memory,
            &rw_initial_memory,
            &input_memory,
            tracked_ram_size,
            &exit_code,
            &output_memory,
            &expected_ad.to_vec(),
        ))
    }

    /// Reconstruct the public execution view required to verify a proof.
    pub fn view_from_expected(
        memory_layout: &internals::LinearMemoryLayout,
        expected_public_input: &[u8],
        expected_exit_code: u32,
        expected_public_output: &[u8],
        expected_elf: &ElfFile,
        expected_ad: &[u8],
    ) -> View {
        try_view_from_expected(
            memory_layout,
            expected_public_input,
            expected_exit_code,
            expected_public_output,
            expected_elf,
            expected_ad,
        )
        .expect("invalid linear memory layout")
    }

    fn validate_layout(
        layout: &internals::LinearMemoryLayout,
        expected_public_input: &[u8],
        expected_public_output: &[u8],
        expected_elf: &ElfFile,
        expected_ad: &[u8],
    ) -> Result<(), ViewError> {
        let word = nexus_vm::WORD_SIZE as u32;
        if !layout.public_input_start().is_multiple_of(word)
            || !layout.exit_code().is_multiple_of(word)
            || !layout.public_output_start().is_multiple_of(word)
            || !layout.heap_start().is_multiple_of(word)
            || !layout.stack_bottom().is_multiple_of(word)
            || !layout.stack_top().is_multiple_of(0x10)
        {
            return Err(ViewError::InvalidMemoryLayout("unaligned segment boundary"));
        }
        let program_start = layout.program_start();
        let program_bytes = expected_elf
            .instructions
            .len()
            .checked_mul(nexus_vm::WORD_SIZE)
            .ok_or(ViewError::Overflow)?;
        let program_end_min = u32::try_from(program_bytes)
            .ok()
            .and_then(|bytes| program_start.checked_add(bytes))
            .ok_or(ViewError::Overflow)?;
        if layout.program_end() < program_end_min {
            return Err(ViewError::InvalidMemoryLayout(
                "program segment is smaller than ELF instructions",
            ));
        }
        let entry_offset = expected_elf
            .entry
            .checked_sub(expected_elf.base)
            .ok_or(ViewError::InvalidMemoryLayout("ELF entry precedes base"))?;
        if !(entry_offset as usize).is_multiple_of(nexus_vm::WORD_SIZE)
            || (entry_offset as usize) >= program_bytes
        {
            return Err(ViewError::InvalidMemoryLayout(
                "ELF entry outside executable instructions",
            ));
        }
        let relocated_entry = program_start
            .checked_add(entry_offset)
            .ok_or(ViewError::Overflow)?;
        if relocated_entry >= layout.program_end() {
            return Err(ViewError::InvalidMemoryLayout(
                "relocated ELF entry exceeds program segment",
            ));
        }
        if layout.public_input_start() != layout.program_end()
            || layout.public_input_end() != layout.exit_code()
            || layout.exit_code().checked_add(word) != Some(layout.public_output_start())
            || layout.public_output_start() > layout.public_output_end()
            || layout.public_output_end() != layout.heap_start()
            || layout.heap_start() > layout.heap_end()
            || layout.heap_end() != layout.stack_bottom()
            || layout.stack_bottom() > layout.stack_top()
            || layout.ad_start() != layout.stack_top()
            || layout.ad_start() > layout.ad_end()
        {
            return Err(ViewError::InvalidMemoryLayout(
                "segment ordering invariant violated",
            ));
        }
        if layout.public_input_address_location().checked_add(word * 2) > Some(program_start) {
            return Err(ViewError::InvalidMemoryLayout(
                "public I/O address pointers overlap program segment",
            ));
        }
        let image_bounds = |image: &nexus_vm::memory::MemorySegmentImage| -> Result<Option<(u32, u32)>, ViewError> {
            if image.is_empty() {
                return Ok(None);
            }
            let start = image.base();
            if !(start as usize).is_multiple_of(nexus_vm::WORD_SIZE) {
                return Err(ViewError::InvalidMemoryLayout(
                    "unaligned static image segment",
                ));
            }
            let len = u32::try_from(image.len_bytes()).map_err(|_| ViewError::Overflow)?;
            let end = start.checked_add(len).ok_or(ViewError::Overflow)?;
            if start < program_start || end > layout.program_end() {
                return Err(ViewError::InvalidMemoryLayout(
                    "static image segment outside program segment",
                ));
            }
            Ok(Some((start, end)))
        };
        let rom_bounds = image_bounds(&expected_elf.rom_image)?;
        let ram_bounds = image_bounds(&expected_elf.ram_image)?;
        if let (Some((rom_start, rom_end)), Some((ram_start, ram_end))) = (rom_bounds, ram_bounds) {
            if rom_start < ram_end && ram_start < rom_end {
                return Err(ViewError::InvalidMemoryLayout("ROM and RAM images overlap"));
            }
        }
        if let Some((ram_start, ram_end)) = layout.static_ram_range() {
            if ram_start >= ram_end || ram_start < program_start || ram_end > layout.program_end() {
                return Err(ViewError::InvalidMemoryLayout(
                    "static RAM range outside program segment",
                ));
            }
        }
        let padded_input_len = expected_public_input
            .len()
            .checked_next_multiple_of(nexus_vm::WORD_SIZE)
            .ok_or(ViewError::Overflow)?;
        let expected_input_span = nexus_vm::WORD_SIZE
            .checked_add(padded_input_len)
            .ok_or(ViewError::Overflow)?;
        let layout_input_span = layout
            .public_input_end()
            .checked_sub(layout.public_input_start())
            .ok_or(ViewError::InvalidMemoryLayout(
                "inverted public input range",
            ))? as usize;
        if layout_input_span != expected_input_span {
            return Err(ViewError::InvalidMemoryLayout(
                "public input span does not match layout",
            ));
        }
        let layout_output_span = layout
            .public_output_end()
            .checked_sub(layout.public_output_start())
            .ok_or(ViewError::InvalidMemoryLayout(
                "inverted public output range",
            ))? as usize;
        if expected_public_output.len() != layout_output_span {
            return Err(ViewError::InvalidMemoryLayout(
                "public output does not match layout span",
            ));
        }
        let layout_ad_span =
            layout
                .ad_end()
                .checked_sub(layout.ad_start())
                .ok_or(ViewError::InvalidMemoryLayout(
                    "inverted associated data range",
                ))? as usize;
        if expected_ad.len() > layout_ad_span {
            return Err(ViewError::InvalidMemoryLayout(
                "associated data exceeds layout span",
            ));
        }
        Ok(())
    }

    fn checked_tracked_ram_size(
        layout: &internals::LinearMemoryLayout,
        static_memory_size: usize,
    ) -> Result<usize, ViewError> {
        let stack_size = layout
            .stack_top()
            .checked_sub(layout.stack_bottom())
            .ok_or(ViewError::InvalidMemoryLayout("inverted stack range"))?
            as usize;
        let heap_size = layout
            .heap_end()
            .checked_sub(layout.heap_start())
            .ok_or(ViewError::InvalidMemoryLayout("inverted heap range"))?
            as usize;
        let public_input_size = layout
            .public_input_end()
            .checked_sub(layout.public_input_start())
            .ok_or(ViewError::InvalidMemoryLayout(
                "inverted public input range",
            ))? as usize;
        let public_output_size = layout
            .public_output_end()
            .checked_sub(layout.public_output_start())
            .ok_or(ViewError::InvalidMemoryLayout(
                "inverted public output range",
            ))? as usize;
        [
            static_memory_size,
            stack_size,
            heap_size,
            public_input_size,
            public_output_size,
            nexus_vm::WORD_SIZE,
        ]
        .into_iter()
        .try_fold(0usize, |acc, val| acc.checked_add(val))
        .ok_or(ViewError::Overflow)
    }
}

/// Stwo proving
pub mod stwo {
    pub use nexus_vm_prover::{
        prove, verify, verify_bounded, Proof, ProvingError, VerificationError,
        DEFAULT_MAX_VERIFIER_LOG_SIZE,
    };
}

#[cfg(test)]
mod tests {
    use nexus_vm::emulator::InternalView;

    use super::*;

    #[test]
    fn try_view_from_expected_validates_layout_and_pads_unaligned_input() {
        let elf_bytes = include_bytes!("../../vm/test/fib_10.elf");
        let elf = nvm::ElfFile::from_bytes(elf_bytes).unwrap();
        let unaligned_input = b"abc";
        let padded_len = unaligned_input.len().next_multiple_of(nexus_vm::WORD_SIZE);
        let program_size = (elf.instructions.len() * nexus_vm::WORD_SIZE
            + nexus_vm::WORD_SIZE
            + elf.rom_image.len_bytes()
            + nexus_vm::WORD_SIZE
            + elf.ram_image.len_bytes()
            + nexus_vm::WORD_SIZE) as u32;
        let layout = nvm::internals::LinearMemoryLayout::try_new(
            None,
            0x1000,
            0x1000,
            unaligned_input.len() as u32,
            0,
            program_size,
            16,
        )
        .unwrap();

        let view = nvm::try_view_from_expected(&layout, unaligned_input, 0, &[], &elf, b"ad")
            .expect("valid layout and unaligned input should build a view");
        let raw_input = view.get_public_input();
        assert_eq!(raw_input.len(), nexus_vm::WORD_SIZE + padded_len);
        assert_eq!(
            u32::from_le_bytes([
                raw_input[0].value,
                raw_input[1].value,
                raw_input[2].value,
                raw_input[3].value,
            ]),
            unaligned_input.len() as u32
        );
        assert_eq!(
            view.view_tracked_ram_size(),
            layout.tracked_ram_size(elf.rom_image.len_bytes() + elf.ram_image.len_bytes())
        );

        let oversized_output = vec![0_u8; 4];
        assert!(matches!(
            nvm::try_view_from_expected(
                &layout,
                unaligned_input,
                0,
                &oversized_output,
                &elf,
                b"ad"
            ),
            Err(nvm::ViewError::InvalidMemoryLayout(_))
        ));

        let output_layout = nvm::internals::LinearMemoryLayout::try_new(
            None,
            0x1000,
            0x1000,
            0,
            4,
            program_size,
            16,
        )
        .unwrap();
        assert!(matches!(
            nvm::try_view_from_expected(&output_layout, &[], 0, &[], &elf, b"ad"),
            Err(nvm::ViewError::InvalidMemoryLayout(_))
        ));

        // Overlapping ROM and RAM images must be rejected before SideNote construction.
        let mut overlapping_elf = elf.clone();
        overlapping_elf.rom_image =
            nexus_vm::memory::MemorySegmentImage::try_from_contiguous_btree(
                &std::collections::BTreeMap::from([(layout.program_start(), 1_u32)]),
            )
            .unwrap();
        overlapping_elf.ram_image =
            nexus_vm::memory::MemorySegmentImage::try_from_contiguous_btree(
                &std::collections::BTreeMap::from([(layout.program_start(), 2_u32)]),
            )
            .unwrap();
        assert!(matches!(
            nvm::try_view_from_expected(&layout, unaligned_input, 0, &[], &overlapping_elf, b"ad"),
            Err(nvm::ViewError::InvalidMemoryLayout(_))
        ));

        // Static image extending into public_input must be rejected.
        let mut out_of_bounds_elf = elf;
        out_of_bounds_elf.ram_image =
            nexus_vm::memory::MemorySegmentImage::try_from_contiguous_btree(
                &std::collections::BTreeMap::from([(layout.public_input_start(), 3_u32)]),
            )
            .unwrap();
        assert!(matches!(
            nvm::try_view_from_expected(
                &layout,
                unaligned_input,
                0,
                &[],
                &out_of_bounds_elf,
                b"ad"
            ),
            Err(nvm::ViewError::InvalidMemoryLayout(_))
        ));
    }
}

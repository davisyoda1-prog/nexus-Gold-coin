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
    pub mod internals {
        pub use nexus_vm::emulator::{
            convert_instruction, elf_into_program_info, io_entries_into_vec, map_into_io_entries,
            slice_into_io_entries, LinearEmulator, LinearMemoryLayout, MemoryInitializationEntry,
            ProgramInfo, PublicOutputEntry,
        };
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
        let input_memory = internals::slice_into_io_entries::<internals::MemoryInitializationEntry>(
            memory_layout.public_input_start(),
            &[
                &(expected_public_input.len() as u32).to_le_bytes(),
                expected_public_input,
            ]
            .concat(),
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
        let static_memory_size = (expected_elf.rom_image.len_bytes()
            + expected_elf.ram_image.len_bytes())
            * nexus_vm::WORD_SIZE;

        View::new(
            &Some(*memory_layout),
            &Vec::new(),
            &program_memory,
            &ro_initial_memory,
            &rw_initial_memory,
            &input_memory,
            memory_layout.tracked_ram_size(static_memory_size),
            &exit_code,
            &output_memory,
            &expected_ad.to_vec(),
        )
    }
}

/// Stwo proving
pub mod stwo {
    pub use nexus_vm_prover::{prove, verify, Proof, ProvingError, VerificationError};
}

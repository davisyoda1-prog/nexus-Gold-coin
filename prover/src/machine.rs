use std::marker::PhantomData;

use num_traits::Zero;
use stwo::{
    core::{
        air::{Component, Components},
        channel::{Blake2sChannel, Channel},
        circle::CirclePoint,
        fields::qm31::{SecureField, SECURE_EXTENSION_DEGREE},
        fri::FriConfig,
        pcs::{CommitmentSchemeVerifier, PcsConfig, TreeVec},
        poly::circle::CanonicCoset,
        proof::StarkProof,
        vcs::blake2_merkle::{Blake2sMerkleChannel, Blake2sMerkleHasher},
        verifier::{verify, VerificationError},
    },
    prover::{
        backend::simd::{m31::LOG_N_LANES, SimdBackend},
        poly::circle::PolyOps,
        prove, CommitmentSchemeProver, ComponentProver, ProvingError,
    },
};
use stwo_constraint_framework::TraceLocationAllocator;

use super::trace::eval::{INTERACTION_TRACE_IDX, ORIGINAL_TRACE_IDX, PREPROCESSED_TRACE_IDX};
use super::trace::{
    program::iter_program_steps, program_trace::ProgramTracesBuilder, sidenote::SideNote,
    PreprocessedTraces, TracesBuilder,
};
use nexus_vm::{
    emulator::{InternalView, MemoryInitializationEntry, ProgramInfo, PublicOutputEntry, View},
    trace::Trace,
};

use super::components::{MachineComponent, MachineEval, LOG_CONSTRAINT_DEGREE};
use super::traits::MachineChip;
use crate::{
    chips::{
        AddChip, AuipcChip, BeqChip, BgeChip, BgeuChip, BitOpChip, BltChip, BltuChip, BneChip,
        CpuChip, CustomInstructionChip, DecodingCheckChip, JalChip, JalrChip, LoadStoreChip,
        LuiChip, MExtensionChips, ProgramMemCheckChip, RangeCheckChip, RegisterMemCheckChip,
        SllChip, SltChip, SltuChip, SraChip, SrlChip, SubChip, SyscallChip, TimestampChip,
    },
    column::{PreprocessedColumn, ProgramColumn},
    components::{self, AllLookupElements},
    extensions::{ComponentTrace, ExtensionComponent, ExtensionsConfig},
    trace::program_trace::ProgramTraceRef,
    traits::generate_interaction_trace,
};
use serde::{Deserialize, Serialize};
/// Base component tuple for constraining virtual machine execution based on RV32I ISA.
pub type BaseComponent = (
    CpuChip,
    DecodingCheckChip,
    AddChip,
    SubChip,
    SltuChip,
    BitOpChip,
    SltChip,
    BneChip,
    BeqChip,
    BltuChip,
    BltChip,
    BgeuChip,
    BgeChip,
    JalChip,
    LuiChip,
    AuipcChip,
    JalrChip,
    SllChip,
    SrlChip,
    SraChip,
    LoadStoreChip,
    SyscallChip,
    MExtensionChips,
    CustomInstructionChip,
    ProgramMemCheckChip,
    RegisterMemCheckChip,
    TimestampChip,
    // Range checks must be positioned at the end. They use values filled by instruction chips.
    RangeCheckChip,
);
/// Base extensions used in conjunction with [`BaseComponent`]. These components are always enabled and are not accessible
/// to downstream crates. ram_init_final() modifies multiplicities for multiplicity256(), so the ordering between these is important.
/// Default maximum trace log size accepted by `verify_bounded` to cap verifier memory.
pub const DEFAULT_MAX_VERIFIER_LOG_SIZE: u32 = 18;
const EXPECTED_COMMITMENT_TREES: usize = 4;

fn consensus_pcs_config() -> PcsConfig {
    PcsConfig {
        pow_bits: 16,
        fri_config: FriConfig::new(0, 1, 84),
    }
}

const BASE_EXTENSIONS: &[ExtensionComponent] = &[
    ExtensionComponent::final_reg(),
    ExtensionComponent::bit_op_multiplicity(),
    ExtensionComponent::ram_init_final(),
    ExtensionComponent::multiplicity8(),
    ExtensionComponent::multiplicity16(),
    ExtensionComponent::multiplicity32(),
    ExtensionComponent::multiplicity128(),
    ExtensionComponent::multiplicity256(),
];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Proof {
    pub stark_proof: StarkProof<Blake2sMerkleHasher>,
    pub claimed_sum: Vec<SecureField>, // one per component
    pub log_size: Vec<u32>,            // one per component
    pub active_steps: u32,
}

impl Proof {
    /// Similarly to [`StarkProof::size_estimate`] returns the proof size estimate in bytes.
    pub fn size_estimate(&self) -> usize {
        let Self {
            stark_proof,
            claimed_sum,
            log_size,
            active_steps: _,
        } = self;
        stark_proof.size_estimate()
            + claimed_sum.len() * std::mem::size_of::<SecureField>()
            + log_size.len() * std::mem::size_of::<u32>()
            + std::mem::size_of::<u32>()
    }
}

/// Main (empty) struct implementing proving functionality of zkVM.
///
/// The generic parameter determines which chips are enabled. The default is [`BaseComponent`] for RV32I ISA.
/// This functionality mainly exists for testing and removing a component **does not** remove columns it uses in the AIR.
///
/// Note that the order of chips affects correctness, e.g. if columns used by a component require additional lookups,
/// then it should be positioned in the front.
pub struct Machine<C = BaseComponent> {
    _phantom_data: PhantomData<C>,
}

impl<C: MachineChip + Sync> Machine<C> {
    pub fn prove(trace: &impl Trace, view: &View) -> Result<Proof, ProvingError> {
        Self::prove_with_extensions(&[], trace, view)
    }

    pub fn prove_with_extensions(
        extensions: &[ExtensionComponent],
        trace: &impl Trace,
        view: &View,
    ) -> Result<Proof, ProvingError> {
        let num_steps = trace.get_num_steps();
        let active_steps = u32::try_from(num_steps).expect("num_steps fits u32");
        let program_len = view.get_program_memory().program.len();
        let log_size =
            Self::max_log_size(&[num_steps, program_len]).max(PreprocessedTraces::MIN_LOG_SIZE);

        let extensions_config = ExtensionsConfig::from(extensions);
        let extensions_iter = BASE_EXTENSIONS.iter().chain(extensions);

        // Fill columns of the preprocessed trace.
        let preprocessed_trace = PreprocessedTraces::new(log_size);

        // Fill columns of the original trace.
        let mut prover_traces = TracesBuilder::new(log_size);
        let program_trace_ref = ProgramTraceRef {
            program_memory: view.get_program_memory(),
            init_memory: &[
                // preprocessed trace is sensitive to this ordering
                view.get_ro_initial_memory(),
                view.get_rw_initial_memory(),
                view.get_public_input(),
            ]
            .concat(),
            exit_code: view.get_exit_code(),
            public_output: view.get_public_output(),
        };
        let program_traces = ProgramTracesBuilder::new(log_size, program_trace_ref);
        let mut prover_side_note = SideNote::new(&program_traces, view);
        let program_steps = iter_program_steps(trace, prover_traces.num_rows());
        for (row_idx, program_step) in program_steps.enumerate() {
            C::fill_main_trace(
                &mut prover_traces,
                row_idx,
                &program_step,
                &mut prover_side_note,
                &extensions_config,
            );
        }

        let finalized_trace = prover_traces.finalize();
        let finalized_program_trace = program_traces.finalize();

        let all_log_sizes: Vec<u32> = std::iter::once(log_size)
            .chain(
                extensions_iter
                    .clone()
                    .map(|ext| ext.compute_log_size(&prover_side_note)),
            )
            .collect();

        let config = consensus_pcs_config();
        // Precompute twiddles.
        let twiddles = SimdBackend::precompute_twiddles(
            CanonicCoset::new(
                log_size.max(all_log_sizes.iter().copied().max().unwrap_or(0))
                    + LOG_CONSTRAINT_DEGREE
                    + config.fri_config.log_blowup_factor,
            )
            .circle_domain()
            .half_coset,
        );

        // Setup protocol.
        let prover_channel = &mut Blake2sChannel::default();
        for byte in view.view_associated_data().unwrap_or_default() {
            prover_channel.mix_u64(byte.into());
        }

        let mut commitment_scheme =
            CommitmentSchemeProver::<SimdBackend, Blake2sMerkleChannel>::new(config, &twiddles);
        all_log_sizes.iter().for_each(|log_size| {
            prover_channel.mix_u64(*log_size as u64);
        });
        prover_channel.mix_u64(u64::from(active_steps));

        let mut tree_builder = commitment_scheme.tree_builder();
        let _preprocessed_trace_location = tree_builder.extend_evals(
            preprocessed_trace
                .clone()
                .into_circle_evaluation()
                .into_iter()
                .chain(finalized_program_trace.clone().into_circle_evaluation()),
        );

        // Generate non-multiplicity extension traces first so components such as
        // `RamInitFinal` and `PermutationMemoryCheck` populate range-check
        // multiplicities before multiplicity tables are materialized, while
        // keeping `extension_traces` aligned with `extensions_iter`.
        let ext_items: Vec<_> = extensions_iter
            .clone()
            .zip(all_log_sizes.get(1..).unwrap_or_default())
            .collect();
        let mut extension_traces: Vec<Option<ComponentTrace>> =
            (0..ext_items.len()).map(|_| None).collect();
        for (idx, (ext, log_size)) in ext_items.iter().enumerate() {
            if !ext.is_multiplicity() {
                extension_traces[idx] = Some(ext.generate_component_trace(
                    **log_size,
                    program_trace_ref,
                    &mut prover_side_note,
                ));
            }
        }
        for (idx, (ext, log_size)) in ext_items.iter().enumerate() {
            if ext.is_multiplicity() {
                extension_traces[idx] = Some(ext.generate_component_trace(
                    **log_size,
                    program_trace_ref,
                    &mut prover_side_note,
                ));
            }
        }
        let extension_traces: Vec<ComponentTrace> = extension_traces
            .into_iter()
            .map(|t| t.expect("all extension traces populated"))
            .collect();
        // Handle extensions for the preprocessed trace
        for extension_trace in &extension_traces {
            tree_builder.extend_evals(extension_trace.to_circle_evaluation(PREPROCESSED_TRACE_IDX));
        }
        tree_builder.commit(prover_channel);

        let mut tree_builder = commitment_scheme.tree_builder();
        let _main_trace_location =
            tree_builder.extend_evals(finalized_trace.clone().into_circle_evaluation());
        // Handle extensions for the main trace
        for extension_trace in &extension_traces {
            tree_builder.extend_evals(extension_trace.to_circle_evaluation(ORIGINAL_TRACE_IDX));
        }
        tree_builder.commit(prover_channel);

        let mut lookup_elements = AllLookupElements::default();
        C::draw_lookup_elements(&mut lookup_elements, prover_channel, &extensions_config);

        let (interaction_trace, claimed_sum) = generate_interaction_trace::<C>(
            &finalized_trace,
            &preprocessed_trace,
            &finalized_program_trace,
            &lookup_elements,
        );

        let mut tree_builder = commitment_scheme.tree_builder();
        let _interaction_trace_location = tree_builder.extend_evals(interaction_trace);
        // Handle extensions for the interaction trace
        let mut all_claimed_sums = vec![claimed_sum];
        for (ext, extension_trace) in extensions_iter.clone().zip(extension_traces) {
            let (interaction_trace, claimed_sum) = ext.generate_interaction_trace(
                extension_trace,
                &prover_side_note,
                &lookup_elements,
            );
            all_claimed_sums.push(claimed_sum);
            tree_builder.extend_evals(interaction_trace);
        }
        prover_channel.mix_felts(&all_claimed_sums);
        tree_builder.commit(prover_channel);

        let tree_span_provider = &mut TraceLocationAllocator::default();
        let main_component = MachineComponent::new(
            tree_span_provider,
            MachineEval::<C>::new(
                log_size,
                lookup_elements.clone(),
                extensions_config.clone(),
                active_steps,
            ),
            claimed_sum,
        );
        let ext_components: Vec<Box<dyn ComponentProver<SimdBackend>>> = extensions_iter
            .zip(all_claimed_sums.get(1..).unwrap_or_default())
            .zip(all_log_sizes.get(1..).unwrap_or_default())
            .map(|((ext, claimed_sum), log_size)| {
                ext.to_component_prover(
                    tree_span_provider,
                    &lookup_elements,
                    *log_size,
                    *claimed_sum,
                )
            })
            .collect();
        let mut components_ref: Vec<&dyn ComponentProver<SimdBackend>> =
            ext_components.iter().map(|c| &**c).collect();
        components_ref.insert(0, &main_component);
        let proof = prove::<SimdBackend, Blake2sMerkleChannel>(
            &components_ref,
            prover_channel,
            commitment_scheme,
        )?;

        Ok(Proof {
            stark_proof: proof,
            claimed_sum: all_claimed_sums,
            log_size: all_log_sizes,
            active_steps,
        })
    }

    pub fn verify(
        proof: Proof,
        program_info: &ProgramInfo,
        ad: &[u8],
        init_memory: &[MemoryInitializationEntry],
        exit_code: &[PublicOutputEntry],
        output_memory: &[PublicOutputEntry],
    ) -> Result<(), VerificationError> {
        Self::verify_with_extensions_and_limit(
            &[],
            proof,
            program_info,
            ad,
            init_memory,
            exit_code,
            output_memory,
            None,
        )
    }

    pub fn verify_bounded(
        proof: Proof,
        program_info: &ProgramInfo,
        ad: &[u8],
        init_memory: &[MemoryInitializationEntry],
        exit_code: &[PublicOutputEntry],
        output_memory: &[PublicOutputEntry],
        max_log_size: u32,
    ) -> Result<(), VerificationError> {
        Self::verify_with_extensions_and_limit(
            &[],
            proof,
            program_info,
            ad,
            init_memory,
            exit_code,
            output_memory,
            Some(max_log_size),
        )
    }

    pub fn verify_with_extensions(
        extensions: &[ExtensionComponent],
        proof: Proof,
        program_info: &ProgramInfo,
        ad: &[u8],
        init_memory: &[MemoryInitializationEntry],
        exit_code: &[PublicOutputEntry],
        output_memory: &[PublicOutputEntry],
    ) -> Result<(), VerificationError> {
        Self::verify_with_extensions_and_limit(
            extensions,
            proof,
            program_info,
            ad,
            init_memory,
            exit_code,
            output_memory,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_with_extensions_and_limit(
        extensions: &[ExtensionComponent],
        proof: Proof,
        program_info: &ProgramInfo,
        ad: &[u8],
        init_memory: &[MemoryInitializationEntry],
        exit_code: &[PublicOutputEntry],
        output_memory: &[PublicOutputEntry],
        max_log_size: Option<u32>,
    ) -> Result<(), VerificationError> {
        let Proof {
            stark_proof: proof,
            claimed_sum,
            log_size: all_log_sizes,
            active_steps,
        } = proof;

        if claimed_sum.len() != extensions.len() + BASE_EXTENSIONS.len() + 1 {
            return Err(VerificationError::InvalidStructure(
                "claimed sum len mismatch".to_string(),
            ));
        }
        if all_log_sizes.len() != extensions.len() + BASE_EXTENSIONS.len() + 1 {
            return Err(VerificationError::InvalidStructure(
                "log size len mismatch".to_string(),
            ));
        }
        if proof.commitments.len() != EXPECTED_COMMITMENT_TREES
            || proof.decommitments.len() != EXPECTED_COMMITMENT_TREES
            || proof.queried_values.len() != EXPECTED_COMMITMENT_TREES
            || proof.sampled_values.len() != EXPECTED_COMMITMENT_TREES
        {
            return Err(VerificationError::InvalidStructure(
                "unexpected proof tree count".to_string(),
            ));
        }
        if claimed_sum.iter().sum::<SecureField>() != SecureField::zero() {
            return Err(VerificationError::InvalidStructure(
                "claimed logup sum is not zero".to_string(),
            ));
        }

        let extensions_config = ExtensionsConfig::from(extensions);
        let extensions_iter = BASE_EXTENSIONS.iter().chain(extensions);
        Self::validate_verifier_bounds(
            &all_log_sizes,
            active_steps,
            extensions_iter.clone(),
            program_info,
            init_memory,
            exit_code,
            output_memory,
            max_log_size,
        )?;

        let config = consensus_pcs_config();
        if proof.config.pow_bits != config.pow_bits
            || proof.config.fri_config.log_blowup_factor != config.fri_config.log_blowup_factor
            || proof.config.fri_config.log_last_layer_degree_bound
                != config.fri_config.log_last_layer_degree_bound
            || proof.config.fri_config.n_queries != config.fri_config.n_queries
        {
            return Err(VerificationError::InvalidStructure(
                "proof PCS config does not match consensus parameters".to_string(),
            ));
        }
        let verifier_channel = &mut Blake2sChannel::default();
        for &byte in ad {
            verifier_channel.mix_u64(byte.into());
        }
        all_log_sizes.iter().for_each(|log_size| {
            verifier_channel.mix_u64(*log_size as u64);
        });
        verifier_channel.mix_u64(u64::from(active_steps));

        let commitment_scheme = &mut CommitmentSchemeVerifier::<Blake2sMerkleChannel>::new(config);

        // simulate the prover and compute expected commitment to preprocessed trace
        {
            let config = consensus_pcs_config();
            let verifier_channel = &mut verifier_channel.clone();
            let twiddles = SimdBackend::precompute_twiddles(
                CanonicCoset::new(
                    all_log_sizes
                        .iter()
                        .copied()
                        .max()
                        .expect("log sizes is empty")
                        + LOG_CONSTRAINT_DEGREE
                        + config.fri_config.log_blowup_factor,
                )
                .circle_domain()
                .half_coset,
            );
            let commitment_scheme =
                &mut CommitmentSchemeProver::<SimdBackend, Blake2sMerkleChannel>::new(
                    config, &twiddles,
                );
            let preprocessed_trace = PreprocessedTraces::new(all_log_sizes[0]);
            let program_trace_ref = ProgramTraceRef {
                program_memory: program_info,
                init_memory,
                exit_code,
                public_output: output_memory,
            };
            let program_trace =
                ProgramTracesBuilder::new(all_log_sizes[0], program_trace_ref).finalize();

            let mut tree_builder = commitment_scheme.tree_builder();
            let _preprocessed_trace_location = tree_builder.extend_evals(
                preprocessed_trace
                    .into_circle_evaluation()
                    .into_iter()
                    .chain(program_trace.into_circle_evaluation()),
            );
            // Handle extensions for the preprocessed trace
            for (ext, log_size) in extensions_iter
                .clone()
                .zip(all_log_sizes.get(1..).unwrap_or_default())
            {
                tree_builder
                    .extend_evals(ext.generate_preprocessed_trace(*log_size, program_trace_ref));
            }
            tree_builder.commit(verifier_channel);

            let preprocessed_expected = commitment_scheme.roots()[PREPROCESSED_TRACE_IDX];
            let preprocessed = proof.commitments[PREPROCESSED_TRACE_IDX];
            if preprocessed_expected != preprocessed {
                return Err(VerificationError::InvalidStructure(format!("invalid commitment to preprocessed trace: \
                                                                        expected {preprocessed_expected}, got {preprocessed}")));
            }
        }

        // Retrieve the expected column sizes in each commitment interaction, from the AIR.

        // Info evaluation can be avoided if the prover sends lookup elements along with the proof, this requires
        // implementing  [`serde::Serialize`] for all relations and [`AllLookupElements`]. Note that the verifier
        // should still independently draw elements and match it against received ones.
        let mut sizes = vec![
            components::machine_component_info::<C>(extensions_config.clone())
                .mask_offsets
                .as_cols_ref()
                .map_cols(|_| all_log_sizes[0]),
        ];
        for (ext, log_size) in extensions_iter
            .clone()
            .zip(all_log_sizes.get(1..).unwrap_or_default())
        {
            sizes.push(ext.trace_sizes(*log_size));
        }
        let mut log_sizes = TreeVec::concat_cols(sizes.into_iter());
        // use the fact that preprocessed columns are only allowed to have [0] mask
        log_sizes[PREPROCESSED_TRACE_IDX] =
            vec![all_log_sizes[0]; PreprocessedColumn::COLUMNS_NUM + ProgramColumn::COLUMNS_NUM];
        for (ext, log_size) in extensions_iter
            .clone()
            .zip(all_log_sizes.get(1..).unwrap_or_default())
        {
            // extending log_sizes[PREPROCESSED_TRACE_IDX] with the dimension of the preprocessed columns
            log_sizes[PREPROCESSED_TRACE_IDX].extend(ext.preprocessed_trace_sizes(*log_size));
        }

        for idx in [PREPROCESSED_TRACE_IDX, ORIGINAL_TRACE_IDX] {
            commitment_scheme.commit(proof.commitments[idx], &log_sizes[idx], verifier_channel);
        }

        let mut lookup_elements = AllLookupElements::default();
        C::draw_lookup_elements(&mut lookup_elements, verifier_channel, &extensions_config);

        let tree_span_provider = &mut TraceLocationAllocator::default();
        let main_component = MachineComponent::new(
            tree_span_provider,
            MachineEval::<C>::new(
                all_log_sizes[0],
                lookup_elements.clone(),
                extensions_config,
                active_steps,
            ),
            claimed_sum[0],
        );

        let ext_components: Vec<Box<dyn Component>> = extensions_iter
            .zip(claimed_sum.get(1..).unwrap_or_default())
            .zip(all_log_sizes.get(1..).unwrap_or_default())
            .map(|((ext, claimed_sum), log_size)| {
                ext.to_component(
                    tree_span_provider,
                    &lookup_elements,
                    *log_size,
                    *claimed_sum,
                )
            })
            .collect();
        let mut components_ref: Vec<&dyn Component> = ext_components.iter().map(|c| &**c).collect();
        components_ref.insert(0, &main_component);

        verifier_channel.mix_felts(&claimed_sum);
        commitment_scheme.commit(
            proof.commitments[INTERACTION_TRACE_IDX],
            &log_sizes[INTERACTION_TRACE_IDX],
            verifier_channel,
        );

        let expected_components = Components {
            components: components_ref.clone(),
            n_preprocessed_columns: log_sizes[PREPROCESSED_TRACE_IDX].len(),
        };
        let mut expected_sample_points = expected_components.mask_points(CirclePoint::zero());
        expected_sample_points.push(vec![vec![CirclePoint::zero()]; SECURE_EXTENSION_DEGREE]);
        if proof.sampled_values.len() != expected_sample_points.len()
            || proof
                .sampled_values
                .iter()
                .zip(expected_sample_points.iter())
                .any(|(actual_tree, expected_tree)| {
                    actual_tree.len() != expected_tree.len()
                        || actual_tree.iter().zip(expected_tree.iter()).any(
                            |(actual_col, expected_col)| actual_col.len() != expected_col.len(),
                        )
                })
        {
            return Err(VerificationError::InvalidStructure(
                "unexpected sampled_values shape".to_string(),
            ));
        }

        verify(&components_ref, verifier_channel, commitment_scheme, proof)
    }

    /// Computes minimum allowed log_size from a slice of lengths.
    fn max_log_size(sizes: &[usize]) -> u32 {
        sizes
            .iter()
            .map(|size| size.next_power_of_two().trailing_zeros())
            .max()
            .expect("sizes is empty")
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_verifier_bounds<'a>(
        all_log_sizes: &[u32],
        active_steps: u32,
        extensions: impl Iterator<Item = &'a ExtensionComponent>,
        program_info: &ProgramInfo,
        init_memory: &[MemoryInitializationEntry],
        exit_code: &[PublicOutputEntry],
        output_memory: &[PublicOutputEntry],
        max_log_size: Option<u32>,
    ) -> Result<(), VerificationError> {
        let cap = max_log_size.unwrap_or(usize::BITS - 1).min(usize::BITS - 1);
        let main_log_size = all_log_sizes[0];
        if !(PreprocessedTraces::MIN_LOG_SIZE..=cap).contains(&main_log_size) {
            return Err(VerificationError::InvalidStructure(format!(
                "invalid main trace log_size {main_log_size}"
            )));
        }
        let max_main_rows = 1usize
            .checked_shl(main_log_size)
            .ok_or_else(|| VerificationError::InvalidStructure("main log_size overflow".into()))?;
        if active_steps == 0 || (active_steps as usize) > max_main_rows {
            return Err(VerificationError::InvalidStructure(format!(
                "invalid active_steps {active_steps} for max_main_rows {max_main_rows}"
            )));
        }
        if program_info.program.len() > max_main_rows {
            return Err(VerificationError::InvalidStructure(
                "program is longer than trace size".to_string(),
            ));
        }
        if let Some(first) = program_info.program.first() {
            let base_pc = first.pc;
            for (idx, entry) in program_info.program.iter().enumerate() {
                let expected_pc = (idx * nexus_vm::WORD_SIZE)
                    .checked_add(base_pc as usize)
                    .and_then(|value| u32::try_from(value).ok());
                if expected_pc != Some(entry.pc) {
                    return Err(VerificationError::InvalidStructure(
                        "program instructions are not contiguous".to_string(),
                    ));
                }
            }
        }
        let ram_entries = init_memory
            .len()
            .checked_add(exit_code.len())
            .and_then(|sum| sum.checked_add(output_memory.len()))
            .ok_or_else(|| {
                VerificationError::InvalidStructure("memory initialization size overflow".into())
            })?;

        for (ext, &log_size) in extensions.zip(all_log_sizes.get(1..).unwrap_or_default()) {
            if !(LOG_N_LANES..=cap).contains(&log_size) {
                return Err(VerificationError::InvalidStructure(format!(
                    "invalid extension trace log_size {log_size}"
                )));
            }
            let valid_size = match ext {
                ExtensionComponent::FinalReg(_) => log_size == 5,
                ExtensionComponent::BitOpMultiplicity(_) => log_size == 8,
                ExtensionComponent::Multiplicity8(_) => log_size == LOG_N_LANES,
                ExtensionComponent::Multiplicity16(_) => log_size == 4,
                ExtensionComponent::Multiplicity32(_) => log_size == 5,
                ExtensionComponent::Multiplicity128(_) => log_size == 7,
                ExtensionComponent::Multiplicity256(_) => log_size == 8,
                ExtensionComponent::RamInitFinal(_) => 1usize
                    .checked_shl(log_size)
                    .is_some_and(|rows| rows >= ram_entries),
                ExtensionComponent::XorTable(_) | ExtensionComponent::BitNotAndTable(_) => {
                    log_size == 12
                }
                ExtensionComponent::BitRotateTable(_) => log_size == 11,
                ExtensionComponent::KeccakRound(_)
                | ExtensionComponent::PermutationMemoryCheck(_) => true,
            };
            if !valid_size {
                return Err(VerificationError::InvalidStructure(format!(
                    "invalid log_size {log_size} for extension {ext:?}"
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_vm::{
        riscv::{BasicBlock, BuiltinOpcode, Instruction, Opcode},
        trace::k_trace_direct,
    };

    #[test]
    fn prove_verify() {
        let basic_block = vec![BasicBlock::new(vec![
            Instruction::new_ir(Opcode::from(BuiltinOpcode::ADDI), 1, 0, 1),
            Instruction::new_ir(Opcode::from(BuiltinOpcode::ADD), 2, 1, 0),
            Instruction::new_ir(Opcode::from(BuiltinOpcode::ADD), 3, 2, 1),
            Instruction::new_ir(Opcode::from(BuiltinOpcode::ADD), 4, 3, 2),
            Instruction::new_ir(Opcode::from(BuiltinOpcode::ADD), 5, 4, 3),
            Instruction::new_ir(Opcode::from(BuiltinOpcode::ADD), 6, 5, 4),
        ])];
        let (view, program_trace) =
            k_trace_direct(&basic_block, 1).expect("error generating trace");

        let proof = Machine::<BaseComponent>::prove(&program_trace, &view).unwrap();
        Machine::<BaseComponent>::verify(
            proof.clone(),
            view.get_program_memory(),
            &[],
            &[
                view.get_public_input(),
                view.get_ro_initial_memory(),
                view.get_rw_initial_memory(),
            ]
            .concat(),
            view.get_exit_code(),
            view.get_public_output(),
        )
        .unwrap();

        assert_eq!(proof.active_steps, 6);
        assert!((1u32 << proof.log_size[0]) > proof.active_steps);

        let mut tampered_steps = proof.clone();
        tampered_steps.active_steps += 1;
        assert!(Machine::<BaseComponent>::verify(
            tampered_steps,
            view.get_program_memory(),
            &[],
            &[
                view.get_public_input(),
                view.get_ro_initial_memory(),
                view.get_rw_initial_memory(),
            ]
            .concat(),
            view.get_exit_code(),
            view.get_public_output(),
        )
        .is_err());

        // Real ELF proof binds active_steps strictly below padded 1 << log_size.
        {
            use nexus_vm::elf::ElfFile;
            use nexus_vm::trace::k_trace;
            let elf = ElfFile::from_bytes(include_bytes!("../../vm/test/fib_10.elf")).unwrap();
            let (v0, t0) = k_trace(elf, &[], &[], &[], 1).unwrap();
            let p0 = Machine::<BaseComponent>::prove(&t0, &v0).unwrap();
            assert!(p0.active_steps < (1u32 << p0.log_size[0]));
            assert_eq!(p0.active_steps as usize, t0.get_num_steps());
            let mut forged = p0.clone();
            forged.active_steps = 1u32 << p0.log_size[0];
            assert!(Machine::<BaseComponent>::verify(
                forged,
                v0.get_program_memory(),
                &[],
                &[
                    v0.get_public_input(),
                    v0.get_ro_initial_memory(),
                    v0.get_rw_initial_memory(),
                ]
                .concat(),
                v0.get_exit_code(),
                v0.get_public_output(),
            )
            .is_err());
        }

        let mut oversized = proof.clone();
        oversized.log_size[0] = DEFAULT_MAX_VERIFIER_LOG_SIZE + 1;
        assert!(matches!(
            Machine::<BaseComponent>::verify_bounded(
                oversized,
                view.get_program_memory(),
                &[],
                &[],
                view.get_exit_code(),
                view.get_public_output(),
                DEFAULT_MAX_VERIFIER_LOG_SIZE,
            ),
            Err(VerificationError::InvalidStructure(_))
        ));

        let mut shift_overflow = proof.clone();
        shift_overflow.log_size[0] = usize::BITS;
        assert!(matches!(
            Machine::<BaseComponent>::verify_bounded(
                shift_overflow,
                view.get_program_memory(),
                &[],
                &[],
                view.get_exit_code(),
                view.get_public_output(),
                u32::MAX,
            ),
            Err(VerificationError::InvalidStructure(_))
        ));

        let mut undersized = proof.clone();
        undersized.log_size[0] = 2;
        assert!(matches!(
            Machine::<BaseComponent>::verify(
                undersized,
                view.get_program_memory(),
                &[],
                &[],
                view.get_exit_code(),
                view.get_public_output(),
            ),
            Err(VerificationError::InvalidStructure(_))
        ));

        let mut truncated_sum = proof.clone();
        truncated_sum.claimed_sum.pop();
        assert!(matches!(
            Machine::<BaseComponent>::verify(
                truncated_sum,
                view.get_program_memory(),
                &[],
                &[],
                view.get_exit_code(),
                view.get_public_output(),
            ),
            Err(VerificationError::InvalidStructure(_))
        ));

        assert!(consensus_pcs_config().security_bits() >= 100);

        // Extra commitment / malformed sampled_values shape / weaker PcsConfig must fail cleanly.
        let mut extra_tree = proof.clone();
        extra_tree
            .stark_proof
            .0
            .commitments
            .0
            .push(extra_tree.stark_proof.0.commitments[0]);
        assert!(matches!(
            Machine::<BaseComponent>::verify(
                extra_tree,
                view.get_program_memory(),
                &[],
                &[],
                view.get_exit_code(),
                view.get_public_output(),
            ),
            Err(VerificationError::InvalidStructure(_))
        ));

        let mut bad_sampled = proof.clone();
        bad_sampled.stark_proof.0.sampled_values[0].pop();
        assert!(matches!(
            Machine::<BaseComponent>::verify_bounded(
                bad_sampled,
                view.get_program_memory(),
                &[],
                &[],
                view.get_exit_code(),
                view.get_public_output(),
                DEFAULT_MAX_VERIFIER_LOG_SIZE,
            ),
            Err(VerificationError::InvalidStructure(_))
        ));

        let mut weak_cfg = proof;
        weak_cfg.stark_proof.0.config = PcsConfig::default();
        assert!(matches!(
            Machine::<BaseComponent>::verify(
                weak_cfg,
                view.get_program_memory(),
                &[],
                &[],
                view.get_exit_code(),
                view.get_public_output(),
            ),
            Err(VerificationError::InvalidStructure(_))
        ));
    }

    #[test]
    fn rejects_all_padding_and_non_halting_execution_with_exit_code() {
        use nexus_vm::elf::ElfFile;
        use nexus_vm::trace::k_trace;

        let elf_bytes = include_bytes!("../../vm/test/fib_10.elf");
        let elf = ElfFile::from_bytes(elf_bytes).unwrap();
        let (view, real_trace) = k_trace(elf, &[], &[], &[], 1).unwrap();

        // Adversarial trace with 0 executed steps (all padding) must fail to prove or verify.
        let mut empty_trace = real_trace.clone();
        empty_trace.blocks.clear();
        let empty_res = Machine::<BaseComponent>::prove(&empty_trace, &view);
        if let Ok(proof) = empty_res {
            assert!(Machine::<BaseComponent>::verify(
                proof,
                view.get_program_memory(),
                &[],
                &[
                    view.get_ro_initial_memory(),
                    view.get_rw_initial_memory(),
                    view.get_public_input(),
                ]
                .concat(),
                view.get_exit_code(),
                view.get_public_output(),
            )
            .is_err());
        }

        // Adversarial trace truncated before Exit syscall (never reaching IsSysHalt) must also fail.
        let mut truncated_trace = real_trace;
        truncated_trace.blocks.truncate(1);
        truncated_trace.blocks[0].steps.truncate(1);
        let truncated_res = Machine::<BaseComponent>::prove(&truncated_trace, &view);
        if let Ok(proof) = truncated_res {
            assert!(Machine::<BaseComponent>::verify(
                proof,
                view.get_program_memory(),
                &[],
                &[
                    view.get_ro_initial_memory(),
                    view.get_rw_initial_memory(),
                    view.get_public_input(),
                ]
                .concat(),
                view.get_exit_code(),
                view.get_public_output(),
            )
            .is_err());
        }
    }
}

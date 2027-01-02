use num_traits::Zero;
use stwo::{
    core::{
        fields::{m31::BaseField, qm31::SecureField},
        ColumnVec,
    },
    prover::{
        backend::simd::{
            column::BaseColumn,
            m31::{PackedBaseField, LOG_N_LANES},
            qm31::PackedSecureField,
            SimdBackend,
        },
        poly::{circle::CircleEvaluation, BitReversedOrder},
    },
};

use nexus_common::constants::WORD_SIZE_HALVED;
use nexus_vm::WORD_SIZE;
use stwo_constraint_framework::{LogupTraceGenerator, Relation};

use super::PermutationMemoryCheckEval;
use crate::{
    components::lookups::{
        KeccakExecutionLookupElements, KeccakStateLookupElements, LoadStoreLookupElements,
        Range256LookupElements,
    },
    extensions::ComponentTrace,
    trace::sidenote::SideNote,
};

pub(super) use crate::extensions::keccak::round::trace::{
    get_is_padding_base_column, preprocessed_is_last_column,
};

pub fn generate_keccak_mem_check_trace(log_size: u32, side_note: &mut SideNote) -> ComponentTrace {
    let state_size = PermutationMemoryCheckEval::STATE_SIZE;
    // [in_state, out_state, addrs, prev_ts, clk, ts_diff, addr_carries, ts_carries]
    let mut original_trace = vec![
        vec![BaseField::zero(); 1 << log_size];
        state_size * 2
            + state_size * WORD_SIZE_HALVED * 2
            + WORD_SIZE_HALVED
            + state_size * WORD_SIZE
            + state_size * 2
    ];

    for (row, &input) in side_note.keccak.inputs.iter().enumerate() {
        let mut output = input;
        tiny_keccak::keccakf(&mut output);

        let (input_output_trace, rem) = original_trace.as_mut_slice().split_at_mut(state_size * 2);
        for (col, byte) in input.into_iter().flat_map(u64::to_le_bytes).enumerate() {
            input_output_trace[col][row] = BaseField::from(byte as u32);
        }
        for (col, byte) in output.into_iter().flat_map(u64::to_le_bytes).enumerate() {
            input_output_trace[col + PermutationMemoryCheckEval::STATE_SIZE][row] =
                BaseField::from(byte as u32);
        }

        let (addr_trace, rem) = rem.split_at_mut(state_size * WORD_SIZE_HALVED);

        let mask = (1 << 16) - 1;
        let shift = 16;
        let addr = side_note.keccak.addresses[row];
        for (col, limb) in (0..state_size)
            .flat_map(|i| {
                let addr = addr + i as u32;
                [addr & mask, (addr >> shift) & mask]
            })
            .enumerate()
        {
            addr_trace[col][row] = limb.into();
        }

        let timestamps = &side_note.keccak.timestamps[row];
        let clk = side_note.keccak.clks[row];
        // prev ts
        let (ts_trace, rem) = rem.split_at_mut(state_size * WORD_SIZE_HALVED);
        for (col, limb) in timestamps
            .iter()
            .copied()
            .flat_map(|ts| [ts & mask, (ts >> shift) & mask])
            .enumerate()
        {
            ts_trace[col][row] = limb.into();
        }

        // clk (write timestamp)
        let (clk_trace, rem) = rem.split_at_mut(WORD_SIZE_HALVED);
        clk_trace[0][row] = (clk & mask).into();
        clk_trace[1][row] = ((clk >> shift) & mask).into();

        // ts_diff = clk - 1 - prev_ts (4 bytes per byte entry) and low-16-bit borrow carry
        let (diff_trace, rem) = rem.split_at_mut(state_size * WORD_SIZE);
        let (addr_carries_trace, rem) = rem.split_at_mut(state_size);
        let (ts_carries_trace, _) = rem.split_at_mut(state_size);

        for (i, &prev_ts) in timestamps.iter().enumerate() {
            let diff = clk
                .checked_sub(1)
                .and_then(|v| v.checked_sub(prev_ts))
                .expect("keccak previous timestamp must precede CPU clock");
            for (b_idx, &byte) in diff.to_le_bytes().iter().enumerate() {
                diff_trace[i * WORD_SIZE + b_idx][row] = BaseField::from(u32::from(byte));
            }
            let carry = (prev_ts & mask) + (diff & mask) + 1 >= (1 << 16);
            ts_carries_trace[i][row] = BaseField::from(u32::from(carry));
        }

        // addr carries
        for (col, carry) in (0..state_size)
            .map(|i| (addr + i as u32) & mask == mask)
            .enumerate()
        {
            addr_carries_trace[col][row] = BaseField::from(u32::from(carry));
        }
    }
    let real_rows = side_note.keccak.inputs.len();
    let is_padding = get_is_padding_base_column(log_size, real_rows);

    let ts_diff_start = state_size * 2 + state_size * WORD_SIZE_HALVED * 2 + WORD_SIZE_HALVED;
    let ts_diff_end = ts_diff_start + state_size * WORD_SIZE;
    for col in &original_trace[ts_diff_start..ts_diff_end] {
        for elm in col {
            side_note.range256.multiplicity[elm.0 as usize] += 1;
        }
    }

    let mut original_trace: Vec<BaseColumn> = original_trace
        .into_iter()
        .map(BaseColumn::from_iter)
        .collect();
    original_trace.push(is_padding);
    let preprocessed_trace = vec![preprocessed_is_last_column(log_size)];

    ComponentTrace {
        log_size,
        preprocessed_trace,
        original_trace,
    }
}

pub(super) struct MemoryCheckLogUpGenerator<'a> {
    pub(super) component_trace: &'a ComponentTrace,
}

impl MemoryCheckLogUpGenerator<'_> {
    pub fn interaction_trace(
        &self,
        state_lookup_elements: &KeccakStateLookupElements,
        memory_lookup_elements: &LoadStoreLookupElements,
        execution_lookup_elements: &KeccakExecutionLookupElements,
        range256_lookup_elements: &Range256LookupElements,
    ) -> (
        ColumnVec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>>,
        SecureField,
    ) {
        let state_size = PermutationMemoryCheckEval::STATE_SIZE;
        let log_size = self.component_trace.log_size;
        let mut logup_gen = LogupTraceGenerator::new(log_size);

        let original_trace = self.component_trace.original_trace.as_slice();

        let (input_state, trace) = original_trace.split_at(state_size);
        let (output_state, trace) = trace.split_at(state_size);

        let (addrs, trace) = trace.split_at(state_size * WORD_SIZE_HALVED);
        let (prev_ts, trace) = trace.split_at(state_size * WORD_SIZE_HALVED);
        let (clk, trace) = trace.split_at(WORD_SIZE_HALVED);
        let (ts_diff, rem) = trace.split_at(state_size * WORD_SIZE);

        // skip carries
        let (_, rem) = rem.split_at(state_size * 2);

        assert_eq!(rem.len(), 1);
        let is_padding = &rem[0];

        self.state_logup_gen(
            &mut logup_gen,
            state_lookup_elements,
            input_state,
            output_state,
            is_padding,
        );
        self.memory_logup_gen(
            &mut logup_gen,
            memory_lookup_elements,
            input_state,
            output_state,
            addrs,
            prev_ts,
            clk,
            is_padding,
        );
        self.range256_logup_gen(&mut logup_gen, range256_lookup_elements, ts_diff);
        self.execution_logup_gen(
            &mut logup_gen,
            execution_lookup_elements,
            addrs,
            clk,
            is_padding,
        );
        logup_gen.finalize_last()
    }

    fn execution_logup_gen(
        &self,
        logup_gen: &mut LogupTraceGenerator,
        lookup_elements: &KeccakExecutionLookupElements,
        addrs: &[BaseColumn],
        clk: &[BaseColumn],
        is_padding: &BaseColumn,
    ) {
        let mut logup_col_gen = logup_gen.new_col();
        for vec_idx in 0..(1 << (self.component_trace.log_size - LOG_N_LANES)) {
            let tuple = [
                addrs[0].data[vec_idx],
                addrs[1].data[vec_idx],
                clk[0].data[vec_idx],
                clk[1].data[vec_idx],
            ];
            let denom = lookup_elements.combine(&tuple);
            let numerator: PackedSecureField =
                (is_padding.data[vec_idx] - PackedBaseField::from(BaseField::from(1))).into();
            logup_col_gen.write_frac(vec_idx, numerator, denom);
        }
        logup_col_gen.finalize_col();
    }

    fn range256_logup_gen(
        &self,
        logup_gen: &mut LogupTraceGenerator,
        lookup_elements: &Range256LookupElements,
        ts_diff: &[BaseColumn],
    ) {
        for pair in ts_diff.chunks_exact(2) {
            let mut logup_col_gen = logup_gen.new_col();
            for vec_idx in 0..(1 << (self.component_trace.log_size - LOG_N_LANES)) {
                let p0: PackedSecureField = lookup_elements.combine(&[pair[0].data[vec_idx]]);
                let p1: PackedSecureField = lookup_elements.combine(&[pair[1].data[vec_idx]]);
                logup_col_gen.write_frac(vec_idx, p0 + p1, p0 * p1);
            }
            logup_col_gen.finalize_col();
        }
    }

    fn state_logup_gen(
        &self,
        logup_gen: &mut LogupTraceGenerator,
        lookup_elements: &KeccakStateLookupElements,
        input_state: &[BaseColumn],
        output_state: &[BaseColumn],
        is_padding: &BaseColumn,
    ) {
        let mut logup_col_gen = logup_gen.new_col();
        for vec_idx in 0..(1 << (self.component_trace.log_size - LOG_N_LANES)) {
            let p0: PackedSecureField = {
                let tuple: Vec<PackedBaseField> =
                    input_state.iter().map(|col| col.data[vec_idx]).collect();
                lookup_elements.combine(&tuple)
            };
            let p1: PackedSecureField = {
                let tuple: Vec<PackedBaseField> =
                    output_state.iter().map(|col| col.data[vec_idx]).collect();
                lookup_elements.combine(&tuple)
            };
            let is_padding: PackedSecureField = is_padding.data[vec_idx].into();
            let numerator = is_padding * (p0 - p1) + p1 - p0;
            logup_col_gen.write_frac(vec_idx, numerator, p0 * p1);
        }
        logup_col_gen.finalize_col();
    }

    fn memory_logup_gen(
        &self,
        logup_gen: &mut LogupTraceGenerator,
        memory_lookup_elements: &LoadStoreLookupElements,
        input_state: &[BaseColumn],
        output_state: &[BaseColumn],
        addrs: &[BaseColumn],
        prev_ts: &[BaseColumn],
        clk: &[BaseColumn],
        is_padding: &BaseColumn,
    ) {
        for i in 0..PermutationMemoryCheckEval::STATE_SIZE {
            let j = i * WORD_SIZE_HALVED;
            let mut logup_col_gen = logup_gen.new_col();
            for vec_idx in 0..(1 << (self.component_trace.log_size - LOG_N_LANES)) {
                let prev_val = &input_state[i];
                let next_val = &output_state[i];
                let addr = &addrs[j..j + WORD_SIZE_HALVED];

                let p0: PackedSecureField = {
                    let prev_ts = &prev_ts[j..j + WORD_SIZE_HALVED];
                    let tuple: Vec<PackedBaseField> = addr
                        .iter()
                        .chain(std::iter::once(prev_val))
                        .chain(prev_ts)
                        .map(|col| col.data[vec_idx])
                        .collect();
                    memory_lookup_elements.combine(&tuple)
                };

                let p1: PackedSecureField = {
                    let tuple: Vec<PackedBaseField> = addr
                        .iter()
                        .chain(std::iter::once(next_val))
                        .chain(clk)
                        .map(|col| col.data[vec_idx])
                        .collect();
                    memory_lookup_elements.combine(&tuple)
                };
                let is_padding: PackedSecureField = is_padding.data[vec_idx].into();
                let numerator = is_padding * (p1 - p0) + p0 - p1;
                logup_col_gen.write_frac(vec_idx, numerator, p0 * p1);
            }

            logup_col_gen.finalize_col();
        }
    }
}

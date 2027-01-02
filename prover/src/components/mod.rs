use std::marker::PhantomData;

use stwo::core::fields::m31::BaseField;
use stwo_constraint_framework::{EvalAtRow, FrameworkComponent, FrameworkEval, InfoEvaluator};

use crate::{
    column::{Column, PreprocessedColumn},
    extensions::ExtensionsConfig,
    trace::eval::{preprocessed_trace_eval, trace_eval},
};

use super::{trace::eval::TraceEval, traits::MachineChip};

pub(crate) mod lookups;
pub(crate) use lookups::RegisteredLookupBound;

pub(super) const LOG_CONSTRAINT_DEGREE: u32 = 2;

pub use lookups::AllLookupElements;
pub type MachineComponent<C> = FrameworkComponent<MachineEval<C>>;

pub struct MachineEval<C> {
    log_n_rows: u32,
    lookup_elements: AllLookupElements,
    config: ExtensionsConfig,
    active_steps: u32,
    _phantom_data: PhantomData<C>,
}

impl<C> MachineEval<C> {
    pub(crate) fn new(
        log_n_rows: u32,
        lookup_elements: AllLookupElements,
        config: ExtensionsConfig,
        active_steps: u32,
    ) -> Self {
        Self {
            log_n_rows,
            lookup_elements,
            config,
            active_steps,
            _phantom_data: PhantomData,
        }
    }
}

impl<C: MachineChip> FrameworkEval for MachineEval<C> {
    fn log_size(&self) -> u32 {
        self.log_n_rows
    }

    fn max_constraint_log_degree_bound(&self) -> u32 {
        self.log_n_rows + LOG_CONSTRAINT_DEGREE
    }

    fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
        let trace_eval = TraceEval::new(&mut eval);
        C::add_constraints(&mut eval, &trace_eval, &self.lookup_elements, &self.config);

        // Bind `active_steps` to the unique last active execution row (`IsHaltingRequired == 1`)
        // so trace padding (`UniformTrace.k`) or dead instructions cannot inflate verified work.
        let [is_halting_required] = trace_eval!(trace_eval, Column::IsHaltingRequired);
        let clk_bytes = preprocessed_trace_eval!(trace_eval, PreprocessedColumn::Clk);
        if self.active_steps > 0 {
            let clk = clk_bytes[0].clone()
                + clk_bytes[1].clone() * BaseField::from(1 << 8)
                + clk_bytes[2].clone() * BaseField::from(1 << 16)
                + clk_bytes[3].clone() * BaseField::from(1 << 24);
            eval.add_constraint(
                is_halting_required * (clk - E::F::from(BaseField::from(self.active_steps))),
            );
        }

        if !self.lookup_elements.is_empty() {
            eval.finalize_logup();
        }
        eval
    }
}

pub(crate) fn machine_component_info<C: MachineChip>(config: ExtensionsConfig) -> InfoEvaluator {
    let eval = MachineEval::<C> {
        log_n_rows: 1,
        lookup_elements: AllLookupElements::dummy(),
        config,
        active_steps: 1,
        _phantom_data: PhantomData,
    };
    eval.evaluate(InfoEvaluator::empty())
}

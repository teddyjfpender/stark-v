//! Checked mixed no-copy/copy binding for exact resident interaction columns.

use std::ffi::c_void;

use metal::{Buffer, Device, MTLResourceOptions};
use stwo::core::fields::m31::{BaseField, P};
use stwo::core::fields::qm31::SecureField;
use stwo::core::poly::circle::CanonicCoset;
use stwo::prover::backend::Column;
use stwo::prover::backend::simd::column::BaseColumn;
use stwo::prover::poly::circle::CircleEvaluation;

use super::{ExactResidentInputs, ExactResidentOutputs, PostSubmitError, ProgramOutput};
use crate::resident_interaction_aot_manifest::RESIDENT_PROGRAMS;

pub(super) const THREADS: usize = 256;
const PAGE: usize = 16 * 1024;

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct ResidentGeometry {
    rows: u32,
    row_inverse: u32,
    source_base: u32,
    source_count: u32,
    output_base: u32,
    output_columns: u32,
    block_base: u32,
    block_count: u32,
    component: u32,
    claimed_index: u32,
    shape: u32,
    reserved: u32,
}

pub(super) fn buffer_with_data<T>(device: &Device, values: &[T]) -> Buffer {
    device.new_buffer_with_data(
        values.as_ptr().cast::<c_void>(),
        std::mem::size_of_val(values) as u64,
        MTLResourceOptions::StorageModeShared,
    )
}

fn can_alias<T>(values: &[T]) -> bool {
    let bytes = std::mem::size_of_val(values);
    (values.as_ptr() as usize).is_multiple_of(PAGE) && bytes.is_multiple_of(PAGE)
}

fn bind_source(device: &Device, values: &[BaseField]) -> Buffer {
    if can_alias(values) {
        device.new_buffer_with_bytes_no_copy(
            values.as_ptr().cast::<c_void>(),
            std::mem::size_of_val(values) as u64,
            MTLResourceOptions::StorageModeShared,
            None,
        )
    } else {
        buffer_with_data(device, values)
    }
}

struct BoundOutput {
    column: BaseColumn,
    buffer: Buffer,
    aliased: bool,
}

impl BoundOutput {
    fn new(device: &Device, rows: usize) -> Self {
        let mut column = BaseColumn::zeros(rows);
        let aliased = can_alias(column.as_slice());
        let buffer = if aliased {
            device.new_buffer_with_bytes_no_copy(
                column.as_mut_slice().as_mut_ptr().cast::<c_void>(),
                std::mem::size_of_val(column.as_slice()) as u64,
                MTLResourceOptions::StorageModeShared,
                None,
            )
        } else {
            buffer_with_data(device, column.as_slice())
        };
        Self {
            column,
            buffer,
            aliased,
        }
    }

    fn finish(
        mut self,
        instance: usize,
        coordinate_column: usize,
    ) -> Result<BaseColumn, PostSubmitError> {
        if self.aliased {
            for (row, value) in self.column.as_slice().iter().enumerate() {
                if value.0 >= P {
                    return Err(PostSubmitError::NonCanonicalOutput {
                        instance,
                        coordinate_column,
                        row,
                        value: value.0,
                    });
                }
            }
        } else {
            // SAFETY: this shared buffer was allocated from exactly `column.len()` u32 words,
            // remains live and immutable after checked command completion, and the caller holds
            // the runtime context lock. Metal guarantees suitable u32 alignment for `contents`.
            let words = unsafe {
                std::slice::from_raw_parts(self.buffer.contents().cast::<u32>(), self.column.len())
            };
            for (row, (output, value)) in self
                .column
                .as_mut_slice()
                .iter_mut()
                .zip(words.iter().copied())
                .enumerate()
            {
                if value >= P {
                    return Err(PostSubmitError::NonCanonicalOutput {
                        instance,
                        coordinate_column,
                        row,
                        value,
                    });
                }
                *output = BaseField::from_u32_unchecked(value);
            }
        }
        Ok(self.column)
    }
}

pub(super) struct BoundPrograms {
    pub(super) source_buffers: Vec<Buffer>,
    outputs: [Vec<BoundOutput>; 10],
    pub(super) source_addresses: Buffer,
    pub(super) output_addresses: Buffer,
    pub(super) geometries: [ResidentGeometry; 10],
    pub(super) total_blocks: usize,
}

impl BoundPrograms {
    pub(super) fn new(device: &Device, inputs: &ExactResidentInputs<'_>) -> Option<Self> {
        let mut source_buffers = Vec::with_capacity(
            RESIDENT_PROGRAMS
                .iter()
                .map(|manifest| manifest.source_columns.len())
                .sum(),
        );
        let mut source_addresses = Vec::with_capacity(source_buffers.capacity());
        let mut outputs: [Vec<BoundOutput>; 10] = std::array::from_fn(|_| vec![]);
        let mut output_addresses = Vec::with_capacity(
            RESIDENT_PROGRAMS
                .iter()
                .map(|manifest| manifest.secure_columns * 4)
                .sum(),
        );
        let mut source_base = 0usize;
        let mut output_base = 0usize;
        let mut block_base = 0usize;
        let geometries = std::array::from_fn(|instance| {
            let program = inputs.programs[instance];
            let manifest = RESIDENT_PROGRAMS[instance];
            for source in program.sources {
                let buffer = bind_source(device, source);
                source_addresses.push(buffer.gpu_address());
                source_buffers.push(buffer);
            }
            for _ in 0..manifest.secure_columns * 4 {
                let output = BoundOutput::new(device, program.rows);
                output_addresses.push(output.buffer.gpu_address());
                outputs[instance].push(output);
            }
            let block_count = program.rows.div_ceil(THREADS);
            let geometry = ResidentGeometry {
                rows: program.rows as u32,
                row_inverse: BaseField::from_u32_unchecked(program.rows as u32)
                    .inverse()
                    .0,
                source_base: source_base as u32,
                source_count: manifest.source_columns.len() as u32,
                output_base: output_base as u32,
                output_columns: manifest.secure_columns as u32,
                block_base: block_base as u32,
                block_count: block_count as u32,
                component: instance as u32,
                claimed_index: instance as u32,
                shape: match inputs.shape {
                    crate::resident_interaction_schema::ResidentShape::Sha2K => 0,
                    crate::resident_interaction_schema::ResidentShape::Keccak2K => 1,
                },
                reserved: 0,
            };
            source_base += manifest.source_columns.len();
            output_base += manifest.secure_columns * 4;
            block_base += block_count;
            geometry
        });
        Some(Self {
            source_addresses: buffer_with_data(device, &source_addresses),
            output_addresses: buffer_with_data(device, &output_addresses),
            source_buffers,
            outputs,
            geometries,
            total_blocks: block_base,
        })
    }

    pub(super) fn output_buffers(&self) -> impl Iterator<Item = &Buffer> {
        self.outputs
            .iter()
            .flat_map(|outputs| outputs.iter().map(|output| &output.buffer))
    }

    pub(super) fn into_outputs(
        self,
        claim_words: &[u32],
    ) -> Result<ExactResidentOutputs, PostSubmitError> {
        let mut claims = [SecureField::from_u32_unchecked(0, 0, 0, 0); 10];
        for (instance, claim) in claims.iter_mut().enumerate() {
            let mut coordinates = [BaseField::from_u32_unchecked(0); 4];
            for (coordinate, output) in coordinates.iter_mut().enumerate() {
                let value = claim_words[instance * 4 + coordinate];
                if value >= P {
                    return Err(PostSubmitError::NonCanonicalClaim {
                        instance,
                        coordinate,
                        value,
                    });
                }
                *output = BaseField::from_u32_unchecked(value);
            }
            *claim = SecureField::from_m31_array(coordinates);
        }
        let mut outputs = self.outputs.into_iter();
        let programs: [Result<ProgramOutput, PostSubmitError>; 10] =
            std::array::from_fn(|instance| {
                let columns = outputs.next().expect("one bound resident program");
                let trace = columns
                    .into_iter()
                    .enumerate()
                    .map(|(coordinate_column, output)| {
                        output.finish(instance, coordinate_column).map(|column| {
                            CircleEvaluation::new(
                                CanonicCoset::new(self.geometries[instance].rows.ilog2())
                                    .circle_domain(),
                                column,
                            )
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(ProgramOutput {
                    trace,
                    claimed_sum: claims[instance],
                })
            });
        let programs = programs
            .into_iter()
            .collect::<Result<Vec<_>, PostSubmitError>>()?
            .try_into()
            .unwrap_or_else(|_| unreachable!("ten resident outputs"));
        Ok(ExactResidentOutputs { programs })
    }
}

//! Generic four-pass runtime wrapped around the generated fraction programs.

use std::fmt::Write;

use crate::resident_interaction_schema::CapturedResidentShape;

pub(super) fn render(shape: &CapturedResidentShape) -> String {
    let max_batches = shape
        .components
        .iter()
        .map(|component| component.batch_count())
        .max()
        .expect("resident cohort is nonempty");
    let mut source = String::from(RUNTIME_PREAMBLE);
    writeln!(
        source,
        "constant uint RESIDENT_MAX_BATCHES = {max_batches}u;"
    )
    .unwrap();
    source.push_str("inline bool resident_generate_fractions(uint component, uint row, device const ColPtr* sources, device const uint* params, thread Fraction* outputs) {\n    switch (component) {\n");
    for (slot, component) in shape.components.iter().enumerate() {
        writeln!(source, "        case {slot}u: resident_component_{:02}(row, sources, params, outputs); return true;", component.index()).unwrap();
    }
    source.push_str("        default: return false;\n    }\n}\n");
    source.push_str(RUNTIME_KERNELS);
    source
}

const RUNTIME_PREAMBLE: &str = r#"
constant uint RESIDENT_THREADS = 256u;
constant uint RESIDENT_PROGRAM_COUNT = 10u;
constant uint RESIDENT_SCHEMA_ERROR = 0x80000000u;

struct MutColPtr { device uint* data; };
struct ResidentGeometry {
    uint rows;
    uint row_inverse;
    uint source_base;
    uint source_count;
    uint output_base;
    uint output_columns;
    uint block_base;
    uint block_count;
    uint component;
    uint claimed_index;
    uint shape;
    uint reserved;
};

inline uint m31_inv(uint value) {
    uint base = m31_canon(value), result = 1u, exponent = P - 2u;
    while (exponent != 0u) {
        if ((exponent & 1u) != 0u) result = m31_mul(result, base);
        base = m31_mul(base, base);
        exponent >>= 1u;
    }
    return result;
}
inline CM31v cm31_mul_r(CM31v value) {
    return CM31v{
        m31_sub(m31_add(value.a, value.a), value.b),
        m31_add(value.a, m31_add(value.b, value.b)),
    };
}
inline CM31v cm31_inv(CM31v value) {
    uint denominator = m31_add(m31_mul(value.a, value.a), m31_mul(value.b, value.b));
    uint inverse = m31_inv(denominator);
    return CM31v{m31_mul(value.a, inverse), m31_mul(m31_sub(0u, value.b), inverse)};
}
inline QM31v qm31_inv(QM31v value) {
    CM31v denominator = cm31_sub(cm31_mul(value.a, value.a), cm31_mul_r(cm31_mul(value.b, value.b)));
    CM31v inverse = cm31_inv(denominator);
    return QM31v{cm31_mul(value.a, inverse), cm31_mul(CM31v{m31_sub(0u, value.b.a), m31_sub(0u, value.b.b)}, inverse)};
}
inline bool qm31_is_zero(QM31v value) {
    return m31_canon(value.a.a) == 0u && m31_canon(value.a.b) == 0u
        && m31_canon(value.b.a) == 0u && m31_canon(value.b.b) == 0u;
}
inline void store_qm31(device uint* words, uint index, QM31v value) {
    uint base = index * 4u;
    words[base] = value.a.a; words[base + 1u] = value.a.b;
    words[base + 2u] = value.b.a; words[base + 3u] = value.b.b;
}
inline QM31v load_output(device const MutColPtr* outputs, uint base, uint column, uint row) {
    uint slot = base + column * 4u;
    return qm31_from_coords(outputs[slot].data[row], outputs[slot + 1u].data[row], outputs[slot + 2u].data[row], outputs[slot + 3u].data[row]);
}
inline void store_output(device const MutColPtr* outputs, uint base, uint column, uint row, QM31v value) {
    uint slot = base + column * 4u;
    outputs[slot].data[row] = value.a.a; outputs[slot + 1u].data[row] = value.a.b;
    outputs[slot + 2u].data[row] = value.b.a; outputs[slot + 3u].data[row] = value.b.b;
}
inline uint resident_instance_for_block(device const ResidentGeometry* instances, uint block) {
    for (uint instance = 0u; instance < RESIDENT_PROGRAM_COUNT; ++instance) {
        ResidentGeometry geometry = instances[instance];
        if (block >= geometry.block_base && block < geometry.block_base + geometry.block_count) return instance;
    }
    return RESIDENT_PROGRAM_COUNT;
}
inline uint resident_scan_storage_row(uint scan_index, uint rows) {
    uint circle_index = (scan_index & 1u) == 0u ? scan_index >> 1u : rows - 1u - (scan_index >> 1u);
    return bit_reverse_index(circle_index, ctz(rows));
}
inline bool resident_schema_matches(device const uint* manifest, uint shape) {
    if (shape > 1u) return false;
    for (uint index = 0u; index < 8u; ++index) {
        uint expected = shape == 0u ? RESIDENT_SHA2K_SCHEMA_DIGEST[index] : RESIDENT_KECCAK2K_SCHEMA_DIGEST[index];
        if (manifest[index] != expected) return false;
    }
    return true;
}
"#;

const RUNTIME_KERNELS: &str = r#"
kernel void resident_interaction_generate(
    device const ColPtr* sources [[buffer(0)]],
    device const MutColPtr* outputs [[buffer(1)]],
    device const uint* params [[buffer(2)]],
    device const ResidentGeometry* instances [[buffer(3)]],
    device const uint* manifest [[buffer(4)]],
    device atomic_uint* errors [[buffer(5)]],
    uint local_id [[thread_index_in_threadgroup]],
    uint3 group_position [[threadgroup_position_in_grid]]) {
    threadgroup QM31v prefixes[RESIDENT_THREADS];
    threadgroup QM31v suffixes[RESIDENT_THREADS];
    threadgroup QM31v group_inverse[1];
    uint block = group_position.x;
    uint instance_index = resident_instance_for_block(instances, block);
    if (instance_index >= RESIDENT_PROGRAM_COUNT) return;
    ResidentGeometry instance = instances[instance_index];
    if (!resident_schema_matches(manifest, instance.shape)) {
        atomic_fetch_or_explicit(&errors[0], RESIDENT_SCHEMA_ERROR, memory_order_relaxed);
        return;
    }
    uint row = (block - instance.block_base) * RESIDENT_THREADS + local_id;
    bool active = row < instance.rows;
    thread Fraction fractions[RESIDENT_MAX_BATCHES];
    QM31v row_product = QM31_ONE;
    if (active) {
        if (!resident_generate_fractions(instance.component, row, sources + instance.source_base, params, fractions)) {
            atomic_fetch_or_explicit(&errors[0], RESIDENT_SCHEMA_ERROR, memory_order_relaxed);
        } else {
            for (uint column = instance.output_columns; column-- > 0u;) {
                Fraction fraction = fractions[column];
                store_output(outputs, instance.output_base, column, row, qm31_mul(fraction.numerator, row_product));
                row_product = qm31_mul(row_product, fraction.denominator);
            }
            if (qm31_is_zero(row_product)) {
                atomic_fetch_or_explicit(&errors[0], 1u << instance_index, memory_order_relaxed);
                atomic_fetch_min_explicit(&errors[1u + instance_index], row, memory_order_relaxed);
                row_product = QM31_ONE;
            }
        }
    }
    prefixes[local_id] = row_product;
    suffixes[local_id] = row_product;
    for (uint stride = 1u; stride < RESIDENT_THREADS; stride <<= 1u) {
        threadgroup_barrier(mem_flags::mem_threadgroup);
        QM31v left = local_id >= stride ? prefixes[local_id - stride] : QM31_ONE;
        QM31v right = local_id + stride < RESIDENT_THREADS ? suffixes[local_id + stride] : QM31_ONE;
        threadgroup_barrier(mem_flags::mem_threadgroup);
        if (local_id >= stride) prefixes[local_id] = qm31_mul(left, prefixes[local_id]);
        if (local_id + stride < RESIDENT_THREADS) suffixes[local_id] = qm31_mul(suffixes[local_id], right);
    }
    threadgroup_barrier(mem_flags::mem_threadgroup);
    if (local_id == 0u) group_inverse[0] = qm31_inv(prefixes[RESIDENT_THREADS - 1u]);
    threadgroup_barrier(mem_flags::mem_threadgroup);
    QM31v left = local_id == 0u ? QM31_ONE : prefixes[local_id - 1u];
    QM31v right = local_id + 1u == RESIDENT_THREADS ? QM31_ONE : suffixes[local_id + 1u];
    QM31v running = qm31_mul(qm31_mul(left, right), group_inverse[0]);
    if (active) {
        QM31v accumulated = QM31_ZERO;
        for (uint column = 0u; column < instance.output_columns; ++column) {
            accumulated = qm31_add(accumulated, qm31_mul(load_output(outputs, instance.output_base, column, row), running));
            store_output(outputs, instance.output_base, column, row, accumulated);
            running = qm31_mul(running, fractions[column].denominator);
        }
    }
}

kernel void resident_interaction_scan_local(
    device const MutColPtr* outputs [[buffer(0)]],
    device const ResidentGeometry* instances [[buffer(1)]],
    device uint* block_sums [[buffer(2)]],
    device atomic_uint* errors [[buffer(3)]],
    uint local_id [[thread_index_in_threadgroup]],
    uint3 group_position [[threadgroup_position_in_grid]]) {
    threadgroup QM31v scan[RESIDENT_THREADS];
    if (atomic_load_explicit(&errors[0], memory_order_relaxed) != 0u) return;
    uint block = group_position.x;
    uint instance_index = resident_instance_for_block(instances, block);
    if (instance_index >= RESIDENT_PROGRAM_COUNT) return;
    ResidentGeometry instance = instances[instance_index];
    uint scan_index = (block - instance.block_base) * RESIDENT_THREADS + local_id;
    bool active = scan_index < instance.rows;
    uint row = active ? resident_scan_storage_row(scan_index, instance.rows) : 0u;
    scan[local_id] = active ? load_output(outputs, instance.output_base, instance.output_columns - 1u, row) : QM31_ZERO;
    for (uint stride = 1u; stride < RESIDENT_THREADS; stride <<= 1u) {
        threadgroup_barrier(mem_flags::mem_threadgroup);
        QM31v previous = local_id >= stride ? scan[local_id - stride] : QM31_ZERO;
        threadgroup_barrier(mem_flags::mem_threadgroup);
        if (local_id >= stride) scan[local_id] = qm31_add(previous, scan[local_id]);
    }
    threadgroup_barrier(mem_flags::mem_threadgroup);
    if (active) store_output(outputs, instance.output_base, instance.output_columns - 1u, row, scan[local_id]);
    if (local_id + 1u == RESIDENT_THREADS) store_qm31(block_sums, block, scan[local_id]);
}

kernel void resident_interaction_scan_blocks(
    device const ResidentGeometry* instances [[buffer(0)]],
    device uint* block_sums [[buffer(1)]],
    device uint* claimed_sums [[buffer(2)]],
    device atomic_uint* errors [[buffer(3)]],
    uint instance_index [[thread_position_in_grid]]) {
    if (atomic_load_explicit(&errors[0], memory_order_relaxed) != 0u || instance_index >= RESIDENT_PROGRAM_COUNT) return;
    ResidentGeometry instance = instances[instance_index];
    QM31v running = QM31_ZERO;
    for (uint local_block = 0u; local_block < instance.block_count; ++local_block) {
        uint block = instance.block_base + local_block;
        QM31v value = load_qm31(block_sums, block);
        store_qm31(block_sums, block, running);
        running = qm31_add(running, value);
    }
    store_qm31(claimed_sums, instance.claimed_index, running);
}

kernel void resident_interaction_scan_finalize(
    device const MutColPtr* outputs [[buffer(0)]],
    device const ResidentGeometry* instances [[buffer(1)]],
    device const uint* block_prefixes [[buffer(2)]],
    device const uint* claimed_sums [[buffer(3)]],
    device atomic_uint* errors [[buffer(4)]],
    uint global_row [[thread_position_in_grid]]) {
    if (atomic_load_explicit(&errors[0], memory_order_relaxed) != 0u) return;
    uint block = global_row / RESIDENT_THREADS;
    uint instance_index = resident_instance_for_block(instances, block);
    if (instance_index >= RESIDENT_PROGRAM_COUNT) return;
    ResidentGeometry instance = instances[instance_index];
    uint scan_index = (block - instance.block_base) * RESIDENT_THREADS + global_row % RESIDENT_THREADS;
    if (scan_index >= instance.rows) return;
    uint row = resident_scan_storage_row(scan_index, instance.rows);
    QM31v prefix = qm31_add(
        load_output(outputs, instance.output_base, instance.output_columns - 1u, row),
        load_qm31(block_prefixes, block));
    QM31v total = load_qm31(claimed_sums, instance.claimed_index);
    QM31v centered = qm31_sub(prefix, qm31_scale_m31(total, m31_mul(instance.row_inverse, scan_index + 1u)));
    store_output(outputs, instance.output_base, instance.output_columns - 1u, row, centered);
}
"#;

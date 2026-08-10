// Hand-reviewed fixed-shape runtime. Generated program constants are prepended by Rust.

constant uint M31_P = 0x7fffffffu;
constant uint LOOKUP_THREADS = 256u;
constant uint LOOKUP_PROGRAMS = 6u;

struct Cm31Value { uint a, b; };
struct Qm31Value { uint a, b, c, d; };
struct ColPtr { device const uint* data; };
struct MutColPtr { device uint* data; };

struct LookupGeometry {
    uint rows;
    uint row_inverse;
    uint block_base;
    uint block_count;
    uint program;
    uint reserved0;
    uint reserved1;
    uint reserved2;
};

constant Qm31Value QM_ZERO = { 0u, 0u, 0u, 0u };
constant Qm31Value QM_ONE = { 1u, 0u, 0u, 0u };

inline uint m31_canon(uint value) { return value == M31_P ? 0u : value; }
inline uint m31_add(uint lhs, uint rhs) {
    lhs = m31_canon(lhs);
    rhs = m31_canon(rhs);
    uint sum = lhs + rhs;
    return sum >= M31_P ? sum - M31_P : sum;
}
inline uint m31_sub(uint lhs, uint rhs) {
    lhs = m31_canon(lhs);
    rhs = m31_canon(rhs);
    return lhs >= rhs ? lhs - rhs : lhs + M31_P - rhs;
}
inline uint m31_neg(uint value) {
    value = m31_canon(value);
    return value == 0u ? 0u : M31_P - value;
}
inline uint m31_mul(uint lhs, uint rhs) {
    lhs = m31_canon(lhs);
    rhs = m31_canon(rhs);
    ulong product = (ulong)lhs * (ulong)rhs;
    ulong folded = (product & M31_P) + (product >> 31u);
    uint result = (uint)folded;
    return result >= M31_P ? result - M31_P : result;
}
inline uint m31_inv(uint value) {
    uint base = m31_canon(value), result = 1u, exponent = M31_P - 2u;
    while (exponent != 0u) {
        if ((exponent & 1u) != 0u) result = m31_mul(result, base);
        base = m31_mul(base, base);
        exponent >>= 1u;
    }
    return result;
}

inline Cm31Value cm_add(Cm31Value lhs, Cm31Value rhs) {
    return { m31_add(lhs.a, rhs.a), m31_add(lhs.b, rhs.b) };
}
inline Cm31Value cm_sub(Cm31Value lhs, Cm31Value rhs) {
    return { m31_sub(lhs.a, rhs.a), m31_sub(lhs.b, rhs.b) };
}
inline Cm31Value cm_mul(Cm31Value lhs, Cm31Value rhs) {
    uint ac = m31_mul(lhs.a, rhs.a);
    uint bd = m31_mul(lhs.b, rhs.b);
    uint cross = m31_mul(m31_add(lhs.a, lhs.b), m31_add(rhs.a, rhs.b));
    return { m31_sub(ac, bd), m31_sub(m31_sub(cross, ac), bd) };
}
inline Cm31Value cm_mul_r(Cm31Value value) {
    return {
        m31_sub(m31_add(value.a, value.a), value.b),
        m31_add(value.a, m31_add(value.b, value.b)),
    };
}
inline Cm31Value cm_inv(Cm31Value value) {
    uint norm = m31_add(m31_mul(value.a, value.a), m31_mul(value.b, value.b));
    uint inverse = m31_inv(norm);
    return { m31_mul(value.a, inverse), m31_mul(m31_neg(value.b), inverse) };
}

inline Qm31Value qm_add(Qm31Value lhs, Qm31Value rhs) {
    return {
        m31_add(lhs.a, rhs.a), m31_add(lhs.b, rhs.b),
        m31_add(lhs.c, rhs.c), m31_add(lhs.d, rhs.d),
    };
}
inline Qm31Value qm_sub(Qm31Value lhs, Qm31Value rhs) {
    return {
        m31_sub(lhs.a, rhs.a), m31_sub(lhs.b, rhs.b),
        m31_sub(lhs.c, rhs.c), m31_sub(lhs.d, rhs.d),
    };
}
inline Qm31Value qm_mul(Qm31Value lhs, Qm31Value rhs) {
    Cm31Value lhs0 = { lhs.a, lhs.b }, lhs1 = { lhs.c, lhs.d };
    Cm31Value rhs0 = { rhs.a, rhs.b }, rhs1 = { rhs.c, rhs.d };
    Cm31Value ac = cm_mul(lhs0, rhs0), bd = cm_mul(lhs1, rhs1);
    Cm31Value cross = cm_sub(cm_sub(cm_mul(cm_add(lhs0, lhs1), cm_add(rhs0, rhs1)), ac), bd);
    Cm31Value out0 = cm_add(ac, cm_mul_r(bd));
    return { out0.a, out0.b, cross.a, cross.b };
}
inline Qm31Value qm_mul_m31(Qm31Value value, uint scalar) {
    return {
        m31_mul(value.a, scalar), m31_mul(value.b, scalar),
        m31_mul(value.c, scalar), m31_mul(value.d, scalar),
    };
}
inline Qm31Value qm_inv(Qm31Value value) {
    Cm31Value c0 = { value.a, value.b }, c1 = { value.c, value.d };
    Cm31Value denominator = cm_sub(cm_mul(c0, c0), cm_mul_r(cm_mul(c1, c1)));
    Cm31Value inverse = cm_inv(denominator);
    Cm31Value out0 = cm_mul(c0, inverse);
    Cm31Value out1 = cm_mul({ m31_neg(c1.a), m31_neg(c1.b) }, inverse);
    return { out0.a, out0.b, out1.a, out1.b };
}
inline bool qm_is_zero(Qm31Value value) {
    return m31_canon(value.a) == 0u && m31_canon(value.b) == 0u
        && m31_canon(value.c) == 0u && m31_canon(value.d) == 0u;
}

inline Qm31Value load_qm(device const uint* words, uint index) {
    uint base = index * 4u;
    return {
        m31_canon(words[base]), m31_canon(words[base + 1u]),
        m31_canon(words[base + 2u]), m31_canon(words[base + 3u]),
    };
}
inline void store_qm(device uint* words, uint index, Qm31Value value) {
    uint base = index * 4u;
    words[base] = value.a;
    words[base + 1u] = value.b;
    words[base + 2u] = value.c;
    words[base + 3u] = value.d;
}
inline Qm31Value load_output(device const MutColPtr* outputs, uint program, uint row) {
    uint base = program * 4u;
    return {
        m31_canon(outputs[base].data[row]), m31_canon(outputs[base + 1u].data[row]),
        m31_canon(outputs[base + 2u].data[row]), m31_canon(outputs[base + 3u].data[row]),
    };
}
inline void store_output(
    device const MutColPtr* outputs,
    uint program,
    uint row,
    Qm31Value value
) {
    uint base = program * 4u;
    outputs[base].data[row] = value.a;
    outputs[base + 1u].data[row] = value.b;
    outputs[base + 2u].data[row] = value.c;
    outputs[base + 3u].data[row] = value.d;
}

inline bool digest_matches(device const uint* manifest) {
    for (uint word = 0u; word < 8u; ++word) {
        if (manifest[word] != LOOKUP_MANIFEST_SHA256[word]) return false;
    }
    return true;
}
inline bool terminal_gate(
    device const uint* manifest,
    device atomic_uint* errors,
    uint local_id,
    threadgroup uint* allowed
) {
    if (local_id == 0u) {
        bool digest_ok = digest_matches(manifest);
        if (!digest_ok) atomic_fetch_or_explicit(&errors[0], 1u, memory_order_relaxed);
        allowed[0] = digest_ok && atomic_load_explicit(&errors[0], memory_order_relaxed) == 0u;
    }
    threadgroup_barrier(mem_flags::mem_threadgroup);
    return allowed[0] != 0u;
}

inline uint program_for_block(device const LookupGeometry* geometries, uint block) {
    uint program = 0u;
    while (program + 1u < LOOKUP_PROGRAMS
        && block >= geometries[program + 1u].block_base) {
        ++program;
    }
    return program;
}
inline uint bit_reverse_index(uint value, uint log_size) {
    return reverse_bits(value) >> (32u - log_size);
}
inline uint scan_storage_row(uint scan_index, uint rows) {
    uint circle_index = (scan_index & 1u) == 0u
        ? scan_index >> 1u
        : rows - 1u - (scan_index >> 1u);
    return bit_reverse_index(circle_index, ctz(rows));
}

inline Qm31Value lookup_denominator(uint program, uint row, device const uint* params) {
    uint parameter_base = LOOKUP_PARAM_BASE[program];
    Qm31Value denominator = QM_ZERO;
    for (uint coordinate = 0u; coordinate < LOOKUP_ARITY[program]; ++coordinate) {
        denominator = qm_add(
            denominator,
            qm_mul_m31(
                load_qm(params, parameter_base + coordinate),
                lookup_table_value(program, coordinate, row)));
    }
    return qm_sub(denominator, load_qm(params, parameter_base + LOOKUP_ARITY[program]));
}

kernel void lookup_interaction_generate(
    device const ColPtr* multiplicities [[buffer(0)]],
    device const MutColPtr* outputs [[buffer(1)]],
    device const uint* params [[buffer(2)]],
    device const LookupGeometry* geometries [[buffer(3)]],
    device const uint* manifest [[buffer(4)]],
    device atomic_uint* errors [[buffer(5)]],
    uint local_id [[thread_index_in_threadgroup]],
    uint3 group_position [[threadgroup_position_in_grid]])
{
    threadgroup uint allowed[1];
    if (!terminal_gate(manifest, errors, local_id, allowed)) return;

    threadgroup Qm31Value prefixes[LOOKUP_THREADS];
    threadgroup Qm31Value suffixes[LOOKUP_THREADS];
    threadgroup Qm31Value group_inverse[1];
    uint block = group_position.x;
    uint program = program_for_block(geometries, block);
    LookupGeometry geometry = geometries[program];
    uint row = (block - geometry.block_base) * LOOKUP_THREADS + local_id;
    Qm31Value denominator = lookup_denominator(program, row, params);
    if (qm_is_zero(denominator)) {
        atomic_fetch_or_explicit(&errors[0], 1u << (program + 1u), memory_order_relaxed);
        atomic_fetch_min_explicit(&errors[program + 1u], row, memory_order_relaxed);
        denominator = QM_ONE;
    }

    prefixes[local_id] = denominator;
    suffixes[local_id] = denominator;
    for (uint stride = 1u; stride < LOOKUP_THREADS; stride <<= 1u) {
        threadgroup_barrier(mem_flags::mem_threadgroup);
        Qm31Value prefix = local_id >= stride ? prefixes[local_id - stride] : QM_ONE;
        Qm31Value suffix = local_id + stride < LOOKUP_THREADS
            ? suffixes[local_id + stride]
            : QM_ONE;
        threadgroup_barrier(mem_flags::mem_threadgroup);
        if (local_id >= stride) prefixes[local_id] = qm_mul(prefix, prefixes[local_id]);
        if (local_id + stride < LOOKUP_THREADS) {
            suffixes[local_id] = qm_mul(suffixes[local_id], suffix);
        }
    }
    threadgroup_barrier(mem_flags::mem_threadgroup);
    if (local_id == 0u) group_inverse[0] = qm_inv(prefixes[LOOKUP_THREADS - 1u]);
    threadgroup_barrier(mem_flags::mem_threadgroup);

    Qm31Value left = local_id == 0u ? QM_ONE : prefixes[local_id - 1u];
    Qm31Value right = local_id + 1u == LOOKUP_THREADS
        ? QM_ONE
        : suffixes[local_id + 1u];
    Qm31Value denominator_inverse = qm_mul(qm_mul(left, right), group_inverse[0]);
    uint multiplicity = m31_canon(multiplicities[program].data[row]);
    store_output(
        outputs,
        program,
        row,
        qm_mul_m31(denominator_inverse, m31_neg(multiplicity)));
}

kernel void lookup_interaction_scan_local(
    device const MutColPtr* outputs [[buffer(0)]],
    device const LookupGeometry* geometries [[buffer(1)]],
    device uint* block_sums [[buffer(2)]],
    device const uint* manifest [[buffer(3)]],
    device atomic_uint* errors [[buffer(4)]],
    uint local_id [[thread_index_in_threadgroup]],
    uint3 group_position [[threadgroup_position_in_grid]])
{
    threadgroup uint allowed[1];
    if (!terminal_gate(manifest, errors, local_id, allowed)) return;
    threadgroup Qm31Value scan[LOOKUP_THREADS];
    uint block = group_position.x;
    uint program = program_for_block(geometries, block);
    LookupGeometry geometry = geometries[program];
    uint scan_index = (block - geometry.block_base) * LOOKUP_THREADS + local_id;
    uint row = scan_storage_row(scan_index, geometry.rows);
    scan[local_id] = load_output(outputs, program, row);
    for (uint stride = 1u; stride < LOOKUP_THREADS; stride <<= 1u) {
        threadgroup_barrier(mem_flags::mem_threadgroup);
        Qm31Value previous = local_id >= stride ? scan[local_id - stride] : QM_ZERO;
        threadgroup_barrier(mem_flags::mem_threadgroup);
        if (local_id >= stride) scan[local_id] = qm_add(previous, scan[local_id]);
    }
    threadgroup_barrier(mem_flags::mem_threadgroup);
    store_output(outputs, program, row, scan[local_id]);
    if (local_id + 1u == LOOKUP_THREADS) store_qm(block_sums, block, scan[local_id]);
}

kernel void lookup_interaction_scan_blocks(
    device const LookupGeometry* geometries [[buffer(0)]],
    device uint* block_sums [[buffer(1)]],
    device uint* claimed_sums [[buffer(2)]],
    device const uint* manifest [[buffer(3)]],
    device atomic_uint* errors [[buffer(4)]],
    uint local_id [[thread_index_in_threadgroup]],
    uint program [[thread_position_in_grid]])
{
    threadgroup uint allowed[1];
    if (!terminal_gate(manifest, errors, local_id, allowed)) return;
    if (program >= LOOKUP_PROGRAMS) return;
    LookupGeometry geometry = geometries[program];
    Qm31Value running = QM_ZERO;
    for (uint local_block = 0u; local_block < geometry.block_count; ++local_block) {
        uint block = geometry.block_base + local_block;
        Qm31Value value = load_qm(block_sums, block);
        store_qm(block_sums, block, running);
        running = qm_add(running, value);
    }
    store_qm(claimed_sums, program, running);
}

kernel void lookup_interaction_scan_finalize(
    device const MutColPtr* outputs [[buffer(0)]],
    device const LookupGeometry* geometries [[buffer(1)]],
    device const uint* block_prefixes [[buffer(2)]],
    device const uint* claimed_sums [[buffer(3)]],
    device const uint* manifest [[buffer(4)]],
    device atomic_uint* errors [[buffer(5)]],
    uint local_id [[thread_index_in_threadgroup]],
    uint global_row [[thread_position_in_grid]])
{
    threadgroup uint allowed[1];
    if (!terminal_gate(manifest, errors, local_id, allowed)) return;
    uint block = global_row / LOOKUP_THREADS;
    uint program = program_for_block(geometries, block);
    LookupGeometry geometry = geometries[program];
    uint scan_index = (block - geometry.block_base) * LOOKUP_THREADS + local_id;
    uint row = scan_storage_row(scan_index, geometry.rows);
    Qm31Value prefix = qm_add(
        load_output(outputs, program, row),
        load_qm(block_prefixes, block));
    Qm31Value total = load_qm(claimed_sums, program);
    Qm31Value centered = qm_sub(
        prefix,
        qm_mul_m31(total, m31_mul(geometry.row_inverse, scan_index + 1u)));
    store_output(outputs, program, row, centered);
}

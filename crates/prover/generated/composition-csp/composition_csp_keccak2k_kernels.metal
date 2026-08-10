// @generated; exact CSP shape kernels.
kernel void composition_csp_keccak2k_log21(
    device const ColPtr* sources [[buffer(0)]], device const uint* secure_params [[buffer(1)]],
    device const uint* base_params [[buffer(2)]], device const uint* weights [[buffer(3)]],
    device const uint* denom_inv [[buffer(4)]], device uint* out0 [[buffer(5)]],
    device uint* out1 [[buffer(6)]], device uint* out2 [[buffer(7)]], device uint* out3 [[buffer(8)]],
    constant DispatchParams& dispatch [[buffer(9)]], device const uint* manifest [[buffer(10)]],
    device atomic_uint* error [[buffer(11)]], uint row [[thread_position_in_grid]]) {
    if (manifest[0] != 0x875e0f17u || manifest[1] != 0xc80f5e17u || manifest[2] != 0xf0594b24u || manifest[3] != 0x0e644fe3u || manifest[4] != 0xe48a75c6u || manifest[5] != 0x207f600fu || manifest[6] != 0x46f46c10u || manifest[7] != 0x61c98dfeu) { atomic_fetch_or_explicit(error, CSP_SCHEMA_ERROR, memory_order_relaxed); return; }
    uint eval_row = row + dispatch.row_start; if (row >= dispatch.n_rows || eval_row >= (1u << 21u)) return;
    QM31v bucket_acc = QM31_ZERO;
    bucket_acc = qm31_add(bucket_acc, csp_component_22(sources, secure_params, base_params, weights, 0u, eval_row, 20u, 21u));
    bucket_acc = qm31_add(bucket_acc, csp_component_24(sources, secure_params, base_params, weights, 6u, eval_row, 20u, 21u));
    uint denominator = m31_canon(denom_inv[eval_row >> 20u]);
    bucket_acc = qm31_scale_m31(bucket_acc, denominator);
    out0[row] = bucket_acc.a.a; out1[row] = bucket_acc.a.b; out2[row] = bucket_acc.b.a; out3[row] = bucket_acc.b.b;
}
kernel void composition_csp_keccak2k_log20(
    device const ColPtr* sources [[buffer(0)]], device const uint* secure_params [[buffer(1)]],
    device const uint* base_params [[buffer(2)]], device const uint* weights [[buffer(3)]],
    device const uint* denom_inv [[buffer(4)]], device uint* out0 [[buffer(5)]],
    device uint* out1 [[buffer(6)]], device uint* out2 [[buffer(7)]], device uint* out3 [[buffer(8)]],
    constant DispatchParams& dispatch [[buffer(9)]], device const uint* manifest [[buffer(10)]],
    device atomic_uint* error [[buffer(11)]], uint row [[thread_position_in_grid]]) {
    if (manifest[0] != 0x875e0f17u || manifest[1] != 0xc80f5e17u || manifest[2] != 0xf0594b24u || manifest[3] != 0x0e644fe3u || manifest[4] != 0xe48a75c6u || manifest[5] != 0x207f600fu || manifest[6] != 0x46f46c10u || manifest[7] != 0x61c98dfeu) { atomic_fetch_or_explicit(error, CSP_SCHEMA_ERROR, memory_order_relaxed); return; }
    uint eval_row = row + dispatch.row_start; if (row >= dispatch.n_rows || eval_row >= (1u << 20u)) return;
    QM31v bucket_acc = QM31_ZERO;
    bucket_acc = qm31_add(bucket_acc, csp_component_23(sources, secure_params, base_params, weights, 0u, eval_row, 19u, 20u));
    uint denominator = m31_canon(denom_inv[eval_row >> 19u]);
    bucket_acc = qm31_scale_m31(bucket_acc, denominator);
    out0[row] = bucket_acc.a.a; out1[row] = bucket_acc.a.b; out2[row] = bucket_acc.b.a; out3[row] = bucket_acc.b.b;
}
kernel void composition_csp_keccak2k_log19(
    device const ColPtr* sources [[buffer(0)]], device const uint* secure_params [[buffer(1)]],
    device const uint* base_params [[buffer(2)]], device const uint* weights [[buffer(3)]],
    device const uint* denom_inv [[buffer(4)]], device uint* out0 [[buffer(5)]],
    device uint* out1 [[buffer(6)]], device uint* out2 [[buffer(7)]], device uint* out3 [[buffer(8)]],
    constant DispatchParams& dispatch [[buffer(9)]], device const uint* manifest [[buffer(10)]],
    device atomic_uint* error [[buffer(11)]], uint row [[thread_position_in_grid]]) {
    if (manifest[0] != 0x875e0f17u || manifest[1] != 0xc80f5e17u || manifest[2] != 0xf0594b24u || manifest[3] != 0x0e644fe3u || manifest[4] != 0xe48a75c6u || manifest[5] != 0x207f600fu || manifest[6] != 0x46f46c10u || manifest[7] != 0x61c98dfeu) { atomic_fetch_or_explicit(error, CSP_SCHEMA_ERROR, memory_order_relaxed); return; }
    uint eval_row = row + dispatch.row_start; if (row >= dispatch.n_rows || eval_row >= (1u << 19u)) return;
    QM31v bucket_acc = QM31_ZERO;
    bucket_acc = qm31_add(bucket_acc, csp_component_21(sources, secure_params, base_params, weights, 0u, eval_row, 18u, 19u));
    uint denominator = m31_canon(denom_inv[eval_row >> 18u]);
    bucket_acc = qm31_scale_m31(bucket_acc, denominator);
    out0[row] = bucket_acc.a.a; out1[row] = bucket_acc.a.b; out2[row] = bucket_acc.b.a; out3[row] = bucket_acc.b.b;
}
kernel void composition_csp_keccak2k_log18(
    device const ColPtr* sources [[buffer(0)]], device const uint* secure_params [[buffer(1)]],
    device const uint* base_params [[buffer(2)]], device const uint* weights [[buffer(3)]],
    device const uint* denom_inv [[buffer(4)]], device uint* out0 [[buffer(5)]],
    device uint* out1 [[buffer(6)]], device uint* out2 [[buffer(7)]], device uint* out3 [[buffer(8)]],
    constant DispatchParams& dispatch [[buffer(9)]], device const uint* manifest [[buffer(10)]],
    device atomic_uint* error [[buffer(11)]], uint row [[thread_position_in_grid]]) {
    if (manifest[0] != 0x875e0f17u || manifest[1] != 0xc80f5e17u || manifest[2] != 0xf0594b24u || manifest[3] != 0x0e644fe3u || manifest[4] != 0xe48a75c6u || manifest[5] != 0x207f600fu || manifest[6] != 0x46f46c10u || manifest[7] != 0x61c98dfeu) { atomic_fetch_or_explicit(error, CSP_SCHEMA_ERROR, memory_order_relaxed); return; }
    uint eval_row = row + dispatch.row_start; if (row >= dispatch.n_rows || eval_row >= (1u << 18u)) return;
    QM31v bucket_acc = QM31_ZERO;
    bucket_acc = qm31_add(bucket_acc, csp_component_02(sources, secure_params, base_params, weights, 0u, eval_row, 17u, 18u));
    bucket_acc = qm31_add(bucket_acc, csp_component_08(sources, secure_params, base_params, weights, 73u, eval_row, 17u, 18u));
    uint denominator = m31_canon(denom_inv[eval_row >> 17u]);
    bucket_acc = qm31_scale_m31(bucket_acc, denominator);
    out0[row] = bucket_acc.a.a; out1[row] = bucket_acc.a.b; out2[row] = bucket_acc.b.a; out3[row] = bucket_acc.b.b;
}
kernel void composition_csp_keccak2k_log17(
    device const ColPtr* sources [[buffer(0)]], device const uint* secure_params [[buffer(1)]],
    device const uint* base_params [[buffer(2)]], device const uint* weights [[buffer(3)]],
    device const uint* denom_inv [[buffer(4)]], device uint* out0 [[buffer(5)]],
    device uint* out1 [[buffer(6)]], device uint* out2 [[buffer(7)]], device uint* out3 [[buffer(8)]],
    constant DispatchParams& dispatch [[buffer(9)]], device const uint* manifest [[buffer(10)]],
    device atomic_uint* error [[buffer(11)]], uint row [[thread_position_in_grid]]) {
    if (manifest[0] != 0x875e0f17u || manifest[1] != 0xc80f5e17u || manifest[2] != 0xf0594b24u || manifest[3] != 0x0e644fe3u || manifest[4] != 0xe48a75c6u || manifest[5] != 0x207f600fu || manifest[6] != 0x46f46c10u || manifest[7] != 0x61c98dfeu) { atomic_fetch_or_explicit(error, CSP_SCHEMA_ERROR, memory_order_relaxed); return; }
    uint eval_row = row + dispatch.row_start; if (row >= dispatch.n_rows || eval_row >= (1u << 17u)) return;
    QM31v bucket_acc = QM31_ZERO;
    bucket_acc = qm31_add(bucket_acc, csp_component_14(sources, secure_params, base_params, weights, 0u, eval_row, 16u, 17u));
    bucket_acc = qm31_add(bucket_acc, csp_component_25(sources, secure_params, base_params, weights, 73u, eval_row, 16u, 17u));
    uint denominator = m31_canon(denom_inv[eval_row >> 16u]);
    bucket_acc = qm31_scale_m31(bucket_acc, denominator);
    out0[row] = bucket_acc.a.a; out1[row] = bucket_acc.a.b; out2[row] = bucket_acc.b.a; out3[row] = bucket_acc.b.b;
}
kernel void composition_csp_keccak2k_log16(
    device const ColPtr* sources [[buffer(0)]], device const uint* secure_params [[buffer(1)]],
    device const uint* base_params [[buffer(2)]], device const uint* weights [[buffer(3)]],
    device const uint* denom_inv [[buffer(4)]], device uint* out0 [[buffer(5)]],
    device uint* out1 [[buffer(6)]], device uint* out2 [[buffer(7)]], device uint* out3 [[buffer(8)]],
    constant DispatchParams& dispatch [[buffer(9)]], device const uint* manifest [[buffer(10)]],
    device atomic_uint* error [[buffer(11)]], uint row [[thread_position_in_grid]]) {
    if (manifest[0] != 0x875e0f17u || manifest[1] != 0xc80f5e17u || manifest[2] != 0xf0594b24u || manifest[3] != 0x0e644fe3u || manifest[4] != 0xe48a75c6u || manifest[5] != 0x207f600fu || manifest[6] != 0x46f46c10u || manifest[7] != 0x61c98dfeu) { atomic_fetch_or_explicit(error, CSP_SCHEMA_ERROR, memory_order_relaxed); return; }
    uint eval_row = row + dispatch.row_start; if (row >= dispatch.n_rows || eval_row >= (1u << 16u)) return;
    QM31v bucket_acc = QM31_ZERO;
    bucket_acc = qm31_add(bucket_acc, csp_component_26(sources, secure_params, base_params, weights, 0u, eval_row, 15u, 16u));
    uint denominator = m31_canon(denom_inv[eval_row >> 15u]);
    bucket_acc = qm31_scale_m31(bucket_acc, denominator);
    out0[row] = bucket_acc.a.a; out1[row] = bucket_acc.a.b; out2[row] = bucket_acc.b.a; out3[row] = bucket_acc.b.b;
}
kernel void composition_csp_keccak2k_log15(
    device const ColPtr* sources [[buffer(0)]], device const uint* secure_params [[buffer(1)]],
    device const uint* base_params [[buffer(2)]], device const uint* weights [[buffer(3)]],
    device const uint* denom_inv [[buffer(4)]], device uint* out0 [[buffer(5)]],
    device uint* out1 [[buffer(6)]], device uint* out2 [[buffer(7)]], device uint* out3 [[buffer(8)]],
    constant DispatchParams& dispatch [[buffer(9)]], device const uint* manifest [[buffer(10)]],
    device atomic_uint* error [[buffer(11)]], uint row [[thread_position_in_grid]]) {
    if (manifest[0] != 0x875e0f17u || manifest[1] != 0xc80f5e17u || manifest[2] != 0xf0594b24u || manifest[3] != 0x0e644fe3u || manifest[4] != 0xe48a75c6u || manifest[5] != 0x207f600fu || manifest[6] != 0x46f46c10u || manifest[7] != 0x61c98dfeu) { atomic_fetch_or_explicit(error, CSP_SCHEMA_ERROR, memory_order_relaxed); return; }
    uint eval_row = row + dispatch.row_start; if (row >= dispatch.n_rows || eval_row >= (1u << 15u)) return;
    QM31v bucket_acc = QM31_ZERO;
    bucket_acc = qm31_add(bucket_acc, csp_component_18(sources, secure_params, base_params, weights, 0u, eval_row, 14u, 15u));
    bucket_acc = qm31_add(bucket_acc, csp_component_19(sources, secure_params, base_params, weights, 22u, eval_row, 14u, 15u));
    uint denominator = m31_canon(denom_inv[eval_row >> 14u]);
    bucket_acc = qm31_scale_m31(bucket_acc, denominator);
    out0[row] = bucket_acc.a.a; out1[row] = bucket_acc.a.b; out2[row] = bucket_acc.b.a; out3[row] = bucket_acc.b.b;
}
kernel void composition_csp_keccak2k_log14(
    device const ColPtr* sources [[buffer(0)]], device const uint* secure_params [[buffer(1)]],
    device const uint* base_params [[buffer(2)]], device const uint* weights [[buffer(3)]],
    device const uint* denom_inv [[buffer(4)]], device uint* out0 [[buffer(5)]],
    device uint* out1 [[buffer(6)]], device uint* out2 [[buffer(7)]], device uint* out3 [[buffer(8)]],
    constant DispatchParams& dispatch [[buffer(9)]], device const uint* manifest [[buffer(10)]],
    device atomic_uint* error [[buffer(11)]], uint row [[thread_position_in_grid]]) {
    if (manifest[0] != 0x875e0f17u || manifest[1] != 0xc80f5e17u || manifest[2] != 0xf0594b24u || manifest[3] != 0x0e644fe3u || manifest[4] != 0xe48a75c6u || manifest[5] != 0x207f600fu || manifest[6] != 0x46f46c10u || manifest[7] != 0x61c98dfeu) { atomic_fetch_or_explicit(error, CSP_SCHEMA_ERROR, memory_order_relaxed); return; }
    uint eval_row = row + dispatch.row_start; if (row >= dispatch.n_rows || eval_row >= (1u << 14u)) return;
    QM31v bucket_acc = QM31_ZERO;
    bucket_acc = qm31_add(bucket_acc, csp_component_01(sources, secure_params, base_params, weights, 0u, eval_row, 13u, 14u));
    uint denominator = m31_canon(denom_inv[eval_row >> 13u]);
    bucket_acc = qm31_scale_m31(bucket_acc, denominator);
    out0[row] = bucket_acc.a.a; out1[row] = bucket_acc.a.b; out2[row] = bucket_acc.b.a; out3[row] = bucket_acc.b.b;
}
kernel void composition_csp_keccak2k_log13(
    device const ColPtr* sources [[buffer(0)]], device const uint* secure_params [[buffer(1)]],
    device const uint* base_params [[buffer(2)]], device const uint* weights [[buffer(3)]],
    device const uint* denom_inv [[buffer(4)]], device uint* out0 [[buffer(5)]],
    device uint* out1 [[buffer(6)]], device uint* out2 [[buffer(7)]], device uint* out3 [[buffer(8)]],
    constant DispatchParams& dispatch [[buffer(9)]], device const uint* manifest [[buffer(10)]],
    device atomic_uint* error [[buffer(11)]], uint row [[thread_position_in_grid]]) {
    if (manifest[0] != 0x875e0f17u || manifest[1] != 0xc80f5e17u || manifest[2] != 0xf0594b24u || manifest[3] != 0x0e644fe3u || manifest[4] != 0xe48a75c6u || manifest[5] != 0x207f600fu || manifest[6] != 0x46f46c10u || manifest[7] != 0x61c98dfeu) { atomic_fetch_or_explicit(error, CSP_SCHEMA_ERROR, memory_order_relaxed); return; }
    uint eval_row = row + dispatch.row_start; if (row >= dispatch.n_rows || eval_row >= (1u << 13u)) return;
    QM31v bucket_acc = QM31_ZERO;
    bucket_acc = qm31_add(bucket_acc, csp_component_16(sources, secure_params, base_params, weights, 0u, eval_row, 12u, 13u));
    uint denominator = m31_canon(denom_inv[eval_row >> 12u]);
    bucket_acc = qm31_scale_m31(bucket_acc, denominator);
    out0[row] = bucket_acc.a.a; out1[row] = bucket_acc.a.b; out2[row] = bucket_acc.b.a; out3[row] = bucket_acc.b.b;
}
kernel void composition_csp_keccak2k_log12(
    device const ColPtr* sources [[buffer(0)]], device const uint* secure_params [[buffer(1)]],
    device const uint* base_params [[buffer(2)]], device const uint* weights [[buffer(3)]],
    device const uint* denom_inv [[buffer(4)]], device uint* out0 [[buffer(5)]],
    device uint* out1 [[buffer(6)]], device uint* out2 [[buffer(7)]], device uint* out3 [[buffer(8)]],
    constant DispatchParams& dispatch [[buffer(9)]], device const uint* manifest [[buffer(10)]],
    device atomic_uint* error [[buffer(11)]], uint row [[thread_position_in_grid]]) {
    if (manifest[0] != 0x875e0f17u || manifest[1] != 0xc80f5e17u || manifest[2] != 0xf0594b24u || manifest[3] != 0x0e644fe3u || manifest[4] != 0xe48a75c6u || manifest[5] != 0x207f600fu || manifest[6] != 0x46f46c10u || manifest[7] != 0x61c98dfeu) { atomic_fetch_or_explicit(error, CSP_SCHEMA_ERROR, memory_order_relaxed); return; }
    uint eval_row = row + dispatch.row_start; if (row >= dispatch.n_rows || eval_row >= (1u << 12u)) return;
    QM31v bucket_acc = QM31_ZERO;
    bucket_acc = qm31_add(bucket_acc, csp_component_17(sources, secure_params, base_params, weights, 0u, eval_row, 11u, 12u));
    uint denominator = m31_canon(denom_inv[eval_row >> 11u]);
    bucket_acc = qm31_scale_m31(bucket_acc, denominator);
    out0[row] = bucket_acc.a.a; out1[row] = bucket_acc.a.b; out2[row] = bucket_acc.b.a; out3[row] = bucket_acc.b.b;
}
kernel void composition_csp_keccak2k_log9(
    device const ColPtr* sources [[buffer(0)]], device const uint* secure_params [[buffer(1)]],
    device const uint* base_params [[buffer(2)]], device const uint* weights [[buffer(3)]],
    device const uint* denom_inv [[buffer(4)]], device uint* out0 [[buffer(5)]],
    device uint* out1 [[buffer(6)]], device uint* out2 [[buffer(7)]], device uint* out3 [[buffer(8)]],
    constant DispatchParams& dispatch [[buffer(9)]], device const uint* manifest [[buffer(10)]],
    device atomic_uint* error [[buffer(11)]], uint row [[thread_position_in_grid]]) {
    if (manifest[0] != 0x875e0f17u || manifest[1] != 0xc80f5e17u || manifest[2] != 0xf0594b24u || manifest[3] != 0x0e644fe3u || manifest[4] != 0xe48a75c6u || manifest[5] != 0x207f600fu || manifest[6] != 0x46f46c10u || manifest[7] != 0x61c98dfeu) { atomic_fetch_or_explicit(error, CSP_SCHEMA_ERROR, memory_order_relaxed); return; }
    uint eval_row = row + dispatch.row_start; if (row >= dispatch.n_rows || eval_row >= (1u << 9u)) return;
    QM31v bucket_acc = QM31_ZERO;
    bucket_acc = qm31_add(bucket_acc, csp_component_03(sources, secure_params, base_params, weights, 0u, eval_row, 8u, 9u));
    bucket_acc = qm31_add(bucket_acc, csp_component_06(sources, secure_params, base_params, weights, 50u, eval_row, 8u, 9u));
    bucket_acc = qm31_add(bucket_acc, csp_component_11(sources, secure_params, base_params, weights, 80u, eval_row, 8u, 9u));
    uint denominator = m31_canon(denom_inv[eval_row >> 8u]);
    bucket_acc = qm31_scale_m31(bucket_acc, denominator);
    out0[row] = bucket_acc.a.a; out1[row] = bucket_acc.a.b; out2[row] = bucket_acc.b.a; out3[row] = bucket_acc.b.b;
}
kernel void composition_csp_keccak2k_log8(
    device const ColPtr* sources [[buffer(0)]], device const uint* secure_params [[buffer(1)]],
    device const uint* base_params [[buffer(2)]], device const uint* weights [[buffer(3)]],
    device const uint* denom_inv [[buffer(4)]], device uint* out0 [[buffer(5)]],
    device uint* out1 [[buffer(6)]], device uint* out2 [[buffer(7)]], device uint* out3 [[buffer(8)]],
    constant DispatchParams& dispatch [[buffer(9)]], device const uint* manifest [[buffer(10)]],
    device atomic_uint* error [[buffer(11)]], uint row [[thread_position_in_grid]]) {
    if (manifest[0] != 0x875e0f17u || manifest[1] != 0xc80f5e17u || manifest[2] != 0xf0594b24u || manifest[3] != 0x0e644fe3u || manifest[4] != 0xe48a75c6u || manifest[5] != 0x207f600fu || manifest[6] != 0x46f46c10u || manifest[7] != 0x61c98dfeu) { atomic_fetch_or_explicit(error, CSP_SCHEMA_ERROR, memory_order_relaxed); return; }
    uint eval_row = row + dispatch.row_start; if (row >= dispatch.n_rows || eval_row >= (1u << 8u)) return;
    QM31v bucket_acc = QM31_ZERO;
    bucket_acc = qm31_add(bucket_acc, csp_component_04(sources, secure_params, base_params, weights, 0u, eval_row, 7u, 8u));
    uint denominator = m31_canon(denom_inv[eval_row >> 7u]);
    bucket_acc = qm31_scale_m31(bucket_acc, denominator);
    out0[row] = bucket_acc.a.a; out1[row] = bucket_acc.a.b; out2[row] = bucket_acc.b.a; out3[row] = bucket_acc.b.b;
}
kernel void composition_csp_keccak2k_log7(
    device const ColPtr* sources [[buffer(0)]], device const uint* secure_params [[buffer(1)]],
    device const uint* base_params [[buffer(2)]], device const uint* weights [[buffer(3)]],
    device const uint* denom_inv [[buffer(4)]], device uint* out0 [[buffer(5)]],
    device uint* out1 [[buffer(6)]], device uint* out2 [[buffer(7)]], device uint* out3 [[buffer(8)]],
    constant DispatchParams& dispatch [[buffer(9)]], device const uint* manifest [[buffer(10)]],
    device atomic_uint* error [[buffer(11)]], uint row [[thread_position_in_grid]]) {
    if (manifest[0] != 0x875e0f17u || manifest[1] != 0xc80f5e17u || manifest[2] != 0xf0594b24u || manifest[3] != 0x0e644fe3u || manifest[4] != 0xe48a75c6u || manifest[5] != 0x207f600fu || manifest[6] != 0x46f46c10u || manifest[7] != 0x61c98dfeu) { atomic_fetch_or_explicit(error, CSP_SCHEMA_ERROR, memory_order_relaxed); return; }
    uint eval_row = row + dispatch.row_start; if (row >= dispatch.n_rows || eval_row >= (1u << 7u)) return;
    QM31v bucket_acc = QM31_ZERO;
    bucket_acc = qm31_add(bucket_acc, csp_component_07(sources, secure_params, base_params, weights, 0u, eval_row, 6u, 7u));
    uint denominator = m31_canon(denom_inv[eval_row >> 6u]);
    bucket_acc = qm31_scale_m31(bucket_acc, denominator);
    out0[row] = bucket_acc.a.a; out1[row] = bucket_acc.a.b; out2[row] = bucket_acc.b.a; out3[row] = bucket_acc.b.b;
}
kernel void composition_csp_keccak2k_log6(
    device const ColPtr* sources [[buffer(0)]], device const uint* secure_params [[buffer(1)]],
    device const uint* base_params [[buffer(2)]], device const uint* weights [[buffer(3)]],
    device const uint* denom_inv [[buffer(4)]], device uint* out0 [[buffer(5)]],
    device uint* out1 [[buffer(6)]], device uint* out2 [[buffer(7)]], device uint* out3 [[buffer(8)]],
    constant DispatchParams& dispatch [[buffer(9)]], device const uint* manifest [[buffer(10)]],
    device atomic_uint* error [[buffer(11)]], uint row [[thread_position_in_grid]]) {
    if (manifest[0] != 0x875e0f17u || manifest[1] != 0xc80f5e17u || manifest[2] != 0xf0594b24u || manifest[3] != 0x0e644fe3u || manifest[4] != 0xe48a75c6u || manifest[5] != 0x207f600fu || manifest[6] != 0x46f46c10u || manifest[7] != 0x61c98dfeu) { atomic_fetch_or_explicit(error, CSP_SCHEMA_ERROR, memory_order_relaxed); return; }
    uint eval_row = row + dispatch.row_start; if (row >= dispatch.n_rows || eval_row >= (1u << 6u)) return;
    QM31v bucket_acc = QM31_ZERO;
    bucket_acc = qm31_add(bucket_acc, csp_component_00(sources, secure_params, base_params, weights, 0u, eval_row, 5u, 6u));
    uint denominator = m31_canon(denom_inv[eval_row >> 5u]);
    bucket_acc = qm31_scale_m31(bucket_acc, denominator);
    out0[row] = bucket_acc.a.a; out1[row] = bucket_acc.a.b; out2[row] = bucket_acc.b.a; out3[row] = bucket_acc.b.b;
}
kernel void composition_csp_keccak2k_log5(
    device const ColPtr* sources [[buffer(0)]], device const uint* secure_params [[buffer(1)]],
    device const uint* base_params [[buffer(2)]], device const uint* weights [[buffer(3)]],
    device const uint* denom_inv [[buffer(4)]], device uint* out0 [[buffer(5)]],
    device uint* out1 [[buffer(6)]], device uint* out2 [[buffer(7)]], device uint* out3 [[buffer(8)]],
    constant DispatchParams& dispatch [[buffer(9)]], device const uint* manifest [[buffer(10)]],
    device atomic_uint* error [[buffer(11)]], uint row [[thread_position_in_grid]]) {
    if (manifest[0] != 0x875e0f17u || manifest[1] != 0xc80f5e17u || manifest[2] != 0xf0594b24u || manifest[3] != 0x0e644fe3u || manifest[4] != 0xe48a75c6u || manifest[5] != 0x207f600fu || manifest[6] != 0x46f46c10u || manifest[7] != 0x61c98dfeu) { atomic_fetch_or_explicit(error, CSP_SCHEMA_ERROR, memory_order_relaxed); return; }
    uint eval_row = row + dispatch.row_start; if (row >= dispatch.n_rows || eval_row >= (1u << 5u)) return;
    QM31v bucket_acc = QM31_ZERO;
    bucket_acc = qm31_add(bucket_acc, csp_component_05(sources, secure_params, base_params, weights, 0u, eval_row, 4u, 5u));
    bucket_acc = qm31_add(bucket_acc, csp_component_09(sources, secure_params, base_params, weights, 153u, eval_row, 4u, 5u));
    bucket_acc = qm31_add(bucket_acc, csp_component_10(sources, secure_params, base_params, weights, 211u, eval_row, 4u, 5u));
    bucket_acc = qm31_add(bucket_acc, csp_component_12(sources, secure_params, base_params, weights, 281u, eval_row, 4u, 5u));
    bucket_acc = qm31_add(bucket_acc, csp_component_13(sources, secure_params, base_params, weights, 378u, eval_row, 4u, 5u));
    bucket_acc = qm31_add(bucket_acc, csp_component_15(sources, secure_params, base_params, weights, 499u, eval_row, 4u, 5u));
    bucket_acc = qm31_add(bucket_acc, csp_component_20(sources, secure_params, base_params, weights, 589u, eval_row, 4u, 5u));
    uint denominator = m31_canon(denom_inv[eval_row >> 4u]);
    bucket_acc = qm31_scale_m31(bucket_acc, denominator);
    out0[row] = bucket_acc.a.a; out1[row] = bucket_acc.a.b; out2[row] = bucket_acc.b.a; out3[row] = bucket_acc.b.b;
}

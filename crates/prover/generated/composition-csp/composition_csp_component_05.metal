// @generated; exact typed AIR DAG component.
inline QM31v csp_component_05(device const ColPtr* sources, device const uint* secure_params, device const uint* base_params, device const uint* weights, uint source_start, uint eval_row, uint trace_log, uint eval_log) {
    QM31v component_acc = QM31_ZERO;
#include "composition_csp_component_05_00.inc"
#include "composition_csp_component_05_01.inc"
#include "composition_csp_component_05_02.inc"
    return component_acc;
}

// @generated; exact typed AIR DAG component.
inline QM31v csp_component_19(device const ColPtr* sources, device const uint* secure_params, device const uint* base_params, device const uint* weights, uint source_start, uint eval_row, uint trace_log, uint eval_log) {
    QM31v component_acc = QM31_ZERO;
#include "composition_csp_component_19_00.inc"
#include "composition_csp_component_19_01.inc"
#include "composition_csp_component_19_02.inc"
#include "composition_csp_component_19_03.inc"
#include "composition_csp_component_19_04.inc"
#include "composition_csp_component_19_05.inc"
#include "composition_csp_component_19_06.inc"
#include "composition_csp_component_19_07.inc"
#include "composition_csp_component_19_08.inc"
#include "composition_csp_component_19_09.inc"
#include "composition_csp_component_19_10.inc"
#include "composition_csp_component_19_11.inc"
    return component_acc;
}

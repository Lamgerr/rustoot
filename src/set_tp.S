// aarch64 thread pointer accessors.
// rustoot_get_tp() -> reads tpidr_el0, returns it in x0.
// rustoot_set_tp(tp) -> writes x0 to tpidr_el0 (blocked on some kernels).
.section .text
.global rustoot_get_tp
.global rustoot_set_tp
.align 2
rustoot_get_tp:
    mrs x0, tpidr_el0
    ret
rustoot_set_tp:
    msr tpidr_el0, x0
    ret

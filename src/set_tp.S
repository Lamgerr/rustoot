// Test: write zero to tpidr_el0. If this crashes, tpidr_el0 writes are
// blocked on this kernel.
.section .text
.global rustoot_set_tp
.align 2
rustoot_set_tp:
    msr tpidr_el0, xzr
    ret

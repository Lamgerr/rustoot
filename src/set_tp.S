// Set the aarch64 userspace thread pointer register (tpidr_el0).
// Called as: rustoot_set_tp(tp: usize) in x0.
.section .text
.global rustoot_set_tp
.align 2
rustoot_set_tp:
    msr tpidr_el0, x0
    ret

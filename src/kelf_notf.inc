; KELF_NO_TF chains.  14.xx never returns a ring-0 #DB to the guest, so these use only ret-terminated gadgets.

extern syscall_cfi_table_jmp_int3

; The resumectx CR3 switch does not fit the CR0 enter stack, so pivot to the shared chain with an iret.
%macro return_to_uelf 0
dq doreti_iret
dq nop_ret
dq 0x20
dq 2
dq return_to_uelf_chain
dq 0
%endmacro

%macro fpu_cr0_fast_enter_notf 0
times fpu_cr0_fast_enter_stack_offset-($-regs_for_exit) db 0
fpu_cr0_fast_enter_stack:
pokeq ist_after_restore_cr3_rsp, return_to_caller
; Re-snapshot into cr3_ctx on the same CPU so return_to_uelf_chain's resumectx still sees valid tables.
dq pop_all_iret
times iret_rdi db 0
dq cr3_ctx
times iret_rip-iret_rdi-8 db 0
dq savectx_cr0
dq 0x20
dq 2
dq %%after_read_cr0
dq 0
%%after_read_cr0:
memcpy regs_for_exit+fpu_cr0_saved_offset, cr3_ctx+0x58, 8
dq pop_all_iret
times iret_rdi db 0
dq regs_for_exit+fpu_cr0_scratch_offset
times iret_rsi-iret_rdi-8 db 0
dq regs_for_exit+fpu_cr0_cleared_offset
times iret_rip-iret_rsi-8 db 0
dq cr0_load
dq 0x20
dq 2
dq regs_for_exit+fpu_cr0_enter_stack_offset+8
dq 0

; Switch back to the UELF address space and resume the suspended yield() via resumectx instead of a single-stepped MOV CR3.
; cr3_ctx still holds this CPU's savectx snapshot, which resumectx needs for its LIDT/LLDT/LTR.
return_to_uelf_chain:
pokeq cr3_ctx+0x68, uelf_cr3
pokeq cr3_ctx+0x28, prepare_for_userspace
write_cr3_from_ctx

; UELF gadgets run with this as RSP: nop_ret absorbs an optional pop rbp, then jmp_int3 raises #BP at CPL0 back into KELF.
times gadget_ret_stack_offset-($-regs_for_exit) db 0
dq nop_ret
dq syscall_cfi_table_jmp_int3

; savectx scratch for UELF CR0/MSR reads; it writes up to ctx+0x148.
times gadget_ctx_offset-($-regs_for_exit) db 0
times 0x150 db 0
%endmacro

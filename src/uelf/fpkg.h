#pragma once
#include <sys/types.h>
#include <sys/syscall.h>

enum kstuff_fpkg_scope_kind
{
    KSTUFF_FPKG_SCOPE_GAME_MOUNT = 1,
    KSTUFF_FPKG_SCOPE_GAME_UNMOUNT = 2,
    KSTUFF_FPKG_SCOPE_FPKG_MOUNT = 3,
    KSTUFF_FPKG_SCOPE_FPKG_UNMOUNT = 4,
};

int current_fpkg_syscall_scope(int is_nmount, int* is_fpkg);
void handle_fpkg_syscall(uint64_t* regs, int is_nmount, int is_fpkg);
void handle_fpkg_trap(uint64_t* regs, uint32_t trapno);
int is_fpkg_trap_rip(uint64_t rip);
int try_handle_fpkg_trap(uint64_t* regs);
int try_handle_fpkg_mailbox(uint64_t* regs, uint64_t lr);
#if KSTUFF_FPKG_P2
enum { SYSCALL_EXIT_FPKG_P2_DISARM = 1, SYSCALL_EXIT_FPKG_P2_RESERVE = 2 };
void fpkg_p2_handle_sbl_gp(const uint64_t* regs, uint64_t td, uint64_t pa);
int fpkg_p2_handle_idx_lock_gp(uint64_t* regs, int reg);
int fpkg_p2_handle_cleanup_gp(uint64_t* regs, int reg);
int try_handle_fpkg_p2_return(uint64_t* regs);
void fpkg_p2_rearm(void);
void fpkg_p2_syscall_exit(uint64_t flags);
#endif
int control_fpkg_plaintext_request(uint64_t magic, uint64_t mode,
                                  uint64_t arg0, uint64_t arg1,
                                  uint64_t arg2, uint64_t arg3,
                                  uint64_t* result);

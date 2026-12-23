#pragma once
#include <sys/types.h>
#include <sys/syscall.h>

#define SYS_execve 59
#define SYS_dynlib_load_prx 594
#define SYS_get_self_auth_info 607
#define SYS_get_sdk_compiled_version 647
#define SYS_get_fpkg_sdk_compiled_version 713

void handle_fself_syscall(uint64_t* regs);
void handle_fself_trap(uint64_t* regs, uint32_t trapno);

#define FSELF_HANDLE_HANDLED 1
#if KSTUFF_OBS
#define FSELF_HANDLE_EMULATED 2
#else
#define FSELF_HANDLE_EMULATED 0
#endif

int try_handle_fself_trap(uint64_t* regs);
int try_handle_fself_mailbox(uint64_t* regs, uint64_t lr);

#if KSTUFF_FSELF_P3
/* handle_fself_trap index of the frame a passed-through authmgr mailbox call returns into. */
#define FSELF_P3_TRAP_RETURN 2
int try_handle_fself_p3_gp(uint64_t* regs);
void fself_p3_handle_return(uint64_t* regs);
void fself_p3_rearm(void);
#endif

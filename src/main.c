
#include <stdint.h>
#include <pthread.h>
#include <unistd.h>
#include <ps5/payload.h>
#include <ps5/klog.h>

#include "../include/r0gdb-bootstrap.h"
#include "fpkg/fpkg_manager.h"
#include "shellui_patch.h"
#if KSTUFF_KELF_NO_TF
#include <ps5/kernel.h>
#include "uelf/shared_area.h"
extern uint64_t kstuff_shared_area_kernel;
#endif

int core_main(void* ds, int a, int b, uintptr_t c, uintptr_t d);

int patch_app_db(void);


int sceKernelSetProcessName(const char *name);

int main(void)
{
    sceKernelSetProcessName("kstuff.elf");
    payload_args_t* args = payload_get_args();
    if(!args)
    {
        klog_printf("kstuff-ng: no payload args\n");
        return 1;
    }
    klog_printf("kstuff-ng: args ok rwpair=%d/%d kpipe=%p\n",
                args->rwpair[0], args->rwpair[1], (void*)args->kpipe_addr);

    struct r0gdb_bootstrap bootstrap;
    bootstrap.magic = R0GDB_BOOTSTRAP_MAGIC;
    bootstrap.rwpipe[0] = args->rwpipe[0];
    bootstrap.rwpipe[1] = args->rwpipe[1];
    bootstrap.kpipe_addr = args->kpipe_addr;
	
	int fpkg_supported = fpkg_manager_firmware_supported();
    if(fpkg_supported)
    {
        klog_printf("kstuff-ng: preparing FPKG resume gate\n");
        int fpkg_resume_gate_rv = fpkg_manager_prepare_resume_gate();
        klog_printf("kstuff-ng: fpkg_manager_prepare_resume_gate -> %d\n", fpkg_resume_gate_rv);
        if(fpkg_resume_gate_rv)
            return 1;
    }
    else
        klog_printf("kstuff-ng: FPKG/resume disabled for this firmware/build\n");

    klog_printf("kstuff-ng: entering core_main\n");
    int rv = core_main(args->sys_dynlib_dlsym,
                       args->rwpair[0], args->rwpair[1],
                       (uintptr_t)&bootstrap,
                       args->kdata_base_addr);
    klog_printf("kstuff-ng: core_main returned %d\n", rv);
    if(rv != 0)
        return rv;

    if(args->payloadout && *args->payloadout != 0)
    {
        klog_printf("kstuff-ng: core/hook initialization failed; power monitor not started\n");
        return 1;
    }

    if(args->payloadout && *args->payloadout == 0)
    {
        klog_printf("kstuff-ng: patching app db\n");
        int db_rv = patch_app_db();
        *args->payloadout = db_rv;
        klog_printf("kstuff-ng: patch_app_db -> %d\n", db_rv);
    }

    klog_printf("kstuff-ng: main tid=%lu\n", (unsigned long)pthread_self());
    klog_printf("kstuff-ng: starting shellui patch watcher\n");
    int shellui_rv = start_shellui_patch_thread(fpkg_supported);
    klog_printf("kstuff-ng: start_shellui_patch_thread -> %d\n", shellui_rv);

    int fpkg_monitor_rv = 0;
    if(fpkg_supported)
    {
        klog_printf("kstuff-ng: starting FPKG power monitor (async initial install)\n");
        fpkg_monitor_rv = fpkg_manager_start_power_monitor();
        klog_printf("kstuff-ng: fpkg_manager_start_power_monitor -> %d\n", fpkg_monitor_rv);
    }

    if(fpkg_monitor_rv)
    {
        klog_printf("kstuff-ng: running FPKG power monitor on main thread\n");
        fpkg_manager_run_power_monitor();
    }

    /* The SDK unloads payload code when main returns. Both workers live here. */
#if KSTUFF_KELF_NO_TF
    // UELF can't klog, so relay the lock-owner probe record from the shared area.
#if KSTUFF_FPKG_P2
    uint64_t p2_seen[4] = {0};
    uint64_t idx_seen[5] = {0};
    struct kstuff_fpkg_p2_clear_stats clear_seen = {0};
#endif
    for(uint64_t seen = 0;;)
    {
        struct kstuff_gp_probe probe;
        int have_probe = kstuff_shared_area_kernel
                      && !kernel_copyout(kstuff_shared_area_kernel + __builtin_offsetof(struct shared_area_layout, gp_probe),
                                         &probe, sizeof(probe));
        if(have_probe && probe.seq != seen)
        {
            seen = probe.seq;
            klog_printf("kstuff-ng: DIAG GP hit rip=0x%lx reg=%lu rbx=0x%lx rbp=0x%lx rsp=0x%lx td=0x%lx\n",
                (unsigned long)probe.rip, (unsigned long)probe.reg, (unsigned long)probe.rbx,
                (unsigned long)probe.rbp, (unsigned long)probe.rsp, (unsigned long)probe.thread);
            klog_printf("kstuff-ng: DIAG GP ret 0x%lx 0x%lx 0x%lx 0x%lx 0x%lx 0x%lx\n",
                (unsigned long)probe.ret[0], (unsigned long)probe.ret[1], (unsigned long)probe.ret[2],
                (unsigned long)probe.ret[3], (unsigned long)probe.ret[4], (unsigned long)probe.ret[5]);
        }
#if KSTUFF_FPKG_P2
        if(have_probe
        && (probe.p2_hijacks != p2_seen[0] || probe.p2_emulated != p2_seen[1]
         || probe.p2_last_failure != p2_seen[2] || probe.armed != p2_seen[3]))
        {
            p2_seen[0] = probe.p2_hijacks;
            p2_seen[1] = probe.p2_emulated;
            p2_seen[2] = probe.p2_last_failure;
            p2_seen[3] = probe.armed;
            klog_printf("kstuff-ng: DIAG P2 armed=%lu hijacks=%lu pending=%lu emulated=%lu last_fail=0x%lx\n",
                (unsigned long)probe.armed, (unsigned long)probe.p2_hijacks, (unsigned long)probe.p2_pending,
                (unsigned long)probe.p2_emulated, (unsigned long)probe.p2_last_failure);
        }
        if(have_probe
        && (probe.idx_reserved != idx_seen[0] || probe.idx_gp_hits != idx_seen[1]
         || probe.idx_emulated != idx_seen[2] || probe.idx_rereserved != idx_seen[3]
         || probe.idx_last_failure != idx_seen[4]))
        {
            idx_seen[0] = probe.idx_reserved;
            idx_seen[1] = probe.idx_gp_hits;
            idx_seen[2] = probe.idx_emulated;
            idx_seen[3] = probe.idx_rereserved;
            idx_seen[4] = probe.idx_last_failure;
            klog_printf("kstuff-ng: DIAG P2 idx reserved=0x%lx gp_hits=%lu emulated=%lu rereserved=%lu last_fail=0x%lx\n",
                (unsigned long)probe.idx_reserved, (unsigned long)probe.idx_gp_hits,
                (unsigned long)probe.idx_emulated, (unsigned long)probe.idx_rereserved,
                (unsigned long)probe.idx_last_failure);
        }
        struct kstuff_fpkg_p2_clear_stats clear;
        if(kstuff_shared_area_kernel
        && !kernel_copyout(kstuff_shared_area_kernel + __builtin_offsetof(struct shared_area_layout, p2_clear),
                           &clear, sizeof(clear))
        && (clear.emulated != clear_seen.emulated || clear.stock != clear_seen.stock))
        {
            clear_seen = clear;
            klog_printf("kstuff-ng: DIAG P2 clear emulated=%lu stock=%lu\n",
                (unsigned long)clear.emulated, (unsigned long)clear.stock);
        }
#endif
        sleep(1);
    }
#else
    for(;;)
        sleep(1);
#endif
}

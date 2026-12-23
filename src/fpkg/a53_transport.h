#ifndef FPKG_A53_TRANSPORT_H
#define FPKG_A53_TRANSPORT_H

#include <stdint.h>

#include "fpkg_patch.h"

struct a53_transport_options {
    int persistent;
    int batch;
    int mixed_io;
    enum fpkg_target_type target;
};

enum a53_core_lane {
    A53_CORE_LANE0 = 0,
    A53_CORE_LANE1 = 1,
};

int a53_transport_initialize(const struct a53_transport_options *options);
int a53_transport_get_version(char *out, uint32_t out_size);
struct fpkg_bootstrap_worker_result;
int a53_transport_write_memory_on_core(enum a53_core_lane lane,
                                       uint64_t address, const void *source,
                                       uint32_t size);
int a53_transport_msgbuf_wait_quiet(void);
/* -2 means preflight rejected the request before changing A53 state. */
int a53_transport_msgbuf_far_write(uint32_t firmware, uint64_t target,
                                   const void *source, uint32_t source_size,
                                   uint32_t read_size);
int a53_transport_msgbuf_read_window(uint32_t firmware, uint64_t address,
                                     void *out, uint32_t size);
int a53_transport_msgbuf_publish_data(uint32_t firmware, uint64_t data_pa,
                                      const void *source, uint32_t size);
/* 0: worker confirmed; 1: both lanes returned stock GET_BACKTRACE;
 * -1: transport or worker completion is uncertain. */
int a53_transport_msgbuf_invoke_backtrace(uint32_t firmware,
                                          const void *plan, uint32_t plan_size,
                                          uint64_t nonce,
                                          struct fpkg_bootstrap_worker_result *out,
                                          enum a53_core_lane *executed_lane);
int a53_transport_write_worker_invoke(const void *plan, uint32_t plan_size,
                                      struct fpkg_bootstrap_worker_result *out,
                                      enum a53_core_lane *executed_lane);
uint32_t a53_transport_parse_release(const char *version);
void a53_transport_reset_stats(void);
void a53_transport_make_fpkg(struct fpkg_patch_transport *out, int fast_mode,
                            uint32_t firmware);
int a53_transport_enable_grouped_fpkg(struct fpkg_patch_transport *out,
                                     uint32_t write_limit);
void a53_transport_shutdown(void);
void fpkg_critical_notifications_reset(void);
int fpkg_has_critical_notification(void);
void fpkg_notify_critical(const char *format, ...);

/* 14.23 alias-L2 bootstrap low-level mailbox helpers.  These use the same
 * coredump mailbox initialized by a53_transport_initialize(), never the
 * far-write aperture. */
int a53_transport_alias_send_1423(const void *request, uint32_t request_size,
                                  uint32_t spin_off, uint32_t spin_val,
                                  uint32_t spin_ms);
int a53_transport_alias_dma_read_1423(uint32_t offset, void *dst, uint32_t size);
int a53_transport_alias_dma_write_1423(uint32_t offset, const void *src,
                                       uint32_t size);
int a53_transport_alias_read_1423(uint64_t address, uint64_t landing,
                                  void *out, uint32_t size);
int a53_transport_alias_race_1423(uint64_t target_va, uint32_t command_no);
int a53_transport_alias_invoke_worker_1423(
    const void *records, uint32_t count, const void *snapshot,
    uint32_t snapshot_size, uint64_t nonce,
    struct fpkg_bootstrap_worker_result *out);

#endif


#include "fpkg_msgbuf_backend.h"
#include "fpkg_msgbuf_layout.h"
#include "fpkg_msgbuf_profile.h"
#include "a53_transport.h"
#include "fpkg_bootstrap_common.h"
#include <ps5/klog.h>

#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "utils.h"

extern uint64_t sceKernelReadTsc(void);
extern const uint8_t fpkg_msgbuf_blob_common_start[];
extern const uint8_t fpkg_msgbuf_blob_common_end[];

_Static_assert(FPKG_BOOTSTRAP_RECORD_COUNT == FPKG_MSGBUF_RECORD_COUNT,
               "MSGBUF worker record count");
_Static_assert(sizeof(struct fpkg_bootstrap_record) == 16,
               "MSGBUF record ABI");

_Static_assert(MSGBUF_NEW_TABLE_PUBLISH_SIZE == 0x18U &&
               MSGBUF_NEW_TABLE_SNAPSHOT_PREFIX >=
                   MSGBUF_DECI_PREFIX_SIZE + 0x20U &&
               MSGBUF_NEW_TABLE_SNAPSHOT_PREFIX + 0x18U + 0x117U <
                   MSGBUF_NEW_TABLE_SNAPSHOT_SIZE &&
               MSGBUF_NEW_TABLE_PUBLISH_OFF_1200 -
                   MSGBUF_NEW_TABLE_SNAPSHOT_PREFIX +
                   MSGBUF_NEW_TABLE_SNAPSHOT_SIZE <=
                   MSGBUF_NEW_TABLE_READ_LANDING_OFF &&
               MSGBUF_NEW_TABLE_READ_LANDING_OFF < 0x2000U,
               "11.60+ table publication suffix bounds");
_Static_assert(MSGBUF_NEW_WORKER_VA_1160 + MSGBUF_NEW_MAX_LANDING_SPAN <=
                   0x123000U &&
               MSGBUF_NEW_WORKER_VA_1200 + MSGBUF_NEW_MAX_LANDING_SPAN <=
                   0x124000U,
               "11.60+ GET_MSGBUF worker must fit dev text page tail");
_Static_assert(MSGBUF_NEW_WORKER_VA_1160 - MSGBUF_DECI_PREFIX_SIZE >=
                   0x1225a0U &&
               MSGBUF_NEW_WORKER_VA_1200 - MSGBUF_DECI_PREFIX_SIZE >=
                   0x1235a0U,
               "GET_MSGBUF response must start after the dev text image");
_Static_assert(MSGBUF_NEW_WORKER_VA_12_13_DEVKIT -
                   MSGBUF_DECI_PREFIX_SIZE >= 0x12459dU + 0x80U &&
               MSGBUF_NEW_WORKER_VA_12_13_DEVKIT +
                   MSGBUF_WORKER_UPLOAD_SIZE + 0x8cU <= 0x125000U,
               "12.x/13.x devkit worker and DMA spill must fit mapped text tail");
_Static_assert(MSGBUF_WORKER_UPLOAD_SIZE <= MSGBUF_NEW_MAX_LANDING_SPAN &&
               MSGBUF_NEW_WORKER_VA_1160 +
                   MSGBUF_WORKER_UPLOAD_SIZE <= 0x123000U &&
               MSGBUF_NEW_WORKER_VA_1200 +
                   MSGBUF_WORKER_UPLOAD_SIZE <= 0x124000U,
               "GET_MSGBUF worker and table publication bounds");

static int read_dispatch_window(const struct fpkg_msgbuf_address_profile *profile,
                                uint64_t publish_pa,
                                uint8_t *window) {
    const uint32_t size = MSGBUF_NEW_TABLE_SNAPSHOT_SIZE;
    const int rc = a53_transport_msgbuf_read_window(
        profile->firmware, publish_pa - MSGBUF_NEW_TABLE_SNAPSHOT_PREFIX,
        window, size);
    if (rc != 0) {
        klog_printf("kstuff-ng: fpkg: [!] GET_BACKTRACE table window read failed: rc=%d size=0x%x\n",
               rc, size);
        return -1;
    }
    const size_t entry_off = MSGBUF_NEW_TABLE_SNAPSHOT_PREFIX - 8U;
    uint64_t command_type, command_size, stock_handler;
    uint64_t logged_read_handler = 0, logged_msgbuf_handler = 0;
    memcpy(&logged_read_handler, window + entry_off - 0x40U + 0x18U, 8);
    memcpy(&logged_msgbuf_handler, window + entry_off + 0x20U + 0x18U, 8);
    memcpy(&command_type, window + entry_off + 8, 8);
    memcpy(&command_size, window + entry_off + 0x10, 8);
    memcpy(&stock_handler, window + entry_off + 0x18, 8);
    klog_printf("kstuff-ng: fpkg: A53 table handlers backtrace=0x%llx read=0x%llx msgbuf=0x%llx\n",
                (unsigned long long)stock_handler,
                (unsigned long long)logged_read_handler,
                (unsigned long long)logged_msgbuf_handler);
    if (command_type != 0x01050030U || command_size != 0x28U ||
        stock_handler != profile->handler_va) {
        klog_printf("kstuff-ng: fpkg: [!] GET_BACKTRACE table entry mismatch: type=0x%llx "
               "size=0x%llx handler=0x%llx\n",
               (unsigned long long)command_type,
               (unsigned long long)command_size,
               (unsigned long long)stock_handler);
        return -1;
    }
    const uint32_t types[2] = {0x01040021U, 0x01190201U};
    const uint64_t handlers[2] = {profile->read_memory_handler_va,
                                  profile->msgbuf_handler_va};
    const size_t offsets[2] = {entry_off - 0x40U,
                               entry_off + 0x20U};
    for (unsigned i = 0; i < 2; ++i) {
        memcpy(&command_type, window + offsets[i] + 8, 8);
        memcpy(&command_size, window + offsets[i] + 0x10, 8);
        memcpy(&stock_handler, window + offsets[i] + 0x18, 8);
        if (command_type != types[i] || command_size != 0x28U ||
            stock_handler != handlers[i]) {
            klog_printf("kstuff-ng: fpkg: [!] A53 dispatch entry %u mismatch: type=0x%llx "
                   "size=0x%llx handler=0x%llx\n", i,
                   (unsigned long long)command_type,
                   (unsigned long long)command_size,
                   (unsigned long long)stock_handler);
            return -1;
        }
    }
    uint32_t terminator;
    memcpy(&terminator, window + entry_off + 0x68U, sizeof(terminator));
    if (terminator != 0x01ffffffU) {
        klog_printf("kstuff-ng: fpkg: [!] A53 dispatch terminator mismatch: 0x%08x\n", terminator);
        return -1;
    }
    return 0;
}

static int log_published_handler(
        const struct fpkg_msgbuf_address_profile *profile,
        uint64_t publish_pa, const char *stage,
        const uint8_t *original, uint64_t *handler_out) {
    uint8_t window[MSGBUF_NEW_TABLE_SNAPSHOT_SIZE];
    const int rc = a53_transport_msgbuf_read_window(
        profile->firmware, publish_pa - MSGBUF_NEW_TABLE_SNAPSHOT_PREFIX,
        window, sizeof(window));
    if (rc != 0) {
        klog_printf("kstuff-ng: fpkg: [!] A53 table readback after %s failed: rc=%d\n",
                    stage, rc);
        return -1;
    }
    uint64_t type, size, handler;
    memcpy(&type, window + MSGBUF_NEW_TABLE_SNAPSHOT_PREFIX, 8);
    memcpy(&size, window + MSGBUF_NEW_TABLE_SNAPSHOT_PREFIX + 8, 8);
    memcpy(&handler, window + MSGBUF_NEW_TABLE_SNAPSHOT_PREFIX + 0x10U, 8);
    size_t changes = 0, first = 0;
    uint8_t old_byte = 0, new_byte = 0;
    if (original) {
        for (size_t i = 0; i < sizeof(window); ++i) {
            if (window[i] == original[i])
                continue;
            if (changes == 0) {
                first = i;
                old_byte = original[i];
                new_byte = window[i];
            }
            ++changes;
        }
    }
    klog_printf("kstuff-ng: fpkg: A53 table after %s: type=0x%llx size=0x%llx "
                "handler=0x%llx changes=%zu first=0x%zx/%02x->%02x\n",
                stage, (unsigned long long)type,
                (unsigned long long)size,
                (unsigned long long)handler, changes, first,
                old_byte, new_byte);
    if (handler_out)
        *handler_out = handler;
    return 0;
}

static void dump_a53_regions(
        const struct fpkg_msgbuf_address_profile *profile) {
    struct region {
        const char *path;
        uint64_t address;
        uint32_t size;
        uint64_t landing;
    };
    const struct region regions[] = {
        {"/data/a53_handlers.bin", 0x88011500ULL, 0x800U, 0x88021400ULL},
        {"/data/a53_tail.bin", 0x88023400ULL, 0xb00U, 0x88023f00ULL},
    };
    for (size_t i = 0; i < sizeof(regions) / sizeof(regions[0]); ++i) {
        uint8_t *data = malloc(regions[i].size);
        if (!data)
            continue;
        memset(data, 0, regions[i].size);
        const int rc = a53_transport_msgbuf_read_region(
            profile->firmware, regions[i].address, data, regions[i].size,
            regions[i].landing);
        klog_printf("kstuff-ng: fpkg: A53 dump %s addr=0x%llx size=0x%x "
                    "landing=0x%llx rc=%d\n",
                    regions[i].path,
                    (unsigned long long)regions[i].address,
                    regions[i].size,
                    (unsigned long long)regions[i].landing, rc);
        if (rc == 0) {
            int fd = open(regions[i].path,
                          O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (fd >= 0) {
                (void)write(fd, data, regions[i].size);
                close(fd);
            }
        }
        free(data);
    }
}

static void probe_a53_state(const struct fpkg_msgbuf_address_profile *profile,
                            uint64_t publish_pa) {
    dump_a53_regions(profile);
    struct probe {
        const char *name;
        uint64_t address;
        uint32_t size;
    };
    const struct probe probes[] = {
        {"table_va", profile->dispatch_entry_va, 0x18U},
        {"table_pa", publish_pa, 0x18U},
        {"worker_va", profile->worker_va, 0x20U},
        {"worker_pa", profile->worker_va + 0x87f00000ULL, 0x20U},
        {"tail_va", profile->worker_va - 0x68U, 0x20U},
        {"code_va", profile->handler_va, 0x20U},
        {"code_pa", profile->handler_va + 0x87f00000ULL, 0x20U},
    };
    int fd = open("/data/a53_probe.txt",
                  O_WRONLY | O_CREAT | O_TRUNC, 0644);
    for (size_t i = 0; i < sizeof(probes) / sizeof(probes[0]); ++i) {
        uint8_t data[0x100];
        uint32_t status = 0;
        memset(data, 0, sizeof(data));
        const int rc = a53_transport_msgbuf_read_probe(
            profile->firmware, A53_CORE_LANE0, probes[i].address,
            data, probes[i].size, &status);
        uint64_t q0 = 0;
        if (rc == 0)
            memcpy(&q0, data, sizeof(q0));
        const char *fmt = "probe %-9s addr=0x%llx size=0x%x rc=%d status=0x%08x data=";
        if (fd >= 0) {
            char line[1024];
            int n = snprintf(line, sizeof(line), fmt,
                             probes[i].name,
                             (unsigned long long)probes[i].address,
                             probes[i].size, rc, status);
            if (n > 0) {
                for (uint32_t j = 0; j < 0x40U && (size_t)n + 3 < sizeof(line);
                     ++j)
                    n += snprintf(line + n, sizeof(line) - (size_t)n,
                                  "%02x", data[j]);
                n += snprintf(line + n, sizeof(line) - (size_t)n, "\n");
                (void)write(fd, line, (size_t)n);
            }
        }
        klog_printf("kstuff-ng: fpkg: A53 probe %s addr=0x%llx size=0x%x "
                    "rc=%d status=0x%x data0=0x%016llx\n",
                    probes[i].name,
                    (unsigned long long)probes[i].address,
                    probes[i].size, rc, status,
                    (unsigned long long)q0);
    }
    if (fd >= 0)
        close(fd);
}

static int msgbuf_install(void *context,
                           const struct fpkg_bootstrap_record *records,
                           uint32_t count) {
    const struct fpkg_msgbuf_address_profile *profile = context;
    if (!profile || !records ||
        count != FPKG_BOOTSTRAP_RECORD_COUNT)
        return -1;
    const size_t blob_size = (uintptr_t)fpkg_msgbuf_blob_common_end -
                            (uintptr_t)fpkg_msgbuf_blob_common_start;
    const uint64_t worker_pa = profile->worker_va + 0x87f00000ULL;
    const uint64_t dispatch_pa = profile->dispatch_entry_va + 0x87f00018ULL;
    const uint64_t publish_pa = dispatch_pa - 0x10U;
    const uint32_t upload_size = MSGBUF_WORKER_UPLOAD_SIZE;
    const uint32_t request_bytes = sizeof(struct fpkg_bootstrap_deci_plan) +
        MSGBUF_NEW_TABLE_SNAPSHOT_SIZE;
    uint8_t *blob = NULL;
    uint8_t *deci_payload = NULL;
    int result = FPKG_PATCH_FAILURE;
    if (!fpkg_bootstrap_profile_valid(
            profile->worker_va, worker_pa, profile->handler_va,
            dispatch_pa, upload_size, 1) ||
        blob_size != upload_size)
        return -1;
    const struct fpkg_bootstrap_address_range ranges[] = {
        {0x04e00000ULL, 0x04f00000ULL},
        {0x06400000ULL, 0x06500000ULL},
    };
    uint32_t invalid_index;
    if (!fpkg_bootstrap_validate_records(records, count, ranges,
            sizeof(ranges) / sizeof(ranges[0]), &invalid_index)) {
        klog_printf("kstuff-ng: fpkg: [!] MSGBUF record %u has an unexpected IO-regime VA 0x%lx\n",
               invalid_index,
               (unsigned long)records[invalid_index].address);
        return -1;
    }
    /* The transport's initial IODUMP is complete. Wait once before the
     * first GET_MSGBUF table snapshot. */
    if (a53_transport_msgbuf_wait_quiet() != 0) {
        klog_printf("kstuff-ng: fpkg: [!] MDSR did not stabilize before GET_MSGBUF\n");
        return FPKG_PATCH_FAILURE;
    }
    const int bootlog_rc =
        a53_transport_msgbuf_dump_bootlog("/data/a53_bootlog.txt");
    klog_printf("kstuff-ng: fpkg: A53 bootlog dump rc=%d\n", bootlog_rc);
    deci_payload = malloc(request_bytes);
    if (!deci_payload ||
        read_dispatch_window(profile, publish_pa,
            deci_payload + sizeof(struct fpkg_bootstrap_deci_plan)) != 0)
        goto out;
    const uint8_t *original_window =
        deci_payload + sizeof(struct fpkg_bootstrap_deci_plan);
    const int self_test = a53_transport_msgbuf_self_test(profile->firmware);
    klog_printf("kstuff-ng: fpkg: A53 MSGBUF publication self-test rc=%d\n",
                self_test);
#if 1
    dump_a53_regions(profile);
    klog_printf("kstuff-ng: fpkg: diagnostic build: stopping before A53 worker upload\n");
    goto out;
#endif
    blob = malloc(upload_size);
    if (!blob)
        goto out;
    const uint64_t nonce = sceKernelReadTsc() ^
        ((uint64_t)profile->firmware << 24) ^ profile->stub_pa;
    fpkg_bootstrap_stage_deci_plan(
        (struct fpkg_bootstrap_deci_plan *)deci_payload, nonce, records);
    memcpy(blob, fpkg_msgbuf_blob_common_start, blob_size);
    const struct fpkg_bootstrap_worker_config worker_config = {
        .request_bytes = request_bytes,
        .response_va = profile->response_va,
        .restore_words = MSGBUF_NEW_TABLE_SNAPSHOT_SIZE / 8,
        .restore_va = publish_pa - 0x87f00000ULL -
                      MSGBUF_NEW_TABLE_SNAPSHOT_PREFIX,
    };
    memcpy(blob + FPKG_BOOTSTRAP_WORKER_CONFIG_OFF,
           &worker_config, sizeof(worker_config));

    /* Preserve the original table in the DECI plan; publish only a
     * stack copy of the three changed dispatch fields. */
    uint8_t hook_source[MSGBUF_NEW_TABLE_PUBLISH_SIZE];
    memcpy(hook_source, deci_payload + sizeof(struct fpkg_bootstrap_deci_plan) +
           MSGBUF_NEW_TABLE_SNAPSHOT_PREFIX, sizeof(hook_source));
    memcpy(hook_source + 0x10U, &profile->worker_va,
           sizeof(profile->worker_va));

    /* A second full publication is safe only when both completed
     * GET_BACKTRACE requests demonstrably ran the stock handler. */
    const unsigned max_cycles = FPKG_BOOTSTRAP_MAX_CYCLES;
    result = FPKG_PATCH_REBOOT_REQUIRED;
    for (unsigned cycle = 1; cycle <= max_cycles; ++cycle) {
        if (cycle > 1) {
            sleep(FPKG_BOOTSTRAP_RETRY_DELAY_SECONDS);
            if (a53_transport_msgbuf_wait_quiet() != 0) {
                klog_printf("kstuff-ng: fpkg: [!] MDSR did not stabilize before GET_BACKTRACE retry cycle %u\n",
                            cycle);
                goto out;
            }
        }
        /* Re-upload through lane0 on each confirmed-stock retry. */
        const int sent = a53_transport_msgbuf_far_write(
            profile->firmware, worker_pa, blob, upload_size,
            upload_size);
        if (sent != 0) {
            if (sent == -2 && cycle == 1)
                result = FPKG_PATCH_FAILURE;
            klog_printf("kstuff-ng: fpkg: [!] GET_MSGBUF worker upload lane0 failed: rc=%d; %s\n",
                        sent, result == FPKG_PATCH_FAILURE ?
                        "upload preflight failed" :
                        "reboot before another attempt");
            goto out;
        }
        klog_printf("kstuff-ng: fpkg: Writing GET_BACKTRACE handler via lane0: "
                    "table 0x%x B, pointer 8 B, worker VA 0x%llx\n",
                    MSGBUF_NEW_TABLE_PUBLISH_SIZE,
                    (unsigned long long)profile->worker_va);
        if (a53_transport_msgbuf_publish_data(profile->firmware,
                publish_pa, hook_source, sizeof(hook_source)) != 0) {
            klog_printf("kstuff-ng: fpkg: [!] GET_BACKTRACE table write failed; reboot before retry\n");
            goto out;
        }
        uint64_t observed_handler = 0;
        (void)log_published_handler(profile, publish_pa, "publish",
                                    original_window, &observed_handler);
        if (observed_handler != profile->worker_va && cycle == 1) {
            probe_a53_state(profile, publish_pa);
            (void)log_published_handler(profile, publish_pa, "after-probes",
                                        original_window, &observed_handler);
        }
        const int cache0 = a53_transport_msgbuf_cache_sync(
            profile->firmware, A53_CORE_LANE0);
        const int cache1 = a53_transport_msgbuf_cache_sync(
            profile->firmware, A53_CORE_LANE1);
        klog_printf("kstuff-ng: fpkg: A53 cache-sync lanes: lane0=%d lane1=%d\n",
                    cache0, cache1);
        (void)log_published_handler(profile, publish_pa, "cache-sync",
                                    original_window, &observed_handler);
        if (observed_handler != profile->worker_va) {
            const int direct = a53_transport_write_memory_on_core(
                A53_CORE_LANE0, publish_pa + 0x10U,
                &profile->worker_va, sizeof(profile->worker_va));
            klog_printf("kstuff-ng: fpkg: A53 table direct WRITE_MEMORY fallback rc=%d\n",
                        direct);
            (void)log_published_handler(profile, publish_pa,
                                        "direct-write", original_window,
                                        &observed_handler);
        }
        struct fpkg_bootstrap_worker_result reply;
        enum a53_core_lane executed_lane = A53_CORE_LANE1;
        const int invoked = a53_transport_msgbuf_invoke_backtrace(
            profile->firmware, deci_payload, request_bytes, nonce, &reply,
            &executed_lane);
        if (invoked == 1) {
            if (cycle < max_cycles) {
                klog_printf("kstuff-ng: fpkg: GET_BACKTRACE stock on both lanes; retrying worker and hook in 2 s (cycle %u/%u)\n",
                            cycle + 1, max_cycles);
                continue;
            }
            klog_printf("kstuff-ng: fpkg: [!] GET_BACKTRACE stock on both lanes after %u cycle(s); reboot required\n",
                        cycle);
            goto out;
        }
        if (invoked != 0)
            goto out;
        const struct fpkg_bootstrap_result outcome =
            fpkg_bootstrap_result_from_worker(&reply);
        const int completed = outcome.restored;
        if (!fpkg_bootstrap_result_valid(&outcome, count,
                FPKG_BOOTSTRAP_MSGBUF_TABLE)) {
            const char *fault = reply.status == 2 ? "invalid record VA" :
                                reply.status == 7 ? "stage-1 VA translation" :
                                reply.status == 10 ? "stage-3 write translation" :
                                                     NULL;
            klog_printf("kstuff-ng: fpkg: Worker check failed: status %u, "
                        "verified %u/%u, hook complete %d\n",
                        reply.status, reply.verified, count, completed);
            notify("Worker check failed: status %u, "
                   "verified %u/%u, hook complete %d",
                   reply.status, reply.verified, count, completed);
            klog_printf("kstuff-ng: fpkg: [!] MSGBUF stopped: status=%u record=%u verified=%u completed=%d\n",
                        reply.status, reply.index, reply.verified, completed);
            if (fault)
                klog_printf("kstuff-ng: fpkg: [!] MSGBUF worker fault: %s\n", fault);
            if (reply.index < count) {
                const struct fpkg_bootstrap_record *record = &records[reply.index];
                klog_printf("kstuff-ng: fpkg: [!] MSGBUF record VA=0x%lx stock=0x%08x replacement=0x%08x\n",
                            (unsigned long)record->address, record->expected,
                            record->replacement);
            }
            goto out;
        }
        const unsigned attempt = (cycle - 1U) * 2U +
            (executed_lane == A53_CORE_LANE1 ? 1U : 2U);
        if (attempt > 1U)
            klog_printf("kstuff-ng: fpkg: Worker check passed: %u/%u records, table restored; GET_BACKTRACE attempt %u (cycle %u/%u, lane%d)\n",
                        reply.verified, count,
                        attempt, cycle, max_cycles, executed_lane);
        else
            klog_printf("kstuff-ng: fpkg: Worker check passed: %u/%u records, table restored\n",
                        reply.verified, count);
        fpkg_bootstrap_record_success(cycle, executed_lane);
        result = FPKG_PATCH_SUCCESS;
        break;
    }
out:
    free(deci_payload);
    free(blob);
    return result;
}

int fpkg_msgbuf_enable(struct fpkg_patch_transport *transport,
                       uint32_t firmware, enum fpkg_target_type target) {
    if (!transport ||
        (target != FPKG_TARGET_RETAIL && target != FPKG_TARGET_TESTKIT &&
         target != FPKG_TARGET_DEVKIT))
        return -1;
    const struct fpkg_msgbuf_address_profile *profile =
        fpkg_msgbuf_address_profile_for(firmware, target);
    if (!profile)
        return -1;
    transport->context = (void *)profile;
    transport->install_bootstrap = msgbuf_install;
    transport->bootstrap_write_backend = 0;
    return 0;
}

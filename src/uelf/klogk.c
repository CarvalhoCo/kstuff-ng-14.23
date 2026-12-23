#include <stdint.h>
#include <stddef.h>
#include "klogk.h"
#include "utils.h"

#if KSTUFF_KLOGK

/*
 * Appends "kstuff-k: #<seq> t=<tsc>>20> <text>\n" to Sony's "nanobug:PRIVLOG"
 * ring, the buffer kern.msgbuf returns (14.22 sysctl 0xffffffff806ba270 ->
 * 0xffffffff809c02f0), exactly as the kernel appender 0xffffffff809bfda0
 * (kernel printf, syscall 601) does, using only DMEM loads/stores and one
 * cmpxchg (UELF cannot call the kernel):
 *
 *   text[pos..] gets the bytes (wrap++ and continue at 0 past 0x20000),
 *   total += len, and a 20-byte record {b0 12 00, len:24, tid:32, tsc:64,
 *   old_total:16} goes to rec[recidx % 0x4000] with its start bit set and the
 *   other 19 bits cleared in the bitmap; recidx += 20.
 *
 * The mutex is a spin mutex (owner word at +0x18, 4 = unowned) that the
 * appender, the sysctl and the stream reader all take with
 * `lock cmpxchg 4 -> curthread`.  UELF runs with IF=0 (entered by iret with
 * RFLAGS=2), so taking the same word the same way is as exclusive as the
 * kernel's own appenders, and nothing on this CPU can try to take it while UELF
 * holds it.  The owner is the trapped thread, which never holds this mutex at a
 * UELF entry.  A mutex still held after KLOGK_LOCK_TRIES pauses drops the line
 * (busy++), so UELF never waits on a kernel writer.
 */

enum {
    KLOGK_LINE_MAX = 192,
    KLOGK_LOCK_TRIES = 4096,
    KLOGK_STATE_READY = 1,
    KLOGK_STATE_REFUSED = 2,
    /* td_tid, stored in each record (14.22 appender reads curthread+0x9c). */
    KLOGK_TD_TID = 0x9c,
};


/* Burst and TSC ticks per token (1 << shift) per class: routine 1 line per 2^24 ticks, urgent 8x, bulk half of routine. */
static const struct
{
    uint64_t burst;
    unsigned shift;
} s_klogk_rate[KLOGK_CLASSES] = {
    [KLOGK_ROUTINE] = { 64, 24 },
    [KLOGK_URGENT] = { 64, 21 },
    [KLOGK_BULK] = { 32, 25 },
};
_Static_assert(sizeof(shared_area.klogk.buckets) / sizeof(shared_area.klogk.buckets[0]) == KLOGK_CLASSES,
               "one bucket per class");

struct klogk_line
{
    char text[KLOGK_LINE_MAX];
    size_t len;
};

/* One byte is always left for the closing newline. */
static void klogk_putc(struct klogk_line* line, char c)
{
    if(line->len < KLOGK_LINE_MAX - 1)
        line->text[line->len++] = c;
}

static void klogk_puts(struct klogk_line* line, const char* s)
{
    if(!s)
        s = "(null)";
    while(*s)
        klogk_putc(line, *s++);
}

static void klogk_putu(struct klogk_line* line, uint64_t value, unsigned base)
{
    char digits[20];
    int n = 0;
    do
    {
        digits[n++] = "0123456789abcdef"[value % base];
        value /= base;
    }
    while(value);
    while(n)
        klogk_putc(line, digits[--n]);
}

/* %s %c %d %u %x with optional l/ll/z; enough for the fixed formats below. */
static void klogk_vformat(struct klogk_line* line, const char* fmt, __builtin_va_list ap)
{
    for(; *fmt; fmt++)
    {
        if(*fmt != '%')
        {
            klogk_putc(line, *fmt);
            continue;
        }
        int wide = 0;
        for(fmt++; *fmt == 'l' || *fmt == 'z'; fmt++)
            wide = 1;
        switch(*fmt)
        {
        case 's':
            klogk_puts(line, __builtin_va_arg(ap, const char*));
            break;
        case 'c':
            klogk_putc(line, (char)__builtin_va_arg(ap, int));
            break;
        case 'd':
        {
            int64_t v = wide ? __builtin_va_arg(ap, int64_t) : __builtin_va_arg(ap, int);
            if(v < 0)
            {
                klogk_putc(line, '-');
                v = -v;
            }
            klogk_putu(line, (uint64_t)v, 10);
            break;
        }
        case 'u':
        case 'x':
            klogk_putu(line, wide ? __builtin_va_arg(ap, uint64_t) : __builtin_va_arg(ap, unsigned int),
                       *fmt == 'x' ? 16 : 10);
            break;
        case '%':
            klogk_putc(line, '%');
            break;
        case 0:
            return;
        default:
            klogk_putc(line, '?');
            break;
        }
    }
}

static int klogk_take_token(int cls)
{
    struct kstuff_klogk_bucket* bucket = &shared_area.klogk.buckets[cls];
    const uint64_t burst = s_klogk_rate[cls].burst;
    const unsigned shift = s_klogk_rate[cls].shift;
    const uint64_t now = uelf_rdtsc();
    uint64_t last = __atomic_load_n(&bucket->tsc, __ATOMIC_ACQUIRE);
    uint64_t earned = !last ? burst : (now - last) >> shift;
    if(earned)
    {
        // Whoever moves the refill stamp adds the tokens; a full bucket restarts the stamp at now so idle time is not hoarded.
        uint64_t next = !last || earned >= burst ? now : last + (earned << shift);
        if(__atomic_compare_exchange_n(&bucket->tsc, &last, next, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        {
            uint64_t tokens = __atomic_load_n(&bucket->tokens, __ATOMIC_ACQUIRE);
            uint64_t filled;
            do
                filled = tokens + earned > burst ? burst : tokens + earned;
            while(!__atomic_compare_exchange_n(&bucket->tokens, &tokens, filled, 0,
                                               __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
        }
    }
    uint64_t tokens = __atomic_load_n(&bucket->tokens, __ATOMIC_ACQUIRE);
    while(tokens)
        if(__atomic_compare_exchange_n(&bucket->tokens, &tokens, tokens - 1, 0,
                                       __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return 1;
    return 0;
}

static void klogk_set_state(uint64_t state)
{
    uint64_t unresolved = 0;
    __atomic_compare_exchange_n(&shared_area.klogk.state, &unresolved, state, 0,
                                __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}

static void klogk_count(uint64_t* counter)
{
    __atomic_fetch_add(counter, 1, __ATOMIC_RELAXED);
}

static void klogk_refuse(uint64_t bits)
{
    __atomic_fetch_or(&shared_area.klogk.refused, bits, __ATOMIC_RELEASE);
    __atomic_store_n(&shared_area.klogk.state, KLOGK_STATE_REFUSED, __ATOMIC_RELEASE);
}

/* DMEM offset of every 4 KiB page of [va, va + size); returns 0 when a page is unmapped or outside DMEM. */
static int klogk_map(uint64_t va, uint64_t size, uint64_t* pages, size_t npages)
{
    const uint64_t first = va & ~0xfffull;
    const size_t n = (((va + size - 1) & ~0xfffull) - first) / 4096 + 1;
    if(n > npages)
        return 0;
    for(size_t i = 0; i < n; i++)
    {
        uint64_t pa, limit;
        if(!virt2phys(first + 4096 * i, &pa, &limit) || !uelf_dmem_range_valid(pa, 4096))
            return 0;
        pages[i] = pa;
    }
    return 1;
}

static uint8_t* klogk_at(const uint64_t* pages, uint64_t va, uint64_t off)
{
    const uint64_t at = (va & 0xfff) + off;
    return (uint8_t*)(DMEM + pages[at / 4096] + at % 4096);
}

static uint8_t* klogk_text(uint32_t off)
{
    return klogk_at(shared_area.klogk.text_pa, shared_area.klogk.kdata + KLOGK_PL_TEXT, off);
}

static uint8_t* klogk_rec(uint64_t index)
{
    return klogk_at(shared_area.klogk.rec_pa, shared_area.klogk.kdata + KLOGK_PL_REC, index % KLOGK_PL_REC_SIZE);
}

static uint32_t* klogk_bitmap_word(uint64_t index)
{
    return (uint32_t*)klogk_at(shared_area.klogk.bitmap_pa, shared_area.klogk.kdata + KLOGK_PL_BITMAP,
                               index % KLOGK_PL_REC_SIZE / 32 * 4);
}

/* Translates every PRIVLOG region once; the published kdata base was proven by kstuff in userland. */
static int klogk_resolve(void)
{
    uint64_t state = __atomic_load_n(&shared_area.klogk.state, __ATOMIC_ACQUIRE);
    if(state)
        return state == KLOGK_STATE_READY;
    const uint64_t kdata = __atomic_load_n(&shared_area.klogk.kdata, __ATOMIC_ACQUIRE);
    if(!kdata)
        return 0;
    uint64_t lock[1], total[1], meta[1];
    if(!klogk_map(kdata + KLOGK_PL_MTX + KLOGK_MTX_WORD, 8, lock, 1)
    || !klogk_map(kdata + KLOGK_PL_TOTAL, 16, total, 1)
    || !klogk_map(kdata + KLOGK_PL_META, 16, meta, 1)
    || !klogk_map(kdata + KLOGK_PL_TEXT, KLOGK_PL_TEXT_SIZE, shared_area.klogk.text_pa, KLOGK_TEXT_PAGES)
    || !klogk_map(kdata + KLOGK_PL_REC, KLOGK_PL_REC_SIZE, shared_area.klogk.rec_pa, KLOGK_REC_PAGES)
    || !klogk_map(kdata + KLOGK_PL_BITMAP, KLOGK_PL_BITMAP_SIZE, shared_area.klogk.bitmap_pa, KLOGK_BITMAP_PAGES))
    {
        klogk_refuse(KLOGK_REFUSE_TRANSLATE);
        return 0;
    }
    shared_area.klogk.lock_pa = lock[0] + ((kdata + KLOGK_PL_MTX + KLOGK_MTX_WORD) & 0xfff);
    shared_area.klogk.total_pa = total[0] + ((kdata + KLOGK_PL_TOTAL) & 0xfff);
    shared_area.klogk.meta_pa = meta[0] + ((kdata + KLOGK_PL_META) & 0xfff);
    klogk_set_state(KLOGK_STATE_READY);
    return __atomic_load_n(&shared_area.klogk.state, __ATOMIC_ACQUIRE) == KLOGK_STATE_READY;
}

/*
 * Under the mutex: the invariants every appender keeps (and kstuff checked at
 * load).  Any miss means these are not the buffers we think: write nothing.
 */
static uint64_t klogk_check(uint64_t total, uint64_t recidx, uint64_t wrap, uint32_t pos)
{
    uint64_t bits = 0;
    if(pos > KLOGK_PL_TEXT_SIZE)
        bits |= KLOGK_REFUSE_POS;
    if(total != wrap * KLOGK_PL_TEXT_SIZE + pos)
        bits |= KLOGK_REFUSE_TOTAL;
    if(recidx % KLOGK_PL_REC_LEN)
        bits |= KLOGK_REFUSE_RECIDX;
    else if(recidx)
    {
        const uint64_t r = recidx - KLOGK_PL_REC_LEN;
        const uint32_t len = *klogk_rec(r + 3) | *klogk_rec(r + 4) << 8 | *klogk_rec(r + 5) << 16;
        const uint32_t old = *klogk_rec(r + 18) | *klogk_rec(r + 19) << 8;
        if(*klogk_rec(r) != 0xb0 || *klogk_rec(r + 1) != 0x12 || *klogk_rec(r + 2)
        || !(*klogk_bitmap_word(r) >> (r % 32) & 1) || ((old + len) & 0xffff) != (total & 0xffff))
            bits |= KLOGK_REFUSE_RECORD;
    }
    return bits;
}

static void klogk_record_byte(uint64_t index, uint8_t value, int start)
{
    uint32_t* word = klogk_bitmap_word(index);
    *klogk_rec(index) = value;
    if(start)
        *word |= 1u << (index % 32);
    else
        *word &= ~(1u << (index % 32));
}

static void klogk_write(const struct klogk_line* line)
{
    uint64_t td;
    uint32_t tid = 0;
    if(copy_current_thread_from_pcpu_cached(&td) || !td)
    {
        klogk_count(&shared_area.klogk.bad);
        return;
    }
    (void)copy_u32_from_kernel(&tid, td + KLOGK_TD_TID);
    uint64_t* word = (uint64_t*)__builtin_assume_aligned(DMEM + shared_area.klogk.lock_pa, 8);
    int owned = 0;
    for(int i = 0; i < KLOGK_LOCK_TRIES && !owned; i++)
    {
        uint64_t unowned = KLOGK_MTX_UNOWNED;
        if(__atomic_load_n(word, __ATOMIC_RELAXED) == KLOGK_MTX_UNOWNED
        && __atomic_compare_exchange_n(word, &unowned, td, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
            owned = 1;
        else
            __asm__ volatile("pause");
    }
    if(!owned)
    {
        klogk_count(&shared_area.klogk.busy);
        return;
    }
    uint64_t* totals = (uint64_t*)__builtin_assume_aligned(DMEM + shared_area.klogk.total_pa, 8);
    uint8_t* meta = (uint8_t*)(DMEM + shared_area.klogk.meta_pa);
    uint64_t* wrap = (uint64_t*)meta;
    const uint32_t enabled = *(uint32_t*)(meta + 8);
    uint32_t* pos = (uint32_t*)(meta + 12);
    const uint64_t total = totals[0];
    const uint64_t recidx = totals[1];
    const uint64_t bits = klogk_check(total, recidx, *wrap, *pos);
    if(bits || !enabled)
    {
        __atomic_store_n(word, KLOGK_MTX_UNOWNED, __ATOMIC_RELEASE);
        if(bits)
            klogk_refuse(bits);
        klogk_count(&shared_area.klogk.bad);
        return;
    }
    // A kernel line still open (last byte not '\n') would swallow ours: start on a fresh line.
    const uint32_t last = *pos ? *pos - 1 : KLOGK_PL_TEXT_SIZE - 1;
    const uint32_t nl = total && *klogk_text(last) != '\n';
    const uint32_t len = (uint32_t)line->len + nl;
    // 14.22 0xffffffff809bfda0, byte for byte: text, pos/wrap, total, one record.
    uint32_t at = *pos;
    for(uint32_t i = 0; i < len; i++)
    {
        if(at == KLOGK_PL_TEXT_SIZE)
        {
            at = 0;
            __atomic_fetch_add(wrap, 1, __ATOMIC_RELAXED);
        }
        *klogk_text(at++) = i < nl ? '\n' : (uint8_t)line->text[i - nl];
    }
    // The appender leaves pos at 0x20000 when a write ends exactly at the end and wraps on the next one; so do we.
    *pos = at;
    totals[0] = total + len;
    const uint64_t tsc = uelf_rdtsc();
    uint8_t record[KLOGK_PL_REC_LEN] = { 0xb0, 0x12, 0, (uint8_t)len, (uint8_t)(len >> 8), (uint8_t)(len >> 16),
                                         (uint8_t)tid, (uint8_t)(tid >> 8), (uint8_t)(tid >> 16), (uint8_t)(tid >> 24) };
    for(int i = 0; i < 8; i++)
        record[10 + i] = (uint8_t)(tsc >> (8 * i));
    record[18] = (uint8_t)total;
    record[19] = (uint8_t)(total >> 8);
    for(int i = 0; i < KLOGK_PL_REC_LEN; i++)
        klogk_record_byte(recidx + i, record[i], !i);
    totals[1] = recidx + KLOGK_PL_REC_LEN;
    // __mtx_unlock_spin_flags: recursion is 0 (taken from unowned), so the release is a plain store of 4.
    __atomic_store_n(word, KLOGK_MTX_UNOWNED, __ATOMIC_RELEASE);
    klogk_count(&shared_area.klogk.lines);
}

void klogk(int cls, const char* fmt, ...)
{
    if(!__atomic_load_n(&shared_area.klogk.kdata, __ATOMIC_ACQUIRE))
        return;
    const uint64_t seq = __atomic_fetch_add(&shared_area.klogk.seq, 1, __ATOMIC_RELAXED);
    if(!klogk_resolve())
    {
        klogk_count(&shared_area.klogk.bad);
        return;
    }
    if(!klogk_take_token(cls))
    {
        klogk_count(&shared_area.klogk.rate);
        return;
    }
    struct klogk_line line;
    line.len = 0;
    klogk_puts(&line, "kstuff-k: #");
    klogk_putu(&line, seq, 10);
    klogk_puts(&line, " t=");
    klogk_putu(&line, uelf_rdtsc() >> 20, 10);
    klogk_putc(&line, ' ');
    __builtin_va_list ap;
    __builtin_va_start(ap, fmt);
    klogk_vformat(&line, fmt, ap);
    __builtin_va_end(ap);
    line.text[line.len++] = '\n';
    klogk_write(&line);
}

#endif

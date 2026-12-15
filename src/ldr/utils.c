#include "utils.h"

#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>

typedef struct {
    char unused[45];
    char message[1024];
    char icon_uri[1024];
    char reserved[1024 + 3]; /* Includes the wire format's trailing padding. */
} notify_request_t;

_Static_assert(sizeof(notify_request_t) == 0xc30, "unexpected notification request size");
_Static_assert(offsetof(notify_request_t, message) == 45, "unexpected notification message offset");
_Static_assert(sizeof(((notify_request_t *)0)->message) == 1024, "unexpected notification message capacity");

int sceKernelSendNotificationRequest(int, notify_request_t*, size_t, int);

void notify(const char* fmt, ...) {
    notify_request_t req = {};
    va_list args;
    va_start(args, fmt);
    vsnprintf(req.message, sizeof(req.message), fmt, args);
    va_end(args);
    sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);

    va_list args2;
    va_start(args2, fmt);
    flockfile(stdout);
    vprintf(fmt, args2);
    putchar('\n');
    funlockfile(stdout);
    va_end(args2);
    fflush(stdout);
}

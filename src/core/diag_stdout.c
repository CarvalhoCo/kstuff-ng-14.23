#include <stdarg.h>
#include <stdio.h>

/* Diagnostic build only: route klog_printf lines to the elfldr socket so a
   crash before the console's klog ring is readable still leaves a trace. */
int diag_klog_printf(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int rv = vprintf(fmt, ap);
    va_end(ap);
    fflush(stdout);
    return rv;
}

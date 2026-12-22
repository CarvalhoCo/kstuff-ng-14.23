#ifndef KSTUFF_FPKG_FIRMWARE_POLICY_H
#define KSTUFF_FPKG_FIRMWARE_POLICY_H

/* Standard builds stop at 13.60; the optional 14.x build stops at 14.10. */
#ifndef FPKG_ENABLE_FW_14_PLUS
#define FPKG_ENABLE_FW_14_PLUS 0
#endif

#if FPKG_ENABLE_FW_14_PLUS
#define KSTUFF_FPKG_MAX_FIRMWARE 0x1423U
#else
#define KSTUFF_FPKG_MAX_FIRMWARE 0x1360U
#endif

#endif

#ifndef KSTUFF_FPKG_FIRMWARE_POLICY_H
#define KSTUFF_FPKG_FIRMWARE_POLICY_H

/* Standard builds stop at 13.60; the optional 14.x build stops at 14.23.
 * 14.23 uses the alias-L2/DMA bootstrap because the far-write aperture used
 * through 14.10 is not safe on 14.23. */
#ifndef FPKG_ENABLE_FW_14_PLUS
#define FPKG_ENABLE_FW_14_PLUS 0
#endif

#if FPKG_ENABLE_FW_14_PLUS
#define KSTUFF_FPKG_MAX_FIRMWARE 0x1423U
#else
#define KSTUFF_FPKG_MAX_FIRMWARE 0x1360U
#endif

#endif

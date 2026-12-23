#ifndef FPKG_ALIAS_OUT
#define FPKG_ALIAS_OUT build/fpkg
#endif
#define FPKG_ALIAS_STRING_INNER(value) #value
#define FPKG_ALIAS_STRING(value) FPKG_ALIAS_STRING_INNER(value)
#define FPKG_ALIAS_PATH(kind, tag) FPKG_ALIAS_STRING(FPKG_ALIAS_OUT/fpkg_alias_worker.bin)
#define EMBED_FPKG_ALIAS_IMAGE(symbol, kind, tag) \
    .balign 8; \
    .global fpkg_alias_##symbol##_##tag##_start; \
    fpkg_alias_##symbol##_##tag##_start:; \
    .incbin FPKG_ALIAS_PATH(kind, tag); \
    .global fpkg_alias_##symbol##_##tag##_end; \
    fpkg_alias_##symbol##_##tag##_end:

.section .rodata, "a", @progbits
EMBED_FPKG_ALIAS_IMAGE(blob, inplace, common)
.section .note.GNU-stack,"",@progbits

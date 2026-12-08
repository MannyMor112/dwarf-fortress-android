/* Project constants for Dwarf Fortress Classic 53.17 (see CONVENTIONS.md). */
#pragma once

#define DF_IMAGE_BASE     0x0ULL               /* dwarfort ET_EXEC mapped at original VMAs */
#define DF_MAP_LO         0x400000ULL
#define DF_MAP_HI         0x2fb7000ULL
#define DF_IMAGE_SPAN     (DF_MAP_HI - DF_MAP_LO)
#define DF_EXEC_LO        0x422000ULL
#define DF_EXEC_HI        0x20bf4b5ULL
#define DF_TEXT_LO        0x426c20ULL
#define DF_TEXT_HI        0x20bf4a6ULL
#define DF_PLT_LO         0x422020ULL
#define DF_PLT_HI         0x426c20ULL
#define DF_ENTRY          0x580020ULL

#define GSRC_IMAGE_BASE   0x2000000000ULL      /* libg_src_lib.so rebased at 128 GiB */
#define GSRC_IMAGE_SPAN   0x500000ULL
#define GSRC_EXEC_LO      0x32000ULL
#define GSRC_EXEC_HI      0x1377d9ULL
#define GSRC_TEXT_LO      0x389b0ULL
#define GSRC_TEXT_HI      0x1377ccULL
#define GSRC_PLT_LO       0x32020ULL
#define GSRC_PLT_HI       0x389b0ULL

#define DF_IN_DF_IMG(a)   ((uint64_t)(a) >= DF_MAP_LO && (uint64_t)(a) < DF_MAP_HI)
#define DF_IN_GSRC_IMG(a) ((uint64_t)(a) >= GSRC_IMAGE_BASE && (uint64_t)(a) < GSRC_IMAGE_BASE + GSRC_IMAGE_SPAN)
#define DF_IN_TEXT(a)     (((uint64_t)(a) >= DF_TEXT_LO && (uint64_t)(a) < DF_TEXT_HI) || \
                           ((uint64_t)(a) >= GSRC_IMAGE_BASE + GSRC_TEXT_LO && (uint64_t)(a) < GSRC_IMAGE_BASE + GSRC_TEXT_HI))
#define DF_IN_PLT(a)      (((uint64_t)(a) >= DF_PLT_LO && (uint64_t)(a) < DF_PLT_HI) || \
                           ((uint64_t)(a) >= GSRC_IMAGE_BASE + GSRC_PLT_LO && (uint64_t)(a) < GSRC_IMAGE_BASE + GSRC_PLT_HI))
#define DF_IN_EXEC(a)     (((uint64_t)(a) >= DF_EXEC_LO && (uint64_t)(a) < DF_EXEC_HI) || \
                           ((uint64_t)(a) >= GSRC_IMAGE_BASE + GSRC_EXEC_LO && (uint64_t)(a) < GSRC_IMAGE_BASE + GSRC_EXEC_HI))

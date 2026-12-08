/* cd_rt.h - compatibility view for runtime files copied from projects/chocolate-doom/src (debug.c, interp.c, x86va.c,
 * gil.c). DF has four images with absolute runtime addresses, so the Doom "B + v" helpers become identity/lookups:
 *   CD_B = 0 (logs print absolute VMAs), CD_IN_IMAGE = inside any image, CD_IN_TEXT = inside any executable segment. */
#pragma once
#include "df_rt.h"
#define CD_B            0ULL
#define CD_VA(v)        ((uint64_t)(v))
#define CD_IN_IMAGE(a)  (df_image_of((uint64_t)(a)) >= 0)
#define CD_IN_TEXT(a)   (df_in_text((uint64_t)(a)))

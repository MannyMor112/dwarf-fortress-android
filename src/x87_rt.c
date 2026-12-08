/* x87_rt.c - x87 register stack as IEEE doubles (scripts/fix_f80_double.py; deliberate precision deviation). */
#include "df_rt.h"
static __thread double df_st[8];
double __df_fpr_load(uint8_t i) { return df_st[i & 7]; }
void __df_fpr_store(uint8_t i, double v) { df_st[i & 7] = v; }

/* x86va.h - bug class R15: an x86-64 va_list (or x86 variadic register state) handed to a native v*printf/v*scanf.
 *
 * x86-64 SysV va_list = pointer to { u32 gp_offset; u32 fp_offset; void *overflow_arg_area; void *reg_save_area; }
 * (24 bytes; reg_save_area = rdi,rsi,rdx,rcx,r8,r9 at 0..47, xmm0..7 at 48 + 16*i; gp_offset < 48 / fp_offset < 176
 * select the register area, else the 8-byte-slot overflow area). AAPCS64 va_list = 32-byte
 * { void *__stack; void *__gr_top; void *__vr_top; int __gr_offs; int __vr_offs; } - an ABI type, identical on glibc
 * and bionic. Translation: classify the arguments from the format string (INT vs DOUBLE), fetch them from the x86
 * va_list in order, store them as 8-byte stack slots, and build an AAPCS64 va_list with __gr_offs = __vr_offs = 0
 * (register save areas exhausted), so every va_arg reads the next slot from __stack. No libc internals involved.
 */
#pragma once
#include <stdarg.h>
#include <stdint.h>

struct x86_va_list { uint32_t gp_offset, fp_offset; uint64_t overflow_arg_area, reg_save_area; };
_Static_assert(sizeof(struct x86_va_list) == 24, "x86-64 va_list is 24 bytes");

enum { CD_ARG_INT = 1, CD_ARG_DBL = 2 };
#define CD_VA_MAX 128

/* Return the number of arguments the format consumes (classes in cls[0..n)), or -1 (message in *err) for
   formats the translation cannot express (long double, unknown conversion, more than CD_VA_MAX args). */
int cd_printf_classes(const char *fmt, uint8_t *cls, int max, const char **err);
int cd_scanf_classes(const char *fmt, uint8_t *cls, int max, const char **err);
/* Fetch n arguments from an x86 va_list (advancing it like va_arg would) into 8-byte slots. */
void cd_x86va_fetch(struct x86_va_list *ap, const uint8_t *cls, int n, uint64_t *slots);
/* Build a native AAPCS64 va_list whose arguments are slots[0..]. slots must outlive every use of *out. */
void cd_native_va(va_list *out, uint64_t *slots);
/* x86 va_list view of the current register state of a variadic call with nfixed_gp named integer args.
   rsa must have room for 176 bytes; overflow area = estack rsp + 8 (just above the return slot). */
void cd_x86va_from_regs(struct x86_va_list *ap, uint64_t *rsa, int nfixed_gp);

/* translated entry points (also used by the tests) */
int cd_x86_vsnprintf(char *s, size_t n, const char *fmt, struct x86_va_list *ap);
int cd_x86_vfprintf(void *fp, const char *fmt, struct x86_va_list *ap);
int cd_x86_vsscanf(const char *str, const char *fmt, struct x86_va_list *ap);
int cd_x86_vfscanf(void *fp, const char *fmt, struct x86_va_list *ap);

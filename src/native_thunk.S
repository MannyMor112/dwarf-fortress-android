/* native_thunk.S - the single x86 SysV -> AAPCS64 marshaling body (ported from repo src/native_thunk.S and the body
 * of every adapter in repo src/plt_adapters.S; now shared by all generated adapters).
 *
 *   (x14/x15, not x16/x17, carry the target: a linker veneer on the `b` may clobber IP0/IP1)
 *   in : x14 = native target, w15 = import index (only used if x14 == 0 -> __cd_import_missing reports the name)
 *   args: rdi,rsi,rdx,rcx,r8,r9 -> x0..x5 ; xmm0..7 (low 64) -> d0..d7 (s0..s7 = low 32 bits for float args)
 *         x86 stack args (estack): [rsp+8] -> x6, [rsp+16] -> x7, [rsp+24+8k] -> [sp+8k], k = 0..15
 *         (positional: exact for all-integer stack args and <= 8 FP args, which covers every import here;
 *          AAPCS64-Linux passes variadic args like named ones, so non-format variadics such as open/ioctl work too)
 *   out : x0 -> rax, x1 -> rdx (16-byte INTEGER struct returns), d0 -> xmm0 low 64; returns x0
 *   lock: arguments are read, then cd_gil_leave(); native call; cd_gil_enter(); results written (gil.c, R13).
 *   estack: pops the caller's return slot (rsp += 8) exactly once (R2). Correct for both `call stub` (slot = the
 *         pushed return address) and a tail `jmp stub` (slot = the tail-calling function's own return address,
 *         which the x86 import would have consumed with its `ret`): in both cases the lifted caller must not
 *         pop again afterwards.
 *   Not handled (none of the 214 imports needs it): sret (> 16-byte struct return: x86 rdi vs AAPCS x8),
 *   by-value structs > 16 bytes, long double.
 */
	.section cd_x86entry,"ax",%progbits

.macro LDG reg, sym
	adrp	x9, \sym
	ldr	\reg, [x9, :lo12:\sym]
.endm
.macro STG reg, sym
	adrp	x9, \sym
	str	\reg, [x9, :lo12:\sym]
.endm

	.globl	__cd_x86_call_native
	.hidden	__cd_x86_call_native
	.type	__cd_x86_call_native, %function
	.p2align 4
__cd_x86_call_native:
	cbz	x14, .Lmissing
	/* frame: [x29,x30][x19,x20] then 128 B register save area at sp+128, 128 B outgoing stack args at sp */
	stp	x29, x30, [sp, #-32]!
	mov	x29, sp
	stp	x19, x20, [sp, #16]
	sub	sp, sp, #256
	mov	x19, x14
	mov	w20, w15                 /* DF: import index kept for the optional call trace (RECOMP_CALLTRACE) */
	/* 1. read every argument while holding the lifted-code lock (gil.c) */
	LDG	x0, rdi
	LDG	x1, rsi
	LDG	x2, rdx
	LDG	x3, rcx
	LDG	x4, r8
	LDG	x5, r9
	LDG	x16, rsp
	ldr	x6, [x16, #8]
	ldr	x7, [x16, #16]
	stp	x0, x1, [sp, #128]
	stp	x2, x3, [sp, #144]
	stp	x4, x5, [sp, #160]
	stp	x6, x7, [sp, #176]
	LDG	d0, xmm0
	LDG	d1, xmm1
	LDG	d2, xmm2
	LDG	d3, xmm3
	LDG	d4, xmm4
	LDG	d5, xmm5
	LDG	d6, xmm6
	LDG	d7, xmm7
	stp	d0, d1, [sp, #192]
	stp	d2, d3, [sp, #208]
	stp	d4, d5, [sp, #224]
	stp	d6, d7, [sp, #240]
	.irp k, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
	ldr	x10, [x16, #(24 + 8 * \k)]
	str	x10, [sp, #(8 * \k)]
	.endr
	/* 1b. leaf imports keep the lock (imports.c keeplock_names): call directly, no leave/enter, no trace */
	tbnz	w20, #31, 4f
	adrp	x9, __cd_import_keeplock
	add	x9, x9, :lo12:__cd_import_keeplock
	ldrb	w9, [x9, w20, uxtw]
	cbz	w9, 4f
	ldp	x0, x1, [sp, #128]
	ldp	x2, x3, [sp, #144]
	ldp	x4, x5, [sp, #160]
	ldp	x6, x7, [sp, #176]
	ldp	d0, d1, [sp, #192]
	ldp	d2, d3, [sp, #208]
	ldp	d4, d5, [sp, #224]
	ldp	d6, d7, [sp, #240]
	blr	x19
	stp	x0, x1, [sp, #128]
	str	d0, [sp, #192]
	b	5f
4:
	/* 2. release the lock (saves rsp + callee-saved x86 regs of this thread), call native, re-take it */
	bl	cd_gil_leave
	ldp	x0, x1, [sp, #128]
	ldp	x2, x3, [sp, #144]
	ldp	x4, x5, [sp, #160]
	ldp	x6, x7, [sp, #176]
	ldp	d0, d1, [sp, #192]
	ldp	d2, d3, [sp, #208]
	ldp	d4, d5, [sp, #224]
	ldp	d6, d7, [sp, #240]
	adrp	x9, cd_calltrace_on
	ldr	w9, [x9, :lo12:cd_calltrace_on]
	cbz	w9, 1f
	mov	w0, w20
	add	x1, sp, #128             /* saved x0..x7 */
	bl	cd_calltrace_enter
	ldp	x0, x1, [sp, #128]
	ldp	x2, x3, [sp, #144]
	ldp	x4, x5, [sp, #160]
	ldp	x6, x7, [sp, #176]
	ldp	d0, d1, [sp, #192]
	ldp	d2, d3, [sp, #208]
	ldp	d4, d5, [sp, #224]
	ldp	d6, d7, [sp, #240]
	blr	x19
	stp	x0, x1, [sp, #128]
	str	d0, [sp, #192]
	mov	w0, w20
	ldr	x1, [sp, #128]
	bl	cd_calltrace_leave
	b	2f
1:	blr	x19
	stp	x0, x1, [sp, #128]
2:
	str	d0, [sp, #192]
	bl	cd_gil_enter
5:
	/* 3. results + pop the caller's return slot, under the lock again */
	ldp	x0, x1, [sp, #128]
	ldr	d0, [sp, #192]
	adrp	x9, rsp
	ldr	x10, [x9, :lo12:rsp]
	add	x10, x10, #8
	str	x10, [x9, :lo12:rsp]
	STG	x0, rax
	STG	x1, rdx
	STG	d0, xmm0
	add	sp, sp, #256
	ldp	x19, x20, [sp, #16]
	ldp	x29, x30, [sp], #32
	ret
.Lmissing:
	mov	w0, w15
	b	__cd_import_missing
	.size	__cd_x86_call_native, .-__cd_x86_call_native

/* x86_native_thunk: lifted code reached a native (library) code pointer through an indirect call/jmp; the resolver
   stored the target in g_native_tgt (R9). Same marshaling as an import. */
	.globl	x86_native_thunk
	.hidden	x86_native_thunk
	.type	x86_native_thunk, %function
	.p2align 4
x86_native_thunk:
	adrp	x14, g_native_tgt
	ldr	x14, [x14, :lo12:g_native_tgt]
	mov	w15, #-1
	b	__cd_x86_call_native
	.size	x86_native_thunk, .-x86_native_thunk

	.section .note.GNU-stack,"",%progbits

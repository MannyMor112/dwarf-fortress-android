; cpuid.ll - canned CPUID for lifted code (decoder helper __asm_cpuid* -> @df_cpuid via scripts/canon_asm.py).
; Baseline x86-64 only (SSE, SSE2): feature checks in libgcc_s/libstdc++/DF then take the plain paths that the
; intrinsics layer implements. Returns {eax, ebx, ecx, edx} as a first-class aggregate (same lowering as the callers).
define hidden { i32, i32, i32, i32 } @df_cpuid(i32 %leaf) {
entry:
  switch i32 %leaf, label %zero [ i32 0, label %l0
                                  i32 1, label %l1 ]
l0:                                     ; max leaf 1, "GenuineIntel" (ebx, edx, ecx)
  ret { i32, i32, i32, i32 } { i32 1, i32 1970169159, i32 1818588270, i32 1231384169 }
l1:                                     ; family 6 model 0x2a stepping 7; edx: FPU|TSC|CMOV|MMX|FXSR|SSE|SSE2; ecx: 0
  ret { i32, i32, i32, i32 } { i32 132775, i32 0, i32 0, i32 125861905 }
zero:
  ret { i32, i32, i32, i32 } zeroinitializer
}

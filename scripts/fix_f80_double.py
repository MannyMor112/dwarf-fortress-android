#!/usr/bin/env python3
"""fix_f80_double (DF, NEW; replaces OpenTTD fix_f80.py + fix_f80_i80.py for this project): aarch64 cannot select
x86_fp80 (chunk 9: `Cannot select fp_to_sint f80` in function_1aa01f0). DF has 18 x87 instructions; libstdc++ uses
long double in a few formatting/parsing paths. Deliberate deviation (PROJECT_STATE): x87 80-bit values are carried as
IEEE double (52-bit mantissa instead of 64).
  - every `x86_fp80` type -> `double`; 0xK<20 hex> constants -> the nearest double (hex form 0x<16 hex>)
  - `fpext double %x to x86_fp80` / `fptrunc x86_fp80 %x to double` (now double->double) -> `fadd double %x, 0.0`
    (named-value semantics kept: same SSA name, one instruction)
  - x87 register stack accessors `@__frontend_reg_load.fpr(i3)` / `@__frontend_reg_store.fpr(i3, x86_fp80)` ->
    `@__df_fpr_load(i3)` / `@__df_fpr_store(i3, double)` (src/x87_rt.c: double st[8])
  - x86_fp80 globals (@st0..7 if referenced) become double globals (defined in the runtime as double too)
Function-scoped text rewrite, PASS marker, verify-then-write. Usage: fix_f80_double.py IN.ll OUT.ll
"""
import collections, os, re, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lift_common import *

KCONST = re.compile(r"0xK([0-9A-Fa-f]{20})")

def f80_to_double_hex(h):
    v = int(h, 16)
    sign = (v >> 79) & 1; exp = (v >> 64) & 0x7FFF; mant = v & ((1 << 64) - 1)
    if exp == 0 and mant == 0: d = 0.0
    elif exp == 0x7FFF: d = float("nan") if (mant << 1) & ((1 << 64) - 1) else float("inf")
    else: d = (mant / (1 << 63)) * 2.0 ** (exp - 16383)
    if sign: d = -d
    return "0x%016X" % struct.unpack("<Q", struct.pack("<d", d))[0]

SAME = re.compile(r"^(\s*)(%[\w.]+) = (fpext double|fptrunc x86_fp80) (\S+) to (x86_fp80|double)\s*$")

def run(lines):
    st = collections.Counter()
    out = []
    for l in lines:
        if "x86_fp80" not in l and "0xK" not in l and ".fpr" not in l:
            out.append(l); continue
        m = SAME.match(l)
        if m and ((m.group(3) == "fpext double" and m.group(5) == "x86_fp80") or
                  (m.group(3) == "fptrunc x86_fp80" and m.group(5) == "double")):
            out.append(f"{m.group(1)}{m.group(2)} = fadd double {m.group(4)}, 0.0\n"); st["noop_casts"] += 1; continue
        l2 = KCONST.sub(lambda mm: (st.update(["consts"]) or f80_to_double_hex(mm.group(1))), l)
        n = l2.count("x86_fp80"); st["types"] += n
        l2 = l2.replace("x86_fp80", "double")
        if "@__frontend_reg_load.fpr" in l2 or "@__frontend_reg_store.fpr" in l2:
            st["fpr_access"] += 1
            l2 = l2.replace("@__frontend_reg_load.fpr", "@__df_fpr_load").replace("@__frontend_reg_store.fpr", "@__df_fpr_store")
        out.append(l2)
    return out, dict(st)

if __name__ == "__main__":
    run_pass("f80double", run, sys.argv)

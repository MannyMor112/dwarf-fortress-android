#!/usr/bin/env python3
"""fix_repstr (NEW class, proposed L24): `rep movs{b,w,d,q}` lifted with a wrong final rsi.

No repo counterpart. Found by the INTRINSICS job (differential tests) and confirmed here: the decoder emits, after
`call void @__asm_rep_movs*_memcpy(dst, src, rcx)`,
    %d = select df, -N, N ; %m = mul %d, %rcx ; %e = add %rdi_old, %m ; store %e -> @rdi ; store %e -> @rsi ; rcx = 0
i.e. rsi receives the final RDI. Correct: rsi = rsi_old + m. (rdi and rcx are correct; `rep stos` writes only rdi
and rcx, both correct.) A wrong rsi only matters when code reads [rsi] after the copy, e.g. 0x26e4d:
`rep movsq; mov eax,[rsi]; mov [rdi],eax` (548-byte struct copy, last dword read from the destination instead).
Fix: insert `%rsx<site> = add i64 <rsi_old>, %m` and store it to @rsi (named value; no SSA slot moves).
The detector also checks rdi/rcx of every rep movs/stos site and fails on any other shape.
Function-scoped (marker groups), PASS marker, verify-then-write, --detect.
Usage: fix_repstr.py IN.ll OUT.ll | fix_repstr.py --detect IN.ll
"""
import collections, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lift_common import *

def run(lines):
    ins = insn_map()
    st = collections.Counter()
    out = list(lines)
    i, n = 0, len(out)
    while i < n:
        m = MARKER.match(out[i])
        if not m:
            i += 1; continue
        a = int(m.group(1), 16)
        mn = ins.get(a, (0, "", ""))[1]
        if not mn.startswith("rep "):
            i += 1; continue
        e = i + 1
        while e < n and not MARKER.match(out[e]) and not ANYLABEL.match(out[e]) and out[e].rstrip("\n") != "}":
            e += 1
        g = "".join(out[i:e])
        cm = re.search(r"call void @__asm_rep_(movs|stos)\w*\((i8\* %[\w.]+), (?:i8\* (%[\w.]+)|i(?:8|16|32|64) %[\w.]+), i64 (%[\w.]+)\)", g)
        rdi = re.search(r"(%[\w.]+) = load i64, i64\* @rdi", g)
        mul = re.search(r"(%[\w.]+) = mul i64 %[\w.]+, " + re.escape(cm.group(4)) if cm else r"$^", g)
        add = re.search(r"(%[\w.]+) = add i64 " + re.escape(rdi.group(1)) + ", " + re.escape(mul.group(1)) if rdi and mul else r"$^", g)
        ok_rdi = add and re.search(r"store i64 " + re.escape(add.group(1)) + r", i64\* @rdi", g)
        ok_rcx = "store i64 0, i64* @rcx" in g
        if not (cm and ok_rdi and ok_rcx):
            print(f"ERROR: unexpected rep-string IR at {a:x}: {g[:400]}"); sys.exit(3)
        st[f"rep_{cm.group(1)}_sites_rdi_rcx_ok"] += 1
        if cm.group(1) == "movs":
            rsi = re.search(r"(%[\w.]+) = load i64, i64\* @rsi", g)
            for k in range(i, e):
                if out[k].rstrip() == f"  store i64 {add.group(1)}, i64* @rsi":
                    v = f"%rsx{a:x}"
                    out[k] = f"  {v} = add i64 {rsi.group(1)}, {mul.group(1)}\n  store i64 {v}, i64* @rsi\n"
                    st["L24_rep_movs_rsi_fixed"] += 1
                    st[f"L24:{a - B:x}"] += 1
                    break
            else:
                if not re.search(r"%rsx[0-9a-f]+ = add", g):
                    print(f"ERROR: rep movs at {a:x} without the rsi store"); sys.exit(3)
        i = e
    return out, dict(st)

if __name__ == "__main__":
    if sys.argv[1] == "--detect":
        _, s = run(read_lines(sys.argv[2])); print("detect:", s)
    else:
        run_pass("repstr", run, sys.argv)

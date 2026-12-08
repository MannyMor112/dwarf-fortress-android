#!/usr/bin/env python3
"""Pass D + D2 for chocolate-doom (L7: void SIMD store intrinsics receive the loaded destination CONTENT, not the
address). One pass over one module.

Copied from repo scripts/pass_d.py (prefixed `__asm_store_*`) and scripts/pass_d2.py (unprefixed, e.g.
`__asm_movups`, `__asm_movq`). Changes:
  - one module IN -> OUT, PASS marker, verify-then-write; counts reported per form (d = prefixed, d2 = unprefixed)
  - the dead `load` that produced the first argument is KEPT (the repo deleted it when single-use, which shifts
    unnamed-SSA slot numbering in this decoder IR: skill 02 section 4 / T4). It reads the destination, which the
    store writes next, so it cannot fault where the original would not.
  - a store-class call whose first argument is not a load is a hard error (repo: silently skipped)
Usage: pass_d.py IN.ll OUT.ll
"""
import collections, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lift_common import *

FULL = {'movups', 'movntps', 'movaps', 'movntdq', 'movdqa', 'movdqu', 'movupd', 'movapd'}
LOW8 = {'movq', 'movlps', 'movlpd', 'movsd'}
HIGH8 = {'movhps', 'movhpd'}
LOW4 = {'movd', 'movss'}

callre = re.compile(r'^(\s*)call void @(__asm_(?:store_)?[^(]+)\((.*)\)\s*$')
loadre = re.compile(r'^\s*(%\S+) = (?:tail )?load (volatile )?(i\d+), (i\d+)( addrspace\(\d+\))?\* (.+?)(?:, align \d+)?\s*$')

def base(name):
    n = name[len('__asm_'):]
    pre = n.startswith('store_')
    if pre:
        n = n[len('store_'):]
    n = re.sub(r'__v\d+$', '', n); n = re.sub(r'\.\d+$', '', n)
    return n, pre

def run(lines):
    stats = collections.Counter()
    N = [0]
    def fresh():
        N[0] += 1; return f"%pd{N[0]}"
    out = []
    prev = 0
    for name, fi, fj in split_functions(lines):
        out.extend(lines[prev:fi])
        body = lines[fi:fj + 1]
        prod = {}
        for k, l in enumerate(body):
            d = re.match(r'\s+(%\S+) = ', l)
            if d:
                prod[d.group(1)] = k
        for k, l in enumerate(body):
            c = callre.match(l)
            if not c:
                continue
            ind, nm, args = c.groups()
            b, pre = base(nm)
            if b not in FULL | LOW8 | HIGH8 | LOW4:
                stats[f"not_store_class:{b}"] += 1
                continue
            av = [tuple(x.strip().split(' ', 1)) for x in args.split(',')]
            if len(av) != 2:
                print("ERROR arity", l); sys.exit(3)
            a0 = av[0][1]
            pi = prod.get(a0)
            lm = loadre.match(body[pi]) if pi is not None else None
            if not lm:
                print("ERROR: first arg not a load:", name, l.strip()); sys.exit(3)
            ptr = lm.group(6)
            asp = lm.group(5) or ""      # DF: fs/gs-segment (TLS) destinations keep their addrspace for pass_tls
            ty, val = av[1]
            dty = lm.group(3)
            if b in FULL:
                rep = [f"{ind}store {ty} {val}, {ty}{asp}* {ptr}, align 1"]
            elif b in LOW8:
                t = fresh(); rep = [f"{ind}{t} = trunc {ty} {val} to i64", f"{ind}store i64 {t}, i64{asp}* {ptr}, align 1"]
            elif b in HIGH8:
                t1, t2 = fresh(), fresh()
                rep = [f"{ind}{t1} = lshr {ty} {val}, 64", f"{ind}{t2} = trunc {ty} {t1} to i64",
                       f"{ind}store i64 {t2}, i64{asp}* {ptr}, align 1"]
            else:
                t = fresh(); rep = [f"{ind}{t} = trunc {ty} {val} to i32", f"{ind}store i32 {t}, i32{asp}* {ptr}, align 1"]
            want = ty if b in FULL else ("i64" if b in LOW8 | HIGH8 else "i32")
            if dty != want:
                print(f"ERROR: {nm} dest load type {dty} != {want}: {body[pi].strip()}"); sys.exit(3)
            body[k] = "".join(x + "\n" for x in rep)
            stats[("d_prefixed:" if pre else "d2_unprefixed:") + b] += 1
        out.extend(body)
        prev = fj + 1
    out.extend(lines[prev:])
    return out, dict(stats)

if __name__ == "__main__":
    run_pass("d", run, sys.argv)

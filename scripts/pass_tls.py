#!/usr/bin/env python3
"""pass_tls (L20, DF general form): fs-segment accesses (addrspace(257)) -> plain pointers into @__tls_arena.

DF change (2026-12-06) from chocolate-doom pass_tls.py (which only knew fs:0x28): the fs base is modelled as the
x86 thread pointer TP = &__tls_arena[0x8000] (CONVENTIONS.md 3, revised): fs:X is the ordinary address TP + X, so
  - TP[0] holds TP itself (x86 TCB self pointer: `mov rax, fs:0` then [rax - off] works as normal memory),
  - TP[0x28] = stack-protector canary, static TLS blocks (negative TPOFF) live below TP.
Forms rewritten (anything else with addrspace(257), and any gs = addrspace(256), is a hard error):
  1. constant operand  `T addrspace(257)* inttoptr (i64 C to T addrspace(257)*)` / `T addrspace(257)* null`
     -> gep @__tls_arena[0x8000 + C] + bitcast, used as `T*`        (0 <= 0x8000 + C < 65536 required)
  2. `%p = inttoptr i64 %v to T addrspace(257)*` -> %v + ptrtoint(&__tls_arena[0x8000]) then inttoptr to T*
  3. remaining `T addrspace(257)* %p` operands (from 2) -> `T* %p`
Named temporaries %tls.<k>.<n> (slot numbering untouched). Usage: pass_tls.py IN.ll OUT.ll
"""
import collections, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lift_common import *

TPOFF = 0x8000
TYPE = r'(?:i\d+|half|float|double|x86_fp80|fp128|<\d+ x (?:i\d+|float|double)>)'
CONST = re.compile(r'(' + TYPE + r') addrspace\(257\)\* (null|inttoptr \(i64 (-?\d+) to \1 addrspace\(257\)\*\))')
DYN = re.compile(r'^(\s*)(%[\w.$]+) = inttoptr i64 (\S+) to (\S+) addrspace\(257\)\*\s*$')
DECL = '@__tls_arena = external global [65536 x i8]\n'

def run(lines):
    out = []
    st = collections.Counter()
    n = 0
    for l in lines:
        if "addrspace(256)" in l:
            print("ERROR: gs access", l); sys.exit(3)
        if "addrspace(257)" not in l:
            out.append(l); continue
        ind = re.match(r'^(\s*)', l).group(1)
        m = DYN.match(l)
        if m:
            _, var, v, ty = m.groups()
            out += [f'{ind}%tls.g.{n} = getelementptr [65536 x i8], [65536 x i8]* @__tls_arena, i64 0, i64 {TPOFF}\n',
                    f'{ind}%tls.b.{n} = ptrtoint i8* %tls.g.{n} to i64\n',
                    f'{ind}%tls.a.{n} = add i64 {v}, %tls.b.{n}\n',
                    f'{ind}{var} = inttoptr i64 %tls.a.{n} to {ty}*\n']
            n += 1; st["dyn_ptrs"] += 1
            continue
        pre = []
        def sub(mm):
            nonlocal n
            ty = mm.group(1)
            c = 0 if mm.group(2) == "null" else int(mm.group(3))
            off = TPOFF + c
            if not 0 <= off < 65536:
                print("ERROR: fs offset out of arena", c, l); sys.exit(3)
            pre.append(f'{ind}%tls.p.{n} = getelementptr [65536 x i8], [65536 x i8]* @__tls_arena, i64 0, i64 {off}\n')
            pre.append(f'{ind}%tls.q.{n} = bitcast i8* %tls.p.{n} to {ty}*\n')
            r = f'{ty}* %tls.q.{n}'
            n += 1
            st["const_fs0" if c == 0 else ("const_canary" if c == 0x28 else "const_other")] += 1
            return r
        l2 = CONST.sub(sub, l)
        if "addrspace(257)" in l2:
            l3 = l2.replace(" addrspace(257)*", "*")
            if not re.match(r'^\s*(%[\w.$]+ = load |store )', l2):
                print("ERROR: unhandled fs form", l.strip()); sys.exit(3)
            l2 = l3; st["dyn_uses"] += 1
        out += pre + [l2]
    if n and DECL not in out:
        for i, l in enumerate(out):
            if l.startswith('define '):
                out.insert(i, DECL); break
    return out, dict(st)

if __name__ == "__main__":
    run_pass("tls", run, sys.argv)

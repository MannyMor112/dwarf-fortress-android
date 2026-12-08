#!/usr/bin/env python3
"""fix_movsx32 (L17 + L17b) for chocolate-doom: a write to a 32-bit GPR must zero the upper 32 bits.

Copied from repo scripts/fix_movsx32.py (OpenTTD). Changes:
  - instruction selection from analysis/insn-map.tsv (capstone Intel: `movsx eax, byte ptr [...]`, destination
    operand is a 32-bit register) instead of an objdump AT&T `movs[bw]l` file
  - NEW L17b: i32-returning SSE intrinsics written to a 32-bit GPR (`movd r32, xmm`, `pextrw r32`, `cvttss2si r32`,
    `cvttsd2si r32`) are lifted as `sext i32 -> i64` too (the skill listed `movd xmm->r32` as an unconfirmed suspicion;
    confirmed here: 62 sites). Same fix.
  - NEW L17c: a sign-extended 8/16-bit value merged into a sub-register (`movsx cx, byte ptr [..]`, `in al, dx`)
    is ORed into (old & -256/-65536) as a 64-bit sext; the merged value is masked to 8/16 bits first
  - fix: insert `%m32_<v> = and i64 %v, 4294967295` and store that (no SSA slot is touched); function-scoped
    (the pending sext value is reset at every marker); PASS marker, verify-then-write; --detect mode
Usage: fix_movsx32.py IN.ll OUT.ll | fix_movsx32.py --detect IN.ll
"""
import collections, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lift_common import *

R32 = {'eax': 'rax', 'ebx': 'rbx', 'ecx': 'rcx', 'edx': 'rdx', 'esi': 'rsi', 'edi': 'rdi', 'ebp': 'rbp', 'esp': 'rsp'}
R32.update({f'r{i}d': f'r{i}' for i in range(8, 16)})
sx = re.compile(r'^(\s+)(%[\w.]+) = sext i(8|16|32) (%[\w.]+) to i64\s*$')
st = re.compile(r'^(\s+)store i64 (%[\w.]+), i64\* @(\w+)\s*$')

def run(lines):
    ins = insn_map()
    stats = collections.Counter()
    out = []
    cur = None
    pend = None
    for l in lines:
        m = MARKER.match(l)
        if m:
            cur = int(m.group(1), 16); pend = None
        elif DEFINE.match(l):
            cur = None; pend = None
        if cur is not None:
            n, mn, op = ins.get(cur, (0, '', ''))
            dst = op.split(',')[0].strip()
            if dst in R32:
                m = sx.match(l)
                if m:
                    pend = (m.group(2), m.group(3))
                m = st.match(l)
                if m and pend and m.group(2) == pend[0] and m.group(3) == R32[dst]:
                    v = pend[0]
                    out.append(f"{m.group(1)}%m32_{v[1:]} = and i64 {v}, 4294967295\n")
                    l = f"{m.group(1)}store i64 %m32_{v[1:]}, i64* @{m.group(3)}\n"
                    cls = "L17_movsx_r32" if mn == "movsx" else "L17b_intrinsic_i32_r32"
                    stats[cls] += 1
                    stats[f"{cls}:{mn}"] += 1
                    pend = None
        out.append(l)
    # L17c: sign-extended value merged into an 8/16-bit sub-register (`movsx cx, byte`, `in al, dx`): the merge
    # is (old & -2^k) | sext64(x), so a negative x also overwrites bits k..63. Mask the merged value to k bits.
    res = []
    defs = {}
    for l in out:
        if MARKER.match(l) or DEFINE.match(l):
            defs = {}
        m = re.match(r'^\s+(%[\w.]+) = (.*)$', l)
        if m:
            defs[m.group(1)] = m.group(2)
        m = re.match(r'^(\s+)(%[\w.]+) = or i64 (%[\w.]+), (%[\w.]+)\s*$', l)
        if m:
            a_, b_ = m.group(3), m.group(4)
            mk = re.match(r'and i64 %[\w.]+, (-256|-65536)$', defs.get(a_, ''))
            if mk and re.match(r'sext i(8|16) ', defs.get(b_, '')):
                w = 255 if mk.group(1) == '-256' else 65535
                res.append(f"{m.group(1)}%pw_{b_[1:]} = and i64 {b_}, {w}\n")
                l = f"{m.group(1)}{m.group(2)} = or i64 {a_}, %pw_{b_[1:]}\n"
                stats["L17c_sext_into_subregister"] += 1
                stats[f"L17c:{'r8' if w == 255 else 'r16'}"] += 1
        res.append(l)
    return res, dict(stats)

if __name__ == "__main__":
    if sys.argv[1] == "--detect":
        _, s = run(read_lines(sys.argv[2])); print("detect:", s or "0 sites")
    else:
        run_pass("movsx32", run, sys.argv)

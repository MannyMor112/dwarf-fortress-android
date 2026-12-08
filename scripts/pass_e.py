#!/usr/bin/env python3
"""Pass E (L9) + E2/E3/E4 (L8) for chocolate-doom, one module.

Copied from repo scripts/pass_e.py, pass_e2_xmmwb.py, pass_e3_memst.py, pass_e4_movapsmem.py. Changes:
  - one module IN -> OUT, function-scoped (the repo E2/E3/E4 scanned whole files), PASS marker, verify-then-write
  - E: the dead `call i64 @__asm_movaps(i128 %a)` is replaced by `add i64 0, 0` (same SSA slot) instead of being
    deleted (the repo deleted numbered lines: T4 hazard); the `sext` stays (dead)
  - E2/E3/E4 run as DETECTORS first; each applies its repo rewrite only if its count is non-zero
  - E4 store regex restricted to MEMORY destinations: the repo regex also matched `store i128 %R, i128* @xmmN`
    write-backs of ordinary SSE ops (pxor, punpckldq, ...) and would have replaced the op's result with its input
    register value at 539 sites in this binary (silent wrong SIMD results). Tooling defect, reported in LIFT_NOTES.
Usage: pass_e.py IN.ll OUT.ll
"""
import collections, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lift_common import *

pat_call = re.compile(r'^(\s*)(%\S+) = call i64 @__asm_movaps(?:__v\d+|\.\d+)?\(i128 (%\S+)\)\s*$')
pat_cv = re.compile(r'^\s*(%\S+) = sext i64 (%\S+) to i128\s*$')
pat_st = re.compile(r'^(\s*)store i128 (%\S+), (i128\* .*)$')
e2_call = re.compile(r'^(\s*)%(\S+) = call i128 @__asm_[\w.]+\(')
e2_st = re.compile(r'^(\s*)store i128 %(\S+), (i128\* @xmm\d+)\s*$')
e3_itp = re.compile(r'^\s*%(\S+) = inttoptr i64 %\S+ to i128\*')
e3_xld = re.compile(r'^\s*%(\S+) = load i128, i128\* @xmm\d+')
e3_st = re.compile(r'^(\s*)store i128 %(\S+), (i128\* %\S+, align \d+)\s*$')
e4_call = re.compile(r'^\s*%(\S+) = call i64 @__asm_mov[au]ps\w*\(i128 %(\S+)\)')
e4_st = re.compile(r'^(\s*)store i128 %(\S+), (i128\* (?!@xmm).*)$')   # memory destinations only (see header)

def fn_e(body, st):
    uses = collections.Counter(v for l in body for v in re.findall(r'%[\w.]+', l))
    calls, cvs = {}, {}
    for k, l in enumerate(body):
        m = pat_call.match(l)
        if m: calls[m.group(2)] = (k, m.group(3))
        m = pat_cv.match(l)
        if m: cvs[m.group(1)] = (k, m.group(2))
    for k, l in enumerate(body):
        m = pat_st.match(l)
        if not m: continue
        cv = cvs.get(m.group(2))
        if not cv: continue
        ca = calls.get(cv[1])
        if not ca: continue
        body[k] = f"{m.group(1)}store i128 {ca[1]}, {m.group(3)}\n"
        st["E_movaps_store_full128"] += 1
        if uses[cv[1]] == 2 and uses[m.group(2)] == 2:      # def + single use each
            body[ca[0]] = f"  {cv[1]} = add i64 0, 0\n"
            st["E_dead_movaps_calls_neutralized"] += 1

def fn_e2(body, st, apply):
    for i in range(len(body) - 1):
        m = e2_call.match(body[i])
        if not m: continue
        s = e2_st.match(body[i + 1])
        if s and s.group(2) != m.group(2):
            st["E2_stale_xmm_writeback"] += 1
            if apply:
                body[i + 1] = '%sstore i128 %%%s, %s\n' % (s.group(1), m.group(2), s.group(3))

def fn_e3(body, st, apply):
    ptrs, last = set(), None
    for i, l in enumerate(body):
        m = e3_itp.match(l)
        if m: ptrs.add(m.group(1)); continue
        x = e3_xld.match(l)
        if x: last = x.group(1); continue
        s = e3_st.match(l)
        if s and s.group(2) in ptrs and last:
            st["E3_pointer_stored_as_value"] += 1
            if apply:
                body[i] = '%sstore i128 %%%s, %s\n' % (s.group(1), last, s.group(3))

def fn_e4(body, st, apply):
    val = None
    for i, l in enumerate(body):
        if MARKER.match(l):
            val = None; continue
        m = e4_call.match(l)
        if m: val = m.group(2); continue
        x = e3_xld.match(l)
        if x:
            if val is None: val = x.group(1)
            continue
        s = e4_st.match(l)
        if s and val and s.group(2) != val:
            st["E4_movaps_mem_stale"] += 1
            if apply:
                body[i] = '%sstore i128 %%%s, %s\n' % (s.group(1), val, s.group(3))
            val = None

def run(lines):
    st = collections.Counter()
    defs = split_functions(lines)
    bodies = {}
    for name, fi, fj in defs:
        b = lines[fi:fj + 1]
        fn_e(b, st)
        bodies[name] = b
    det = collections.Counter()
    for b in bodies.values():
        fn_e2(b, det, False); fn_e3(b, det, False); fn_e4(b, det, False)
    for cls, fn in (("E2_stale_xmm_writeback", fn_e2), ("E3_pointer_stored_as_value", fn_e3),
                    ("E4_movaps_mem_stale", fn_e4)):
        st[cls + "_detected"] = det[cls]
        if det[cls]:
            for b in bodies.values():
                fn(b, st, True)
    out = []
    prev = 0
    for name, fi, fj in defs:
        out.extend(lines[prev:fi]); out.extend(bodies[name]); prev = fj + 1
    out.extend(lines[prev:])
    return out, dict(st)

if __name__ == "__main__":
    run_pass("e", run, sys.argv)

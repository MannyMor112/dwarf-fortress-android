#!/usr/bin/env python3
"""fix_tailjmp_push (L3) + fix_jcc_tail (L4) for chocolate-doom.

Copied from repo scripts/fix_tailjmp_push.py and scripts/fix_jcc_tail.py (OpenTTD). Changes:
  - direct-jmp sites from analysis/insn-map.tsv (mnemonic normalized) instead of /tmp/text_dis.txt + /tmp json
  - works on line lists with "\n"; accepts named SSA values; PASS marker; verify-then-write; detector mode
  - L3 also covers tail jmps to PLT adapters (`@unknown_<stub>`, 110 sites here)
L3: tail `jmp f` lifted as  push RA; call f; [store rax]; rsp += 8; ret   ->   call f; [store rax]; ret rax
    (no push, no pop: f's ret pops OUR incoming return slot)
L4: jcc to another function lifted as  <label>: push RA; call T; br next  ->  <label>: call T; ret
Usage: fix_tailjmp_push.py IN.ll OUT.ll | fix_tailjmp_push.py --detect IN.ll
"""
import collections, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lift_common import *

P = [re.compile(x) for x in (r"^\s+%ia\d+ = load i64, i64\* @rsp", r"^\s+%ib\d+ = sub i64 %ia\d+, 8",
                             r"^\s+%ic\d+ = inttoptr", r"^\s+store i64 \d+, i64\* %ic\d+",
                             r"^\s+store i64 %ib\d+, i64\* @rsp")]
Q = [re.compile(x) for x in (r"^\s+%ir\d+ = load i64, i64\* @rsp", r"^\s+%is\d+ = add i64 %ir\d+, 8",
                             r"^\s+store i64 %is\d+, i64\* @rsp", r"^\s+%it\d+ = load i64, i64\* @rax",
                             r"^\s+ret i64 %it\d+")]
CALLL = re.compile(r"^\s+(%[\w.]+) = call i64 @[\w.]+\(\)\s*$")

def run(lines, apply=True):
    ins = insn_map()
    jmps = {a for a, (n, mn, op) in ins.items() if mn == "jmp" and op.startswith("0x")}
    out = []
    st = collections.Counter()
    i, n = 0, len(lines)
    while i < n:
        m = MARKER.match(lines[i])
        out.append(lines[i]); i += 1
        if not (m and int(m.group(1), 16) in jmps):
            continue
        if i < n and STOREPC.match(lines[i]):
            out.append(lines[i]); i += 1
        w = lines[i:i + 5]
        if not (len(w) == 5 and all(P[k].match(w[k]) for k in range(5))):
            continue
        k = i + 5
        if not CALLL.match(lines[k]):
            continue
        k += 1
        if re.match(r"^\s+store i64 %[\w.]+, i64\* @rax", lines[k]):
            k += 1
        t = lines[k:k + 5]
        if len(t) == 5 and all(Q[x].match(t[x]) for x in range(5)):
            st["L3_tailjmp_push_fixed"] += 1
            out.extend(lines[i + 5:k]); out.extend(t[3:5]); i = k + 5
    lines = out
    # L4
    out = []
    i, n = 0, len(lines)
    while i < n:
        if ANYLABEL.match(lines[i]) and i + 7 < n:
            w = lines[i + 1:i + 8]
            if all(P[k].match(w[k]) for k in range(5)) and CALLL.match(w[5]) and re.match(r"^\s+br label %", w[6]):
                r = CALLL.match(w[5]).group(1)
                out += [lines[i], w[5], f"  ret i64 {r}\n"]
                i += 8; st["L4_jcc_tail_fixed"] += 1
                continue
        out.append(lines[i]); i += 1
    return out, dict(st)

if __name__ == "__main__":
    if sys.argv[1] == "--detect":
        _, st = run(read_lines(sys.argv[2]))
        print("detect:", st or "0 sites")
    else:
        run_pass("tailjmp", run, sys.argv)

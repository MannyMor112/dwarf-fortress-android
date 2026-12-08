#!/usr/bin/env python3
"""pass_jtlabels (new; prepares class L12 for the separate PIC jump-table pass): make sure every jump-table target
(analysis/jump-tables.json, unique_targets) starts a basic block named `dec_label_pc_<B+target>` inside its
dispatching function. The decoder left 20 of the 320 targets mid-block (their predecessor falls through); the block
is split there (`br label %X` + `X:`), which does not change behavior. No dispatch edges are added: the 26 sites keep
the generic resolver tail written by pass_c.py (`; JT-SITE 0x...` tag).
Function-scoped, named labels only (no SSA slot moves), PASS marker, verify-then-write.
Usage: pass_jtlabels.py IN.ll OUT.ll      (also writes build/ir/jt-labels.tsv: site, target, function, label)
"""
import collections, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lift_common import *

def run(lines):
    jt = json.load(open(os.path.join(ANALYSIS, "jump-tables.json")))["tables"]
    want = collections.defaultdict(set)
    rows = []
    for t in jt:
        f = f"function_{B + int(t['function'], 16):x}"
        for x in t["unique_targets"]:
            want[f].add(B + int(x, 16))
            rows.append((B + int(t["site"], 16), B + int(x, 16), f))
    st = collections.Counter()
    out = []
    undecoded = []
    prev = 0
    for name, fi, fj in split_functions(lines):
        out.extend(lines[prev:fi])
        b = lines[fi:fj + 1]
        if name not in want:
            out.extend(b); prev = fj + 1; continue
        labs = {int(m.group(2), 16) for l in b for m in [DECLBL.match(l)] if m}
        marks = {int(m.group(1), 16): k for k, l in enumerate(b) for m in [MARKER.match(l)] if m}
        split = {}
        for t in want[name]:
            if t in labs:
                st["targets_already_labeled"] += 1
            elif t in marks:
                split[marks[t]] = f"dec_label_pc_{t:x}"
            else:
                # DF: selected-range decoding does not decode blocks reachable only through a jump table (no linear
                # sweep). pass_jt gives such a case an __x86_interp(target) block; listed in jt-undecoded.tsv.
                st["targets_not_decoded"] += 1
                undecoded.append((name, t))
        nb = []
        for k, l in enumerate(b):
            if k in split:
                q = len(nb) - 1
                while q > 0 and not nb[q].strip():
                    q -= 1
                if not TERM.match(nb[q]):
                    nb.append(f"  br label %{split[k]}\n")
                nb.append(f"{split[k]}:\n")
                st["blocks_split_at_targets"] += 1
            nb.append(l)
        out.extend(nb)
        prev = fj + 1
    out.extend(lines[prev:])
    with open(os.path.join(IRDIR, "jt-labels.tsv"), "w") as f:
        f.write("# site(B+v)\ttarget(B+v)\tfunction\tlabel\n")
        for s, t, fn in rows:
            f.write(f"0x{s:x}\t0x{t:x}\t{fn}\tdec_label_pc_{t:x}\n")
    with open(os.path.join(IRDIR, "jt-undecoded.tsv"), "w") as f:
        f.write("# function\ttarget(B+v) not decoded (interpreter case in pass_jt)\n")
        for fn, t in undecoded:
            f.write(f"{fn}\t0x{t:x}\n")
    return out, dict(st)

if __name__ == "__main__":
    run_pass("jtlabels", run, sys.argv)

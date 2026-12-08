#!/usr/bin/env python3
"""fix_shadow_labels (L15) for chocolate-doom.

Copied from repo scripts/find_shadow_labels.py (+ apply_shadow_fix.sh). Changes:
  - fix strategy: the ret-only placeholder block `dec_label_pc_X:` (Pass A pop+ret, all named values) is DELETED and
    the real block is split at X's marker so the real code owns the name `dec_label_pc_X` (repo: placeholder became a
    trampoline to a new `real_pc_X` label). Same semantics for existing branches, and later passes that address
    blocks by `dec_label_pc_<target>` (e.g. the PIC jump-table pass) find the real code.
  - here all placeholders are unreferenced ("No predecessors!"), so this is a latent-hazard fix, not a behavior change
  - function-scoped, PASS marker, verify-then-write, --detect mode
Usage: fix_shadow_labels.py IN.ll OUT.ll | fix_shadow_labels.py --detect IN.ll
"""
import collections, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lift_common import *

PR = [re.compile(x) for x in (r'^\s+%ir\d+ = load i64, i64\* @rsp', r'^\s+%is\d+ = add i64 %ir\d+, 8',
                              r'^\s+store i64 %is\d+, i64\* @rsp', r'^\s+%it\d+ = load i64, i64\* @rax',
                              r'^\s+ret i64 %it\d+')]

def run(lines):
    st = collections.Counter()
    out = []
    prev = 0
    for name, fi, fj in split_functions(lines):
        out.extend(lines[prev:fi])
        b = lines[fi:fj + 1]
        marks = {int(m.group(1), 16): k for k, l in enumerate(b) for m in [MARKER.match(l)] if m}
        kill, split = set(), {}
        for k, l in enumerate(b):
            m = DECLBL.match(l)
            if not m:
                continue
            j = k + 1
            while j < len(b) and not b[j].strip():
                j += 1
            x = int(m.group(2), 16)
            if j + 5 <= len(b) and all(PR[q].match(b[j + q]) for q in range(5)) and x in marks:
                kill.update(range(k, j + 5))
                split[marks[x]] = m.group(1)
                st["L15_placeholders_replaced"] += 1
        if not kill:
            out.extend(b); prev = fj + 1; continue
        nb = []
        for k, l in enumerate(b):
            if k in kill:
                continue
            if k in split:
                q = len(nb) - 1
                while q > 0 and not nb[q].strip():
                    q -= 1
                if not TERM.match(nb[q]):
                    nb.append(f"  br label %{split[k]}\n")
                nb.append(f"{split[k]}:\n")
            nb.append(l)
        out.extend(nb)
        prev = fj + 1
    out.extend(lines[prev:])
    return out, dict(st)

if __name__ == "__main__":
    if sys.argv[1] == "--detect":
        _, s = run(read_lines(sys.argv[2])); print("detect:", s or "0 sites")
    else:
        run_pass("shadow", run, sys.argv)

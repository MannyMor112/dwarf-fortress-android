#!/usr/bin/env python3
"""Pass F (L10) for chocolate-doom: route EVERY `inttoptr ... to i64 ()*` call target through __ij_resolve.
Must be the last pass that can emit indirect calls (skill hard rule 4).

Copied from repo scripts/pass_f.py (OpenTTD). Changes: IN -> OUT with PASS marker + verify-then-write; accepts
named SSA sources; a final check fails if any other `to i64 ()*` cast (constant-expression or non-i64 source)
remains outside the resolver form.
Usage: pass_f.py IN.ll OUT.ll
"""
import os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lift_common import *

ITP = re.compile(r'^(\s+)(%[\w.$]+) = inttoptr i64 (%[\w.$]+) to i64 \(\)\*\s*$')
DECL = 'declare i64* @__ij_resolve(i64)\n'

def run(lines):
    out = []
    n = 0
    for l in lines:
        m = ITP.match(l)
        if m:
            ind, name, src = m.groups()
            out.append(f'{ind}{name}.ijr = call i64* @__ij_resolve(i64 {src})\n')
            out.append(f'{ind}{name} = bitcast i64* {name}.ijr to i64 ()*\n')
            n += 1
        else:
            out.append(l)
    bad = [l for l in out if "to i64 ()*" in l and not re.search(r"= bitcast i64\* %[\w.$]+ to i64 \(\)\*", l)]
    if bad:
        print("ERROR: raw code-pointer casts left:", bad[:5]); sys.exit(3)
    if DECL not in out:
        out.append(DECL)
    return out, {"F_indirect_calls_resolved": n}

if __name__ == "__main__":
    run_pass("f", run, sys.argv)

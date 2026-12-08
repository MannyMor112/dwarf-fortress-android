#!/usr/bin/env python3
"""Static check of pass_jt output (JUMP-TABLE job, validation 1).

For every PIC table: the rewritten `switch` has exactly cases 0..n-1, and case k's label is a block
whose first instruction marker is target k, where target k is recomputed from the binary's own bytes
(table + sext(int32 entry), independent of the targets list) AND equals analysis/jump-tables.json.
Also: the out-of-range block's default branch reaches the ja target; the index is loaded from the
movsxd index register right after the movsxd's PC store.
Usage: jt_check.py OUT.ll [OUT2.ll ...]   (exit 0 = all 26 tables OK)
"""
import json
import os
import re
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cdconf import B, BIN, ANALYSIS, FILE_OFF  # noqa: E402
import pass_jt as P  # noqa: E402


def table_targets_from_binary(table_v, n):
    data = open(BIN, "rb").read()          # DF: dwarfort PT_LOADs have file offset == vaddr - 0x400000 (FILE_OFF)
    return [B + table_v + struct.unpack_from("<i", data, FILE_OFF(table_v) + 4 * k)[0] for k in range(n)]


def block_first_marker(body, label):
    """First instruction marker of the block `label` (label line, then only blanks/comments)."""
    for i, l in enumerate(body):
        m = P.LABEL.match(l) or P.LABEL_CMT.match(l)
        if m and m.group(1) == label:
            for x in body[i + 1:]:
                mm = P.MARKER.match(x)
                if mm:
                    return ("marker", int(mm.group(1), 16))
                if P.LABEL.match(x) or P.LABEL_CMT.match(x):
                    return ("empty", None)
                if x.strip() and not x.lstrip().startswith(";"):
                    t = re.match(r"^\s+%\S+ = (?:musttail )?call i64 @(\S+)\((?:i64 (\d+))?\)", x)
                    if t:
                        return ("tail", t.group(1)) if t.group(1) != "__x86_interp" else ("interp", int(t.group(2)))
                    return ("code", x.strip())
    return ("nolabel", None)


def main(paths):
    raw = {B + int(t["site"], 16): t for t in json.load(open(os.path.join(ANALYSIS, "jump-tables.json")))["tables"]}
    recs = {r["site"]: r for r in P.load_tables(os.path.join(ANALYSIS, "jump-tables.json"))}
    results = {}
    for p in paths:
        lines = open(p).read().split("\n")
        for name, a, b in P.find_functions(lines):
            body = lines[a + 1:b]
            for i, l in enumerate(body):
                m = P.DONE.match(l)
                if not m:
                    continue
                s = int(m.group(1), 16)
                r = recs[s]
                errs = []
                bin_t = table_targets_from_binary(int(raw[s]["table"], 16), r["n"])
                if bin_t != r["targets"]:
                    errs.append("binary-recomputed targets != jump-tables.json")
                sw = next(k for k in range(i, len(body)) if body[k].lstrip().startswith("switch "))
                cases = {}
                k = sw + 1
                while body[k].strip() != "]":
                    cm = re.match(r"^\s+i64 (\d+), label %(\S+)$", body[k])
                    cases[int(cm.group(1))] = cm.group(2)
                    k += 1
                if sorted(cases) != list(range(r["n"])):
                    errs.append(f"case set {sorted(cases)[:5]}.. != 0..{r['n'] - 1}")
                kinds = {}
                for idx, lab in cases.items():
                    kind, val = block_first_marker(body, lab)
                    kinds[kind] = kinds.get(kind, 0) + 1
                    exp = bin_t[idx] if idx < len(bin_t) else None
                    ok = (kind == "marker" and val == exp) or (kind == "tail" and val == f"function_{exp:x}") or \
                         (kind == "interp" and val == exp)
                    if not ok:
                        errs.append(f"case {idx}: {lab} -> {kind} {val} != {exp:x}")
                oor = next(k for k in range(sw, len(body)) if body[k].startswith(f"jt_{s:x}_oor:"))
                if r["default"] is None:     # DF: unguarded table -> oor must go to the interpreter block
                    if f"br label %jt_{s:x}_int" not in "\n".join(body[oor:oor + 3]):
                        errs.append("unguarded table: oor does not go to the interpreter")
                else:
                    bm = re.search(r"br i1 \S+, label %(\S+), label %(\S+)", "\n".join(body[oor:oor + 5]))
                    dk, dv = block_first_marker(body, bm.group(1))
                    if not ((dk == "marker" and dv == r["default"]) or (dk == "tail" and dv == f"function_{r['default']:x}")
                            or (dk == "interp" and dv == r["default"])):
                        errs.append(f"default -> {dk} {dv} != {r['default']:x}")
                cap = [x for x in body if re.match(rf"^\s+%jt_{s:x}_x(c)? = load i64, i64\* @{r['idx_reg']}\b", x)]
                mv = next(k for k, x in enumerate(body) if P.MARKER.match(x) and int(P.MARKER.match(x).group(1), 16) == r["movsxd"])
                near = "\n".join(body[mv:mv + 4])
                if len(cap) != 1 or f"%jt_{s:x}_x" not in near:
                    errs.append("index capture not at the movsxd")
                results[s] = (name, r["n"], kinds, errs)
    bad = 0
    total = 0
    for s in sorted(recs):
        if s not in results:
            print(f"{s:x}: MISSING")
            bad += 1
            continue
        name, n, kinds, errs = results[s]
        total += n
        print(f"{s:x} {name} entries={n} {kinds} {'OK' if not errs else 'FAIL ' + '; '.join(errs[:4])}")
        bad += bool(errs)
    print(f"tables checked {len(results)}/{len(recs)}, entries {total}, failures {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

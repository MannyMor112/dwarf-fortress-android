#!/usr/bin/env python3
"""pass_cfrepair: repair direct jmp/jcc whose target is in the SAME (merged) function but the decoder lost the edge.

Generalizes repo scripts/fix_jmp.py (L5: local jmp lifted as `ret`) and scripts/fix_dropped_jcc.py /
find_dropped_jcc.py (L13: jcc with no `br i1`), plus the "bogus ret -> br" step of repo pass_merge.py.
Changes vs the repo scripts:
  - driven by analysis/insn-map.tsv (capstone, mnemonics normalized) instead of objdump text / raw bytes
  - runs BEFORE Pass A on the decoder IR (so the bogus form is `ret i64 undef`, not Pass A's pop+ret)
  - dropped jcc (no terminator, or a plain fall-through `br`): the branch condition is rebuilt from the flag
    globals for the jcc mnemonic; a fall-through label is inserted at the next instruction when there is none
  - missing target labels: the block is split at the target marker (`br` + label); a target that is the function's
    entry block gets a new entry block `decentry_fix:` first (LLVM forbids branches to the entry block)
  - only in-function targets are rewritten; cross-function targets are counted (none expected after pass_merge)
Function-scoped, keeps SSA slot numbering (no numbered instruction is deleted), PASS marker, verify-then-write.
Usage: pass_cfrepair.py IN.ll OUT.ll
"""
import collections, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lift_common import *

def cond_lines(mn, u):
    """IR computing %cfr<u>c (i1) for jcc mnemonic mn from the flag globals"""
    L = []
    def ld(f):
        L.append(f"  %cfr{u}{f} = load i1, i1* @{f}")
        return f"%cfr{u}{f}"
    def op(o, a, b, n):
        L.append(f"  %cfr{u}{n} = {o} i1 {a}, {b}")
        return f"%cfr{u}{n}"
    neg = mn in ("jne", "jns", "jae", "ja", "jge", "jg", "jno", "jnp")
    base = {"jne": "je", "jns": "js", "jae": "jb", "ja": "jbe", "jge": "jl", "jg": "jle", "jno": "jo", "jnp": "jp"}.get(mn, mn)
    if base == "je": c = ld("zf")
    elif base == "js": c = ld("sf")
    elif base == "jb": c = ld("cf")
    elif base == "jo": c = ld("of")
    elif base == "jp": c = ld("pf")
    elif base == "jbe": c = op("or", ld("cf"), ld("zf"), "o")
    elif base == "jl": c = op("xor", ld("sf"), ld("of"), "x")
    elif base == "jle": c = op("or", ld("zf"), op("xor", ld("sf"), ld("of"), "x"), "o")
    else: raise ValueError(mn)
    if neg:
        c = op("xor", c, "true", "n")
    L.append(f"  %cfr{u}c = or i1 {c}, false")
    return L

def run(lines):
    defs = split_functions(lines)
    ins = insn_map()
    stats = collections.Counter()
    out = []
    prev = 0
    uid = 0
    for name, fi, fj in defs:
        out.extend(lines[prev:fi])
        body = lines[fi:fj]           # define line .. last body line
        # markers / labels
        marks = {}
        for k, l in enumerate(body):
            m = MARKER.match(l)
            if m:
                marks[int(m.group(1), 16)] = k
        entry = None
        for l in body[1:]:
            m = DECLBL.match(l)
            if m:
                entry = int(m.group(2), 16); break
            if ANYLABEL.match(l):
                break
        def label_at(k):
            """label name directly preceding marker line k (skipping blanks), else None"""
            j = k - 1
            while j > 0 and not body[j].strip():
                j -= 1
            m = ANYLABEL.match(body[j])
            if m:
                return m.group(1) or m.group(2)
            return None
        edits = []      # (kind, marker_line, target)
        for a, k in sorted(marks.items(), key=lambda x: x[1]):
            dt = direct_target(a)
            if not dt or dt[0] == "call":
                continue
            kind, t = dt
            # group = lines after the marker up to next marker
            e = k + 1
            while e < len(body) and not MARKER.match(body[e]):
                e += 1
            grp = body[k + 1:e]
            term = next((x for x, l in enumerate(grp) if TERM.match(l)), None)
            tl = grp[term] if term is not None else None
            if t not in marks:
                if kind == "jcc" and (tl is None or not tl.startswith("  br i1")):
                    stats["xfn_jcc_dropped"] += 1
                elif kind == "jmp" and tl and tl.rstrip() == "  ret i64 undef" and not any("call i64 @" in g for g in grp[:term]):
                    stats["xfn_jmp_ret"] += 1
                continue
            if kind == "jmp":
                if tl and tl.rstrip() == "  ret i64 undef" and not any(re.search(r"call i64 @(function|unknown)_", g) for g in grp[:term]):
                    edits.append(("jmp_ret", k + 1 + term, t, a))
                elif tl and re.match(r"^  br label %", tl):
                    pass
                elif tl is None:
                    stats["jmp_no_term"] += 1
                else:
                    if re.search(r"call i64 @function_", "".join(grp)):
                        stats["jmp_in_fn_callret_left"] += 1
            else:
                if tl is None:
                    edits.append(("jcc_dropped", e, t, a))     # insert before next marker (line e)
                elif tl.startswith("  br label %"):
                    edits.append(("jcc_br_ft", k + 1 + term, t, a))   # jcc lifted as plain fall-through br
                elif not tl.startswith("  br i1"):
                    stats["jcc_odd_term"] += 1
        if not edits:
            out.extend(body)
            prev = fj
            continue
        # labels needed
        need = {}
        for kind, ln, t, a in edits:
            need[t] = None
        ins_before = collections.defaultdict(list)   # line index -> lines to insert before it
        replace = {}
        new_entry = False
        for t in need:
            k = marks[t]
            lab = label_at(k)
            if lab is None:
                lab = f"dec_label_pc_{t:x}"
                j = k - 1
                while j > 0 and not body[j].strip():
                    j -= 1
                if TERM.match(body[j]):
                    ins_before[k].append(f"{lab}:\n")
                else:
                    ins_before[k].append(f"  br label %{lab}\n")
                    ins_before[k].append(f"{lab}:\n")
                stats["blocks_split"] += 1
            if t == entry and lab.startswith("dec_label_pc_"):
                new_entry = True
            need[t] = lab
        for kind, ln, t, a in edits:
            uid += 1
            lab = need[t]
            if kind == "jmp_ret":
                replace[ln] = f"  br label %{lab}\n"
                stats["L5_jmp_ret_to_br"] += 1
            elif kind == "jcc_br_ft":
                ftl = re.match(r"^  br label %(\S+)", body[ln]).group(1)
                replace[ln] = "".join(x + "\n" for x in cond_lines(ins[a][1], uid)) + \
                    f"  br i1 %cfr{uid}c, label %{lab}, label %{ftl}\n"
                stats["L13_dropped_jcc_rebuilt"] += 1
            else:
                mn = ins[a][1]
                ftlab = f"cfr{uid}ft"
                L = [x + "\n" for x in cond_lines(mn, uid)]
                L.append(f"  br i1 %cfr{uid}c, label %{lab}, label %{ftlab}\n")
                L.append(f"{ftlab}:\n")
                ins_before[ln] = L + ins_before[ln]    # before any label split at the same line
                stats["L13_dropped_jcc_rebuilt"] += 1
        nb = []
        for k, l in enumerate(body):
            if k in ins_before:
                nb.extend(ins_before[k])
            nb.append(replace.get(k, l))
        # remove ret-only placeholders that now duplicate a real label
        occ = collections.defaultdict(list)
        for k, l in enumerate(nb):
            m = DECLBL.match(l)
            if m:
                occ[m.group(1)].append(k)
        kill = set()
        for lab, ks in occ.items():
            if len(ks) < 2:
                continue
            for k in ks:
                e = k + 1
                while e < len(nb) and not nb[e].strip():
                    e += 1
                if e < len(nb) and nb[e].rstrip() == "  ret i64 undef":
                    kill.update(range(k, e + 1)); stats["placeholders_removed"] += 1
        nb = [l for k, l in enumerate(nb) if k not in kill]
        if new_entry:
            nb.insert(1, f"decentry_fix:\n  br label %dec_label_pc_{entry:x}\n")
            stats["entry_blocks_added"] += 1
        out.extend(nb)
        prev = fj
    out.extend(lines[prev:])
    return out, dict(stats)

if __name__ == "__main__":
    run_pass("cfrepair", run, sys.argv)

#!/usr/bin/env python3
"""Pass M for chocolate-doom: merge decoder-split pieces AND .cold fragments into their parent function.

Copied from repo scripts/pass_merge.py (OpenTTD). Changes:
  - one whole-binary module (no chunk plan / cfg.json); function map = build/ir/funclist.txt (B-rebased)
  - pieces = decoder-made `function_X` defines strictly inside a listed function's range (as before)
  - NEW: .cold fragments (CONVENTIONS.md 4, L-class "cold re-entering parent") are merged too. Detected from the
    binary only: a listed function whose start has no endbr64, is never a direct `call` target, is not address-taken
    (analysis/code-pointers.json), and every direct jmp/jcc into its range comes from ONE other listed function,
    at least one of them a jcc. That function is the parent. (Debug names were used only to check the result.)
  - references to merged members inside the group are rewritten in place, keeping SSA slot numbering:
      jcc form  `%v = call i64 @M()` + `br label %next`              -> `%v = add i64 0, 0` + `br label %dec_label_pc_M`
      jmp form  `%v = call i64 @M()` + `store %v -> @rax` + `ret undef` -> `%v = add i64 0, 0` + `br label %dec_label_pc_M`
    (the repo script only handled `%v = call; ret %v`, a form this decoder does not emit)
  - duplicate `dec_label_pc_X:` after concatenation: ret-only placeholder blocks (decoder "shadow" labels, L15) are
    deleted when the real block X is now in the same function; two real blocks for one X is a hard error
  - the repo script's "bogus ret -> br at direct-jmp sites" step moved to pass_cfrepair.py (runs on every function)
  - verify-then-write + PASS marker (idempotent)
Usage: pass_merge.py IN.ll OUT.ll      (also writes build/ir/merge-groups.tsv)
"""
import bisect, collections, json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lift_common import *

def cold_fragments(funcs):
    """DF: cold fragment -> parent from the chunk plan (plan_chunks.py: union-find over mid-function jmp/jcc,
    cold = member without endbr64 that is never a direct call target; binary only). {cold start: parent start}"""
    cold = {}
    p = os.path.join(ANALYSIS, "cold-groups.tsv")
    if os.path.exists(p):
        for l in open(p):
            if l.startswith("#"):
                continue
            c, par = l.split()[:2]
            cold[B + int(c, 16)] = B + int(par, 16)
    return cold

def is_placeholder(lines, i, j):
    """label at i, then only blank lines and `ret i64 undef`, then a label or end j"""
    k = i + 1
    while k < j and not lines[k].strip():
        k += 1
    if k >= j or lines[k].rstrip() != "  ret i64 undef":
        return False
    k += 1
    while k < j and not lines[k].strip():
        k += 1
    return k >= j or bool(ANYLABEL.match(lines[k]))

def run(lines):
    funcs = load_funclist()
    fnames = {s: n for n, s, _ in funcs}
    starts = [s for _, s, _ in funcs]
    defs = split_functions(lines)
    by_name = {n: (i, j) for n, i, j in defs}
    parent_of = {}
    for name, i, j in defs:
        m = re.fullmatch(r"function_([0-9a-f]+)", name)
        if not m or name in set(fnames.values()):
            continue
        a = int(m.group(1), 16)
        k = bisect.bisect_right(starts, a) - 1
        if k >= 0 and funcs[k][1] < a < funcs[k][2] and funcs[k][0] in by_name:
            parent_of[name] = funcs[k][0]
    n_pieces = len(parent_of)
    cold = cold_fragments(funcs)
    for s, p in cold.items():
        parent_of[fnames[s]] = fnames[p]
    # a cold fragment's parent might itself be... (not here) -> resolve chains
    for k in list(parent_of):
        p = parent_of[k]
        while p in parent_of:
            p = parent_of[p]
        parent_of[k] = p
    groups = collections.defaultdict(list)
    for m_, p in parent_of.items():
        groups[p].append(m_)
    # every reference to a member must come from inside its group
    member_re = re.compile(r"@(function_[0-9a-f]+)\(")
    for name, i, j in defs:
        grp = parent_of.get(name, name)
        for l in lines[i + 1:j]:
            for r in member_re.findall(l):
                if r in parent_of and parent_of[r] != grp:
                    print(f"ERROR: {r} (member of {parent_of[r]}) referenced from {name}"); sys.exit(3)
    with open(os.path.join(IRDIR, "merge-groups.tsv"), "w") as f:
        f.write("# parent\tmember\tkind\n")
        for p in sorted(groups):
            for m_ in sorted(groups[p]):
                kind = "cold" if int(m_[9:], 16) in cold else "piece"
                f.write(f"{p}\t{m_}\t{kind}\n")
    stats = collections.Counter()
    new_body = {}
    for p, members in groups.items():
        pi, pj = by_name[p]
        body = lines[pi:pj]                      # define line .. (without closing brace)
        for m_ in sorted(members):
            mi, mj = by_name[m_]
            hexa = m_.split("_", 1)[1]
            b = lines[mi + 1:mj]
            b = [re.sub(r"%(\d+)\b", rf"%m{hexa}_\1", l) for l in b]
            b = [re.sub(r"^(\d+):", rf"m{hexa}_\1:", l) for l in b]
            b = [re.sub(r"^; <label>:(\d+):(.*)$", rf"m{hexa}_\1:\2", l) for l in b]
            body = body + ["\n"] + b
        # rewrite references to members
        mset = set(members)
        k = 0
        while k < len(body):
            mm = re.match(r"^  (%[\w.]+) = call i64 @(function_[0-9a-f]+)\(\)\s*$", body[k])
            if mm and mm.group(2) in mset:
                v, tgt = mm.group(1), mm.group(2)
                k2 = k + 1
                if body[k2].startswith("  br label %"):
                    body[k] = f"  {v} = add i64 0, 0\n"
                    body[k2] = f"  br label %dec_label_pc_{tgt[9:]}\n"
                    stats["jcc_form_to_br"] += 1
                elif (re.match(rf"^  store i64 {re.escape(v)}, i64\* @rax\s*$", body[k2])
                      and body[k2 + 1].rstrip() == "  ret i64 undef"):
                    body[k] = f"  {v} = add i64 0, 0\n"
                    body[k2] = ""
                    body[k2 + 1] = f"  br label %dec_label_pc_{tgt[9:]}\n"
                    stats["jmp_form_to_br"] += 1
                else:
                    print(f"ERROR: unhandled reference form to {tgt} in {p}: {body[k2].strip()}"); sys.exit(3)
            k += 1
        body = [l for l in body if l != ""]
        # duplicate labels: drop placeholders
        occ = collections.defaultdict(list)
        for k, l in enumerate(body):
            mm = DECLBL.match(l)
            if mm:
                occ[mm.group(1)].append(k)
        kill = set()
        for lab, ks in occ.items():
            if len(ks) < 2:
                continue
            ends = []
            for k in ks:
                e = k + 1
                while e < len(body) and not ANYLABEL.match(body[e]):
                    e += 1
                ends.append(e)
            real = [(k, e) for k, e in zip(ks, ends) if not is_placeholder(body, k, e)]
            if len(real) > 1:
                print(f"ERROR: {lab} has {len(real)} real blocks in merged {p}"); sys.exit(3)
            for k, e in zip(ks, ends):
                if real and (k, e) != real[0] or (not real and k != ks[0]):
                    kill.update(range(k, e))
                    stats["placeholder_dups_removed"] += 1
        body = [l for k, l in enumerate(body) if k not in kill]
        new_body[p] = body
    drop = set()
    for m_ in parent_of:
        i, j = by_name[m_]
        drop.update(range(i, j + 1))
    out = []
    k = 0
    starts_of = {by_name[p][0]: p for p in new_body}
    while k < len(lines):
        if k in drop:
            k += 1
            continue
        if k in starts_of:
            p = starts_of[k]
            out.extend(new_body[p])
            k = by_name[p][1]            # closing brace line, copied next iteration
            continue
        out.append(lines[k])
        k += 1
    return out, {"parents": len(groups), "pieces_merged": n_pieces, "cold_merged": len(cold), **stats}

if __name__ == "__main__":
    run_pass("merge", run, sys.argv)

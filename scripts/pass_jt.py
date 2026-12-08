#!/usr/bin/env python3
"""Pass JT: PIC (int32-relative) jump tables -> native LLVM `switch` (skill bug class L12).

New script for chocolate-doom (no repo ancestor applies: repo scripts/pass_c.py parses only absolute
tables, repo scripts/fix_pic_jumptables.py was never applied and only adds cases to a pass_c switch).

Input : decoder-level IR (mini_lifter output) in any of these shapes, located per site by the
        `; 0x<B+site>` instruction marker (fallback: a `; JT-SITE <hex B+site>` comment):
          S0  raw decoder: the `notrack jmp reg` is `ret i64 undef` (decoder cannot follow it)
          S1  after Pass M (pieces merged into the parent) - same site shape, more labels
          S2  after Pass A: the site's `ret i64 undef` became pop + `ret i64 %itN` (wrong for a jmp)
          S3  resolver-tail form (pass_c style / LIFT job): target computed, `switch` over in-function
              labels or plain `__ij_resolve` + musttail, possibly tagged `; JT-SITE <hex>`, with extra
              tail blocks that are referenced only from the site
Table data: analysis/jump-tables.json (binary-only Stage A); operands from analysis/insn-map.tsv.

Rewrite per site S (all edits function-scoped, numbered SSA slots never touched):
  * at the movsxd marker (`movsxd rX, [base + idx*4]`), after its PC store:
        %jt_<S>_x = load i64, i64* @<idx>          (same block as the jmp; else via an entry alloca)
    i.e. the index AFTER bias / zero-extension, exactly what the x86 code uses to index the table.
  * at the jmp marker, after its PC store:
        switch i64 %jt_<S>_x, label %jt_<S>_oor [ i64 k, label %<block of target k> ... ]
    jt_<S>_oor:  trunc idx to the width of the bound `cmp`; > n-1 -> original default (ja target);
                 otherwise (64-bit index with junk upper bits, x86 would have read outside the table)
    jt_<S>_int:  call @__x86_interp(<jmp register>) ; ret
    The old site tail (decoder ret / Pass A pop+ret / resolver switch) is kept verbatim as the dead
    block jt_<S>_dead (keeps numbered SSA slots; unreachable code is not dominance-checked).
  * target labels: the block whose first instruction marker is the target; else the block is split
    before the target marker (`br` + new label; label-only after a terminator); a target that only
    exists as another IR function's entry (unmerged decoder piece) gets `musttail call` of it; a target
    with no lifted code at all gets an __x86_interp(target) case block (reported, should be 0).
Idempotent (`; JT-DONE <hex>` marker per site), verify-then-write with llvm-as-14, prints counts.

Usage: pass_jt.py [--out OUT.ll | --out-dir DIR] [--report R.json] [--expect N] IN.ll [IN2.ll ...]
       (no --out/--out-dir: rewrite in place).  --expect 26 fails if the corpus total differs.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cdconf import B, ANALYSIS, LLVM_AS  # noqa: E402

DEFINE = re.compile(r"^define [^@]*@([A-Za-z_$.][A-Za-z0-9_$.]*)\(")
DECLARE = re.compile(r"^declare [^@]*@([A-Za-z_$.][A-Za-z0-9_$.]*)\(")
MARKER = re.compile(r"^; 0x([0-9a-f]+)\s*$")
JTTAG = re.compile(r"^\s*; JT-SITE (?:0x)?([0-9a-f]+)\b")
DONE = re.compile(r"^\s*; JT-DONE (?:0x)?([0-9a-f]+)\b")
LABEL = re.compile(r"^([A-Za-z_$.][A-Za-z0-9_$.\-]*|\d+):(\s|$)")
LABEL_CMT = re.compile(r"^; <label>:(\d+)")
STOREPC = re.compile(r"^\s*store volatile i64 (\d+), i64\* @_asm_program_counter\s*$")
TERM = re.compile(r"^\s+(br |ret |ret$|switch |indirectbr |unreachable|resume )")
LABELREF = re.compile(r"label %([A-Za-z0-9_$.\-]+)")

REG_W = {}
for r64, r32, r16, r8 in [("rax", "eax", "ax", "al"), ("rbx", "ebx", "bx", "bl"), ("rcx", "ecx", "cx", "cl"),
                          ("rdx", "edx", "dx", "dl"), ("rsi", "esi", "si", "sil"), ("rdi", "edi", "di", "dil"),
                          ("rbp", "ebp", "bp", "bpl"), ("rsp", "esp", "sp", "spl")]:
    REG_W.update({r64: 64, r32: 32, r16: 16, r8: 8})
for k in range(8, 16):
    REG_W.update({f"r{k}": 64, f"r{k}d": 32, f"r{k}w": 16, f"r{k}b": 8})
PTR_W = {"byte": 8, "word": 16, "dword": 32, "qword": 64}


class JTError(Exception):
    pass


def load_insn_ops():
    ops = {}
    with open(os.path.join(ANALYSIS, "insn-map.tsv")) as f:
        for line in f:
            if line.startswith("#"):
                continue
            p = line.rstrip("\n").split("\t")
            ops[int(p[0], 16)] = (p[2], p[3] if len(p) > 3 else "")
    return ops


def load_tables(path):
    """Normalized table records, all addresses rebased (B + v)."""
    ops = load_insn_ops()
    out = []
    for t in json.load(open(path))["tables"]:
        site, mov = (int(t[k], 16) for k in ("site", "movsxd"))
        cmp_ = int(t["bound_cmp"], 16) if t.get("bound_cmp") else None   # DF: heuristic-bound tables have no cmp
        m_mn, m_op = ops[mov]
        mm = re.match(r"^(\w+), dword ptr \[(\w+) \+ (\w+)\*4\]$", m_op)
        if m_mn != "movsxd" or not mm:
            raise JTError(f"site {site:#x}: unexpected movsxd operand {m_mn} {m_op}")
        if mm.group(2) != t["base_reg"] or mm.group(3) != t["index_reg"]:
            raise JTError(f"site {site:#x}: movsxd operand {m_op} disagrees with jump-tables.json")
        j_mn, j_op = ops[site]
        if not j_mn.endswith("jmp") or j_op.strip() not in REG_W:
            raise JTError(f"site {site:#x}: not a jmp reg: {j_mn} {j_op}")
        if cmp_ is not None:
            c_mn, c_op = ops[cmp_]
            first = c_op.split(",")[0].strip()
            w = PTR_W.get(first.split()[0]) if "ptr" in first else REG_W.get(first)
            if c_mn != "cmp" or w is None:
                raise JTError(f"site {site:#x}: cannot derive bound width from {c_mn} {c_op}")
        else:
            w = 64                                  # no guard in the binary: out-of-table index -> interpreter
        n = int(t["bound"], 16)
        if n != len(t["targets"]):
            raise JTError(f"site {site:#x}: bound {n} != {len(t['targets'])} targets")
        out.append({
            "site": B + site, "func": B + int(t["function"], 16), "table": B + int(t["table"], 16),
            "movsxd": B + mov,
            "jcc": (B + find_jcc(ops, cmp_, mov, t["bound_jcc"])) if cmp_ is not None else None,   # guard report
            "idx_reg": t["index_reg"], "jmp_reg": j_op.strip(), "width": w, "n": n,
            "bias": int(t["case_bias"], 16),
            "targets": [B + int(x, 16) for x in t["targets"]],
            "default": (B + int(t["default_target"], 16)) if t.get("default_target") else None,
        })
    return out


def find_jcc(ops, cmp_, mov, mnem):
    a = cmp_
    while a < mov:
        a += int_len(a)
        if ops[a][0] == mnem:
            return a
    raise JTError(f"no {mnem} between {cmp_:#x} and {mov:#x}")


_LEN = None


def int_len(addr):
    global _LEN
    if _LEN is None:
        _LEN = {}
        with open(os.path.join(ANALYSIS, "insn-map.tsv")) as f:
            for line in f:
                if not line.startswith("#"):
                    p = line.split("\t", 2)
                    _LEN[int(p[0], 16)] = int(p[1])
    return _LEN[addr]


def find_functions(lines):
    funcs = []
    i = 0
    while i < len(lines):
        m = DEFINE.match(lines[i])
        if m and lines[i].rstrip().endswith("{"):
            j = i + 1
            while j < len(lines) and lines[j].rstrip() != "}":
                j += 1
            funcs.append((m.group(1), i, j))
            i = j + 1
        else:
            i += 1
    return funcs


class Func:
    """One function body (lines between `define ... {` and `}`), with block/marker indexes."""

    def __init__(self, name, body):
        self.name = name
        self.body = body
        self.reindex()

    def reindex(self):
        self.block_of = []          # line -> (label name or None for unnamed entry, block start line)
        self.markers = {}           # addr -> [line idx]
        self.labels = {}            # label name -> line idx
        cur = (None, 0)
        first_block = True
        for i, l in enumerate(self.body):
            m = LABEL.match(l)
            mc = LABEL_CMT.match(l)
            if m or mc:
                name = m.group(1) if m else mc.group(1)
                cur = (name, i)
                self.labels[name] = i
                if first_block and all(not x.strip() or x.lstrip().startswith(";") for x in self.body[:i]):
                    self.entry_label = name
                first_block = False
            elif first_block and l.strip() and not l.lstrip().startswith(";"):
                first_block = False
                self.entry_label = None
            self.block_of.append(cur)
            mm = MARKER.match(l)
            if mm:
                self.markers.setdefault(int(mm.group(1), 16), []).append(i)
        if not hasattr(self, "entry_label"):
            self.entry_label = None

    def first_marker_of_block(self, start):
        for i in range(start + 1, len(self.body)):
            if LABEL.match(self.body[i]) or LABEL_CMT.match(self.body[i]):
                return None
            mm = MARKER.match(self.body[i])
            if mm:
                return int(mm.group(1), 16)
            if self.body[i].strip() and not self.body[i].lstrip().startswith(";"):
                return None      # instructions before the first marker
        return None

    def after_pcstore(self, mline):
        """Line index just after the PC store following marker line mline (or after the marker)."""
        k = mline + 1
        while k < len(self.body) and (not self.body[k].strip() or (
                self.body[k].lstrip().startswith(";") and not MARKER.match(self.body[k])
                and not LABEL_CMT.match(self.body[k]))):
            k += 1                       # blank lines and comments such as `; JT-SITE <hex>`
        if k < len(self.body) and STOREPC.match(self.body[k]):
            return k + 1
        return mline + 1


def prev_meaningful(body, i):
    k = i - 1
    while k >= 0 and (not body[k].strip() or (body[k].startswith(";") and not LABEL_CMT.match(body[k]))):
        k -= 1
    return body[k] if k >= 0 else ""


def is_term(line):
    return bool(TERM.match(line)) or line.strip() == "]"


def site_region_end(f, start, keep_labels):
    """End (exclusive) of the old site tail starting at body[start]. A following block belongs to the
    tail only if it is referenced from inside the tail and from nowhere else (resolver-tail blocks);
    stops at another instruction marker, at any other label, and at labels we branch to."""
    body = f.body
    k = start
    while k < len(body):
        l = body[k]
        if MARKER.match(l):
            return k
        m = LABEL.match(l) or LABEL_CMT.match(l)
        if m:
            name = m.group(1)
            if name in keep_labels:
                return k
            pat = re.compile(r"label %" + re.escape(name) + r"(?![A-Za-z0-9_$.\-])")
            inside = any(pat.search(x) for x in body[start:k])
            outside = any(pat.search(x) for x in body[:start]) or any(pat.search(x) for x in body[k + 1:])
            if outside or not inside:
                return k
        k += 1
    return k


def process_function(f, recs, defined_funcs, stats):
    """Rewrite all JT sites of one function. Returns list of report rows; mutates f.body."""
    rows = []
    todo = []
    for r in recs:
        if any(DONE.match(l) and int(DONE.match(l).group(1), 16) == r["site"] for l in f.body):
            rows.append(dict(site=r["site"], status="already-done"))
            stats["already"] += 1
            continue
        todo.append(r)
    if not todo:
        return rows

    # ---- 1. resolve every target (cases + defaults) to a label; plan splits
    split_at = {}          # marker line idx -> new label name
    tail_blocks = {}       # target -> (label, kind)  kind: tail:<fn> | interp
    target_label = {}
    notes = {}

    def label_for(t):
        if t in target_label:
            return target_label[t]
        lines = f.markers.get(t, [])
        if lines:
            if len(lines) > 1:
                notes.setdefault("dup_markers", set()).add(t)
            li = lines[0]
            name, bstart = f.block_of[li]
            if name is not None and name != f.entry_label and f.first_marker_of_block(bstart) == t:
                lab = name
            else:
                lab = f"dec_label_pc_{t:x}" if f"dec_label_pc_{t:x}" not in f.labels else f"jt_pc_{t:x}"
                split_at[li] = lab
            target_label[t] = lab
            return lab
        fn = f"function_{t:x}"
        if fn in defined_funcs:
            lab = f"jt_tail_{t:x}"
            tail_blocks[t] = (lab, "tail:" + fn)
        else:
            lab = f"jt_interp_{t:x}"
            tail_blocks[t] = (lab, "interp")
        target_label[t] = lab
        return lab

    for r in todo:
        if r["site"] not in f.markers and not any(JTTAG.match(l) and int(JTTAG.match(l).group(1), 16) == r["site"]
                                                  for l in f.body):
            raise JTError(f"{f.name}: site {r['site']:x} vanished")
        if r["movsxd"] not in f.markers:
            raise JTError(f"{f.name}: movsxd marker {r['movsxd']:x} of site {r['site']:x} missing")
        for t in r["targets"] + ([r["default"]] if r["default"] is not None else []):
            label_for(t)

    # ---- 2. apply splits (line insertions; re-index afterwards)
    if split_at:
        nb = []
        for i, l in enumerate(f.body):
            if i in split_at:
                lab = split_at[i]
                if not is_term(prev_meaningful(f.body, i)):
                    nb.append(f"  br label %{lab}")
                nb.append(f"{lab}:                                 ; jt split")
                stats["splits"] += 1
            nb.append(l)
        f.body = nb
        f.reindex()

    # ---- 3. per site: index capture + dispatch
    need_interp = False
    tails_needed = {}
    for r in todo:
        s = r["site"]
        sx = f"{s:x}"
        # 3a. the jmp marker (or JT-SITE tag)
        if s in f.markers:
            sline = f.markers[s][0]
            if len(f.markers[s]) > 1:
                raise JTError(f"{f.name}: site marker {sx} appears {len(f.markers[s])} times")
        else:
            sline = next(i for i, l in enumerate(f.body) if JTTAG.match(l) and int(JTTAG.match(l).group(1), 16) == s)
        mline = f.markers[r["movsxd"]][0]
        same_block = f.block_of[mline] == f.block_of[sline] and mline < sline and not any(
            is_term(x) for x in f.body[mline:sline])
        # 3b. index capture
        cap = f.after_pcstore(mline)
        if same_block:
            idx_val = f"%jt_{sx}_x"
            ins_cap = [f"  {idx_val} = load i64, i64* @{r['idx_reg']}            ; JT index (after bias)"]
            pre = []
            ent = []
        else:
            idx_val = f"%jt_{sx}_x"
            ins_cap = [f"  %jt_{sx}_xc = load i64, i64* @{r['idx_reg']}            ; JT index (after bias)",
                       f"  store i64 %jt_{sx}_xc, i64* %jt_{sx}_slot"]
            pre = [f"  {idx_val} = load i64, i64* %jt_{sx}_slot"]
            ent = [f"  %jt_{sx}_slot = alloca i64"]
            stats["alloca_index"] += 1
        # 3c. dispatch code after the site's PC store; old tail becomes a dead block
        dstart = f.after_pcstore(sline)
        dend = site_region_end(f, dstart, set(target_label.values()))
        old = f.body[dstart:dend]
        W = r["width"]
        code = [f"  ; JT-DONE {sx} entries={r['n']} table={r['table']:x} bias={r['bias']:#x} (pass_jt)"]
        code += pre
        code.append(f"  switch i64 {idx_val}, label %jt_{sx}_oor [")
        for k, t in enumerate(r["targets"]):
            code.append(f"    i64 {k}, label %{target_label[t]}")
        code.append("  ]")
        code.append(f"jt_{sx}_oor:")
        if r["default"] is None:
            code.append(f"  br label %jt_{sx}_int")
        elif W < 64:
            code.append(f"  %jt_{sx}_w = trunc i64 {idx_val} to i{W}")
            code.append(f"  %jt_{sx}_g = icmp ugt i{W} %jt_{sx}_w, {r['n'] - 1}")
        else:
            code.append(f"  %jt_{sx}_g = icmp ugt i64 {idx_val}, {r['n'] - 1}")
        if r["default"] is not None:
            code.append(f"  br i1 %jt_{sx}_g, label %{target_label[r['default']]}, label %jt_{sx}_int")
        code.append(f"jt_{sx}_int:")
        code.append(f"  %jt_{sx}_t = load i64, i64* @{r['jmp_reg']}")
        code.append(f"  %jt_{sx}_r = call i64 @__x86_interp(i64 %jt_{sx}_t)")
        code.append(f"  ret i64 %jt_{sx}_r")
        need_interp = True
        for t in r["targets"] + ([r["default"]] if r["default"] is not None else []):
            if t in tail_blocks:
                tails_needed[t] = tail_blocks[t]
        dead = [f"jt_{sx}_dead:                          ; old site tail, unreachable"] + old
        if not old or not is_term(next((x for x in reversed(old) if x.strip() and not x.lstrip().startswith(";")), "")):
            dead.append("  unreachable")
        # apply (bottom-up so indexes stay valid)
        f.body[dstart:dend] = code + dead
        f.body[cap:cap] = ins_cap
        if ent:
            # entry block: after the entry label (or at the top)
            at = f.labels[f.entry_label] + 1 if f.entry_label is not None else 0
            f.body[at:at] = ent
        f.reindex()
        n_native = sum(1 for t in r["targets"] if t not in tail_blocks)
        stats["sites"] += 1
        stats["entries"] += r["n"]
        stats["entries_native"] += n_native
        stats["entries_tail"] += sum(1 for t in r["targets"] if t in tail_blocks and tail_blocks[t][1] != "interp")
        stats["entries_interp"] += sum(1 for t in r["targets"] if t in tail_blocks and tail_blocks[t][1] == "interp")
        kinds = {t: ("label" if t not in tail_blocks else tail_blocks[t][1].split(":")[0]) for t in r["targets"]}
        jl = f.markers.get(r["jcc"], []) if r["jcc"] is not None else []
        guard = "ok" if jl and any(x.lstrip().startswith("br i1") for x in f.body[jl[0]:jl[0] + 40]
                                   if not MARKER.match(x)) else "missing"
        rows.append(dict(site=s, function=f.name, entries=r["n"], native=n_native,
                         tail=sum(1 for v in kinds.values() if v == "tail"),
                         interp=sum(1 for v in kinds.values() if v == "interp"),
                         default_kind=("none" if r["default"] is None else
                                       "label" if r["default"] not in tail_blocks else tail_blocks[r["default"]][1]),
                         index="ssa" if same_block else "alloca", guard=guard,
                         form=classify(old), dup_markers=len(notes.get("dup_markers", ())), status="ok"))

    # ---- 4. tail / interp case blocks (once per function), placed before the closing brace
    if tails_needed:
        extra = []
        for t, (lab, kind) in sorted(tails_needed.items()):
            if lab in f.labels:
                continue
            extra.append(f"{lab}:                                 ; jt target outside this IR function")
            if kind == "interp":
                extra.append(f"  %{lab}_r = call i64 @__x86_interp(i64 {t})")
            else:
                extra.append(f"  %{lab}_r = musttail call i64 @{kind[5:]}()")
            extra.append(f"  ret i64 %{lab}_r")
        f.body.extend(extra)
        f.reindex()
    return rows, need_interp, {kind[5:] for _, kind in tails_needed.values() if kind.startswith("tail:")}


def classify(old):
    txt = "\n".join(old)
    if "__ij_resolve" in txt or "switch" in txt:
        return "resolver-tail"
    if re.search(r"ret i64 %it\d+", txt) or re.search(r"add i64 %ir\d+, 8", txt):
        return "passA-ret"
    if "ret i64 undef" in txt:
        return "decoder-ret"
    return "other"


def process_file(path, out_path, recs_all, stats, corpus_defined=frozenset()):
    with open(path) as fh:
        lines = fh.read().split("\n")
    funcs = find_functions(lines)
    defined = {n for n, _, _ in funcs}
    declared = {DECLARE.match(l).group(1) for l in lines if DECLARE.match(l)}
    # sites present in this file -> owning function (by marker, fallback JT-SITE tag)
    by_func = {}
    want = {r["site"]: r for r in recs_all}
    for n, a, b in funcs:
        for i in range(a, b):
            l = lines[i]
            m = MARKER.match(l) or JTTAG.match(l) or DONE.match(l)
            if m:
                s = int(m.group(1), 16)
                if s in want:
                    lst = by_func.setdefault((n, a, b), [])
                    if want[s] not in lst:
                        lst.append(want[s])
    rows = []
    need_interp = False
    need_tails = set()
    edits = []
    for (n, a, b), recs in by_func.items():
        f = Func(n, lines[a + 1:b])
        res = process_function(f, recs, defined | corpus_defined, stats)
        if isinstance(res, list):     # all already done
            rows += res
            continue
        r, ni, nt = res
        rows += r
        need_interp |= ni
        need_tails |= nt
        edits.append((a, b, f.body))
    if not edits:
        if out_path != path:
            with open(out_path, "w") as fh:
                fh.write("\n".join(lines))
        return rows
    for a, b, body in sorted(edits, reverse=True):
        lines[a + 1:b] = body
    tail = []
    if need_interp and "__x86_interp" not in defined | declared:
        tail.append("declare i64 @__x86_interp(i64)")
    for t in sorted(need_tails):
        if t not in defined | declared:
            tail.append(f"declare i64 @{t}()")
    text = "\n".join(lines)
    if tail:
        text = text.rstrip("\n") + "\n\n" + "\n".join(tail) + "\n"
    d = os.path.dirname(os.path.abspath(out_path))
    fd, tmp = tempfile.mkstemp(suffix=".ll", dir=d)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)
    r = subprocess.run([LLVM_AS, tmp, "-o", "/dev/null"], capture_output=True, text=True)
    if r.returncode != 0:
        bad = tmp + ".bad"
        os.replace(tmp, bad)
        raise JTError(f"{path}: llvm-as failed after rewrite (kept {bad}):\n{r.stderr[:2000]}")
    os.replace(tmp, out_path)
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("inputs", nargs="+")
    ap.add_argument("--out")
    ap.add_argument("--out-dir")
    ap.add_argument("--tables", default=os.path.join(ANALYSIS, "jump-tables.json"))
    ap.add_argument("--report")
    ap.add_argument("--expect", type=int, help="expected number of sites over all inputs (26)")
    a = ap.parse_args()
    if a.out and len(a.inputs) != 1:
        ap.error("--out takes exactly one input")
    recs = load_tables(a.tables)
    stats = dict(sites=0, entries=0, entries_native=0, entries_tail=0, entries_interp=0, splits=0,
                 already=0, alloca_index=0)
    rows = []
    corpus_defined = set()     # piece entries defined in any input file may be tail-called
    for p in a.inputs:
        with open(p) as fh:
            corpus_defined |= {m.group(1) for m in map(DEFINE.match, fh) if m}
    for p in a.inputs:
        out = a.out or (os.path.join(a.out_dir, os.path.basename(p)) if a.out_dir else p)
        rows += process_file(p, out, recs, stats, frozenset(corpus_defined))
    found = {r["site"] for r in rows}
    missing = [f"{r['site']:x}" for r in recs if r["site"] not in found]
    for r in rows:
        if r["status"] == "ok":
            print(f"  site {r['site']:x} {r['function']}: {r['entries']} entries "
                  f"(native {r['native']}, tail {r['tail']}, interp {r['interp']}), default {r['default_kind']}, "
                  f"index {r['index']}, guard {r['guard']}, old tail {r['form']}"
                  + (f", DUPLICATE target markers {r['dup_markers']}" if r["dup_markers"] else ""))
        else:
            print(f"  site {r['site']:x}: {r['status']}")
    print(json.dumps(dict(stats, tables=len(recs), sites_found=len(found), missing=missing)))
    if a.report:
        with open(a.report, "w") as fh:
            json.dump(dict(stats=stats, rows=[dict(x, site=f"{x['site']:x}") for x in rows], missing=missing),
                      fh, indent=1)
    if a.expect is not None and len(found) != a.expect:
        print(f"ERROR: expected {a.expect} sites, found {len(found)}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except JTError as e:
        print(f"pass_jt: ERROR: {e}", file=sys.stderr)
        sys.exit(1)

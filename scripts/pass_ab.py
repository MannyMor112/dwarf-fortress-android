#!/usr/bin/env python3
"""Pass A + Pass B for chocolate-doom (one invocation, two rewrites in order A then B).

Copied from repo scripts/inject_passes.py (OpenTTD). Changes:
  - one module IN -> OUT instead of chunkNN.dec.ll -> passA -> passB; PASS marker makes a rerun a no-op
  - RA of a direct call = marker address + instruction length from analysis/insn-map.tsv (the repo used the next
    marker and fell back to objdump); no objdump calls
  - call regex accepts named SSA values (`%m<hex>_N` from pass_merge) and `@unknown_<stub>` PLT adapters
  - Pass B operand parser rewritten for capstone Intel syntax (`qword ptr [rbx + rax*8 + 0x10]`, `[rip + 0x..]`),
    sites from analysis/indirect-sites.tsv (kind=call, sections .init/.text); the repo parsed AT&T operands from
    analysis/indirect-sites.txt
  - Pass B still emits the raw `inttoptr ... to i64 ()*` + `call` form; pass_f.py routes it through __ij_resolve
    last (skill hard rule 4), exactly as in the repo chain
Pass A: before every direct `call i64 @function_*/@unknown_*()`: rsp -= 8; [rsp] = RA.  `ret i64 undef` -> rsp += 8;
        ret @rax.  (Tail jmps get the push too; fix_tailjmp_push.py / fix_jcc_tail.py repair them, as in the repo.)
Pass B: at each indirect call site marker: compute target (EA before the push), push RA, call, store rax; injected
        before the block terminator; body scan stops at the next marker/label/define.
Usage: pass_ab.py IN.ll OUT.ll
"""
import collections, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lift_common import *

CALL = re.compile(r"^  %[\w.]+ = call i64 @((?:function|unknown)_[0-9a-f]+)\(\)\s*$")
RET_UNDEF = re.compile(r"^  ret i64 undef\s*$")
LABEL = ANYLABEL

def load_sites(kind):
    sites = {}
    for l in open(os.path.join(ANALYSIS, "indirect-sites.tsv")):
        if l.startswith("#"):
            continue
        p = l.rstrip("\n").split("\t")
        if p[2] == kind and p[7] in (".text", ".init", ".fini"):
            sites[B + int(p[0], 16)] = p
    return sites

REG64 = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"}

def parse_intel(op, addr, ilen):
    """('reg', r) | ('mem', base, index, scale, disp)  (disp already absolute for rip-relative)"""
    op = op.strip()
    if op in REG64:
        return ("reg", op)
    m = re.fullmatch(r"(?:qword ptr )?\[(.*)\]", op)
    if not m:
        raise ValueError(op)
    base = index = None
    scale = 1
    disp = 0
    terms = re.findall(r"([+-]?)\s*([^+-]+)", m.group(1))
    for sign, t in terms:
        t = t.strip()
        if "*" in t:
            r, s = t.split("*")
            index, scale = r.strip(), int(s, 0)
        elif t in REG64 or t == "rip":
            if base is None:
                base = t
            else:                   # DF: capstone prints a scale-1 index without "*1": [rdx + rax + 8]
                index, scale = t, 1
        else:
            v = int(t, 0)
            disp += -v if sign == "-" else v
    if base == "rip":
        base = None
        disp += addr + ilen
    return ("mem", base, index, scale, disp)

def emit_ea_load(op, addr, ilen, p):
    """IR lines loading the transfer target of `call/jmp op` into %{p}t"""
    L = []
    q = parse_intel(op, addr, ilen)
    if q[0] == "reg":
        L.append(f"  %{p}t = load i64, i64* @{q[1]}")
        return L
    _, base, index, scale, disp = q
    cur = None
    if base:
        L.append(f"  %{p}b = load i64, i64* @{base}")
        cur = f"%{p}b"
    if index:
        L.append(f"  %{p}x = load i64, i64* @{index}")
        L.append(f"  %{p}xs = mul i64 %{p}x, {scale}")
        if cur:
            L.append(f"  %{p}e = add i64 {cur}, %{p}xs")
            cur = f"%{p}e"
        else:
            cur = f"%{p}xs"
    L.append(f"  %{p}ea = add i64 {cur}, {disp}" if cur else f"  %{p}ea = add i64 0, {disp}")
    L.append(f"  %{p}p = inttoptr i64 %{p}ea to i64*")
    L.append(f"  %{p}t = load i64, i64* %{p}p")
    return L

def pass_a(lines):
    ins = insn_map()
    out = []
    st = collections.Counter()
    uid = 0
    last = None
    for line in lines:
        m = MARKER.match(line)
        if m:
            last = int(m.group(1), 16)
            out.append(line); continue
        m = CALL.match(line)
        if m:
            if last is None or last not in ins:
                print("ERROR: call without marker/insn:", line); sys.exit(3)
            ra = last + ins[last][0]
            uid += 1
            out += [f"  %ia{uid} = load i64, i64* @rsp\n", f"  %ib{uid} = sub i64 %ia{uid}, 8\n",
                    f"  %ic{uid} = inttoptr i64 %ib{uid} to i64*\n", f"  store i64 {ra}, i64* %ic{uid}\n",
                    f"  store i64 %ib{uid}, i64* @rsp\n", line]
            st["A_calls_pushed"] += 1
            st["A_calls_at_" + ins[last][1]] += 1
            continue
        if RET_UNDEF.match(line):
            uid += 1
            out += [f"  %ir{uid} = load i64, i64* @rsp\n", f"  %is{uid} = add i64 %ir{uid}, 8\n",
                    f"  store i64 %is{uid}, i64* @rsp\n", f"  %it{uid} = load i64, i64* @rax\n",
                    f"  ret i64 %it{uid}\n"]
            st["A_rets_fixed"] += 1
            continue
        out.append(line)
    return out, st

def pass_b(lines):
    ins = insn_map()
    sites = load_sites("call")
    out = []
    st = collections.Counter()
    seen = set()
    i, n = 0, len(lines)
    while i < n:
        line = lines[i]
        m = MARKER.match(line)
        if m and int(m.group(1), 16) in sites:
            a = int(m.group(1), 16)
            seen.add(a)
            body = []
            j = i + 1
            while j < n and not (MARKER.match(lines[j]) or DEFINE.match(lines[j]) or LABEL.match(lines[j])
                                 or lines[j].rstrip("\n") == "}"):
                body.append(lines[j]); j += 1
            tidx = next((k for k, l in enumerate(body) if TERM.match(l)), None)
            meaningful = [b for b in body if b.strip() and "store volatile" not in b and not TERM.match(b)]
            if meaningful:
                st["B_weird_sites"] += 1
            ilen, mn, op = ins[a]
            assert mn == "call", (hex(a), mn)
            p = f"jb{a:x}"
            inj = emit_ea_load(op, a, ilen, p)
            inj += [f"  %{p}f = inttoptr i64 %{p}t to i64 ()*", f"  %{p}q = load i64, i64* @rsp",
                    f"  %{p}s = sub i64 %{p}q, 8", f"  %{p}m = inttoptr i64 %{p}s to i64*",
                    f"  store i64 {a + ilen}, i64* %{p}m", f"  store i64 %{p}s, i64* @rsp",
                    f"  %{p}r = call i64 %{p}f()", f"  store i64 %{p}r, i64* @rax"]
            inj = [x + "\n" for x in inj]
            out.append(line)
            if tidx is None:
                out += body + inj
            else:
                out += body[:tidx] + inj + body[tidx:]
            st["B_indirect_calls"] += 1
            i = j
            continue
        out.append(line); i += 1
    missing = sorted(set(sites) - seen)
    st["B_sites_not_in_ir"] = len(missing)
    for a in missing:
        print("  B site without marker:", hex(a))
    return out, st

def run(lines):
    lines, s1 = pass_a(lines)
    lines, s2 = pass_b(lines)
    return lines, {**s1, **s2}

if __name__ == "__main__":
    run_pass("ab", run, sys.argv)

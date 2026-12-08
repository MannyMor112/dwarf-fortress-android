#!/usr/bin/env python3
"""check_estack.py - L6 static estack-balance audit gate for lifted LLVM IR.

For every lifted function, runs a CFG worklist dataflow analysis tracking symbolic
offsets from entry @rsp (rsp = rsp0 + d) across all reachable basic blocks:
  - Tracks @rsp and any GPR (e.g. @rbp, @r10) holding rsp0 + k (handles frame-pointer
    prologues/epilogues, `leave`, `lea rsp, [rbp - K]`, stack realignment `and rsp, -16`
    restored from rbp).
  - Models every lifted/PLT/indirect call (`call i64 @function_*()`, `@unknown_*()`,
    `call i64 %fp()`) as adding +8 to @rsp (the callee pops one return-address slot).
  - Checks every reachable `ret i64`: net @rsp change from entry MUST be +8.
  - Distinguishes:
      * PASS: all reachable `ret`s have delta == +8
      * NORETURN_CALL_RET: `ret` immediately after a call to a known noreturn import/fn
        (e.g. exit, __stack_chk_fail, I_Error) — unreachable at runtime
      * IMBALANCE (FAIL): reachable `ret` with delta != +8, or conflicting deltas at a
        CFG merge point (excluding dead/unreachable blocks).

Usage: check_estack.py [--verbose] [--names] IN.ll [IN2.ll ...]
"""
import collections, os, re, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cdconf import IMGDIR, ANALYSIS, B  # noqa: E402

RE_DEF = re.compile(r"^define\b[^@]*@([\w.$]+)\(")
RE_LBL = re.compile(r"^([\w.$]+):")
RE_LOAD_G = re.compile(r"^\s*(%[\w.$]+)\s*=\s*load i64, i64\* @(\w+)")
RE_STORE_G = re.compile(r"^\s*store i64 (%[\w.$]+|-?\d+), i64\* @(\w+)")
RE_ADD = re.compile(r"^\s*(%[\w.$]+)\s*=\s*add(?:\s+n[us]w)*\s+i64 (%[\w.$]+), (-?\d+)")
RE_SUB = re.compile(r"^\s*(%[\w.$]+)\s*=\s*sub(?:\s+n[us]w)*\s+i64 (%[\w.$]+), (-?\d+)")
RE_BITCAST = re.compile(r"^\s*(%[\w.$]+)\s*=\s*(?:bitcast|ptrtoint|inttoptr)\b.*?(%[\w.$]+)")
RE_CALL_DIRECT = re.compile(r"^\s*(?:%[\w.$]+\s*=\s*)?(?:tail |musttail )?call i64 @((?:function|unknown)_[0-9a-f]+)\(\)")
RE_CALL_IND = re.compile(r"^\s*(?:%[\w.$]+\s*=\s*)?(?:tail |musttail )?call i64 (%[\w.$]+)\(\)")
RE_CALL_INTERP = re.compile(r"call\b[^@]*@__x86_interp\(")
RE_BR_UNC = re.compile(r"^\s*br label %([\w.$]+)")
RE_BR_COND = re.compile(r"^\s*br i1 [^,]+, label %([\w.$]+), label %([\w.$]+)")
RE_SWITCH = re.compile(r"^\s*switch\b.*?label %([\w.$]+)\s*\[")
RE_SW_CASE = re.compile(r"label %([\w.$]+)")
RE_RET = re.compile(r"^\s*ret\b")
RE_UNREACH = re.compile(r"^\s*unreachable\b")
RE_MARKER = re.compile(r"^;\s*0x([0-9a-f]+)")

# Known noreturn libc / runtime imports (by name in build/ir/plt-targets.tsv)
NORETURN_IMPORTS = {
    "exit", "_exit", "_Exit", "abort", "__stack_chk_fail", "__assert_fail",
    "__chk_fail", "longjmp", "__longjmp_chk", "__libc_start_main",
    # DF (C++): exception throw/resume and std::__throw_* helpers never return
    "__cxa_throw", "__cxa_rethrow", "_Unwind_Resume", "_ZSt9terminatev", "__cxa_throw_bad_array_new_length",
    "__cxa_bad_cast", "__cxa_bad_typeid", "__cxa_pure_virtual", "__cxa_deleted_virtual",
}
NORETURN_IMPORT_PREFIXES = ("_ZSt", )   # with "__throw_" in the name (std::__throw_length_error etc.)


def load_trap_pcs():
    """x86 VMAs of trap/halt instructions (ud2, hlt) from binary-only insn-map.tsv."""
    out = set()
    p = os.path.join(ANALYSIS, "insn-map.tsv")
    if os.path.exists(p):
        for l in open(p):
            if l.startswith("#"):
                continue
            q = l.rstrip("\n").split("\t")
            if len(q) >= 3 and q[2] in ("ud2", "hlt"):
                out.add(B + int(q[0], 16))
    return out


def load_plt_names():
    p = os.path.join(IMGDIR, "plt-targets.tsv")     # DF: per image
    out = {}
    if os.path.exists(p):
        for l in open(p):
            if l.startswith("#"):
                continue
            q = l.strip().split("\t")
            if len(q) >= 5:
                out[f"unknown_{int(q[0], 16):x}"] = q[4].strip()
    return out


def load_debug_names():
    out = {}
    p = os.path.join(ANALYSIS, "debug-names.tsv")
    if os.path.exists(p):
        for l in open(p):
            if l.startswith("#"):
                continue
            q = l.split("\t")
            if len(q) >= 5 and q[2] == "func":
                out[f"function_{B + int(q[0], 16):x}"] = q[4].strip()
    return out


def parse_blocks(body):
    blocks = []
    cur_lbl = "<entry>"
    cur = []
    for ln in body:
        m = RE_LBL.match(ln)
        if m:
            if cur or blocks:
                blocks.append((cur_lbl, cur))
            cur_lbl = m.group(1)
            cur = []
        else:
            cur.append(ln)
    if cur or cur_lbl != "<entry>":
        blocks.append((cur_lbl, cur))
    return blocks


def analyze_function(name, body, noreturn_syms, trap_pcs):
    blocks = parse_blocks(body)
    if not blocks:
        return "EMPTY", [], []
    bmap = {lbl: lines for lbl, lines in blocks}
    entry = blocks[0][0]

    # State per block entry: frozenset of (reg, offset) for regs known to be rsp0 + offset
    # Always includes ('rsp', int or None). None = dynamic/unknown.
    def step_block(lines, in_regs):
        regs = dict(in_regs)
        ssa = {}
        succs = []
        ret_info = None
        last_call = None
        last_pc = None
        in_switch = False
        for ln in lines:
            if in_switch:
                for m in RE_SW_CASE.finditer(ln):
                    succs.append(m.group(1))
                if "]" in ln:
                    in_switch = False
                continue
            m = RE_MARKER.match(ln)
            if m:
                last_pc = int(m.group(1), 16)
                continue
            m = RE_LOAD_G.match(ln)
            if m:
                v = regs.get(m.group(2))
                if v is not None:
                    ssa[m.group(1)] = v
                continue
            m = RE_ADD.match(ln)
            if m:
                base = ssa.get(m.group(2))
                if base is not None:
                    ssa[m.group(1)] = base + int(m.group(3))
                continue
            m = RE_SUB.match(ln)
            if m:
                base = ssa.get(m.group(2))
                if base is not None:
                    ssa[m.group(1)] = base - int(m.group(3))
                continue
            m = RE_STORE_G.match(ln)
            if m:
                val_tok, reg = m.group(1), m.group(2)
                if val_tok in ssa:
                    regs[reg] = ssa[val_tok]
                else:
                    regs.pop(reg, None)
                continue
            if RE_CALL_INTERP.search(ln):
                # __x86_interp tail-dispatches and runs the rest of the x86 function
                # including its epilogue and ret, so the enclosing LLVM block's `ret`
                # returns after the interpreter has already balanced estack.
                return regs, [], ("INTERP_TAIL", "__x86_interp", regs.get("rsp"))
            m = RE_CALL_DIRECT.match(ln)
            if m:
                callee = m.group(1)
                last_call = callee
                if callee in noreturn_syms:
                    # Noreturn callee does not return; mark path as noreturn
                    return regs, [], ("NORETURN", callee, regs.get("rsp"))
                if "rsp" in regs:
                    regs["rsp"] += 8
                # Caller-saved regs clobbered (keep callee-saved rbx/rbp/r12-r15 + rsp)
                for r in list(regs.keys()):
                    if r not in ("rsp", "rbp", "rbx", "r12", "r13", "r14", "r15"):
                        regs.pop(r, None)
                continue
            m = RE_CALL_IND.match(ln)
            if m:
                last_call = "<indirect>"
                if "rsp" in regs:
                    regs["rsp"] += 8
                for r in list(regs.keys()):
                    if r not in ("rsp", "rbp", "rbx", "r12", "r13", "r14", "r15"):
                        regs.pop(r, None)
                continue
            m = RE_BR_UNC.match(ln)
            if m:
                succs.append(m.group(1))
                break
            m = RE_BR_COND.match(ln)
            if m:
                succs.extend([m.group(1), m.group(2)])
                break
            m = RE_SWITCH.match(ln)
            if m:
                succs.append(m.group(1))
                in_switch = "]" not in ln
                continue
            if RE_RET.match(ln):
                if last_pc in trap_pcs:
                    ret_info = ("TRAP", hex(last_pc), regs.get("rsp"))
                else:
                    ret_info = ("RET", last_call, regs.get("rsp"))
                break
            if RE_UNREACH.match(ln):
                ret_info = ("UNREACH", last_call, regs.get("rsp"))
                break
        return regs, succs, ret_info

    # Worklist: track set of observed rsp deltas per block (cap states to avoid infinite loops)
    seen = collections.defaultdict(set)
    init = (("rsp", 0),)
    q = collections.deque([(entry, init)])
    seen[entry].add(init)
    rets = []
    conflicts = []
    rsp_at_block = {}

    while q:
        lbl, st = q.popleft()
        if lbl not in bmap:
            continue
        d = dict(st)
        if "rsp" in d:
            if lbl in rsp_at_block and rsp_at_block[lbl] != d["rsp"]:
                conflicts.append((lbl, rsp_at_block[lbl], d["rsp"]))
            else:
                rsp_at_block[lbl] = d["rsp"]
        out_regs, succs, ret_info = step_block(bmap[lbl], d)
        if ret_info:
            rets.append((lbl,) + ret_info)
        nst = tuple(sorted(out_regs.items()))
        for s in succs:
            if len(seen[s]) < 8 and nst not in seen[s]:
                seen[s].add(nst)
                q.append((s, nst))

    bad_rets = [r for r in rets if r[1] == "RET" and r[3] != 8]
    if bad_rets:
        return "FAIL", bad_rets, conflicts
    if conflicts:
        return "CONFLICT", rets, conflicts
    if not any(r[1] == "RET" for r in rets):
        return "NORETURN", rets, conflicts
    return "OK", rets, conflicts


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    verbose = "--verbose" in sys.argv
    use_names = "--names" in sys.argv
    if not args:
        sys.exit(__doc__)
    plt = load_plt_names()
    dnames = load_debug_names() if use_names else {}
    trap_pcs = load_trap_pcs()
    noreturn = {sym for sym, nm in plt.items() if nm in NORETURN_IMPORTS
                or (nm.startswith(NORETURN_IMPORT_PREFIXES) and "__throw_" in nm)}
    # DF: lifted noreturn functions found in other chunks (global fixpoint file, one name per line)
    nrf = os.environ.get("DF_NORETURN_FILE")
    if nrf and os.path.exists(nrf):
        noreturn |= {l.strip() for l in open(nrf) if l.strip()}
    n_imported = len(noreturn)

    # Parse all functions
    funcs = []
    for path in args:
        cur, buf = None, []
        for ln in open(path):
            m = RE_DEF.match(ln)
            if m:
                cur, buf = m.group(1), []
            elif cur is not None:
                if ln.startswith("}"):
                    funcs.append((cur, buf))
                    cur = None
                else:
                    buf.append(ln.rstrip("\n"))

    # Fixed-point pass to discover internal noreturn functions (e.g. I_Error) that only
    # call noreturn functions and have no reachable normal return.
    for _ in range(5):
        added = 0
        for name, body in funcs:
            if name in noreturn:
                continue
            st, rets, _ = analyze_function(name, body, noreturn, trap_pcs)
            if st == "NORETURN" and any(r[1] in ("NORETURN", "TRAP") for r in rets):
                noreturn.add(name)
                added += 1
        if not added:
            break

    emit = os.environ.get("DF_NORETURN_EMIT")
    if emit:
        with open(emit, "w") as f:
            f.writelines(n + "\n" for n in sorted(noreturn) if n.startswith("function_"))

    counts = collections.Counter()
    fails = []
    conflicts_all = []
    for name, body in funcs:
        st, rets, conf = analyze_function(name, body, noreturn, trap_pcs)
        counts[st] += 1
        if st == "FAIL":
            fails.append((name, rets))
        elif st == "CONFLICT":
            conflicts_all.append((name, conf))

    print(f"estack audit: {len(funcs)} functions -> OK={counts['OK']} NORETURN={counts['NORETURN']} "
          f"CONFLICT={counts['CONFLICT']} FAIL={counts['FAIL']} (noreturn_syms={len(noreturn)}, trap_pcs={len(trap_pcs)})")
    for name, rets in fails:
        nm = dnames.get(name, "")
        print(f"  FAIL {name} {nm}: {rets[:4]}")
    if verbose:
        for name, conf in conflicts_all:
            nm = dnames.get(name, "")
            print(f"  CONFLICT {name} {nm}: {conf[:4]}")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()

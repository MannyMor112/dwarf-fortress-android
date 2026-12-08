#!/usr/bin/env python3
"""Detector suite for the skill's later fixer classes, run on one module (read-only; prints counts).

Detector logic copied from these repo scripts (their rewrite halves are only needed where a count is non-zero):
  L2  fix_mcalls.py         direct call with no RA push in the preceding window and not in tail form
  L3  fix_tailjmp_push.py   direct jmp site still lifted as push/call/pop/ret
  L4  fix_jcc_tail.py       label; push; call; br (jcc to another function as call + fall-through)
  L5  fix_jmp.py            direct jmp to an in-function target still a ret block (pop+ret)
  L5x survey_xjmp.py        direct jmp/jcc into the MIDDLE of another function (fix_xjmp2 -> __x86_interp)
  L13 fix_jcc.py / find_dropped_jcc.py   jcc whose group has no `br i1`
  L14 fix_stub_forward.py   ret-only define whose pc is also covered by another define (shadow stub)
  L15 find_shadow_labels.py placeholder `dec_label_pc_X:` + pop+ret while real code for X is in the same function
                            (split into referenced / unreferenced placeholders)
  L17 fix_movsx32.py        (separate script, run with --detect)
  L19 fix_f80*.py           any x86_fp80 use inside a function body
  L10 pass_f.py             raw `inttoptr ... to i64 ()*` not via __ij_resolve
  L18 fix_regbank.py        `internal global` register-bank definitions left in the module
Changes vs repo: insn-map driven (no objdump), function-scoped, one module, read-only.
Usage: fix_detectors.py IN.ll
"""
import collections, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lift_common import *

PUSH_SUB = re.compile(r'^\s*%[\w.$]+ = sub i64 %[\w.$]+, 8$')
PUSH_STORE_VAL = re.compile(r'^\s*store i64 \d+, i64\* %[\w.$]+$')
PUSH_STORE_RSP = re.compile(r'^\s*store i64 %[\w.$]+, i64\* @rsp$')
CALL = re.compile(r'^\s*(%[\w.$]+) = (?:musttail )?call i64 @((?:function|unknown)_[0-9a-f]+)\(\)\s*$')
POPRET = [re.compile(x) for x in (r'^\s+%ir\d+ = load i64, i64\* @rsp', r'^\s+%is\d+ = add i64 %ir\d+, 8',
                                  r'^\s+store i64 %is\d+, i64\* @rsp', r'^\s+%it\d+ = load i64, i64\* @rax',
                                  r'^\s+ret i64 %it\d+')]

def is_popret(b, i):
    return i + 5 <= len(b) and all(POPRET[k].match(b[i + k]) for k in range(5))

def main(path):
    L = [l.rstrip("\n") for l in read_lines(path)]
    ins = insn_map()
    funcs = load_funclist()
    st = collections.Counter()
    ex = collections.defaultdict(list)
    defs = split_functions(L)
    starts = {}
    for name, fi, fj in defs:
        m = DECLBL.match(L[fi + 1]) if fi + 1 < len(L) else None
        if m: starts[name] = int(m.group(2), 16)
    allmarks = collections.Counter()
    startset = set(starts.values())
    for name, fi, fj in defs:
        b = L[fi:fj + 1]
        marks = {}
        for k, l in enumerate(b):
            m = MARKER.match(l)
            if m:
                marks[int(m.group(1), 16)] = k; allmarks[int(m.group(1), 16)] += 1
        # L2 / L3 / L4
        for k, l in enumerate(b):
            m = CALL.match(l)
            if not m:
                continue
            w = b[max(0, k - 10):k]
            pushed = any(PUSH_SUB.match(x) for x in w) and any(PUSH_STORE_VAL.match(x) for x in w) and \
                any(PUSH_STORE_RSP.match(x) for x in w)
            j = k + 1
            if j < len(b) and re.match(r'^\s+store i64 %[\w.$]+, i64\* @rax', b[j]): j += 1
            tail = j < len(b) and (re.match(r'^\s+ret i64 ' + re.escape(m.group(1)), b[j]) or
                                   (re.match(r'^\s+%it\d+ = load i64, i64\* @rax', b[j]) and b[j + 1].strip().startswith("ret i64")))
            if not pushed and not tail:
                st["L2_call_without_push"] += 1; ex["L2"].append((name, k))
            if pushed and j < len(b) and is_popret(b, j):
                kk = k
                while kk > 0 and not MARKER.match(b[kk]):
                    kk -= 1
                mn = ins.get(int(MARKER.match(b[kk]).group(1), 16), (0, "?", ""))[1] if kk > 0 else "?"
                if mn == "jmp":
                    st["L3_tail_push_call_pop_ret"] += 1; ex["L3"].append((name, k))
                else:   # a real call as the last instruction of a function (noreturn callee): correct as lifted
                    st["info_call_then_ret_at_" + mn] += 1
            if pushed and j < len(b) and b[j].startswith("  br label %") and ANYLABEL.match(b[k - 6] if k >= 6 else ""):
                st["L4_jcc_call_fallthrough"] += 1; ex["L4"].append((name, k))
        # L5 / L5x / L13
        for a, k in marks.items():
            dt = direct_target(a)
            if not dt or dt[0] == "call":
                continue
            kind, t = dt
            e = k + 1
            while e < len(b) and not MARKER.match(b[e]):
                e += 1
            g = b[k + 1:e]
            term = next((x for x, l in enumerate(g) if TERM.match(l) or POPRET[0].match(l)), None)
            if t not in marks:
                if t not in startset:
                    if any(fs < t < fe for _, fs, fe in funcs):
                        st["L5x_jump_into_other_function_body"] += 1; ex["L5x"].append((name, hex(a)))
                continue
            if kind == "jmp" and term is not None and POPRET[0].match(g[term]) and \
                    not any(CALL.match(x) for x in g[:term]):
                st["L5_local_jmp_as_ret"] += 1; ex["L5"].append((name, hex(a)))
            if kind == "jcc" and not any(x.startswith("  br i1") for x in g):
                st["L13_dropped_jcc"] += 1; ex["L13"].append((name, hex(a)))
        # L15
        refs = collections.Counter(re.findall(r'label %(dec_label_pc_[0-9a-f]+)', "\n".join(b)))
        for k, l in enumerate(b):
            m = DECLBL.match(l)
            if not m:
                continue
            j = k + 1
            while j < len(b) and not b[j].strip():
                j += 1
            if is_popret(b, j) and int(m.group(2), 16) in marks:
                key = "L15_shadow_placeholder_referenced" if refs[m.group(1)] else "L15_shadow_placeholder_unreferenced"
                st[key] += 1; ex[key].append((name, m.group(1)))
            elif is_popret(b, j) and int(m.group(2), 16) not in marks and refs[m.group(1)]:
                st["L15b_placeholder_for_code_outside_function_referenced"] += 1
                ex["L15b"].append((name, m.group(1)))
        # L19
        if any("x86_fp80" in l for l in b):
            st["L19_fp80_functions"] += 1
        if any(re.search(r"inttoptr i64 %[\w.$]+ to i64 \(\)\*", l) for l in b):
            st["L10_raw_indirect"] += 1
    # L14: ret-only defines whose start pc also appears as a marker in another define
    for name, fi, fj in defs:
        body = [l for l in L[fi + 1:fj] if l.strip() and not l.startswith(";") and not STOREPC.match(l)]
        if len(body) <= 7 and any(l.strip().startswith("ret ") for l in body) and not any(" call " in l for l in body):
            st["ret_only_defines"] += 1
            pc = starts.get(name)
            if pc is not None and allmarks[pc] > 1:
                st["L14_ret_stub_shadowing_real_code"] += 1; ex["L14"].append(name)
    st["L18_internal_bank_globals"] = sum(1 for l in L if re.match(r"^@\w+ = internal global", l))
    for k in sorted(set(st) | {"L2_call_without_push", "L3_tail_push_call_pop_ret", "L4_jcc_call_fallthrough",
                               "L5_local_jmp_as_ret", "L5x_jump_into_other_function_body", "L13_dropped_jcc",
                               "L14_ret_stub_shadowing_real_code", "L15_shadow_placeholder_referenced",
                               "L19_fp80_functions", "L10_raw_indirect"}):
        short = k.split("_")[0]
        print(f"{k}={st[k]}", ex.get(k, ex.get(short, []))[:4])

if __name__ == "__main__":
    main(sys.argv[1])

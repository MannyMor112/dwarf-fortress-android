#!/usr/bin/env python3
"""Pass C for chocolate-doom: indirect jmp sites -> resolver tail.

Copied from repo scripts/pass_c.py (OpenTTD). Changes:
  - sites from analysis/indirect-sites.tsv (kind=jmp, .text): 41 tail jmps through registers/memory + 26 PIC
    jump-table `notrack jmp reg` sites (analysis/jump-tables.json); operands parsed from capstone Intel syntax
    (parser shared with pass_ab.py)
  - NO switch: the repo emitted `switch` over absolute-table entries plus every label of the function. Here every
    site gets the generic resolver tail only (task decision 2026-11-30: a separate PIC jump-table pass, class L12,
    replaces the 26 table sites later). Each table site is tagged `; JT-SITE 0x<B+site>` (other sites
    `; IJMP-SITE 0x<B+site>`) on the line after its `; 0x` marker so the replacement pass can find it.
  - Pass D (cross-chunk unknown_ renames) dropped: single module, every direct target is a define or a PLT adapter
  - spurious Pass A pop+ret at the site (decoder modeled the jmp as `ret undef`) is removed, as in the repo
Form:  %jc<a>t = <target>; %jc<a>rf = call i64* @__ij_resolve(i64 %jc<a>t); bitcast; musttail call; ret
(x86 jmp = same frame: no push; the target pops our incoming return slot.)
Usage: pass_c.py IN.ll OUT.ll
"""
import collections, json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lift_common import *
from pass_ab import emit_ea_load, load_sites

POP = [re.compile(x) for x in (r"^  %ir\d+ = load i64, i64\* @rsp$", r"^  %is\d+ = add i64 %ir\d+, 8$",
                               r"^  store i64 %is\d+, i64\* @rsp$", r"^  %it\d+ = load i64, i64\* @rax$",
                               r"^  ret i64 %it\d+$")]

def run(lines):
    ins = insn_map()
    sites = load_sites("jmp")
    jt = {B + int(t["site"], 16) for t in json.load(open(os.path.join(ANALYSIS, "jump-tables.json")))["tables"]}
    st = collections.Counter()
    out = []
    seen = set()
    i, n = 0, len(lines)
    while i < n:
        m = MARKER.match(lines[i])
        if not (m and int(m.group(1), 16) in sites):
            out.append(lines[i]); i += 1; continue
        a = int(m.group(1), 16)
        seen.add(a)
        out.append(lines[i]); i += 1
        tag = "JT-SITE" if a in jt else "IJMP-SITE"
        out.append(f"; {tag} 0x{a:x}\n")
        if i < n and STOREPC.match(lines[i]):
            out.append(lines[i]); i += 1
        body = []
        while i < n and not (MARKER.match(lines[i]) or ANYLABEL.match(lines[i]) or lines[i].rstrip("\n") == "}"):
            body.append(lines[i]); i += 1
        stripped = [l.rstrip("\n") for l in body if l.strip()]
        if len(stripped) == 5 and all(POP[k].match(stripped[k]) for k in range(5)):
            st["spurious_pops_removed"] += 1
        elif stripped and any(re.match(r"^  %\d+ = call i64 @(function|unknown)_[0-9a-f]+\(\)$", x) for x in stripped):
            # DF: the decoder constant-propagated the jmp register and modeled `jmp reg` as a direct call (+ Pass A
            # push / pop-ret). Ignore its guess: numbered SSA defs become dummies (slot numbering kept), everything
            # else is dropped, and the generic resolver tail below uses the real register value.
            for x in stripped:
                d = re.match(r"^  (%\d+) = (?:call|load|add|sub|inttoptr|zext|trunc) (i64|i32|i64\*)\b", x)
                if d:
                    if d.group(2) == "i64*":
                        out.append(f"  {d.group(1)} = inttoptr i64 0 to i64*\n")
                    else:
                        out.append(f"  {d.group(1)} = add {d.group(2)} 0, 0\n")
                elif re.match(r"^  %\d+ = ", x):
                    print(f"ERROR: unexpected numbered def at decoder-resolved jmp site {a:x}: {x}"); sys.exit(3)
            st["decoder_resolved_ijmp_replaced"] += 1
        else:
            print(f"ERROR: unexpected IR at jmp site {a:x}: {stripped[:6]}"); sys.exit(3)
        ilen, mn, op = ins[a]
        assert mn == "jmp", (hex(a), mn)
        p = f"jc{a:x}"
        L = emit_ea_load(op, a, ilen, p)
        L += [f"  %{p}rf = call i64* @__ij_resolve(i64 %{p}t)", f"  %{p}rp = bitcast i64* %{p}rf to i64 ()*",
              f"  %{p}rr = musttail call i64 %{p}rp()", f"  ret i64 %{p}rr", ""]
        out += [x + "\n" for x in L]
        st["jt_sites" if a in jt else "tail_sites"] += 1
    miss = sorted(set(sites) - seen)
    st["sites_not_in_ir"] = len(miss)
    for a in miss:
        print("  site without marker", hex(a))
    if not any(l.startswith("declare i64* @__ij_resolve(") for l in out):
        out.append("declare i64* @__ij_resolve(i64)\n")
    return out, dict(st)

if __name__ == "__main__":
    run_pass("c", run, sys.argv)

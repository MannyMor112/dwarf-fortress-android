#!/usr/bin/env python3
"""pass_chunkfix (DF, new; replaces chocolate-doom pass_plt.py for chunked selected-range lifts).
mini_lifter in MINI_LIFTER_SELECTED mode emits, for every call/jmp target outside the selected ranges, a stub
`define i64 @function_X() { dec_label_pc_X: ret i64 undef }` (plus `@entry_point`). This pass:
  - drops those stubs (any define that is not a listed function and not inside a listed function's range; it must be
    the 1-block `ret i64 undef` form, otherwise hard error)
  - renames references to PLT stubs (PLT_LO <= X < PLT_HI) `@function_X` -> `@unknown_X` (runtime adapters) and
    declares them
  - drops decoder-made pieces that start in the middle of an instruction (not in the binary's insn map) and are not
    referenced (seen: function_4934b1 in chunk 5, garbage decode); referenced ones are a hard error
  - keeps references to other chunks' functions as `@function_X` and declares them (`declare i64 @function_X()`)
Usage: pass_chunkfix.py IN.ll OUT.ll   (DF_CHUNK_DIR set; reads <chunk>/funclist.txt)
"""
import bisect, collections, re, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lift_common import *

def run(lines):
    funcs = load_funclist()
    listed = {n for n, _, _ in funcs}
    starts = [s for _, s, _ in funcs]
    def inside(a):
        k = bisect.bisect_right(starts, a) - 1
        return k >= 0 and funcs[k][1] <= a < funcs[k][2]
    defs = split_functions(lines)
    ins = insn_map()
    misaligned = set()
    drop, dropped = set(), set()
    st = collections.Counter()
    for name, i, j in defs:
        if name in listed:
            continue
        m = re.fullmatch(r"function_([0-9a-f]+)", name)
        if m and inside(int(m.group(1), 16)):
            if int(m.group(1), 16) not in ins:        # piece starting mid-instruction (decoder guess): drop if unused
                misaligned.add(name); drop.update(range(i, j + 1)); dropped.add(name)
                st["misaligned_pieces_dropped"] += 1
            continue                                  # decoder piece inside a listed function: pass_merge
        body = [l.strip() for l in lines[i + 1:j] if l.strip()]
        if not (len(body) == 2 and body[0].endswith(":") and body[1] == "ret i64 undef"):
            print(f"ERROR: unexpected non-stub define outside the selection: {name}: {body[:4]}"); sys.exit(3)
        drop.update(range(i, j + 1)); dropped.add(name); st["stubs_dropped"] += 1
    out = [l for k, l in enumerate(lines) if k not in drop]
    # DF: the decoder computes the target of an operand-size-prefixed call (TLS GD: `data16 data16 rex.W call
    # __tls_get_addr@PLT`) in 32 bits, so B + v becomes v for rebased images (gsrc: unknown_38240 for 0x2000038240).
    if B >= (1 << 32):
        trunc = re.compile(r"@(function|unknown)_([0-9a-f]+)\(")
        def fixt(m):
            v = int(m.group(2), 16)
            if v < (1 << 32):
                st["truncated_targets_rebased"] += 1
                return f"@{m.group(1)}_{B + v:x}("
            return m.group(0)
        out = [trunc.sub(fixt, l) if ("@unknown_" in l or "@function_" in l) else l for l in out]
        out = [l for l in out if not re.match(r"^declare i64 @(function|unknown)_[0-9a-f]{1,8}\(\)", l)]
    if misaligned:
        txt = "".join(out)
        used = [n for n in misaligned if f"@{n}(" in txt]
        if used:
            print("ERROR: misaligned decoder pieces are referenced:", used[:10]); sys.exit(3)
    defined = {n for n, _, _ in defs} - dropped
    ref = re.compile(r"@function_([0-9a-f]+)\(")
    plt_used, ext_used = set(), set()
    def sub(m):
        a = int(m.group(1), 16)
        name = f"function_{a:x}"
        if name in defined:
            return m.group(0)
        if B + PLT_LO <= a < B + PLT_HI:
            plt_used.add(a); st["refs_to_plt"] += 1
            return f"@unknown_{a:x}("
        ext_used.add(a); st["refs_to_other_chunks"] += 1
        return m.group(0)
    for k, l in enumerate(out):
        if "@function_" in l and not l.startswith("define "):
            out[k] = ref.sub(sub, l)
    for l in out:                       # unknown_ references emitted by the decoder itself (rebased above)
        for m in re.finditer(r"@unknown_([0-9a-f]+)\(", l):
            if not l.startswith("declare "):
                plt_used.add(int(m.group(1), 16))
    out = [l for l in out if not re.match(r"^declare i64 @unknown_[0-9a-f]+\(\)", l)]
    out.append("\n; DF chunk externals: PLT adapters (runtime) and functions lifted in other chunks\n")
    for a in sorted(plt_used):
        out.append(f"declare i64 @unknown_{a:x}()\n")
    for a in sorted(ext_used):
        out.append(f"declare i64 @function_{a:x}()\n")
    st["plt_targets"] = len(plt_used); st["external_functions"] = len(ext_used)
    return out, st

if __name__ == "__main__":
    run_pass("chunkfix", run, sys.argv)

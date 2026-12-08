#!/usr/bin/env python3
"""fix_idiv_sext.py - signed division with a zero-extended divisor (FUZZ job; NEW class, proposed L25).

Defect (found by scripts/fuzz_fn.py on FixedDiv 0x26da0): the decoder lifts x86 `idiv r/m32` as
    %d  = zext i32 <divisor> to i64          ; must be sext
    %q  = sdiv i64 <edx:eax>, %d
    %r  = srem i64 <edx:eax>, %d
and `idiv r/m64` the same way with i64 -> i128. For a negative divisor the 2N-bit sdiv sees a large positive
number: quotient/remainder are wrong (FixedDiv(a, b<0) returns 0 instead of the quotient). `div` (udiv/urem) is
correct with zext and is not touched.

Rewrite (function-scoped, SSA-safe, idempotent): for every `sdiv`/`srem` whose divisor is an SSA value defined in
the same function by `zext iK %s to iN` with N == 2K, insert `%fzsx_<n> = sext iK %s to iN` immediately before the
division and use it as the divisor. Named (non-numeric) values do not disturb the numbering. A re-run finds no
zext divisors (the operand is now a sext) -> 0 rewrites.
Usage: fix_idiv_sext.py IN.ll OUT.ll     (verify-then-write with llvm-as-14; prints counts)
       fix_idiv_sext.py --detect IN.ll   (read only: count sites, list functions)
"""
import os, re, subprocess, sys, tempfile

DIV = re.compile(r"^(\s*%[\w.]+ = )(sdiv|srem) (i\d+) (%[\w.]+|-?\d+), (%[\w.]+)\s*$")
ZEXT = re.compile(r"^\s*(%[\w.]+) = zext (i\d+) (%[\w.]+|-?\d+) to (i\d+)\s*$")
DEF = re.compile(r"^\s*(%[\w.]+) = ")
FN = re.compile(r"^define .*@([\w.$]+)\(")


def process(lines, fix):
    out, sites, funcs, other = [], 0, {}, 0
    i, n, k = 0, len(lines), 0
    while i < n:
        l = lines[i]
        m = FN.match(l)
        if not m:
            out.append(l); i += 1; continue
        name = m.group(1)
        j = i
        while not lines[j].startswith("}"):
            j += 1
        body = lines[i:j + 1]
        zx = {}
        for b in body:
            z = ZEXT.match(b)
            if z:
                zx[z.group(1)] = (z.group(2), z.group(3), z.group(4))
        nb = []
        for b in body:
            d = DIV.match(b)
            if d and d.group(5) in zx:
                st, src, dt = zx[d.group(5)]
                if int(dt[1:]) == 2 * int(st[1:]) and dt == d.group(3):
                    sites += 1
                    funcs[name] = funcs.get(name, 0) + 1
                    if fix:
                        k += 1
                        nm = f"%fzsx_{k}"
                        nb.append(f"  {nm} = sext {st} {src} to {dt}")
                        b = f"{d.group(1)}{d.group(2)} {d.group(3)} {d.group(4)}, {nm}"
                else:
                    other += 1
            nb.append(b)
        out += nb
        i = j + 1
    return out, sites, funcs, other


def main():
    if sys.argv[1] == "--detect":
        lines = open(sys.argv[2]).read().split("\n")
        _, sites, funcs, other = process(lines, False)
        tot = sum(1 for l in lines if DIV.match(l))
        print(f"L25-candidate (sdiv/srem with zext divisor): {sites} sites in {len(funcs)} functions; "
              f"{tot} sdiv/srem total; {other} zext divisors of non-double width")
        for f, c in sorted(funcs.items()):
            print(f"  {f}\t{c}")
        return 0
    src, dst = sys.argv[1], sys.argv[2]
    lines = open(src).read().split("\n")
    out, sites, funcs, other = process(lines, True)
    with tempfile.NamedTemporaryFile("w", suffix=".ll", delete=False, dir=os.path.dirname(os.path.abspath(dst))) as t:
        t.write("\n".join(out))
        tmp = t.name
    r = subprocess.run(["llvm-as-14", tmp, "-o", "/dev/null"], capture_output=True, text=True)
    if r.returncode:
        os.unlink(tmp)
        print("llvm-as-14 FAILED, nothing written:\n" + r.stderr[:2000])
        return 1
    os.replace(tmp, dst)
    print(f"fix_idiv_sext: rewrote {sites} sdiv/srem divisors in {len(funcs)} functions -> {dst} (llvm-as-14 OK)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

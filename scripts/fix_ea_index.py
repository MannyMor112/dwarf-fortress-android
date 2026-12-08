#!/usr/bin/env python3
"""fix_ea_index.py - repair effective addresses that lost their base register in pass_ab before its EA-parser fix
(capstone prints a scale-1 index without "*1": `[rdx + rax + 8]` was parsed as `[rax + 8]`; DEVLOG 2026-12-06 18:40,
skill class L30). The parser is fixed for new lifts, but chunks whose final.ll predates the fix keep the wrong IR, and
the earlier hand patch lived only in a deleted intermediate (DEVLOG 2026-12-07: the -O1 rebuild from final.ll crashed
at 0x20b585c with addr = rax + 8).

Function-scoped, idempotent (a site already carrying the `.ea_base` value is skipped), verify-then-write (llvm-as-14).
Sites: (vma, base register) checked against the original disassembly by the caller (DEVLOG).
Usage: fix_ea_index.py <in.ll> <out.ll>
"""
import os, re, subprocess, sys, tempfile

SITES = {0x20b585c: "rdx"}          # dwarfort: call qword ptr [rdx + rax + 8]


def main():
    src, dst = sys.argv[1], sys.argv[2]
    text = open(src).read()
    fixed = skipped = 0
    for vma, base in SITES.items():
        tag = f"jb{vma:x}"
        if f"%{tag}.ea_base" in text:
            skipped += 1
            continue
        # `%jbXea = add i64 %jbXb, DISP` where %jbXb = load @rax (the index) -> add the lost base register
        pat = re.compile(rf"(  %{tag}ea = add i64 %{tag}b, (-?\d+)\n)")
        m = pat.search(text)
        if not m:
            continue
        new = (f"  %{tag}.ea_base = load i64, i64* @{base}\n"
               f"  %{tag}.ea_sum = add i64 %{tag}b, %{tag}.ea_base\n"
               f"  %{tag}ea = add i64 %{tag}.ea_sum, {m.group(2)}\n")
        text = text[:m.start()] + new + text[m.end():]
        fixed += 1
    print(f"fix_ea_index: fixed {fixed}, already fixed {skipped}, sites {len(SITES)}")
    fd, tmp = tempfile.mkstemp(suffix=".ll", dir=os.path.dirname(os.path.abspath(dst)))
    with os.fdopen(fd, "w") as f:
        f.write(text)
    r = subprocess.run(["llvm-as-14", "-o", "/dev/null", tmp], capture_output=True, text=True)
    if r.returncode:
        os.remove(tmp)
        sys.exit("llvm-as failed: " + r.stderr[:2000])
    os.replace(tmp, dst)


if __name__ == "__main__":
    main()

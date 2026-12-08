#!/usr/bin/env python3
"""canon_asm (DF, NEW): per-module decoder helper names -> canonical names shared by all chunks.
The decoder names helpers `__asm_<mn>[.N]` with a module-local `.N` per signature, so with 24 chunk modules one exact
name means different signatures in different modules (first link: 25 CONFLICTs, e.g. __asm_movd.3). Every declare
and call of `@__asm_X` is renamed to `@cdx.<base>.<sigtag>` - the canonical wrapper scripts/gen_intrinsics.py defines
for that (base, signature) - so no alias is needed. Verify-then-write, idempotent (no __asm_ left = no-op).
Usage: canon_asm.py MOD.ll [MOD2.ll ...]   (in place)
"""
import os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_intrinsics import baseof, canon_name
from lift_common import verify_write

DECL = re.compile(r"^declare (?:hidden )?(.+?) @(__asm_[\w.]+)\((.*)\)(.*)$")

def main():
    for p in sys.argv[1:]:
        L = open(p).readlines()
        ren, decls = {}, {}
        for l in L:
            m = DECL.match(l.rstrip("\n"))
            if m:
                ret, name, args = m.group(1).strip(), m.group(2), m.group(3)
                at = [a.strip() for a in args.split(",") if a.strip()]
                new = "df_cpuid" if baseof(name) == "cpuid" else canon_name(baseof(name), ret, at)   # src/cpuid.ll
                ren[name] = new
                decls[new] = f"declare hidden {ret} @{new}({args}){m.group(4)}\n"
        if not ren:
            print(f"canon_asm: {p}: nothing to do"); continue
        pat = re.compile(r"@(__asm_[\w.]+)(?=\()")
        out, seen = [], set()
        for l in L:
            m = DECL.match(l.rstrip("\n"))
            if m:
                new = ren[m.group(2)]
                if new not in seen:
                    out.append(decls[new]); seen.add(new)
                continue
            out.append(pat.sub(lambda mm: "@" + ren[mm.group(1)] if mm.group(1) in ren else mm.group(0), l))
        # cpuid: the decoder made one identical named struct per call site (%0, %1, ...): use the literal type
        q4 = {m.group(1) for l in out for m in [re.match(r"^(%[\w.]+) = type \{ i32, i32, i32, i32 \}\s*$", l)] if m}
        if "df_cpuid" in seen and q4:
            LIT = "{ i32, i32, i32, i32 }"
            cre = re.compile(r"(call |declare hidden )(%[\w.]+)( @df_cpuid\()")
            xre = re.compile(r"extractvalue (%[\w.]+) ")
            out = [xre.sub(lambda mm: f"extractvalue {LIT} " if mm.group(1) in q4 else mm.group(0),
                           cre.sub(lambda mm: mm.group(1) + (LIT if mm.group(2) in q4 else mm.group(2)) + mm.group(3), l))
                   for l in out]
        left = sum(1 for l in out if "@__asm_" in l)
        if left:
            print(f"ERROR: {p}: {left} __asm_ references without a declare"); sys.exit(3)
        verify_write(out, p)
        print(f"canon_asm: {p}: {len(ren)} names -> {len(seen)} canonical")

if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""DF: PLT stub -> import table for dwarfort (CET layout: .plt.sec and .plt.got stubs are 16 bytes,
`endbr64; [bnd] jmp qword ptr [rip+disp]`). Binary only (.rela.plt / .rela.dyn + .dynsym).
Writes build/ir/plt-targets.tsv (stub, adapter symbol, GOT slot, reloc, import) - the path check_estack.py and the
adapter generator read.  Usage: gen_plt_targets.py
"""
import os, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dfconf import IRDIR, TARGETS
from elftools.elf.elffile import ELFFile

def main():
    img = sys.argv[sys.argv.index("--image") + 1] if "--image" in sys.argv else "df"
    T = TARGETS[img]; BIN = T["bin"]; B = T["B"]
    data = open(BIN, "rb").read()
    elf = ELFFile(open(BIN, "rb"))
    loads = [(g["p_vaddr"], g["p_vaddr"] + g["p_filesz"], g["p_offset"]) for g in elf.iter_segments() if g["p_type"] == "PT_LOAD"]
    def foff(v):
        return next(o + v - lo for lo, hi, o in loads if lo <= v < hi)
    dynsym = elf.get_section_by_name(".dynsym")
    slot2sym = {}
    for secname in (".rela.plt", ".rela.dyn"):
        for r in elf.get_section_by_name(secname).iter_relocations():
            t = r["r_info_type"]
            if t in (6, 7):
                slot2sym[r["r_offset"]] = (dynsym.get_symbol(r["r_info_sym"]).name, "JUMP_SLOT" if t == 7 else "GLOB_DAT")
    rows = []
    has_sec = elf.get_section_by_name(".plt.sec") is not None
    plan = [(".plt.sec", 16, 0)] if has_sec else [(".plt", 16, 1)]    # CET: calls go to .plt.sec; else .plt (skip PLT0)
    pg = elf.get_section_by_name(".plt.got")
    if pg is not None:
        plan.append((".plt.got", 16 if has_sec else 8, 0))
    for secname, stride, skip in plan:
        sec = elf.get_section_by_name(secname)
        a0, n = sec["sh_addr"], sec["sh_size"] // stride
        for k in range(skip, n):
            s = a0 + stride * k
            off = foff(s)
            q = off
            if data[q:q + 4] == b"\xf3\x0f\x1e\xfa":
                q += 4                                  # endbr64
            if data[q] == 0xf2:
                q += 1                                  # bnd
            assert data[q] == 0xff and data[q + 1] == 0x25, (secname, hex(s), data[off:off + 16].hex())
            disp = struct.unpack_from("<i", data, q + 2)[0]
            slot = (q + 6 - off + s) + disp
            sym, ty = slot2sym[slot]
            rows.append((s, slot, ty, sym))
    d = os.path.join(IRDIR, img); os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "plt-targets.tsv"), "w") as f:
        f.write("# stub(B+v)\tadapter symbol\tGOT slot(B+v)\treloc\timport\n")
        for s, slot, ty, sym in rows:
            f.write(f"0x{B+s:x}\tunknown_{B+s:x}\t0x{B+slot:x}\t{ty}\t{sym}\n")
    print(f"plt-targets[{img}]: {len(rows)} stubs ({sum(1 for r in rows if r[2]=='JUMP_SLOT')} JUMP_SLOT)")

if __name__ == "__main__":
    main()

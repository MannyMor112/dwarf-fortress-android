#!/usr/bin/env python3
"""gen_link.py - static "dynamic linker" for the four lifted x86 images (DF runtime generator; DEVLOG 2026-12-06).

Every image base is fixed (dfconf.TARGETS: dwarfort B=0 at its ET_EXEC VMAs, libg_src_lib.so 0x2000000000,
libstdc++ 0x2100000000, libgcc_s 0x2200000000), so everything except native (ARM) addresses is resolved HERE and
baked into the image blobs. Symbol lookup follows the ELF global scope: dwarfort, libg_src_lib.so, libstdc++,
libgcc_s, then native libraries (libc/libm/SDL2/SDL2_image + FMOD stubs). Binary-only inputs (ELF headers, .dynsym,
.rela.*, .gnu.version).

Relocations:
  RELATIVE                  -> B + addend
  64 / GLOB_DAT / JUMP_SLOT -> lifted definition: B_J + st_value (+ addend for 64)
                               native function k: IMPV(k) = 0x2300000000 + 16*k (resolver -> adapter k)
                               native data: runtime fixup DLSYM (pointer to the native object) | weak undef: 0
  COPY (dwarfort)           -> bytes copied from the defining lifted image (after it was relocated) | native: runtime
  TPOFF64                   -> tls_off[module] + st_value + addend   (x86-64 variant II, TP = &__tls_arena[0x8000])
  DTPMOD64 / DTPOFF64       -> module id / st_value + addend          (__tls_get_addr shim: TP + tls_off[m] + off)
Libraries are relocated before the executable (COPY reads relocated library data), like ld.so.

Outputs:
  build/run/img_<name>.bin        file bytes of every PT_LOAD placed at (vaddr - lo), relocated
  src/gen/link_gen.c              image table, native fixups, init/fini arrays, TLS layout, import names, IMPV base
  src/gen/link_gen.h              constants (entry, main lookup helpers)
  src/gen/plt_entries.S           `unknown_<stub VMA>` for every PLT stub of every image (lifted IR calls these):
                                  lifted target -> `b function_<VMA>`; native k -> adapter body; raw shim -> `b __x86raw_<n>`
  build/run/plt-map.tsv           stub VMA, image, import, resolution (for the resolver table and humans)
  build/run/impv.tsv              native import index, name, IMPV, kind
Usage: gen_link.py
"""
import collections
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dfconf import ROOT, TARGETS  # noqa: E402
from elftools.elf.elffile import ELFFile  # noqa: E402
from elftools.elf.relocation import RelocationSection  # noqa: E402

ORDER = ["df", "gsrc", "stdcxx", "gcc_s"]        # ELF global lookup scope (exe first)
RELOC_ORDER = ["gcc_s", "stdcxx", "gsrc", "df"]  # libraries first, executable last (COPY)
IMPV_BASE = 0x2300000000
TPOFF_ARENA = 0x8000
RUN = os.path.join(ROOT, "build/run")
DEFAULT_IMG_DIR = RUN
GEN = os.path.join(ROOT, "src/gen")

# native imports whose x86 ABI needs the raw register state or a lifted-convention emulation (src/x86raw.c)
RAW = {
    "__libc_start_main", "__tls_get_addr", "__cxa_finalize", "__cxa_atexit", "__cxa_thread_atexit_impl",
    "atexit", "__printf_chk", "__fprintf_chk", "__sprintf_chk", "__snprintf_chk", "printf", "fprintf", "sprintf",
    "snprintf", "__isoc99_sscanf", "sscanf", "__isoc99_fscanf", "__isoc23_sscanf", "__isoc23_strtol",
    "_setjmp", "__longjmp_chk", "_dl_find_object", "dl_iterate_phdr", "__register_frame_info", "__deregister_frame_info",
}
WEAK_ZERO = {"_ITM_RU1", "_ITM_RU8", "_ITM_addUserCommitAction", "_ITM_deregisterTMCloneTable", "_ITM_memcpyRnWt",
             "_ITM_memcpyRtWn", "_ITM_registerTMCloneTable", "_ZGTtdlPv", "_ZGTtnam", "__gmon_start__"}


class Image:
    def __init__(self, name):
        t = TARGETS[name]
        self.name, self.B, self.path = name, t["B"], t["bin"]
        self.data = open(self.path, "rb").read()
        self.elf = ELFFile(open(self.path, "rb"))
        self.loads = [s for s in self.elf.iter_segments() if s["p_type"] == "PT_LOAD"]
        self.lo = self.loads[0]["p_vaddr"] & ~0xfff
        self.hi_file = max(s["p_vaddr"] + s["p_filesz"] for s in self.loads)
        self.hi_mem = max(s["p_vaddr"] + s["p_memsz"] for s in self.loads)
        self.blob = bytearray(self.hi_file - self.lo)
        for s in self.loads:
            v, o, n = s["p_vaddr"], s["p_offset"], s["p_filesz"]
            self.blob[v - self.lo:v - self.lo + n] = self.data[o:o + n]
        tls = [s for s in self.elf.iter_segments() if s["p_type"] == "PT_TLS"]
        self.tls = (tls[0]["p_memsz"], tls[0]["p_align"], tls[0]["p_filesz"], tls[0]["p_vaddr"]) if tls else None
        relro = [s for s in self.elf.iter_segments() if s["p_type"] == "PT_GNU_RELRO"]
        self.relro = (relro[0]["p_vaddr"], relro[0]["p_vaddr"] + relro[0]["p_memsz"]) if relro else None
        self.dynsym = self.elf.get_section_by_name(".dynsym")
        self.syms = list(self.dynsym.iter_symbols())
        vs = self.elf.get_section_by_name(".gnu.version")
        self.hidden_ver = [bool(vs.get_symbol(i)["ndx"] if isinstance(vs.get_symbol(i)["ndx"], int) and
                                vs.get_symbol(i)["ndx"] & 0x8000 else False) for i in range(len(self.syms))] \
            if vs is not None else [False] * len(self.syms)
        self.defs = {}
        for i, s in enumerate(self.syms):
            if not s.name or s["st_shndx"] == "SHN_UNDEF":
                continue
            if s["st_info"]["bind"] not in ("STB_GLOBAL", "STB_WEAK", "STB_GNU_UNIQUE", "STB_LOOS"):   # LOOS = GNU_UNIQUE in pyelftools
                continue
            prev = self.defs.get(s.name)
            if prev is None or (prev[3] and not self.hidden_ver[i]):      # prefer the default (@@) version
                self.defs[s.name] = (s["st_value"], s["st_size"], s["st_info"]["type"], self.hidden_ver[i])
        self.dyn = {}
        for sec in self.elf.iter_sections():
            if sec["sh_type"] == "SHT_DYNAMIC":
                for tag in sec.iter_tags():
                    self.dyn.setdefault(tag.entry.d_tag, tag.entry.d_val)
        self.module = 0

    def put64(self, v, val):
        off = v - self.lo
        if not 0 <= off <= len(self.blob) - 8:
            raise ValueError(f"{self.name}: reloc slot 0x{v:x} outside file image")
        struct.pack_into("<Q", self.blob, off, val & 0xFFFFFFFFFFFFFFFF)

    def get(self, v, n):
        off = v - self.lo
        return bytes(self.blob[off:off + n]) if 0 <= off and off + n <= len(self.blob) else None

    def relocs(self):
        for sec in self.elf.iter_sections():
            if isinstance(sec, RelocationSection) and sec["sh_type"] == "SHT_RELA":
                for r in sec.iter_relocations():
                    yield r


def main():
    imgs = {n: Image(n) for n in ORDER}
    # TLS modules: exe = 1 (block right below TP), then libraries with a PT_TLS in load order
    tls_off, mod_of, nxt, mid = {}, {}, 0, 1
    for n in ["df", "gsrc", "stdcxx", "gcc_s"]:
        im = imgs[n]
        if im.tls:
            memsz, align, filesz, vaddr = im.tls
            al = max(align, 1)
            nxt = (nxt + memsz + al - 1) // al * al
            tls_off[n] = -nxt
            im.module = mid; mod_of[mid] = n; mid += 1
    assert nxt < TPOFF_ARENA - 0x100, "static TLS larger than the arena half"

    natives = collections.OrderedDict()      # name -> (k, kind)  kind: func|data
    fixups = []                              # (image, slot VMA(link), kind, name, addend, size)
    stats = collections.Counter()

    def native_index(name, kind):
        if name not in natives:
            natives[name] = (len(natives), kind)
        return natives[name][0]

    def lookup(name):
        for n in ORDER:
            d = imgs[n].defs.get(name)
            if d:
                return n, d
        return None, None

    def sym_target(im, r):
        """(kind, value) for the symbol of relocation r: ('lifted', abs addr) | ('native_func', k) |
        ('native_data', name) | ('zero', 0) | ('tls', (image, st_value))"""
        si = r["r_info_sym"]
        s = im.syms[si]
        if si == 0:
            return ("self", im)
        name = s.name
        if s["st_shndx"] != "SHN_UNDEF" and s["st_info"]["bind"] == "STB_LOCAL":
            return ("lifted", im.B + s["st_value"])
        j, d = lookup(name)
        if d is not None:
            if d[2] == "STT_TLS":
                return ("tls", (j, d[0]))
            return ("lifted", imgs[j].B + d[0])
        if name in WEAK_ZERO or s["st_info"]["bind"] == "STB_WEAK":
            return ("zero", name)
        if s["st_info"]["type"] == "STT_OBJECT" or name in ("stdout", "stderr", "stdin"):
            return ("native_data", name)
        return ("native_func", native_index(name, "func"))

    copy_jobs = []
    for n in RELOC_ORDER:
        im = imgs[n]
        for r in im.relocs():
            t = r["r_info_type"]
            slot, add = r["r_offset"], r["r_addend"]
            if t == 8:                                                        # RELATIVE
                im.put64(slot, im.B + add); stats[f"{n}:RELATIVE"] += 1
            elif t in (1, 6, 7):                                              # 64, GLOB_DAT, JUMP_SLOT
                k, v = sym_target(im, r)
                a = add if t == 1 else 0
                if k == "lifted":
                    im.put64(slot, v + a); stats[f"{n}:sym->lifted"] += 1
                elif k == "native_func":
                    im.put64(slot, IMPV_BASE + 16 * v + a); stats[f"{n}:sym->native_func"] += 1
                elif k == "native_data":
                    im.put64(slot, 0); fixups.append((n, slot, "DLSYM", im.syms[r["r_info_sym"]].name, a, 0))
                    native_index(im.syms[r["r_info_sym"]].name, "data"); stats[f"{n}:sym->native_data"] += 1
                elif k == "zero":
                    im.put64(slot, 0); stats[f"{n}:sym->weak0"] += 1
                else:
                    raise SystemExit(f"{n}: unexpected symbol reloc target {k} at 0x{slot:x}")
            elif t == 5:                                                      # COPY
                s = im.syms[r["r_info_sym"]]
                copy_jobs.append((n, slot, s.name, s["st_size"]))
            elif t == 18:                                                     # TPOFF64
                k, v = sym_target(im, r)
                j, val = v if k == "tls" else (n, imgs[n].syms[r["r_info_sym"]]["st_value"])
                im.put64(slot, tls_off[j] + val + add); stats[f"{n}:TPOFF64"] += 1
            elif t == 16:                                                     # DTPMOD64
                k, v = sym_target(im, r)
                j = v[0] if k == "tls" else n
                im.put64(slot, imgs[j].module); stats[f"{n}:DTPMOD64"] += 1
            elif t == 17:                                                     # DTPOFF64
                k, v = sym_target(im, r)
                val = v[1] if k == "tls" else imgs[n].syms[r["r_info_sym"]]["st_value"]
                im.put64(slot, val + add); stats[f"{n}:DTPOFF64"] += 1
            else:
                raise SystemExit(f"{n}: unhandled relocation type {t} at 0x{slot:x}")
        if n == "df":
            pass
    # COPY relocations (only the executable has them): run after every library is relocated
    for n, slot, name, size in copy_jobs:
        j = None
        for cand in ORDER[1:]:
            if name in imgs[cand].defs:
                j = cand; break
        if j is not None:
            v, sz, _, _ = imgs[j].defs[name]
            b = imgs[j].get(v, size)
            if b is None:                     # .bss object in the library: zeros
                b = bytes(size)
            im_n = imgs[n]
            end = slot - im_n.lo + size
            if end > len(im_n.blob):                 # COPY slots live in .bss (past the file bytes): zero-extend first
                im_n.blob.extend(bytes(end - len(im_n.blob)))
            im_n.blob[slot - im_n.lo:slot - im_n.lo + size] = b
            stats["df:COPY<-lifted"] += 1
        else:
            fixups.append((n, slot, "COPY", name, 0, size)); native_index(name, "data"); stats["df:COPY<-native"] += 1

    for n in ORDER:                                  # blob may extend into .bss (COPY): loader reads exactly this much
        imgs[n].hi_file = imgs[n].lo + len(imgs[n].blob)
        assert imgs[n].hi_file <= imgs[n].hi_mem
    os.makedirs(RUN, exist_ok=True); os.makedirs(GEN, exist_ok=True)
    for n in ORDER:
        open(os.path.join(RUN, f"img_{n}.bin"), "wb").write(imgs[n].blob)

    # PLT stubs of every image -> entry labels
    plt_rows = []
    for n in ORDER:
        im = imgs[n]
        for l in open(os.path.join(ROOT, "build/ir", n, "plt-targets.tsv")):
            if l.startswith("#"):
                continue
            stub, _, slot, ty, sym = l.rstrip("\n").split("\t")
            j, d = lookup(sym)
            if d is not None and d[2] in ("STT_FUNC", "STT_GNU_IFUNC"):
                plt_rows.append((int(stub, 16), n, sym, "lifted", imgs[j].B + d[0]))
            elif d is not None:
                raise SystemExit(f"PLT stub for non-function {sym}")
            else:
                k = native_index(sym, "func")
                plt_rows.append((int(stub, 16), n, sym, "raw" if sym in RAW else "native", k))
    # every native FUNCTION also gets an IMPV entry label (__cd_impv_<k>) used by the resolver for GOT pointers
    S = ["/* GENERATED by scripts/gen_link.py - do not edit. PLT stub entries of all lifted images + IMPV entries. */",
         "\t.section cd_x86entry,\"ax\",%progbits"]

    def adapter(lab, name, k, how):
        S.extend([f"\t.globl {lab}", f"\t.hidden {lab}", f"\t.type {lab}, %function", "\t.p2align 4", f"{lab}:  /* {name} */"])
        if how == "raw":
            S.append(f"\tb\t__x86raw_{name}")
        else:
            S.extend(["\tadrp\tx14, __cd_import_ptrs", "\tadd\tx14, x14, :lo12:__cd_import_ptrs",
                      f"\tldr\tx14, [x14, #{8 * k}]" if 8 * k < 32760 else f"\tmov\tx15, #{8 * k}\n\tldr\tx14, [x14, x15]",
                      f"\tmov\tw15, #{k}", "\tb\t__cd_x86_call_native"])
        S.append(f"\t.size {lab}, .-{lab}")

    # debug only: CD_TRACE_STUBS=sym1,sym2 wraps those lifted PLT targets with cd_stubtrace_enter/leave (debug.c,
    # logs with RECOMP_STUB_TRACE=1). Unset (the default) emits the plain `b function_X` stub.
    trace_syms = [t for t in os.environ.get("CD_TRACE_STUBS", "").split(",") if t]
    traced = []
    # native pre-hooks on lifted PLT targets (runtime emulation of data Classic does not ship; fmod_sdl.c)
    PRE_HOOKS = {"_ZN12musicsoundst20startbackgroundmusicEi": "cd_hook_startbackgroundmusic"}
    hooked = []
    for stub, n, sym, kind, v in plt_rows:
        lab = f"unknown_{stub:x}"
        if kind == "lifted" and sym in trace_syms:
            i = len(traced); traced.append(sym)
            S.extend([f"\t.globl {lab}", f"\t.hidden {lab}", f"\t.type {lab}, %function", "\t.p2align 2",
                      f"{lab}:  /* {n}: {sym} -> lifted (traced #{i}) */", "\tstp\tx29, x30, [sp, #-16]!", "\tmov\tx29, sp",
                      f"\tmov\tw0, #{i}", "\tbl\tcd_stubtrace_enter", f"\tbl\tfunction_{v:x}", f"\tmov\tw0, #{i}",
                      "\tbl\tcd_stubtrace_leave", "\tldp\tx29, x30, [sp], #16", "\tret", f"\t.size {lab}, .-{lab}"])
        elif kind == "lifted" and sym in PRE_HOOKS:
            # deliberate deviation (DEVLOG 2026-12-07 19:00): a native pre-hook sees the call's x86 arguments (rdi/rsi
            # globals), then the lifted function runs unchanged. Lifted callers keep nothing live in x0-x18 across a call.
            S.extend([f"\t.globl {lab}", f"\t.hidden {lab}", f"\t.type {lab}, %function", "\t.p2align 2",
                      f"{lab}:  /* {n}: {sym} -> lifted, pre-hook {PRE_HOOKS[sym]} */", "\tstp\tx29, x30, [sp, #-16]!",
                      "\tmov\tx29, sp", f"\tbl\t{PRE_HOOKS[sym]}", "\tldp\tx29, x30, [sp], #16", f"\tb\tfunction_{v:x}",
                      f"\t.size {lab}, .-{lab}"])
            hooked.append(sym)
        elif kind == "lifted":
            S.extend([f"\t.globl {lab}", f"\t.hidden {lab}", f"\t.type {lab}, %function", "\t.p2align 2",
                      f"{lab}:  /* {n}: {sym} -> lifted */", f"\tb\tfunction_{v:x}", f"\t.size {lab}, .-{lab}"])
        else:
            adapter(lab, sym, v, kind)
    S.extend(["\t.section .rodata", "\t.globl cd_stubtrace_n", "\t.hidden cd_stubtrace_n", "\t.p2align 2",
              f"cd_stubtrace_n: .word {len(traced)}", "\t.globl cd_stubtrace_names", "\t.hidden cd_stubtrace_names",
              "cd_stubtrace_names:"] + [f"\t.asciz \"{t}\"" for t in traced] + ["\t.byte 0", "\t.section cd_x86entry,\"ax\",%progbits"])
    if traced: print(f"gen_link: CD_TRACE_STUBS traced {len(traced)}/{len(trace_syms)} stubs")
    print(f"gen_link: pre-hooked {len(hooked)} PLT stubs ({', '.join(sorted(set(hooked)))})")
    for name, (k, kind) in natives.items():
        if kind == "func":
            adapter(f"__cd_impv_{k}", name, k, "raw" if name in RAW else "native")
    # IMPV index -> entry (resolver: IMPV(k) = base + 16k); data entries point at a loud stub
    S += ["\t.section .data.rel.ro,\"aw\",%progbits", "\t.p2align 3", "\t.globl __df_impv_table", "\t.hidden __df_impv_table",
          "__df_impv_table:"]
    for name, (k, kind) in natives.items():
        S.append(f"\t.quad {'__cd_impv_' + str(k) if kind == 'func' else '0'}  /* {k} {name} */")
    S.append("\t.section .note.GNU-stack,\"\",%progbits")
    open(os.path.join(GEN, "plt_entries.S"), "w").write("\n".join(S) + "\n")
    with open(os.path.join(RUN, "plt-map.tsv"), "w") as f:
        f.write("# stub VMA\timage\timport\tresolution\ttarget (lifted VMA | native index)\n")
        for stub, n, sym, kind, v in plt_rows:
            f.write(f"0x{stub:x}\t{n}\t{sym}\t{kind}\t{hex(v) if kind == 'lifted' else v}\n")
    with open(os.path.join(RUN, "impv.tsv"), "w") as f:
        f.write("# k\tname\tIMPV\tkind\n")
        for name, (k, kind) in natives.items():
            f.write(f"{k}\t{name}\t0x{IMPV_BASE + 16 * k:x}\t{kind}{' raw' if name in RAW else ''}\n")

    # C tables
    C = ["/* GENERATED by scripts/gen_link.py - do not edit. */", '#include "../df_rt.h"', ""]
    C.append(f"const int df_nimages = {len(ORDER)};")
    C.append("const struct df_image df_images[] = {")
    for n in ORDER:
        im = imgs[n]
        segs = ", ".join(f"{{0x{s['p_vaddr']:x}, 0x{s['p_memsz']:x}, {s['p_flags']}}}" for s in im.loads)
        rr = f"0x{im.relro[0]:x}, 0x{im.relro[1]:x}" if im.relro else "0, 0"
        ini = im.dyn.get("DT_INIT", 0); ia = im.dyn.get("DT_INIT_ARRAY", 0); ias = im.dyn.get("DT_INIT_ARRAYSZ", 0)
        fa = im.dyn.get("DT_FINI_ARRAY", 0); fas = im.dyn.get("DT_FINI_ARRAYSZ", 0); fi = im.dyn.get("DT_FINI", 0)
        C.append(f"  {{\"{n}\", 0x{im.B:x}ULL, 0x{im.lo:x}ULL, 0x{im.hi_file:x}ULL, 0x{im.hi_mem:x}ULL, {len(im.loads)}, "
                 f"{{{segs}}}, {rr}, 0x{ini:x}, 0x{ia:x}, {ias}, 0x{fi:x}, 0x{fa:x}, {fas}, "
                 f"{tls_off.get(n, 0)}, {im.tls[0] if im.tls else 0}, {im.module}}},")
    C.append("};")
    C.append(f"const uint64_t df_impv_base = 0x{IMPV_BASE:x}ULL;")
    C.append(f"const int df_import_n = {len(natives)};")
    C.append(f"void *__cd_import_ptrs[{len(natives)}] CD_HIDDEN;")
    C.append("const char *const df_import_names[] = {")
    C.extend(f'  "{name}",' for name in natives)
    C.append("};")
    C.append("const unsigned char df_import_is_func[] = {")
    C.extend(f"  {1 if kind == 'func' else 0}," for name, (k, kind) in natives.items())
    C.append("};")
    C.append(f"const unsigned df_fixups_n = {len(fixups)};")
    C.append("const struct df_fixup df_fixups[] = {")
    for n, slot, kind, name, add, size in fixups:
        C.append(f"  {{{ORDER.index(n)}, 0x{imgs[n].B + slot:x}ULL, DF_FIX_{kind}, \"{name}\", {add}, {size}}},")
    if not fixups:
        C.append("  {0, 0, 0, 0, 0, 0},")
    C.append("};")
    C.append(f"const long df_static_tls_size = {nxt};")
    C.append("/* raw (lifted-convention) entries, src/x86raw.c */")
    for nm in sorted({r[2] for r in plt_rows if r[3] == "raw"} | {nm for nm, (k, kd) in natives.items() if nm in RAW and kd == "func"}):
        C.append(f"uint64_t __x86raw_{nm}(void);")
    open(os.path.join(GEN, "link_gen.c"), "w").write("\n".join(C) + "\n")
    e = imgs["df"].elf.header["e_entry"]
    H = ["/* GENERATED by scripts/gen_link.py - do not edit. */", "#pragma once",
         f"#define DF_ENTRY 0x{e:x}ULL", f"#define DF_NIMAGES {len(ORDER)}", f"#define DF_IMPV_BASE 0x{IMPV_BASE:x}ULL",
         f"#define DF_IMPV_N {len(natives)}", f"#define DF_TPOFF_ARENA 0x{TPOFF_ARENA:x}",
         f'#define DF_DEFAULT_IMG_DIR "{DEFAULT_IMG_DIR}"']
    open(os.path.join(GEN, "link_gen.h"), "w").write("\n".join(H) + "\n")
    nf = sum(1 for _, (k, kind) in natives.items() if kind == "func")
    print(f"gen_link: images {', '.join(f'{n}:{len(imgs[n].blob)}B' for n in ORDER)}; TLS {tls_off} (static {nxt} B)")
    print(f"  natives: {nf} functions, {len(natives) - nf} data; runtime fixups {len(fixups)}; PLT stubs {len(plt_rows)} "
          f"({sum(1 for r in plt_rows if r[3] == 'lifted')} -> lifted, {sum(1 for r in plt_rows if r[3] == 'raw')} raw)")
    print("  " + ", ".join(f"{k}={v}" for k, v in sorted(stats.items())))


if __name__ == "__main__":
    main()

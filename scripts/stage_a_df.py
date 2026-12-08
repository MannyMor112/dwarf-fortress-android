#!/usr/bin/env python3
"""Stage A deep binary analysis for Dwarf Fortress 53.17 (dwarfort ET_EXEC + libg_src_lib.so PIE).
Binary-only: never reads g_src/ source or debug symbols as inputs to lifting.

Outputs under analysis/<target>/ (for target in df, gsrc):
  report.json           ELF metadata, sections, segments, NEEDED, import versions, defined dynsyms
  functions.json        .eh_frame FDEs + uncovered .text ranges
  insn-map.tsv          linear-sweep instruction map of executable sections (link VMA, len, mn, op_str)
  indirect-sites.tsv    every indirect call/jmp
  jump-tables.json      parsed PIC int32-relative jump tables
  callbacks.json        callback-taking / thread-starting import call sites
  code-pointers.json    RELATIVE / R_X86_64_64 / lea-rip code pointers + COPY relocs
  fs-refs.tsv           every %fs: reference (canary vs TLS TPOFF vs other)
  import-calls.json     import -> call sites
  lock-sites.json       every lock-prefixed instruction (addr, size, mn, op, fn)
  lsda-catches.json     .eh_frame FDEs with LSDA + real catch clause count vs cleanup-only
  stage-a-summary.json  compact census
And under analysis/:
  cross-dso.json        bidirectional imports/exports between dwarfort and libg_src_lib.so
"""
import array
import bisect
import collections
import functools
import hashlib
import json
import os
import struct
import sys

import capstone
from capstone import x86 as X
from elftools.dwarf.callframe import FDE
from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dfconf import ANALYSIS, TARGETS  # noqa: E402

RTYPES = {
    1: "R_X86_64_64", 5: "R_X86_64_COPY", 6: "R_X86_64_GLOB_DAT",
    7: "R_X86_64_JUMP_SLOT", 8: "R_X86_64_RELATIVE",
    16: "R_X86_64_DTPMOD64", 17: "R_X86_64_DTPOFF64", 18: "R_X86_64_TPOFF64",
    37: "R_X86_64_IRELATIVE",
}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_uleb(buf, pos):
    val = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7
    return val, pos


def read_sleb(buf, pos):
    val = 0
    shift = 0
    b = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        shift += 7
        if (b & 0x80) == 0:
            break
    if (shift < 64) and (b & 0x40):
        val |= -(1 << shift)
    return val, pos


def read_enc_val(buf, pos, enc, pc_va):
    if enc == 0xFF:
        return None, pos
    fmt = enc & 0x0F
    app = enc & 0x70
    if fmt == 0x01:  # uleb128
        v, pos = read_uleb(buf, pos)
    elif fmt == 0x09:  # sleb128
        v, pos = read_sleb(buf, pos)
    elif fmt == 0x02:  # udata2
        v = struct.unpack_from("<H", buf, pos)[0]; pos += 2
    elif fmt == 0x03:  # udata4
        v = struct.unpack_from("<I", buf, pos)[0]; pos += 4
    elif fmt == 0x04:  # udata8
        v = struct.unpack_from("<Q", buf, pos)[0]; pos += 8
    elif fmt == 0x0A:  # sdata2
        v = struct.unpack_from("<h", buf, pos)[0]; pos += 2
    elif fmt == 0x0B:  # sdata4
        v = struct.unpack_from("<i", buf, pos)[0]; pos += 4
    elif fmt == 0x0C:  # sdata8
        v = struct.unpack_from("<q", buf, pos)[0]; pos += 8
    elif fmt == 0x00:  # absptr
        v = struct.unpack_from("<Q", buf, pos)[0]; pos += 8
    else:
        raise ValueError(f"unsupported DWARF enc {enc:#x}")
    if app == 0x10 and pc_va is not None:  # pcrel
        v += pc_va
    return v, pos


def parse_lsda(elf, fdes_with_lsda):
    sec = elf.get_section_by_name(".gcc_except_table")
    if sec is None:
        return {"fdes_with_lsda": 0, "total_call_sites": 0, "catch_sites": 0, "cleanup_only_sites": 0, "entries": []}
    base_va = sec["sh_addr"]
    data = sec.data()
    entries = []
    tot_cs = tot_catch = tot_clean = 0
    for fstart, fend, lsda_va in fdes_with_lsda:
        off = lsda_va - base_va
        if not (0 <= off < len(data)):
            continue
        pos = off
        lp_enc = data[pos]; pos += 1
        lp_start = fstart
        if lp_enc != 0xFF:
            lp_start, pos = read_enc_val(data, pos, lp_enc, lsda_va + pos)
        tt_enc = data[pos]; pos += 1
        tt_off = 0
        if tt_enc != 0xFF:
            tt_off, pos = read_uleb(data, pos)
        cs_enc = data[pos]; pos += 1
        cs_len, pos = read_uleb(data, pos)
        cs_end = pos + cs_len
        f_catch = f_clean = f_cs = 0
        while pos < cs_end:
            cs_start, pos = read_enc_val(data, pos, cs_enc, None)
            cs_size, pos = read_enc_val(data, pos, cs_enc, None)
            cs_lp, pos = read_enc_val(data, pos, cs_enc, None)
            cs_act, pos = read_uleb(data, pos)
            f_cs += 1
            if cs_lp:
                if cs_act == 0:
                    f_clean += 1
                else:
                    f_catch += 1
        tot_cs += f_cs
        tot_catch += f_catch
        tot_clean += f_clean
        if f_catch > 0:
            entries.append({
                "fn": hex(fstart), "end": hex(fend), "lsda": hex(lsda_va),
                "call_sites": f_cs, "catch_sites": f_catch, "cleanup_sites": f_clean,
            })
    return {
        "fdes_with_lsda": len(fdes_with_lsda),
        "fdes_with_catches": len(entries),
        "total_call_sites": tot_cs,
        "catch_sites": tot_catch,
        "cleanup_only_sites": tot_clean,
        "catch_functions_sample": entries[:50],
    }


def analyze_one(tcfg):
    name = tcfg["name"]
    path = tcfg["bin"]
    out = os.path.join(ANALYSIS, name)
    os.makedirs(out, exist_ok=True)
    f = open(path, "rb")
    elf = ELFFile(f)
    secs = {s.name: s for s in elf.iter_sections()}
    alloc_secs = [s for s in elf.iter_sections() if s["sh_flags"] & 2]
    exec_secs = [s for s in elf.iter_sections() if s["sh_flags"] & 4]

    def sec_of(a):
        for s in alloc_secs:
            if s["sh_addr"] <= a < s["sh_addr"] + max(s["sh_size"], 1):
                return s.name
        return None

    def read_bytes(addr, n):
        for s in alloc_secs:
            if s["sh_type"] != "SHT_NOBITS" and s["sh_addr"] <= addr < s["sh_addr"] + s["sh_size"]:
                off = addr - s["sh_addr"]
                return s.data()[off:off + n]
        return None

    text_sec = secs[".text"]
    t0, t1 = text_sec["sh_addr"], text_sec["sh_addr"] + text_sec["sh_size"]

    def in_exec(a):
        return any(s["sh_addr"] <= a < s["sh_addr"] + s["sh_size"] for s in exec_secs)

    # Relocations / dynsyms
    dynsym = secs[".dynsym"]
    syms = list(dynsym.iter_symbols())
    got_import = {}
    relative = {}
    r64_slots = {}
    copy_rel = {}
    rel_by_type = collections.Counter()
    for sec in elf.iter_sections():
        if isinstance(sec, RelocationSection):
            for r in sec.iter_relocations():
                t = r["r_info_type"]
                rel_by_type[RTYPES.get(t, str(t))] += 1
                if t in (6, 7):
                    got_import[r["r_offset"]] = syms[r["r_info_sym"]].name
                elif t == 8:
                    relative[r["r_offset"]] = r["r_addend"]
                elif t == 1:
                    r64_slots[r["r_offset"]] = (syms[r["r_info_sym"]].name, r["r_addend"])
                elif t == 5:
                    copy_rel[r["r_offset"]] = syms[r["r_info_sym"]].name

    # Defined & imported dynamic symbols
    defined_syms = []
    imp_funcs, imp_objs, versions = set(), set(), {}
    verneed = secs.get(".gnu.version_r")
    versym = secs.get(".gnu.version")
    vmap = {}
    if verneed is not None:
        for _, aux in verneed.iter_versions():
            for a in aux:
                vmap[a["vna_other"]] = a.name
    for i, s in enumerate(syms):
        if not s.name:
            continue
        if s["st_shndx"] != "SHN_UNDEF":
            defined_syms.append({
                "name": s.name, "value": hex(s["st_value"]), "size": s["st_size"],
                "type": s["st_info"]["type"], "bind": s["st_info"]["bind"],
            })
        else:
            st = s["st_info"]["type"]
            (imp_funcs if st == "STT_FUNC" else imp_objs).add(s.name)
            if versym is not None:
                v = versym.get_symbol(i)["ndx"]
                if isinstance(v, int) and v in vmap:
                    versions[s.name] = vmap[v]

    needed = []
    init_fini = {}
    for s in elf.iter_sections():
        if isinstance(s, DynamicSection):
            for tag in s.iter_tags():
                dt = tag.entry.d_tag
                if dt == "DT_NEEDED":
                    needed.append(tag.needed)
                elif dt in ("DT_INIT", "DT_FINI", "DT_INIT_ARRAY", "DT_INIT_ARRAYSZ", "DT_FINI_ARRAY", "DT_FINI_ARRAYSZ"):
                    init_fini[dt] = hex(tag.entry.d_val) if "SZ" not in dt else tag.entry.d_val

    report = {
        "file": path, "sha256": sha256(path),
        "type": elf.header["e_type"], "entry_point": hex(elf.header["e_entry"]),
        "stripped": elf.get_section_by_name(".symtab") is None,
        "needed_libraries": needed, "init_fini": init_fini,
        "relocations_by_type": dict(rel_by_type),
        "import_counts": {"functions": len(imp_funcs), "objects": len(imp_objs)},
        "imported_functions": sorted(imp_funcs),
        "imported_objects": sorted(imp_objs),
        "import_versions": versions,
        "defined_dynamic_symbols": defined_syms,
        "sections": [{"name": s.name, "addr": hex(s["sh_addr"]), "size": s["sh_size"], "flags": hex(s["sh_flags"])}
                     for s in elf.iter_sections() if s["sh_addr"] or s["sh_size"]],
        "segments": [{"type": sg["p_type"], "vaddr": hex(sg["p_vaddr"]), "filesz": sg["p_filesz"],
                      "memsz": sg["p_memsz"], "flags": hex(sg["p_flags"])} for sg in elf.iter_segments()],
    }
    json.dump(report, open(f"{out}/report.json", "w"), indent=1)

    # FDEs + LSDA (needed before the streaming sweep so func_of works there)
    fdes = []
    lsdas = []
    for e in elf.get_dwarf_info().EH_CFI_entries():
        if isinstance(e, FDE):
            s = e.header["initial_location"]
            n = e.header["address_range"]
            lsda = getattr(e, "lsda_pointer", None)
            fdes.append((s, s + n, lsda is not None))
            if lsda is not None:
                lsdas.append((s, s + n, lsda))
    fdes.sort()
    fstarts = [a for a, _, _ in fdes]
    fstart_set = set(fstarts)
    fend_map = {a: b for a, b, _ in fdes}

    def func_of(a):
        k = bisect.bisect_right(fstarts, a) - 1
        if k >= 0 and fdes[k][0] <= a < fdes[k][1]:
            return fdes[k][0]
        return None

    def H(x):
        return hex(x) if isinstance(x, int) and not isinstance(x, bool) else x

    # Linear disassembly, memory-light: one lite sweep into compact arrays (addr, size, mnemonic id);
    # full-detail CsInsn objects are re-decoded on demand only for the few instructions that need them.
    print(f"[{name}] disassembling executable sections (lite sweep)...", flush=True)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.skipdata = True
    mdd = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    mdd.detail = True
    mdd.skipdata = True
    code = sorted(((s["sh_addr"], s["sh_addr"] + s["sh_size"], s.data()) for s in exec_secs), key=lambda c: c[0])
    code_starts = [c[0] for c in code]
    addrs = array.array("Q")
    sizes = array.array("B")
    mn_id = array.array("H")
    mn_tab, mn_idx = [], {}
    n_data = 0
    fs_refs, locks_raw, ind_k, direct_k, lea_rip_k = [], [], [], [], []

    def strip_pre(m):
        for pre in ("notrack ", "bnd ", "lock "):
            if m.startswith(pre):
                m = m[len(pre):]
        return m

    with open(f"{out}/insn-map.tsv", "w") as fo:
        fo.write("# addr\tlen\tmnemonic\toperands\n")
        for c0, c1, data in code:
            for a, sz, mn, op in md.disasm_lite(data, c0):
                k = len(addrs)
                addrs.append(a); sizes.append(sz)
                j = mn_idx.get(mn)
                if j is None:
                    j = mn_idx[mn] = len(mn_tab); mn_tab.append(mn)
                mn_id.append(j)
                fo.write(f"{a:x}\t{sz}\t{mn}\t{op}\n")
                if mn == ".byte":
                    n_data += 1
                    continue
                if "fs:" in op:
                    fs_refs.append((a, mn, op))
                if mn.startswith("lock "):
                    locks_raw.append((a, sz, mn[5:], op))
                bm = strip_pre(mn)
                if bm in ("jmp", "call"):
                    if op.startswith("0x"):
                        direct_k.append((k, bm, int(op, 16)))
                    else:
                        ind_k.append(k)
                elif mn == "lea" and "rip" in op:
                    lea_rip_k.append(k)
    N = len(addrs)
    print(f"[{name}] {N} insns decoded", flush=True)

    def mn_of(k):
        return mn_tab[mn_id[k]]

    def idx_of(a):
        k = bisect.bisect_left(addrs, a)
        return k if k < N and addrs[k] == a else None

    def is_insn(a):
        return idx_of(a) is not None

    @functools.lru_cache(maxsize=8192)
    def D(k):
        a = addrs[k]
        c = bisect.bisect_right(code_starts, a) - 1
        c0, _, data = code[c]
        off = a - c0
        return next(mdd.disasm(data[off:off + sizes[k]], a, 1))

    text_k0, text_k1 = bisect.bisect_left(addrs, t0), bisect.bisect_left(addrs, t1)
    n_text = text_k1 - text_k0

    # PLT stubs (.plt, .plt.got, .plt.sec)
    plt_name = {}
    for k in ind_k:
        a = addrs[k]
        sec = sec_of(a)
        if sec in (".plt", ".plt.got", ".plt.sec"):
            i = D(k)
            if i.mnemonic in ("jmp", "bnd jmp") and i.operands and i.operands[0].type == X.X86_OP_MEM \
                    and i.operands[0].mem.base == X.X86_REG_RIP:
                slot = i.address + i.size + i.operands[0].mem.disp
                if slot in got_import:
                    base = secs[sec]["sh_addr"]
                    # All .plt / .plt.got / .plt.sec stubs here are 16-byte CET aligned
                    plt_name[base + ((a - base) // 16) * 16] = got_import[slot]

    # Uncovered .text ranges
    cov = []
    cur = t0
    for s, e, _ in fdes:
        if s > cur:
            cov.append((cur, min(s, t1)))
        cur = max(cur, e)
    if cur < t1:
        cov.append((cur, t1))
    PAD = lambda m, k: m in ("nop", "int3", ".byte") or m.startswith("nop") or (m == "xchg" and D(k).op_str == "ax, ax")
    uncovered = []
    for a, b in cov:
        if b <= a:
            continue
        ka, kb = bisect.bisect_left(addrs, a), bisect.bisect_left(addrs, b)
        real = [k for k in range(ka, kb) if not PAD(mn_of(k), k)]
        uncovered.append({
            "start": hex(a), "end": hex(b), "size": b - a,
            "insns": kb - ka, "non_padding_insns": len(real),
            "first": [f"{addrs[k]:#x} {D(k).mnemonic} {D(k).op_str}" for k in real[:6]],
        })

    overlaps = [(hex(fdes[k][0]), hex(fdes[k + 1][0])) for k in range(len(fdes) - 1) if fdes[k][1] > fdes[k + 1][0]]
    bad_starts = [hex(s) for s, _, _ in fdes if not is_insn(s)]
    outside_text = [hex(s) for s, _, _ in fdes if not (t0 <= s < t1)]

    def endbr(s):
        k = idx_of(s)
        return k is not None and mn_of(k) == "endbr64"
    json.dump({
        "source": ".eh_frame FDEs (binary only)",
        "count": len(fdes),
        "functions": [{"start": hex(s), "end": hex(e), "size": e - s,
                       "endbr64": endbr(s),
                       "has_lsda": hl, "plt_or_section": sec_of(s)} for s, e, hl in fdes],
        "fde_starts_not_on_insn_boundary": bad_starts,
        "fde_outside_text": outside_text,
        "overlapping_fdes": overlaps,
        "text_ranges_not_covered_by_fde": uncovered,
    }, open(f"{out}/functions.json", "w"), indent=1)

    lsda_info = parse_lsda(elf, lsdas)
    json.dump(lsda_info, open(f"{out}/lsda-catches.json", "w"), indent=1)

    # Helpers
    def base_mn(i):
        return strip_pre(i.mnemonic)

    def reg64(r):
        if r == 0:
            return None
        rn = mdd.reg_name(r)
        tab = {"eax": "rax", "ax": "rax", "al": "rax", "ebx": "rbx", "bx": "rbx", "bl": "rbx",
               "ecx": "rcx", "cx": "rcx", "cl": "rcx", "edx": "rdx", "dx": "rdx", "dl": "rdx",
               "esi": "rsi", "si": "rsi", "sil": "rsi", "edi": "rdi", "di": "rdi", "dil": "rdi",
               "ebp": "rbp", "bp": "rbp", "bpl": "rbp", "esp": "rsp"}
        if rn in tab:
            return tab[rn]
        if rn.startswith("r") and rn[1:].rstrip("dwb").isdigit():
            return "r" + rn[1:].rstrip("dwb")
        return rn

    def writes_reg(i, r):
        try:
            _, w = i.regs_access()
        except Exception:
            return False
        return any(reg64(x) == r for x in w)

    def opform(op):
        if op.type == X.X86_OP_REG:
            return "reg"
        if op.type == X.X86_OP_MEM:
            m = op.mem
            if m.base == X.X86_REG_RIP:
                return "[rip+disp]"
            p = []
            if m.base: p.append("base")
            if m.index: p.append(f"idx*{m.scale}")
            if m.disp: p.append("disp")
            return "[" + "+".join(p) + "]"
        return "imm"

    # Jump tables (including masked-index `and imm, idx`)
    def parse_table(k):
        j = D(k)
        if not j.operands or j.operands[0].type != X.X86_OP_REG:
            return None
        rz = reg64(j.operands[0].reg)
        fs = func_of(j.address)
        lo = (idx_of(fs) if fs is not None and idx_of(fs) is not None else max(0, k - 60)) if fs else max(0, k - 60)
        add_k = movs_k = lea_k = None
        rb = ri = None
        m = k - 1
        while m >= max(lo, k - 12):
            i = D(m)
            if i.mnemonic == "add" and len(i.operands) == 2 and i.operands[0].type == X.X86_OP_REG \
                    and reg64(i.operands[0].reg) == rz and i.operands[1].type == X.X86_OP_REG:
                add_k = m; rb = reg64(i.operands[1].reg); break
            if writes_reg(i, rz):
                return None
            m -= 1
        if add_k is None:
            return None
        m = add_k - 1
        while m >= max(lo, add_k - 12):
            i = D(m)
            if i.mnemonic == "movsxd" and i.operands[1].type == X.X86_OP_MEM and reg64(i.operands[0].reg) == rz:
                mm = i.operands[1].mem
                if reg64(mm.base) == rb and mm.scale == 4 and mm.disp == 0:
                    movs_k = m; ri = reg64(mm.index); break
                return None
            if writes_reg(i, rz):
                return None
            m -= 1
        if movs_k is None:
            return None
        m = movs_k - 1
        table = None
        while m >= max(lo, movs_k - 45):
            i = D(m)
            if i.mnemonic == "lea" and reg64(i.operands[0].reg) == rb and i.operands[1].type == X.X86_OP_MEM \
                    and i.operands[1].mem.base == X.X86_REG_RIP:
                table = i.address + i.size + i.operands[1].mem.disp; lea_k = m; break
            if writes_reg(i, rb):
                return None
            m -= 1
        if table is None:
            return None
        bound = None; bound_insn = None; cond = None; default = None; idx_regs = {ri}; idx_mems = set(); sub_bias = 0
        NOFLAG = ("mov", "lea", "movzx", "movsxd", "nop", "push", "pop", "movsx", "movabs")
        def memkey(op):
            mm = op.mem
            return (mm.base, mm.index, mm.scale, mm.disp, op.size)
        m = movs_k - 1
        while m >= max(lo, movs_k - 45):
            i = D(m)
            if i.mnemonic in ("ja", "jae", "jb", "jbe") and i.operands[0].type == X.X86_OP_IMM:
                tgt = i.operands[0].imm
                if i.mnemonic in ("jb", "jbe") and not (i.address < tgt <= addrs[movs_k]):
                    m -= 1; continue
                q = m - 1
                while q >= lo and mn_of(q) in NOFLAG:
                    q -= 1
                c = D(q)
                ok = c.mnemonic == "cmp" and c.operands[1].type == X.X86_OP_IMM and (
                    (c.operands[0].type == X.X86_OP_REG and reg64(c.operands[0].reg) in idx_regs) or
                    (c.operands[0].type == X.X86_OP_MEM and memkey(c.operands[0]) in idx_mems))
                if ok:
                    imm = c.operands[1].imm & 0xffffffff
                    bound = imm + 1 if i.mnemonic in ("ja", "jbe") else imm
                    cond = i.mnemonic; bound_insn = c.address
                    default = tgt if i.mnemonic in ("ja", "jae") else addrs[m + 1]
                    b = D(q - 1) if q - 1 >= lo else None
                    if b is not None and b.operands and b.operands[0].type == X.X86_OP_REG and reg64(b.operands[0].reg) in idx_regs:
                        if b.mnemonic == "sub" and b.operands[1].type == X.X86_OP_IMM:
                            sub_bias = b.operands[1].imm
                        elif b.mnemonic == "add" and b.operands[1].type == X.X86_OP_IMM:
                            sub_bias = -b.operands[1].imm
                        elif b.mnemonic == "lea" and b.operands[1].type == X.X86_OP_MEM and b.operands[1].mem.index == 0:
                            sub_bias = -b.operands[1].mem.disp
                    break
            if i.mnemonic in ("mov", "movzx", "movsxd") and len(i.operands) == 2 and i.operands[0].type == X.X86_OP_REG \
                    and reg64(i.operands[0].reg) in idx_regs:
                if i.operands[1].type == X.X86_OP_REG:
                    idx_regs.add(reg64(i.operands[1].reg))
                elif i.operands[1].type == X.X86_OP_MEM:
                    idx_mems.add(memkey(i.operands[1]))
            m -= 1
        return {
            "site": j.address, "function": fs, "table": table, "index_reg": ri, "base_reg": rb,
            "lea": addrs[lea_k], "movsxd": addrs[movs_k], "add": addrs[add_k],
            "bound": bound, "bound_cmp": bound_insn, "bound_jcc": cond, "default_target": default,
            "case_bias": sub_bias, "notrack": j.bytes[0] == 0x3E, "pattern": "lea;movsxd;add;jmp",
        }

    jmp_sites, call_sites = [], []
    for k in ind_k:
        (jmp_sites if strip_pre(mn_of(k)) == "jmp" else call_sites).append(k)

    tbl_by_site = {}
    for n_done, k in enumerate(jmp_sites):
        r = parse_table(k)
        if r:
            tbl_by_site[r["site"]] = r
        if n_done % 2000 == 0:
            print(f"[{name}] jump tables: {n_done}/{len(jmp_sites)} indirect jmps scanned", flush=True)

    all_table_addrs = sorted({r["table"] for r in tbl_by_site.values()})
    tables = []
    for site, r in sorted(tbl_by_site.items()):
        n = r["bound"]
        fs = r["function"]
        fe = fend_map[fs] if fs else None
        r["bound_source"] = "cmp/jcc" if n is not None else "heuristic"
        if n is None:
            p = bisect.bisect_right(all_table_addrs, r["table"])
            lim = (all_table_addrs[p] - r["table"]) // 4 if p < len(all_table_addrs) else 4096
            n = 0
            while n < lim:
                raw = read_bytes(r["table"] + 4 * n, 4)
                if not raw or len(raw) < 4:
                    break
                v = struct.unpack("<i", raw)[0]
                t = r["table"] + v
                if fs is None or not (fs <= t < fe):
                    break
                n += 1
            r["bound"] = n
        ents, tg = [], []
        r["truncated_at"] = None
        for e in range(n):
            raw = read_bytes(r["table"] + 4 * e, 4)
            if not raw or len(raw) < 4:   # bound runs past the section: suspicious match, record and stop
                r["truncated_at"] = e
                break
            v = struct.unpack("<i", raw)[0]
            t = (r["table"] + v) & 0xFFFFFFFFFFFFFFFF
            ents.append(v)
            tg.append(t)
        r["entries_int32"] = ents
        r["targets"] = tg
        r["unique_targets"] = sorted(set(tg))
        r["targets_on_insn_boundary"] = all(is_insn(t) for t in tg)
        r["targets_in_same_function"] = all(fs is not None and fs <= t < fe for t in tg)
        r["bad_targets"] = [t for t in tg if not is_insn(t) or not (fs and fs <= t < fe)]
        r["table_section"] = sec_of(r["table"])
        tables.append(r)

    tables.sort(key=lambda r: r["table"])
    tbl_overlaps = [(hex(a["site"]), hex(b["site"])) for a, b in zip(tables, tables[1:])
                    if a["table"] + 4 * a["bound"] > b["table"]]
    json.dump({
        "count": len(tables),
        "indirect_jmps_total_text": sum(1 for k in jmp_sites if t0 <= addrs[k] < t1),
        "table_overlaps": tbl_overlaps,
        "tables": [{**{k: H(v) for k, v in r.items() if k not in ("entries_int32", "targets", "unique_targets", "bad_targets")},
                    "entries_int32": r["entries_int32"],
                    "targets": [hex(t) for t in r["targets"]],
                    "unique_targets": [hex(t) for t in r["unique_targets"]],
                    "bad_targets": [hex(t) for t in r["bad_targets"]]}
                   for r in sorted(tables, key=lambda r: r["site"])],
    }, open(f"{out}/jump-tables.json", "w"), indent=1)

    # Indirect sites
    def classify(i):
        op = i.operands[0]
        sec = sec_of(i.address)
        if sec in (".plt", ".plt.got", ".plt.sec"):
            return "plt-stub"
        if i.address in tbl_by_site:
            return "pic-jump-table"
        if op.type == X.X86_OP_MEM and op.mem.base == X.X86_REG_RIP:
            slot = i.address + i.size + op.mem.disp
            if slot in got_import:
                return "got-import:" + got_import[slot]
            return f"global-fnptr:{sec_of(slot)}"
        if op.type == X.X86_OP_MEM:
            return "fnptr-array[idx]" if op.mem.index else "struct-fnptr[base+disp]"
        return "register" if base_mn(i) == "call" else "register-tailjmp"

    census = collections.Counter()
    with open(f"{out}/indirect-sites.tsv", "w") as fo:
        fo.write("# address\tfunction(FDE start)\tkind\toperand\tform\tnotrack\tclass\tsection\n")
        for k in sorted(jmp_sites + call_sites):
            i = D(k)
            fs = func_of(i.address)
            nt = "yes" if i.bytes[0] == 0x3E else "no"
            cl = classify(i)
            sec = sec_of(i.address)
            census[(sec, base_mn(i), cl.split(":")[0], nt)] += 1
            fo.write(f"{i.address:#x}\t{hex(fs) if fs else '-'}\t{base_mn(i)}\t{i.op_str}\t{opform(i.operands[0])}\t{nt}\t{cl}\t{sec}\n")

    # Import calls
    def in_import_scope(a):
        return t0 <= a < t1 or sec_of(a) in (".init", ".fini")
    import_calls = collections.defaultdict(list)
    branch_events = [(k, bm, tgt) for k, bm, tgt in direct_k] + [(k, None, None) for k in ind_k]
    branch_events.sort(key=lambda e: e[0])
    for k, bm, tgt in branch_events:
        if not in_import_scope(addrs[k]):
            continue
        nm = None
        if bm is not None:
            nm = plt_name.get(tgt)
        else:
            i = D(k)
            bm = base_mn(i)
            op = i.operands[0] if i.operands else None
            if op is not None and op.type == X.X86_OP_MEM and op.mem.base == X.X86_REG_RIP:
                nm = got_import.get(i.address + i.size + op.mem.disp)
        if nm:
            import_calls[nm].append((k, bm))
    json.dump({n: [{"site": hex(addrs[k]), "kind": m, "function": H(func_of(addrs[k]))} for k, m in v]
               for n, v in sorted(import_calls.items())}, open(f"{out}/import-calls.json", "w"), indent=1)

    # Callbacks
    CB = {
        "SDL_CreateThread": {0: "fn", 2: "data"},
        "pthread_create": {2: "fn"},
        "pthread_once": {1: "fn"},
        "qsort": {3: "cmp"},
        "bsearch": {4: "cmp"},
        "__cxa_atexit": {0: "fn"},
        "atexit": {0: "fn"},
        "signal": {1: "fn"},
        "sigaction": {1: "act"},
        "_ZNSt6thread15_M_start_threadESt10unique_ptrINS_6_StateESt14default_deleteIS1_EEPFvvE": {1: "state"},
        "__libc_start_main": {0: "main"},
    }
    callbacks = []
    for cb_name, roles in CB.items():
        for k, how in import_calls.get(cb_name, []):
            callbacks.append({"import": cb_name, "site": hex(addrs[k]), "via": how, "function": H(func_of(addrs[k]))})
    json.dump(callbacks, open(f"{out}/callbacks.json", "w"), indent=1)

    # Code pointers in data (RELATIVE for PIE; plus .init_array / .fini_array / .data.rel.ro scanning for ET_EXEC)
    cp = sorted((slot, tgt) for slot, tgt in relative.items() if in_exec(tgt))
    if not cp and elf.header["e_type"] == "ET_EXEC":
        for secname in (".init_array", ".fini_array", ".data.rel.ro", ".rodata", ".data"):
            s = secs.get(secname)
            if not s:
                continue
            d = s.data()
            base = s["sh_addr"]
            for off in range(0, len(d) - 7, 8):
                val = struct.unpack_from("<Q", d, off)[0]
                if t0 <= val < t1 and is_insn(val):
                    cp.append((base + off, val))
    lea_code = collections.Counter()
    for k in lea_rip_k:
        if not (t0 <= addrs[k] < t1):
            continue
        i = D(k)
        if i.operands[1].type == X.X86_OP_MEM and i.operands[1].mem.base == X.X86_REG_RIP:
            v = i.address + i.size + i.operands[1].mem.disp
            if in_exec(v):
                lea_code[v] += 1
    json.dump({
        "code_pointer_slots": len(cp),
        "distinct_code_targets_in_data": len({t for _, t in cp}),
        "code_targets_not_fde_start": sorted({hex(t) for _, t in cp if t not in fstart_set}),
        "lea_rip_code_addresses": {
            "count_sites": sum(lea_code.values()),
            "distinct": len(lea_code),
            "not_fde_start": sorted(hex(a) for a in lea_code if a not in fstart_set),
            "targets": sorted(hex(a) for a in lea_code),
        },
        "copy_relocs": {hex(k): v for k, v in copy_rel.items()},
    }, open(f"{out}/code-pointers.json", "w"), indent=1)

    # %fs: refs
    fs_cls = collections.Counter()
    with open(f"{out}/fs-refs.tsv", "w") as fo:
        fo.write("# address\tfunction\tinsn\tclass\n")
        for a, mn, op in fs_refs:
            if "0x28" in op and mn in ("mov", "sub", "xor", "cmp"):
                c = "stack-protector-" + ("load" if mn == "mov" else "check")
            elif "fs:[0]" in op or "fs:0" in op:
                c = "tls-self-ptr"
            else:
                c = "tls-other"
            fs_cls[c] += 1
            fo.write(f"{a:#x}\t{H(func_of(a))}\t{mn} {op}\t{c}\n")

    # lock-prefixed insns
    locks = []
    lock_by_mn = collections.Counter()
    for a, sz, mn, op in locks_raw:
        lock_by_mn[mn] += 1
        locks.append({"addr": hex(a), "len": sz, "mn": mn, "op": op, "fn": H(func_of(a))})
    json.dump({"count": len(locks), "by_mnemonic": dict(lock_by_mn), "sites": locks},
              open(f"{out}/lock-sites.json", "w"), indent=1)

    # Summary
    cen = {f"{sec} {mn} {cl} notrack={nt}": v for (sec, mn, cl, nt), v in sorted(census.items())}
    summary = {
        "target": name, "insns_total": N, "insns_text": n_text,
        "skipdata_bytes_entries": n_data,
        "fde_functions": len(fdes), "fde_bad_starts": len(bad_starts), "fde_outside_text": len(outside_text),
        "uncovered_with_real_code": len([u for u in uncovered if u["non_padding_insns"]]),
        "plt_stubs_named": len(plt_name),
        "indirect_census": cen,
        "jump_tables": len(tables),
        "jump_tables_with_cmp_bound": sum(1 for t in tables if t["bound_source"] == "cmp/jcc"),
        "jump_table_entries": sum(t["bound"] for t in tables),
        "jump_tables_all_targets_ok": sum(1 for t in tables if not t["bad_targets"]),
        "jump_table_overlaps": tbl_overlaps,
        "jump_tables_truncated": [hex(t["site"]) for t in tables if t.get("truncated_at") is not None],
        "fs_classes": dict(fs_cls),
        "lock_count": len(locks), "lock_by_mnemonic": dict(lock_by_mn),
        "lsda": {k: v for k, v in lsda_info.items() if k != "catch_functions_sample"},
        "code_pointer_slots_in_data": len(cp),
        "lea_rip_code_distinct": len(lea_code),
    }
    json.dump(summary, open(f"{out}/stage-a-summary.json", "w"), indent=1)
    print(f"[{name}] summary:", json.dumps(summary, indent=1))
    return report


def main():
    os.makedirs(ANALYSIS, exist_ok=True)
    reps = {}
    which = sys.argv[1:] or ["gsrc", "df"]
    for k in which:
        reps[k] = analyze_one(TARGETS[k])
    if set(reps) != {"gsrc", "df"}:
        return
    # Cross-DSO map
    df_exp = {s["name"]: s for s in reps["df"]["defined_dynamic_symbols"]}
    gsrc_exp = {s["name"]: s for s in reps["gsrc"]["defined_dynamic_symbols"]}
    df_imp = set(reps["df"]["imported_functions"]) | set(reps["df"]["imported_objects"])
    gsrc_imp = set(reps["gsrc"]["imported_functions"]) | set(reps["gsrc"]["imported_objects"])
    df_from_gsrc = [gsrc_exp[n] for n in sorted(df_imp & set(gsrc_exp))]
    gsrc_from_df = [df_exp[n] for n in sorted(gsrc_imp & set(df_exp))]
    cross = {
        "df_from_gsrc_count": len(df_from_gsrc),
        "gsrc_from_df_count": len(gsrc_from_df),
        "df_from_gsrc": df_from_gsrc,
        "gsrc_from_df": gsrc_from_df,
    }
    json.dump(cross, open(os.path.join(ANALYSIS, "cross-dso.json"), "w"), indent=1)
    print(f"[cross-dso] df->gsrc={len(df_from_gsrc)}, gsrc->df={len(gsrc_from_df)}")


if __name__ == "__main__":
    main()

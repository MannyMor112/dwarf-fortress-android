#!/usr/bin/env python3
"""Generate src/intrinsics.ll: LLVM IR definitions for the RetDec decoder's @__asm_* helpers (chocolate-doom).

Origin: repo scripts/gen_intrinsics.py (OpenTTD). Changed: no 64-byte buffer thunks / intrinsics_thunks.c. Every
(base mnemonic, exact decoder signature) pair maps to ONE typed C function in src/intrinsics_rt.c through a small
IR wrapper `@cdx.<base>.<ret>.<args>` (canonical, lift-independent name; the tests call these). The decoder's own
names carry a module-dependent `.N` suffix (LLVM renames a second declaration of `__asm_movd` with another type to
`__asm_movd.1`, and N differs from lift to lift), so for every exact name found in the inputs the generator emits
`@<exact> = hidden alias ... @cdx.<...>`.

Inputs (any mix, repeated): build/ir/intrinsics-needed.txt and/or lifted .ll files; every line holding
`<rettype> @__asm_<name>(<argtypes>)` (declare lines, call lines) or `__asm_<name><TAB><rettype>(<args>)` counts.
Helpers with no rule get an aborting stub (cdi_unimplemented) and are listed as GAPS (exit code 2 with --strict).
If one exact name occurs with two signatures (several modules), aliases cannot work: the conflict is reported and
scripts/gen_intrinsics_canon.py must rename the call sites to the canonical names instead.

Usage: gen_intrinsics.py [--strict] [-o src/intrinsics.ll] [--report FILE] INPUT...
"""
import os, re, sys, collections, argparse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WIDTH = {'i1': 1, 'i8': 8, 'i16': 16, 'i32': 32, 'i64': 64, 'i128': 128}

def baseof(name):
    """__asm_movd.12 -> movd (also strips OpenTTD-era __vN / __gN_M suffixes)."""
    n = name[len('__asm_'):] if name.startswith('__asm_') else name
    return re.sub(r'(\.\d+|__v\d+|__g\d+_\d+)+$', '', n)

def tag(ret, args):
    t = lambda s: s.replace('*', 'p').replace(' ', '')
    return '.'.join([t(ret)] + [t(a) for a in args]) if args else t(ret)

def canon_name(base, ret, args):
    return f'cdx.{base}.{tag(ret, args)}'

# ---------------------------------------------------------------- rules
# A rule returns (cfunc, cret, [role per arg]) or None. Roles: X = xmm/scalar operand -> i128 (zext),
# G = integer -> i64 (zext), I = imm/port/byte -> i32 (zext), P = pointer passthrough.
SCALAR_FP = {'addss', 'subss', 'mulss', 'divss', 'addsd', 'subsd', 'mulsd', 'divsd', 'andps'}
PACKED2 = {'pand', 'pandn', 'por', 'pxor', 'paddb', 'paddd', 'paddq', 'psubd', 'pmuludq', 'pcmpeqd', 'pcmpgtd',
           'pcmpgtw', 'packuswb', 'punpcklbw', 'punpcklwd', 'punpckldq', 'punpcklqdq', 'punpckhbw', 'punpckhwd',
           'punpckhdq'}
IMM1 = {'pshufd', 'pshuflw', 'pslld', 'psllq', 'psrad', 'psrlw', 'psrlq', 'psrldq'}
MOV128 = {'movaps', 'movapd', 'movups', 'movupd', 'movdqa', 'movdqu'}

def isint(t): return t in WIDTH

# ---- DF additions (2026-12-06; src/intrinsics_df.c): forms seen in dwarfort / libg_src_lib / libstdc++ / libgcc_s
DF_PACKED2 = {'addpd', 'addps', 'mulpd', 'mulps', 'divps', 'andnpd', 'andnps', 'andpd', 'orpd', 'orps', 'xorpd',
              'xorps', 'maxsd', 'maxss', 'minsd', 'minss', 'cmplepd', 'cmplesd', 'cmpnlesd', 'unpckhpd', 'unpckhps',
              'unpcklpd', 'unpcklps', 'movhlps', 'movlhps', 'paddw', 'psubw', 'psubq', 'pcmpeqb', 'pcmpeqw',
              'pcmpgtb', 'pmaxsw', 'pmulhw', 'pmullw', 'punpckhqdq'}
DF_UNARY = {'cvtdq2pd', 'cvtdq2ps', 'cvttpd2dq', 'cvttps2dq', 'sqrtsd', 'sqrtss'}
DF_SHIFT = {'psllw', 'psraw', 'psrld'}
DF_TRIVIAL = {'pause', 'wait', 'xgetbv', 'incsspq', 'rdsspq', 'stmxcsr', 'fldenv', 'fnstenv', 'fxam'}

def rule_df(base, ret, a):
    n = len(a)
    if base in DF_TRIVIAL:
        return ('=trivial', ret, '')
    if base in DF_PACKED2 and ret == 'i128' and a == ('i128', 'i128'):
        return (f'cdi_{base}', 'i128', 'XX')
    if base in DF_UNARY and ret == 'i128' and a == ('i128',):
        return (f'cdi_{base}', 'i128', 'X')
    if base in ('ucomisd', 'ucomiss') and ret == 'void' and n == 2 and a[0] == 'i128' and isint(a[1]):
        return (f'cdi_{base[1:]}', 'void', 'XX')          # same flags as comisd/comiss (no exception model)
    if base in DF_SHIFT and ret == 'i128' and a == ('i128', 'i8'):
        return (f'cdi_{base}', 'i128', 'XI')
    if base == 'movhps' and ret == 'i128' and a == ('i128', 'i64'):
        return ('cdi_movhps', 'i128', 'XG')
    if base == 'movmskpd' and ret == 'i32' and a == ('i128',):
        return ('cdi_movmskpd', 'i32', 'X')
    if base == 'pinsrw' and ret == 'i128' and n == 3 and a[0] == 'i128' and isint(a[1]) and a[2] == 'i8':
        return ('cdi_pinsrw', 'i128', 'XGI')
    if base == 'shufpd' and ret == 'i128' and a == ('i128', 'i128', 'i8'):
        return ('cdi_shufpd', 'i128', 'XXI')
    if base == 'tzcnt' and ret in ('i32', 'i64') and a == (ret,):
        return (f'cdi_tzcnt{ret[1:]}', 'i64', 'G')
    if base in ('rdrand', 'rdseed') and ret in ('i16', 'i32', 'i64') and a == ():
        return ('cdi_rdrand', 'i64', '')
    if base == 'rep_movsb_memcpy' and ret == 'void' and a == ('i8*', 'i8*', 'i64'):
        return ('cdi_rep_movsb', 'void', 'PPG')
    if base in ('rep_stosb_memset', 'rep_stosd_memset', 'rep_stosw_memset') and ret == 'void' and n == 3 \
            and a[0] == 'i8*' and isint(a[1]) and a[2] == 'i64':
        return (f'cdi_{base[:-7]}', 'void', 'PGG')
    return None

def rule(base, ret, args):
    a = tuple(args); n = len(a)
    r = rule_df(base, ret, a)
    if r is not None:
        return r
    if base in SCALAR_FP and ret == 'i128' and n == 2 and a[0] == 'i128' and isint(a[1]):
        return (f'cdi_{base}', 'i128', 'XX')
    if base in PACKED2 and ret == 'i128' and a == ('i128', 'i128'):
        return (f'cdi_{base}', 'i128', 'XX')
    if base in ('comiss', 'comisd') and ret == 'void' and n == 2 and a[0] == 'i128' and isint(a[1]):
        return (f'cdi_{base}', 'void', 'XX')
    if base in ('cvtsi2ss', 'cvtsi2sd') and ret == 'i128' and a in (('i32',), ('i64',)):
        return (f'cdi_{base}_{a[0][1:]}', 'i128', 'G')
    if base in ('cvtss2sd', 'cvtsd2ss') and ret == 'i128' and n == 1 and isint(a[0]):
        return (f'cdi_{base}', 'i128', 'X')
    if base in ('cvttss2si', 'cvttsd2si') and ret in ('i32', 'i64') and n == 1 and isint(a[0]):
        return (f'cdi_{base}_{ret[1:]}', 'i64', 'X')
    if base in MOV128 and ret == 'i128' and a == ('i128',):
        return ('cdi_mov128', 'i128', 'X')
    if base in MOV128 and ret == 'i64' and a == ('i128',):          # L9 store form
        return ('cdi_movaps_store_i64', 'i64', 'X')
    if base in MOV128 and ret == 'void' and a == ('i128', 'i128'):  # L7 store form (address lost)
        return ('cdi_store128_lost', 'void', 'XX')
    if base == 'movq' and ret == 'void' and a == ('i64', 'i128'):   # L7 store form (address lost)
        return ('cdi_store64_lost', 'void', 'GX')
    if base in ('movd', 'movss') and ret == 'i128' and a == ('i32',):
        return ('cdi_zext32', 'i128', 'X')
    if base in ('movq', 'movsd') and ret == 'i128' and a == ('i64',):
        return ('cdi_zext64', 'i128', 'X')
    if base in ('movd', 'movss') and ret in ('i32', 'i64') and a == ('i128',):
        return ('cdi_low32', 'i64', 'X')
    if base in ('movq', 'movsd') and ret == 'i64' and a == ('i128',):
        return ('cdi_low64', 'i64', 'X')
    if base == 'movss' and ret == 'i128' and a == ('i128', 'i128'):
        return ('cdi_movss_merge', 'i128', 'XX')
    if base in IMM1 and ret == 'i128' and a == ('i128', 'i8'):
        return (f'cdi_{base}', 'i128', 'XI')
    if base == 'shufps' and ret == 'i128' and a == ('i128', 'i128', 'i8'):
        return ('cdi_shufps', 'i128', 'XXI')
    if base == 'pextrw' and ret in ('i32', 'i64') and a == ('i128', 'i8'):
        return ('cdi_pextrw', 'i32', 'XI')
    if base in ('rep_movsd_memcpy', 'rep_movsq_memcpy') and ret == 'void' and a == ('i8*', 'i8*', 'i64'):
        return (f'cdi_{base[:-7]}', 'void', 'PPG')
    if base == 'rep_stosq_memset' and ret == 'void' and a == ('i8*', 'i64', 'i64'):
        return ('cdi_rep_stosq', 'void', 'PGG')
    if base == 'hlt' and ret == 'void' and a == ():
        return ('cdi_hlt', 'void', '')
    if base == 'in' and ret == 'i8' and a == ('i16',):
        return ('cdi_in8', 'i32', 'I')
    if base == 'out' and ret == 'void' and a == ('i16', 'i8'):
        return ('cdi_out8', 'void', 'II')
    return None

ROLE_T = {'X': 'i128', 'G': 'i64', 'I': 'i32', 'P': 'i8*'}

# Every form the chocolate-doom decoder output was seen to use (build/intr lift of all 160 SSE/string functions,
# 1,764 instructions). Always emitted, so the canonical names exist for the tests even before a lift.
KNOWN = """
i128 addsd(i128,i128); i128 addss(i128,i128); i128 andps(i128,i128); void comisd(i128,i128);
void comiss(i128,i128); void comiss(i128,i32); i128 cvtsd2ss(i128); i128 cvtsi2sd(i32); i128 cvtsi2sd(i64);
i128 cvtsi2ss(i32); i128 cvtsi2ss(i64); i128 cvtss2sd(i128); i128 cvtss2sd(i32); i32 cvttsd2si(i128);
i64 cvttsd2si(i128); i32 cvttss2si(i128); i64 cvttss2si(i128); i128 divsd(i128,i128); i128 divss(i128,i128);
i128 divss(i128,i32); i128 movapd(i128); i128 movaps(i128); i64 movaps(i128); i128 movd(i32); i32 movd(i128);
i64 movd(i128); i128 movdqa(i128); i128 movdqu(i128); i128 movq(i64); void movq(i64,i128); i128 movsd(i64);
i64 movsd(i128); i128 movss(i128,i128); i128 movss(i32); i64 movss(i128); void movups(i128,i128);
i128 mulsd(i128,i128); i128 mulsd(i128,i64); i128 mulss(i128,i128); i128 mulss(i128,i32);
i128 packuswb(i128,i128); i128 paddb(i128,i128); i128 paddd(i128,i128); i128 paddq(i128,i128);
i128 pand(i128,i128); i128 pandn(i128,i128); i128 pcmpeqd(i128,i128); i128 pcmpgtd(i128,i128);
i128 pcmpgtw(i128,i128); i32 pextrw(i128,i8); i128 pmuludq(i128,i128); i128 por(i128,i128);
i128 pshufd(i128,i8); i128 pshuflw(i128,i8); i128 pslld(i128,i8); i128 psllq(i128,i8); i128 psrad(i128,i8);
i128 psrldq(i128,i8); i128 psrlq(i128,i8); i128 psrlw(i128,i8); i128 psubd(i128,i128);
i128 punpckhbw(i128,i128); i128 punpckhdq(i128,i128); i128 punpckhwd(i128,i128); i128 punpcklbw(i128,i128);
i128 punpckldq(i128,i128); i128 punpcklqdq(i128,i128); i128 punpcklwd(i128,i128); i128 pxor(i128,i128);
i128 shufps(i128,i128,i8); i128 subsd(i128,i128); i128 subss(i128,i128); i128 subss(i128,i32);
void rep_movsd_memcpy(i8*,i8*,i64); void rep_movsq_memcpy(i8*,i8*,i64); void rep_stosq_memset(i8*,i64,i64);
void hlt(); i8 in(i16); void out(i16,i8)
"""

def parse_known():
    out = []
    for item in KNOWN.replace('\n', ' ').split(';'):
        m = re.match(r'\s*(\S+)\s+(\w+)\((.*)\)\s*$', item)
        out.append((m.group(2), m.group(1), tuple(x.strip() for x in m.group(3).split(',') if x.strip())))
    return out

# ---------------------------------------------------------------- input parsing
PAT_LL = re.compile(r'(?:^|[\s(=])(void|i\d+|i8\*)\s+@"?(__asm_[\w.]+)"?\s*\(([^)]*)\)')
PAT_TSV = re.compile(r'^\s*@?(__asm_[\w.]+)\s+(void|i\d+|i8\*)\s*\(([^)]*)\)')

def argtypes(s):
    out = []
    for part in s.split(','):
        part = part.strip()
        if not part: continue
        # "i128 %x", "i8* %p", "i32 noundef %v" -> type only
        t = re.match(r'(i\d+\*?|void|float|double|x86_fp80|<[^>]*>|\{[^}]*\})', part)
        out.append(t.group(1) if t else part.split()[0])
    return tuple(out)

def read_inputs(paths):
    sigs = collections.defaultdict(set)
    for p in paths:
        for line in open(p, errors='replace'):
            if '__asm_' not in line: continue
            for m in PAT_LL.finditer(line):
                sigs[m.group(2)].add((m.group(1), argtypes(m.group(3))))
            m = PAT_TSV.match(line)
            if m: sigs[m.group(1)].add((m.group(2), argtypes(m.group(3))))
    return sigs

# ---------------------------------------------------------------- emit
def conv(val, frm, to, k, L):
    """emit conversion of %val from type frm to type to; return new value name"""
    if frm == to: return val
    wf, wt = WIDTH[frm], WIDTH[to]
    op = 'zext' if wt > wf else 'trunc'
    L.append(f'  %c{k} = {op} {frm} {val} to {to}')
    return f'%c{k}'

def emit_canon(base, ret, args, r, L, decls):
    cname = canon_name(base, ret, args)
    if r is None:
        sname = f'__asm_{base}({",".join(args)}) -> {ret}'
        gs = f'@.gap.{tag(ret, args)}.{base}'
        s = sname.encode() + b'\0'
        L.append(f'{gs} = private unnamed_addr constant [{len(s)} x i8] c"{sname}\\00"')
        decls.add('declare hidden void @cdi_unimplemented(i8*)')
        params = ', '.join(f'{t} %a{i}' for i, t in enumerate(args))
        L.append(f'define hidden {ret} @{cname}({params}) {{')
        L.append(f'  call void @cdi_unimplemented(i8* getelementptr ([{len(s)} x i8], [{len(s)} x i8]* {gs}, i64 0, i64 0))')
        L.append('  ' + ('ret void' if ret == 'void' else f'ret {ret} undef' if not ret.endswith('*') else f'ret {ret} null'))
        L.append('}\n')
        return cname
    cfunc, cret, roles = r
    if cfunc == '=trivial':                       # DF: no architectural effect we model (CET, MXCSR, x87 env, pause)
        params = ', '.join(f'{t} %a{i}' for i, t in enumerate(args))
        L.append(f'define hidden {ret} @{cname}({params}) {{')
        L.append('  ' + ('ret void' if ret == 'void' else f'ret {ret} zeroinitializer' if ret.startswith('i') and int(ret[1:]) > 64
                         else f'ret {ret} 0' if ret.startswith('i') else f'ret {ret} 0.0'))
        L.append('}\n')
        return cname
    ctypes = [ROLE_T[x] for x in roles]
    decls.add(f'declare hidden {cret} @{cfunc}({", ".join(ctypes)})')
    params = ', '.join(f'{t} %a{i}' for i, t in enumerate(args))
    L.append(f'define hidden {ret} @{cname}({params}) {{')
    cargs = []
    for i, (t, ct) in enumerate(zip(args, ctypes)):
        v = f'%a{i}' if t == ct or ct == 'i8*' else conv(f'%a{i}', t, ct, i, L)
        cargs.append(f'{ct} {v}')
    call = f'call {cret} @{cfunc}({", ".join(cargs)})'
    if cret == 'void':
        L.append(f'  {call}'); L.append('  ret void')
    else:
        L.append(f'  %r = {call}')
        v = conv('%r', cret, ret, 'r', L) if ret != 'void' else None
        L.append(f'  ret {ret} {v}')
    L.append('}\n')
    return cname

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('inputs', nargs='*')
    ap.add_argument('-o', default=os.path.join(ROOT, 'src/intrinsics.ll'))
    ap.add_argument('--report', default=None)
    ap.add_argument('--strict', action='store_true')
    o = ap.parse_args()
    sigs = read_inputs(o.inputs)
    forms = collections.OrderedDict()   # (base, ret, args) -> rule
    for base, ret, args in parse_known():
        forms[(base, ret, args)] = rule(base, ret, args)
        assert forms[(base, ret, args)] is not None, (base, ret, args)
    conflicts, gaps, newforms = [], [], []
    aliases = []
    for name in sorted(sigs):
        ss = sigs[name]
        if len(ss) > 1:
            conflicts.append((name, sorted(ss)))
            for (ret, args) in ss:      # DF: modules use canonical names (canon_asm.py): emit every form, no alias
                key = (baseof(name), ret, args)
                if key not in forms:
                    forms[key] = rule(*key)
                    (newforms if forms[key] else gaps).append((name,) + key)
            continue
        (ret, args), = ss
        key = (baseof(name), ret, args)
        if key not in forms:
            forms[key] = rule(*key)
            (newforms if forms[key] else gaps).append((name,) + key)
        aliases.append((name, key))
    L = ['; GENERATED by scripts/gen_intrinsics.py - do not edit. RetDec decoder @__asm_* helpers for chocolate-doom.',
         '; cdx.<base>.<ret>.<args> = canonical wrapper (lift-independent); @__asm_<name>[.N] = aliases for the',
         f'; exact names in: {", ".join(os.path.relpath(p, ROOT) for p in o.inputs) or "(no inputs)"}', '']
    body, decls = [], set()
    for (base, ret, args), r in forms.items():
        emit_canon(base, ret, args, r, body, decls)
    L += sorted(decls) + [''] + body
    for name, (base, ret, args) in aliases:
        cn = canon_name(base, ret, args)
        fty = f'{ret} ({", ".join(args)})'
        L.append(f'@{name} = hidden alias {fty}, {fty}* @{cn}')
    open(o.o, 'w').write('\n'.join(L) + '\n')
    rep = [f'canonical forms: {len(forms)} (known {len(parse_known())}, new from inputs {len(newforms)}, gaps {len(gaps)})',
           f'exact names aliased: {len(aliases)}; name conflicts: {len(conflicts)}']
    for g in newforms: rep.append(f'NEW-UNTESTED {g[0]}: {g[2]} {g[1]}({",".join(g[3])}) (rule exists, no differential test yet)')
    for g in gaps: rep.append(f'GAP {g[0]}: {g[2]} {g[1]}({",".join(g[3])}) -> aborting stub')
    for n, ss in conflicts: rep.append(f'CONFLICT {n}: {ss} -> run gen_intrinsics_canon.py on the modules')
    print('\n'.join(rep))
    if o.report: open(o.report, 'w').write('\n'.join(rep) + '\n')
    if o.strict and (gaps or conflicts): sys.exit(2)

if __name__ == '__main__':
    main()

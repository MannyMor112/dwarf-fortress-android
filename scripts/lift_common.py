"""Shared helpers for the chocolate-doom LIFT pass chain (new file; no single repo counterpart).

Collects the pieces every ported repo pass re-implemented with OpenTTD constants:
  - insn map (analysis/insn-map.tsv, capstone Intel syntax, x86 VMA 0-based) re-keyed at B + v,
    mnemonics normalized ("notrack jmp" -> "jmp", "bnd jmp" -> "jmp")
  - function splitting (close on bare "}" lines only: skill 02 section 4, T5)
  - pass markers for idempotence ("; PASS <name>" header line: a second run is a no-op)
  - verify-then-write with llvm-as-14 (skill hard rule 2)
"""
import os, re, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cdconf import *

MARKER = re.compile(r"^; 0x([0-9a-f]+)\s*$")
DEFINE = re.compile(r"^define \S+ @([A-Za-z_$][\w.$]*)\(")
DECLBL = re.compile(r"^(dec_label_pc_([0-9a-f]+)):")
ANYLABEL = re.compile(r"^([A-Za-z_$.][\w.$]*|\d+):|^; <label>:(\d+):")
TERM = re.compile(r"^  (br |ret |switch |indirectbr |unreachable|resume )")
STOREPC = re.compile(r"^  store volatile i64 (\d+), i64\* @_asm_program_counter\s*$")

_INSN = None
def insn_map():
    """B+v -> (len, mnemonic(normalized), operands)"""
    global _INSN
    if _INSN is None:
        _INSN = {}
        for l in open(os.path.join(ANALYSIS, "insn-map.tsv")):
            if l.startswith("#"):
                continue
            p = l.rstrip("\n").split("\t")
            mn = p[2]
            for pre in ("notrack ", "bnd "):
                if mn.startswith(pre):
                    mn = mn[len(pre):]
            _INSN[B + int(p[0], 16)] = (int(p[1]), mn, p[3] if len(p) > 3 else "")
    return _INSN

JCC = {"je", "jne", "js", "jns", "jb", "jae", "jbe", "ja", "jl", "jge", "jle", "jg", "jo", "jno", "jp", "jnp"}

def direct_target(a):
    """(kind, target B+v) for a direct jmp/jcc/call at B+v a, else None"""
    n, mn, op = insn_map().get(a, (0, "", ""))
    if not op.startswith("0x"):
        return None
    if mn == "jmp":
        return ("jmp", B + int(op, 16))
    if mn in JCC:
        return ("jcc", B + int(op, 16))
    if mn == "call":
        return ("call", B + int(op, 16))
    return None

def load_funclist():
    """[(name, start, end_exclusive)] in B+v space"""
    out = []
    for l in open(os.path.join(IRDIR, "funclist.txt")):
        n, s, e = l.split()
        out.append((n, int(s, 16), int(e, 16)))
    return out

def split_functions(lines):
    """[(name, i_define, i_close)] closing on bare '}' lines only"""
    defs = []
    i = 0
    n = len(lines)
    while i < n:
        m = DEFINE.match(lines[i])
        if m and lines[i].rstrip().endswith("{"):
            j = i + 1
            while j < n and lines[j].rstrip("\n") != "}":
                j += 1
            defs.append((m.group(1), i, j))
            i = j + 1
        else:
            i += 1
    return defs

def pass_applied(lines, name):
    tag = f"; PASS {name}"
    return any(l.rstrip("\n") == tag for l in lines[:64])

def mark_pass(lines, name):
    """insert '; PASS name' after the source_filename/ModuleID header lines"""
    tag = f"; PASS {name}\n"
    k = 0
    while k < len(lines) and (lines[k].startswith("; ModuleID") or lines[k].startswith("source_filename")
                              or lines[k].startswith("; PASS ")):
        k += 1
    lines.insert(k, tag)
    return lines

def verify_write(lines, out_path, as_bin=LLVM_AS):
    """write to temp, llvm-as it, then move into place. Exits 2 on failure (temp kept for inspection)."""
    d = os.path.dirname(os.path.abspath(out_path))
    fd, tmp = tempfile.mkstemp(suffix=".ll", dir=d, prefix=".tmp_")
    with os.fdopen(fd, "w") as f:
        f.writelines(lines)
    r = subprocess.run([as_bin, tmp, "-o", "/dev/null"], capture_output=True, text=True)
    if r.returncode != 0:
        bad = out_path + ".FAILED.ll"
        os.replace(tmp, bad)
        print(f"VERIFY FAILED -> {bad}\n{r.stderr[:3000]}")
        sys.exit(2)
    os.replace(tmp, out_path)
    print(f"verified + written {out_path}")

def read_lines(p):
    with open(p) as f:
        return f.readlines()

def run_pass(name, fn, argv):
    """standard CLI: pass.py IN OUT ; fn(lines) -> (lines, counts dict). Idempotent via PASS marker."""
    if len(argv) != 3:
        print(f"usage: {argv[0]} IN.ll OUT.ll"); sys.exit(1)
    lines = read_lines(argv[1])
    if pass_applied(lines, name):
        print(f"{name}: already applied to {argv[1]} (no-op)")
        if os.path.abspath(argv[1]) != os.path.abspath(argv[2]):
            verify_write(lines, argv[2])
        return
    lines, counts = fn(lines)
    mark_pass(lines, name)
    print(f"{name}: " + ", ".join(f"{k}={v}" for k, v in counts.items()))
    verify_write(lines, argv[2])

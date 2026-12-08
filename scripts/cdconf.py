"""Per-chunk constants for the Chocolate Doom pass chain reused on the DF images (see CONVENTIONS.md, DEVLOG 2026-12-06).
The copied passes do `from cdconf import *`. Env:
  DF_IMAGE     = df | gsrc | stdcxx | gcc_s   (dfconf.TARGETS; default df)
  DF_CHUNK_DIR = build/ir/<image>/cNN
  IRDIR    = <chunk>              (funclist.txt, merge-groups.tsv, jt-labels.tsv, ... per chunk)
  ANALYSIS = <chunk>/analysis     (chunk subset of analysis/<image>)
B = the image base (df: 0, original VMAs; the .so images are rebased).
"""
import os
from elftools.elf.elffile import ELFFile
from dfconf import TARGETS
IMAGE = os.environ.get("DF_IMAGE", "df")
_T = TARGETS[IMAGE]
B = _T["B"]
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))     # projects/dwarf-fortress
BIN = _T["bin"]
IMGDIR = os.path.join(ROOT, "build/ir", IMAGE)
IRDIR = os.environ.get("DF_CHUNK_DIR") or os.path.join(IMGDIR, "NO_CHUNK_SET")
ANALYSIS = os.path.join(IRDIR, "analysis")
TOOLS = os.path.join(ROOT, "tools")
MINI_LIFTER = os.path.join(ROOT, "build/tools/mini_lifter_sel")
LLVM_AS = "llvm-as-14"
CLANG = "clang-14"
TEXT_LO, TEXT_HI = _T["exec_lo"], _T["exec_hi"]
PLT_LO, PLT_HI = _T["plt_lo"], _T["plt_hi"]
with open(BIN, "rb") as _f:
    _LOADS = [(s["p_vaddr"], s["p_vaddr"] + s["p_filesz"], s["p_offset"]) for s in ELFFile(_f).iter_segments()
              if s["p_type"] == "PT_LOAD"]
def rb(v): return B + v
def FILE_OFF(v):
    """link VMA -> file offset (program headers)"""
    for lo, hi, off in _LOADS:
        if lo <= v < hi:
            return off + (v - lo)
    raise ValueError(f"VMA 0x{v:x} not in a PT_LOAD file range of {BIN}")

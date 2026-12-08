"""Project constants for Dwarf Fortress Classic 53.17 (see CONVENTIONS.md). Import with: from dfconf import *"""
import os

# Base addresses for the two lifted x86-64 binaries
B_DF = 0                                # dwarfort is ET_EXEC mapped at original VMAs 0x400000..0x2fb7000
B_GSRC = 0x2000000000                   # libg_src_lib.so is ET_DYN PIE rebased at 0x2000000000..0x2000500000

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # projects/dwarf-fortress
ORIG_DIR = os.path.join(ROOT, "originals/df53")
BIN_DF = os.path.join(ORIG_DIR, "dwarfort")
BIN_GSRC = os.path.join(ORIG_DIR, "libg_src_lib.so")

ANALYSIS = os.path.join(ROOT, "analysis")
BUILD = os.path.join(ROOT, "build")
IRDIR = os.path.join(BUILD, "ir")
IRXZDIR = os.path.join(BUILD, "ir-xz")
RUNDIR = os.path.join(BUILD, "run")
TOOLS = os.path.join(ROOT, "tools")
MINI_LIFTER = os.path.join(TOOLS, "bin/mini_lifter")
LLVM_AS = "llvm-as-14"
CLANG = "clang-14"

# dwarfort link VMAs (ET_EXEC, B_DF = 0)
DF_IMG_LO, DF_IMG_HI = 0x400000, 0x2fb7000
DF_EXEC_LO, DF_EXEC_HI = 0x422000, 0x20bf4b5
DF_TEXT_LO, DF_TEXT_HI = 0x426c20, 0x20bf4a6
DF_PLT_LO, DF_PLT_HI = 0x422020, 0x426c20        # .plt + .plt.got + .plt.sec
DF_ENTRY = 0x580020

# libg_src_lib.so link VMAs (ET_DYN base 0, rebased by +B_GSRC)
GSRC_SPAN = 0x500000
GSRC_EXEC_LO, GSRC_EXEC_HI = 0x32000, 0x1377d9
GSRC_TEXT_LO, GSRC_TEXT_HI = 0x389b0, 0x1377cc
GSRC_PLT_LO, GSRC_PLT_HI = 0x32020, 0x389b0      # .plt + .plt.got + .plt.sec

TARGETS = {
    "df": {
        "name": "df",
        "bin": BIN_DF,
        "B": B_DF,
        "img_lo": DF_IMG_LO,
        "span": DF_IMG_HI - DF_IMG_LO,
        "exec_lo": DF_EXEC_LO,
        "exec_hi": DF_EXEC_HI,
        "text_lo": DF_TEXT_LO,
        "text_hi": DF_TEXT_HI,
        "plt_lo": DF_PLT_LO,
        "plt_hi": DF_PLT_HI,
    },
    "gsrc": {
        "name": "gsrc",
        "bin": BIN_GSRC,
        "B": B_GSRC,
        "img_lo": 0,
        "span": GSRC_SPAN,
        "exec_lo": GSRC_EXEC_LO,
        "exec_hi": GSRC_EXEC_HI,
        "text_lo": GSRC_TEXT_LO,
        "text_hi": GSRC_TEXT_HI,
        "plt_lo": GSRC_PLT_LO,
        "plt_hi": GSRC_PLT_HI,
    },
}

# x86 runtime libraries lifted as images too (DEVLOG 2026-12-06: libstdc++ lifted, not called natively)
B_STDCXX = 0x2100000000                 # libstdc++.so.6.0.30 (GCC 12, Debian bookworm x86-64 sysroot)
B_GCC_S = 0x2200000000                  # libgcc_s.so.1
BIN_STDCXX = os.path.join(ROOT, "originals/x86libs/libstdc++.so.6")
BIN_GCC_S = os.path.join(ROOT, "originals/x86libs/libgcc_s.so.1")
TARGETS["stdcxx"] = {"name": "stdcxx", "bin": BIN_STDCXX, "B": B_STDCXX, "img_lo": 0, "span": 0x300000,
                     "exec_lo": 0x99000, "exec_hi": 0x1995c9, "text_lo": 0x9d1d0, "text_hi": 0x1995be,
                     "plt_lo": 0x99020, "plt_hi": 0x9d1c8}
TARGETS["gcc_s"] = {"name": "gcc_s", "bin": BIN_GCC_S, "B": B_GCC_S, "img_lo": 0, "span": 0x100000,
                    "exec_lo": 0x3000, "exec_hi": 0x198d1, "text_lo": 0x3350, "text_hi": 0x198c5,
                    "plt_lo": 0x3020, "plt_hi": 0x3348}

def rb(v, B=0):
    return B + v

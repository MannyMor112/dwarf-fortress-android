#!/usr/bin/env python3
"""Phase 1 pilot: lift one contiguous slice of dwarfort FDE functions with mini_lifter and measure it.
Usage: lift_pilot.py <first_fn_index> <count> <outdir>
Writes <outdir>/{code.bin,funclist.txt,dec.ll,metrics.json}. File offset == VMA - 0x400000 for dwarfort's R E PT_LOAD.
"""
import json, os, resource, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dfconf import ANALYSIS, BIN_DF, MINI_LIFTER, LLVM_AS

def main():
    i0, n, out = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
    os.makedirs(out, exist_ok=True)
    fs = [f for f in json.load(open(os.path.join(ANALYSIS, "df/functions.json")))["functions"] if f["plt_or_section"] == ".text"]
    sel = fs[i0:i0 + n]
    lo, hi = int(sel[0]["start"], 16), int(sel[-1]["end"], 16)
    data = open(BIN_DF, "rb").read()
    open(f"{out}/code.bin", "wb").write(data[lo - 0x400000:hi - 0x400000])
    with open(f"{out}/funclist.txt", "w") as fl:
        for f in sel:
            fl.write(f"function_{int(f['start'],16):x} {int(f['start'],16):x} {int(f['end'],16):x}\n")
    t0 = time.time()
    r = subprocess.run(["/usr/bin/time", "-f", "%M %e", MINI_LIFTER, f"{out}/code.bin", hex(lo), f"{out}/funclist.txt", f"{out}/dec.ll"],
                       capture_output=True, text=True)
    dt = time.time() - t0
    rss_kb, wall = r.stderr.strip().splitlines()[-1].split()
    m = {"first": i0, "count": n, "lo": hex(lo), "hi": hex(hi), "code_bytes": hi - lo, "rc": r.returncode,
         "lift_s": round(dt, 1), "lift_maxrss_mb": int(rss_kb) // 1024,
         "ir_bytes": os.path.getsize(f"{out}/dec.ll") if os.path.exists(f"{out}/dec.ll") else 0,
         "largest_fn": max(f["size"] for f in sel)}
    if r.returncode:
        print(r.stderr[-2000:])
    else:
        t1 = time.time()
        v = subprocess.run([LLVM_AS, f"{out}/dec.ll", "-o", "/dev/null"], capture_output=True, text=True)
        m["llvm_as_rc"], m["llvm_as_s"] = v.returncode, round(time.time() - t1, 1)
        if v.returncode: print(v.stderr[:2000])
        m["defines"] = sum(1 for l in open(f"{out}/dec.ll") if l.startswith("define "))
    json.dump(m, open(f"{out}/metrics.json", "w"), indent=1)
    print(json.dumps(m))

if __name__ == "__main__":
    main()

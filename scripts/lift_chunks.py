#!/usr/bin/env python3
"""DF chunked LIFT driver (dwarfort). Plan: build/ir/df/chunks.json (plan_chunks.py).
  lift_chunks.py prep                  -> per-chunk dirs c00..cNN with funclist.txt + analysis/ subsets, code.bin
  lift_chunks.py run <ids|all> [--opt -O0] [--keep] [--no-compile]
Per chunk (skill 02 3b chain, DF additions marked *):
  lift (mini_lifter, selected ranges)* -> chunkfix* -> merge -> cfrepair -> ab -> tailjmp -> c -> d -> repstr -> e
  -> movsx32 -> tls -> f -> shadow -> jtlabels -> jt (+jt_check) -> idiv (+detect) -> detectors -> estack check
  -> llvm-as + clang-14 -fPIC. Intermediates deleted unless --keep (disk: ~100 MB IR per stage per chunk).
Writes <chunk>/metrics.json (times, sizes, pass counts in <chunk>/chain.log).
"""
import bisect, json, os, shutil, subprocess, sys, time
S = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, S)
from dfconf import ANALYSIS, IRDIR, TARGETS
from elftools.elf.elffile import ELFFile

IMG = sys.argv[sys.argv.index("--image") + 1] if "--image" in sys.argv else "df"
T = TARGETS[IMG]
B = T["B"]
DFIR = os.path.join(IRDIR, IMG)
with open(T["bin"], "rb") as _f:
    EXEC = [(g["p_vaddr"], g["p_filesz"], g["p_offset"]) for g in ELFFile(_f).iter_segments()
            if g["p_type"] == "PT_LOAD" and g["p_flags"] & 1][0]     # the R E PT_LOAD (vaddr, filesz, offset)
CHAIN = [("pass_chunkfix.py", "dec.ll", "s0.cf.ll"), ("pass_merge.py", "s0.cf.ll", "s2.merge.ll"),
         ("pass_cfrepair.py", "s2.merge.ll", "s3.cf.ll"), ("pass_ab.py", "s3.cf.ll", "s4.ab.ll"),
         ("fix_tailjmp_push.py", "s4.ab.ll", "s5.tj.ll"), ("pass_c.py", "s5.tj.ll", "s6.c.ll"),
         ("pass_d.py", "s6.c.ll", "s7.d.ll"), ("fix_repstr.py", "s7.d.ll", "s7b.rep.ll"),
         ("pass_e.py", "s7b.rep.ll", "s8.e.ll"), ("fix_movsx32.py", "s8.e.ll", "s9.sx.ll"),
         ("pass_tls.py", "s9.sx.ll", "s10.tls.ll"), ("pass_f.py", "s10.tls.ll", "s11.f.ll"),
         ("fix_shadow_labels.py", "s11.f.ll", "s12.shadow.ll"), ("pass_jtlabels.py", "s12.shadow.ll", "s13.jtl.ll")]

def cdir(k): return os.path.join(DFIR, f"c{k:02d}")

def prep():
    plan = json.load(open(os.path.join(DFIR, "chunks.json")))
    data = open(T["bin"], "rb").read()
    code = os.path.join(DFIR, "code.bin")
    open(code, "wb").write(data[EXEC[2]:EXEC[2] + EXEC[1]])          # R E PT_LOAD, lifted at B + its vaddr
    rng = []                                                        # (start, end, chunk)
    for ch in plan["chunks"]:
        d = cdir(ch["id"]); os.makedirs(os.path.join(d, "analysis"), exist_ok=True)
        with open(os.path.join(d, "funclist.txt"), "w") as f:
            for s, e in ch["funcs"]:
                f.write(f"function_{B+int(s,16):x} {B+int(s,16):x} {B+int(e,16):x}\n")
                rng.append((int(s, 16), int(e, 16), ch["id"]))
        with open(os.path.join(d, "analysis/cold-groups.tsv"), "w") as f:
            f.write("# cold\tparent\n")
            for c, p in ch["cold"]:
                f.write(f"{c}\t{p}\n")
    rng.sort()
    rs = [r[0] for r in rng]
    def chunk_of(a):
        i = bisect.bisect_right(rs, a) - 1
        return rng[i][2] if i >= 0 and rng[i][0] <= a < rng[i][1] else None
    n = len(plan["chunks"])
    # insn-map + indirect-sites subsets (one pass over each file)
    for fname in ("insn-map.tsv", "indirect-sites.tsv"):
        outs = [open(os.path.join(cdir(k), "analysis", fname), "w") for k in range(n)]
        for l in open(os.path.join(ANALYSIS, IMG, fname)):
            if l.startswith("#"):
                for o in outs: o.write(l)
                continue
            a = int(l.split("\t", 1)[0], 16)
            k = chunk_of(a)
            if k is not None:
                outs[k].write(l)
        for o in outs: o.close()
    jt = json.load(open(os.path.join(ANALYSIS, IMG, "jump-tables.json")))
    # heuristic-bound tables (no cmp/ja in the binary): Stage A's length guess can run past the real table.
    # Truncate at the first target that is not an instruction start or not inside the function's group
    # (function + its cold fragment from the chunk plan).
    fr = {int(s, 16): int(e, 16) for ch in plan["chunks"] for s, e in ch["funcs"]}
    cold_of = {int(p, 16): int(c, 16) for ch in plan["chunks"] for c, p in ch["cold"]}
    starts_ok = set()
    for l in open(os.path.join(ANALYSIS, IMG, "insn-map.tsv")):
        if not l.startswith("#"):
            starts_ok.add(int(l.split("\t", 1)[0], 16))
    ntrunc = 0
    per = [[] for _ in range(n)]
    for t in jt["tables"]:
        k = chunk_of(int(t["site"], 16))
        if k is None:
            continue
        if t.get("truncated_at") is not None:     # table ran past its section in Stage A: not a real table
            ntrunc += 1
            continue                               # the site keeps the generic resolver tail (pass_c)
        if t.get("bound_source") == "heuristic":
            f0 = int(t["function"], 16); rngs = [(f0, fr[f0])]
            if f0 in cold_of: rngs.append((cold_of[f0], fr[cold_of[f0]]))
            good = 0
            for x in t["targets"]:
                a = int(x, 16)
                if a in starts_ok and any(lo <= a < hi for lo, hi in rngs): good += 1
                else: break
            if good < len(t["targets"]):
                ntrunc += 1
                t = dict(t, targets=t["targets"][:good], entries_int32=t["entries_int32"][:good], bound=hex(good),
                         unique_targets=sorted(set(t["targets"][:good]), key=lambda x: int(x, 16)), bad_targets=[])
            if good == 0:
                continue                                  # nothing usable: leave the site to the resolver/interpreter
        per[k].append(t)
    print(f"prep: heuristic jump tables truncated: {ntrunc}")
    for k in range(n):
        json.dump({**{x: jt[x] for x in jt if x != "tables"}, "count": len(per[k]), "tables": per[k]},
                  open(os.path.join(cdir(k), "analysis/jump-tables.json"), "w"))
    print(f"prep: {n} chunks; jump tables per chunk {[len(p) for p in per]}")

def sh(args, log, env):
    t = time.time()
    r = subprocess.run(args, stdout=log, stderr=subprocess.STDOUT, env=env)
    return r.returncode, time.time() - t

def run_chunk(k, opt, keep, compile_):
    d = cdir(k)
    env = dict(os.environ, DF_CHUNK_DIR=d, DF_IMAGE=IMG, MINI_LIFTER_SELECTED="1")
    log = open(os.path.join(d, "chain.log"), "a")
    m = {"chunk": k, "stages": {}}
    def step(name, args):
        log.write(f"\n== {name}: {' '.join(args)}\n"); log.flush()
        rc, dt = sh(args, log, env)
        m["stages"][name] = round(dt, 1)
        if rc:
            m["failed"] = name; m["rc"] = rc
            json.dump(m, open(os.path.join(d, "metrics.json"), "w"), indent=1)
            print(f"c{k:02d}: FAILED at {name} rc={rc} (see {d}/chain.log)"); return False
        return True
    P = lambda f: os.path.join(d, f)
    py = [sys.executable, "-I"]
    from dfconf import ROOT
    ml = os.path.join(ROOT, "build/tools/mini_lifter_sel")
    # resume: start at the first chain step whose input still exists (inputs are deleted only after the next
    # stage verified), unless the chunk already has final.ll
    start = None
    if not os.path.exists(P("final.ll")):
        for idx, (_, a, _) in enumerate(CHAIN):
            if os.path.exists(P(a)) and (a == "dec.ll" or not os.path.exists(P(CHAIN[idx][2]))):
                start = idx
        if start is None or not os.path.exists(P(CHAIN[start][1])):
            if not step("lift", ["/usr/bin/time", "-f", "maxrss_kb=%M", ml, os.path.join(DFIR, "code.bin"), hex(B + EXEC[0]),
                                 P("funclist.txt"), P("dec.ll")]):
                return False
            start = 0
        log.write(f"\n== resume at {CHAIN[start][0]}\n")
    else:
        start = len(CHAIN)
    prev = CHAIN[-1][2]
    for script, a, b in CHAIN[start:]:
        if not step(script, py + [os.path.join(S, script), P(a), P(b)]):
            return False
        if not keep and a != "dec.ll":
            os.remove(P(a))
        prev = b
    ntab = json.load(open(P("analysis/jump-tables.json")))["count"]
    if os.path.exists(P("final.ll")):
        pass
    elif not step("pass_jt.py", py + [os.path.join(S, "pass_jt.py"), "--expect", str(ntab), "--report", P("jt-report.json"),
                                    "--out", P("s14.jt.ll"), P(prev)]): return False
    if not os.path.exists(P("final.ll")):
        if not step("jt_check.py", py + [os.path.join(S, "jt_check.py"), P("s14.jt.ll")]): return False
        if not keep and os.path.exists(P(prev)): os.remove(P(prev))
        if not step("fix_idiv_sext.py", py + [os.path.join(S, "fix_idiv_sext.py"), P("s14.jt.ll"), P("final.ll")]): return False
        if not keep: os.remove(P("s14.jt.ll"))
    if not step("fix_f80_double.py", py + [os.path.join(S, "fix_f80_double.py"), P("final.ll"), P("final.ll")]): return False
    if not step("fix_ea_index.py", py + [os.path.join(S, "fix_ea_index.py"), P("final.ll"), P("final.ll")]): return False
    for chk in (["fix_idiv_sext.py", "--detect"], ["fix_detectors.py"], ["fix_movsx32.py", "--detect"],
                ["fix_repstr.py", "--detect"]):
        if not step(chk[0] + " " + " ".join(chk[1:]), py + [os.path.join(S, chk[0])] + chk[1:] + [P("final.ll")]):
            return False
    # estack audit: logged here, gated globally (estack_gate) once every chunk's noreturn set is known
    env["DF_NORETURN_FILE"] = os.path.join(DFIR, "noreturn-fns.txt"); env["DF_NORETURN_EMIT"] = P("noreturn.txt")
    log.write("\n== check_estack.py (non-fatal per chunk)\n"); log.flush()
    r = subprocess.run(py + [os.path.join(S, "check_estack.py"), P("final.ll")], stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, text=True, env=env)
    log.write(r.stdout); m["estack"] = r.stdout.splitlines()[0] if r.stdout else "?"
    m["final_ll_bytes"] = os.path.getsize(P("final.ll"))
    # register bank externalization + declaration hygiene + aarch64 datalayout (lift_split.py, 1 module per chunk)
    if not step("lift_split.py", py + [os.path.join(S, "lift_split.py"), P("final.ll"), "1"]): return False
    if not step("canon_asm.py", py + [os.path.join(S, "canon_asm.py"), P("mod0.ll")]): return False
    if compile_:
        # -O0 objects stay in the chunk dir (what build_runtime/build_android link by default); any other level goes to
        # <chunk>/O1/ etc. so both builds coexist (OPT=O1 in the link scripts selects them)
        obj = P(f"{IMG}_c{k:02d}.o") if opt == "-O0" else P(f"{opt.lstrip('-')}/{IMG}_c{k:02d}.o")
        os.makedirs(os.path.dirname(obj), exist_ok=True)
        if os.path.exists(obj): os.remove(obj)
        if not step("clang", ["/usr/bin/time", "-f", "maxrss_kb=%M", "clang-14", "--target=aarch64-linux-gnu", "-fPIC",
                              opt, "-Wno-override-module", "-c", P("mod0.ll"), "-o", obj]): return False
        m["obj_bytes"] = os.path.getsize(obj)
        if not keep and os.path.exists(P("mod0.ll")): os.remove(P("mod0.ll"))     # ~= final.ll size; disk is tight
    if not keep and os.path.exists(P("dec.ll")):
        os.remove(P("dec.ll"))
    json.dump(m, open(P("metrics.json" if opt == "-O0" else f"metrics{opt}.json"), "w"), indent=1)
    print(f"c{k:02d}: OK {json.dumps(m['stages'])}")
    return True

def main():
    if sys.argv[1] == "prep":
        return prep()
    ids = [a for a in sys.argv[2:] if not a.startswith("--")][0]
    n = len(json.load(open(os.path.join(DFIR, "chunks.json")))["chunks"])
    ks = range(n) if ids == "all" else [int(x) for x in ids.split(",")]
    opt = sys.argv[sys.argv.index("--opt") + 1] if "--opt" in sys.argv else "-O0"
    bad = [k for k in ks if not run_chunk(k, opt, "--keep" in sys.argv, "--no-compile" not in sys.argv)]
    print("failed chunks:", bad)
    sys.exit(1 if bad else 0)

if __name__ == "__main__":
    main()

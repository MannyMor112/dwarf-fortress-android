#!/usr/bin/env python3
"""Chunk plan for dwarfort: union-find of FDE functions linked by direct jmp/jcc into the MIDDLE of another function
(GCC .cold fragments and their parents must be lifted, merged and compiled together), then groups packed into chunks
of ~TARGET code bytes in address order of each group's lowest hot member.
Usage: plan_chunks.py [target_bytes=1500000]  -> build/ir/df/chunks.json, prints group/chunk stats.
Binary only: analysis/df/functions.json + analysis/df/insn-map.tsv.
"""
import bisect, collections, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dfconf import ANALYSIS, IRDIR
IMG = sys.argv[sys.argv.index("--image") + 1] if "--image" in sys.argv else "df"
ARGS = [a for i, a in enumerate(sys.argv[1:]) if a != "--image" and (i == 0 or sys.argv[i] != "--image")]

JCC = {"je","jne","js","jns","jb","jae","jbe","ja","jl","jge","jle","jg","jo","jno","jp","jnp"}

def main():
    target = int(ARGS[0]) if ARGS else 1500000
    fs = [f for f in json.load(open(os.path.join(ANALYSIS, IMG, "functions.json")))["functions"] if f["plt_or_section"] == ".text"]
    S = [int(f["start"], 16) for f in fs]; E = [int(f["end"], 16) for f in fs]
    n = len(S)
    par = list(range(n))
    def find(x):
        while par[x] != x:
            par[x] = par[par[x]]; x = par[x]
        return x
    def own(a):
        i = bisect.bisect_right(S, a) - 1
        return i if i >= 0 and S[i] <= a < E[i] else None
    links = collections.Counter()
    called, endbr = set(), set()
    start_from = collections.defaultdict(set)   # fn index -> fn indices that jmp/jcc to its start
    for l in open(os.path.join(ANALYSIS, IMG, "insn-map.tsv")):
        if l[0] == "#":
            continue
        a, _, mn, op = l.rstrip("\n").split("\t")
        if mn.startswith("notrack ") or mn.startswith("bnd "):
            mn = mn.split(" ", 1)[1]
        if mn == "endbr64":
            endbr.add(int(a, 16))
        elif mn == "call" and op.startswith("0x"):
            called.add(int(op, 16))
        if not ((mn == "jmp" or mn in JCC) and op.startswith("0x")):
            continue
        a = int(a, 16); t = int(op, 16)
        o, ot = own(a), own(t)
        if o is None or ot is None or o == ot:
            continue
        if t == S[ot]:
            start_from[ot].add(o)
        if t != S[ot] or mn in JCC:     # mid-function entry, or conditional jump between functions
            par[find(o)] = find(ot); links[mn == "jmp"] += 1
    groups = collections.defaultdict(list)
    for i in range(n):
        groups[find(i)].append(i)
    gl = sorted(groups.values(), key=lambda g: min(S[i] for i in g))
    gsize = [sum(E[i] - S[i] for i in g) for g in gl]
    chunks, cur, cb = [], [], 0
    for g, sz in zip(gl, gsize):
        if cur and cb + sz > target:
            chunks.append(cur); cur, cb = [], 0
        cur.extend(g); cb += sz
    if cur:
        chunks.append(cur)
    cold = {}     # cold start -> parent start
    ambiguous = []
    for g in gl:
        if len(g) != 2:
            continue
        cand = [i for i in g if S[i] not in endbr and S[i] not in called]
        if len(cand) == 2:   # tiebreak: the cold part is the one whose START the other member jumps to
            cand = [i for i in g if any(o in g and o != i for o in start_from[i])]
        if len(cand) != 1:   # last tiebreak: GCC places .text.unlikely (cold) below the hot code
            cand = [min(g, key=lambda i: S[i])]
        if len(cand) == 1:
            c = cand[0]; p = g[0] if g[1] == c else g[1]
            cold[S[c]] = S[p]
        else:
            ambiguous.append([hex(S[i]) for i in g])
    out = []
    for k, c in enumerate(chunks):
        c.sort()
        out.append({"id": k, "functions": len(c), "code_bytes": sum(E[i] - S[i] for i in c),
                    "lo": hex(S[c[0]]), "hi": hex(E[c[-1]]),
                    "funcs": [[hex(S[i]), hex(E[i])] for i in c],
                    "cold": [[hex(S[i]), hex(cold[S[i]])] for i in c if S[i] in cold]})
    os.makedirs(os.path.join(IRDIR, IMG), exist_ok=True)
    json.dump({"image": IMG, "target_bytes": target, "ambiguous_groups": ambiguous, "chunks": out},
              open(os.path.join(IRDIR, IMG, "chunks.json"), "w"))
    multi = [g for g in gl if len(g) > 1]
    big = sorted(gsize, reverse=True)[:5]
    print(f"functions {n}; cross-fn links jmp={links[True]} jcc={links[False]}; groups {len(gl)} ({len(multi)} multi-member, "
          f"largest members {max(len(g) for g in gl)}); largest groups bytes {big}")
    print(f"cold fragments {len(cold)}; ambiguous 2-member groups {len(ambiguous)} {ambiguous[:5]}")
    print(f"chunks {len(out)}; bytes min/max {min(c['code_bytes'] for c in out)}/{max(c['code_bytes'] for c in out)}; "
          f"functions per chunk max {max(c['functions'] for c in out)}")

if __name__ == "__main__":
    main()

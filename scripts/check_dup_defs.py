#!/usr/bin/env python3
"""check_dup_defs.py - L21 duplicate-definition audit gate for Chocolate Doom.

Adapted from repo root scripts/dup_defs.py (which audited compressed OpenTTD chunks .ll.xz).
Changes vs repo: supports plain .ll, .ll.xz, and ELF .o files (via nm -g --defined-only);
flags ANY duplicate strong global definition across modules (even identical bodies), plus
checks for differing bodies in IR. Exit 0 only when duplicate count is 0.

Usage:
  check_dup_defs.py build/ir/mod*.ll
  check_dup_defs.py --objs build/ir/mod*.o build/run/obj/*.o
"""
import collections, hashlib, lzma, os, re, subprocess, sys


def open_text(path):
    if path.endswith(".xz"):
        return lzma.open(path, "rt", errors="ignore")
    return open(path, "r", errors="ignore")


def audit_ll(paths):
    defs = collections.defaultdict(list)
    for f in paths:
        cur, body = None, []
        with open_text(f) as fh:
            for ln in fh:
                if ln.startswith("define "):
                    m = re.search(r"@([\w.$]+)\(", ln)
                    cur = m.group(1) if m else None
                    body = []
                elif cur is not None:
                    if ln.startswith("}"):
                        norm = re.sub(r"%[\w.$]+", "%v", "\n".join(l for l in body if not l.lstrip().startswith(";")))
                        h = hashlib.md5(norm.encode()).hexdigest()[:8]
                        defs[cur].append((os.path.basename(f), h, len(body)))
                        cur = None
                    else:
                        body.append(ln.rstrip())
    dups = {k: v for k, v in defs.items() if len(v) > 1}
    diff = {k: v for k, v in dups.items() if len({h for _, h, _ in v}) > 1}
    for k, v in sorted(dups.items()):
        tag = "DIFFERING" if k in diff else "identical"
        print(f"DUP ({tag}) {k}: " + " | ".join(f"{fn}:{h}:{n}l" for fn, h, n in v))
    print(f"dup_defs (IR): {len(defs)} unique defines across {len(paths)} files; "
          f"{len(dups)} duplicates ({len(diff)} differing)")
    return 1 if dups else 0


def audit_objs(paths):
    nm = os.environ.get("NM", "nm")
    defs = collections.defaultdict(list)
    for f in paths:
        r = subprocess.run([nm, "-g", "--defined-only", f], capture_output=True, text=True, check=True)
        for ln in r.stdout.splitlines():
            parts = ln.split()
            if len(parts) >= 3:
                sym_type, sym_name = parts[1], parts[2]
                # Strong definitions only (uppercase, excluding W/V weak)
                if sym_type in ("T", "D", "B", "R", "S", "G", "A"):
                    defs[sym_name].append((os.path.basename(f), sym_type))
    dups = {k: v for k, v in defs.items() if len(v) > 1}
    for k, v in sorted(dups.items()):
        print(f"DUP (OBJ) {k}: " + " | ".join(f"{fn}({t})" for fn, t in v))
    print(f"dup_defs (OBJ): {len(defs)} strong global symbols across {len(paths)} objects; {len(dups)} duplicates")
    return 1 if dups else 0


def main():
    args = sys.argv[1:]
    if not args:
        sys.exit(__doc__)
    if args[0] == "--objs":
        sys.exit(audit_objs(args[1:]))
    sys.exit(audit_ll(args))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Which of glomar's functions tools/ct-audit never links.

    tools/ct-coverage.py RLIB BINARY ALLOW
    tools/ct-coverage.py --list RLIB BINARY

RLIB is glomar as ct-audit's opt-level-0 build compiled it, BINARY that
ct-audit. A function in RLIB but not in BINARY is never run under Valgrind
nor seen by asm-audit. ALLOW counts them per source file (`<file> <count>
<reason>`); any other count fails, listing that file's functions, so a new
function outside the audit is reviewed and one the audit comes to reach is
struck. Run from the repository root: a function's file is the longest
module path in its name that is a file under src/.

Names drop generic arguments and crate hashes: `glomar::rsa::keypair::
KeyPair::blinding`, `glomar::hmac::Key as core::fmt::Debug::fmt`.
`--list` prints them, with their files.
"""

import os
import re
import subprocess
import sys
import tempfile
from collections import defaultdict


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


def functions(*objects):
    """Defined text symbols, mangled."""
    out = run("nm", "--defined-only", *objects)
    return {f[2] for f in (line.split() for line in out.splitlines())
            if len(f) == 3 and f[1] in "tTwW"}


def strip_generics(name):
    """Drops `<...>` argument lists that follow a path segment."""
    out, depth = [], 0
    for i, c in enumerate(name):
        if c == "<" and depth == 0 and i > 0 and (name[i - 1].isalnum() or name[i - 1] in ":_"):
            depth = 1
            continue
        if depth:
            depth += {"<": 1, ">": -1}.get(c, 0)
            continue
        out.append(c)
    return "".join(out).replace("::::", "::").replace("::(", "(")


def normalized(name):
    name = re.sub(r"\[[0-9a-f]+\]", "", name).replace("->", "~~")
    name = strip_generics(name)
    if name.startswith("<"):
        depth = 0
        for i, c in enumerate(name):
            depth += {"<": 1, ">": -1}.get(c, 0)
            if depth == 0:
                break
        inner, rest = name[1:i], name[i + 1:]
        name = inner + rest
    return name.replace("~~", "->")


def uncovered(rlib, binary):
    with tempfile.TemporaryDirectory() as scratch:
        members = [m for m in run("ar", "t", rlib).split() if m.endswith(".o")]
        subprocess.run(["ar", "x", os.path.abspath(rlib), *members], cwd=scratch, check=True)
        missing = functions(*(os.path.join(scratch, m) for m in members)) - functions(binary)
    names = run_demangle(sorted(missing))
    return sorted({n for n in map(normalized, names) if n.startswith("glomar::")})


def run_demangle(names):
    return subprocess.run(["c++filt"], input="\n".join(names), check=True,
                          capture_output=True, text=True).stdout.splitlines()


def source_file(name):
    segments = name.split(" as ")[0].split("::")[1:]
    found = "src/lib.rs"
    for k in range(1, len(segments) + 1):
        path = "src/" + "/".join(segments[:k])
        for candidate in (path + ".rs", path + "/mod.rs"):
            if os.path.exists(candidate):
                found = candidate
    return found


def main():
    if sys.argv[1] == "--list":
        for name in uncovered(*sys.argv[2:4]):
            print(f"{source_file(name)} {name}")
        return
    rlib, binary, allow = sys.argv[1:4]
    by_file = defaultdict(list)
    for name in uncovered(rlib, binary):
        by_file[source_file(name)].append(name)
    reviewed = {}
    with open(allow) as f:
        for line in f:
            if line.strip() and not line.startswith("#"):
                path, count = line.split()[:2]
                reviewed[path] = int(count)
    failed = False
    for path in sorted(set(by_file) | set(reviewed)):
        names = by_file.get(path, [])
        if len(names) != reviewed.get(path, 0):
            print(f"ct-coverage: {path}: {len(names)} functions outside ct-audit, "
                  f"{reviewed.get(path, 0)} in {allow}", file=sys.stderr)
            for name in names:
                print(f"    {name}", file=sys.stderr)
            failed = True
    if failed:
        sys.exit(1)
    total = sum(map(len, by_file.values()))
    print(f"ct-coverage: ok ({total} functions outside ct-audit, as reviewed)")


if __name__ == "__main__":
    main()

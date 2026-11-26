"""Which of glomar's functions tools/ct-audit never links.

    python3 -I tools/gate ct-coverage RLIB BINARY ALLOW
    python3 -I tools/gate ct-coverage --list RLIB BINARY

RLIB is glomar as ct-audit's opt-level-0 build compiled it, BINARY that
ct-audit. A function in RLIB but not in BINARY is never run under Valgrind
nor seen by asm-audit. ALLOW counts them per source file and architecture
(`<file> <x86-64> <aarch64> <reason>`; BINARY's ELF header picks the
column); any other count fails, listing that file's functions, so a new
function outside the audit is reviewed and one the audit comes to reach is
struck. Run from the repository root: a function's file is the longest
module path in its name that is a file under src/.

Names drop generic arguments and crate hashes: `glomar::rsa::keypair::
KeyPair::blinding`, `glomar::hmac::Key as core::fmt::Debug::fmt`.
`--list` prints them, with their files.
"""

import argparse
import os
import platform
import re
import sys
import tempfile
from collections import defaultdict

from elf import closing, demangle, objects, run, strip_generics

# ELF e_machine -> ALLOW's count column, and the architecture.
COLUMNS = {62: (1, "x86-64"), 183: (2, "aarch64")}
HOST = {"x86_64": 62, "aarch64": 183, "arm64": 183}.get(platform.machine())


def machine(binary):
    with open(binary, "rb") as f:
        return int.from_bytes(f.read(20)[18:20], "little")


def functions(nm, *paths):
    """Defined text symbols, mangled."""
    out = run(nm, "--defined-only", *paths)
    return {f[2] for f in (line.split() for line in out.splitlines())
            if len(f) == 3 and f[1] in "tTwW"}


def normalized(name):
    name = strip_generics(re.sub(r"\[[0-9a-f]+\]", "", name))
    if name.startswith("<"):
        end = closing(name)
        name = name[1:end] + name[end + 1:]
    return name


def uncovered(rlib, binary):
    # binutils' own nm reads only the host's ELF.
    nm = "nm" if machine(binary) == HOST else "aarch64-linux-gnu-nm"
    with tempfile.TemporaryDirectory() as scratch:
        missing = functions(nm, *objects(rlib, scratch)) - functions(nm, binary)
    names = demangle(sorted(missing))
    return sorted({n for n in map(normalized, names) if n.startswith("glomar::")})


def source_file(name):
    segments = name.split(" as ")[0].split("::")[1:]
    found = "src/lib.rs"
    for k in range(1, len(segments) + 1):
        path = "src/" + "/".join(segments[:k])
        for candidate in (path + ".rs", path + "/mod.rs"):
            if os.path.exists(candidate):
                found = candidate
    return found


def main(args):
    parser = argparse.ArgumentParser(prog="tools/gate ct-coverage", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--list", action="store_true", help="print the functions outside")
    parser.add_argument("rlib", metavar="RLIB")
    parser.add_argument("binary", metavar="BINARY")
    parser.add_argument("allow", metavar="ALLOW", nargs="?")
    args = parser.parse_args(args)
    if args.list:
        for name in uncovered(args.rlib, args.binary):
            print(f"{source_file(name)} {name}")
        return 0
    if args.allow is None:
        parser.error("ALLOW is required without --list")
    rlib, binary, allow = args.rlib, args.binary, args.allow
    column, arch = COLUMNS[machine(binary)]
    by_file = defaultdict(list)
    for name in uncovered(rlib, binary):
        by_file[source_file(name)].append(name)
    reviewed = {}
    with open(allow) as f:
        for line in f:
            if line.strip() and not line.startswith("#"):
                fields = line.split()
                reviewed[fields[0]] = int(fields[column])
    failed = False
    for path in sorted(set(by_file) | set(reviewed)):
        names = by_file.get(path, [])
        if len(names) != reviewed.get(path, 0):
            print(f"ct-coverage: {path}: {len(names)} functions outside ct-audit on {arch}, "
                  f"{reviewed.get(path, 0)} in {allow}", file=sys.stderr)
            for name in names:
                print(f"    {name}", file=sys.stderr)
            failed = True
    if failed:
        return 1
    total = sum(map(len, by_file.values()))
    print(f"ct-coverage: ok ({total} functions outside ct-audit on {arch}, as reviewed)")
    return 0

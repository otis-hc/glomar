"""Which of glomar's functions tools/ct-audit never links.

    python3 -I tools/gate ct-coverage RLIB BINARY ALLOW
    python3 -I tools/gate ct-coverage --list RLIB BINARY

RLIB is glomar as ct-audit's opt-level-0 build compiled it, BINARY that
ct-audit. A function in RLIB but not in BINARY is never run under Valgrind
nor seen by asm-audit. ALLOW names them under a row per source file,
`<file> <reason>`, one per indented line below it; `[x86-64] ` or
`[aarch64] ` before a name limits it to that architecture, which BINARY's
ELF header picks. Any other set fails, so a new function outside the audit
is reviewed and one the audit comes to reach is struck. Run from the
repository root: a function's file is the longest module path in its name
that is a file under src/.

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

# ELF e_machine -> the architecture, as ALLOW names it.
ARCHES = {62: "x86-64", 183: "aarch64"}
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
    arch = ARCHES[machine(binary)]
    by_file = defaultdict(set)
    for name in uncovered(rlib, binary):
        by_file[source_file(name)].add(name)
    reviewed, failed = reviewed_names(allow, arch)
    for path in sorted(set(by_file) | set(reviewed)):
        outside, listed = by_file.get(path, set()), reviewed.get(path)
        if listed is None:
            print(f"ct-coverage: {path}: no row in {allow}", file=sys.stderr)
            listed = set()
        for name in sorted(outside - listed):
            print(f"ct-coverage: {path}: {name}: outside ct-audit on {arch}, not in {allow}",
                  file=sys.stderr)
        for name in sorted(listed - outside):
            print(f"ct-coverage: {path}: {name}: in {allow}, but not outside ct-audit on {arch}",
                  file=sys.stderr)
        failed |= outside != listed
    if failed:
        return 1
    total = sum(map(len, by_file.values()))
    print(f"ct-coverage: ok ({total} functions outside ct-audit on {arch}, as reviewed)")
    return 0


def reviewed_names(allow, arch):
    """`<file>` -> the names ALLOW lists for `arch`, and whether a name is
    out of place (before any row, or under the wrong file)."""
    reviewed, path, failed = {}, None, False
    with open(allow) as f:
        for line in f:
            if not line.strip() or line.startswith("#"):
                continue
            if not line[0].isspace():
                path = line.split()[0]
                reviewed.setdefault(path, set())
                continue
            name = line.strip()
            if m := re.match(r"\[([\w-]+)\] (.+)", name):
                if m[1] not in ARCHES.values():
                    print(f"ct-coverage: {name}: unknown architecture", file=sys.stderr)
                    failed = True
                if m[1] != arch:
                    continue
                name = m[2]
            if path is None or source_file(name) != path:
                print(f"ct-coverage: {name}: listed under {path}, but its file is "
                      f"{source_file(name)}", file=sys.stderr)
                failed = True
            else:
                reviewed[path].add(name)
    return reviewed, failed

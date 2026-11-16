#!/usr/bin/env python3
"""Whole-library panic scan.

    tools/panic-scan.py [--any] FILE...

Each FILE is an rlib or an ELF object. Fails, naming one path each, if any
function another crate can call (a global symbol) reaches a panic through
the relocations in FILE. Unlike panic-audit's link, it sees every function
glomar compiled, called by the harness or not, and any feature set. It
cannot see generic functions, which their callers instantiate: those are
the harness's.

A function only counts as an entry if glomar defines it: an instantiation
of a `core` generic is reached from another crate through glomar's own
functions, or is that crate's own `copy_from_slice`. `--any` counts every
global function, for scanning another crate's object.

A panic is a reference to an outside function whose name says it panics
(`core::panicking`, `*_fail`, `unwrap_failed`, ...). Debug info and unwind
tables are not followed; any other section is a node, and one with no
symbol (`.init_array`) is an entry.
"""

import os
import re
import subprocess
import sys
import tempfile
from collections import defaultdict

PANIC = re.compile(
    r"panic|_fail(ed)?\b|begin_unwind|handle_alloc_error|capacity_overflow"
    r"|raw_vec::handle_error|assert_failed"
)
# `std::thread::panicking`, which a `Mutex` guard asks to decide on poisoning.
QUERY = re.compile(r"panicking::panic_count::|\bpanicking::panicking\b")
SKIPPED = re.compile(r"^\.(debug|eh_frame|llvm_addrsig|note|comment|rmeta|ARM\.exidx|riscv\.attributes)")
RELOC_SECTION = re.compile(r"^Relocation section '\.rela?(\S*)'")
RELOC = re.compile(r"^\s*[0-9a-f]+\s+[0-9a-f]+\s+R_\S+\s+[0-9a-f]+\s+(\S+)")


def root(path):
    """The crate a type or path names first: `glomar` in `&[glomar::X; 2]`."""
    m = re.match(r"[&*\[(\s]*(?:mut |const |dyn )?([A-Za-z_]\w*)", path)
    return m and m.group(1)


def defined_in_glomar(name):
    """Whether glomar defines the function: its path, or an impl on one of
    its types or of one of its traits."""
    if not name.startswith("<"):
        return root(name) == "glomar"
    depth = 0
    for i, c in enumerate(name.replace("->", "~~")):
        depth += {"<": 1, ">": -1}.get(c, 0)
        if depth == 0:
            break
    self_ty, _, trait = name[1:i].partition(" as ")
    return "glomar" in (root(self_ty), trait and root(trait))


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


def demangle(names):
    out = subprocess.run(["c++filt"], input="\n".join(names), check=True,
                         capture_output=True, text=True).stdout.splitlines()
    return dict(zip(names, out))


def objects(path, scratch):
    if not path.endswith(".rlib"):
        return [path]
    found = []
    for i, member in enumerate(run("ar", "t", path).split()):
        if member.endswith(".o"):
            target = os.path.join(scratch, f"{i}-{member}")
            with open(target, "wb") as f:
                f.write(subprocess.run(["ar", "p", path, member], check=True,
                                       capture_output=True).stdout)
            found.append(target)
    return found


def scan(obj, edges, defined, entries):
    """Adds `obj`'s graph: nodes are (obj, section) or outside names."""
    sections = {}
    for line in run("readelf", "-SW", obj).splitlines():
        m = re.match(r"^\s*\[\s*(\d+)\]\s+(\S+)", line)
        if m:
            sections[m.group(1)] = m.group(2)
    by_name = {}
    symbol_count = defaultdict(int)
    for line in run("readelf", "-sW", obj).splitlines():
        fields = line.split()
        if len(fields) < 8 or not fields[0].rstrip(":").isdigit():
            continue
        kind, bind, ndx, name = fields[3], fields[4], fields[6], fields[7]
        if ndx not in sections or kind in ("SECTION", "FILE"):
            continue
        node = (obj, sections[ndx])
        by_name[name] = node
        symbol_count[node] += 1
        if kind == "FUNC":
            defined.setdefault(node, name)
        if bind in ("GLOBAL", "WEAK"):
            entries.add(node)
    current = None
    for line in run("readelf", "-rW", obj).splitlines():
        m = RELOC_SECTION.match(line)
        if m:
            current = None if SKIPPED.match(m.group(1)) else (obj, m.group(1))
            if current and symbol_count[current] == 0 and not current[1].startswith(".text"):
                entries.add(current)
            continue
        if current and "unrecognized" in line:
            sys.exit(f"panic-scan: {obj}: readelf cannot name a relocation: {line.strip()}")
        m = RELOC.match(line)
        if current and m:
            target = m.group(1)
            if target in sections.values():
                edges[current].add((obj, target))
            else:
                edges[current].add(by_name.get(target, target))


def main():
    edges, defined, entries = defaultdict(set), {}, set()
    paths = sys.argv[1:]
    any_crate = paths[:1] == ["--any"]
    with tempfile.TemporaryDirectory() as scratch:
        for path in paths[any_crate:]:
            for obj in objects(path, scratch):
                scan(obj, edges, defined, entries)
    outside = {t for ts in edges.values() for t in ts if isinstance(t, str)}
    names = demangle(sorted(outside | set(defined.values())))
    panics = {t for t in outside if PANIC.search(names[t]) and not QUERY.search(names[t])}

    # The panic each node reaches, through which node.
    via = {p: None for p in panics}
    changed = True
    while changed:
        changed = False
        for node, targets in edges.items():
            if node not in via:
                hit = next((t for t in targets if t in via), None)
                if hit is not None:
                    via[node], changed = hit, True

    def label(node):
        if isinstance(node, str):
            return names[node]
        return names.get(defined.get(node), node[1])

    failing = sorted((label(n), n) for n in entries
                     if n in via and (any_crate or defined_in_glomar(label(n))))
    for name, node in failing:
        path = [name]
        while via.get(node) is not None:
            node = via[node]
            path.append(label(node))
        print("panic-scan: " + "\n    -> ".join(path), file=sys.stderr)
    if failing:
        sys.exit(1)
    print(f"panic-scan: ok ({len(defined)} functions)")


if __name__ == "__main__":
    main()

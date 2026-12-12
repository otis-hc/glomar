"""`unsafe` sites, by the item they are in, against ALLOW
(tools/allow/unsafe.allow: `<file> <item> <sites> <reason>`).

    python3 -I tools/gate unsafe sites
    python3 -I tools/gate unsafe check ALLOW

A site is an `unsafe` block, fn, impl, extern block, trait or attribute, or
a `global_asm!`, which needs no `unsafe`, in any Rust file `rg` finds. Its
item is the innermost `fn NAME` around it, `NAME!` inside a `macro_rules!`
(so a macro's site stands for every expansion), or `-` at module level.
Each item must also hold one `allow`, `expect` or `warn` of `unsafe_code`
per site: one over several would hide all but the first. `sites` prints
`<file> <item> <sites>`; `check` fails unless ALLOW lists exactly those.
"""

import argparse
import re
import subprocess
import sys
from collections import Counter

LINT = re.compile(r"(allow|expect|warn)\([^)]*\bunsafe_code")
TOKEN = re.compile(r"^\s*([^/\s].*)?\bunsafe\s*(\{|fn\b|impl\b|extern\b|trait\b|\()|\bglobal_asm!",
                   re.M)
ITEM = re.compile(r'^(\s*)(?:(?:pub(?:\([^)]*\))?|const|async|unsafe|extern\s+"[^"]*")\s+)*'
                  r"(?:fn\s+(\w+)|macro_rules!\s+(\w+))")


def decorated(lines, index):
    """The line an attribute or comment on line `index` belongs to: the
    first below it that is neither."""
    depth = 0
    while index + 1 < len(lines):
        line = lines[index].strip()
        if depth == 0 and not line.startswith(("#[", "//")):
            break
        depth += line.count("[") - line.count("]")
        index += 1
    return index


def indentation(line):
    return len(line) - len(line.lstrip())


def item(lines, index):
    """`NAME!` inside a `macro_rules!`; else the `fn` that line `index`
    (0-based) declares, or the innermost one around it: the nearest above it
    that is indented less."""
    index = decorated(lines, index)
    indent = indentation(lines[index])
    own = ITEM.match(lines[index])
    enclosing, closed = [], indent
    for line in reversed(lines[:index]):
        if not line.strip():
            continue
        depth = indentation(line)
        m = ITEM.match(line)
        # rustfmt closes a block with `}` at its own indent: a candidate
        # at or past the shallowest close since is a finished sibling.
        if m and depth < indent and depth < closed:
            enclosing.append(m)
            indent = depth
        if line.lstrip().startswith("}") or depth < indent:
            closed = min(closed, depth)
    if macro := next((m[3] for m in enclosing if m[3]), None):
        return f"{macro}!"
    if own and own[2]:
        return own[2]
    return enclosing[0][2] if enclosing else "-"


def count(pattern, text, lines, path):
    """`<file> <item>` -> matches of `pattern` in `text`."""
    return Counter(f"{path} {item(lines, text.count(chr(10), 0, m.start()))}"
                   for m in pattern.finditer(text))


def sites():
    """`<file> <item>` -> sites, and the items whose allows differ."""
    paths = subprocess.run(["rg", "--files", "--type", "rust"], check=True,
                           capture_output=True, text=True).stdout.split()
    tokens, lints = Counter(), Counter()
    for path in sorted(paths):
        with open(path) as f:
            text = f.read()
        lines = text.splitlines()
        tokens += count(TOKEN, text, lines, path)
        lints += count(LINT, text, lines, path)
    unmatched = sorted(k for k in tokens | lints if tokens[k] != lints[k])
    return tokens, [(k, tokens[k], lints[k]) for k in unmatched]


def main(args):
    parser = argparse.ArgumentParser(prog="tools/gate unsafe", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("sites")
    commands.add_parser("check").add_argument("allow", metavar="ALLOW")
    args = parser.parse_args(args)
    found, unmatched = sites()
    for site, n, lints in unmatched:
        print(f"unsafe: {site}: {n} sites but {lints} allows of unsafe_code", file=sys.stderr)
    if args.command == "sites":
        for site, n in sorted(found.items()):
            print(f"{site} {n}")
        return 1 if unmatched else 0
    with open(args.allow) as f:
        rows = [line.split(maxsplit=3) for line in f if line.strip() and not line.startswith("#")]
    expected = {" ".join(row[:3]) for row in rows}
    actual = {f"{site} {n}" for site, n in found.items()}
    for row in sorted(actual - expected):
        print(f"unsafe: {row}: in the tree, but not in {args.allow}", file=sys.stderr)
    for row in sorted(expected - actual):
        print(f"unsafe: {row}: in {args.allow}, but not in the tree", file=sys.stderr)
    if unmatched or expected != actual:
        return 1
    print(f"unsafe: ok ({sum(found.values())} sites in {len(found)} items)")
    return 0

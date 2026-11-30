#!/usr/bin/env python3
"""Turns an s2n-bignum proof into the machine code it proves, for naked_asm!.

    tools/s2n-asm.py <x86|arm> PROOF.ml SOURCE.S NAME OUT HEADER

The bytes are the literal list of `NAME_mc = define_assert_from_elf`, which
the proof itself is about, so nothing is reassembled from upstream's `.S`:
each becomes a `.byte` (x86) or `.inst` (AArch64) line with its comment.

A function reading a constant table is `define_assert_relocs_from_elf`
instead: its list also names relocations, each written here as `.reloc` of
the type the proof models (x86-64 `R_X86_64_PC32`; AArch64
`R_AARCH64_ADR_PREL_PG_HI21` on an ADRP and `R_AARCH64_ADD_ABS_LO12_NC` on
an ADD) against `{TABLE}`, the binding's operand, over the zero field the
proof starts from. The proof takes the table's bytes from the object
assembled from SOURCE.S, so they are taken from there: the `.rodata` must
be the table's label and `.quad` literals alone. Its theorem quantifies the
table's address `tables`, with the bounds the linker enforces on each
relocation (`riprel32_within_bounds`, `adrp_within_bounds`) at exactly the
relocations' offsets; the table is a private static, apart from everything.

`NAME_SUBROUTINE_SAFE` must exist and say what the binding relies on, in a
form checked here, or nothing is written:

- `exists f_events. forall e <C arguments> pc stackpointer returnaddress.`:
  memory contents are not quantified, so the event trace, `f_events` of
  only the arguments' and stack's addresses, is the same for all of them
  (constant time). A by-value argument would be quantified too, and fails
  for lacking a bound.
- Hypotheses only `aligned 16 stackpointer` and non-overlap of the code,
  the stack below the stack pointer, the output and the inputs, where one
  side of each pair is code, stack or the output, which Rust guarantees.
- The entry state is a plain call: code loaded at `pc`, the C arguments,
  the stack and return address; nothing about memory contents.
- `memaccess_inbounds`: every access within the arguments' bounds and the
  stack region; only the first argument (the output) and the stack written.
- `MAYCHANGE` only the ABI's caller-saved registers and flags (and `RSP`,
  restored on return), the output and the stack region.

`NAME_SUBROUTINE_CORRECT`, the result, must exist too; its statement is
not checked here. OUT.s is the code, OUT.bounds `([argument sizes], stack
bytes)` for `include!`, with the table's size third and OUT.table its
quadwords where there is one. The proof file must not contain `CHEAT_TAC`,
`new_axiom` or `mk_thm`.
"""

import re
import sys

FORBIDDEN = ("CHEAT", "new_axiom", "mk_thm")
ENTRY = {
    "x86": [
        "bytes_loaded s (word pc) {mc}",
        "read RIP s = word pc",
        "read RSP s = stackpointer",
        "read (memory :> bytes64 stackpointer) s = returnaddress",
        "C_ARGUMENTS [{args}] s",
        "read events s = e",
    ],
    "arm": [
        "aligned_bytes_loaded s (word pc) {mc}",
        "read PC s = word pc",
        "read SP s = stackpointer",
        "read X30 s = returnaddress",
        "C_ARGUMENTS [{args}] s",
        "read events s = e",
    ],
}
RETURN = {
    "x86": {"read RIP s = returnaddress", "read RSP s = word_add stackpointer (word 8)"},
    "arm": {"read PC s = returnaddress"},
}
# A byte (x86) or a 32-bit instruction word (AArch64).
ITEM = {"x86": re.compile(r"0x[0-9a-f]{2}"), "arm": re.compile(r"0x[0-9a-f]{8}")}


def fail(message):
    sys.exit(f"s2n-asm: {message}")


def normalize(term):
    """One space between tokens, none inside brackets' edges."""
    term = re.sub(r"\s+", " ", term).strip()
    term = re.sub(r" ?; ?", "; ", re.sub(r" ?, ?", ",", term))
    term = re.sub(r"([(\[]) ", r"\1", term)
    term = re.sub(r" ([)\]])", r"\1", term)
    return re.sub(r"(\w)([(\[])", r"\1 \2", term)


def split_top(term, separator):
    """`term` split at each `separator` outside brackets."""
    parts, depth, start, i = [], 0, 0, 0
    while i < len(term):
        c = term[i]
        if c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
            if depth < 0:
                fail(f"unbalanced term: {term}")
        elif depth == 0 and term.startswith(separator, i):
            parts.append(term[start:i].strip())
            i += len(separator)
            start = i
            continue
        i += 1
    if depth:
        fail(f"unbalanced term: {term}")
    parts.append(term[start:].strip())
    return parts


def unwrap(term):
    """`term` without the brackets around all of it."""
    while term.startswith("(") and closes_at_end(term):
        term = term[1:-1].strip()
    return term


def closes_at_end(term):
    """Whether the bracket opening `term` closes at its last character."""
    depth = 0
    for i, c in enumerate(term):
        depth += c == "("
        depth -= c == ")"
        if depth == 0:
            return i == len(term) - 1
    return False


def groups(term):
    """The leading bracketed groups of `term` and what follows them."""
    found = []
    while term.startswith("("):
        depth = 0
        for i, c in enumerate(term):
            depth += c == "("
            depth -= c == ")"
            if depth == 0:
                found.append(term[1:i].strip())
                term = term[i + 1 :].strip()
                break
        else:
            fail(f"unbalanced term: {term}")
    return found, term


def split_comment(name, line):
    """`line`'s code and its comment, which must be copyable into `/* */`
    and the naked_asm! template, where braces are operands."""
    code, _, comment = line.partition("(*")
    if comment:
        if not comment.rstrip().endswith("*)"):
            fail(f"{name}: comment runs past its line: {line}")
        comment = comment.rstrip()[:-2].strip()
        if any(s in comment for s in ("(*", "*)", "*/", "/*", "{", "}")) \
                or not comment.isascii() or not comment.isprintable():
            fail(f"{name}: comment not copied verbatim: {line}")
    return code, comment


def directive(arch, items):
    return [f"{'.byte' if arch == 'x86' else '.inst'} {', '.join(items)}"] if items else []


def reloc(kind, addend):
    """`.reloc` of `kind` at the current offset against the table."""
    return f".reloc ., {kind}, {{TABLE}}" + (f" {'+-'[addend < 0]} {abs(addend)}" if addend else "")


def machine_code(text, arch, name):
    """([(directives, comment)], length, None) of the `define_assert_from_elf`
    list of `name`, or of `relocated_code`'s list."""
    m = re.search(
        rf'^let {name}_mc =\s+define_assert_from_elf\s+"{name}_mc" "{arch}/\w+/{name}\.o"\n'
        r"\[\n(.*?)\n\];;$",
        text, re.M | re.S,
    )
    if not m:
        return relocated_code(text, arch, name)
    lines, items = [], []
    for line in m[1].split("\n"):
        code, comment = split_comment(name, line)
        here = [i.strip() for i in code.split(";")]
        if here and here[-1] == "":
            here.pop()
        for item in here:
            if not ITEM[arch].fullmatch(item):
                fail(f"{name}: not a {arch} code item: {line}")
        items.extend(here)
        lines.append((directive(arch, here), comment))
    # OCaml list syntax: `;` between items, none after the last.
    flat = re.sub(r"\(\*.*?\*\)", "", m[1].replace("\n", " "))
    if [i.strip() for i in flat.split(";")] != items:
        fail(f"{name}: malformed list separators")
    return lines, len(items) * (1 if arch == "x86" else 4), None


def relocated_code(text, arch, name):
    """([(directives, comment)], length, sites) of the
    `define_assert_relocs_from_elf` list of `name`: `sites` are the offsets
    the theorem must bound the table's distance from, one per x86-64 field
    (its end, `pc + offset - addend`) or AArch64 ADRP."""
    if arch == "x86":
        return relocated_x86(text, name)
    m = re.search(
        rf"^let {name}_mc,const_data_list =\s*define_assert_relocs_from_elf\s*"
        rf'~map_symbol_name:\(function\s.*?\| s -> failwith \("unknown symbol: " \^ s\)\)\s*'
        rf'"{name}_mc"\s*"arm/\w+/{name}\.o"\s*'
        r"\(fun w BL ADR ADRP ADD_rri64 -> \[\n(.*?)\n\]\);;$",
        text, re.M | re.S,
    )
    if not m or not re.search(rf"^let {name}_constant_data = last const_data_list;;$", text, re.M):
        fail(f"{name}: no `define_assert_from_elf` or `define_assert_relocs_from_elf` list")
    var = rf'\(mk_var\("{name}_constant_data",`:num`\),(-?\d+),(\d+),(\d+)\)'
    lines, items, sites, offset = [], [], set(), 0
    for line in m[1].split("\n"):
        code, comment = split_comment(name, line)
        here = [i.strip() for i in code.split(";")]
        if here and here[-1] == "":
            here.pop()
        out = []
        for item in here:
            if w := re.fullmatch(r"w (0x[0-9a-f]{8})", item):
                out += directive("arm", [w[1]])
            elif r := re.fullmatch(rf"ADRP {var}", item):
                addend, at, rd = map(int, r.groups())
                if at != offset or rd > 30:
                    fail(f"{name}: ADRP at {at}, x{rd}: {line}")
                sites.add(at)
                out += [reloc("R_AARCH64_ADR_PREL_PG_HI21", addend), f".inst {0x90000000 | rd:#010x}"]
            elif r := re.fullmatch(rf"ADD_rri64 {var}", item):
                addend, rd, rn = map(int, r.groups())
                if rd > 30 or rn > 30:
                    fail(f"{name}: ADD x{rd}, x{rn}: {line}")
                out += [reloc("R_AARCH64_ADD_ABS_LO12_NC", addend),
                        f".inst {0x91000000 | rn << 5 | rd:#010x}"]
            else:
                fail(f"{name}: not an arm code item or relocation: {line}")
            offset += 4
        items.extend(here)
        lines.append((out, comment))
    flat = re.sub(r"\(\*.*?\*\)", "", m[1].replace("\n", " "))
    if [i.strip() for i in flat.split(";")] != items:
        fail(f"{name}: malformed list separators")
    return lines, offset, sites


# A token of x86-64's relocated list: a byte, a relocation, or the brackets
# and separators of `[b(prefix @ [...]); ADDR (...); b[...]; ...]`.
X86_TOKEN = re.compile(r'\s*(0x[0-9a-f]{2}|ADDR \("(\w+)",\((-?\d+)\)\)|\]\)|\]|b\[|;)')
X86_NEXT = {
    ("item", "byte"): "sep", ("sep", ";"): "item", ("sep", "]"): "closed",
    ("closed", ";"): "addr", ("addr", "ADDR"): "addr;", ("addr;", ";"): "open", ("open", "b["): "item",
}


def relocated_x86(text, name):
    m = re.search(
        rf"^let {name}_mc,\s*\({name}_constant_data::_\) =\s*"
        rf'define_assert_relocs_from_elf "{name}_mc"\s*"x86/\w+/{name}\.o"\s*'
        rf"\(fun b ADDR -> {name}_body\s*\[0xf3; 0x0f; 0x1e; 0xfa\]  \(\* ENDBR64 \*\)\s*b ADDR\);;$",
        text, re.M,
    )
    body = re.search(
        rf"^let {name}_body : 'a\. int list -> \(int list -> 'a\) ->\s*\(string \* int -> 'a\) -> 'a list =\n"
        r"\s*fun prefix b ADDR -> \[b\(prefix @ \[\n(.*?)\n\]\];;$",
        text, re.M | re.S,
    )
    if not m or not body:
        fail(f"{name}: no `define_assert_from_elf` or `define_assert_relocs_from_elf` list")
    lines = [(directive("x86", ["0xf3", "0x0f", "0x1e", "0xfa"]), "ENDBR64")]
    state, symbols, sites, offset, first = "item", set(), set(), 4, True
    for line in body[1].split("\n"):
        code, comment = split_comment(name, line)
        out, pending, at = [], [], 0
        while code[at:].strip():
            t = X86_TOKEN.match(code, at)
            if not t:
                fail(f"{name}: not an x86 code item or relocation: {line}")
            at, token = t.end(), t[1]
            # The first segment, `b(prefix @ [...])`, closes with `])`.
            kind = "byte" if token.startswith("0x") else "ADDR" if t[2] else token
            if kind in ("]", "])"):
                kind = "]" if token == ("])" if first else "]") else "misplaced close"
            state = X86_NEXT.get((state, kind)) or fail(f"{name}: unexpected {token}: {line}")
            if kind == "byte":
                pending.append(token)
                offset += 1
            elif kind == "]":
                first = False
            elif kind == "ADDR":
                out += directive("x86", pending)
                pending = []
                addend = int(t[3])
                symbols.add(t[2])
                sites.add(offset - addend)
                out += [reloc("R_X86_64_PC32", addend), ".byte 0x00, 0x00, 0x00, 0x00"]
                offset += 4
        lines.append((out + directive("x86", pending), comment))
    if state != "sep" or len(symbols) != 1:
        fail(f"{name}: relocated list ends in {state}, against {symbols}")
    return lines, offset, sites


def theorem(text, name):
    m = re.search(
        rf"^let {name.upper()}_SUBROUTINE_SAFE = (?:time )?prove\s*\(`(.*?)`,", text, re.M | re.S
    )
    if not m:
        fail(f"{name}: no {name.upper()}_SUBROUTINE_SAFE theorem")
    if not re.search(rf"^let {name.upper()}_SUBROUTINE_CORRECT = (?:time )?prove\b", text, re.M):
        fail(f"{name}: no {name.upper()}_SUBROUTINE_CORRECT theorem")
    return normalize(m[1])


def region(term, args, code):
    """'code', 'stack N', 'table', or the argument a `(base,size)` region
    starts at. `code` is the machine code's name, length and relocation
    sites (None without a table), which bound its region."""
    base, size = split_top(unwrap(term), ",")
    base = unwrap(base)
    name, length, sites = code
    if base == "word pc":
        mc = f"LENGTH {name}_mc" if sites is None else f"LENGTH ({name}_mc pc tables)"
        if size != mc and not (re.fullmatch(r"0x[0-9a-f]+|\d+", size) and int(size, 0) == length):
            fail(f"code region {term} is not the code's {length} bytes")
        return "code", None
    if m := re.fullmatch(r"word_sub stackpointer \(word (\d+)\)", base):
        return f"stack {m[1]}", size_of(size)
    if base == "word tables" and sites is not None:
        return "table", size_of(size)
    if base in args:
        return base, size_of(size)
    fail(f"unknown region {term}")


def size_of(term):
    """A size: an integer or a product of them."""
    if not re.fullmatch(r"\d+( \* \d+)*", term):
        fail(f"size not a constant: {term}")
    product = 1
    for factor in term.split(" * "):
        product *= int(factor)
    return product


def check(statement, arch, name, code):
    m = re.fullmatch(r"exists f_events\. forall ([a-z0-9_ ]+)\. (.*) ==> ensures " + arch + r" (.*)", statement)
    if not m:
        fail(f"{name}: theorem is not `exists f_events. forall ... ==> ensures {arch}`")
    variables, hypotheses, body = m[1].split(), m[2], m[3]
    (pre, post, frame), rest = groups(body)
    if rest or not pre.startswith("\\s. ") or not post.startswith("\\s. "):
        fail(f"{name}: unexpected `ensures` shape")
    pre, post = pre[4:], post[4:]

    m = re.search(r"C_ARGUMENTS \[([a-z0-9_; ]+)\] s", pre)
    if not m:
        fail(f"{name}: no C_ARGUMENTS")
    args = [a.strip() for a in m[1].split(";")]
    out = args[0]
    sites = code[2]
    addresses = ["pc", "returnaddress", *(["tables"] if sites is not None else [])]
    if sorted(variables) != sorted(["e", *args, "stackpointer", *addresses]):
        fail(f"{name}: quantifies {variables}, not exactly e, {args} and the addresses")

    mc = f"{name}_mc" if sites is None else f"({name}_mc pc tables)"
    entry = {e.format(mc=mc, args="; ".join(args)) for e in ENTRY[arch]}
    if sites is not None:
        entry.add(f"bytes_loaded s (word tables) {name}_constant_data")
    if set(split_top(pre, "/\\")) != entry:
        fail(f"{name}: entry state is not a plain call: {pre}")

    bounded = set()
    for h in split_top(hypotheses, "/\\"):
        h = unwrap(h)
        if h == "aligned 16 stackpointer":
            continue
        # The linker refuses a relocation out of its range.
        bound = re.fullmatch(r"riprel32_within_bounds tables \(pc \+ (\d+)\)", h) if arch == "x86" else \
            re.fullmatch(r"adrp_within_bounds \(word tables\) \(word \(pc \+ (0x[0-9a-f]+|\d+)\)\)", h)
        if bound and sites is not None:
            bounded.add(int(bound[1], 0))
            continue
        if m := re.fullmatch(r"ALL \(nonoverlapping (.*)\) \[(.*)\]", h):
            pairs = [(m[1], other) for other in split_top(m[2], ";")]
        elif h.startswith("nonoverlapping "):
            pair, rest = groups(h.removeprefix("nonoverlapping "))
            if rest or len(pair) != 2:
                fail(f"{name}: unexpected hypothesis {h}")
            pairs = [tuple(f"({p})" for p in pair)]
        else:
            fail(f"{name}: unexpected hypothesis {h}")
        for a, b in pairs:
            sides = {region(a, args, code)[0].split()[0], region(b, args, code)[0].split()[0]}
            if not sides & {"code", "stack", "table", out}:
                fail(f"{name}: assumes two inputs apart: {h}")
    if sites is not None and bounded != sites:
        fail(f"{name}: bounds the table at {sorted(bounded)}, relocated at {sorted(sites)}")

    conjuncts = split_top(post, "/\\")
    events = [c for c in conjuncts if c.startswith("(exists e2.")]
    if len(events) != 1 or set(conjuncts) - set(events) != RETURN[arch]:
        fail(f"{name}: unexpected final state: {post}")
    inner = split_top(unwrap(events[0]).removeprefix("exists e2. "), "/\\")
    if len(inner) != 3 or inner[0] != "read events s = APPEND e2 e":
        fail(f"{name}: unexpected event clause: {events[0]}")

    m = re.fullmatch(r"e2 = f_events (.*)", inner[1])
    if not m:
        fail(f"{name}: events are not `f_events` of addresses")
    stack = None
    for atom in split_top(m[1], " "):
        if s := re.fullmatch(r"word_sub stackpointer \(word (\d+)\)", unwrap(atom)):
            stack = int(s[1])
        elif atom not in [*args, *addresses]:
            fail(f"{name}: f_events of {atom}")
    if stack is None:
        fail(f"{name}: f_events without the stack region")

    m = re.fullmatch(r"memaccess_inbounds e2 \[(.*)\] \[(.*)\]", inner[2])
    if not m:
        fail(f"{name}: no memaccess_inbounds")
    readable = [region(r, args, code) for r in split_top(m[1], ";")]
    writable = [region(r, args, code) for r in split_top(m[2], ";")]
    sizes, table = {}, None
    for base, size in readable:
        if base == "table" and table is None:
            table = size
        elif base.startswith("stack "):
            if int(base.split()[1]) != stack or size not in (stack, stack + 8 * (arch == "x86")):
                fail(f"{name}: readable stack {base},{size}")
        elif base in sizes:
            fail(f"{name}: two bounds for {base}")
        else:
            sizes[base] = size
    if sorted(sizes) != sorted(args) or (table is None) != (sites is None):
        fail(f"{name}: bounds {sizes} and table {table} for arguments {args}")
    if sorted(writable) != sorted([(out, sizes[out]), (f"stack {stack}", stack)]):
        fail(f"{name}: writes {writable}, not just {out} and the stack")

    for part in split_top(frame, ",,"):
        part = part.strip()
        if part == "MAYCHANGE_REGS_AND_FLAGS_PERMITTED_BY_ABI" or (arch == "x86" and part == "MAYCHANGE [RSP]"):
            continue
        m = re.fullmatch(r"MAYCHANGE \[(.*)\]", part)
        if not m:
            fail(f"{name}: may change {part}")
        for change in split_top(m[1], ";"):
            c = re.fullmatch(r"memory :> bytes ?(\(.*\))", change)
            if not c or region(c[1], args, code) not in writable:
                fail(f"{name}: may change {change}")
    return [sizes[a] for a in args], stack, table


def table_data(source, name):
    """The quadwords of `NAME_constant`: the whole `.rodata` of SOURCE.S, its
    label then `.quad` literals and comments to the end of the file."""
    lines = [line.strip() for line in source.split("\n")]
    label = f"S2N_BN_SYMBOL({name}_constant)"
    if lines.count(".section .rodata") != 1 or lines.count(f"{label}:") != 1:
        fail(f"{name}: not one `.rodata` and one {label}")
    start, at = lines.index(".section .rodata"), lines.index(f"{label}:")
    head = [line for line in lines[start - 1 : at] if line and not line.startswith("//")]
    size = re.fullmatch(rf"\.size {re.escape(label)}, (\d+)", head[3] if len(head) == 7 else "")
    if not size or head[:3] != ["#if defined(__ELF__)", ".section .rodata", f".type {label}, %object"] \
            or head[4:] != ["#elif defined(__APPLE__)", ".const_data", "#endif"]:
        fail(f"{name}: unexpected `.rodata` header {head}")
    quads = []
    for line in lines[at + 1 :]:
        if q := re.fullmatch(r"\.quad\s+(0x[0-9a-f]{16})", line):
            quads.append(q[1])
        elif line and not line.startswith("//"):
            fail(f"{name}: not a `.quad` of the table: {line}")
    if 8 * len(quads) != int(size[1]):
        fail(f"{name}: {len(quads)} quadwords, not `.size` {size[1]} bytes")
    return quads


def main(arch, proof, source, name, out, header):
    if arch not in ITEM:
        fail(f"unknown architecture {arch}")
    with open(proof, encoding="utf-8") as f:
        text = f.read()
    for word in FORBIDDEN:
        if word in text:
            fail(f"{proof} contains {word}")
    lines, length, sites = machine_code(text, arch, name)
    sizes, stack, table = check(theorem(text, name), arch, name, (name, length, sites))
    if table is not None:
        with open(source, encoding="utf-8") as f:
            quads = table_data(f.read(), name)
        if 8 * len(quads) != table:
            fail(f"{name}: a {8 * len(quads)}-byte table, the theorem's {table}")
        with open(f"{out}.table", "w", encoding="utf-8") as f:
            f.write(f"// {header}: {name}_constant of its .S\n"
                    "// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0\n[\n")
            for i in range(0, len(quads), 4):
                row = (f"0x{q[2:6]}_{q[6:10]}_{q[10:14]}_{q[14:]}" for q in quads[i : i + 4])
                f.write(f"    {', '.join(row)},\n")
            f.write("]\n")
    with open(f"{out}.s", "w", encoding="utf-8") as f:
        f.write(f"/* {header} */\n/* SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0 */\n")
        for directives, comment in lines:
            note = f"/* {comment} */" if comment else ""
            *before, last = directives or [""]
            for d in before:
                f.write(f"{d}\n")
            f.write(f"{last}{' ' if last and note else ''}{note}\n")
    with open(f"{out}.bounds", "w", encoding="utf-8") as f:
        f.write(f"// {name.upper()}_SUBROUTINE_SAFE: argument sizes, then stack below the stack pointer"
                f"{', then the table' if table is not None else ''}.\n")
        f.write(f"([{', '.join(map(str, sizes))}], {stack}{f', {table}' if table is not None else ''})\n")


if __name__ == "__main__":
    if len(sys.argv) != 7:
        sys.exit(__doc__)
    main(*sys.argv[1:])

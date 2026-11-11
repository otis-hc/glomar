#!/usr/bin/env python3
"""Rust from sha1collisiondetection's lib/ubc_check.c.

    tools/sha1dc-gen.py UBC_CHECK.C OUTPUT.rs

Emits the disturbance-vector table `DVS` and `ubc_check`, one Rust line per
C statement, in upstream order: a nested `if` collapses into one condition,
C's logical `!` on an integer becomes `== 0`, and `-` on `uint32_t`
`wrapping_sub` (or `wrapping_neg` from 0). Fails on any construct outside
that grammar, so an upstream change cannot slip through mistranslated.
"""

import re
import sys

TOKEN = re.compile(r"\s*(0x[0-9a-fA-F]+|\d+|[A-Za-z_]\w*|\|\||&&|&=|<<|>>|==|!=|[-+~!&|^()\[\]{};=,<>])")


def tokenize(text):
    tokens, pos = [], 0
    text = text.rstrip()
    while pos < len(text):
        m = TOKEN.match(text, pos)
        if not m:
            sys.exit(f"sha1dc-gen: cannot tokenize at {text[pos:pos + 40]!r}")
        tokens.append(m.group(1))
        pos = m.end()
    return tokens


class Expr:
    """Rust source, its type (`u32` or `bool`), and whether it needs no
    parentheses as an operand."""

    def __init__(self, code, ty, atomic, op=None):
        self.code, self.ty, self.atomic, self.op = code, ty, atomic, op

    def operand(self):
        return self.code if self.atomic else f"({self.code})"


def constant(name):
    return name.upper()


# Lowest first; C's precedence for the operators ubc_check uses.
BINARY = [["||"], ["&&"], ["|"], ["^"], ["&"], ["==", "!="], ["<<", ">>"], ["+", "-"]]


class Parser:
    def __init__(self, tokens):
        self.tokens, self.i = tokens, 0

    def peek(self):
        return self.tokens[self.i] if self.i < len(self.tokens) else None

    def take(self, expected=None):
        token = self.peek()
        if token is None or (expected is not None and token != expected):
            sys.exit(f"sha1dc-gen: expected {expected!r}, got {token!r} at token {self.i}")
        self.i += 1
        return token

    def expr(self, level=0):
        if level == len(BINARY):
            return self.unary()
        left = self.expr(level + 1)
        while self.peek() in BINARY[level]:
            op = self.take()
            left = binary(op, left, self.expr(level + 1))
        return left

    def unary(self):
        token = self.peek()
        if token == "~":
            self.take()
            return Expr("!" + self.unary().operand(), "u32", True)
        if token == "!":
            self.take()
            return logical_not(self.unary())
        return self.primary()

    def primary(self):
        token = self.take()
        if token == "(":
            if self.peek() == "uint32_t":
                self.take()
                self.take(")")
                return self.primary()
            inner = self.expr()
            self.take(")")
            return inner
        if re.fullmatch(r"\d+", token):
            return Expr(token, "int", True)
        if token == "W":
            self.take("[")
            index = self.take()
            self.take("]")
            return Expr(f"w[{index}]", "u32", True)
        if token == "mask":
            return Expr("mask", "u32", True)
        if re.fullmatch(r"DV_I{1,2}_\d+_\d_bit", token):
            return Expr(constant(token), "u32", True)
        sys.exit(f"sha1dc-gen: unexpected token {token!r}")


def as_bool(e):
    return e if e.ty == "bool" else Expr(f"{e.operand()} != 0", "bool", False)


def logical_not(e):
    if e.ty == "bool":
        if e.code.endswith(" != 0"):
            return Expr(e.code[: -len(" != 0")] + " == 0", "bool", False)
        if e.code.endswith(" == 0"):
            return Expr(e.code[: -len(" == 0")] + " != 0", "bool", False)
        return Expr("!" + e.operand(), "bool", True)
    return Expr(f"{e.operand()} == 0", "bool", False)


ASSOCIATIVE = ("||", "&&", "|", "^", "&")


def chained(op, left):
    """`left` as the left operand of `op`: bare if it is a chain of `op`."""
    return left.code if op in ASSOCIATIVE and left.op == op else left.operand()


def binary(op, left, right):
    if op in ("||", "&&"):
        left = as_bool(left)
        return Expr(f"{chained(op, left)} {op} {as_bool(right).operand()}", "bool", False, op)
    if op in ("==", "!="):
        return Expr(f"{left.operand()} {op} {right.operand()}", "bool", False)
    if left.ty == "int" and right.ty == "int" and op == "<<":
        value = int(left.code) << int(right.code)
        return Expr(left.code if value == int(left.code) else f"{left.code} << {right.code}", "int", value == int(left.code))
    if op == "-":
        if left.code == "0":
            return Expr(f"{right.operand()}.wrapping_neg()", "u32", True)
        return Expr(f"{left.operand()}.wrapping_sub({right.code})", "u32", True)
    if op == "+":
        sys.exit("sha1dc-gen: unexpected +")
    return Expr(f"{chained(op, left)} {op} {right.operand()}", "u32", False, op)


def statements(p, depth, out):
    """Appends one line per statement until `}` or the end."""
    while p.peek() not in (None, "}"):
        out.append("    " * depth + statement(p, depth, out))


def statement(p, depth, out):
    token = p.peek()
    if token == "if":
        conditions = []
        while p.peek() == "if":
            p.take()
            p.take("(")
            conditions.append(as_bool(p.expr()))
            p.take(")")
        if p.peek() == "{":
            p.take()
            if len(conditions) != 1 or conditions[0].code != "mask != 0" or depth != 1:
                sys.exit("sha1dc-gen: unexpected block")
            statements(p, 1, BLOCK)
            p.take("}")
            return "if mask != 0 { mask = unavoidable(w, mask); }"
        condition = conditions[0]
        for nested in conditions[1:]:
            condition = binary("&&", condition, nested)
        condition = condition.code
        return f"if {condition} {{ {assignment(p)} }}"
    return assignment(p)


def assignment(p):
    p.take("mask")
    p.take("&=")
    value = p.expr()
    p.take(";")
    if value.ty == "bool":
        sys.exit("sha1dc-gen: boolean assigned to mask")
    return f"mask &= {value.code};"


# The statements of ubc_check's `if (mask) { ... }`.
BLOCK = []


def hex_word(value):
    digits = f"{value:08x}"
    return f"0x{digits[:4]}_{digits[4:]}"


def main():
    source, output = sys.argv[1], sys.argv[2]
    text = open(source).read()

    bits = re.findall(r"static const uint32_t (DV_\w+_bit)\s*= \(uint32_t\)\(1\) << (\d+);", text)
    if len(bits) != 32 or [int(b) for _, b in bits] != list(range(32)):
        sys.exit("sha1dc-gen: expected 32 DV bits, in order")

    dv_re = re.compile(r"\{(\d),(\d+),(\d),(\d+),(\d),(\d+), \{ ([0-9a-fx,]+) \} \}")
    dvs = dv_re.findall(text)
    if len(dvs) != 32:
        sys.exit(f"sha1dc-gen: expected 32 DVs, found {len(dvs)}")

    body = re.search(
        r"void ubc_check\(const uint32_t W\[80\], uint32_t dvmask\[1\]\)\n\{\n"
        r"\tuint32_t mask = ~\(\(uint32_t\)\(0\)\);\n(.*)\n\tdvmask\[0\]=mask;\n\}",
        text,
        re.S,
    )
    if not body:
        sys.exit("sha1dc-gen: ubc_check's shape changed")
    parser = Parser(tokenize(body.group(1)))
    lines = []
    statements(parser, 1, lines)
    if parser.peek() is not None:
        sys.exit(f"sha1dc-gen: trailing tokens from {parser.peek()!r}")

    out = [
        "//! Generated by `tools/sha1dc-gen.py` from sha1collisiondetection's",
        "//! `lib/ubc_check.c` (MIT; see `LICENSE.txt`). Do not edit.",
        "//!",
        "//! `DVS` lists the disturbance vectors `I(K, b)` and `II(K, b)` (Stevens and",
        "//! Shumow, USENIX Security 2017): each one's message difference `dm` and the",
        "//! step `test_step` to recompress from. `ubc_check` keeps the bit",
        "//! `mask_bit` of each vector whose unavoidable bit conditions `w` meets.",
        "",
        "pub(super) struct Dv {",
        "    pub(super) test_step: usize,",
        "    pub(super) mask_bit: u32,",
        "    pub(super) dm: [u32; 80],",
        "}",
        "",
    ]
    for name, bit in bits:
        out.append(f"const {constant(name)}: u32 = 1 << {bit};" if bit != "0" else f"const {constant(name)}: u32 = 1;")
    out += ["", "pub(super) const DVS: [Dv; 32] = ["]
    for kind, k, b, test, maski, maskb, dm in dvs:
        words = [int(w, 16) for w in dm.split(",")]
        # Only the states before steps 58 and 65 are kept (`DOSTORESTATE58/65`).
        if len(words) != 80 or maski != "0" or test not in ("58", "65"):
            sys.exit("sha1dc-gen: malformed DV")
        out.append(f"    // {'I' * int(kind)}({k}, {b})")
        out.append(f"    Dv {{ test_step: {test}, mask_bit: {maskb}, dm: [")
        for row in range(0, 80, 8):
            out.append("        " + " ".join(hex_word(w) + "," for w in words[row : row + 8]))
        out.append("    ] },")
    out += [
        "];",
        "",
        "pub(super) const fn ubc_check(w: &[u32; 80]) -> u32 {",
        "    let mut mask = u32::MAX;",
        *lines,
        "    mask",
        "}",
        "",
        "/// The per-vector checks, once any vector is left.",
        "const fn unavoidable(w: &[u32; 80], mut mask: u32) -> u32 {",
        *BLOCK,
        "    mask",
        "}",
        "",
    ]
    with open(output, "w") as f:
        f.write("\n".join(out))


main()

#!/usr/bin/env python3
"""Rewrites fiat-crypto's Rust output to wrapping arithmetic.

    tools/fiat-wrap.py IN OUT

fiat proves that no `+`, `-` or `*` it emits overflows, so `a.wrapping_add(b)`
equals `a + b` wherever it runs, and at opt-level 3 the machine code is
byte-identical. With overflow checks, `+` would branch on secrets to a panic
that fiat proves dead.

fiat parenthesizes every operation, so each `(A op B)` becomes
`(A.wrapping_op(B))`. A literal `A` is moved to the argument of a commutative
operation, or becomes `<T>::wrapping_sub(A, B)` with `T` from the `let` it
initialises. Any other use of these operators fails.
"""

import re
import sys

TOKEN = re.compile(
    r"""(?P<comment>//[^\n]*|/\*.*?\*/) | (?P<space>\s+)
      | (?P<string>"(?:\\.|[^"\\])*")
      | (?P<lifetime>'[A-Za-z_]\w*)
      | (?P<number>0x[0-9a-fA-F_]+\w* | \d[\d_]*\w*)
      | (?P<ident>[A-Za-z_]\w*)
      | (?P<punct>::|->|=>|==|!=|<=|>=|<<|>>|&&|\|\||[-+*/%^&|]=|\.\.|.)""",
    re.X | re.S,
)
METHODS = {"+": "wrapping_add", "-": "wrapping_sub", "*": "wrapping_mul"}
CLOSE = {"(": ")", "[": "]", "{": "}"}
# Binary operators other than these three; next to one, precedence matters.
OTHER_BINARY = {"&", "|", "^", "<<", ">>", "==", "!=", "<", ">", "<=", ">=", "&&", "||", "/", "%"}
# Words before which `*` is a dereference and `-` is unary.
KEYWORDS = {"mut", "return", "in", "if", "else", "match", "while", "for", "let", "ref", "move", "break"}


class Error(Exception):
    pass


class Token:
    def __init__(self, kind, text):
        self.kind, self.text = kind, text

    def is_(self, *texts):
        return self.kind == "punct" and self.text in texts


class Group:
    kind = "group"

    def __init__(self, open_, children):
        self.open, self.children = open_, children

    def is_(self, *_):
        return False


def tokenize(text):
    tokens, pos = [], 0
    while pos < len(text):
        m = TOKEN.match(text, pos)
        tokens.append(Token(m.lastgroup, m.group()))
        pos = m.end()
    return tokens


def parse(tokens, pos=0, open_=None):
    children = []
    while pos < len(tokens):
        token = tokens[pos]
        pos += 1
        if token.is_(*CLOSE):
            group, pos = parse(tokens, pos, token.text)
            children.append(group)
        elif token.is_(*CLOSE.values()):
            if open_ is None or CLOSE[open_] != token.text:
                raise Error(f"unbalanced {token.text!r}")
            return Group(open_, children), pos
        else:
            children.append(token)
    if open_ is not None:
        raise Error(f"unclosed {open_!r}")
    return Group(None, children), pos


def significant(nodes):
    return [n for n in nodes if n.kind not in ("space", "comment")]


def render(nodes):
    out = []
    for node in nodes:
        if node.kind != "group":
            out.append(node.text)
        elif node.open is None:
            out.append(render(node.children))
        else:
            out.append(node.open + render(node.children) + CLOSE[node.open])
    return "".join(out)


def ends_operand(node):
    if node is None:
        return False
    if node.kind == "group":
        return node.open in "(["
    return node.kind == "number" or node.kind == "ident" and node.text not in KEYWORDS


def arithmetic(nodes):
    """Indices, in `nodes`, of the binary `+`, `-` and `*` among them."""
    found, previous = [], None
    for i, node in enumerate(nodes):
        if node.kind in ("space", "comment"):
            continue
        if node.is_("+", "-", "*"):
            if ends_operand(previous):
                found.append(i)
            elif not node.is_("*"):
                raise Error(f"unary {node.text!r}")
        previous = node
    return found


def needs_parens(operand):
    """Whether `operand.method()` would bind the method to part of it: only a
    parenthesized expression, or a path with calls, indices and fields, is safe."""
    first, rest = operand[0], operand[1:]
    if first.kind == "group":
        return first.open != "(" or bool(rest)
    if first.kind != "ident" or first.text in KEYWORDS:
        return True
    return not all(
        n.kind == "group" and n.open in "(["
        or n.is_(".", "::")
        or n.kind == "ident" and n.text not in KEYWORDS
        for n in rest
    )


def argument(nodes):
    """`nodes` as a call argument: whole outer parentheses would be doubled."""
    operand = significant(nodes)
    if len(operand) == 1 and operand[0].kind == "group" and operand[0].open == "(":
        return render(operand[0].children).strip()
    return render(nodes).strip()


def receiver(nodes):
    """`nodes` before `.method()`, parenthesized unless the method would bind
    to all of it anyway."""
    text = render(nodes).strip()
    return f"({text})" if needs_parens(significant(nodes)) else text


def let_type(siblings, index):
    """`T` if `siblings[index]` is the whole of `let x: T = <it>;`."""
    before = significant(siblings[:index])
    after = significant(siblings[index + 1 :])
    if (
        len(before) >= 4
        and before[-1].is_("=")
        and before[-3].is_(":")
        and before[-2].kind == "ident"
        and after
        and after[0].is_(";")
    ):
        return before[-2].text
    raise Error("a literal left operand outside `let x: T = (...)`")


def rewrite(node, siblings=None, index=None):
    if node.kind != "group":
        return node
    children = [rewrite(child, node.children, i) for i, child in enumerate(node.children)]
    ops = arithmetic(children)
    if not ops:
        return Group(node.open, children)
    shown = render([node])[:80]
    if node.open != "(" or len(ops) != 1:
        raise Error(f"{len(ops)} operators in a {node.open or 'top-level'} group: {shown}")
    op = ops[0]
    left, right = significant(children[:op]), significant(children[op + 1 :])
    for side in (left, right):
        if not side or any(n.is_(*OTHER_BINARY, ",", ";", "=") for n in side):
            raise Error(f"not `(A op B)`: {shown}")
    method = METHODS[children[op].text]
    a, b = children[:op], children[op + 1 :]
    if len(left) == 1 and left[0].kind == "number":
        if len(right) == 1 and right[0].kind == "number":
            raise Error(f"two literals: {shown}")
        if method == "wrapping_sub":
            text = f"<{let_type(siblings, index)}>::{method}({argument(a)}, {argument(b)})"
        else:
            # Commutative, and `B`'s type is the literal's.
            text = f"{receiver(b)}.{method}({argument(a)})"
    else:
        text = f"{receiver(a)}.{method}({argument(b)})"
    return Group("(", [Token("rewritten", text)])


def main(args):
    if len(args) != 2:
        sys.exit(__doc__)
    source, target = args
    with open(source, encoding="utf-8") as f:
        text = f.read()
    try:
        tree, _ = parse(tokenize(text))
        out = render([rewrite(tree)])
    except Error as e:
        sys.exit(f"fiat-wrap: {source}: {e}")
    with open(target, "w", encoding="utf-8") as f:
        f.write(out)


if __name__ == "__main__":
    main(sys.argv[1:])

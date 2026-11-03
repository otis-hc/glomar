#!/usr/bin/env python3
"""Public-API coverage of tools/panic-audit.

    tools/panic-coverage.py GLOMAR.json OBJECT

GLOMAR.json is rustdoc's `--output-format json` for glomar. OBJECT is
panic-audit compiled at opt-level 0 with v0 symbol mangling, so every glomar
function it calls is a symbol in it: undefined if glomar compiled it,
defined if instantiated here. Fails, listing them, if any public function,
inherent method, or trait-impl method of a public type is never named.

Functions are told apart by definition path, and trait impls also by the
types in the trait's arguments (`AsDer<Pkcs8V1Der>` and
`AsDer<PublicKeyX509Der>` are two), except that a generic argument matches
any. Impls for foreign types (`From<Unspecified> for ()`) are told apart by
those arguments alone. Not counted: derived, blanket and auto-trait impls, impls of traits
users cannot name (sealed), and trait methods left to their default body.
`#[inline(always)]` functions vanish even at opt-level 0, so they would be
reported uncovered; none are public today.
"""

import json
import re
import subprocess
import sys

ANY = ("*",)
# The self type of an impl of a foreign type, told apart by the trait's arguments.
FOREIGN = "*"
NOT_PATHS = {
    "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64",
    "i128", "isize", "bool", "char", "str", "mut", "const", "dyn", "fn",
}


def matching(s, start=0):
    """The index of the `>` closing the `<` at `start`."""
    depth = 0
    for i in range(start, len(s)):
        if s[i] == "<":
            depth += 1
        elif s[i] == ">" and s[i - 1] != "-":
            depth -= 1
            if not depth:
                return i
    return len(s)


def strip_generics(symbol):
    """`symbol` without generic arguments, keeping `<T as Trait>` paths."""
    out, depth = "", 0
    for i, c in enumerate(symbol):
        if c == "<" and (depth or out[-1:].isalnum() or out[-1:] in ("_", ":")):
            if not depth:
                out = out.removesuffix("::")
            depth += 1
        elif c == ">" and depth and symbol[i - 1] != "-":
            depth -= 1
        elif not depth:
            out += c
    return out


def key(ty, trait, args, method):
    if trait is None:
        return f"<{ty}>::{method}"
    return f"<{ty} as {trait}<{','.join(args)}>>::{method}"


def symbol_keys(symbol):
    """The keys `symbol` covers: none, or one, plus the any-argument one."""
    if not symbol.startswith("<"):
        s = strip_generics(symbol)
        return {s} if s.startswith("glomar::") and "{" not in s else set()
    end = matching(symbol)
    inner, method = symbol[1:end], strip_generics(symbol[end + 1 :])
    if not method.startswith("::") or "::" in method[2:] or "{" in method:
        return set()
    method = method[2:]
    split = next((i for i in range(len(inner)) if inner.startswith(" as ", i)
                  and matching("<" + inner[:i] + ">") == i + 1), None)
    ty = strip_generics(inner if split is None else inner[:split])
    ty = ty.removeprefix("&").removeprefix("mut ")
    if split is None:
        return {key(ty, None, None, method)} if ty.startswith("glomar::") else set()
    trait = inner[split + 4 :]
    if not ty.startswith("glomar::"):
        if "glomar::" not in trait:
            return set()
        ty = FOREIGN
    name = strip_generics(trait).rsplit("::", 1)[-1]
    open_ = trait.find("<")
    tokens = re.findall(r"[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*", trait[open_:] if open_ >= 0 else "")
    args = tuple(sorted({t.rsplit("::", 1)[-1] for t in tokens} - NOT_PATHS))
    return {key(ty, name, args, method), key(ty, name, ANY, method)}


def type_names(node):
    """Last segments of the paths in a rustdoc type, or ANY if generic."""
    names = set()
    if isinstance(node, dict):
        if "generic" in node:
            return ANY
        if "resolved_path" in node:
            names.add(node["resolved_path"]["path"].rsplit("::", 1)[-1])
        children = node.values()
    elif isinstance(node, list):
        children = node
    else:
        return names
    for child in children:
        found = type_names(child)
        if found == ANY:
            return ANY
        names |= found
    return names


class Api:
    def __init__(self, path):
        with open(path) as f:
            doc = json.load(f)
        self.index, self.paths = doc["index"], doc["paths"]
        self.functions, self.types, self.traits = set(), set(), set()
        self._walk(str(doc["root"]), set())

    def path(self, id_):
        entry = self.paths.get(str(id_))
        if entry is None or entry["crate_id"] != 0:
            return None
        return "::".join(entry["path"])

    def _walk(self, module_id, seen):
        if module_id in seen:
            return
        seen.add(module_id)
        for child in self.index[module_id]["inner"]["module"]["items"]:
            item = self.index.get(str(child))
            if item is None or item["visibility"] != "public":
                continue
            id_ = str(child)
            if "use" in item["inner"]:
                id_ = str(item["inner"]["use"]["id"])
                if id_ not in self.index:
                    continue
            kind = next(iter(self.index[id_]["inner"]))
            if kind == "module":
                self._walk(id_, seen)
            elif kind == "function":
                self.functions.add(id_)
            elif kind in ("struct", "enum", "union"):
                self.types.add(id_)
            elif kind == "trait":
                self.traits.add(id_)

    def keys(self):
        """Every public function, as `symbol_keys` names it."""
        keys = {self.path(id_) for id_ in self.functions}
        impls = set()
        for id_ in self.types:
            inner = next(iter(self.index[id_]["inner"].values()))
            impls.update(str(i) for i in inner["impls"])
        for impl_id in impls:
            keys |= self._impl_keys(self.index[impl_id])
        return keys - {None}

    def _self_type(self, ty):
        if "borrowed_ref" in ty:
            return self._self_type(ty["borrowed_ref"]["type"])
        if "resolved_path" in ty:
            return self.path(ty["resolved_path"]["id"])
        return None

    def _impl_keys(self, item):
        impl = item["inner"]["impl"]
        if (impl["blanket_impl"] or impl["is_synthetic"] or impl["is_negative"]
                or "automatically_derived" in item["attrs"]):
            return set()
        ty = self._self_type(impl["for"])
        trait = impl["trait"]
        names = []
        if trait is None:
            name = args = None
        else:
            local = self.paths.get(str(trait["id"]), {}).get("crate_id") == 0
            if local and str(trait["id"]) not in self.traits:
                return set()
            name = trait["path"].rsplit("::", 1)[-1]
            found = type_names(trait["args"])
            args = found if found == ANY else tuple(sorted(found))
            if local:
                names += impl["provided_trait_methods"]
            if ty is None and args and args != ANY:
                ty = FOREIGN
        if ty is None:
            return set()
        for method_id in impl["items"]:
            method = self.index[str(method_id)]
            public = trait is not None or method["visibility"] == "public"
            if "function" in method["inner"] and public:
                names.append(method["name"])
        return {key(ty, name, args, n) for n in names}


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    api = Api(sys.argv[1])
    nm = subprocess.run(["nm", "-C", "--format=just-symbols", sys.argv[2]],
                        check=True, capture_output=True, text=True).stdout
    called = set().union(*map(symbol_keys, nm.splitlines()))
    expected = api.keys()
    uncovered = sorted(expected - called)
    for k in uncovered:
        print(f"panic-coverage: never called: {k}", file=sys.stderr)
    if uncovered:
        sys.exit(1)
    print(f"panic-coverage: ok, {len(expected)} functions")


if __name__ == "__main__":
    main()

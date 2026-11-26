"""Binutils and symbol-name helpers the checkers share."""

import os
import subprocess


def run(*command):
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout


def demangle(names):
    """`names` through c++filt, in order."""
    return subprocess.run(["c++filt"], input="\n".join(names), check=True,
                          capture_output=True, text=True).stdout.splitlines()


def objects(path, scratch):
    """The object files of `path`: an rlib's members, extracted into
    `scratch` under numbered names (members may share one), or `path`."""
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


def closing(name, start=0):
    """The index of the `>` closing the `<` at `start`; a `->` closes
    nothing."""
    depth = 0
    for i in range(start, len(name)):
        if name[i] == "<":
            depth += 1
        elif name[i] == ">" and name[i - 1] != "-":
            depth -= 1
            if not depth:
                return i
    return len(name)


def strip_generics(name):
    """`name` without the argument lists that follow a path segment
    (`a::B<T>::f`, `a::f::<T>`); a leading `<T as Trait>` stays."""
    out, depth = "", 0
    for i, c in enumerate(name):
        if c == "<" and (depth or out[-1:].isalnum() or out[-1:] in ("_", ":")):
            if not depth:
                out = out.removesuffix("::")
            depth += 1
        elif c == ">" and depth and name[i - 1] != "-":
            depth -= 1
        elif not depth:
            out += c
    return out

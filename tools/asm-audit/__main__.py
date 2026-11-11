"""Constant-time audit of the machine code in a linked ct-audit binary.

    python3 -I tools/asm-audit [--loops] BINARY SOURCE...

Every `fn kernel_*` and `fn op_*` defined in the SOURCE files must exist in
BINARY, an x86-64 or AArch64 ELF. From each such root, every function
reachable through calls and jumps is checked:

  all roots  Each instruction is on the ISA's list of data-independent-timing
             instructions (Intel's DOIT table, x86.py; Arm's PSTATE.DIT list,
             aarch64.py), is control flow or stack handling, or is a reviewed
             exception, some only within named functions (listed on every
             run). This rejects `div`, `bsf` and friends, whose latency
             depends on their operands, wherever LLVM emits them. Calls may
             leave the binary only for memcpy, memmove and memset, whose
             timing depends on the length alone. An indirect jump or call
             must resolve, or be a jump table, whose targets are in the same
             function: anything else could reach unchecked code.
  kernel_*   Additionally no conditional branch and no jump table:
             straight-line code, whatever LLVM did to the masks.
             `--loops` drops the branch rule for opt-levels 1 and z, which
             keep fixed-count loops; Valgrind still checks those branches.

Reachability is conservative: a function whose address appears in reachable
code is checked too, and so is the target of every jump, conditional or not.
Calls through a register, stack slot or GOT slot are resolved by a dataflow
over the function's own code (each ISA's `code_pointers`) and the binary's
relocations; a call resolves only if every path to it leaves a known target.

Secret-dependent branches and addresses are Valgrind's job (scripts/ct.sh);
this checks what Valgrind cannot see.
"""

import bisect
import collections
import re
import subprocess
import sys
from dataclasses import dataclass, field

import aarch64
import x86

FUNCTION = re.compile(r"^([0-9a-f]+) <(.+)>:$")
INSTRUCTION = re.compile(r"^\s+([0-9a-f]+):\t(.*)$")
EXTERNAL_OK = {"memcpy", "memmove", "memset"}
# Run only on a panic, which tools/panic-audit rules out: whether one can
# happen depends on the source, not on the opt-level that keeps these calls
# (e.g. a bounds check opt-level z leaves in). Landing pads call the first two
# when LLVM cannot prove a callee does not unwind.
UNWIND_ONLY = {"_Unwind_Resume", "core::panicking::panic_in_cleanup"}
# Diverging functions that only panic, which LLVM may keep at opt-level z.
PANIC_ONLY = (
    "core::panicking::", "core::slice::copy_from_slice_impl::len_mismatch_fail",
    "core::slice::index::slice_", "core::option::unwrap_failed", "core::option::expect_failed",
    "core::result::unwrap_failed",
)
# ELF e_machine.
ARCHES = {62: x86, 183: aarch64}


@dataclass
class Function:
    name: str
    start: int
    instructions: list = field(default_factory=list)  # (address, mnemonic, operands, text)


def run(*command):
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout


def disassemble(arch, binary):
    functions, current = {}, None
    for line in run(*arch.objdump(), "-d", "-C", "-w", "--no-show-raw-insn", binary).splitlines():
        if m := FUNCTION.match(line):
            current = Function(m[2], int(m[1], 16))
            functions[current.start] = current
        elif current and (m := INSTRUCTION.match(line)) and (parsed := arch.split(m[2])):
            current.instructions.append((int(m[1], 16), *parsed, m[2]))
    return functions


def got_slots(arch, binary):
    """GOT slot address -> function address (RELATIVE) or external name."""
    slots = {}
    for line in run("readelf", "-rW", binary).splitlines():
        fields = line.split()
        if len(fields) >= 4 and fields[2] == arch.RELATIVE:
            slots[int(fields[0], 16)] = int(fields[3], 16)
        elif len(fields) >= 5 and fields[2] in arch.SYMBOLIC:
            slots[int(fields[0], 16)] = fields[4].split("@")[0]
    return slots


def sections(binary):
    """(address, file offset, size) of each section with file contents."""
    found = []
    for line in run("readelf", "-SW", binary).splitlines():
        m = re.match(r"^\s*\[\s*\d+\]\s+\S+\s+(\S+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)", line)
        if m and m[1] != "NOBITS" and int(m[2], 16):
            found.append((int(m[2], 16), int(m[3], 16), int(m[4], 16)))
    return found


def roots_in(sources):
    names = set()
    for path in sources:
        with open(path, encoding="utf-8") as f:
            names.update(re.findall(r"\bfn ((?:kernel|op)_\w+)", f.read()))
    return sorted(names)


class Audit:
    def __init__(self, binary):
        with open(binary, "rb") as f:
            self.image = f.read()
        machine = int.from_bytes(self.image[18:20], "little")
        if machine not in ARCHES:
            sys.exit(f"asm-audit: unsupported ELF machine {machine}")
        self.arch = ARCHES[machine]
        self.functions = disassemble(self.arch, binary)
        self.starts = sorted(self.functions)
        self.slots = got_slots(self.arch, binary)
        self.sections = sections(binary)
        # Tables are packed together: each ends at the next one's start.
        self.tables = sorted({t for f in self.functions.values() for t in self.arch.tables(f)})
        self.reviewed = collections.Counter()
        self.scoped = collections.Counter()

    def owner(self, address):
        return self.starts[bisect.bisect_right(self.starts, address) - 1]

    def read(self, address, width, signed):
        """The `width`-byte integer at `address`, or None outside the file."""
        for start, offset, size in self.sections:
            if start <= address and address + width <= start + size:
                at = offset + address - start
                return int.from_bytes(self.image[at : at + width], "little", signed=signed)
        return None

    def table_end(self, table):
        """The next table's start, where `table` must end at the latest."""
        after = bisect.bisect_right(self.tables, table)
        return self.tables[after] if after < len(self.tables) else None

    def check(self, root, straight_line):
        """Violations reachable from `root` as (path, message), and the number
        of functions reached."""
        arch = self.arch
        violations, parent, todo = [], {root.start: None}, [root.start]

        def path(start):
            names = []
            while start is not None:
                names.append(self.functions[start].name)
                start = parent[start]
            return " <- ".join(names)

        def queue(f, address):
            if address not in parent:
                parent[address] = f.start
                todo.append(address)

        def follow(f, target):
            if isinstance(target, str):
                if target in arch.EXTERNAL:
                    self.reviewed[f"call {target}"] += 1
                elif target not in EXTERNAL_OK | UNWIND_ONLY:
                    violations.append((path(f.start), f"call out of the binary to {target}"))
                return
            callee = self.functions[self.owner(target)].name
            for prefix, (callers, _) in arch.CALLEES.items():
                if callee.startswith(prefix) and not f.name.startswith((prefix, *callers)):
                    violations.append((path(f.start), f"call to {callee}"))
                elif callee.startswith(prefix) and not f.name.startswith(prefix):
                    self.scoped[f"call {prefix}*"] += 1
            queue(f, self.owner(target))

        while todo:
            f = self.functions[todo.pop()]
            if f.name in UNWIND_ONLY or f.name.startswith(PANIC_ONLY):
                continue
            if f.name.endswith("@plt"):
                follow(f, f.name.removesuffix("@plt"))
                continue
            for event, *data in arch.events(self, f):
                if event == "reference":
                    # Only exact function starts: other references are data.
                    if data[0] in self.functions:
                        queue(f, data[0])
                elif event == "instruction":
                    mnemonic, operands = data
                    if mnemonic in arch.REVIEWED:
                        self.reviewed[mnemonic] += 1
                    elif mnemonic in arch.SCOPED and f.name.startswith(arch.SCOPED[mnemonic][0]):
                        self.scoped[mnemonic] += 1
                    elif not arch.allowed(mnemonic, operands):
                        violations.append((path(f.start), f"{mnemonic} {operands}".strip()))
                elif event == "jump":
                    # Conditional tail calls leave the function too.
                    target, mnemonic = data
                    follow(f, target)
                    if straight_line and mnemonic not in arch.UNCONDITIONAL:
                        violations.append((path(f.start), f"conditional branch {mnemonic}"))
                elif event == "pointers":
                    for pointer in data[0]:
                        follow(f, pointer)
                elif event == "table":
                    if straight_line:
                        violations.append((path(f.start), f"jump table {data[0]}"))
                else:
                    mnemonic, operands = data
                    violations.append((path(f.start), f"unresolved indirect {mnemonic} {operands}"))
        return violations, len(parent)


def main(args):
    loops = "--loops" in args
    binary, *sources = [a for a in args if a != "--loops"]
    audit = Audit(binary)
    arch = audit.arch
    # Every function of a root's name is checked: two modules, or two
    # monomorphizations, may share it.
    by_name = collections.defaultdict(list)
    for f in audit.functions.values():
        by_name[f.name.rsplit("::", 1)[-1]].append(f)
    failed = False
    for name in roots_in(sources):
        if name not in by_name:
            print(f"asm-audit: FAIL {name}: not in the binary (keep it #[inline(never)])")
            failed = True
            continue
        straight_line = name.startswith("kernel_") and not loops
        for root in by_name[name]:
            violations, reached = audit.check(root, straight_line)
            print(f"asm-audit: {'FAIL' if violations else 'ok'} {root.name} ({reached} functions)")
            for where, message in sorted(set(violations)):
                print(f"    {message}\n        in {where}")
            failed |= bool(violations)
    reasons = {**arch.REVIEWED, **{f"call {name}": why for name, why in arch.EXTERNAL.items()}}
    scopes = {**arch.SCOPED, **{f"call {prefix}*": scope for prefix, scope in arch.CALLEES.items()}}
    for mnemonic, count in sorted(audit.reviewed.items()):
        print(f"asm-audit: reviewed {mnemonic} x{count}: {reasons[mnemonic]}")
    for mnemonic, count in sorted(audit.scoped.items()):
        prefixes, reason = scopes[mnemonic]
        where = ", ".join(f"{p}*" for p in prefixes)
        print(f"asm-audit: reviewed {mnemonic} x{count} in {where}: {reason}")
    return 1 if failed else 0


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1:]))

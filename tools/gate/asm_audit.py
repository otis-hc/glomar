"""Constant-time audit of the machine code in a linked ct-audit binary.

    python3 -I tools/gate asm-audit [--loops] BINARY SOURCE...
    python3 -I tools/gate asm-audit --self-test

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

s2n-bignum's functions (src/platform/asm/s2n.rs) are proven constant time
and memory safe by their `_SUBROUTINE_SAFE` theorems, which tools/s2n-asm.py
checks the form of: each must hold exactly the vendored bytes the proof is
about, and is not checked further. One reading a constant table must have
its own (the `TABLE` static next to it) holding the vendored `.table`, and
its relocations filled in for that table and within range, as the theorem
assumes.

Secret-dependent branches and addresses are Valgrind's job (scripts/ct.sh);
this checks what Valgrind cannot see.

`--self-test` checks the instruction lists on known verdicts: instructions
whose timing depends on their operands, and common data-independent ones.
"""

import argparse
import bisect
import collections
import os
import re
import sys
from dataclasses import dataclass, field

import aarch64
import x86
from elf import run

FUNCTION = re.compile(r"^([0-9a-f]+) <(.+)>:$")
INSTRUCTION = re.compile(r"^\s+([0-9a-f]+):\t(.*)$")
EXTERNAL_OK = {"memcpy", "memmove", "memset"}
# Run only on a panic, which tools/panic-audit rules out: whether one can
# happen depends on the source, not on the opt-level that keeps these calls
# (e.g. a bounds check opt-level z leaves in). Landing pads call the first two
# when LLVM cannot prove a callee does not unwind.
UNWIND_ONLY = {"_Unwind_Resume", "core::panicking::panic_in_cleanup"}
# Diverging functions that only panic, which LLVM may keep at opt-level z, or
# after a `ret` (cpu-dispatch's AArch64 `getauxval` detection).
PANIC_ONLY = (
    "core::panicking::", "__rustc::__rust_start_panic", "core::slice::copy_from_slice_impl::len_mismatch_fail",
    "core::slice::index::slice_", "core::option::unwrap_failed", "core::option::expect_failed",
    "core::result::unwrap_failed",
)
# ELF e_machine.
ARCHES = {62: x86, 183: aarch64}
PROVEN = re.compile(r"^glomar::platform::asm::s2n::(\w+)::proven$")
RELOC = re.compile(r"^\.reloc \., (R_\w+), \{TABLE\}( [+-] \d+)?$")
S2N = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "vendor", "s2n-bignum")
S2N_DIRS = {x86: "x86_64", aarch64: "aarch64"}
# (mnemonic, operands) each ISA's `allowed` must reject, then accept.
KNOWN = {
    x86: (
        [*("div rcx", "idiv rcx", "divsd xmm0,xmm1", "divps xmm0,xmm1", "vdivpd xmm0,xmm1,xmm2",
           "sqrtsd xmm0,xmm1", "vsqrtps xmm0,xmm1", "bsf rax,rcx", "bsr rax,rcx", "cpuid"),
         "rep stos QWORD PTR es:[rdi],rax", "stos BYTE PTR es:[rdi],al",
         "rep movs QWORD PTR es:[rdi],QWORD PTR ds:[rsi]"],
        [*("add rax,rcx", "adc rax,rcx", "mul rcx", "imul rax,rcx", "mulx rax,rcx,rdx",
           "pxor xmm0,xmm1", "vpshufb xmm0,xmm1,xmm2", "aesenc xmm0,xmm1",
           "pclmulqdq xmm0,xmm1,0x0", "cmovne rax,rcx", "setne al", "mov rax,rcx"),
         "rep stos BYTE PTR es:[rdi],al", "movs QWORD PTR es:[rdi],QWORD PTR ds:[rsi]"],
    ),
    aarch64: (
        ["udiv x0, x1, x2", "sdiv w0, w1, w2", "fdiv d0, d1, d2", "fsqrt d0, d1", "ldr x0, 1234 <x>"],
        ["add x0, x1, x2", "eor v0.16b, v1.16b, v2.16b", "mul x0, x1, x2", "umulh x0, x1, x2",
         "csel x0, x1, x2, ne", "ldr x0, [x1]", "aese v0.16b, v1.16b"],
    ),
}


def self_test():
    """Whole objdump lines, so prefixes go through `split` too. REVIEWED and
    SCOPED are not consulted: `allowed` alone must reject the first list."""
    wrong = [f"{arch.__name__}: {text} {'allowed' if verdict else 'rejected'}"
             for arch, (rejected, accepted) in KNOWN.items()
             for verdict, cases in ((True, rejected), (False, accepted))
             for text in cases if arch.allowed(*arch.split(text)) == verdict]
    for line in wrong:
        print(f"asm-audit: self-test: {line}")
    return 1 if wrong else 0


@dataclass
class Function:
    name: str
    start: int
    instructions: list = field(default_factory=list)  # (address, mnemonic, operands, text)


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


def proven_code(arch, name):
    """The machine code of tools/s2n-asm.py's `.byte` or `.inst` lines, and
    its `.reloc` lines as (offset, type, addend)."""
    code, relocs = bytearray(), []
    with open(os.path.join(S2N, S2N_DIRS[arch], f"{name}.s"), encoding="ascii") as f:
        for line in f:
            text = line.partition("/*")[0].strip()
            directive, _, values = text.partition(" ")
            if directive == ".byte":
                code += bytes(int(v, 16) for v in values.split(","))
            elif directive == ".inst":
                code += int(values, 16).to_bytes(4, "little")
            elif m := RELOC.match(text):
                relocs.append((len(code), m[1], int(m[2].replace(" ", "")) if m[2] else 0))
            elif directive:
                sys.exit(f"asm-audit: {name}.s: unexpected {line.strip()}")
    return bytes(code), relocs


def proven_table(arch, name):
    """tools/s2n-asm.py's `.table` as bytes, or None without one."""
    path = os.path.join(S2N, S2N_DIRS[arch], f"{name}.table")
    if not os.path.exists(path):
        return None
    with open(path, encoding="ascii") as f:
        text = "".join(line.partition("//")[0] for line in f)
    words = re.findall(r"0x[0-9a-f_]+", text)
    return b"".join(int(w.replace("_", ""), 16).to_bytes(8, "little") for w in words)


def relocated(kind, field, place, target):
    """The 4-byte `field` at `place` as the linker fills it in for `target`
    (S + A), or None out of range."""
    if kind == "R_X86_64_PC32":
        value = target - place
        return field | value & 0xFFFF_FFFF if -(2**31) <= value < 2**31 else None
    if kind == "R_AARCH64_ADR_PREL_PG_HI21":
        pages = ((target & ~0xFFF) - (place & ~0xFFF)) >> 12
        return field | (pages & 3) << 29 | (pages >> 2 & 0x7FFFF) << 5 if -(2**20) <= pages < 2**20 else None
    if kind == "R_AARCH64_ADD_ABS_LO12_NC":
        return field | (target & 0xFFF) << 10
    sys.exit(f"asm-audit: unexpected relocation {kind}")


def symbols(binary):
    """Function address -> size, and object name -> [(address, size)], from
    the symbol table."""
    sizes, objects = {}, collections.defaultdict(list)
    for line in run("readelf", "-sW", "-C", binary).splitlines():
        fields = line.split(maxsplit=7)
        if len(fields) == 8 and fields[2].isdigit():
            if fields[3] == "FUNC":
                sizes[int(fields[1], 16)] = int(fields[2])
            elif fields[3] == "OBJECT":
                objects[fields[7]].append((int(fields[1], 16), int(fields[2])))
    return sizes, objects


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
        self.sizes, self.objects = symbols(binary)
        self.reviewed = collections.Counter()
        self.scoped = collections.Counter()
        self.proven = collections.Counter()

    def owner(self, address):
        return self.starts[bisect.bisect_right(self.starts, address) - 1]

    def bytes_at(self, address, width):
        """The `width` bytes at `address`, or None outside the file."""
        for start, offset, size in self.sections:
            if start <= address and address + width <= start + size:
                at = offset + address - start
                return self.image[at : at + width]
        return None

    def read(self, address, width, signed):
        """The `width`-byte integer at `address`, or None outside the file."""
        data = self.bytes_at(address, width)
        return None if data is None else int.from_bytes(data, "little", signed=signed)

    def holds_proven(self, f, name):
        """Whether `f` is exactly s2n-bignum's `name`, its relocations filled
        in for its own table."""
        code, relocs = proven_code(self.arch, name)
        code = bytearray(code)
        if relocs:
            table = proven_table(self.arch, name)
            found = self.objects.get(f"glomar::platform::asm::s2n::{name}::TABLE", [])
            if table is None or len(found) != 1 or found[0][1] != len(table):
                return False
            address = found[0][0]
            if self.bytes_at(address, len(table)) != table:
                return False
            for offset, kind, addend in relocs:
                field = int.from_bytes(code[offset : offset + 4], "little")
                value = relocated(kind, field, f.start + offset, address + addend)
                if value is None:
                    return False
                code[offset : offset + 4] = value.to_bytes(4, "little")
        return self.sizes.get(f.start) == len(code) and self.bytes_at(f.start, len(code)) == code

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
            if m := PROVEN.match(f.name):
                if self.holds_proven(f, m[1]):
                    self.proven[m[1]] += 1
                else:
                    violations.append((path(f.start), f"not the vendored bytes of {m[1]}"))
                continue
            for event, *data in arch.events(self, f):
                if event == "reference":
                    # Only exact function starts: other references are data.
                    if data[0] in self.functions:
                        queue(f, data[0])
                elif event == "instruction":
                    mnemonic, operands = data
                    # Table 1 first: a REVIEWED mnemonic can have listed forms.
                    if arch.allowed(mnemonic, operands):
                        pass
                    elif mnemonic in arch.REVIEWED:
                        self.reviewed[mnemonic] += 1
                    elif mnemonic in arch.SCOPED and f.name.startswith(arch.SCOPED[mnemonic][0]):
                        self.scoped[mnemonic] += 1
                    else:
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
    parser = argparse.ArgumentParser(prog="tools/gate asm-audit", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--self-test", action="store_true", help="check the instruction lists")
    parser.add_argument("--loops", action="store_true", help="allow branches in kernel_*")
    parser.add_argument("binary", metavar="BINARY", nargs="?")
    parser.add_argument("sources", metavar="SOURCE", nargs="*")
    args = parser.parse_args(args)
    if args.self_test:
        return self_test()
    if args.binary is None or not args.sources:
        parser.error("BINARY and at least one SOURCE are required")
    loops, binary, sources = args.loops, args.binary, args.sources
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
    for name, count in sorted(audit.proven.items()):
        table = " and table" if proven_table(audit.arch, name) is not None else ""
        print(f"asm-audit: proven {name} x{count}: s2n-bignum's {name.upper()}_SUBROUTINE_SAFE,"
              f" the vendored bytes{table}")
    return 1 if failed else 0

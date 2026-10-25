#!/usr/bin/env python3
"""Constant-time audit of the machine code in a linked ct-audit binary.

    tools/asm-audit.py [--loops] BINARY SOURCE...

Every `fn kernel_*` and `fn op_*` defined in the SOURCE files must exist in
BINARY. From each such root, every function reachable through calls and jumps
is checked:

  all roots  Each instruction is in Intel's data-operand-independent timing
             (DOIT) table, is control flow or stack handling, or is a reviewed
             exception, some only within named functions (listed on every
             run). This rejects `div`, `bsf` and
             friends, whose latency depends on their operands, wherever LLVM
             emits them. Calls may leave the binary only for memcpy, memmove
             and memset, whose timing depends on the length alone.
  kernel_*   Additionally no conditional branch and no unresolved indirect
             jump or call: straight-line code, whatever LLVM did to the masks.
             `--loops` drops the branch rule for opt-levels 1 and z, which
             keep fixed-count loops; Valgrind still checks those branches.

Reachability is conservative: a function whose address appears in reachable
code is checked too. Calls through a register or a GOT slot are resolved from
the function's own RIP-relative loads, register copies and the binary's
relocations.

Secret-dependent branches and addresses are Valgrind's job (scripts/ct.sh);
this checks what Valgrind cannot see.
"""

import bisect
import collections
import re
import subprocess
import sys
from dataclasses import dataclass, field

# Intel, "Data Operand Independent Timing Instruction Set Architecture (ISA)
# Guidance", Table 1: the subset LLVM emits for this crate, in objdump's
# spelling (`cmovne` for CMOVNZ, `movabs` for MOV r64, imm64). Anything else
# fails until checked against that table and added here or to REVIEWED.
# https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/resources/data-operand-independent-timing-instructions.html
DOIT = re.compile(
    r"""^(
        adc|adcx|add|adox|and|andn|bswap|bt|btc|btr|bts|cmov[a-z]+|cmp|cqo|dec
      | imul|inc|lea|mov|movabs|movsx|movsxd|movzx|mul|mulx|neg|not|or|rol|ror
      | rorx|sar|sbb|set[a-z]+|shl|shld|shlx|shr|shrd|shrx|sub|test|xor
      | movaps|movups|movss|movsd|xorps | v?mov(d|q|dqa|dqu)
      | v?pack(ss|us)(wb|dw) | v?(pand|pandn|por|pxor|pmovmskb|palignr|ptest)
      | v?p(add|sub)[bwdq] | v?pshuf(b|d|hw|lw) | v?punpck[hl](bw|wd|dq|qdq)
      | v?ps(ll|rl|ra)[wdq] | v?ps(ll|rl)dq | v?pcmp(eq|gt)[bwdq]
      | v?pmul(udq|dq|ld|lw|hw|huw) | v?pblend(w|d|vb) | v?pinsr[bwdq] | v?pextr[bwdq]
      | vperm(q|d|2i128) | vinserti128 | vextracti128 | vbroadcasti128
      | vpbroadcast[bwdq] | vzeroupper
      | v?aes(enc|enclast|dec|declast|imc|keygenassist) | v?pclmulqdq
      | v?pclmul[lh]q[lh]qdq | v?pm(ax|in)ub
      | sha1(rnds4|nexte|msg1|msg2) | sha256(rnds2|msg1|msg2) | v?pshuflw | v?punpckhqdq
      | vp(xor|and|andn|or)[dq] | vpternlog[dq] | vprol[dq] | vmovdq[au](8|16|32|64)
      | vbroadcasti(32x4|64x2) | vextracti(32x4|64x4) | vinserti(32x4|64x4)
      | vshufi(32x4|64x2) | kmov[wq]
      | vbroadcastf(128|32x4|64x2) | vinsertf(128|64x4) | vextractf(128|64x4)
      | vperm2f128 | vshuff(32x4|64x2) | vpermilps | vpermpd
      | v?pmov[zs]x(bw|bd|bq|wd|wq|dq) | vmovsd
    )$""",
    re.X,
)
# Not in Table 1, accepted after review. Each run prints what it relied on.
REVIEWED = {
    "vmovaps": "VEX form of MOVAPS (Table 1)",
    "vmovups": "VEX form of MOVUPS (Table 1)",
    "vxorps": "VEX form of XORPS (Table 1)",
    "movapd": "MOVAPS (Table 1) in the double domain; same bits moved",
    "movupd": "MOVUPS (Table 1) in the double domain; same bits moved",
    "vmovupd": "VEX/EVEX form of MOVUPD: MOVUPS (Table 1) in the double domain",
    "xorpd": "XORPS (Table 1) in the double domain; same bitwise XOR",
    "vmovapd": "VEX/EVEX form of MOVAPD: MOVAPS (Table 1) in the double domain",
    "vxorpd": "VEX/EVEX form of XORPD: XORPS (Table 1) in the double domain",
    "andps": "bitwise AND in the float domain, as PAND (Table 1)",
    "vandps": "bitwise AND in the float domain, as VPAND (Table 1)",
    "movbe": "MOV fused with BSWAP, both in Table 1",
    "bzhi": "LLVM's lowering of a constant mask (count 51) on BMI2 targets",
    "shufps": "lane shuffle by immediate in the float domain, as PSHUFD (Table 1)",
    "unpcklpd": "interleaves low qwords in the double domain, as PUNPCKLQDQ (Table 1)",
    "unpckhpd": "interleaves high qwords in the double domain, as PUNPCKHQDQ (Table 1)",
    "vunpcklpd": "VEX form of UNPCKLPD, as VPUNPCKLQDQ (Table 1)",
    "vunpckhpd": "VEX form of UNPCKHPD, as VPUNPCKHQDQ (Table 1)",
    "vbroadcastsd": "broadcasts a qword in the double domain, as VPBROADCASTQ (Table 1)",
    "vbroadcastss": "broadcasts a dword in the float domain, as VPBROADCASTD (Table 1)",
    "movlhps": "low qword into the high half, as PUNPCKLQDQ (Table 1)",
    "vmovlhps": "VEX form of MOVLHPS, as VPUNPCKLQDQ (Table 1)",
    "movhlps": "high qword into the low half, as PUNPCKHQDQ (Table 1)",
    "vmovhlps": "VEX form of MOVHLPS, as VPUNPCKHQDQ (Table 1)",
    "blendps": "dword blend by immediate in the float domain, as PBLENDD (Table 1)",
    "vblendps": "VEX form of BLENDPS, as VPBLENDD (Table 1)",
    "blendpd": "qword blend by immediate in the double domain, as PBLENDD (Table 1)",
    "vblendpd": "VEX form of BLENDPD, as VPBLENDD (Table 1)",
    "shufpd": "qword select by immediate in the double domain, as PSHUFD (Table 1)",
    "vshufpd": "VEX form of SHUFPD, as VPSHUFD (Table 1)",
    "vshufps": "VEX form of SHUFPS, as VPSHUFD (Table 1)",
    "unpcklps": "interleaves low dwords in the float domain, as PUNPCKLDQ (Table 1)",
    "unpckhps": "interleaves high dwords in the float domain, as PUNPCKHDQ (Table 1)",
    "vunpcklps": "VEX form of UNPCKLPS, as VPUNPCKLDQ (Table 1)",
    "vunpckhps": "VEX form of UNPCKHPS, as VPUNPCKHDQ (Table 1)",
    "vpermilpd": "qword select by immediate within lanes, as VPSHUFD (Table 1)",
    "extractps": "dword extract by immediate in the float domain, as PEXTRD (Table 1)",
    "vextractps": "VEX form of EXTRACTPS, as VPEXTRD (Table 1)",
    "movlps": "64-bit move in the float domain, as MOVQ (Table 1)",
    "vmovlps": "VEX form of MOVLPS, a 64-bit move as MOVQ (Table 1)",
    "vmovss": "VEX form of MOVSS (Table 1)",
    "cpuid": "CPU feature detection; its inputs are constant leaf numbers",
    "xgetbv": "reads XCR0 for feature detection; no secret operands",
    "vsha512rnds2": "SHA512 extension; not yet in the DOIT list (2026-02-23 revision), no known leak",
    "vsha512msg1": "SHA512 extension; not yet in the DOIT list (2026-02-23 revision), no known leak",
    "vsha512msg2": "SHA512 extension; not yet in the DOIT list (2026-02-23 revision), no known leak",
}
# Not in Table 1, accepted after review only inside functions whose names
# start with one of the given prefixes.
S2N_P521 = ("tachyon_bignum_", "tachyon_p521_", "Lp521_")
SCOPED = {
    "xchg": (("tachyon_crypto::platform::cpu::",), "saves rbx, which LLVM reserves, around CPUID"),
    "stc": (S2N_P521, "sets CF, no data operand; covered by s2n-bignum's constant-time proof"),
    "cmc": (S2N_P521, "complements CF, no data operand; covered by s2n-bignum's constant-time proof"),
}
CONTROL = {"jmp", "call", "ret", "push", "pop", "leave", "nop", "endbr64", "int3", "ud2"}
# String instructions under `rep` (REP_MOVSB etc. in Table 1).
STRING = {"movs", "stos"}
PREFIXES = {"rep", "repz", "repe", "repnz", "repne", "lock", "bnd", "notrack", "data16", "cs", "ds"}
EXTERNAL_OK = {"memcpy", "memmove", "memset"}
# Landing pads for `Drop` call these, and appear when LLVM cannot prove a
# callee does not unwind. They run only while unwinding, which needs a panic:
# tools/panic-audit rules that out.
UNWIND_ONLY = {"_Unwind_Resume", "core::panicking::panic_in_cleanup"}

FUNCTION = re.compile(r"^([0-9a-f]+) <(.+)>:$")
INSTRUCTION = re.compile(r"^\s+([0-9a-f]+):\t(.*)$")
TARGET = re.compile(r"^([0-9a-f]+) <(.+)>$")
# objdump's annotation of a RIP-relative operand: `# 47380 <symbol>`.
REFERENCE = re.compile(r"# ([0-9a-f]+) <(.+)>$")
REGISTER = re.compile(r"^[re]?[a-z0-9]{2,3}[dwb]?$")


@dataclass
class Function:
    name: str
    start: int
    instructions: list = field(default_factory=list)  # (mnemonic, operands)


def run(*command):
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout


def disassemble(binary):
    functions, current = {}, None
    for line in run("objdump", "-d", "-C", "-w", "--no-show-raw-insn", "-M", "intel", binary).splitlines():
        if m := FUNCTION.match(line):
            current = Function(m[2], int(m[1], 16))
            functions[current.start] = current
        elif current and (m := INSTRUCTION.match(line)):
            tokens = m[2].split(None, 1)
            while len(tokens) == 2 and tokens[0] in PREFIXES:
                tokens = tokens[1].split(None, 1)
            if tokens:
                current.instructions.append((tokens[0], tokens[1].split("#")[0].strip() if len(tokens) == 2 else "", m[2]))
    return functions


def got_slots(binary):
    """GOT slot address -> function address (RELATIVE) or external name."""
    slots = {}
    for line in run("readelf", "-rW", binary).splitlines():
        fields = line.split()
        if len(fields) >= 4 and fields[2] == "R_X86_64_RELATIVE":
            slots[int(fields[0], 16)] = int(fields[3], 16)
        elif len(fields) >= 5 and fields[2] in {"R_X86_64_GLOB_DAT", "R_X86_64_JUMP_SLOT"}:
            slots[int(fields[0], 16)] = fields[4].split("@")[0]
    return slots


def roots_in(sources):
    names = set()
    for path in sources:
        with open(path, encoding="utf-8") as f:
            names.update(re.findall(r"\bfn ((?:kernel|op)_\w+)", f.read()))
    return sorted(names)


def is_noop_xchg(mnemonic, operands):
    """`xchg r, r`: NOP padding (`xchg ax,ax`) or Valgrind's request marker."""
    parts = [p.strip() for p in operands.split(",")]
    return mnemonic == "xchg" and len(parts) == 2 and parts[0] == parts[1]


class Audit:
    def __init__(self, binary):
        self.functions = disassemble(binary)
        self.starts = sorted(self.functions)
        self.slots = got_slots(binary)
        self.reviewed = collections.Counter()
        self.scoped = collections.Counter()

    def owner(self, address):
        return self.starts[bisect.bisect_right(self.starts, address) - 1]

    def check(self, root, straight_line):
        """Violations reachable from `root` as (path, message), and the number
        of functions reached."""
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
                if target not in EXTERNAL_OK | UNWIND_ONLY:
                    violations.append((path(f.start), f"call out of the binary to {target}"))
            else:
                queue(f, self.owner(target))

        while todo:
            f = self.functions[todo.pop()]
            if f.name in UNWIND_ONLY:
                continue
            if f.name.endswith("@plt"):
                follow(f, f.name.removesuffix("@plt"))
                continue
            registers = {}
            for mnemonic, operands, text in f.instructions:
                reference = REFERENCE.search(text)
                address = int(reference[1], 16) if reference else None
                # Only exact function starts: other references are data.
                if address in self.functions:
                    queue(f, address)
                destination, _, source = operands.partition(",")
                if mnemonic == "lea" and address in self.functions:
                    registers[destination] = address
                elif mnemonic == "mov" and address in self.slots:
                    registers[destination] = self.slots[address]
                elif mnemonic == "mov" and REGISTER.match(source) and source in registers:
                    registers[destination] = registers[source]

                if not mnemonic.startswith(("j", "call")):
                    if mnemonic in REVIEWED:
                        self.reviewed[mnemonic] += 1
                    elif mnemonic in SCOPED and f.name.startswith(SCOPED[mnemonic][0]):
                        self.scoped[mnemonic] += 1
                    elif not (DOIT.match(mnemonic) or mnemonic in CONTROL or mnemonic in STRING
                              or is_noop_xchg(mnemonic, operands)):
                        violations.append((path(f.start), f"{mnemonic} {operands}".strip()))
                elif target := TARGET.match(operands):
                    if mnemonic in {"call", "jmp"}:
                        follow(f, int(target[1], 16))
                    elif straight_line:
                        violations.append((path(f.start), f"conditional branch {mnemonic}"))
                elif address in self.slots:
                    follow(f, self.slots[address])
                elif operands in registers:
                    follow(f, registers[operands])
                elif straight_line:
                    violations.append((path(f.start), f"indirect {mnemonic} {operands}"))
        return violations, len(parent)


def main(args):
    loops = "--loops" in args
    binary, *sources = [a for a in args if a != "--loops"]
    audit = Audit(binary)
    by_name = {f.name.rsplit("::", 1)[-1]: f for f in audit.functions.values()}
    failed = False
    for name in roots_in(sources):
        root = by_name.get(name)
        if root is None:
            print(f"asm-audit: FAIL {name}: not in the binary (keep it #[inline(never)])")
            failed = True
            continue
        straight_line = name.startswith("kernel_") and not loops
        violations, reached = audit.check(root, straight_line)
        print(f"asm-audit: {'FAIL' if violations else 'ok'} {name} ({reached} functions)")
        for where, message in sorted(set(violations)):
            print(f"    {message}\n        in {where}")
        failed |= bool(violations)
    for mnemonic, count in sorted(audit.reviewed.items()):
        print(f"asm-audit: reviewed {mnemonic} x{count}: {REVIEWED[mnemonic]}")
    for mnemonic, count in sorted(audit.scoped.items()):
        prefixes, reason = SCOPED[mnemonic]
        where = ", ".join(f"{p}*" for p in prefixes)
        print(f"asm-audit: reviewed {mnemonic} x{count} in {where}: {reason}")
    return 1 if failed else 0


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1:]))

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
             and memset, whose timing depends on the length alone. An indirect
             jump or call must resolve, or be a jump table, whose targets are
             in the same function: anything else could reach unchecked code.
  kernel_*   Additionally no conditional branch and no jump table:
             straight-line code, whatever LLVM did to the masks.
             `--loops` drops the branch rule for opt-levels 1 and z, which
             keep fixed-count loops; Valgrind still checks those branches.

Reachability is conservative: a function whose address appears in reachable
code is checked too, and so is the target of every jump, conditional or not.
Calls through a register, stack slot or GOT slot are resolved by a dataflow
over the function's own code (`code_pointers`) and the binary's relocations;
a call resolves only if every path to it leaves a known target.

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
      | v?pmul(udq|dq|ld|lw|hw|huw) | v?pmaddwd | v?pblend(w|d|vb) | v?pinsr[bwdq] | v?pextr[bwdq]
      | vperm(q|d|2i128) | vinserti128 | vextracti128 | vbroadcasti128
      | vpbroadcast[bwdq] | vzeroupper
      | v?aes(enc|enclast|dec|declast|imc|keygenassist) | v?pclmulqdq
      | v?pclmul[lh]q[lh]qdq | v?pm(ax|in)u[bd] | v?psadbw
      | sha1(rnds4|nexte|msg1|msg2) | sha256(rnds2|msg1|msg2) | v?pshuflw | v?punpckhqdq
      | vp(xor|and|andn|or)[dq] | vpternlog[dq] | vprol[dq] | vmovdq[au](8|16|32|64)
      | vbroadcasti(32x4|64x2|64x4) | vextracti(32x4|64x4) | vinserti(32x4|64x4)
      | vshufi(32x4|64x2)
      | k(add|and|andn|mov|not|or|ortest|shiftl|shiftr|test|xnor|xor)[bwdq] | kunpck(bw|wd|dq)
      | vpcmp(eq|lt|le|neq|nlt|nle)(u?[bwq]|ud) | vpm(ax|in)u[wq] | vpmullq | vprolvq | valignq
      | vperm(i2|t2)[wdq] | vpermw | vpblendm[bwdq] | vpshldv?q | vpmadd52[lh]uq | vgf2p8affineqb
      | vptestn?m[bwdq]
      | vpmov(db|dw|qb|qd|qw|wb|[bwdq]2m|m2[bwdq]) | vpmovu?s(db|dw|qb|qd|qw|wb)
      | vbroadcastf(128|32x4|64x2) | vinsertf(128|64x4) | vextractf(128|32x4|64x4)
      | vperm2f128 | vshuff(32x4|64x2) | vpermilps | vpermpd
      | v?pmov[zs]x(bw|bd|bq|wd|wq|dq) | vmovsd
      | v?movddup | vps(ll|rl|ra)v[wdq]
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
    "andpd": "bitwise AND in the double domain, as PAND (Table 1)",
    "orps": "bitwise OR in the float domain, as POR (Table 1)",
    "vorps": "VEX form of ORPS, as VPOR (Table 1)",
    "cwde": "sign-extends AX into EAX, as MOVSX (Table 1)",
    "vandpd": "bitwise AND in the double domain, as VPAND (Table 1)",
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
    # AVX-512 targets (x86-64-v4, sapphirerapids, znver5).
    "vmovw": "AVX512-FP16's 16-bit move between XMM and a GPR or memory, as VPINSRW, VPEXTRW and MOVD (Table 1)",
    "vpermb": "VBMI byte permute: VPERMW (Table 1) at byte granularity",
    "vpermi2b": "VBMI byte permute: VPERMI2W (Table 1) at byte granularity",
    "vpermt2b": "VBMI byte permute: VPERMT2W (Table 1) at byte granularity",
    "vpcmpneqd": "VPCMPD into a mask: VPCMPQ (Table 1, same opcode 0x1f) on dwords, VPCMPUD (Table 1) signed",
    "vpcmpltd": "VPCMPD into a mask: VPCMPQ (Table 1, same opcode 0x1f) on dwords, VPCMPUD (Table 1) signed",
    "bextr": "BMI1 field extract: SHR then AND with a mask, both by register (Table 1)",
    "extrq": "AMD SSE4a field extract by immediate within the low qword, as PSRLQ and PAND (Table 1)",
    "insertq": "AMD SSE4a field insert by immediate within the low qword, as PSLLQ, PAND and POR (Table 1)",
}
# Not in Table 1, accepted after review only inside functions whose names
# start with one of the given prefixes.
SCOPED = {
    "xchg": (
        ("glomar::platform::cpu::", "glomar::platform::valgrind::"),
        "saves rbx, which LLVM reserves, around CPUID; `xchg rbx, rbx` marks a Valgrind client request",
    ),
    "cmpxchg": (
        ("<glomar::aead::limits::", "glomar::aead::limits::"),
        "an AEAD key's usage counters, charged from public lengths only",
    ),
    "vzeroall": (
        ("glomar::platform::registers::",),
        "zeroes ZMM0-15 after a scrub; it has no data operands",
    ),
}
CONTROL = {"jmp", "call", "ret", "push", "pop", "leave", "nop", "endbr64", "int3", "ud2"}
# String instructions under `rep` (REP_MOVSB etc. in Table 1).
STRING = {"movs", "stos"}
PREFIXES = {"rep", "repz", "repe", "repnz", "repne", "lock", "bnd", "notrack", "data16", "cs", "ds"}
EXTERNAL_OK = {"memcpy", "memmove", "memset"}
# Run only on a panic, which tools/panic-audit rules out: whether one can
# happen depends on the source, not on the opt-level that keeps these calls
# (e.g. a bounds check opt-level z leaves in). Landing pads call the first two
# when LLVM cannot prove a callee does not unwind.
UNWIND_ONLY = {"_Unwind_Resume", "core::panicking::panic_in_cleanup"}
PANIC_ONLY = "core::panicking::"

FUNCTION = re.compile(r"^([0-9a-f]+) <(.+)>:$")
INSTRUCTION = re.compile(r"^\s+([0-9a-f]+):\t(.*)$")
TARGET = re.compile(r"^([0-9a-f]+) <(.+)>$")
# objdump's annotation of a RIP-relative operand: `# 47380 <symbol>`.
REFERENCE = re.compile(r"# ([0-9a-f]+) <(.+)>$")
COMMENT = re.compile(r"\s+# [0-9a-f]+ <.+>$")
TABLE_ENTRY = re.compile(r"^DWORD PTR \[(\w+)\+(\w+)\*4(?:\+0x0)?\]$")
# A stack slot as LLVM spills a pointer to it; leaf functions use the red
# zone, below `rsp`.
SLOT = re.compile(r"^QWORD PTR \[rsp([+-]0x[0-9a-f]+)?\]$")
# General-purpose registers by every name of their parts.
GPR = {
    name: full
    for full, parts in {
        "rax": "eax ax al ah", "rbx": "ebx bx bl bh", "rcx": "ecx cx cl ch",
        "rdx": "edx dx dl dh", "rsi": "esi si sil", "rdi": "edi di dil",
        "rbp": "ebp bp bpl", "rsp": "esp sp spl",
        **{f"r{i}": f"r{i}d r{i}w r{i}b" for i in range(8, 16)},
    }.items()
    for name in [full, *parts.split()]
}
# The dataflow's key for `rsp`'s offset from its value at entry.
SP = "@sp"
# The 32-bit names, whose writes zero the upper half.
DWORD = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", *(f"r{i}d" for i in range(8, 16))}
NO_FALLTHROUGH = {"jmp", "ret", "ud2"}
# Leave the flags as they are.
FLAGLESS = {"lea", "mov", "movabs", "movzx", "movsx", "movsxd"}
CALLER_SAVED = {"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"}
# Read their first operand without writing it.
READ_ONLY = {"cmp", "test", "push", "bt", "ptest", "vptest", "ucomiss", "ucomisd", "comiss", "comisd"}
# Registers written besides the first operand (Intel SDM, Vol. 2); `imul`
# only in its one-operand form. String instructions also write memory.
IMPLICIT = {
    "mul": {"rax", "rdx"}, "div": {"rax", "rdx"}, "idiv": {"rax", "rdx"},
    "cqo": {"rdx"}, "cdq": {"rdx"}, "cdqe": {"rax"}, "cmpxchg": {"rax"},
    "cpuid": {"rax", "rbx", "rcx", "rdx"}, "xgetbv": {"rax", "rdx"}, "rdtsc": {"rax", "rdx"},
    "rdtscp": {"rax", "rcx", "rdx"}, "syscall": {"rax", "rcx", "r11"}, "leave": {"rsp", "rbp"},
    "movs": {"rcx", "rsi", "rdi"}, "stos": {"rcx", "rdi"}, "lods": {"rax", "rcx", "rsi"},
}
# Also write their second operand.
TWO_WRITES = {"xchg", "xadd", "mulx"}


@dataclass
class Function:
    name: str
    start: int
    instructions: list = field(default_factory=list)  # (address, mnemonic, operands, text)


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
                # Only objdump's trailing comment goes: Rust names contain `#`
                # (`{closure#0}`), and cutting there unresolves the call.
                operands = COMMENT.sub("", tokens[1]).strip() if len(tokens) == 2 else ""
                current.instructions.append((int(m[1], 16), tokens[0], operands, m[2]))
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


def writes(mnemonic, operands):
    """The general-purpose registers, by full name, an instruction writes."""
    destination, _, source = operands.partition(",")
    written = set(IMPLICIT.get(mnemonic, ()))
    if mnemonic == "imul" and not source:
        written |= {"rax", "rdx"}
    if mnemonic in TWO_WRITES and (second := GPR.get(source.split(",")[0])):
        written.add(second)
    if mnemonic not in READ_ONLY and not mnemonic.startswith("j") and (first := GPR.get(destination)):
        written.add(first)
    if mnemonic in {"push", "pop", "call", "ret", "leave"}:
        written.add("rsp")
    return written


def table_sizes(function, entered=frozenset()):
    """Jump table address -> entry count where a bounds check proves it, else
    None, and the table is read to its end: that can only add targets. Every
    table read is a key, and one unproven read makes its table's count None.

    A bound comes from `cmp r, N` then `ja` (N + 1 entries) or `jae` (N),
    with only moves that keep the flags and `r` between, or from `and r, N`
    (N + 1), on that exact register name; a 32-bit write also bounds the
    full register, which it zero-extends. It follows `mov` and `movzx`
    copies. Any other write to the register drops it, and so does every
    point another path can enter: a jump target, a table target (`entered`,
    by address), and after a call or an instruction that does not fall
    through."""
    code = function.instructions
    targets = set(entered) | {
        int(t[1], 16) for _, m, ops, _ in code if m.startswith("j") and (t := TARGET.match(ops))
    }
    sizes, bases, bounds, pending = {}, {}, {}, None

    def bound(register, count):
        bounds[register] = count
        if register in DWORD:
            bounds[GPR[register]] = count

    for i, (address, mnemonic, operands, text) in enumerate(code):
        if address in targets:
            bounds, pending = {}, None
        destination, _, source = operands.partition(",")
        if pending and mnemonic in {"ja", "jae"}:
            register, limit = pending
            bounds[register] = limit + (mnemonic == "ja")
        if mnemonic not in FLAGLESS or (pending and GPR[pending[0]] in writes(mnemonic, operands)):
            pending = None
        if mnemonic == "movsxd" and (m := TABLE_ENTRY.match(source)) and m[1] in bases:
            table, count = bases[m[1]], bounds.get(m[2])
            known = sizes.get(table, count)
            sizes[table] = None if known is None or count is None else max(known, count)
        copied = bounds.get(source)
        written = writes(mnemonic, operands)
        bounds = {r: n for r, n in bounds.items() if GPR[r] not in written}
        bases = {r: a for r, a in bases.items() if GPR[r] not in written}
        if mnemonic == "lea" and (reference := REFERENCE.search(text)) and destination in GPR:
            bases[destination] = int(reference[1], 16)
        elif mnemonic == "cmp" and destination in GPR and source.startswith("0x"):
            pending = (destination, int(source, 16))
        elif mnemonic == "and" and destination in GPR and source.startswith("0x"):
            bound(destination, int(source, 16) + 1)
        elif mnemonic in {"mov", "movzx"} and destination in GPR and copied is not None:
            bound(destination, copied)
        if mnemonic == "call" or mnemonic in NO_FALLTHROUGH:
            bounds, pending = {}, None
    return sizes


def location(operand):
    """A tracked register (by its full name) or stack slot, else None."""
    return GPR.get(operand) or (operand if SLOT.match(operand) else None)


def code_pointers(function, functions, slots, table):
    """For each indirect call or jump in `function`, by index, the values
    that every path to it can leave in its operand, or None if some path
    leaves an unknown one. Values are code pointers (a function's address,
    or an external name) and jump tables (`("table", address)`).

    A forward dataflow over the instructions: registers and stack slots hold
    sets of values, merged by union and copied by `mov` and `cmov`; any other
    write makes them unknown. Calls clobber the caller-saved registers and
    every slot; so do writes to other memory, and changes to `rsp`, which
    rename the slots. Values come from `lea` (a function, or data) and GOT
    loads; a PIC jump table is `lea b, [rip+t]`, `movsxd r, dword ptr
    [b+i*4]`, `add r, b`, and an indirect jump through it goes to the
    targets `table(t)` reads, by index. A call or jump through a stack slot
    that the dataflow loses (other memory writes clear the slots) takes
    every value `mov`ed into that slot, if nothing else writes it: LLVM
    spills pointers so, and a slot is written otherwise only through an
    alias. Slots are told apart by their offset from `rsp` at entry, which
    the dataflow tracks (`SP`); a store whose offset is unknown, or in code
    it never reaches, disables this.
    ct-audit is built with `panic = "abort"`, so there are no landing pads
    to enter."""
    code = function.instructions
    index = {address: i for i, (address, *_) in enumerate(code)}
    successors = []
    for i, (_, mnemonic, operands, _) in enumerate(code):
        nexts = []
        if mnemonic.startswith("j") and (target := TARGET.match(operands)):
            nexts += [index[int(target[1], 16)]] if int(target[1], 16) in index else []
        if mnemonic not in NO_FALLTHROUGH:
            nexts += [i + 1] if i + 1 < len(code) else []
        successors.append(nexts)

    def only(values, kind):
        """The address in `values` if it is the single `(kind, address)`."""
        if values and len(values) == 1:
            (v,) = values
            if isinstance(v, tuple) and v[0] == kind:
                return v[1]
        return None

    def step(state, mnemonic, operands, text):
        delta, change = stack_delta(state), stack_change(mnemonic, operands)
        out = transfer(state, mnemonic, operands, text)
        out.pop(SP, None)
        if delta is not None and change is not None:
            out[SP] = frozenset([delta + change])
        return out

    def transfer(state, mnemonic, operands, text):
        state = dict(state)
        destination, _, source = operands.partition(",")
        written, read = location(destination), location(source)
        # `xchg rbx, rbx`, a Valgrind client request's marker, is a no-op.
        if mnemonic == "xchg" and written == read:
            return state
        reference = REFERENCE.search(text)
        address = int(reference[1], 16) if reference else None
        if mnemonic == "call":
            return {k: v for k, v in state.items() if k not in CALLER_SAVED and not SLOT.match(k)}
        implicit = IMPLICIT.get(mnemonic, set())
        if mnemonic == "imul" and not source:
            implicit = {"rax", "rdx"}
        if mnemonic in TWO_WRITES:
            implicit = implicit | {location(source.split(",")[0])}
        for register in implicit:
            state.pop(register, None)
        if mnemonic in {"push", "pop", "movs", "stos", "leave"} or GPR.get(destination) == "rsp":
            state = {k: v for k, v in state.items() if not SLOT.match(k)}
        entry = TABLE_ENTRY.match(source)
        table = None
        if mnemonic == "movsxd" and entry:
            table = only(state.get(GPR.get(entry[1])), "data")
        elif mnemonic == "add" and read:
            base = only(state.get(read), "data")
            table = base if base is not None and only(state.get(written), "entry") == base else None
        if mnemonic == "lea" and written and address is not None:
            state[written] = frozenset([address if address in functions else ("data", address)])
        elif mnemonic == "mov" and written and address in slots:
            state[written] = frozenset([slots[address]])
        elif table is not None and written:
            state[written] = frozenset([("entry" if mnemonic == "movsxd" else "table", table)])
        elif (mnemonic == "mov" or mnemonic.startswith("cmov")) and written and read in state:
            if mnemonic == "mov":
                state[written] = state[read]
            elif written in state:
                state[written] = state[written] | state[read]
            else:
                state.pop(written, None)
        elif mnemonic not in READ_ONLY and not mnemonic.startswith("j"):
            if written:
                state.pop(written, None)
            elif "PTR [" in destination:
                state = {k: v for k, v in state.items() if not SLOT.match(k)}
        return state

    def value(state, operands):
        key = location(operands)
        return state.get(key) if key else None

    states, todo = {0: {SP: frozenset([0])}}, [0]
    while todo:
        i = todo.pop()
        _, mnemonic, operands, text = code[i]
        nexts = successors[i]
        if mnemonic == "jmp" and not TARGET.match(operands):
            values = value(states[i], operands) or frozenset()
            nexts = [t for v in values if isinstance(v, tuple) and v[0] == "table" for t in table(v[1])]
        out = step(states[i], mnemonic, operands, text)
        for n in nexts:
            merged = out if n not in states else {
                k: v | states[n][k] for k, v in out.items() if k in states[n]
            }
            if states.get(n) != merged:
                states[n] = merged
                todo.append(n)
    # Every store to a stack slot, by its offset from `rsp` at entry.
    stored, overwritten, lost = collections.defaultdict(set), set(), False
    for i, (_, mnemonic, operands, _) in enumerate(code):
        destination, _, source = operands.partition(",")
        state = states.get(i, {})
        if mnemonic in {"push", "call"}:
            offset, values = -8, None
        elif SLOT.match(destination) and mnemonic not in READ_ONLY and not mnemonic.startswith("j"):
            offset = slot_offset(destination)
            values = state.get(location(source)) if mnemonic == "mov" else None
        else:
            continue
        delta = stack_delta(state)
        if delta is None:
            lost = True
        elif values:
            stored[delta + offset] |= values
        else:
            overwritten.add(delta + offset)

    pointers = {}
    for i, (_, mnemonic, operands, _) in enumerate(code):
        if mnemonic in {"call", "jmp"} and not TARGET.match(operands):
            pointers[i] = value(states[i], operands) if i in states else None
            delta = stack_delta(states.get(i, {}))
            if pointers[i] is None and not lost and delta is not None and SLOT.match(operands):
                slot = delta + slot_offset(operands)
                if stored.get(slot) and slot not in overwritten:
                    pointers[i] = frozenset(stored[slot])
    return pointers


def stack_delta(state):
    """`rsp` less its value at entry, if every path agrees, else None."""
    deltas = state.get(SP)
    return next(iter(deltas)) if deltas and len(deltas) == 1 else None


def stack_change(mnemonic, operands):
    """What an instruction adds to `rsp` (a call returns it as it was), or
    None if that is not a known constant."""
    destination, _, source = operands.partition(",")
    if mnemonic == "push":
        return -8
    if mnemonic == "pop" and GPR.get(destination) != "rsp":
        return 8
    if mnemonic in {"add", "sub"} and GPR.get(destination) == "rsp" and source.startswith("0x"):
        immediate = int(source, 16)
        immediate -= 1 << 64 if immediate >> 63 else 0
        return immediate * (1 if mnemonic == "add" else -1)
    if mnemonic == "call" or "rsp" not in writes(mnemonic, operands):
        return 0
    return None


def slot_offset(operand):
    """The displacement of a stack slot `[rsp+d]` or `[rsp-d]`."""
    displacement = SLOT.match(operand)[1]
    return int(displacement, 16) if displacement else 0


def is_noop_xchg(mnemonic, operands):
    """`xchg r, r`: NOP padding (`xchg ax,ax`) or Valgrind's request marker."""
    parts = [p.strip() for p in operands.split(",")]
    return mnemonic == "xchg" and len(parts) == 2 and parts[0] == parts[1]


class Audit:
    def __init__(self, binary):
        self.functions = disassemble(binary)
        self.starts = sorted(self.functions)
        self.slots = got_slots(binary)
        self.sections = sections(binary)
        with open(binary, "rb") as f:
            self.image = f.read()
        # Tables are packed together: each ends at the next one's start.
        self.tables = sorted({t for f in self.functions.values() for t in table_sizes(f)})
        self.reviewed = collections.Counter()
        self.scoped = collections.Counter()

    def owner(self, address):
        return self.starts[bisect.bisect_right(self.starts, address) - 1]

    def word(self, address):
        """The signed 32-bit word at `address`, or None outside the file."""
        for start, offset, size in self.sections:
            if start <= address and address + 4 <= start + size:
                at = offset + address - start
                return int.from_bytes(self.image[at : at + 4], "little", signed=True)
        return None

    def table_targets(self, function, table, count):
        """Indices of `function`'s instructions that the jump table at
        `table`, of `count` entries if known, points to. Its entries are
        offsets from its start; without a count it ends at the next table,
        or at the first entry that does not land on one of the function's
        instructions."""
        index = {address: i for i, (address, *_) in enumerate(function.instructions)}
        after = bisect.bisect_right(self.tables, table)
        end = self.tables[after] if after < len(self.tables) else None
        targets, entry = [], table
        while (end is None or entry < end) and (offset := self.word(entry)) is not None \
                and table + offset in index:
            targets.append(index[table + offset])
            entry += 4
            if count is not None and len(targets) == count:
                break
        return targets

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
            if f.name in UNWIND_ONLY or f.name.startswith(PANIC_ONLY):
                continue
            if f.name.endswith("@plt"):
                follow(f, f.name.removesuffix("@plt"))
                continue
            # Every possible table target, from tables read to their ends,
            # can enter between a bounds check and its table read.
            entered = {
                f.instructions[t][0] for table in table_sizes(f)
                for t in self.table_targets(f, table, None)
            }
            sizes = table_sizes(f, entered)
            pointers = code_pointers(
                f, self.functions, self.slots,
                lambda table, f=f: self.table_targets(f, table, sizes.get(table)),
            )
            for i, (_, mnemonic, operands, text) in enumerate(f.instructions):
                reference = REFERENCE.search(text)
                address = int(reference[1], 16) if reference else None
                # Only exact function starts: other references are data.
                if address in self.functions:
                    queue(f, address)

                if not mnemonic.startswith(("j", "call")):
                    if mnemonic in REVIEWED:
                        self.reviewed[mnemonic] += 1
                    elif mnemonic in SCOPED and f.name.startswith(SCOPED[mnemonic][0]):
                        self.scoped[mnemonic] += 1
                    elif not (DOIT.match(mnemonic) or mnemonic in CONTROL or mnemonic in STRING
                              or is_noop_xchg(mnemonic, operands)):
                        violations.append((path(f.start), f"{mnemonic} {operands}".strip()))
                elif target := TARGET.match(operands):
                    # Conditional tail calls leave the function too.
                    follow(f, int(target[1], 16))
                    if straight_line and mnemonic not in {"call", "jmp"}:
                        violations.append((path(f.start), f"conditional branch {mnemonic}"))
                elif address in self.slots:
                    follow(f, self.slots[address])
                elif (values := pointers.get(i)) and all(not isinstance(v, tuple) for v in values):
                    for pointer in values:
                        follow(f, pointer)
                elif mnemonic == "jmp" and values and all(v[0] == "table" for v in values):
                    if straight_line:
                        violations.append((path(f.start), f"jump table {operands}"))
                else:
                    violations.append((path(f.start), f"unresolved indirect {mnemonic} {operands}"))
        return violations, len(parent)


def main(args):
    loops = "--loops" in args
    binary, *sources = [a for a in args if a != "--loops"]
    audit = Audit(binary)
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

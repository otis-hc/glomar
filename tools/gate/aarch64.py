"""AArch64: Arm's data-independent-timing list, objdump's A64 syntax, and the
dataflow that resolves indirect branches and jump tables."""

import collections
import platform
import re
from dataclasses import dataclass

# Arm, DIT register description, "The list of data-independent-time
# instructions" (Arm Architecture Registers, 2026-09): the Base and Advanced
# SIMD subset, SVE and SME left out. Timing is data independent only while
# PSTATE.DIT is set, which glomar does around every operation on secrets.
# https://developer.arm.com/documentation/ddi0601/2026-09/AArch64-Registers/DIT--Data-Independent-Timing
DIT = set(
    """
    cfinv add adds sub subs bfm sbfm ubfm extr and ands eor orr movk smax smin umax umin
    adc adcs sbc sbcs ccmn ccmp csel csinc csinv csneg abs cls clz cnt ctz rbit rev16 rev32 rev
    asrv crc32b crc32cb crc32ch crc32cw crc32cx crc32h crc32w crc32x lslv lsrv rorv
    madd msub smaddl smsubl smulh umaddl umsubl umulh setf16 setf8 bic bics eon orn rmif
    addv saddlv smaxv sminv uaddlv umaxv uminv dup ins smov umov ext trn1 trn2 uzp1 uzp2 zip1 zip2
    addp shl sli srshr sri srsra sshr ssra urshr ursra ushr usra cmeq cmge cmgt cmhi cmhs cmtst
    sqdmulh sqrdmulh sshl ushl sqrdmlah cmle cmlt neg rshrn rshrn2 shrn shrn2 sshll sshll2
    ushll ushll2 luti2 luti4 tbl tbx addhn addhn2 pmull pmull2 raddhn raddhn2 rsubhn rsubhn2
    sabal sabal2 sabdl sabdl2 saddl saddl2 saddw saddw2 smlal smlal2 smlsl smlsl2 smull smull2
    ssubl ssubl2 ssubw ssubw2 subhn subhn2 uabal uabal2 uabdl uabdl2 uaddl uaddl2 uaddw uaddw2
    umlal umlal2 umlsl umlsl2 umull umull2 usubl usubl2 usubw usubw2 bif bit bsl mla mls mul
    pmul saba sabd shadd shsub smaxp sminp uaba uabd uhadd uhsub umaxp uminp sdot smmla udot
    ummla usdot usmmla not sadalp saddlp shll shll2 uadalp uaddlp xtn xtn2 sudot
    aesd aese aesimc aesmc bcax eor3 sm3ss1 sha1c sha1m sha1p sha1su0 sha256h2 sha256h sha256su1
    rax1 sha512h2 sha512h sha512su1 sm3partw1 sm3partw2 sm4ekey sm3tt1a sm3tt1b sm3tt2a sm3tt2b
    xar sha1h sha1su1 sha256su0 sha512su0 sm4e fcsel
    ld1 ld2 ld3 ld4 st1 st2 st3 st4 ld1r ld2r ld3r ld4r ldap1 stl1
    ldapr ldaprb ldaprh ldapur ldapurb ldapurh ldapursb ldapursh ldapursw stlur stlurb stlurh
    ldiapp stilp ldaxp ldxp stlxp stxp ldaxr ldaxrb ldaxrh ldxr ldxrb ldxrh
    stlxr stlxrb stlxrh stxr stxrb stxrh ldnp stnp ldar ldarb ldarh ldlar ldlarb ldlarh
    stllr stllrb stllrh stlr stlrb stlrh ldr ldrb ldrh ldrsb ldrsh ldrsw str strb strh ldraa ldrab
    ldtr ldtrb ldtrh ldtrsb ldtrsh ldtrsw sttr sttrb sttrh ldur ldurb ldurh ldursb ldursh ldursw
    stur sturb sturh ldp ldpsw stp
    """.split()
) | {
    # Atomic memory operations: LDADD, LDCLR, LDEOR, LDSET and the min/max
    # forms, with every ordering and size suffix.
    f"ld{op}{order}{size}"
    for op in ["add", "clr", "eor", "set", "smax", "smin", "umax", "umin"]
    for order in ["", "a", "al", "l"]
    for size in ["", "b", "h"]
}
# The list's SVE and SVE2 encodings, which LLVM emits on SVE targets
# (`neoverse-v1`, `neoverse-v2`) when it vectorises loops.
SVE = set(
    """
    adr and eor orr bcax bic bsl1n bsl2n bsl eor3 nbsl xar asr asrd lsl lsr srshr urshr asrr lslr
    lsrr decb decd dech decw incb incd inch incw add sub subr sabd smax smin uabd umax umin mul
    smulh umulh ctermeq ctermne cmpeq cmpne cmpgt cmpge cmplt cmple cmphi cmphs cmplo cmpls
    movprfx mad mla mls msb sdot udot usdot cmla smlalb smlalt smlslb smlslt umlalb umlalt
    umlslb umlslt sqrdmlah addqv andqv andv eorqv eorv orqv orv saddv smaxqv smaxv sminqv sminv
    uaddv umaxqv umaxv uminqv uminv cls clz cnot cnt not abs neg sxtb sxth sxtw uxtb uxth uxtw
    ld1b ld1h ld1sb ld1sh ld1w ld1d ld1sw ld1rb ld1rd ld1rh ld1rsb ld1rsh ld1rsw ld1rw ldr
    ldnt1b ldnt1h ldnt1sb ldnt1sh ldnt1w ldnt1d ldnt1sw ld1q ld1rob ld1rod ld1roh ld1row
    ld1rqb ld1rqd ld1rqh ld1rqw ld2q ld3q ld4q ld2b ld2d ld2h ld2w ld3b ld3d ld3h ld3w
    ld4b ld4d ld4h ld4w st1b st1d st1h st1w st2q st3q st4q st2b st2d st2h st2w st3b st3d st3h
    st3w st4b st4d st4h st4w stnt1b stnt1d stnt1h stnt1w st1q str bdep bext bgrp eorbt eortb
    saddlbt smmla sshllb sshllt ssublbt ssubltb ummla ushllb ushllt usmmla sudot smullb smullt
    umullb umullt sqdmulh sqrdmulh ext dup trn1 trn2 uzp1 uzp2 zip1 zip2 dupq extq cpy revd
    rbit revb revh revw tbxq tbl tbx tblq uzpq1 uzpq2 zipq1 zipq2 insr rev sunpkhi sunpklo
    uunpkhi uunpklo psel addpl addspl addsvl addvl sel sclamp uclamp sli sri srsra ssra ursra
    usra cadd saba uaba sabalb sabalt uabalb uabalt adclb adclt sbclb sbclt aesd aese aesimc
    aesmc rax1 sm4e sm4ekey luti2 luti4 shadd shsub shsubr uhadd uhsub uhsubr sadalp uadalp
    addp smaxp sminp umaxp uminp pmul rshrnb rshrnt shrnb shrnt addhnb addhnt raddhnb raddhnt
    rsubhnb rsubhnt subhnb subhnt sabdlb sabdlt saddlb saddlt ssublb ssublt uabdlb uabdlt
    uaddlb uaddlt usublb usublt saddwb saddwt ssubwb ssubwt uaddwb uaddwt usubwb usubwt pmullb
    pmullt ands bics eors orn nor nand orrs orns nors nands ptest pmov pmlal pmull
    """.split()
)
SVE_SCALAR = {"incb", "incd", "inch", "incw", "decb", "decd", "dech", "decw", "addvl", "addpl",
              "addsvl", "addspl", "ctermeq", "ctermne"}
# objdump's preferred aliases, each of a listed instruction.
ALIASES = {
    "mov": "ORR, ADD (to or from SP), UMOV, INS, DUP (element) or ORR (vector)",
    "cmp": "SUBS", "cmn": "ADDS", "tst": "ANDS", "negs": "SUBS", "ngc": "SBC", "ngcs": "SBCS",
    "mvn": "ORN, or NOT (vector)", "lsl": "UBFM or LSLV", "lsr": "UBFM or LSRV",
    "asr": "SBFM or ASRV", "ror": "EXTR or RORV", "sxtb": "SBFM", "sxth": "SBFM", "sxtw": "SBFM",
    "uxtb": "UBFM", "uxth": "UBFM", "sbfx": "SBFM", "sbfiz": "SBFM", "ubfx": "UBFM",
    "ubfiz": "UBFM", "bfi": "BFM", "bfxil": "BFM", "bfc": "BFM", "mneg": "MSUB",
    "smnegl": "SMSUBL", "umnegl": "UMSUBL", "cset": "CSINC", "csetm": "CSINV", "cinc": "CSINC",
    "cinv": "CSINV", "cneg": "CSNEG", "sxtl": "SSHLL", "sxtl2": "SSHLL2", "uxtl": "USHLL",
    "uxtl2": "USHLL2", "rev64": "REV (64-bit), or REV64 (vector)",
}
# Not on the list, accepted after review. Each run prints what it relied on.
REVIEWED = {
    "movz": "immediate only, no data operand",
    "movn": "immediate only, no data operand",
    "movi": "immediate only, no data operand",
    "mvni": "immediate only, no data operand",
    "adr": "a PC-relative address, no data operand",
    "adrp": "a PC-relative page address, no data operand",
    "fmov": "copies bits between registers unchanged, as MOV, INS and UMOV (listed)",
    # SVE: the vector length and loop predicates, from no data operand or
    # from a loop's counters, public as Valgrind checks them in the
    # non-SVE builds of the same loop.
    "ptrue": "an all-true predicate, no data operand",
    "pfalse": "an all-false predicate, no data operand",
    "cntb": "reads the vector length, no data operand",
    "cnth": "reads the vector length, no data operand",
    "cntw": "reads the vector length, no data operand",
    "cntd": "reads the vector length, no data operand",
    "rdvl": "reads the vector length, no data operand",
    "dupm": "broadcasts an immediate bitmask, no data operand",
    "index": "a vector of a loop's public counter plus a step",
    "whilelo": "a loop's predicate from its public counter and bound",
    "whilelt": "a loop's predicate from its public counter and bound",
    "whilels": "a loop's predicate from its public counter and bound",
    "whilele": "a loop's predicate from its public counter and bound",
    "punpklo": "unpacks a loop's predicate, from its public counter",
    "punpkhi": "unpacks a loop's predicate, from its public counter",
    # Not on Arm's list; fixed latency in the Neoverse V1 and V2 Software
    # Optimization Guides, but Arm makes no promise (SECURITY.md).
    "lastb": "SVE extract of the last active element, LLVM's vectorised loop live-out; not on Arm's list",
    "lasta": "SVE extract of the element after the last active one, as LASTB; not on Arm's list",
    "splice": "SVE splice by a loop predicate, LLVM's first-order recurrences; not on Arm's list",
    "fneg": "LLVM's XOR with 0x8000 per 16-bit lane on FP16 targets: inverts the sign bit, as FPNeg does with FPCR.AH = 0 (Linux's default)",
    "udiv by VL": "an SVE loop's trip count, its public length over the vector length (proven by the dataflow)",
    "msr dit": "sets PSTATE.DIT, or restores the caller's value",
    "mrs dit": "reads PSTATE.DIT, to restore it",
    "mrs nzcv": "LLVM's spill of the flags in carry chains: copies NZCV, which the listed ADCS, SBCS and CSEL produce and consume, to a register",
    "msr nzcv": "LLVM's reload of the flags in carry chains: copies a register to NZCV, as the listed SETF8, SETF16 and RMIF write it",
}
# External calls accepted after review.
EXTERNAL = {
    "getauxval": "CPU feature detection and the signal frame size a wipe leaves room for: reads AT_HWCAP or AT_MINSIGSTKSZ, constant arguments",
}
# Atomics, through compiler-rt's outline helpers (`__aarch64_cas8_relax`)
# or inline with LSE. Their callers are scoped as x86's `cmpxchg` is.
ATOMIC_CALLERS = ("<glomar::aead::limits::", "glomar::aead::limits::")
ATOMIC_REASON = "an AEAD key's usage counters, charged from public lengths only"
CALLEES = {"__aarch64_": (ATOMIC_CALLERS, ATOMIC_REASON)}
SCOPED = {
    f"{op}{order}{size}": (("__aarch64_", *ATOMIC_CALLERS), ATOMIC_REASON)
    for op in ["cas", "swp"] for order in ["", "a", "al", "l"] for size in ["", "b", "h"]
}
# Not on the list, accepted after review only inside functions whose names
# start with one of the given prefixes.
CONTROL = {
    "ret", "nop", "hint", "bti", "paciasp", "autiasp", "pacibsp", "autibsp", "brk", "udf",
    "dmb", "dsb", "isb",
}
UNCONDITIONAL = {"b", "bl"}
DIRECT = {"b", "bl", "cbz", "cbnz", "tbz", "tbnz"}
INDIRECT = {"br", "blr", "braa", "brab", "blraa", "blrab", "braaz", "brabz", "blraaz", "blrabz"}
RELATIVE = "R_AARCH64_RELATIVE"
SYMBOLIC = {"R_AARCH64_GLOB_DAT", "R_AARCH64_JUMP_SLOT"}

COMMENT = re.compile(r"\s*//.*$")
# The last operand of a branch, `<sym>` names may contain ", ".
TARGET = re.compile(r"^(?:\w+, (?:#\w+, )?)?([0-9a-f]+) <(.+)>$")
ADDRESS = re.compile(r"^([0-9a-f]+)$")
# objdump's `<symbol+offset>` after an address operand; Rust names contain ", ".
ANNOTATION = re.compile(r"^(.*?\b[0-9a-f]+) <.*>$")
MEMORY = re.compile(r"^\[(\w+)(?:, ([^\]]+))?\](!?)$")
IMMEDIATE = re.compile(r"^#(-?(?:0x)?[0-9a-f]+)(?:, lsl #(\d+))?$")
GPR = {**{f"x{i}": f"x{i}" for i in range(31)}, **{f"w{i}": f"x{i}" for i in range(31)},
       "sp": "sp", "wsp": "sp"}
CALLER_SAVED = {f"x{i}" for i in range(19)} | {"x30"}
SP = "@sp"
VECTOR_LENGTH = {"cntb", "cnth", "cntw", "cntd", "rdvl"}
VL = frozenset([("vl",)])
# Set the flags; anything else between `cmp` and its branch keeps them.
FLAGS = {"cmp", "cmn", "tst", "ccmp", "ccmn", "adds", "subs", "ands", "bics", "negs", "ngcs",
         "adcs", "sbcs", "setf8", "setf16", "rmif", "cfinv", "fcmp", "fcmpe", "fccmp"}
# Write no general-purpose register (stores: only a writeback base).
NO_WRITE = FLAGS - {"adds", "subs", "ands", "bics", "negs", "ngcs", "adcs", "sbcs"} | CONTROL \
    | {"prfm", "prfum", "clrex", "yield"}
PAIRS = {"ldp", "ldnp", "ldpsw", "ldxp", "ldaxp", "ldiapp"}
# Table entries: (width, signed) of the load that reads one.
ENTRY = {"ldrb": (1, False), "ldrh": (2, False), "ldrsw": (4, True), "ldr": (4, False)}


def objdump():
    native = platform.machine() in {"aarch64", "arm64"}
    return ["objdump" if native else "aarch64-linux-gnu-objdump"]


def split(text):
    """(mnemonic, operands) of one disassembled instruction, or None."""
    tokens = COMMENT.sub("", text).split(None, 1)
    if not tokens:
        return None
    mnemonic, operands = tokens[0], tokens[1].strip() if len(tokens) == 2 else ""
    # Reviewed per system register: `msr dit`, `mrs nzcv`.
    if mnemonic in {"mrs", "msr"}:
        ops = parts(operands)
        mnemonic += " " + (ops[1] if mnemonic == "mrs" else ops[0])
    return mnemonic, operands


def parts(operands):
    """Operands split at top-level commas, without objdump's annotation."""
    operands = ANNOTATION.sub(r"\1", operands)
    out, depth, current = [], 0, ""
    for char in operands:
        if char in "[{":
            depth += 1
        elif char in "]}":
            depth -= 1
        if char == "," and depth == 0:
            out.append(current.strip())
            current = ""
        else:
            current += char
    if current.strip():
        out.append(current.strip())
    return out


def is_store(mnemonic):
    return mnemonic.startswith("st") and mnemonic not in {"stxr", "stxrb", "stxrh", "stlxr",
                                                           "stlxrb", "stlxrh", "stxp", "stlxp"}


def allowed(mnemonic, operands):
    if mnemonic in CONTROL:
        return True
    if mnemonic not in DIT and mnemonic not in ALIASES and not (mnemonic in SVE and sve(mnemonic, operands)):
        return False
    # LDR (literal) is not on the list; its address is the only operand.
    return not (mnemonic.startswith("ld") and "[" not in operands)


def sve(mnemonic, operands):
    """Whether an instruction is an SVE one: on vectors or predicates, or
    one of the scalar forms that only SVE has."""
    return mnemonic in SVE_SCALAR or bool(re.search(r"\b[zp]\d+\b", operands))


def immediate(text):
    if m := IMMEDIATE.match(text or ""):
        return int(m[1], 0) << int(m[2] or 0)
    return None


def writes(mnemonic, ops):
    """General-purpose registers, by x name, an instruction writes."""
    registers = [GPR.get(p) for p in ops]
    written = set()
    if mnemonic == "bl" or mnemonic in INDIRECT and mnemonic.startswith("bl"):
        written |= CALLER_SAVED
    elif mnemonic in NO_WRITE | DIRECT | INDIRECT or mnemonic.startswith("msr") or is_store(mnemonic):
        pass
    elif mnemonic in PAIRS:
        written |= set(registers[:2])
    elif mnemonic.startswith(("swp", "ldadd", "ldclr", "ldeor", "ldset", "ldsm", "ldum")):
        written |= set(registers[1:2])  # the old value
    elif registers:
        written.add(registers[0])
    if (mem := memory(ops)) and mem.writeback:
        written.add(mem.base)
    written.discard(None)
    return written


@dataclass
class Memory:
    base: str | None
    offset: int | None  # None for a register index
    index: str | None
    writeback: bool
    post: int | None  # a post-index's increment


def memory(ops):
    """The memory operand `[b{, #n | , i{, ext}}]{!}{, #n}`, or None."""
    for i, p in enumerate(ops):
        if m := MEMORY.match(p):
            rest = parts(m[2]) if m[2] else []
            post = immediate(ops[i + 1]) if i + 1 < len(ops) else None
            return Memory(
                GPR.get(m[1]), immediate(rest[0]) if rest else 0, GPR.get(rest[0]) if rest else None,
                bool(m[3]) or post is not None, post,
            )
    return None


@dataclass
class Table:
    count: int | None
    base: int | None  # the code address entries are added to
    width: int
    signed: bool
    shift: int


def tables(function, entered=frozenset()):
    """Jump table address -> Table, read by every `ldr{b,h,sw} e, [t, i...]`
    whose `t` holds the table (`adrp` + `add`), then `add r, base, e{, lsl
    #s}` with `base` from `adr`. The entry count is proven, as on x86, by a
    `cmp i, #N` then `b.hi` (N + 1) or `b.cs` (N) on that register, with only
    flag-preserving instructions that leave it between, or by `and i, i,
    #2^k - 1`; it is dropped at every point another path can enter. Without
    one it is None, and the table is read to its end, which can only add
    targets. A table read or added two ways, or whose `add` is not found, has
    base None: its targets are unknown."""
    code = function.instructions
    targets = set(entered) | {
        int(t[1], 16) for _, m, ops, _ in code
        if (m in DIRECT or m.startswith("b.")) and (t := TARGET.match(ops))
    }
    reads, adds = collections.defaultdict(set), collections.defaultdict(set)
    bounds, pages, data, labels, entries, pending = {}, {}, {}, {}, {}, None
    for address, mnemonic, operands, _ in code:
        if address in targets:
            bounds, pending = {}, None
        ops = parts(operands)
        regs = [GPR.get(p) for p in ops]
        if pending and mnemonic in {"b.hi", "b.cs", "b.hs"}:
            register, limit = pending
            bounds[register] = limit + (mnemonic == "b.hi")
        written = writes(mnemonic, ops)
        if mnemonic in FLAGS or (pending and pending[0] in written):
            pending = None
        mem = memory(ops)
        entry = None
        if mnemonic in ENTRY and mem and mem.index and mem.base in data and regs[0]:
            width, signed = ENTRY[mnemonic]
            if not ops[0].startswith("w"):
                width = 8 if mnemonic == "ldr" else width
            entry = data[mem.base]
            reads[entry].add((width, signed, bounds.get(mem.index)))
        if mnemonic == "add" and len(ops) >= 3:
            shift = ops[3] if len(ops) == 4 else "lsl #0"
            for label, other in ((regs[1], regs[2]), (regs[2], regs[1])):
                if label in labels and other in entries:
                    adds[entries[other]].add(
                        (labels[label], int(shift[5:])) if shift.startswith("lsl #") else None
                    )
        value = None
        if mnemonic in {"adrp", "adr"} and (m := ADDRESS.match(ops[1])):
            value = int(m[1], 16)
        elif mnemonic == "add" and len(ops) == 3 and regs[1] in pages and (imm := immediate(ops[2])) is not None:
            value = pages[regs[1]] + imm
        copied = bounds.get(regs[1]) if mnemonic == "mov" and len(regs) == 2 else None
        for state in (bounds, pages, data, labels, entries):
            for r in written:
                state.pop(r, None)
        if entry is not None:
            entries[regs[0]] = entry
        if value is not None:
            {"adrp": pages, "adr": labels, "add": data}[mnemonic][regs[0]] = value
        if mnemonic == "cmp" and regs[0] and (imm := immediate(ops[1])) is not None:
            pending = (regs[0], imm)
        elif mnemonic == "and" and len(ops) == 3 and regs[0] and regs[0] == regs[1] \
                and (imm := immediate(ops[2])) is not None and imm & (imm + 1) == 0:
            bounds[regs[0]] = imm + 1
        elif copied is not None:
            bounds[regs[0]] = copied
        if mnemonic in {"bl", "b", "ret", "brk", "udf"} | INDIRECT:
            bounds, pending = {}, None
    found = {}
    for table, read in reads.items():
        shapes, counts = {(w, sg) for w, sg, _ in read}, [c for *_, c in read]
        (width, signed), *rest = sorted(shapes)
        count = None if None in counts else max(counts)
        added = adds.get(table, set())
        base, shift = next(iter(added)) if len(added) == 1 and None not in added and not rest else (None, 0)
        found[table] = Table(count, base, width, signed, shift)
    return found


def table_targets(audit, function, table, info):
    """Indices of `function`'s instructions that the jump table at `table`
    points to: `base + (entry << shift)` for each entry, up to its proven
    count, else to the next table or the first entry that does not land on
    one of the function's instructions."""
    if info is None or info.base is None:
        return []
    index = {address: i for i, (address, *_) in enumerate(function.instructions)}
    end = audit.table_end(table)
    targets, entry = [], table
    while (end is None or entry < end) and (value := audit.read(entry, info.width, info.signed)) is not None \
            and (target := info.base + (value << info.shift)) in index:
        targets.append(index[target])
        entry += info.width
        if info.count is not None and len(targets) == info.count:
            break
    return targets


def references(audit, function):
    """Function addresses the code materialises: `adr`, `adrp` + `add`, and
    GOT loads `adrp` + `ldr`. A linear scan, so a page reaches its `add`
    across any branch, as LLVM may hoist the `adrp`."""
    found, pages = set(), {}
    for _, mnemonic, operands, _ in function.instructions:
        ops = parts(operands)
        regs = [GPR.get(p) for p in ops]
        if mnemonic == "adr" and (m := ADDRESS.match(ops[1])):
            found.add(int(m[1], 16))
        elif mnemonic == "add" and len(ops) == 3 and regs[1] in pages and (imm := immediate(ops[2])) is not None:
            found.add(pages[regs[1]] + imm)
        elif mnemonic.startswith("ld") and (mem := memory(ops)) and mem.base in pages and mem.offset is not None:
            slot = audit.slots.get(pages[mem.base] + mem.offset)
            if isinstance(slot, int):
                found.add(slot)
        for r in writes(mnemonic, ops):
            pages.pop(r, None)
        # A page is a pointer only with its `add :lo12:`, even of 0.
        if mnemonic == "adrp" and (m := ADDRESS.match(ops[1])):
            pages[regs[0]] = int(m[1], 16)
    return found


def outlined_writes(audit, operands):
    """The registers a `bl` writes when its target is one of LLVM's
    machine-outlined fragments (`OUTLINED_FUNCTION_*`, opt-level z): x30 and
    whatever the fragment writes, if it runs straight to its `ret` without
    touching `sp`. None for any other call."""
    target = TARGET.match(operands)
    callee = target and target[2].startswith("OUTLINED_FUNCTION_") \
        and audit.functions.get(int(target[1], 16))
    if not callee or not callee.instructions or callee.instructions[-1][1] != "ret":
        return None
    written = {"x30"}
    for _, mnemonic, ops, _ in callee.instructions[:-1]:
        if mnemonic in DIRECT | INDIRECT | {"ret"} or mnemonic.startswith("b."):
            return None
        written |= writes(mnemonic, parts(ops))
    return None if "sp" in written else written


def code_pointers(function, audit, table):
    """For each indirect branch in `function`, by index, the values that
    every path to it can leave in its register, or None if some path leaves
    an unknown one. Values are code pointers (a function's address, or an
    external name) and jump tables (`("table", address)`).

    A forward dataflow, as on x86: registers and stack slots hold sets of
    values, merged by union and copied by `mov` and `csel`; any other write
    makes them unknown. Values come from `adr`, `adrp` + `add`, GOT and
    relocated-data loads `[r, #n]`, and jump tables (`table`). Each `udiv`
    gets the values of its divisor, where `VL` marks a multiple of the SVE
    vector length. Calls clobber x0-x18 and x30; they and stores to other
    memory clobber the stack slots an escaped stack address could reach;
    changes to `sp` that are not a known constant clobber all of them. A
    call to an outlined fragment clobbers only the registers it writes
    (`outlined_writes`), but every stack slot.
    Slots are told apart by their offset from `sp` at entry (`SP`), which
    LLVM's inline stack probe moves by its size."""
    code = function.instructions
    index = {address: i for i, (address, *_) in enumerate(code)}
    successors = []
    for i, (_, mnemonic, operands, _) in enumerate(code):
        nexts = []
        if (mnemonic in DIRECT and mnemonic != "bl" or mnemonic.startswith("b.")) \
                and (target := TARGET.match(operands)) and int(target[1], 16) in index:
            nexts.append(index[int(target[1], 16)])
        if mnemonic not in {"b", "br", "ret", "brk", "udf", "braa", "brab", "braaz", "brabz"}:
            nexts += [i + 1] if i + 1 < len(code) else []
        successors.append(nexts)

    def delta(state):
        deltas = state.get(SP)
        return next(iter(deltas)) if deltas and len(deltas) == 1 else None

    def only(values, kind):
        if values and len(values) == 1:
            (v,) = values
            if isinstance(v, tuple) and v[0] == kind:
                return v
        return None

    def transfer(state, mnemonic, operands, escape):
        ops = parts(operands)
        regs = [GPR.get(p) for p in ops]
        sp = delta(state)
        fragment = outlined_writes(audit, operands) if mnemonic == "bl" else None
        out = {k: v for k, v in state.items() if k not in (fragment or writes(mnemonic, ops))}
        mem = memory(ops)
        result = None
        if fragment is not None:
            out = {k: v for k, v in out.items() if not isinstance(k, int)}
        elif mnemonic in {"bl"} or mnemonic in INDIRECT and mnemonic.startswith("bl"):
            out = {k: v for k, v in out.items()
                   if not isinstance(k, int) or escape is not None and k + 8 <= escape}
        elif mnemonic == "sub" and len(regs) >= 3 and regs[1] == "sp" and regs[0] != "sp" and sp is not None \
                and (imm := immediate(", ".join(ops[2:]))) is not None:
            result = frozenset([("sp", sp - imm)])
        elif mnemonic in VECTOR_LENGTH and regs and regs[0]:
            result = VL
        elif mnemonic in {"lsl", "lsr", "mov"} and len(regs) >= 2 and regs[1] and state.get(regs[1]) == VL:
            result = VL
        elif mnemonic.startswith(("inc", "dec")) and len(mnemonic) == 4 and regs and state.get(regs[0]) == VL:
            result = VL
        elif mnemonic == "adrp" and (m := ADDRESS.match(ops[1])):
            result = frozenset([("page", int(m[1], 16))])
        elif mnemonic == "adr" and (m := ADDRESS.match(ops[1])):
            address = int(m[1], 16)
            result = frozenset([address if address in audit.functions else ("label", address)])
        elif mnemonic == "add" and len(ops) == 3 and (imm := immediate(ops[2])) is not None \
                and (base := only(state.get(regs[1]), "page") or only(state.get(regs[1]), "data")):
            address = base[1] + imm
            result = frozenset([address if address in audit.functions else ("data", address)])
        elif mnemonic == "add" and len(ops) >= 3 and regs[1] and regs[2]:
            for label, entry in ((regs[1], regs[2]), (regs[2], regs[1])):
                if only(state.get(label), "label") and (e := only(state.get(entry), "entry")):
                    result = frozenset([("table", e[1])])
        elif mnemonic in {"mov", "csel"} and len(regs) >= 2 and all(regs[1:3]) \
                and all(r in state for r in regs[1:3]):
            result = frozenset().union(*(state[r] for r in regs[1:3]))
        elif mnemonic in ENTRY and mem and mem.index and (table := only(state.get(mem.base), "data")):
            result = frozenset([("entry", table[1])])
        elif mnemonic == "ldr" and mem and mem.offset is not None and not mem.writeback \
                and ops[0].startswith("x"):
            if mem.base == "sp" and sp is not None:
                result = state.get(sp + mem.offset)
            elif (base := only(state.get(mem.base), "page") or only(state.get(mem.base), "data")) \
                    and base[1] + mem.offset in audit.slots:
                result = frozenset([audit.slots[base[1] + mem.offset]])
        if result is not None and regs and regs[0]:
            out[regs[0]] = result
        # Stack slots.
        if is_store(mnemonic) and mem:
            if mem.base == "sp" and sp is not None and mem.offset is not None:
                at = sp if mem.post is not None else sp + mem.offset
                width = 8 if ops[0].startswith(("x", "d")) else 4 if ops[0].startswith(("w", "s")) else 16
                stored = [p for p in ops if not p.startswith(("[", "#"))]
                end = at + len(stored) * width
                out = {k: v for k, v in out.items() if not isinstance(k, int) or k + 8 <= at or k >= end}
                for k, p in enumerate(stored):
                    if width == 8 and GPR.get(p) in state:
                        out[at + k * width] = state[GPR.get(p)]
            elif mem.base in {"sp", "x29"} or (mem.offset or 0) < 0 or "sxtw" in operands:
                # Anywhere in the frame, or below an escaped address.
                out = {k: v for k, v in out.items() if not isinstance(k, int)}
            else:
                out = {k: v for k, v in out.items()
                       if not isinstance(k, int) or escape is not None and k + 8 <= escape}
        # `sp` itself.
        change = None
        if mem and mem.base == "sp" and mem.writeback:
            change = mem.post if mem.post is not None else mem.offset
        elif "sp" in writes(mnemonic, ops) and regs and regs[0] == "sp":
            imm = immediate(", ".join(ops[2:])) if len(ops) >= 3 and regs[1] == "sp" else None
            change = imm if mnemonic == "add" else -imm if mnemonic == "sub" and imm is not None else None
            target = only(state.get(regs[1]), "sp") if mnemonic == "mov" and len(regs) == 2 else None
            if target is not None:
                out.pop(SP, None)
                out[SP] = frozenset([target[1]])
                return out
            if change is None:
                out = {k: v for k, v in out.items() if not isinstance(k, int)}
        else:
            change = 0
        out.pop(SP, None)
        if sp is not None and change is not None:
            out[SP] = frozenset([sp + change])
        return out

    def solve(escape):
        """The dataflow's fixpoint; calls clobber slots from `escape` up,
        all of them for None."""
        states, todo = {0: {SP: frozenset([0])}}, [0]
        while todo:
            i = todo.pop()
            _, mnemonic, operands, _ = code[i]
            nexts = successors[i]
            if mnemonic == "br":
                values = states[i].get(GPR.get(operands)) or frozenset()
                nexts = [t for v in values if isinstance(v, tuple) and v[0] == "table" for t in table(v[1])]
            if i in probes and (sp := delta(states[i])) is not None:
                # The loop leaves `sp` at its target, and writes nothing.
                register, size = probes[i]
                out = {k: v for k, v in states[i].items() if k != SP}
                out[register] = frozenset([("sp", sp - size)])
                out[SP] = frozenset([sp - size])
                nexts = [i + 5] if i + 5 < len(code) else []
            else:
                out = transfer(states[i], mnemonic, operands, escape)
            for n in nexts:
                merged = out if n not in states else {
                    k: v | states[n][k] for k, v in out.items() if k in states[n]
                }
                if states.get(n) != merged:
                    states[n] = merged
                    todo.append(n)
        return states

    # LLVM's inline stack probe: `sub t, sp, #n`, then a loop of `sub sp, sp,
    # #4096`, a touch of `[sp]`, `cmp sp, t` and `b.ne` to the loop.
    probes = {}
    for i in range(len(code) - 4):
        ops = [parts(code[i + k][2]) for k in range(5)]
        names = [code[i + k][1] for k in range(5)]
        if names[0] == "sub" and len(ops[0]) >= 3 and ops[0][1] == "sp" and GPR.get(ops[0][0]) \
                and (size := immediate(", ".join(ops[0][2:]))) is not None \
                and names[1:] == ["sub", names[2], "cmp", "b.ne"] and names[2] in {"ldr", "str"} \
                and ops[1][:2] == ["sp", "sp"] and ops[2] == ["xzr", "[sp]"] \
                and ops[3] == ["sp", ops[0][0]] and (t := TARGET.match(code[i + 4][2])) \
                and int(t[1], 16) == code[i + 1][0]:
            probes[i] = (GPR[ops[0][0]], size)

    # A callee, or a store through a register other than `sp`, writes this
    # frame only through a stack address that escaped: `add r, sp, #n`,
    # objects growing up from there. Slots below the lowest such offset
    # survive them; an address off `x29`, or off `sp` at an unknown offset,
    # lets them clobber every slot.
    # A `sub r, sp, #n` (a probe's target) escapes wherever `r` is read
    # with that value, except by `cmp sp, r` and `mov sp, r`. Unreached
    # code is dead: a branch the dataflow can't follow fails the audit.
    states = solve(None)
    escape = float("inf")
    inside = {j for i in probes for j in range(i, i + 5)}
    for i, (_, mnemonic, operands, _) in enumerate(code):
        if i not in states or i in inside:
            continue
        ops = parts(operands)
        regs = [GPR.get(p) for p in ops]
        offsets = []
        if mnemonic in {"add", "mov"} and len(regs) >= 2 and regs[0] != "sp" and regs[1] in {"sp", "x29"}:
            sp = delta(states[i])
            imm = immediate(", ".join(ops[2:])) if len(ops) >= 3 else 0
            offsets.append(None if regs[1] == "x29" or sp is None or imm is None else sp + imm)
        if not (mnemonic in {"cmp", "mov"} and regs[:1] == ["sp"]):
            first = [] if regs and regs[0] in writes(mnemonic, ops) and not is_store(mnemonic) else regs[:1]
            mem = memory(ops)
            read = first + regs[1:] + ([mem.base, mem.index] if mem else [])
            offsets += [v[1] for r in read if (v := only(states[i].get(r), "sp"))]
        for offset in offsets:
            escape = float("-inf") if offset is None else min(offset, escape)
    states = solve(escape)

    pointers = {}
    for i, (_, mnemonic, operands, _) in enumerate(code):
        if mnemonic in INDIRECT or mnemonic == "udiv":
            register = GPR.get(parts(operands)[0 if mnemonic != "udiv" else 2]) if operands else None
            pointers[i] = states[i].get(register) if i in states else None
    return pointers


def events(audit, f):
    """What the audit checks in `f`, instruction by instruction."""
    entered = {
        f.instructions[t][0] for table, info in tables(f).items()
        for t in table_targets(audit, f, table, info and Table(None, info.base, info.width, info.signed, info.shift))
    }
    sizes = tables(f, entered)
    pointers = code_pointers(f, audit, lambda table: table_targets(audit, f, table, sizes.get(table)))

    def whole(table):
        """Whether every proven entry lands in `f`: one outside would end
        `table_targets` early."""
        targets, info = table_targets(audit, f, table, sizes.get(table)), sizes.get(table)
        return bool(targets) and info.count in (None, len(targets))

    for address in sorted(references(audit, f)):
        yield "reference", address
    for i, (_, mnemonic, operands, _) in enumerate(f.instructions):
        if mnemonic in DIRECT or mnemonic.startswith("b."):
            target = TARGET.match(operands)
            if target:
                yield "jump", int(target[1], 16), mnemonic
            else:
                yield "unresolved", mnemonic, operands
        elif mnemonic in INDIRECT:
            values = pointers.get(i)
            if values and all(not isinstance(v, tuple) for v in values):
                yield "pointers", values
            elif mnemonic == "br" and values and all(v[0] == "table" and whole(v[1]) for v in values):
                yield "table", operands
            else:
                yield "unresolved", mnemonic, operands
        elif mnemonic == "udiv" and pointers.get(i) == VL:
            yield "instruction", "udiv by VL", operands
        else:
            yield "instruction", mnemonic, operands

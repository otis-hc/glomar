"""x86-64: Intel's DOIT table, objdump's Intel syntax, and the dataflow that
resolves indirect calls and PIC jump tables."""

import collections
import re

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
      | movaps|movups|movss|xorps | v?mov(d|q|dqa|dqu)
      | v?pack(ss|us)(wb|dw) | v?(pand|pandn|por|pxor|pmovmskb|palignr|ptest)
      | v?p(add|sub)[bwdq] | v?paddusb | v?pshuf(b|d|hw|lw) | v?punpck[hl](bw|wd|dq|qdq)
      | v?ps(ll|rl|ra)[wdq] | v?ps(ll|rl)dq | v?pcmp(eq|gt)[bwdq]
      | v?pmul(udq|dq|ld|lw|hw|huw) | v?pmaddwd | v?phadd[wd] | v?phsub[wd] | v?pblend(w|d|vb) | v?pinsr[bwdq] | v?pextr[bwdq]
      | vperm(q|d|2i128) | vinserti128 | vextracti128 | vbroadcasti128
      | vpbroadcast[bwdq] | vzeroupper
      | v?aes(enc|enclast|dec|declast|imc|keygenassist) | v?pclmulqdq
      | v?pclmul[lh]q[lh]qdq | v?pm(ax|in)u[bd] | v?psadbw
      | sha1(rnds4|nexte|msg1|msg2) | sha256(rnds2|msg1|msg2) | v?pshuflw | v?punpckhqdq
      | vp(xor|and|andn|or)[dq] | vpternlog[dq] | vpro[lr]v?[dq] | vmovdq[au](8|16|32|64)
      | vbroadcasti(32x4|64x2|64x4) | vextracti(32x4|64x4) | vinserti(32x4|32x8|64x2|64x4)
      | vshufi(32x4|64x2)
      | k(add|and|andn|mov|not|or|ortest|shiftl|shiftr|test|xnor|xor)[bwdq] | kunpck(bw|wd|dq)
      | vpcmp(eq|lt|le|neq|nlt|nle)(u?[bwq]|ud) | vpm(ax|in)u[wq] | vpmullq | valignq
      | vperm(i2|t2)[wdq] | vpermw | vpblendm[bwdq] | vpsh[lr]dv?[wdq] | vpmadd52[lh]uq | vgf2p8affineqb | v?gf2p8affineinvqb
      | v?gf2p8mulb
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
    "orpd": "bitwise OR in the double domain, as POR (Table 1)",
    "andnps": "bitwise AND-NOT in the float domain, as PANDN (Table 1)",
    "cwde": "sign-extends AX into EAX, as MOVSX (Table 1)",
    # Only QWORD gets here: the other widths are in Table 1 (STRING).
    "rep movs": "REP_MOVSQ: REP_MOVSD (Table 1) by qwords, as MOVSQ is MOVSD (both Table 1); "
                "REP_ latency varies with the count alone (Table 1, note 1). LLVM's inline "
                "memcpy of 65-128 aligned bytes at opt-level s",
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
    "insertps": "dword insert and zeroing by immediate in the float domain, as PINSRD (Table 1)",
    "vinsertps": "VEX form of INSERTPS, as VPINSRD (Table 1)",
    "vpermi2pd": "two-table qword permute in the double domain, as VPERMI2Q (Table 1)",
    "vpermt2pd": "two-table qword permute in the double domain, as VPERMT2Q (Table 1)",
    "movlps": "64-bit move in the float domain, as MOVQ (Table 1)",
    "vmovlps": "VEX form of MOVLPS, a 64-bit move as MOVQ (Table 1)",
    "vmovlpd": "VEX form of MOVLPD, a 64-bit move as MOVQ (Table 1)",
    "vmovss": "VEX form of MOVSS (Table 1)",
    "movsd": "SSE2 scalar double move (F2 0F 10/11), as VMOVSD (Table 1); Table 1's MOVSD is the string move (A5)",
    "cpuid": "CPU feature detection; its inputs are constant leaf numbers",
    "xgetbv": "reads XCR0 for feature detection; no secret operands",
    # AVX-512 targets (x86-64-v4, sapphirerapids, znver5).
    "vmovw": "AVX512-FP16's 16-bit move between XMM and a GPR or memory, as VPINSRW, VPEXTRW and MOVD (Table 1)",
    "vmovsh": "AVX512-FP16's scalar 16-bit move or merge, no arithmetic, as VMOVSS and VMOVSD (Table 1)",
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
        ("cpu_dispatch::", "<cpu_dispatch::", "glomar::platform::valgrind::"),
        "saves rbx, which LLVM reserves, around CPUID; `xchg rbx, rbx` marks a Valgrind client request",
    ),
    "cmpxchg": (
        ("<glomar::aead::limits::", "glomar::aead::limits::"),
        "an AEAD key's usage counters, charged from public lengths only",
    ),
    "vzeroall": (
        ("glomar::platform::asm::",),
        "zeroes ZMM0-15 after a scrub; it has no data operands",
    ),
    "vblendvpd": (
        ("cpu_dispatch::detect::",),
        "LLVM's vectorised feature-set fold, once per process over CPUID bits",
    ),
    "vorpd": (
        ("cpu_dispatch::detect::",),
        "LLVM's vectorised feature-set fold, once per process over CPUID bits",
    ),
}
CONTROL = {"jmp", "call", "ret", "push", "pop", "leave", "nop", "endbr64", "int3", "ud2"}
# String instructions by operand width, as Table 1 lists them (MOVSB,
# REP_STOSD, ...): no REP_MOVSQ (REVIEWED), REP_STOSQ or bare STOS. `split`
# keeps `rep` in their mnemonic.
STRING = {
    "movs": {"BYTE", "WORD", "DWORD", "QWORD"},
    "rep movs": {"BYTE", "WORD", "DWORD"},
    "rep stos": {"BYTE", "WORD", "DWORD"},
}
REP = {"rep", "repz", "repe", "repnz", "repne"}
# Older binutils (2.42) also print the encoding as a pseudo-prefix.
PREFIXES = {*REP, "lock", "bnd", "notrack", "data16", "cs", "ds",
            "{evex}", "{vex}", "{vex3}"}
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


def writes(mnemonic, operands):
    """The general-purpose registers, by full name, an instruction writes."""
    mnemonic = mnemonic.removeprefix("rep ")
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
        mnemonic = mnemonic.removeprefix("rep ")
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




RELATIVE = "R_X86_64_RELATIVE"
SYMBOLIC = {"R_X86_64_GLOB_DAT", "R_X86_64_JUMP_SLOT"}
UNCONDITIONAL = {"call", "jmp"}
EXTERNAL = {
    "getauxval": "the signal frame size a wipe leaves room for: reads AT_MINSIGSTKSZ, a constant argument",
}
CALLEES = {}


def objdump():
    return ["objdump", "-M", "intel"]


def split(text):
    """(mnemonic, operands) of one disassembled instruction, or None."""
    tokens, rep = text.split(None, 1), False
    while len(tokens) == 2 and tokens[0] in PREFIXES:
        rep |= tokens[0] in REP
        tokens = tokens[1].split(None, 1)
    if not tokens:
        return None
    mnemonic = tokens[0]
    if rep and mnemonic in {"movs", "stos", "lods", "cmps", "scas", "ins", "outs"}:
        mnemonic = "rep " + mnemonic
    # Only objdump's trailing comment goes: Rust names contain `#`
    # (`{closure#0}`), and cutting there unresolves the call.
    return mnemonic, COMMENT.sub("", tokens[1]).strip() if len(tokens) == 2 else ""


def allowed(mnemonic, operands):
    return bool(DOIT.match(mnemonic)) or mnemonic in CONTROL \
        or operands.split(" ", 1)[0] in STRING.get(mnemonic, ()) \
        or is_noop_xchg(mnemonic, operands)


tables = table_sizes


def table_targets(audit, function, table, count):
    """Indices of `function`'s instructions that the jump table at
    `table`, of `count` entries if known, points to. Its entries are
    offsets from its start; without a count it ends at the next table,
    or at the first entry that does not land on one of the function's
    instructions."""
    index = {address: i for i, (address, *_) in enumerate(function.instructions)}
    end = audit.table_end(table)
    targets, entry = [], table
    while (end is None or entry < end) and (offset := audit.read(entry, 4, True)) is not None \
            and table + offset in index:
        targets.append(index[table + offset])
        entry += 4
        if count is not None and len(targets) == count:
            break
    return targets


def whole(targets, count):
    """Whether a jump table's `targets` are all of its `count` entries: a
    proven entry that lands outside the function would end them early."""
    return bool(targets) and count in (None, len(targets))


def events(audit, f):
    """What the audit checks in `f`, instruction by instruction."""
    # Every possible table target, from tables read to their ends, can
    # enter between a bounds check and its table read.
    entered = {
        f.instructions[t][0] for table in table_sizes(f)
        for t in table_targets(audit, f, table, None)
    }
    sizes = table_sizes(f, entered)
    pointers = code_pointers(
        f, audit.functions, audit.slots,
        lambda table: table_targets(audit, f, table, sizes.get(table)),
    )
    for i, (_, mnemonic, operands, text) in enumerate(f.instructions):
        if reference := REFERENCE.search(text):
            yield "reference", int(reference[1], 16)
        address = int(reference[1], 16) if reference else None
        if not mnemonic.startswith(("j", "call")):
            yield "instruction", mnemonic, operands
        elif target := TARGET.match(operands):
            yield "jump", int(target[1], 16), mnemonic
        elif address in audit.slots:
            yield "pointers", [audit.slots[address]]
        elif (values := pointers.get(i)) and all(not isinstance(v, tuple) for v in values):
            yield "pointers", values
        elif mnemonic == "jmp" and values and all(
                v[0] == "table" and whole(table_targets(audit, f, v[1], sizes.get(v[1])), sizes.get(v[1]))
                for v in values):
            yield "table", operands
        else:
            yield "unresolved", mnemonic, operands

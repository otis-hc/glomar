"""Composite ML-DSA vectors for glomar-ssh, as `<name> <field> <hex>` lines.

From RFC 10073 Appendix E (word-wrapped JSON): the message `m`, and for
each composite SSH uses, its public key `pk` and signature `s` over `m`
with an empty context. From draft-ietf-sshm-composite-sigs' example keys:
each key's `seed` and its SSH `public` and agent `private` blobs.

Usage: composite-vectors.py <rfc10073.txt> <draft.txt> <out>
"""

import base64
import json
import re
import sys

PAGE_LINE = re.compile(r"^(RFC 10073 |Ounsworth, et al\.  |Internet-Draft  |Miller  )")
RFC_IDS = ["id-MLDSA44-Ed25519-SHA512", "id-MLDSA87-ECDSA-P384-SHA512"]
SSH_NAMES = ["ssh-mldsa44-ed25519", "ssh-mldsa87-p384"]


def body(path):
    with open(path, encoding="utf-8-sig") as f:
        lines = f.read().replace("\f", "\n").splitlines()
    return [line for line in lines if not PAGE_LINE.match(line)]


def rfc_vectors(lines):
    start = lines.index("Appendix E.  Test Vectors")
    first = next(i for i in range(start, len(lines)) if lines[i].strip() == "{")
    depth, text = 0, []
    for line in lines[first:]:
        text.append(line.strip())
        depth += line.count("{") - line.count("}")
        if depth == 0:
            break
    doc = json.loads("".join(text))
    out = [("rfc10073", "m", base64.b64decode(doc["m"]))]
    tests = {t["tcId"]: t for t in doc["tests"]}
    for tc in RFC_IDS:
        out += [(tc, k, base64.b64decode(tests[tc][k])) for k in ("pk", "s")]
    return out


def hexdump(lines, i):
    """The bytes of the `0000: ...` dump starting at or after line `i`."""
    while not re.match(r"^\s+0000: ", lines[i]):
        i += 1
    data = bytearray()
    while i < len(lines):
        if not lines[i].strip():  # where a page break was
            i += 1
            continue
        if not re.match(r"^\s+[0-9a-f]{4}: ", lines[i]):
            break
        line = lines[i].strip()
        assert int(line[:4], 16) == len(data), line
        data += bytes.fromhex(line[6:45].replace(" ", ""))
        i += 1
    return bytes(data), i


def draft_vectors(lines):
    start = lines.index("Example key")
    out = []
    for name in SSH_NAMES:
        i = lines.index(name, start)
        seed = bytearray()
        i = next(j for j in range(i, len(lines)) if "generated from the seed" in lines[j]) + 1
        while not lines[i].strip():
            i += 1
        while lines[i].strip() and re.fullmatch(r"[0-9a-f ]+", lines[i].strip()):
            seed += bytes.fromhex(lines[i].replace(" ", ""))
            i += 1
        public, i = hexdump(lines, lines.index("Public key", i))
        private, i = hexdump(lines, lines.index("Private key", i))
        out += [(name, "seed", bytes(seed)), (name, "public", public), (name, "private", private)]
    return out


def main():
    rfc, draft, out = sys.argv[1:]
    rows = rfc_vectors(body(rfc)) + draft_vectors(body(draft))
    with open(out, "w", encoding="ascii") as f:
        for name, field, value in rows:
            f.write(f"{name} {field} {value.hex()}\n")


main()

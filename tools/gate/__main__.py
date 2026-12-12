"""glomar's gate checkers, which scripts/*.sh run.

    python3 -I tools/gate COMMAND [ARG...]

`python3 -I tools/gate COMMAND --help` describes each.
"""

import importlib
import sys

COMMANDS = {
    "asm-audit": "asm_audit",
    "api-compat": "api_compat",
    "ct-coverage": "ct_coverage",
    "declassify": "declassify",
    "panic-coverage": "panic_coverage",
    "panic-scan": "panic_scan",
    "unsafe": "unsafe_sites",
}


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in COMMANDS:
        sys.exit(__doc__ + "\nCommands: " + ", ".join(COMMANDS))
    module = importlib.import_module(COMMANDS[sys.argv[1]])
    sys.exit(module.main(sys.argv[2:]))


main()

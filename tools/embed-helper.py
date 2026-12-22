#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
import pathlib
import re
import sys

source = pathlib.Path(sys.argv[1]).read_bytes()
destination = pathlib.Path(sys.argv[2])
symbol = sys.argv[3] if len(sys.argv) > 3 else "netactviewConnectionHelper"
if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", symbol):
    sys.exit("Invalid symbol name")
with destination.open("w", encoding="ascii") as output:
    output.write("#pragma once\n#include <cstddef>\n#include <cstdint>\n")
    output.write(f"static const uint8_t {symbol}[] = {{")
    for offset in range(0, len(source), 16):
        output.write("\n    " + ", ".join(f"0x{byte:02x}" for byte in source[offset:offset + 16]) + ",")
    output.write(f"\n}};\nstatic constexpr size_t {symbol}Size = sizeof({symbol});\n")

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
import pathlib
import sys

source = pathlib.Path(sys.argv[1]).read_bytes()
destination = pathlib.Path(sys.argv[2])
with destination.open("w", encoding="ascii") as output:
    output.write("#pragma once\n#include <cstddef>\n#include <cstdint>\n")
    output.write("static const uint8_t netactviewConnectionHelper[] = {")
    for offset in range(0, len(source), 16):
        output.write("\n    " + ", ".join(f"0x{byte:02x}" for byte in source[offset:offset + 16]) + ",")
    output.write("\n};\nstatic constexpr size_t netactviewConnectionHelperSize = sizeof(netactviewConnectionHelper);\n")

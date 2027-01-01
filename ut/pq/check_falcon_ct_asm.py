#!/usr/bin/env python3
"""Check the code generated for Falcon's constant-time code (issues #133, #177).

Falcon signing and key generation run on secret values. On ARMv6-M and RV32 the compiler turns a
64-bit shift by a variable amount into code that branches on the amount, so this
script compiles noxtls_falcon_internal.c for those targets, disassembles the
floating point functions and fails on:
  * any call to a libgcc 64-bit shift helper;
  * any conditional branch beyond the public loop counters listed below.

Exit status: 0 pass, 1 fail, 77 no cross toolchain found (test skipped).
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile

# Function name -> number of conditional branches allowed (public loop counters).
FUNCTIONS = {
    "falcon_fpr_norm64": 0,
    "falcon_fpr_pack": 0,
    "falcon_fpr_of": 0,
    "falcon_fpr_add": 0,
    "falcon_fpr_mul": 0,
    "falcon_fpr_div": 1,
    "falcon_fpr_sqrt": 1,
    "falcon_fpr_trunc_u64": 0,
    "falcon_fpr_floor_u64": 0,
    "falcon_fpr_rint_u64": 0,
    "falcon_fpr_lt_u64": 0,
    "falcon_ct_shl64": 0,
    "falcon_ct_shr64": 0,
    # Key generation (issue #177): the limb and sample loops, and for the sampler
    # the check of the SHAKE result, are the only branches.
    "falcon_bn_shr_i64": 2,
    "falcon_keygen_gauss": 5,
}
# Functions that branch by design (rejection sampling) but must not shift
# 64-bit values with a helper.
NO_HELPER_ONLY = ("falcon_berexp", "falcon_sampler", "noxtls_falcon_internal_expm_p63",
                  "falcon_bn_sub_shifted")

SHIFT_HELPERS = re.compile(r"__aeabi_(llsl|llsr|lasr)|__(ashl|lshr|ashr)di3")
ARM_BRANCH = re.compile(r"^(b(eq|ne|cs|cc|hs|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)(\.[nw])?|cbn?z|tb[bh])$")
RISCV_BRANCH = re.compile(r"^(c\.)?(beq|bne|blt|bge|ble|bgt)(u)?z?$")

TARGETS = (
    ("cortex-m0plus", ("arm-none-eabi-",), ["-mcpu=cortex-m0plus", "-mthumb"], ARM_BRANCH),
    ("rv32imac", ("riscv-none-elf-", "riscv32-esp-elf-", "riscv64-unknown-elf-", "riscv64-zephyr-elf-"),
     ["-march=rv32imac_zicsr", "-mabi=ilp32"], RISCV_BRANCH),
)


def find_tool(prefixes, extra_dirs):
    for prefix in prefixes:
        for directory in list(extra_dirs) + [None]:
            gcc = shutil.which(prefix + "gcc", path=directory)
            if gcc is not None:
                objdump = shutil.which(prefix + "objdump", path=os.path.dirname(gcc))
                if objdump is not None:
                    return gcc, objdump
    return None


def functions_of(listing):
    """Map function name to its list of disassembly lines."""
    result = {}
    current = None
    for line in listing.splitlines():
        head = re.match(r"^[0-9a-f]+ <([^>]+)>:$", line)
        if head:
            name = head.group(1)
            # Local labels inside a function start with '.'; keep the function.
            if not name.startswith("."):
                current = name.split(".")[0]
                result.setdefault(current, [])
        elif current is not None:
            result[current].append(line)
    return result


def check(listing, branch):
    errors = []
    funcs = functions_of(listing)
    for name in list(FUNCTIONS) + list(NO_HELPER_ONLY):
        lines = funcs.get(name)
        if lines is None:
            # The shift helpers may be inlined away; everything else must exist.
            if not name.startswith("falcon_ct_"):
                errors.append("%s: not found in the object file" % name)
            continue
        helpers = sorted({m.group(0) for m in (SHIFT_HELPERS.search(x) for x in lines) if m})
        if helpers:
            errors.append("%s: uses %s" % (name, ", ".join(helpers)))
        if name in FUNCTIONS:
            found = []
            for line in lines:
                insn = re.match(r"^\s*[0-9a-f]+:\s+(\S+)", line)
                if insn and branch.match(insn.group(1)):
                    found.append(line.strip())
            if len(found) > FUNCTIONS[name]:
                errors.append("%s: %d conditional branches, %d allowed: %s"
                              % (name, len(found), FUNCTIONS[name], "; ".join(found)))
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, help="NoxTLS source root")
    parser.add_argument("--tool-dir", action="append", default=[], help="extra toolchain bin directory")
    args = parser.parse_args()
    lib = os.path.join(args.root, "noxtls-lib")
    source = os.path.join(lib, "pkc", "falcon", "noxtls_falcon_internal.c")
    includes = [args.root, lib] + [os.path.join(lib, d) for d in ("common", "mdigest", os.path.join("pkc", "falcon"))]
    failed = False
    checked = 0

    with tempfile.TemporaryDirectory() as tmp:
        for label, prefixes, cpu_flags, branch in TARGETS:
            tools = find_tool(prefixes, args.tool_dir)
            if tools is None:
                print("SKIP %s: no toolchain found" % label)
                continue
            gcc, objdump = tools
            for opt in ("-O2", "-Os"):
                obj = os.path.join(tmp, "%s%s.o" % (label, opt))
                # -fno-inline keeps one symbol per function so each can be checked.
                subprocess.run([gcc, *cpu_flags, opt, "-fno-inline", "-ffunction-sections",
                                "-DNOXTLS_FEATURE_FALCON=1", *["-I" + d for d in includes],
                                "-c", source, "-o", obj], check=True)
                listing = subprocess.run([objdump, "-dr", "--no-show-raw-insn", obj], check=True,
                                         capture_output=True, text=True).stdout
                errors = check(listing, branch)
                checked += 1
                for error in errors:
                    print("FAIL %s %s: %s" % (label, opt, error))
                failed = failed or bool(errors)
                if not errors:
                    print("PASS %s %s" % (label, opt))
    if checked == 0:
        return 77
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

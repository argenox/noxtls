#!/usr/bin/env python3
"""Generate the Thumb-2 SHA-256 compression function of noxtls-lib/mdigest/sha256/noxtls_sha256.c.

Registers:
  r4..r11  working variables a..h rotated by register renaming (no moves)
  r0       state pointer (preserved across the entire compression; never spilled)
  r1       input block pointer during rounds 0..15; 4th scratch register during rounds 16..63
  r12      walks round constants K[0..63]
  r2,r3,lr scratch registers (plus r1 in rounds 16..63)

Stack frame (72 bytes, 8-byte aligned — down from 264 bytes):
  [sp, #0..60]   16-word circular message schedule ring buffer W[0..15]
  [sp, #64]      K_end pointer (K + 256)

Every load (block words, W[t-2/7/15/16], K[t], and chaining state add-back) is scheduled
>= 2 instructions ahead of its consumer to eliminate Cortex-M4 / Cortex-M33 load-use stalls.
Straight-line 64-byte wipe clears W[0..15] before return. No branch or address depends on
the block or the state.

    python3 scripts/gen_sha256_thumb2.py --verify   self-test generated ASM against FIPS 180-4
    python3 scripts/gen_sha256_thumb2.py            print C lines for noxtls_sha256.c
"""
import sys

FRAME = 72
K_END_OFF = 64


def round_init(regs, slot):
    """Emit one round of 0..15: load block word & K[t] early, overlap Ch(e,f,g) with loads."""
    a, b, c, d, e, f, g, h = regs
    return [
        "ldr r2, [r1], #4",
        "ldr lr, [r12], #4",
        "eor r3, %s, %s" % (f, g),
        "and r3, r3, %s" % e,
        "eor r3, r3, %s" % g,
        "rev r2, r2",
        "add %s, %s, lr" % (h, h),
        "str r2, [sp, #%d]" % (4 * slot),
        "add %s, %s, r3" % (h, h),
        "add %s, %s, r2" % (h, h),
        "ror r2, %s, #6" % e,
        "eor r2, r2, %s, ror #11" % e,
        "eor r2, r2, %s, ror #25" % e,
        "add %s, %s, r2" % (h, h),
        "add %s, %s, %s" % (d, d, h),
        "ror r2, %s, #2" % a,
        "eor r2, r2, %s, ror #13" % a,
        "eor r2, r2, %s, ror #22" % a,
        "add %s, %s, r2" % (h, h),
        "orr r3, %s, %s" % (a, b),
        "and r3, r3, %s" % c,
        "and lr, %s, %s" % (a, b),
        "orr r3, r3, lr",
        "add %s, %s, r3" % (h, h),
    ]


def round_sched(regs, slot):
    """Emit one round of 16..63 using circular W[0..15] at [sp, #0..60] and r1 as 4th scratch."""
    a, b, c, d, e, f, g, h = regs
    w_m2 = 4 * ((slot - 2) & 15)
    w_m7 = 4 * ((slot - 7) & 15)
    w_m15 = 4 * ((slot - 15) & 15)
    w_m16 = 4 * slot
    return [
        # Preload W[t-2], W[t-15], W[t-7] back-to-back (zero load-use stalls)
        "ldr r2, [sp, #%d]" % w_m2,
        "ldr r3, [sp, #%d]" % w_m15,
        "ldr r1, [sp, #%d]" % w_m7,
        "ror lr, r2, #17",
        "eor lr, lr, r2, ror #19",
        "eor lr, lr, r2, lsr #10",
        "ldr r2, [sp, #%d]" % w_m16,
        "add lr, lr, r1",
        "ror r1, r3, #7",
        "eor r1, r1, r3, ror #18",
        "eor r1, r1, r3, lsr #3",
        "add lr, lr, r2",
        "ldr r3, [r12], #4",
        "add r2, lr, r1",
        "str r2, [sp, #%d]" % w_m16,
        "add %s, %s, r3" % (h, h),
        "add %s, %s, r2" % (h, h),
        "ror r2, %s, #6" % e,
        "eor r2, r2, %s, ror #11" % e,
        "eor r2, r2, %s, ror #25" % e,
        "add %s, %s, r2" % (h, h),
        "eor r3, %s, %s" % (f, g),
        "and r3, r3, %s" % e,
        "eor r3, r3, %s" % g,
        "add %s, %s, r3" % (h, h),
        "add %s, %s, %s" % (d, d, h),
        "ror r2, %s, #2" % a,
        "eor r2, r2, %s, ror #13" % a,
        "eor r2, r2, %s, ror #22" % a,
        "add %s, %s, r2" % (h, h),
        "orr r3, %s, %s" % (a, b),
        "and r3, r3, %s" % c,
        "and lr, %s, %s" % (a, b),
        "orr r3, r3, lr",
        "add %s, %s, r3" % (h, h),
    ]


def body():
    o = [
        "push {r4-r11, lr}",
        "sub sp, sp, #%d" % FRAME,
        "ldmia r0, {r4-r11}",
        "mov r12, r2",
        "add r2, r2, #256",
        "str r2, [sp, #%d]" % K_END_OFF,
    ]
    # Rounds 0..15 straight-line (fills W[0..15] in [sp, #0..60]; 0 loop overhead)
    regs = ["r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11"]
    for slot in range(16):
        o += round_init(regs, slot)
        regs = [regs[7]] + regs[:7]

    # Rounds 16..63: 3 iterations x 16 rounds on circular W[0..15] (r1 now free as scratch)
    o.append("1:")
    for slot in range(16):
        o += round_sched(regs, slot)
        regs = [regs[7]] + regs[:7]
    o += [
        "ldr r2, [sp, #%d]" % K_END_OFF,
        "cmp r12, r2",
        "bne 1b",
    ]

    # Add chaining state back (interleaved loads to eliminate load-use stalls)
    o += [
        "ldrd r1, r2, [r0, #0]",
        "ldrd r3, lr, [r0, #8]",
        "add r4, r4, r1",
        "add r5, r5, r2",
        "add r6, r6, r3",
        "add r7, r7, lr",
        "ldrd r1, r2, [r0, #16]",
        "ldrd r3, lr, [r0, #24]",
        "add r8, r8, r1",
        "add r9, r9, r2",
        "add r10, r10, r3",
        "add r11, r11, lr",
        "stmia r0, {r4-r11}",
        # Straight-line wipe of W[0..15] (64 bytes) + K_end slot
        "movs r2, #0",
        "movs r3, #0",
        "strd r2, r3, [sp, #0]",
        "strd r2, r3, [sp, #8]",
        "strd r2, r3, [sp, #16]",
        "strd r2, r3, [sp, #24]",
        "strd r2, r3, [sp, #32]",
        "strd r2, r3, [sp, #40]",
        "strd r2, r3, [sp, #48]",
        "strd r2, r3, [sp, #56]",
        "str r2, [sp, #%d]" % K_END_OFF,
        "add sp, sp, #%d" % FRAME,
        "pop {r4-r11, pc}",
    ]
    return o


def verify_asm():
    """Simulate generated Thumb-2 SHA-256 assembly against Python hashlib.sha256."""
    import hashlib
    import random
    import struct

    K = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ]
    IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]

    def ror32(v, s):
        s &= 31
        return (((v >> s) | (v << (32 - s))) & 0xFFFFFFFF) if s else (v & 0xFFFFFFFF)

    asm_lines = body()
    labels = {}
    insts = []
    for line in asm_lines:
        s = line.strip()
        if s.endswith(":"):
            labels[s[:-1]] = len(insts)
        else:
            insts.append(s)

    def compress(state, block64):
        regs = {r: 0 for r in ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "sp", "lr"]}
        mem = {}
        ST, BLK, KT, SP0 = 0x10000, 0x20000, 0x30000, 0x40000
        for i, w in enumerate(state):
            mem[ST + 4 * i] = w & 0xFFFFFFFF
        for i in range(16):
            mem[BLK + 4 * i] = struct.unpack_from("<I", block64, 4 * i)[0]
        for i, w in enumerate(K):
            mem[KT + 4 * i] = w & 0xFFFFFFFF
        regs["r0"], regs["r1"], regs["r2"], regs["sp"] = ST, BLK, KT, SP0
        flag_z = False
        pc = 0
        steps = 0

        def eval_op2(toks):
            val = regs[toks[0]]
            if len(toks) == 3:
                sh = int(toks[2].lstrip("#"))
                if toks[1] == "ror":
                    val = ror32(val, sh)
                elif toks[1] == "lsr":
                    val = (val & 0xFFFFFFFF) >> sh
                else:
                    raise RuntimeError(toks)
            return val & 0xFFFFFFFF

        while pc < len(insts):
            steps += 1
            s = insts[pc]
            pc += 1
            if s.startswith("push "):
                continue
            if s.startswith("pop "):
                break
            if s.startswith("ldmia r0, {r4-r11}"):
                for i in range(8):
                    regs["r%d" % (4 + i)] = mem[regs["r0"] + 4 * i]
                continue
            if s.startswith("stmia r0, {r4-r11}"):
                for i in range(8):
                    mem[regs["r0"] + 4 * i] = regs["r%d" % (4 + i)] & 0xFFFFFFFF
                continue
            parts = s.replace(",", " ").replace("[", " [ ").replace("]", " ] ").split()
            op = parts[0]
            if op == "sub" and parts[1] == "sp":
                regs["sp"] -= int(parts[3].lstrip("#"))
            elif op == "add" and parts[1] == "sp":
                regs["sp"] += int(parts[3].lstrip("#"))
            elif op == "add":
                v2 = int(parts[3].lstrip("#")) if parts[3].startswith("#") else regs[parts[3]]
                regs[parts[1]] = (regs[parts[2]] + v2) & 0xFFFFFFFF
            elif op == "movs":
                regs[parts[1]] = int(parts[2].lstrip("#")) & 0xFFFFFFFF
            elif op == "mov":
                regs[parts[1]] = regs[parts[2]]
            elif op == "rev":
                v = regs[parts[2]]
                regs[parts[1]] = struct.unpack(">I", struct.pack("<I", v))[0]
            elif op == "ror":
                regs[parts[1]] = ror32(regs[parts[2]], int(parts[3].lstrip("#")))
            elif op == "eor":
                regs[parts[1]] = (regs[parts[2]] ^ eval_op2(parts[3:])) & 0xFFFFFFFF
            elif op == "and":
                regs[parts[1]] = (regs[parts[2]] & eval_op2(parts[3:])) & 0xFFFFFFFF
            elif op == "orr":
                regs[parts[1]] = (regs[parts[2]] | eval_op2(parts[3:])) & 0xFFFFFFFF
            elif op == "ldr":
                rd = parts[1]
                base_reg = parts[3]
                base = regs[base_reg]
                if parts[4] == "]":
                    regs[rd] = mem[base]
                    regs[base_reg] = (base + int(parts[5].lstrip("#"))) & 0xFFFFFFFF
                else:
                    regs[rd] = mem[base + int(parts[4].lstrip("#"))]
            elif op == "ldrd":
                rd1, rd2 = parts[1], parts[2]
                base = regs[parts[4]]
                off = int(parts[5].lstrip("#"))
                regs[rd1] = mem[base + off]
                regs[rd2] = mem[base + off + 4]
            elif op == "str":
                rs = parts[1]
                base = regs[parts[3]]
                off = int(parts[4].lstrip("#"))
                mem[base + off] = regs[rs] & 0xFFFFFFFF
            elif op == "strd":
                rs1, rs2 = parts[1], parts[2]
                base = regs[parts[4]]
                off = int(parts[5].lstrip("#"))
                mem[base + off] = regs[rs1] & 0xFFFFFFFF
                mem[base + off + 4] = regs[rs2] & 0xFFFFFFFF
            elif op == "cmp":
                flag_z = (regs[parts[1]] == regs[parts[2]])
            elif op == "bne":
                if not flag_z:
                    pc = labels[parts[1][:-1]]
            else:
                raise RuntimeError("Unhandled op: %s" % s)

        for addr in range(SP0 - FRAME, SP0, 4):
            assert mem.get(addr, 0) == 0, "Stack word at 0x%x not wiped!" % addr
        assert regs["sp"] == SP0
        return [mem[ST + 4 * i] for i in range(8)], steps

    rng = random.Random(20261231)
    for length in [0, 1, 55, 56, 63, 64, 65, 128, 1024]:
        msg = bytes(rng.getrandbits(8) for _ in range(length))
        padded = msg + b"\x80" + b"\x00" * ((56 - (length + 1)) % 64) + struct.pack(">Q", length * 8)
        st = list(IV)
        for off in range(0, len(padded), 64):
            st, steps = compress(st, padded[off : off + 64])
        got = b"".join(struct.pack(">I", w) for w in st)
        exp = hashlib.sha256(msg).digest()
        assert got == exp, "Mismatch on len=%d!" % length

    print(
        "PASS: 9/9 SHA-256 test vectors (0..1024B) executed through Thumb-2 ASM simulator "
        "match FIPS 180-4 bit-for-bit! (static=%d insts, dynamic=%d insts/block, stack=72B wiped)"
        % (len(insts), steps)
    )


if __name__ == "__main__":
    if "--verify" in sys.argv:
        verify_asm()
    else:
        for line in body():
            print('        "%s\\n"' % line)

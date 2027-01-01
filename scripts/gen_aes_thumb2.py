#!/usr/bin/env python3
"""Generate the Thumb-2 T-table AES encryption core of noxtls-lib/encryption/aes/noxtls_aes.c.

One table (Te0, 1 KiB): Te1..Te3 are byte rotations of Te0 and the rotation is folded into the
XOR (eor rd, rd, rm, ror #n). The last round takes the S-box byte from bits 8..15 / 16..23 of
the Te0 entry, so no other table is read.

Registers: r0 walks the round keys, r12 = Te0, r4-r7 and r8-r11 hold the state alternately
(columns as big-endian words), r1-r3 and lr are scratch. Frame: the callee-saved registers and
the argument pointer; no state or key word is ever stored on the stack.

Arguments (r0): pointer to { rk, rk_last, in, out, blocks, te0, isb } (seven words); in and out
advance. Decryption (argument "dec"): the same with Td0 in te0, the decryption schedule in rk and
the inverse S-box (bytes) in isb for the last round.

    python3 scripts/gen_aes_thumb2.py        prints the C lines of the encryption body
    python3 scripts/gen_aes_thumb2.py dec    prints the C lines of the decryption body
"""

def full_round(src, dst, dec=False):
    a = src
    d = 3 if dec else 1   # column step of ShiftRows / InvShiftRows
    o = ["ldmia r0!, {%s, %s, %s, %s}" % tuple(dst)]
    for j in range(4):
        o += ["lsr r1, %s, #24" % a[j % 4],
              "ubfx r2, %s, #16, #8" % a[(j + d) % 4],
              "ubfx r3, %s, #8, #8" % a[(j + 2 * d) % 4],
              "uxtb lr, %s" % a[(j + 3 * d) % 4],
              "ldr r1, [r12, r1, lsl #2]",
              "ldr r2, [r12, r2, lsl #2]",
              "ldr r3, [r12, r3, lsl #2]",
              "ldr lr, [r12, lr, lsl #2]",
              "eor %s, %s, r1" % (dst[j], dst[j]),
              "eor %s, %s, r2, ror #8" % (dst[j], dst[j]),
              "eor %s, %s, r3, ror #16" % (dst[j], dst[j]),
              "eor %s, %s, lr, ror #24" % (dst[j], dst[j])]
    return o

def last_round(src, dst):
    a = src
    o = ["ldmia r0!, {%s, %s, %s, %s}" % tuple(dst)]
    for j in range(4):
        o += ["lsr r1, %s, #24" % a[j % 4],
              "ubfx r2, %s, #16, #8" % a[(j + 1) % 4],
              "ubfx r3, %s, #8, #8" % a[(j + 2) % 4],
              "uxtb lr, %s" % a[(j + 3) % 4],
              "ldr r1, [r12, r1, lsl #2]",
              "ldr r2, [r12, r2, lsl #2]",
              "ldr r3, [r12, r3, lsl #2]",
              "ldr lr, [r12, lr, lsl #2]",
              "and r1, r1, #0x0000ff00",
              "and r2, r2, #0x00ff0000",
              "and r3, r3, #0x0000ff00",
              "ubfx lr, lr, #8, #8",
              "eor %s, %s, r1, lsl #16" % (dst[j], dst[j]),
              "eor %s, %s, r2" % (dst[j], dst[j]),
              "eor %s, %s, r3" % (dst[j], dst[j]),
              "eor %s, %s, lr" % (dst[j], dst[j])]
    return o

def last_round_dec(src, dst):
    """Last decryption round: inverse S-box bytes (r12 = inverse S-box table)."""
    a = src
    o = ["ldmia r0!, {%s, %s, %s, %s}" % tuple(dst), "ldr r1, [sp]", "ldr r12, [r1, #24]"]
    for j in range(4):
        o += ["lsr r1, %s, #24" % a[j % 4],
              "ubfx r2, %s, #16, #8" % a[(j + 3) % 4],
              "ubfx r3, %s, #8, #8" % a[(j + 2) % 4],
              "uxtb lr, %s" % a[(j + 1) % 4],
              "ldrb r1, [r12, r1]",
              "ldrb r2, [r12, r2]",
              "ldrb r3, [r12, r3]",
              "ldrb lr, [r12, lr]",
              "eor %s, %s, r1, lsl #24" % (dst[j], dst[j]),
              "eor %s, %s, r2, lsl #16" % (dst[j], dst[j]),
              "eor %s, %s, r3, lsl #8" % (dst[j], dst[j]),
              "eor %s, %s, lr" % (dst[j], dst[j])]
    return o

def body(dec=False):
    s = ["r4", "r5", "r6", "r7"]
    t = ["r8", "r9", "r10", "r11"]
    o = ["push {r0, r4-r11, lr}", "1:", "ldr r1, [sp]", "ldr r2, [r1, #8]", "ldr r0, [r1, #0]", "ldr r12, [r1, #20]",
         "ldr r4, [r2, #0]", "ldr r5, [r2, #4]", "ldr r6, [r2, #8]", "ldr r7, [r2, #12]",
         "adds r2, r2, #16", "str r2, [r1, #8]",
         "ldmia r0!, {r8, r9, r10, r11}",
         "rev r4, r4", "rev r5, r5", "rev r6, r6", "rev r7, r7",
         "eor r4, r4, r8", "eor r5, r5, r9", "eor r6, r6, r10", "eor r7, r7, r11",
         "2:"]
    o += full_round(s, t, dec)
    o += ["ldr r1, [sp]", "ldr r1, [r1, #4]", "cmp r0, r1", "beq 3f"]
    o += full_round(t, s, dec)
    o += ["b 2b", "3:"]
    o += last_round_dec(t, s) if dec else last_round(t, s)
    o += ["ldr r1, [sp]", "ldr r2, [r1, #12]",
          "rev r4, r4", "rev r5, r5", "rev r6, r6", "rev r7, r7",
          "str r4, [r2, #0]", "str r5, [r2, #4]", "str r6, [r2, #8]", "str r7, [r2, #12]",
          "adds r2, r2, #16", "str r2, [r1, #12]",
          "ldr r3, [r1, #16]", "subs r3, r3, #1", "str r3, [r1, #16]", "bne 1b",
          "pop {r0, r4-r11, pc}"]
    return o

if __name__ == "__main__":
    import sys
    print('        ".syntax unified\\n"')
    for line in body(len(sys.argv) > 1 and sys.argv[1] == "dec"):
        print('        "%s\\n"' % line)

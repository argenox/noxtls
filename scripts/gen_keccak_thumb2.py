#!/usr/bin/env python3
"""Generate the bit-interleaved, Theta-fused, lazy-rotation Thumb-2 Keccak-f[1600]
of noxtls-lib/mdigest/sha3/noxtls_sha3.c (inline assembly).

State layout (200 bytes = 50 x 32-bit words, half-plane split):
  [ptr +   0 ..  96]  even bits (0, 2, ..., 62) of lanes 0..24 (lane = x + 5*y)
  [ptr + 100 .. 196]  odd  bits (1, 3, ..., 63) of lanes 0..24

Key optimizations for ARMv7-M / ARMv8-M Mainline (Cortex-M3/M4/M33):
  1. Permanent bit-interleaving: every 64-bit lane rotation is a single 32-bit ROR.
  2. Lazy rotations across unrolled rounds: instead of executing 48 ROR instructions per
     round, each word's 32-bit rotation offset is tracked statically at code-gen time and
     folded for free into Thumb-2's barrel shifter on EOR and BIC operands. Only the last
     round of each unrolled group realigns back to offset 0, eliminating 75% of all ROR
     instructions (unroll=4: 3 lazy rounds + 1 realign round, 6 loop iterations).
  3. Fused next-round Theta column parities C_even/C_odd in r7..r11 during Chi.
  4. Ping-pong buffer E addressed directly via [sp, #72..271], freeing r1 as a 3rd scratch
     register for uninterrupted LDR/STRD bursts and zero load-use stalls.

Stack frame (272 bytes, 8-byte aligned):
  [sp, #0..19]    D_even[0..4]
  [sp, #20..39]   D_odd[0..4]
  [sp, #40..59]   saved next_C_even[0..4] during odd-plane pass
  [sp, #60]       pointer to next bit-interleaved round constant pair (rc_even, rc_odd)
  [sp, #64]       end of round constant table (rc + 192)
  [sp, #72..271]  second state buffer E (even plane at sp+72..168, odd at sp+172..268)

Straight-line code apart from the round counter and frame wipe: no branch or address
depends on the state.

    python3 scripts/gen_keccak_thumb2.py --verify [--unroll 4]
    python3 scripts/gen_keccak_thumb2.py [--unroll 4]
"""
import sys

RHO = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]  # RHO[x][y]

RC64 = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x000000000000008B, 0x0000000000008089, 0x0000000000008003,
    0x0000000000008002, 0x0000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]

DE_OFF = 0
DO_OFF = 20
CE_OFF = 40
RC_OFF = 60
END_OFF = 64
E_OFF = 72
FRAME = 272

B_REGS = ["r2", "r3", "r4", "r5", "r6"]
C_REGS = ["r7", "r8", "r9", "r10", "r11"]


def bi_split64(v):
    ev = 0
    od = 0
    for i in range(32):
        ev |= ((v >> (2 * i)) & 1) << i
        od |= ((v >> (2 * i + 1)) & 1) << i
    return ev, od


def bi_join64(ev, od):
    v = 0
    for i in range(32):
        v |= ((ev >> i) & 1) << (2 * i)
        v |= ((od >> i) & 1) << (2 * i + 1)
    return v


def ror32(v, s):
    s &= 31
    if s == 0:
        return v & 0xFFFFFFFF
    return ((v >> s) | ((v << (32 - s)) & 0xFFFFFFFF)) & 0xFFFFFFFF


def rotl64(v, s):
    s &= 63
    if s == 0:
        return v & 0xFFFFFFFFFFFFFFFF
    return ((v << s) | (v >> (64 - s))) & 0xFFFFFFFFFFFFFFFF


def fmt_ror(op, rd, rn, rm, sh):
    sh &= 31
    if sh == 0:
        return "%s %s, %s, %s" % (op, rd, rn, rm)
    return "%s %s, %s, %s, ror #%d" % (op, rd, rn, rm, sh)


def src_spec(x, y, out_plane):
    """Return (in_plane, lane, src_byte_offset, d_byte_offset, rho_ror32) for output half-plane."""
    r = RHO[x][y]
    lane = x + 5 * y
    k = r // 2
    if (r & 1) == 0:
        in_plane = out_plane
        rot = (32 - k) & 31
    else:
        in_plane = 1 - out_plane
        if out_plane == 0:
            rot = (32 - k - 1) & 31
        else:
            rot = (32 - k) & 31
    src_off = (100 * in_plane) + (4 * lane)
    d_off = (DO_OFF if in_plane == 1 else DE_OFF) + (4 * x)
    return in_plane, lane, src_off, d_off, rot


def initial_theta_c(src_reg):
    """Compute initial C_even[0..4] in r2..r6 and C_odd[0..4] in r7..r11 (all offset 0)."""
    o = []
    for x in range(5):
        o.append("ldr %s, [%s, #%d]" % (B_REGS[x], src_reg, 4 * x))
        o.append("ldr r1, [%s, #%d]" % (src_reg, 4 * (x + 5)))
        o.append("ldr r12, [%s, #%d]" % (src_reg, 4 * (x + 10)))
        o.append("ldr lr, [%s, #%d]" % (src_reg, 4 * (x + 15)))
        o.append("eor %s, %s, r1" % (B_REGS[x], B_REGS[x]))
        o.append("ldr r1, [%s, #%d]" % (src_reg, 4 * (x + 20)))
        o.append("eor %s, %s, r12" % (B_REGS[x], B_REGS[x]))
        o.append("eor %s, %s, lr" % (B_REGS[x], B_REGS[x]))
        o.append("eor %s, %s, r1" % (B_REGS[x], B_REGS[x]))
    for x in range(5):
        o.append("ldr %s, [%s, #%d]" % (C_REGS[x], src_reg, 100 + 4 * x))
        o.append("ldr r1, [%s, #%d]" % (src_reg, 100 + 4 * (x + 5)))
        o.append("ldr r12, [%s, #%d]" % (src_reg, 100 + 4 * (x + 10)))
        o.append("ldr lr, [%s, #%d]" % (src_reg, 100 + 4 * (x + 15)))
        o.append("eor %s, %s, r1" % (C_REGS[x], C_REGS[x]))
        o.append("ldr r1, [%s, #%d]" % (src_reg, 100 + 4 * (x + 20)))
        o.append("eor %s, %s, r12" % (C_REGS[x], C_REGS[x]))
        o.append("eor %s, %s, lr" % (C_REGS[x], C_REGS[x]))
        o.append("eor %s, %s, r1" % (C_REGS[x], C_REGS[x]))
    return o


def plane_code(src_reg, src_base, dst_reg, dst_base, out_plane, in_off, d_off_tbl, lazy):
    """Emit Rho+Pi+Chi+Iota+next_C_fuse for one half-plane (0=even, 1=odd).
    Returns (asm_lines, out_plane_off[25], next_c_plane_off[5])."""
    o = []
    dst_plane = dst_base + 100 * out_plane
    out_plane_off = [0] * 25
    next_c_plane_off = [0] * 5

    for Y in range(5):
        specs = []
        d_shifts = []
        b_rots = []
        for X in range(5):
            x, y = (3 * Y + X) % 5, X
            in_p, lane, s_off, d_off, rho_rot = src_spec(x, y, out_plane)
            cur_s_off = in_off[in_p][lane]
            cur_d_off = d_off_tbl[in_p][x]
            d_sh = (cur_d_off - cur_s_off) & 31
            b_rot = (cur_s_off + rho_rot) & 31
            specs.append((s_off, d_off))
            d_shifts.append(d_sh)
            b_rots.append(b_rot)

        # Burst 1: 5 state loads + 3 D loads; then overlap d3/d4 preloads with eor r2/r3/r4
        # so d3/d4 are loaded >= 2 cycles before their barrel-shifted EOR consumers.
        o.append("ldr r2, [%s, #%d]" % (src_reg, src_base + specs[0][0]))
        o.append("ldr r3, [%s, #%d]" % (src_reg, src_base + specs[1][0]))
        o.append("ldr r4, [%s, #%d]" % (src_reg, src_base + specs[2][0]))
        o.append("ldr r5, [%s, #%d]" % (src_reg, src_base + specs[3][0]))
        o.append("ldr r6, [%s, #%d]" % (src_reg, src_base + specs[4][0]))
        o.append("ldr r1, [sp, #%d]" % specs[0][1])
        o.append("ldr r12, [sp, #%d]" % specs[1][1])
        o.append("ldr lr, [sp, #%d]" % specs[2][1])
        o.append(fmt_ror("eor", "r2", "r2", "r1", d_shifts[0]))
        o.append("ldr r1, [sp, #%d]" % specs[3][1])
        o.append(fmt_ror("eor", "r3", "r3", "r12", d_shifts[1]))
        o.append("ldr r12, [sp, #%d]" % specs[4][1])
        o.append(fmt_ror("eor", "r4", "r4", "lr", d_shifts[2]))
        if not lazy:
            if b_rots[0]:
                o.append("ror r2, r2, #%d" % b_rots[0])
            if b_rots[1]:
                o.append("ror r3, r3, #%d" % b_rots[1])
        o.append(fmt_ror("eor", "r5", "r5", "r1", d_shifts[3]))
        if Y == 0:
            o.append("ldr r1, [sp, #%d]" % RC_OFF)
        o.append(fmt_ror("eor", "r6", "r6", "r12", d_shifts[4]))
        if not lazy:
            if b_rots[2]:
                o.append("ror r4, r4, #%d" % b_rots[2])
            if b_rots[3]:
                o.append("ror r5, r5, #%d" % b_rots[3])
            if b_rots[4]:
                o.append("ror r6, r6, #%d" % b_rots[4])
            eff_rots = [0, 0, 0, 0, 0]
        else:
            eff_rots = b_rots

        for X in range(5):
            out_plane_off[5 * Y + X] = eff_rots[X]

        # Chi barrel-shifter amounts for X = 0..4
        bic_sh = [(eff_rots[(X + 1) % 5] - eff_rots[(X + 2) % 5]) & 31 for X in range(5)]
        eor_sh = [(eff_rots[(X + 2) % 5] - eff_rots[X]) & 31 for X in range(5)]

        row_off = dst_plane + 20 * Y
        if Y == 0:
            for X in range(5):
                next_c_plane_off[X] = eff_rots[X]
            if out_plane == 0:
                o.append("ldr lr, [r1, #0]")
            else:
                o.append("ldr lr, [r1, #4]")
                o.append("add r1, r1, #8")
                o.append("str r1, [sp, #%d]" % RC_OFF)
            # Interleaved Chi for Y == 0: 5-cycle separation avoids Cortex-M33 shift-input stall
            o.append(fmt_ror("bic", "r7", "r4", "r3", bic_sh[0]))
            o.append(fmt_ror("bic", "r8", "r5", "r4", bic_sh[1]))
            o.append(fmt_ror("bic", "r9", "r6", "r5", bic_sh[2]))
            o.append(fmt_ror("bic", "r10", "r2", "r6", bic_sh[3]))
            o.append(fmt_ror("bic", "r11", "r3", "r2", bic_sh[4]))
            o.append(fmt_ror("eor", "r7", "r2", "r7", eor_sh[0]))
            o.append(fmt_ror("eor", "r8", "r3", "r8", eor_sh[1]))
            o.append(fmt_ror("eor", "r9", "r4", "r9", eor_sh[2]))
            o.append(fmt_ror("eor", "r10", "r5", "r10", eor_sh[3]))
            o.append(fmt_ror("eor", "r11", "r6", "r11", eor_sh[4]))
            o.append(fmt_ror("eor", "r7", "r7", "lr", (-eff_rots[0]) & 31))
            o.append("strd r7, r8, [%s, #%d]" % (dst_reg, row_off))
            o.append("strd r9, r10, [%s, #%d]" % (dst_reg, row_off + 8))
            o.append("str r11, [%s, #%d]" % (dst_reg, row_off + 16))
        else:
            c_sh = [(eff_rots[X] - next_c_plane_off[X]) & 31 for X in range(5)]
            # Interleaved Chi for Y != 0: >=2 cycles between producer and barrel-shifted consumer
            o.append(fmt_ror("bic", "r1", "r4", "r3", bic_sh[0]))
            o.append(fmt_ror("bic", "r12", "r5", "r4", bic_sh[1]))
            o.append(fmt_ror("bic", "lr", "r6", "r5", bic_sh[2]))
            o.append(fmt_ror("eor", "r1", "r2", "r1", eor_sh[0]))
            o.append(fmt_ror("eor", "r12", "r3", "r12", eor_sh[1]))
            o.append(fmt_ror("eor", "lr", "r4", "lr", eor_sh[2]))
            # r4 is now dead; reuse r4 for X = 3
            o.append(fmt_ror("bic", "r4", "r2", "r6", bic_sh[3]))
            o.append(fmt_ror("eor", "r7", "r7", "r1", c_sh[0]))
            o.append(fmt_ror("eor", "r8", "r8", "r12", c_sh[1]))
            o.append(fmt_ror("eor", "r9", "r9", "lr", c_sh[2]))
            o.append(fmt_ror("eor", "r4", "r5", "r4", eor_sh[3]))
            # r5 is now dead; reuse r5 for X = 4
            o.append(fmt_ror("bic", "r5", "r3", "r2", bic_sh[4]))
            o.append("strd r1, r12, [%s, #%d]" % (dst_reg, row_off))
            o.append(fmt_ror("eor", "r10", "r10", "r4", c_sh[3]))
            o.append(fmt_ror("eor", "r5", "r6", "r5", eor_sh[4]))
            o.append("strd lr, r4, [%s, #%d]" % (dst_reg, row_off + 8))
            o.append(fmt_ror("eor", "r11", "r11", "r5", c_sh[4]))
            o.append("str r5, [%s, #%d]" % (dst_reg, row_off + 16))

    return o, out_plane_off, next_c_plane_off


def round_code(src_reg, src_base, dst_reg, dst_base, in_off, c_off, lazy):
    """Emit one full Keccak-f[1600] round with lazy-rotation tracking.
    Returns (asm_lines, out_off[2][25], next_c_off[2][5])."""
    o = []
    ce_off, co_off = c_off[0], c_off[1]

    # Theta D_even[x] = C_even[x-1] ^ ROR32(C_odd[x+1], 31) with lazy offset de_off[x] = ce_off[x-1]
    de_off = [ce_off[(x + 4) % 5] for x in range(5)]
    de_sh = [(co_off[(x + 1) % 5] + 31 - de_off[x]) & 31 for x in range(5)]
    o.append(fmt_ror("eor", "r1", B_REGS[4], C_REGS[1], de_sh[0]))
    o.append(fmt_ror("eor", "r12", B_REGS[0], C_REGS[2], de_sh[1]))
    o.append(fmt_ror("eor", "lr", B_REGS[1], C_REGS[3], de_sh[2]))
    o.append("strd r1, r12, [sp, #%d]" % DE_OFF)
    o.append("str lr, [sp, #%d]" % (DE_OFF + 8))
    o.append(fmt_ror("eor", "r12", B_REGS[2], C_REGS[4], de_sh[3]))
    o.append(fmt_ror("eor", "lr", B_REGS[3], C_REGS[0], de_sh[4]))
    o.append("strd r12, lr, [sp, #%d]" % (DE_OFF + 12))

    # Theta D_odd[x] = C_odd[x-1] ^ C_even[x+1] with lazy offset do_off[x] = co_off[x-1]
    do_off = [co_off[(x + 4) % 5] for x in range(5)]
    do_sh = [(ce_off[(x + 1) % 5] - do_off[x]) & 31 for x in range(5)]
    o.append(fmt_ror("eor", "r1", C_REGS[4], B_REGS[1], do_sh[0]))
    o.append(fmt_ror("eor", "r12", C_REGS[0], B_REGS[2], do_sh[1]))
    o.append(fmt_ror("eor", "lr", C_REGS[1], B_REGS[3], do_sh[2]))
    o.append("strd r1, r12, [sp, #%d]" % DO_OFF)
    o.append("str lr, [sp, #%d]" % (DO_OFF + 8))
    o.append(fmt_ror("eor", "r12", C_REGS[2], B_REGS[4], do_sh[3]))
    o.append(fmt_ror("eor", "lr", C_REGS[3], B_REGS[0], do_sh[4]))
    o.append("strd r12, lr, [sp, #%d]" % (DO_OFF + 12))

    d_off_tbl = [de_off, do_off]

    # Even plane
    p0, out_ev_off, next_ce_off = plane_code(src_reg, src_base, dst_reg, dst_base, 0, in_off, d_off_tbl, lazy)
    o += p0
    o.append("strd r7, r8, [sp, #%d]" % CE_OFF)
    o.append("strd r9, r10, [sp, #%d]" % (CE_OFF + 8))
    o.append("str r11, [sp, #%d]" % (CE_OFF + 16))

    # Odd plane
    p1, out_od_off, next_co_off = plane_code(src_reg, src_base, dst_reg, dst_base, 1, in_off, d_off_tbl, lazy)
    o += p1

    # Restore next_C_even into r2..r6 (next_C_odd already in r7..r11)
    o.append("ldrd r2, r3, [sp, #%d]" % CE_OFF)
    o.append("ldrd r4, r5, [sp, #%d]" % (CE_OFF + 8))
    o.append("ldr r6, [sp, #%d]" % (CE_OFF + 16))

    return o, [out_ev_off, out_od_off], [next_ce_off, next_co_off]


def body(unroll=4):
    assert unroll in (2, 4, 6, 8, 12, 24) and (unroll % 2 == 0)
    o = [
        "push {r4-r11, lr}",
        "sub sp, sp, #%d" % FRAME,
        "str r1, [sp, #%d]" % RC_OFF,
        "add r1, r1, #192",
        "str r1, [sp, #%d]" % END_OFF,
    ]
    o += initial_theta_c("r0")
    o.append("1:")

    cur_off = [[0] * 25, [0] * 25]
    cur_c_off = [[0] * 5, [0] * 5]
    for r in range(unroll):
        if (r & 1) == 0:
            src_reg, src_base, dst_reg, dst_base = "r0", 0, "sp", E_OFF
        else:
            src_reg, src_base, dst_reg, dst_base = "sp", E_OFF, "r0", 0
        lazy = (r < unroll - 1)
        rc_lines, cur_off, cur_c_off = round_code(
            src_reg, src_base, dst_reg, dst_base, cur_off, cur_c_off, lazy
        )
        o += rc_lines

    assert cur_off == [[0] * 25, [0] * 25]
    assert cur_c_off == [[0] * 5, [0] * 5]

    o += [
        "ldr r12, [sp, #%d]" % RC_OFF,
        "ldr lr, [sp, #%d]" % END_OFF,
        "cmp r12, lr",
        "bne 1b",
        # Wipe D, C_tmp, rc pointers, and E buffer (all 272 bytes)
        "movs r2, #0",
        "movs r3, #0",
        "mov r12, sp",
        "add lr, sp, #%d" % FRAME,
        "2:",
        "strd r2, r3, [r12], #8",
        "strd r2, r3, [r12], #8",
        "cmp r12, lr",
        "bne 2b",
        "add sp, sp, #%d" % FRAME,
        "pop {r4-r11, pc}",
    ]
    return o


def verify_math(unroll=4):
    """Simulate the exact generated lazy-rotation Thumb-2 instructions against FIPS 202."""
    import random

    rng = random.Random(20261231)
    rc_bi = [bi_split64(rc) for rc in RC64]
    asm_lines = body(unroll)

    # Build a tiny Thumb-2 interpreter to execute the ACTUAL generated assembly!
    labels = {}
    insts = []
    for line in asm_lines:
        s = line.strip()
        if s.endswith(":"):
            labels[s[:-1]] = len(insts)
        else:
            insts.append(s)

    def run_asm(state_words, rc_words):
        regs = {r: 0 for r in ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "sp", "lr"]}
        mem = {}
        ST_BASE = 0x10000
        RC_BASE = 0x20000
        SP_INIT = 0x30000
        for i, w in enumerate(state_words):
            mem[ST_BASE + 4 * i] = w & 0xFFFFFFFF
        for i, w in enumerate(rc_words):
            mem[RC_BASE + 4 * i] = w & 0xFFFFFFFF
        regs["r0"] = ST_BASE
        regs["r1"] = RC_BASE
        regs["sp"] = SP_INIT
        regs["lr"] = 0xDEAD0000
        saved_stack = {}
        flag_z = False
        pc = 0
        steps = 0

        def eval_op2(toks):
            val = regs[toks[0]]
            if len(toks) == 3 and toks[1] == "ror":
                sh = int(toks[2].lstrip("#"))
                val = ror32(val, sh)
            return val & 0xFFFFFFFF

        while pc < len(insts):
            steps += 1
            if steps > 50000:
                raise RuntimeError("Infinite loop in ASM simulator")
            s = insts[pc]
            pc += 1
            if s.startswith("push "):
                continue
            if s.startswith("pop "):
                break
            parts = s.replace(",", " ").replace("[", " [ ").replace("]", " ] ").split()
            op = parts[0]
            if op == "sub" and parts[1] == "sp":
                regs["sp"] -= int(parts[3].lstrip("#"))
            elif op == "add" and parts[1] == "sp":
                regs["sp"] += int(parts[3].lstrip("#"))
            elif op == "add":
                regs[parts[1]] = (regs[parts[2]] + int(parts[3].lstrip("#"))) & 0xFFFFFFFF
            elif op == "movs":
                regs[parts[1]] = int(parts[2].lstrip("#")) & 0xFFFFFFFF
            elif op == "mov":
                regs[parts[1]] = regs[parts[2]]
            elif op == "ldr":
                rd = parts[1]
                base = regs[parts[3]]
                off = int(parts[4].lstrip("#")) if parts[4] != "]" else 0
                regs[rd] = mem[base + off]
            elif op == "ldrd":
                rd1, rd2 = parts[1], parts[2]
                base = regs[parts[4]]
                off = int(parts[5].lstrip("#")) if parts[5] != "]" else 0
                regs[rd1] = mem[base + off]
                regs[rd2] = mem[base + off + 4]
            elif op == "str":
                rs = parts[1]
                base = regs[parts[3]]
                off = int(parts[4].lstrip("#")) if parts[4] != "]" else 0
                mem[base + off] = regs[rs] & 0xFFFFFFFF
            elif op == "strd":
                rs1, rs2 = parts[1], parts[2]
                base_reg = parts[4]
                base = regs[base_reg]
                if parts[5] == "]":
                    # post-index: strd r2, r3, [r12], #8
                    mem[base] = regs[rs1] & 0xFFFFFFFF
                    mem[base + 4] = regs[rs2] & 0xFFFFFFFF
                    regs[base_reg] = (base + int(parts[6].lstrip("#"))) & 0xFFFFFFFF
                else:
                    off = int(parts[5].lstrip("#"))
                    mem[base + off] = regs[rs1] & 0xFFFFFFFF
                    mem[base + off + 4] = regs[rs2] & 0xFFFFFFFF
            elif op == "eor":
                regs[parts[1]] = (regs[parts[2]] ^ eval_op2(parts[3:])) & 0xFFFFFFFF
            elif op == "bic":
                regs[parts[1]] = (regs[parts[2]] & (~eval_op2(parts[3:]) & 0xFFFFFFFF)) & 0xFFFFFFFF
            elif op == "ror":
                regs[parts[1]] = ror32(regs[parts[2]], int(parts[3].lstrip("#")))
            elif op == "cmp":
                flag_z = (regs[parts[1]] == regs[parts[2]])
            elif op == "bne":
                if not flag_z:
                    lbl = parts[1][:-1]  # strip 'b'
                    pc = labels[lbl]
            else:
                raise RuntimeError("Unhandled op: %s" % s)

        # Verify stack frame was completely wiped to 0!
        for addr in range(SP_INIT - FRAME, SP_INIT, 4):
            assert mem.get(addr, 0) == 0, "Stack word at 0x%x not wiped!" % addr
        assert regs["sp"] == SP_INIT, "SP not restored!"
        return [mem[ST_BASE + 4 * i] for i in range(50)], steps

    rc_flat = []
    for ev, od in rc_bi:
        rc_flat.extend([ev, od])

    for trial in range(10):
        st64 = [rng.getrandbits(64) for _ in range(25)]

        # Reference 64-bit FIPS 202 Keccak-f[1600]
        ref = list(st64)
        for rnd in range(24):
            C = [ref[x] ^ ref[x + 5] ^ ref[x + 10] ^ ref[x + 15] ^ ref[x + 20] for x in range(5)]
            D = [C[(x + 4) % 5] ^ rotl64(C[(x + 1) % 5], 1) for x in range(5)]
            B = [0] * 25
            for x in range(5):
                for y in range(5):
                    X = y
                    Y = (2 * x + 3 * y) % 5
                    B[X + 5 * Y] = rotl64(ref[x + 5 * y] ^ D[x], RHO[x][y])
            nxt = [0] * 25
            for y in range(5):
                for x in range(5):
                    nxt[x + 5 * y] = B[x + 5 * y] ^ ((~B[((x + 1) % 5) + 5 * y]) & B[((x + 2) % 5) + 5 * y])
            nxt[0] ^= RC64[rnd]
            ref = [v & 0xFFFFFFFFFFFFFFFF for v in nxt]

        in_words = [0] * 50
        for i in range(25):
            ev, od = bi_split64(st64[i])
            in_words[i] = ev
            in_words[25 + i] = od

        out_words, steps = run_asm(in_words, rc_flat)
        got = [bi_join64(out_words[i], out_words[25 + i]) for i in range(25)]
        assert got == ref, "ASM simulation mismatch on trial %d!" % trial

    print(
        "PASS: 10/10 random states executed through Thumb-2 ASM simulator (unroll=%d) "
        "match FIPS 202 bit-for-bit! (static=%d insts, dynamic=%d insts/perm, stack wipe verified)"
        % (unroll, len(insts), steps)
    )


if __name__ == "__main__":
    unroll = 4
    if "--unroll" in sys.argv:
        idx = sys.argv.index("--unroll")
        unroll = int(sys.argv[idx + 1])
    if "--verify" in sys.argv:
        verify_math(unroll)
    else:
        for line in body(unroll):
            print('        "%s\\n"' % line)

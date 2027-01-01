#!/usr/bin/env python3
"""Generate the Thumb-2 SHA-512 compression function of noxtls-lib/mdigest/sha512/noxtls_sha512.c.

A 64-bit word is a (low, high) register pair. Frame (200 bytes):

    [sp, #0..63]     the eight working variables, as eight slots of two words
    [sp, #64..191]   16-word message schedule ring buffer W[0..15]
    [sp, #192]       pointer to the chaining value

In loop 1 (rounds 0..15), r0 walks W[0..15] and r1 walks the input block; in loop 2
(rounds 16..79, 4 iterations x 16 unrolled rounds), W[0..15] is addressed directly at
constant [sp, #W_OFF + 8*idx] offsets and r0 holds &K[80] as the loop end pointer.
r12 walks the round constants K[0..79]; the other eleven registers are allocated by this
script. The working variables keep their slots and rotate through the roles a..h by
renaming; `a` and `e` of the next round are the two values a round computes, so they stay
in registers and are also stored for the rounds that read them as b, c, f and g.
The frame (working variables and 16-word schedule ring, 192 B) is cleared before return.
No branch or address depends on the block or the state.

    python3 scripts/gen_sha512_thumb2.py        prints the C lines of the assembly body
"""
SLOTS, W_OFF, CTX_OFF, FRAME = 0, 64, 192, 200
POOL = ["r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "lr"]


class Gen:
    def __init__(self):
        self.o = []
        self.free = list(POOL)

    def get(self, n=2):
        assert len(self.free) >= n, "out of registers"
        r, self.free = self.free[:n], self.free[n:]
        return r if n > 1 else r[0]

    def put(self, *regs):
        for r in regs:
            assert r not in self.free
            self.free.append(r)

    def emit(self, s):
        self.o.append(s)

    def xor_terms(self, dst, terms):
        """dst = XOR of terms, each (reg, 'lsr'|'lsl', n)."""
        r, op, n = terms[0]
        self.emit("%s %s, %s, #%d" % (op, dst, r, n))
        for r, op, n in terms[1:]:
            self.emit("eor %s, %s, %s, %s #%d" % (dst, dst, r, op, n))

    def rotr_terms(self, l, h, n):
        """terms of the low and of the high word of (h:l) rotated right by n (1..63, not 32)."""
        if n < 32:
            return [(l, "lsr", n), (h, "lsl", 32 - n)], [(h, "lsr", n), (l, "lsl", 32 - n)]
        n -= 32
        return [(h, "lsr", n), (l, "lsl", 32 - n)], [(l, "lsr", n), (h, "lsl", 32 - n)]

    def sigma(self, l, h, rots, shr=None):
        """(xl, xh) = XOR of rotations (and an optional right shift) of (h:l)."""
        xl, xh = self.get()
        lo, hi = [], []
        for n in rots:
            a, b = self.rotr_terms(l, h, n)
            lo += a
            hi += b
        if shr is not None:
            lo += [(l, "lsr", shr), (h, "lsl", 32 - shr)]
            hi += [(h, "lsr", shr)]
        self.xor_terms(xl, lo)
        self.xor_terms(xh, hi)
        return xl, xh

    def add64(self, dl, dh, sl, sh):
        self.emit("adds %s, %s, %s" % (dl, dl, sl))
        self.emit("adc %s, %s, %s" % (dh, dh, sh))

    def round(self, j, schedule, A, E, ring_base=0):
        slot = lambda v: SLOTS + 8 * ((v - j) % 8)
        if schedule:
            k = ring_base + j
            off_m2 = W_OFF + 8 * ((k + 14) & 15)
            off_m7 = W_OFF + 8 * ((k + 9) & 15)
            off_m15 = W_OFF + 8 * ((k + 1) & 15)
            off_m16 = W_OFF + 8 * k
            xl, xh = self.get()
            self.emit("ldrd %s, %s, [sp, #%d]" % (xl, xh, off_m2))
            wl, wh = self.sigma(xl, xh, [19, 61], 6)
            self.emit("ldrd %s, %s, [sp, #%d]" % (xl, xh, off_m7))
            self.add64(wl, wh, xl, xh)
            self.emit("ldrd %s, %s, [sp, #%d]" % (xl, xh, off_m15))
            sl, sh = self.sigma(xl, xh, [1, 8], 7)
            self.add64(wl, wh, sl, sh)
            self.put(sl, sh)
            self.emit("ldrd %s, %s, [sp, #%d]" % (xl, xh, off_m16))
            self.add64(wl, wh, xl, xh)
            self.put(xl, xh)
            self.emit("strd %s, %s, [sp, #%d]" % (wl, wh, off_m16))
        else:
            wl, wh = self.get()
            self.emit("ldr %s, [r1], #4" % wh)
            self.emit("ldr %s, [r1], #4" % wl)
            self.emit("rev %s, %s" % (wh, wh))
            self.emit("rev %s, %s" % (wl, wl))
            self.emit("strd %s, %s, [r0], #8" % (wl, wh))
        al, ah = A
        el, eh = E
        # T1 = h + W (the schedule word is not needed afterwards)
        tl, th = self.get()
        self.emit("ldrd %s, %s, [sp, #%d]" % (tl, th, slot(7)))
        self.add64(tl, th, wl, wh)
        self.put(wl, wh)
        # + Sigma1(e)
        xl, xh = self.sigma(el, eh, [14, 18, 41])
        self.add64(tl, th, xl, xh)
        self.put(xl, xh)
        # + Ch(e, f, g) = g ^ (e & (f ^ g)), computed in the registers of f
        fl, fh = self.get()
        gl, gh = self.get()
        self.emit("ldrd %s, %s, [sp, #%d]" % (fl, fh, slot(5)))
        self.emit("ldrd %s, %s, [sp, #%d]" % (gl, gh, slot(6)))
        for f, g, e in ((fl, gl, el), (fh, gh, eh)):
            self.emit("eor %s, %s, %s" % (f, f, g))
            self.emit("and %s, %s, %s" % (f, f, e))
            self.emit("eor %s, %s, %s" % (f, f, g))
        self.add64(tl, th, fl, fh)
        self.put(fl, fh, gl, gh, el, eh)
        # + K
        xl, xh = self.get()
        self.emit("ldrd %s, %s, [r12], #8" % (xl, xh))
        self.add64(tl, th, xl, xh)
        # new e = d + T1, in the registers of d; stored in the slot of d
        dl, dh = xl, xh
        self.emit("ldrd %s, %s, [sp, #%d]" % (dl, dh, slot(3)))
        self.add64(dl, dh, tl, th)
        self.emit("strd %s, %s, [sp, #%d]" % (dl, dh, slot(3)))
        # T1 + Sigma0(a)
        xl, xh = self.sigma(al, ah, [28, 34, 39])
        self.add64(tl, th, xl, xh)
        self.put(xl, xh)
        # + Maj(a, b, c) = (a & b) | (c & (a | b)), computed in the registers of c
        bl, bh = self.get()
        cl, ch = self.get()
        x = self.get(1)
        self.emit("ldrd %s, %s, [sp, #%d]" % (bl, bh, slot(1)))
        self.emit("ldrd %s, %s, [sp, #%d]" % (cl, ch, slot(2)))
        for a, b, c in ((al, bl, cl), (ah, bh, ch)):
            self.emit("orr %s, %s, %s" % (x, a, b))
            self.emit("and %s, %s, %s" % (c, c, x))
            self.emit("and %s, %s, %s" % (b, a, b))
            self.emit("orr %s, %s, %s" % (c, c, b))
        self.add64(tl, th, cl, ch)
        self.put(bl, bh, cl, ch, x, al, ah)
        # new a = T1 + T2, stored in the slot of h
        self.emit("strd %s, %s, [sp, #%d]" % (tl, th, slot(7)))
        return (tl, th), (dl, dh)

    def eight(self, schedule, ring_base=0):
        A = self.get()
        E = self.get()
        self.emit("ldrd %s, %s, [sp, #%d]" % (A[0], A[1], SLOTS))
        self.emit("ldrd %s, %s, [sp, #%d]" % (E[0], E[1], SLOTS + 32))
        for j in range(8):
            A, E = self.round(j, schedule, A, E, ring_base=ring_base)
        self.put(*A)
        self.put(*E)
        assert sorted(self.free) == sorted(POOL)


def body():
    g = Gen()
    e = g.emit
    e("push {r4-r11, lr}")
    e("sub sp, sp, #%d" % FRAME)
    e("str r0, [sp, #%d]" % CTX_OFF)
    e("mov r12, r2")
    for i in range(8):
        e("ldrd r2, r3, [r0, #%d]" % (8 * i))
        e("strd r2, r3, [sp, #%d]" % (SLOTS + 8 * i))
    e("add r0, sp, #%d" % W_OFF)
    e("1:")
    g.eight(False)
    e("add r2, sp, #%d" % (W_OFF + 128))
    e("cmp r0, r2")
    e("bne 1b")
    e("add r0, r12, #512")
    e("2:")
    g.eight(True, ring_base=0)
    g.eight(True, ring_base=8)
    e("cmp r12, r0")
    e("bne 2b")
    e("ldr r0, [sp, #%d]" % CTX_OFF)
    for i in range(8):
        e("ldrd r2, r3, [r0, #%d]" % (8 * i))
        e("ldrd r4, r5, [sp, #%d]" % (SLOTS + 8 * i))
        e("adds r2, r2, r4")
        e("adc r3, r3, r5")
        e("strd r2, r3, [r0, #%d]" % (8 * i))
    # wipe the working variables and the 16-word schedule ring (192 bytes)
    e("movs r2, #0")
    e("movs r3, #0")
    e("mov r12, sp")
    e("add lr, sp, #%d" % (W_OFF + 128))
    e("3:")
    e("strd r2, r3, [r12], #8")
    e("strd r2, r3, [r12], #8")
    e("cmp r12, lr")
    e("bne 3b")
    e("add sp, sp, #%d" % FRAME)
    e("pop {r4-r11, pc}")
    return g.o


if __name__ == "__main__":
    for line in body():
        print('        "%s\\n"' % line)

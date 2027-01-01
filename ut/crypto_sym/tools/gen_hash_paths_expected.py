#!/usr/bin/env python3
"""Expected values of ut/crypto_sym/crypto_sym_hash_paths_test.c, from Python hashlib.

For every algorithm: messages of every length 0..600 (byte i of the message of length n is
(131 i + 17 n + 5) mod 256); the digests (SHAKE: 1 + (n mod 97) output bytes) are folded into
one FNV-1a 32-bit value. Prints the table for the test source.
"""
import hashlib

ALGS = ["sha256", "sha384", "sha512", "sha3_224", "sha3_256", "sha3_384", "sha3_512", "shake_128", "shake_256"]

for name in ALGS:
    acc = 0x811C9DC5
    for n in range(601):
        msg = bytes((131 * i + 17 * n + 5) & 0xFF for i in range(n))
        h = hashlib.new(name, msg)
        dig = h.digest(1 + n % 97) if name.startswith("shake") else h.digest()
        for b in dig:
            acc = ((acc ^ b) * 16777619) & 0xFFFFFFFF
    print("    0x%08XU, /* %s */" % (acc, name))

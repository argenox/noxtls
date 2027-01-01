#!/usr/bin/env python3
"""Generate ut/ecc_p256/ecc_p256_vectors.h for ecc_p256_test.c.

Sources (not in the repository; pass their directory with --vectors):
  NIST CAVP "186-4ecdsatestvectors" (SigVer.rsp, SigGen.txt, KeyPair.rsp, PKV.rsp), P-256 sections
  NIST CAVP "ecccdhtestvectors" (KAS_ECC_CDH_PrimitiveTest.txt), P-256 section
  Project Wycheproof ecdsa_secp256r1_sha256_test.json and ecdh_secp256r1_ecpoint_test.json
      (Apache-2.0, https://github.com/C2SP/wycheproof)

Layout expected under --vectors:
  ecdsa/186-4ecdsatestvectors/{SigVer.rsp,SigGen.txt,KeyPair.rsp,PKV.rsp}
  cdh/KAS_ECC_CDH_PrimitiveTest.txt
  ecdsa_secp256r1_sha256_test.json, ecdh_secp256r1_ecpoint_test.json

The header also carries the SHA-256 fingerprint of a pseudo-random sequence of scalar
multiplications computed here with Python integers (an implementation independent of
the library); the test recomputes it through the public API.

Usage: python3 -I ut/ecc_p256/gen_ecc_p256_vectors.py --vectors <dir> [--out <header>]
"""

import argparse
import hashlib
import json
import os
import re

P = 2**256 - 2**224 + 2**192 + 2**96 - 1
A = P - 3
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
G = (GX, GY)
HASHES = {'SHA-256': 'sha256', 'SHA-384': 'sha384', 'SHA-512': 'sha512'}
FP_STEPS = 48
MASK64 = (1 << 64) - 1

# Wycheproof ECDSA flags that test the arithmetic (not the DER decoder).
ECDSA_FLAGS = {'SpecialCaseHash', 'ArithmeticError', 'InvalidSignature', 'EdgeCasePublicKey', 'ModularInverse',
               'ValidSignature', 'RangeCheck', 'SmallRandS', 'PointDuplication', 'IntegerOverflow',
               'EdgeCaseShamirMultiplication'}


def ec_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1 + A) * pow(2 * y1, -1, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)


def ec_mul(k, pt):
    acc = None
    while k:
        if k & 1:
            acc = ec_add(acc, pt)
        pt = ec_add(pt, pt)
        k >>= 1
    return acc


class SplitMix:
    def __init__(self, seed):
        self.s = seed

    def next(self):
        self.s = (self.s + 0x9E3779B97F4A7C15) & MASK64
        z = self.s
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK64
        return z ^ (z >> 31)

    def scalar(self, mode):
        """32 octets big-endian; mirrors fp_scalar() of ecc_p256_test.c."""
        raw = bytearray()
        for _ in range(4):
            raw += self.next().to_bytes(8, 'big')
        small = raw[31] | (raw[30] << 8)
        if mode == 1:
            return small
        if mode == 2:
            return N - small
        if mode == 3:
            return (1 << 256) - 1 - small
        if mode == 4:
            return N + small
        if mode == 5:
            return int.from_bytes(raw, 'big') >> 136
        return int.from_bytes(raw, 'big')


def enc(pt):
    if pt is None:
        return bytes(64)
    return pt[0].to_bytes(32, 'big') + pt[1].to_bytes(32, 'big')


def fingerprint():
    rng = SplitMix(0x5032353646415354)
    h = hashlib.sha256()
    pt = G
    for i in range(FP_STEPS):
        k = rng.scalar(i % 8)
        k2 = rng.scalar((i // 8) % 8)
        r1 = ec_mul(k, pt)
        r2 = ec_mul(k, G)
        r3 = ec_add(ec_mul(k2, G), ec_mul(k, pt))
        h.update(enc(r1))
        h.update(enc(r2))
        h.update(enc(r3))
        pt = r1 if r1 is not None else G
    return h.hexdigest()


def h64(x):
    return x.lower().rjust(64, '0')


def records(path, want):
    sec = None
    cur = {}
    with open(path, encoding='latin-1') as fh:
        for line in fh:
            line = line.strip()
            m = re.match(r'^\[(.+)\]$', line)
            if m:
                if cur and sec and want(sec):
                    yield sec, cur
                cur = {}
                if re.match(r'^[PKB]-\d+', m.group(1)):
                    sec = m.group(1)
                continue
            if not line or line.startswith('#'):
                if cur and sec and want(sec):
                    yield sec, cur
                cur = {}
                continue
            if '=' in line:
                key, value = [s.strip() for s in line.split('=', 1)]
                cur[key] = value
    if cur and sec and want(sec):
        yield sec, cur


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--vectors', required=True)
    ap.add_argument('--out', default=os.path.join(os.path.dirname(os.path.abspath(__file__)), 'ecc_p256_vectors.h'))
    args = ap.parse_args()
    v = args.vectors
    e = os.path.join(v, 'ecdsa', '186-4ecdsatestvectors')
    out = []
    count = {}

    def add(kind, line):
        out.append('%s %s' % (kind, line))
        count[kind] = count.get(kind, 0) + 1

    for sec, r in records(os.path.join(e, 'SigVer.rsp'), lambda s: s.startswith('P-256,')):
        hn = sec.split(',')[1]
        if 'Result' not in r or hn not in HASHES:
            continue
        dg = hashlib.new(HASHES[hn], bytes.fromhex(r['Msg'])).hexdigest()
        add('SIGVER', '%s %s %s %s %s %s' % (dg, h64(r['Qx']), h64(r['Qy']), h64(r['R']), h64(r['S']), r['Result'][0]))
    for sec, r in records(os.path.join(e, 'SigGen.txt'), lambda s: s == 'P-256,SHA-256'):
        if 'k' not in r:
            continue
        dg = hashlib.sha256(bytes.fromhex(r['Msg'])).hexdigest()
        add('SIGGEN', '%s %s %s %s %s %s %s' % (dg, h64(r['d']), h64(r['Qx']), h64(r['Qy']), h64(r['k']), h64(r['R']), h64(r['S'])))
    for sec, r in records(os.path.join(e, 'KeyPair.rsp'), lambda s: s == 'P-256'):
        if 'd' in r:
            add('KEYPAIR', '%s %s %s' % (h64(r['d']), h64(r['Qx']), h64(r['Qy'])))
    for sec, r in records(os.path.join(e, 'PKV.rsp'), lambda s: s == 'P-256'):
        if 'Result' in r:
            add('PKV', '%s %s %s' % (h64(r['Qx']), h64(r['Qy']), r['Result'][0]))
    for sec, r in records(os.path.join(v, 'cdh', 'KAS_ECC_CDH_PrimitiveTest.txt'), lambda s: s == 'P-256'):
        if 'ZIUT' in r:
            add('CDH', '%s %s %s %s %s %s' % (h64(r['QCAVSx']), h64(r['QCAVSy']), h64(r['dIUT']), h64(r['QIUTx']),
                                               h64(r['QIUTy']), h64(r['ZIUT'])))
    with open(os.path.join(v, 'ecdsa_secp256r1_sha256_test.json')) as fh:
        d = json.load(fh)
    for g in d['testGroups']:
        wx = int(g['publicKey']['wx'], 16)
        wy = int(g['publicKey']['wy'], 16)
        for t in g['tests']:
            if not (set(t['flags']) & ECDSA_FLAGS) or len(t['sig']) > 240 or not t['sig']:
                continue
            dg = hashlib.sha256(bytes.fromhex(t['msg'])).hexdigest()
            add('WECDSA', '%d %064x %064x %s %s %s' % (t['tcId'], wx, wy, dg, t['sig'], t['result'][0]))
    with open(os.path.join(v, 'ecdh_secp256r1_ecpoint_test.json')) as fh:
        d = json.load(fh)
    doubling = 0
    for g in d['testGroups']:
        for t in g['tests']:
            pub = t['public']
            if len(pub) != 130 or not pub.startswith('04'):
                continue
            if t['flags'] == ['EdgeCaseDoubling']:
                doubling += 1
                if doubling % 8 != 1:
                    continue
            add('WECDH', '%d %s %064x %s %s' % (t['tcId'], pub[2:], int(t['private'], 16), t['shared'] or '-', t['result'][0]))

    lines = [
        '/*****************************************************************************',
        '* Copyright (c) [2019] - [2026], Argenox Technologies LLC',
        '* All rights reserved.',
        '* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial',
        '*',
        '*',
        '* This file is part of the NoxTLS Library.',
        '*',
        '* Licensed under the GNU General Public License v2.0 or later,',
        '* or alternatively under a commercial license from',
        '* Argenox Technologies LLC.',
        '*',
        '* See the LICENSE file in the project root for full details.',
        '* CONTACT: info@argenox.com',
        '*',
        '*',
        '* File:    ecc_p256_vectors.h',
        '* Summary: secp256r1 test vectors for ecc_p256_test.c (generated, do not edit)',
        '*',
        '*',
        '*****************************************************************************/',
        '',
        '/* Generated by ut/ecc_p256/gen_ecc_p256_vectors.py from',
        ' *   NIST CAVP 186-4 ECDSA test vectors (SigVer SHA-256/384/512, SigGen SHA-256, KeyPair, PKV)',
        ' *   NIST CAVP ECC CDH primitive test vectors (KAS_ECC_CDH_PrimitiveTest)',
        ' *   Project Wycheproof v0.9rc5 ecdsa_secp256r1_sha256_test and ecdh_secp256r1_ecpoint_test',
        ' *   (Apache License 2.0): the arithmetic test cases; malformed DER encodings, compressed',
        ' *   points and 7 of 8 "EdgeCaseDoubling" cases are left out.',
        ' * One record per string: kind, then hexadecimal fields (see ecc_p256_test.c).',
        ' * Records: %s. */' % ', '.join('%s %d' % kv for kv in count.items()),
        '',
        '#ifndef ECC_P256_VECTORS_H_',
        '#define ECC_P256_VECTORS_H_',
        '',
        '/* SHA-256 over the outputs of the pseudo-random scalar multiplication sequence of',
        ' * test_fingerprint(), computed with Python integers by the generator. */',
        '#define ECC_P256_FP_STEPS %dU' % FP_STEPS,
        '#define ECC_P256_FP_SHA256 "%s"' % fingerprint(),
        '',
        'static const char *const s_p256_vectors[] = {',
    ]
    lines += ['    "%s",' % rec for rec in out]
    lines += ['};', '', '#endif /* ECC_P256_VECTORS_H_ */', '']
    with open(args.out, 'w', encoding='utf-8', newline='\n') as fh:
        fh.write('\n'.join(lines))
    print(count, 'bytes', sum(len(x) for x in lines))


if __name__ == '__main__':
    main()

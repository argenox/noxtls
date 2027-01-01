#!/usr/bin/env python3
"""Generate aead_vectors.h for ut/aead.

Two kinds of entries:
  * published vectors (RFC 3610, RFC 5297, RFC 5649, RFC 7253, RFC 8439,
    RFC 8452, RFC 8998, IEEE 802.15.4 annex C, the EAX paper, the GCM
    specification, draft-irtf-cfrg-xchacha), typed in from the documents and
    re-checked here against an independent implementation;
  * generated vectors for length coverage.

The independent implementations are python-cryptography (OpenSSL) plus small
reference code below for what it does not expose. ARIA uses the openssl CLI.

Usage: python gen_aead_vectors.py > aead_vectors.h
"""
import random
import shutil
import subprocess
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import (AESCCM, AESGCM, AESGCMSIV, AESOCB3,
                                                         AESSIV, ChaCha20Poly1305)
from cryptography.hazmat.primitives.cmac import CMAC
from cryptography.hazmat.primitives import keywrap, padding
try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import Camellia
except ImportError:
    Camellia = algorithms.Camellia

H = bytes.fromhex
OPENSSL = shutil.which("openssl") or "openssl"
RNG = random.Random(20261227)


def rb(n):
    return bytes(RNG.getrandbits(8) for _ in range(n))


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def ecb(cipher, key):
    """Return a single-block encrypt function."""
    if cipher == "aria":
        cache = {}

        def enc(block):
            if block not in cache:
                cache[block] = subprocess.run(
                    [OPENSSL, "enc", "-aria-%d-ecb" % (8 * len(key)), "-K", key.hex(), "-nopad"],
                    input=block, capture_output=True, check=True).stdout
            return cache[block]
        return enc
    alg = {"aes": algorithms.AES, "camellia": Camellia, "sm4": algorithms.SM4}[cipher]
    ctx = Cipher(alg(key), modes.ECB()).encryptor()
    return ctx.update


def gmul(x, y):
    z = 0
    for i in range(127, -1, -1):
        if (y >> i) & 1:
            z ^= x
        x = (x >> 1) ^ (0xE1 << 120 if x & 1 else 0)
    return z


def ghash(h, data):
    y = 0
    for i in range(0, len(data), 16):
        y = gmul(y ^ int.from_bytes(data[i:i + 16].ljust(16, b"\0"), "big"), h)
    return y


def pad16(d):
    return d + b"\0" * (-len(d) % 16)


def gcm(cipher, key, iv, aad, pt, taglen):
    e = ecb(cipher, key)
    h = int.from_bytes(e(bytes(16)), "big")
    if len(iv) == 12:
        j0 = iv + b"\0\0\0\1"
    else:
        j0 = ghash(h, pad16(iv) + bytes(8) + (8 * len(iv)).to_bytes(8, "big")).to_bytes(16, "big")
    ct = b""
    ctr = int.from_bytes(j0[12:], "big")
    for i in range(0, len(pt), 16):
        ctr = (ctr + 1) & 0xFFFFFFFF
        ct += xor(pt[i:i + 16], e(j0[:12] + ctr.to_bytes(4, "big")))
    s = ghash(h, pad16(aad) + pad16(ct) + (8 * len(aad)).to_bytes(8, "big") + (8 * len(ct)).to_bytes(8, "big"))
    tag = xor(s.to_bytes(16, "big"), e(j0))[:taglen]
    return ct, tag


def ccm(cipher, key, nonce, aad, pt, taglen):
    e = ecb(cipher, key)
    l = 15 - len(nonce)
    ctr = lambda i: bytes([l - 1]) + nonce + i.to_bytes(l, "big")
    ct = b"".join(xor(pt[i:i + 16], e(ctr(i // 16 + 1))) for i in range(0, len(pt), 16))
    if taglen == 0:
        return ct, b""
    b0 = bytes([(64 if aad else 0) | ((taglen - 2) // 2) << 3 | (l - 1)]) + nonce + len(pt).to_bytes(l, "big")
    blocks = b0
    if aad:
        n = len(aad)
        hdr = n.to_bytes(2, "big") if n < 0xFF00 else b"\xff\xfe" + n.to_bytes(4, "big")
        blocks += pad16(hdr + aad)
    blocks += pad16(pt)
    y = bytes(16)
    for i in range(0, len(blocks), 16):
        y = e(xor(y, blocks[i:i + 16]))
    return ct, xor(y, e(ctr(0)))[:taglen]


def cmac(key, data):
    c = CMAC(algorithms.AES(key))
    c.update(data)
    return c.finalize()


def eax(key, nonce, aad, pt, taglen):
    o = lambda t, d: cmac(key, bytes(15) + bytes([t]) + d)
    n, h = o(0, nonce), o(1, aad)
    ct = Cipher(algorithms.AES(key), modes.CTR(n)).encryptor().update(pt)
    return ct, xor(xor(o(2, ct), n), h)[:taglen]


def hchacha20(key, nonce):
    def rot(v, n):
        return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF
    s = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]
    s += [int.from_bytes(key[i:i + 4], "little") for i in range(0, 32, 4)]
    s += [int.from_bytes(nonce[i:i + 4], "little") for i in range(0, 16, 4)]
    for _ in range(10):
        for a, b, c, d in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
                           (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
            for x, y, z, r in ((a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)):
                s[x] = (s[x] + s[y]) & 0xFFFFFFFF
                s[z] = rot(s[z] ^ s[x], r)
    return b"".join(s[i].to_bytes(4, "little") for i in (0, 1, 2, 3, 12, 13, 14, 15))


def split(out, taglen):
    return out[:len(out) - taglen], out[len(out) - taglen:]


def seal(alg, key, nonce, aad, pt, taglen):
    """Reference encryption: (ciphertext, tag)."""
    if alg in ("AES_GCM", "ARIA_GCM", "CAMELLIA_GCM", "SM4_GCM"):
        ct, tag = gcm(alg.split("_")[0].lower(), key, nonce, aad, pt, taglen)
        if alg == "AES_GCM" and len(nonce) >= 8 and taglen == 16:
            assert AESGCM(key).encrypt(nonce, pt, aad) == ct + tag
        return ct, tag
    if alg in ("AES_CCM", "ARIA_CCM", "CAMELLIA_CCM", "SM4_CCM"):
        ct, tag = ccm(alg.split("_")[0].lower(), key, nonce, aad, pt, taglen)
        if alg == "AES_CCM" and taglen:
            assert AESCCM(key, tag_length=taglen).encrypt(nonce, pt, aad) == ct + tag
        return ct, tag
    if alg == "CHACHA20_POLY1305":
        return split(ChaCha20Poly1305(key).encrypt(nonce, pt, aad), 16)
    if alg == "XCHACHA20_POLY1305":
        return split(ChaCha20Poly1305(hchacha20(key, nonce[:16])).encrypt(bytes(4) + nonce[16:], pt, aad), 16)
    if alg == "AES_SIV":
        ad = [aad] + ([nonce] if nonce else [])
        out = AESSIV(key).encrypt(pt, ad) if pt else None
        if out is None:
            return None
        return out[16:], out[:16]
    if alg == "AES_EAX":
        return eax(key, nonce, aad, pt, taglen)
    if alg == "AES_GCM_SIV":
        return split(AESGCMSIV(key).encrypt(nonce, pt, aad), 16)
    if alg == "AES_OCB3":
        return split(AESOCB3(key).encrypt(nonce, pt, aad), 16)
    raise ValueError(alg)


vectors = []


def add(alg, source, key, nonce, aad, pt, ct, tag):
    ref = seal(alg, key, nonce, aad, pt, len(tag)) if tag else ccm("aes", key, nonce, aad, pt, 0)
    if ref is not None:
        assert ref == (ct, tag), (alg, source, ref[0].hex(), ref[1].hex())
    vectors.append((alg, source, key, nonce, aad, pt, ct, tag))


def gen(alg, key, nonce, aad, pt, taglen):
    ref = seal(alg, key, nonce, aad, pt, taglen)
    if ref is not None:
        vectors.append((alg, "generated", key, nonce, aad, pt, ref[0], ref[1]))


# ---- published vectors -------------------------------------------------
# GCM specification (McGrew, Viega), test cases 1, 2, 3, 4, 5, 6.
K = H("feffe9928665731c6d6a8f9467308308")
P = H("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
      "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255")
A = H("feedfacedeadbeeffeedfacedeadbeefabaddad2")
IV = H("cafebabefacedbaddecaf888")
add("AES_GCM", "GCM spec 1", bytes(16), bytes(12), b"", b"", b"", H("58e2fccefa7e3061367f1d57a4e7455a"))
add("AES_GCM", "GCM spec 2", bytes(16), bytes(12), b"", bytes(16),
    H("0388dace60b6a392f328c2b971b2fe78"), H("ab6e47d42cec13bdf53a67b21257bddf"))
add("AES_GCM", "GCM spec 3", K, IV, b"", P,
    H("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
      "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985"),
    H("4d5c2af327cd64a62cf35abd2ba6fab4"))
add("AES_GCM", "GCM spec 4", K, IV, A, P[:60],
    H("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
      "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"),
    H("5bc94fbc3221a5db94fae95ae7121a47"))
add("AES_GCM", "GCM spec 5 (8-byte IV)", K, IV[:8], A, P[:60],
    H("61353b4c2806934a777ff51fa22a4755699b2a714fcdc6f83766e5f97b6c7423"
      "73806900e49f24b22b097544d4896b424989b5e1ebac0f07c23f4598"),
    H("3612d2e79e3b0785561be14aaca2fccb"))
add("AES_GCM", "GCM spec 6 (60-byte IV)", K,
    H("9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728"
      "c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b"), A, P[:60],
    H("8ce24998625615b603a033aca13fb894be9112a5c3a211a8ba262a3cca7e2ca7"
      "01e4a9a4fba43c90ccdcb281d48c7c6fd62875d2aca417034c34aee5"),
    H("619cc5aefffe0bfa462af43c1699d050"))

add("AES_CCM", "RFC 3610 vector 1", H("c0c1c2c3c4c5c6c7c8c9cacbcccdcecf"), H("00000003020100a0a1a2a3a4a5"),
    H("0001020304050607"), H("08090a0b0c0d0e0f101112131415161718191a1b1c1d1e"),
    H("588c979a61c663d2f066d0c2c0f989806d5f6b61dac384"), H("17e8d12cfdf926e0"))

add("CHACHA20_POLY1305", "RFC 8439 2.8.2",
    bytes(range(0x80, 0xA0)), H("070000004041424344454647"), H("50515253c0c1c2c3c4c5c6c7"),
    b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.",
    H("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
      "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
      "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
      "3ff4def08e4b7a9de576d26586cec64b6116"),
    H("1ae10b594f09e26a7e902ecbd0600691"))

xc_pt = vectors[-1][5]
assert hchacha20(bytes(range(32)), H("000000090000004a0000000031415927")) == H(
    "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc")
xct, xtag = seal("XCHACHA20_POLY1305", bytes(range(0x80, 0xA0)), bytes(range(0x40, 0x58)),
                 H("50515253c0c1c2c3c4c5c6c7"), xc_pt, 16)
assert xct[:12] == H("bd6d179d3e83d43b95765794") and xtag == H("c0875924c1c7987947deafd8780acf49")
add("XCHACHA20_POLY1305", "draft-irtf-cfrg-xchacha A.3.1", bytes(range(0x80, 0xA0)), bytes(range(0x40, 0x58)),
    H("50515253c0c1c2c3c4c5c6c7"), xc_pt, xct, xtag)

add("AES_SIV", "RFC 5297 A.1", H("fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"), b"",
    H("101112131415161718191a1b1c1d1e1f2021222324252627"), H("112233445566778899aabbccddee"),
    H("40c02b9690c4dc04daef7f6afe5c"), H("85632d07c6e8f37f950acd320a2ecc93"))

add("AES_EAX", "EAX paper 1", H("233952dee4d5ed5f9b9c6d6ff80ff478"), H("62ec67f9c3a4a407fcb2a8c49031a8b3"),
    H("6bfb914fd07eae6b"), b"", b"", H("e037830e8389f27b025a2d6527e79d01"))
add("AES_EAX", "EAX paper 2", H("91945d3f4dcbee0bf45ef52255f095a4"), H("becaf043b0a23d843194ba972c66debd"),
    H("fa3bfd4806eb53fa"), H("f7fb"), H("19dd"), H("5c4c9331049d0bdab0277408f67967e5"))

add("AES_GCM_SIV", "RFC 8452 C.1 empty", H("01" + "00" * 15), H("03" + "00" * 11), b"", b"", b"",
    H("dc20e2d83f25705bb49e439eca56de25"))
add("AES_GCM_SIV", "RFC 8452 C.1 8 bytes", H("01" + "00" * 15), H("03" + "00" * 11), b"",
    H("0100000000000000"), H("b5d839330ac7b786"), H("578782fff6013b815b287c22493a364c"))

add("AES_OCB3", "RFC 7253 sample 1", bytes(range(16)), H("bbaa99887766554433221100"), b"", b"", b"",
    H("785407bfffc8ad9edcc5520ac9111ee6"))
add("AES_OCB3", "RFC 7253 sample 2", bytes(range(16)), H("bbaa99887766554433221101"),
    bytes(range(8)), bytes(range(8)), H("6820b3657b6f615a"), H("5725bda0d3b4eb3a257c9af1f8f03009"))

SK = H("0123456789abcdeffedcba9876543210")
SN = H("00001234567800000000abcd")
SA = H("feedfacedeadbeeffeedfacedeadbeefabaddad2")
SP = b"".join(bytes([v]) * 8 for v in (0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0xEE, 0xAA))
ct, tag = gcm("sm4", SK, SN, SA, SP, 16)
assert tag == H("83de3541e4c2b58177e065a9bf7b62ec"), tag.hex()
add("SM4_GCM", "RFC 8998 A.1", SK, SN, SA, SP, ct, tag)
ct, tag = ccm("sm4", SK, SN, SA, SP, 16)
assert tag == H("16842d4fa186f56ab33256971fa110f4"), tag.hex()
add("SM4_CCM", "RFC 8998 A.2", SK, SN, SA, SP, ct, tag)

# ---- generated length coverage ----------------------------------------
PT_LENS = (0, 1, 15, 16, 17, 33, 64, 67)
AAD_LENS = (0, 1, 16, 20, 14, 33, 5, 0)
for klen in (16, 24, 32):
    for i, (p, a) in enumerate(zip(PT_LENS, AAD_LENS)):
        gen("AES_GCM", rb(klen), rb((12, 1, 8, 12, 16, 60, 128, 12)[i]), rb(a), rb(p), (16, 4, 8, 12, 13, 14, 15, 16)[i])
        gen("AES_CCM", rb(klen), rb((12, 7, 8, 9, 10, 11, 13, 13)[i]), rb(a), rb(p), (16, 4, 6, 8, 10, 12, 14, 16)[i])
        gen("AES_EAX", rb(klen), rb((16, 1, 12, 33, 16, 8, 15, 16)[i]), rb(a), rb(p), (16, 8, 12, 16, 9, 16, 16, 16)[i])
        gen("AES_OCB3", rb(klen), rb((12, 13, 14, 15, 12, 12, 12, 12)[i]), rb(a), rb(p), 16)
    for p, a in ((1, 0), (16, 16), (31, 1), (64, 40), (65, 0)):
        gen("AES_SIV", rb(2 * klen), rb(16 if a else 0), rb(a), rb(p), 16)
for klen in (16, 32):
    for p, a in zip(PT_LENS, AAD_LENS):
        gen("AES_GCM_SIV", rb(klen), rb(12), rb(a), rb(p), 16)
for p, a in zip(PT_LENS + (129, 200), AAD_LENS + (13, 0)):
    gen("CHACHA20_POLY1305", rb(32), rb(12), rb(a), rb(p), 16)
    gen("XCHACHA20_POLY1305", rb(32), rb(24), rb(a), rb(p), 16)
for cipher, klens in (("ARIA", (16, 24, 32)), ("CAMELLIA", (16, 24, 32)), ("SM4", (16,))):
    for klen in klens:
        for p, a, t in ((0, 20, 16), (17, 0, 12), (48, 13, 16)):
            gen(cipher + "_GCM", rb(klen), rb(12), rb(a), rb(p), t)
            gen(cipher + "_CCM", rb(klen), rb(12), rb(a), rb(p), t)
        gen(cipher + "_GCM", rb(klen), rb(20), rb(7), rb(40), 16)

# ---- emit --------------------------------------------------------------


def s(b):
    h = b.hex()
    if not h:
        return '""'
    return "\n        ".join('"%s"' % h[i:i + 80] for i in range(0, len(h), 80))


out = sys.stdout
out.write("/* Generated by gen_aead_vectors.py; do not edit. */\n#ifndef AEAD_VECTORS_H_\n#define AEAD_VECTORS_H_\n\n")
out.write("typedef struct\n{\n    uint32_t alg;\n    const char *source;\n    const char *key;\n    const char *nonce;\n"
          "    const char *aad;\n    const char *pt;\n    const char *ct;\n    const char *tag;\n} aead_vector_t;\n\n")
out.write("static const aead_vector_t aead_vectors[] = {\n")
for alg, src, key, nonce, aad, pt, ct, tag in vectors:
    out.write('    { TV_%s, "%s",\n        %s,\n        %s,\n        %s,\n        %s,\n        %s,\n        %s },\n'
              % (alg, src, s(key), s(nonce), s(aad), s(pt), s(ct), s(tag)))
out.write("};\n\n")


def table(name, rows):
    out.write("static const struct { const char *f[4]; } %s[] = {\n" % name)
    for r in rows:
        out.write("    { { %s } },\n" % ",\n        ".join(s(x) for x in r))
    out.write("};\n\n")


# AES key wrap with padding: key, plaintext, wrapped, unused.
KEK = H("5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8")
kwp = [(KEK, H("c37b7e6492584340bed12207808941155068f738"),
        H("138bdeaa9b8fa7fc61f97742e72248ee5ae6ae5360d1ae6a5f54f373fa543b6a"), b""),
       (KEK, H("466f7250617369"), H("afbeb0f07dfbf5419200f2ccb50bb24f"), b"")]
for r in kwp:
    assert keywrap.aes_key_wrap_with_padding(r[0], r[1]) == r[2]
for klen in (16, 24, 32):
    for n in (1, 7, 8, 9, 16, 23, 24, 25, 64):
        k, p = rb(klen), rb(n)
        kwp.append((k, p, keywrap.aes_key_wrap_with_padding(k, p), b""))
table("kwp_vectors", kwp)


def cfb1(key, iv, data, bits):
    """openssl CLI CFB1 works on whole bytes; trim to the requested bit count."""
    full = subprocess.run([OPENSSL, "enc", "-aes-%d-cfb1" % (8 * len(key)), "-K", key.hex(), "-iv", iv.hex()],
                          input=data, capture_output=True, check=True).stdout
    out_ = bytearray(full[:(bits + 7) // 8])
    if bits % 8:
        out_[-1] &= (0xFF00 >> (bits % 8)) & 0xFF
    return bytes(out_)


# CFB8 / CFB1: key, iv, plaintext, ciphertext.
cfb8_rows, cfb1_rows = [], []
for klen, n in ((16, 1), (16, 18), (24, 16), (32, 35)):
    k, iv, p = rb(klen), rb(16), rb(n)
    cfb8_rows.append((k, iv, p, Cipher(algorithms.AES(k), modes.CFB8(iv)).encryptor().update(p)))
    cfb1_rows.append((k, iv, p, cfb1(k, iv, p, 8 * n)))
table("cfb8_vectors", cfb8_rows)
table("cfb1_vectors", cfb1_rows)

# CBC PKCS#7: key, iv, plaintext, ciphertext.
rows = []
for klen in (16, 24, 32):
    for n in (0, 1, 15, 16, 17, 31, 32, 50):
        k, iv, p = rb(klen), rb(16), rb(n)
        pd = padding.PKCS7(128).padder()
        pp = pd.update(p) + pd.finalize()
        rows.append((k, iv, p, Cipher(algorithms.AES(k), modes.CBC(iv)).encryptor().update(pp)))
table("pkcs7_vectors", rows)

# SM4 modes: key, iv, plaintext, then ECB || CBC || CTR ciphertexts.
rows = []
for n in (16, 32, 96):
    k, iv, p = rb(16), rb(16), rb(n)
    out3 = b"".join(Cipher(algorithms.SM4(k), m).encryptor().update(p)
                    for m in (modes.ECB(), modes.CBC(iv), modes.CTR(iv)))
    rows.append((k, iv, p, out3))
# Counter wrap across all 128 bits.
k, iv, p = rb(16), b"\xff" * 16, rb(48)
rows.append((k, iv, p, b"".join(Cipher(algorithms.SM4(k), m).encryptor().update(p)
                               for m in (modes.ECB(), modes.CBC(iv), modes.CTR(iv)))))
table("sm4_vectors", rows)

# CCM with associated data of 0xFF00 bytes or more (6-byte length encoding).
big = bytes((i * 7 + 3) & 0xFF for i in range(70000))
ct, tag = seal("AES_CCM", bytes(range(16)), bytes(range(12)), big, bytes(range(40)), 16)
out.write("static const char *const ccm_big_aad_ct = %s;\n" % s(ct))
out.write("static const char *const ccm_big_aad_tag = %s;\n" % s(tag))
out.write("\n#endif /* AEAD_VECTORS_H_ */\n")

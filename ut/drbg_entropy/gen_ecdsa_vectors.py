#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
"""Generate ecdsa_rfc6979_vectors.h.

Deterministic signatures come from python-ecdsa and are cross-checked against the
OpenSSL 3 command line (nonce-type 1); secp192k1 and secp224k1, which python-ecdsa
lacks, come from OpenSSL only. A few values of RFC 6979 appendix A.2 are asserted.
Hedged signatures follow draft-irtf-cfrg-det-sigs-with-noise section 4, computed here.

    python gen_ecdsa_vectors.py > ecdsa_rfc6979_vectors.h
"""
import hashlib
import hmac
import os
import subprocess
import sys
import tempfile

import ecdsa
from ecdsa.util import sigdecode_der

OPENSSL = os.environ.get("OPENSSL", "openssl")

# RFC 6979 A.2.3 .. A.2.7 private keys.
RFC_KEYS = {
    "secp192r1": "6FAB034934E4C0FC9AE67F5B5659A9D7D1FEFD187EE09FD4",
    "secp224r1": "F220266E1105BFE3083E03EC7A3A654651F45E37167E88600BF257C1",
    "secp256r1": "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721",
    "secp384r1": "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5",
    "secp521r1": "00FAD06DAA62BA3B25D2FB40133DA757205DE67F5BB0018FEE8C86E1B68C7E75CAA896EB32F1F47C70855836A6D16FCC"
                 "1466F6D8FBEC67DB89EC0C08B0E996B83538",
}
# name: (noxtls curve id, coordinate size, python-ecdsa curve)
CURVES = {
    "secp192r1": ("NOXTLS_ECC_SECP192R1", 24, ecdsa.NIST192p),
    "secp224r1": ("NOXTLS_ECC_SECP224R1", 28, ecdsa.NIST224p),
    "secp256r1": ("NOXTLS_ECC_SECP256R1", 32, ecdsa.NIST256p),
    "secp384r1": ("NOXTLS_ECC_SECP384R1", 48, ecdsa.NIST384p),
    "secp521r1": ("NOXTLS_ECC_SECP521R1", 66, ecdsa.NIST521p),
    "brainpoolP256r1": ("NOXTLS_ECC_BP256R1", 32, ecdsa.BRAINPOOLP256r1),
    "brainpoolP384r1": ("NOXTLS_ECC_BP384R1", 48, ecdsa.BRAINPOOLP384r1),
    "brainpoolP512r1": ("NOXTLS_ECC_BP512R1", 64, ecdsa.BRAINPOOLP512r1),
    "secp192k1": ("NOXTLS_ECC_SECP192K1", 24, None),
    "secp224k1": ("NOXTLS_ECC_SECP224K1", 28, None),
    "secp256k1": ("NOXTLS_ECC_SECP256K1", 32, ecdsa.SECP256k1),
}
HASHES = ["sha1", "sha224", "sha256", "sha384", "sha512"]
IDS = {"sha1": "NOXTLS_HASH_SHA1", "sha224": "NOXTLS_HASH_SHA_224", "sha256": "NOXTLS_HASH_SHA_256",
       "sha384": "NOXTLS_HASH_SHA_384", "sha512": "NOXTLS_HASH_SHA_512"}
ANCHORS = {
    ("secp256r1", "sha256", b"sample"): "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
    ("secp384r1", "sha384", b"sample"): "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C"
                                       "81A648152E44ACF96E36DD1E80FABE46",
    ("secp521r1", "sha512", b"test"): "13E99020ABF5CEE7525D16B69B229652AB6BDF2AFFCAEF38773B4B7D08725F10"
                                     "CDB93482FDCC54EDCEE91ECA4166B2A7C6265EF0CE2BD7051B7CEF945BABD47EE6D",
}


def run(args, **kw):
    return subprocess.run([OPENSSL] + args, check=True, capture_output=True, **kw).stdout


def der_items(data):
    """Yield (tag, value) of one DER level."""
    i = 0
    while i < len(data):
        tag = data[i]
        length = data[i + 1]
        i += 2
        if length & 0x80:
            n = length & 0x7F
            length = int.from_bytes(data[i:i + n], "big")
            i += n
        yield tag, data[i:i + length]
        i += length


def sec1_pem(curve, d):
    """ECPrivateKey without the public key; OpenSSL derives it."""
    import base64
    oid_pem = run(["ecparam", "-name", "prime256v1" if curve == "secp256r1" else
                   ("prime192v1" if curve == "secp192r1" else curve), "-outform", "DER"])
    size = len(d)

    def tlv(tag, val):
        n = len(val)
        head = bytes([n]) if n < 128 else bytes([0x81, n])
        return bytes([tag]) + head + val

    body = tlv(0x02, b"\x01") + tlv(0x04, d) + tlv(0xA0, oid_pem)
    assert size
    der = tlv(0x30, body)
    b64 = base64.encodebytes(der).decode()
    return "-----BEGIN EC PRIVATE KEY-----\n" + b64 + "-----END EC PRIVATE KEY-----\n"


def openssl_sign(tmp, curve, d, hname, digest):
    key = os.path.join(tmp, "k.pem")
    dg = os.path.join(tmp, "d.bin")
    with open(key, "w", newline="\n") as f:
        f.write(sec1_pem(curve, d))
    with open(dg, "wb") as f:
        f.write(digest)
    sig = run(["pkeyutl", "-sign", "-inkey", key, "-in", dg, "-pkeyopt", "digest:" + hname,
               "-pkeyopt", "nonce-type:1"])
    seq = next(der_items(sig))[1]
    r, s = [int.from_bytes(v, "big") for _, v in der_items(seq)]
    return r, s


def openssl_pub(tmp, curve, d):
    """(x || y) of d * G."""
    key = os.path.join(tmp, "p.pem")
    with open(key, "w", newline="\n") as f:
        f.write(sec1_pem(curve, d))
    der = run(["ec", "-in", key, "-pubout", "-outform", "DER", "-conv_form", "uncompressed"])
    seq = next(der_items(der))[1]
    bits = [v for t, v in der_items(seq) if t == 0x03][0]
    assert bits[1] == 4
    return bits[2:]


def scalar_for(name, order, index):
    """Deterministic test private keys."""
    if index == 0 and name in RFC_KEYS:
        return int(RFC_KEYS[name], 16)
    raw = hashlib.shake_256(("%s/%d" % (name, index)).encode()).digest(80)
    return int.from_bytes(raw, "big") % (min(order, 1 << 224) - 1) + 1 if name == "secp224k1" \
        else int.from_bytes(raw, "big") % (order - 1) + 1


ORDERS = {"secp192k1": 0xFFFFFFFFFFFFFFFFFFFFFFFE26F2FC170F69466A74DEFD8D,
          "secp224k1": 0x10000000000000000000000000001DCE8D2EC6184CAF0A971769FB1F7}


def hedged_k(q, x, digest, hname, z):
    qlen = q.bit_length()
    rlen = (qlen + 7) // 8

    def bits2int(b):
        v = int.from_bytes(b, "big")
        extra = len(b) * 8 - qlen
        return v >> extra if extra > 0 else v

    hfn = getattr(hashlib, hname)
    hlen = hfn().digest_size
    block = hfn().block_size
    xo = x.to_bytes(rlen, "big")
    ho = (bits2int(digest) % q).to_bytes(rlen, "big")
    pad1 = bytes((block - (hlen + 1 + len(z)) % block) % block)
    pad2 = bytes((block - rlen % block) % block)
    k = bytes(hlen)
    v = b"\x01" * hlen

    def mac(key, data):
        return hmac.new(key, data, hname).digest()

    for tag in (b"\x00", b"\x01"):
        k = mac(k, v + tag + z + pad1 + xo + pad2 + ho)
        v = mac(k, v)
    while True:
        t = b""
        while len(t) < rlen:
            v = mac(k, v)
            t += v
        cand = int.from_bytes(t[:rlen], "big") >> (rlen * 8 - qlen)
        if 1 <= cand < q:
            return cand
        k = mac(k, v + b"\x00")
        v = mac(k, v)


def carr(b):
    rows = [", ".join("0x%02XU" % c for c in b[i:i + 12]) for i in range(0, len(b), 12)]
    return "{\n        " + ",\n        ".join(rows) + " }"


def main():
    det = []
    hedged = []
    points = []
    with tempfile.TemporaryDirectory() as tmp:
        for name, (cid, size, pc) in CURVES.items():
            order = pc.order if pc is not None else ORDERS[name]
            x = scalar_for(name, order, 0)
            d = x.to_bytes(size, "big")
            for hname in HASHES:
                for msg in (b"sample", b"test"):
                    digest = hashlib.new(hname, msg).digest()
                    r, s = openssl_sign(tmp, name, d, hname, digest)
                    if pc is not None:
                        sk = ecdsa.SigningKey.from_secret_exponent(x, curve=pc)
                        sig = sk.sign_digest_deterministic(digest, hashfunc=getattr(hashlib, hname),
                                                           sigencode=ecdsa.util.sigencode_strings,
                                                           allow_truncate=True)
                        got = tuple(int.from_bytes(v, "big") for v in sig)
                        if got != (r, s):
                            sys.exit("oracle mismatch %s %s %r" % (name, hname, msg))
                    anchor = ANCHORS.get((name, hname, msg))
                    if anchor is not None:
                        assert r == int(anchor, 16), (name, hname, msg)
                    if r >> (8 * size) or s >> (8 * size):
                        sys.exit("signature wider than the coordinate")
                    det.append('    { %s, %s, "%s",\n      %s,\n      %s,\n      %s },' % (
                        cid, IDS[hname], msg.decode(), carr(d), carr(r.to_bytes(size, "big")),
                        carr(s.to_bytes(size, "big"))))
            if pc is not None:
                for hname in ("sha256", "sha512"):
                    digest = hashlib.new(hname, b"sample").digest()
                    z = hashlib.shake_256((name + hname).encode()).digest((order.bit_length() + 7) // 8)
                    k = hedged_k(order, x, digest, hname, z)
                    sk = ecdsa.SigningKey.from_secret_exponent(x, curve=pc)
                    r, s = sk.sign_digest(digest, k=k, sigencode=ecdsa.util.sigencode_strings, allow_truncate=True)
                    hedged.append('    { %s, %s,\n      %s,\n      %uU, %s,\n      %uU, %s,\n      %s,\n      %s },' % (
                        cid, IDS[hname], carr(d), len(z), carr(z), len(digest), carr(digest),
                        carr(r[-size:].rjust(size, b"\x00")), carr(s[-size:].rjust(size, b"\x00"))))
            seen = set()
            index = 1
            while len(seen) < 2:          # one even and one odd y per curve
                x = scalar_for(name, order, index)
                index += 1
                pub = openssl_pub(tmp, name, x.to_bytes(size, "big"))
                if (pub[-1] & 1) in seen:
                    continue
                seen.add(pub[-1] & 1)
                points.append("    { %s,\n      %s }," % (cid, carr(pub)))
    print("""/*****************************************************************************
* File:    ecdsa_rfc6979_vectors.h
* Summary: RFC 6979 (appendix A.2 keys and messages), hedged ECDSA and EC point
*          vectors generated by gen_ecdsa_vectors.py; do not edit.
*****************************************************************************/
#ifndef ECDSA_RFC6979_VECTORS_H_
#define ECDSA_RFC6979_VECTORS_H_

typedef struct
{
    ecc_curve_t curve;
    noxtls_hash_algos_t hash;
    const char *msg;
    uint8_t d[66];
    uint8_t r[66];
    uint8_t s[66];
} rfc6979_vector_t;

typedef struct
{
    ecc_curve_t curve;
    noxtls_hash_algos_t hash;
    uint8_t d[66];
    uint32_t z_len;
    uint8_t z[66];
    uint32_t digest_len;
    uint8_t digest[64];
    uint8_t r[66];
    uint8_t s[66];
} hedged_vector_t;

typedef struct
{
    ecc_curve_t curve;
    uint8_t xy[132];
} ec_point_vector_t;
""")
    print("static const rfc6979_vector_t k_rfc6979_vectors[] = {\n%s\n};\n" % "\n".join(det))
    print("static const hedged_vector_t k_hedged_vectors[] = {\n%s\n};\n" % "\n".join(hedged))
    print("static const ec_point_vector_t k_ec_point_vectors[] = {\n%s\n};\n" % "\n".join(points))
    print("#endif /* ECDSA_RFC6979_VECTORS_H_ */")


if __name__ == "__main__":
    main()

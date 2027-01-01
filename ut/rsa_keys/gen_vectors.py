#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
"""Regenerate rsa_keys_vectors.h with the openssl CLI (3.x). All keys are throwaway test keys.

usage: gen_vectors.py <openssl> <work dir>
"""
import os
import subprocess
import sys

OPENSSL = sys.argv[1]
WORK = sys.argv[2]
HERE = os.path.dirname(os.path.abspath(__file__))
os.makedirs(WORK, exist_ok=True)
VECTORS = []


def run(*args):
    subprocess.run([OPENSSL, *args], cwd=WORK, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def data(name):
    with open(os.path.join(WORK, name), "rb") as f:
        return f.read()


def put(name, content):
    with open(os.path.join(WORK, name), "wb") as f:
        f.write(content)


def emit(symbol, content):
    VECTORS.append((symbol, content))


def pss_opts(md, mgf, salt):
    return ["-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:%s" % salt,
            "-sigopt", "rsa_mgf1_md:%s" % mgf, "-" + md]


MSG = b"NoxTLS RSA interoperability message"
put("msg.bin", MSG)
emit("kv_msg", MSG)

# RSA-2048 key used for OAEP and PSS
run("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", "rsa.pem")
run("pkey", "-in", "rsa.pem", "-outform", "DER", "-out", "rsa.der")
run("pkey", "-in", "rsa.pem", "-pubout", "-out", "rsa.pub.pem")
emit("kv_rsa_key_pem", data("rsa.pem"))
emit("kv_rsa_pub_pem", data("rsa.pub.pem"))

# OAEP: (name, hash, mgf hash, label)
for name, md, mgf, label in (("sha1", "sha1", "sha1", b""), ("sha224", "sha224", "sha224", b""),
                             ("sha256", "sha256", "sha256", b""), ("sha256_mgf_sha1", "sha256", "sha1", b""),
                             ("sha384_label", "sha384", "sha384", b"label"), ("sha512", "sha512", "sha512", b"")):
    opts = ["-pkeyopt", "rsa_padding_mode:oaep", "-pkeyopt", "rsa_oaep_md:" + md,
            "-pkeyopt", "rsa_mgf1_md:" + mgf]
    if label:
        opts += ["-pkeyopt", "rsa_oaep_label:" + label.hex()]
    run("pkeyutl", "-encrypt", "-pubin", "-inkey", "rsa.pub.pem", "-in", "msg.bin", "-out", "oaep.bin", *opts)
    emit("kv_oaep_" + name, data("oaep.bin"))

# PSS signatures over MSG
for name, md, mgf, salt in (("salt0", "sha256", "sha256", "0"), ("salt_digest", "sha256", "sha256", "digest"),
                            ("salt_max", "sha256", "sha256", "max"), ("mgf_sha512", "sha384", "sha512", "20")):
    run("dgst", *pss_opts(md, mgf, salt), "-sign", "rsa.pem", "-out", "pss.bin", "msg.bin")
    emit("kv_pss_" + name, data("pss.bin"))

# Certificates: PSS-signed CA and leaf; CA with restricted id-RSASSA-PSS key; CRL
run("req", "-x509", "-new", "-key", "rsa.pem", "-subj", "/CN=PSS Test CA", "-days", "7300",
    *pss_opts("sha256", "sha256", "32"), "-addext", "basicConstraints=critical,CA:TRUE",
    "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-outform", "DER", "-out", "ca.der")
run("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", "leaf.key")
run("req", "-new", "-key", "leaf.key", "-subj", "/CN=pss-leaf.test", "-out", "leaf.csr")
put("leaf.ext", b"basicConstraints=CA:FALSE\n")
for name, md, salt in (("leaf256", "sha256", "32"), ("leaf384", "sha384", "max")):
    run("x509", "-req", "-in", "leaf.csr", "-CA", "ca.der", "-CAkey", "rsa.pem", "-set_serial", "77",
        "-days", "7000", "-extfile", "leaf.ext", *pss_opts(md, md, salt), "-outform", "DER", "-out", name + ".der")
emit("kv_ca_der", data("ca.der"))
emit("kv_leaf256_der", data("leaf256.der"))
emit("kv_leaf384_der", data("leaf384.der"))

put("index.txt", b"")
put("crlnumber", b"01\n")
put("ca.cnf", b"[ca]\ndefault_ca=d\n[d]\ndatabase=index.txt\ncrlnumber=crlnumber\ndefault_md=sha256\n"
              b"default_crl_days=7000\n")
run("x509", "-inform", "DER", "-in", "ca.der", "-out", "ca.pem")
run("ca", "-config", "ca.cnf", "-gencrl", "-keyfile", "rsa.pem", "-cert", "ca.pem", "-md", "sha256",
    "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:32", "-out", "crl.pem")
run("crl", "-in", "crl.pem", "-outform", "DER", "-out", "crl.der")
emit("kv_crl_der", data("crl.der"))

run("genpkey", "-algorithm", "RSA-PSS", "-pkeyopt", "rsa_keygen_bits:2048",
    "-pkeyopt", "rsa_pss_keygen_md:sha256", "-pkeyopt", "rsa_pss_keygen_mgf1_md:sha256",
    "-pkeyopt", "rsa_pss_keygen_saltlen:32", "-out", "pssca.key")
run("req", "-x509", "-new", "-key", "pssca.key", "-subj", "/CN=PSS Key CA", "-days", "7300", "-sha256",
    "-addext", "basicConstraints=critical,CA:TRUE", "-outform", "DER", "-out", "pssca.der")
run("x509", "-req", "-in", "leaf.csr", "-CA", "pssca.der", "-CAkey", "pssca.key", "-set_serial", "78",
    "-days", "7000", "-sha256", "-extfile", "leaf.ext", "-outform", "DER", "-out", "pssleaf.der")
run("pkey", "-in", "pssca.key", "-outform", "DER", "-out", "pssca.keyder")
emit("kv_psskey_ca_der", data("pssca.der"))
emit("kv_psskey_leaf_der", data("pssleaf.der"))
run("pkcs8", "-topk8", "-nocrypt", "-in", "pssca.key", "-outform", "DER", "-out", "pssca.p8")
emit("kv_psskey_pkcs8_der", data("pssca.p8"))

# Keys: traditional, PKCS#8 and SPKI forms produced by OpenSSL, DER private keys
run("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384", "-out", "ec.pem")
run("genpkey", "-algorithm", "ED25519", "-out", "ed25519.pem")
run("genpkey", "-algorithm", "ED448", "-out", "ed448.pem")
run("genpkey", "-algorithm", "X25519", "-out", "x25519.pem")
run("genpkey", "-algorithm", "X448", "-out", "x448.pem")
for name in ("ec", "ed25519", "ed448", "x25519", "x448"):
    run("pkey", "-in", name + ".pem", "-outform", "DER", "-out", name + ".der")
    run("pkcs8", "-topk8", "-nocrypt", "-in", name + ".pem", "-outform", "DER", "-out", name + ".p8")
    run("pkey", "-in", name + ".pem", "-pubout", "-outform", "DER", "-out", name + ".pub")
    emit("kv_%s_pkcs8_der" % name, data(name + ".p8"))
    emit("kv_%s_spki_der" % name, data(name + ".pub"))
run("ec", "-in", "ec.pem", "-outform", "DER", "-out", "ec.sec1")
emit("kv_ec_sec1_der", data("ec.sec1"))
run("rsa", "-in", "rsa.pem", "-traditional", "-outform", "DER", "-out", "rsa.p1")
run("pkcs8", "-topk8", "-nocrypt", "-in", "rsa.pem", "-outform", "DER", "-out", "rsa.p8")
run("pkey", "-in", "rsa.pem", "-pubout", "-outform", "DER", "-out", "rsa.spki")
run("rsa", "-in", "rsa.pem", "-RSAPublicKey_out", "-outform", "DER", "-out", "rsa.p1pub")
for n in ("p1", "p8", "spki", "p1pub"):
    emit("kv_rsa_%s_der" % n, data("rsa." + n))

# RSA-8192 (NOXTLS_RSA_MAX_KEY_SIZE=8192 builds): PKCS#8 key and self-signed certificate
run("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:8192", "-out", "big.pem")
run("pkcs8", "-topk8", "-nocrypt", "-in", "big.pem", "-outform", "DER", "-out", "big.p8")
run("req", "-x509", "-new", "-key", "big.pem", "-subj", "/CN=RSA 8192", "-days", "7300",
    "-addext", "basicConstraints=critical,CA:TRUE", "-sha256", "-outform", "DER", "-out", "big.der")
emit("kv_rsa8192_pkcs8_der", data("big.p8"))
emit("kv_rsa8192_cert_der", data("big.der"))

# Legacy encrypted PEM (Proc-Type / DEK-Info)
for bits in ("128", "256"):
    run("rsa", "-in", "rsa.pem", "-traditional", "-aes" + bits, "-passout", "pass:secret", "-out", "legacy.pem")
    emit("kv_legacy_aes%s_pem" % bits, data("legacy.pem"))

with open(os.path.join(HERE, "rsa_keys_vectors.h"), "w", newline="\n") as out:
    out.write("/* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial */\n")
    out.write("/* Generated by gen_vectors.py with OpenSSL. Throwaway test keys only. Do not edit. */\n")
    out.write("#ifndef RSA_KEYS_VECTORS_H_\n#define RSA_KEYS_VECTORS_H_\n\n#include <stdint.h>\n")
    for symbol, content in VECTORS:
        out.write("\nstatic const uint8_t %s[%d] = {\n" % (symbol, len(content)))
        for i in range(0, len(content), 16):
            out.write("    " + "".join("0x%02XU," % b for b in content[i:i + 16]) + "\n")
        out.write("};\n")
    out.write("\n#endif\n")

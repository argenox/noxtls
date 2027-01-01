---
sidebar_position: 10
title: NoxTLS CLI
description: "Unified OpenSSL-compatible NoxTLS CLI: digests, encryption, random, base64, prime, PKC, X.509, CSR/CA, CRL, PKCS#12, OCSP, and CMS."
---

# NoxTLS CLI

Unified command-line utility (`noxtls`) for NoxTLS cryptographic, PKI, and certificate operations.

## Building

Built as part of the main project when `BUILD_APPLICATIONS=ON` (default). Output binary: `./build/binary/noxtls` (Make/Ninja) or `.\build\binary\Release\noxtls.exe` (Windows Visual Studio).

Optional PKI/KDF features (`-DNOXTLS_CFG_FEATURE_X509_CA=ON`, `-DNOXTLS_CFG_FEATURE_KEY_WRITE=ON`, `-DNOXTLS_CFG_FEATURE_PKCS12=ON`, `-DNOXTLS_CFG_FEATURE_OCSP=ON`, `-DNOXTLS_CFG_FEATURE_CMS=ON`, `-DNOXTLS_CFG_FEATURE_PBKDF2=ON`, `-DNOXTLS_CFG_FEATURE_AES_CBC_PKCS7=ON`) unlock `ca`, encrypted PKCS#8, `pkcs12`, `ocsp`, `cms`, and OpenSSL-compatible `-pbkdf2` password encryption.

## Usage

```text
noxtls <command> [options] [arguments...]
```

### Commands

| Command | Purpose |
|---|---|
| `dgst` | Streaming message digests & HMAC (`-hmac`, `-macopt hexkey:...`, `-binary`, `-r`, stdin piping) |
| `enc` / `dec` | Symmetric & AEAD encryption/decryption (AES-ECB/CBC/CTR/CFB/OFB/GCM, ChaCha20-Poly1305, `-a` Base64, `-pbkdf2 -pass ...` OpenSSL `Salted__` format) |
| `rand` | CSPRNG random bytes (`-hex`, `-base64`, `-out <file>`, `<numbytes>`) |
| `base64` | Streaming Base64 / Base64url encode & decode (`-e`, `-d`, `-A`, `-url`, `-in`, `-out`, stdin/stdout) |
| `prime` | Arbitrary-precision primality test & CSPRNG prime / safe-prime generation (`-hex`, `-generate -bits N [-safe]`) |
| `pkc` / `key` | Public/private key operations (RSA PKCS#1/PSS/OAEP, ECDSA, ECDH, X25519/X448, Ed25519/Ed448, ML-DSA, `-K <keyfile>`) |
| `cert` / `x509` | X.509 certificate & key inspection, conversion, fingerprints, SPKI pins, `--pubkey`, `--checkend`, `--checkhost` |
| `verify` | RFC 5280 certificate chain, signature, CRL, hostname, and purpose verification (`-C`/`--CAfile`, `-u`, `-r`, `-H`) |
| `req` | Generate & inspect CSRs and self-signed X.509 certificates (RSA, EC, Ed25519, Ed448, ML-DSA, SLH-DSA, full `-subj`, repeatable `-addext`) |
| `ca` | Issue X.509 certificates from CSRs with `-addext`, custom serials, and hash selection |
| `genpkey` / `genrsa` / `genec` / `gened25519` / `gened448` / `genmldsa` / `genslhdsa` | Private key generation (PEM/DER, optional encrypted PKCS#8 `-passout`) |
| `crl` | Inspect, verify (`-C`), and query (`--check-serial`) X.509 CRLs |
| `pkcs12` | Export (`--export`) and inspect/extract PKCS#12 (`.p12`/`.pfx`) bundles |
| `ocsp` | Print AIA OCSP URL (`--url`), build DER requests (`--reqout`), and verify DER responses (`--respin`) |
| `cms` | CMS `--sign`, `--verify`, `--encrypt` (AuthEnvelopedData GCM / CBC), and `--decrypt` |
| `version` | Print NoxTLS version (`version -a` prints compiled feature flags) |
| `list` | List commands, digest algorithms, and cipher algorithms |

### Global switches

- `-v`, `--version` – Version information
- `-h`, `--help` – Help

## Examples

```bash
# Version & capabilities
./build/binary/noxtls version -a
./build/binary/noxtls list

# Random bytes, Base64, prime numbers
./build/binary/noxtls rand -hex 32
printf "hello" | ./build/binary/noxtls base64 -A
./build/binary/noxtls prime 104729 104730
./build/binary/noxtls prime -generate -bits 128

# Streaming digest & HMAC
printf "abc" | ./build/binary/noxtls dgst sha256
printf "abc" | ./build/binary/noxtls dgst sha256 -hmac secret

# Password-based encryption (interoperable with OpenSSL enc -pbkdf2)
./build/binary/noxtls enc -aes-256-cbc -pbkdf2 -pass pass:secret -in plain.txt -out enc.bin
./build/binary/noxtls dec -aes-256-cbc -pbkdf2 -pass pass:secret -in enc.bin -out dec.txt

# Generate a self-signed leaf certificate with SAN (no OpenSSL required)
./build/binary/noxtls req -x509 -newkey rsa:2048 -keyout server.key -out server.crt \
  -days 365 -nodes -subj "/C=US/O=Argenox/CN=localhost" \
  -addext "basicConstraints=CA:FALSE" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"

# Inspect & verify certificates
./build/binary/noxtls x509 info -i server.crt --fingerprint --spki-pin --checkhost localhost
./build/binary/noxtls verify -i server.crt -C server.crt -H localhost
```

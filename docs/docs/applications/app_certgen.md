---
sidebar_position: 5
title: Certgen utility
description: "OpenSSL-compatible key, CSR, X.509 certificate, CA, and CRL generator (`certgen` / `noxtls req`, `genpkey`, `ca`)."
---

# Certgen utility

OpenSSL-compatible key, CSR, X.509 certificate, CA issuance, and CRL generator (`certgen`, also embedded directly in `noxtls` as `noxtls req`, `noxtls genpkey`, `noxtls ca`, `noxtls genrsa`, `noxtls genec`, `noxtls gened25519`, `noxtls gened448`, `noxtls genmldsa`, and `noxtls genslhdsa`).

## Building

Built as part of the main project when `BUILD_APPLICATIONS=ON` (default). Output binary: `./build/binary/certgen` (Make/Ninja) or `.\build\binary\Release\certgen.exe` (Windows Visual Studio).

For CA issuance (`ca`), CRL generation (`crl`), CSR inspection (`req -in`), and encrypted PKCS#8 output (`-passout`), enable:

```bash
cmake -S . -B build -D BUILD_TESTS=OFF \
  -D NOXTLS_CFG_FEATURE_X509_CA=ON \
  -D NOXTLS_CFG_FEATURE_KEY_WRITE=ON \
  -D NOXTLS_CFG_FEATURE_PBKDF2=ON
cmake --build build --config Release
```

## Commands

### `genpkey` / `genrsa` / `genec` / `gened25519` / `gened448` / `genmldsa` / `genslhdsa`

Generates private keys in PEM or DER (with optional encrypted PKCS#8 via `-passout pass:...`).

```bash
./build/binary/certgen genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out server.key
./build/binary/certgen genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ec.key
./build/binary/certgen genpkey -algorithm ED25519 -out ed.key
./build/binary/certgen genpkey -algorithm X25519 -out x25519.key
./build/binary/certgen genpkey -algorithm ML-DSA-65 -out pqc.key   # requires NOXTLS_CFG_FEATURE_ML_DSA=ON
```

### `req` - CSR & self-signed X.509 certificate creation and inspection

Supports **RSA, ECDSA (P-256/P-384/P-521), Ed25519, Ed448, ML-DSA, and SLH-DSA** for both self-signed certificates (`-x509`) and CSRs (`-new`), full DNs (`-subj "/C=US/ST=CA/O=Argenox/CN=localhost"`), CSPRNG 16-byte random serials (or `-set_serial`), hash selection (`-sha256`/`-sha384`/`-sha512`), inline `-newkey ... -keyout ... -nodes`, and repeatable OpenSSL-compatible `-addext` extensions (`subjectAltName`, `basicConstraints`, `keyUsage`, `extendedKeyUsage`).

```bash
# Self-signed leaf certificate with SAN (drop-in replacement for openssl req)
./build/binary/certgen req -x509 -newkey rsa:2048 -keyout server.key -out server.crt \
  -days 365 -nodes -subj "/C=US/O=Argenox/CN=localhost" \
  -addext "basicConstraints=CA:FALSE" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"

# Self-signed ECDSA root CA
./build/binary/certgen req -x509 -newkey ec:P-256 -keyout ca.key -out ca.crt \
  -days 3650 -nodes -subj "/C=US/O=Argenox/CN=NoxRoot" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

# Create and verify a CSR with SANs (RSA, EC, Ed25519, ML-DSA, etc.)
./build/binary/certgen req -new -newkey rsa:2048 -keyout leaf.key -out leaf.csr \
  -nodes -subj "/CN=svc.local" -addext "subjectAltName=DNS:svc.local,IP:127.0.0.1"
./build/binary/certgen req -in leaf.csr -text -verify -noout
```

### `ca` & `crl` - Certificate issuance and CRL generation

Requires `-DNOXTLS_CFG_FEATURE_X509_CA=ON`:

```bash
# Sign a CSR with the root CA
./build/binary/certgen ca -in leaf.csr -cert ca.crt -key ca.key -out leaf.crt -days 365

# Generate a signed CRL
./build/binary/certgen crl -cert ca.crt -key ca.key -revoke 01234567 -out ca.crl -days 30
```

## Comparison with OpenSSL

| OpenSSL command | NoxTLS equivalent (`noxtls` or `certgen`) |
|---|---|
| `openssl genpkey -algorithm ED25519 -out k.pem` | `noxtls genpkey -algorithm ED25519 -out k.pem` |
| `openssl req -x509 -newkey rsa:2048 ... -addext ...` | `noxtls req -x509 -newkey rsa:2048 ... -addext ...` |
| `openssl req -in req.csr -text -verify -noout` | `noxtls req -in req.csr -text -verify -noout` |
| `openssl verify -CAfile ca.crt -verify_hostname host leaf.crt` | `noxtls verify -i leaf.crt -C ca.crt -H host` |

## Private key files

On POSIX systems private key files are created with mode `0600` (owner read/write only), an existing file is reset to `0600` before it is written, and a symbolic link at the key path is refused.

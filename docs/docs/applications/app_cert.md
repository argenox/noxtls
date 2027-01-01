---
sidebar_position: 3
title: Cert utility
description: "NoxTLS X.509 certificate, key, CRL, PKCS#12, OCSP, and CMS utility (`noxtls-cert` / `noxtls cert`)."
---

# Cert utility

X.509 certificate, private-key, CRL, PKCS#12, OCSP, and CMS command-line utility (`noxtls-cert`, also embedded as `noxtls cert` / `noxtls x509`).

## Building

Built as part of the main project when `BUILD_APPLICATIONS=ON` (default). Output binary: `./build/binary/noxtls-cert` (Make/Ninja) or `.\build\binary\Release\noxtls-cert.exe` (Windows Visual Studio).

## Operations

| Operation | Description |
|---|---|
| `info` / `read` | Display certificate fields, extensions (SAN, BasicConstraints, KU, EKU, SKI, AKI, AIA), PQC/EdDSA keys, SHA-256 fingerprint, SPKI pin, and selective flags (`--subject`, `--issuer`, `--dates`, `--serial`, `--fingerprint`, `--spki-pin`, `--pubkey`, `--checkend <sec>`, `--checkhost <host>`, `--noout`, `--text`) |
| `verify` | RFC 5280 chain, signature, CRL, hostname, and purpose verification (`-C`/`--CAfile` supporting multi-cert PEM bundles, `-u`/`--untrusted`, `-r`/`--CRLfile`, `-H`/`--verify_hostname`, `-p`/`--purpose`, `-t`/`--attime`, `--cnsa2`); returns non-zero on any verification failure |
| `convert` / `write` | Convert PEM -> DER (`-i`, `-o`, `-I auto\|pem\|der`, `-O`/`-f pem\|der`) |
| `keyinfo` | Inspect RSA, ECC, Ed25519, Ed448, X25519, X448, ML-DSA, SLH-DSA, and Falcon keys (supports encrypted keys via `--passin pass:...\|env:...\|file:...`) |
| `keywrite` | Convert key formats, emit public SPKI (`--pubout`), or write encrypted PKCS#8 (`--passout`) with 64-column PEM wrapping |
| `keymatch` | Verify that a certificate and private key match (`-i <cert> -k <key> [--passin ...]`) |
| `crl` | Parse and inspect CRLs, verify issuer signature (`-C <ca.crt>`), and check revocation (`--check-serial <hex>`) |
| `pkcs12` | Export (`--export`) and inspect/extract PKCS#12 bundles (requires `-DNOXTLS_CFG_FEATURE_PKCS12=ON`) |
| `ocsp` | Inspect AIA OCSP URL (`--url`), build DER requests (`--reqout`), and verify DER responses (`--respin`) (requires `-DNOXTLS_CFG_FEATURE_OCSP=ON`) |
| `cms` | Sign (`--sign`), verify (`--verify`), encrypt (`--encrypt`), and decrypt (`--decrypt`) CMS envelopes (requires `-DNOXTLS_CFG_FEATURE_CMS=ON`) |
| `debug` / `keydebug` | Low-level ASN.1 / parser diagnostics |

## Examples

```bash
# Inspect certificate extensions, fingerprint, and check hostname / expiry
./build/binary/noxtls-cert info -i server.crt
./build/binary/noxtls-cert info -i server.crt --subject --fingerprint --spki-pin --checkend 86400 --checkhost localhost
./build/binary/noxtls-cert info -i server.crt --pubkey

# RFC 5280 chain, CRL, and hostname verification
./build/binary/noxtls-cert verify -i leaf.crt -C ca-bundle.pem -u intermediate.crt -r ca.crl -H svc.local

# Convert PEM <-> DER
./build/binary/noxtls-cert convert -i cert.der -I der -o cert.pem -O pem

# Private key inspection, public key extraction, and encrypted PKCS#8 export
./build/binary/noxtls-cert keyinfo -i enc.key --passin pass:secret
./build/binary/noxtls-cert keywrite -i server.key --pubout -o server.pub
./build/binary/noxtls-cert keywrite -i server.key --passout pass:secret -o server_enc.key

# CRL inspection & verification
./build/binary/noxtls-cert crl -i ca.crl -C ca.crt --check-serial 1001
```

## Private key files

On POSIX systems `keywrite` creates its output with mode `0600` (owner read/write only), resets an existing file to `0600` before writing, and refuses a symbolic link at the output path.

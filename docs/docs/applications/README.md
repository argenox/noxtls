---
sidebar_position: 0
title: Applications
description: "NoxTLS Applications sample application: build, usage, and command-line options."
---

# Applications

Command-line utilities and demos built on the NoxTLS library. Each application is documented from its source with Doxygen; the pages below are generated from that documentation.

- **[AES utility](app_aes)** - AES encryption/decryption (ECB, CBC, CTR, CFB, OFB, XTS, GCM)
- **[Base64 utility](app_base64)** - Streaming Base64 / Base64url encode and decode (`noxtls-base64`)
- **[Cert](app_cert)** - X.509 inspection, RFC 5280 verify, CRL, PKCS#12, OCSP, and CMS (`noxtls-cert`)
- **[Certificate](app_certificate)** - Legacy certificate demo harness
- **[Certgen](app_certgen)** - OpenSSL-compatible key, CSR, certificate, CA, and CRL generator (`certgen`)
- **[DTLS PSK demo](app_dtls_psk_demo)** - DTLS 1.2/1.3 PSK handshake demo
- **[DTLS PSK test](app_dtls_psk_test)** - DTLS PSK test
- **[HTTPS client](app_https_client)** - HTTPS/TLS client with CA bundles, mTLS, SNI, ALPN, and `--showcerts`
- **[HTTPS server](app_https_server)** - HTTPS/TLS server with mTLS, `--groups`, `--keylog`, and `--naccept`
- **[NoxTLS CLI](app_noxtls)** - Unified OpenSSL-compatible CLI (`dgst`, `enc`, `rand`, `base64`, `prime`, `pkc`, `cert`, `verify`, `req`, `ca`, `genpkey`, `crl`, `pkcs12`, `ocsp`, `cms`, `version`, `list`)
- **[Noxcrypt utility](app_noxcrypt)** - Legacy digest utility
- **[PKC utility](app_pkc)** - Public key crypto (RSA PKCS#1/PSS/OAEP, ECDSA, ECDH, X25519/X448, Ed25519/Ed448, ML-DSA)
- **[Prime utility](app_prime)** - Arbitrary-precision primality test & CSPRNG prime generator (`noxtls-prime`)
- **[SHA utility](app_sha)** - Streaming message digest & HMAC (`noxtls-sha`)
- **[Speed benchmark](app_speed)** - Cryptographic speed benchmark (`noxtls-speed`)
- **[TLS test](app_tls_test)** - TLS test client

See also the [applications folder README](https://github.com/argenox/noxtls/tree/master/applications) in the repository for build and usage overview.

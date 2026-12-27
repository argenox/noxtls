---
sidebar_position: 9
title: EdDSA
description: "Pointer page: the EdDSA documentation for NoxTLS now lives on the Ed25519 and Ed448 API reference pages."
---

# EdDSA

NoxTLS implements Ed25519 and Ed448 (RFC 8032) in their pure, ctx and ph variants. The content that used to be on this page has moved to the two API reference pages:

- [Ed25519](./api/ed25519.md): API, example, streaming verification, X.509 and PKCS#8 (RFC 8410) keys, TLS 1.3 use and the `certgen` and `pkc` commands.
- [Ed448](./api/ed448.md): the same for Ed448. Ed448 is off by default (`NOXTLS_CFG_FEATURE_ED448`) and needs SHA-3 (`NOXTLS_FEATURE_SHA3`).

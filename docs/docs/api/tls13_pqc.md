---
sidebar_position: 17
title: TLS 1.3 PQC
description: "NoxTLS TLS 1.3 post-quantum integration: ML-KEM groups, hybrids, and ML-DSA signature schemes."
keywords:
  - noxtls
  - tls 1.3 pqc
  - hybrid key exchange
---

# TLS 1.3 PQC

Post-quantum TLS 1.3 integration guide for `noxtls`. This page documents named groups, signature schemes, and setup APIs used when ML-KEM / ML-DSA are enabled.

## Enablement

Required build flags:

- `-DNOXTLS_CFG_FEATURE_ML_KEM=ON`
- `-DNOXTLS_CFG_FEATURE_ML_DSA=ON`
- `-DNOXTLS_CFG_FEATURE_SLH_DSA=ON` for FIPS 205 SLH-DSA size contracts and signature-scheme IDs

Related dependencies:

- `NOXTLS_FEATURE_PKC` must be enabled.
- Hybrid groups (`X25519+ML-KEM`) require `NOXTLS_FEATURE_X25519`.

## Named groups (key exchange)

Defined in `noxtls_tls_common.h`:

- `TLS_NAMED_GROUP_MLKEM512` (`0x0200`)
- `TLS_NAMED_GROUP_MLKEM768` (`0x0201`)
- `TLS_NAMED_GROUP_MLKEM1024` (`0x0202`)
- `TLS_NAMED_GROUP_X25519_MLKEM512` (`0xFE40`)
- `TLS_NAMED_GROUP_X25519_MLKEM768` (`0x11EC`, with `0xFE41` as the legacy ID)
- `TLS_NAMED_GROUP_X25519_MLKEM1024` (`0xFE42`)

Pure ML-KEM groups provide PQ KEM-only key exchange. Hybrid groups combine X25519 and ML-KEM key material.

With `NOXTLS_CFG_FEATURE_HQC=ON`, private-use HQC groups are also defined: `TLS_NAMED_GROUP_HQCKEM128` (`0xFE50`), `TLS_NAMED_GROUP_HQCKEM192` (`0xFE51`), `TLS_NAMED_GROUP_HQCKEM256` (`0xFE52`) and the hybrids `TLS_NAMED_GROUP_HQCKEM192X25519` (`0xFE53`) through `TLS_NAMED_GROUP_HQCKEM256MLKEM1024X448` (`0xFE58`). An HQC group is used only when both peers require it with [noxtls_tls13_set_hqc_group](./tls13.md#noxtls_tls13_set_hqc_group). See [HQC](./hqc.md).

## Signature schemes

Defined in `noxtls_tls_common.h`:

- `TLS_SIGSCHEME_MLDSA44` (`0x0904`)
- `TLS_SIGSCHEME_MLDSA65` (`0x0905`)
- `TLS_SIGSCHEME_MLDSA87` (`0x0906`)
- `TLS_SIGSCHEME_RSA_PSS_SHA256_MLDSA44` (`0xFEB0`)
- `TLS_SIGSCHEME_RSA_PSS_SHA256_MLDSA65` (`0xFEB1`)
- `TLS_SIGSCHEME_RSA_PSS_SHA384_MLDSA87` (`0xFEB2`)
- `TLS_SIGSCHEME_SLHDSA_SHA2_128S` (`0xFEC0`) through `TLS_SIGSCHEME_SLHDSA_SHAKE_256F` (`0xFECB`)
- `TLS_SIGSCHEME_FALCON512` (`0xFECC`), `TLS_SIGSCHEME_FALCON1024` (`0xFECD`)

The standalone ML-KEM and pure ML-DSA code points come from the [IANA TLS registry](https://www.iana.org/assignments/tls-parameters). The listed RSA composites, SLH-DSA and Falcon values are experimental private-use code points.

When upgrading a deployment that used the prototype standalone ML-KEM or pure ML-DSA code points, upgrade both endpoints together. Those older peers use different wire identifiers for the same algorithms.

SLH-DSA CertificateVerify dispatch is wired for the private-use signature schemes. Production use
still needs official vector validation and interoperability coverage because the largest signatures
stress certificate, handshake, and signature buffer paths more than existing ML-DSA paths.

## API setup

The TLS 1.3 context (`tls13_context_t`) carries ML-KEM and ML-DSA state when features are enabled.

### Server: configure ML-DSA private key

```c
noxtls_return_t noxtls_tls13_set_server_private_mldsa(tls13_context_t *ctx,
                                                noxtls_mldsa_param_t param,
                                                const uint8_t *private_key);
```

Use before `noxtls_tls13_accept()` when server CertificateVerify should use ML-DSA.

### Client (mTLS): configure ML-DSA client cert/private key

```c
noxtls_return_t tls13_set_client_cert_mldsa(tls13_context_t *ctx,
                                            const uint8_t *cert_der,
                                            uint32_t cert_len,
                                            noxtls_mldsa_param_t param,
                                            const uint8_t *private_key);
```

Use before `noxtls_tls13_connect()` for mutual TLS with ML-DSA client authentication.

SLH-DSA uses parallel setup calls with `noxtls_slhdsa_param_t`:

```c
noxtls_return_t noxtls_tls13_set_server_private_slhdsa(tls13_context_t *ctx,
                                                       noxtls_slhdsa_param_t param,
                                                       const uint8_t *private_key);
noxtls_return_t tls13_set_client_cert_slhdsa(tls13_context_t *ctx,
                                             const uint8_t *cert_der,
                                             uint32_t cert_len,
                                             noxtls_slhdsa_param_t param,
                                             const uint8_t *private_key);
```

Falcon (`NOXTLS_CFG_FEATURE_FALCON=ON`) has the same pair with `noxtls_falcon_param_t`: `noxtls_tls13_set_server_private_falcon()` and `tls13_set_client_cert_falcon()`.

All of these copy the private key into the handshake state and return `NOXTLS_RETURN_SUCCESS`, `NOXTLS_RETURN_NULL`, `NOXTLS_RETURN_INVALID_PARAM`, `NOXTLS_RETURN_NOT_INITIALIZED` or `NOXTLS_RETURN_NOT_SUPPORTED`. The client forms also copy the DER certificate and can return `NOXTLS_RETURN_FAILED` when that copy cannot be allocated.

### Restricting the client to post-quantum groups

By default the client offers its built-in group list. To offer only chosen groups, pass a list. The array is borrowed until the context is freed.

```c
/* Fragment: ctx is an initialized TLS 1.3 client context, before connect. */
static const uint16_t pq_groups[] = {
    TLS_NAMED_GROUP_X25519_MLKEM768,
    TLS_NAMED_GROUP_MLKEM1024
};
noxtls_tls13_set_client_supported_groups(&ctx, pq_groups,
                                         (uint32_t)(sizeof(pq_groups) / sizeof(pq_groups[0])));
```

After the handshake, `ctx.selected_kex_group` holds the negotiated group and `ctx.selected_kex_is_hybrid` is 1 for a hybrid.

## Behavior overview

1. Client advertises supported groups and signature schemes.
2. Negotiation selects classical, pure PQ, or hybrid group.
3. For hybrid groups, both components contribute to shared-secret derivation.
4. CertificateVerify uses selected scheme (including ML-DSA variants when configured).

## Interop and testing

- Enable PQC flags in build configuration.
- Run unit and conformance tests from PQ-enabled test builds (`ctest --output-on-failure`).
- Select `NOXTLS_PROFILE=cnsa2_tls13` for the strict CNSA 2.0 TLS profile. The full official ML-KEM-1024 and ML-DSA-87 vector suites require `NOXTLS_CFG_PQC_STRICT_OFFICIAL_VECTORS=ON` and a local verified vector corpus.

## See also

- [ML-KEM](./mlkem.md)
- [ML-DSA](./mldsa.md)
- [TLS 1.3 API](./tls13.md)
- [Build Configuration Checks](./build_config.md)

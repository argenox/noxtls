---
sidebar_position: 15
title: Integrate the CNSA 2.0 TLS Profile
description: NoxTLS CNSA 2.0 TLS build, identity, trust, revocation, and interoperability integration checklist.
---

# Integrate the CNSA 2.0 TLS Profile

This page is an application integration checklist for the NoxTLS CNSA 2.0 TLS 1.3 path. It assumes the customer has independently decided that the profile is applicable. Read [CNSA 2.0 TLS Readiness](./cnsa2-readiness.md) for the assurance boundary and current external profile status.

## Build configuration

The CMake profile selects the CNSA 2.0 TLS 1.3 build policy. If the application does not use DTLS, turn that feature off explicitly as well:

```sh
cmake -S . -B build-cnsa2 -DNOXTLS_PROFILE=cnsa2_tls13 -DNOXTLS_CFG_FEATURE_DTLS=OFF
cmake --build build-cnsa2
```

Record `CMakeCache.txt`, the compile commands (enable `CMAKE_EXPORT_COMPILE_COMMANDS` where supported), compiler and linker versions, optimization and LTO settings, source commit, and final artifact hashes. Confirm the effective configuration from the actual compiler definitions and built artifacts; do not rely only on the command line. Custom/non-CMake builds must define the corresponding profile marker and feature macros consistently in every translation unit.

The strict profile disables TLS 1.2. Reconfigure and rebuild bundled applications and consumer targets that still request TLS 1.2; they will not operate as TLS 1.2 clients or servers under this profile. Keep any TLS 1.2 compatibility deployment in a separate, explicitly configured build. Strict certificate verification also rejects RFC 5280 `policyMappings`, `policyConstraints`, and `inhibitAnyPolicy` extensions because policy-tree processing for these extensions is not supported by the strict CNSA verifier; check the intended trust chain before adopting the profile.

For a staged migration build, keep the general build profile and explicitly select CNSA mode for the contexts that require it using the TLS 1.3 or unified-connection API. The relevant API names are:

| API | Set CNSA policy | Query policy state |
|---|---|---|
| TLS 1.3 context | `noxtls_tls13_set_cnsa2_mode()` | `noxtls_tls13_is_cnsa2()` |
| Unified connection | `noxtls_tls_connection_set_cnsa2_mode()` | `noxtls_tls_connection_is_cnsa2()` |

The CNSA mode and peer-verification-policy setter configure the TLS 1.3 path only. Policy values are `NOXTLS_TLS13_CNSA2_DISABLED`, `NOXTLS_TLS13_CNSA2_PREFER`, and `NOXTLS_TLS13_CNSA2_STRICT`. On a general build, `PREFER` puts CNSA 2.0 first but can still permit a TLS 1.2 connection; such a TLS 1.2 session is not CNSA-compliant and uses the application's legacy TLS 1.2 trust configuration. Strict mode requires the TLS 1.3 profile. A `NOXTLS_CNSA2_TLS13` build remains strict. Set policy before the handshake begins, check the unified setter's return value, and use `is_cnsa2()` only after the handshake to record whether that established connection met the profile. An application must not convert a failed strict handshake into a transparent classical retry. If a product deliberately permits a separate compatibility route, make it a separately configured, observable policy with customer approval and evidence.

Strict connections use full certificate handshakes with 0-RTT disabled. Ticket resumption and the optional certificate-and-external-PSK authentication mode are outside this implementation. Configure peers to use the assigned standalone ML-KEM-1024 group `0x0202` and ML-DSA-87 signature scheme `0x0906`. Deployments using earlier NoxTLS private code points need to upgrade both peers.

The profile uses ML-KEM-1024 for key agreement and cannot be combined with HQC. `noxtls_tls13_set_hqc_group()` and `noxtls_tls_connection_set_hqc_group()` return `NOXTLS_RETURN_INVALID_PARAM` for a non-zero group when a CNSA 2.0 mode is set. See [HQC](./api/hqc.md).

## Identity and certificate material

Configure ML-DSA-87 identity material for every endpoint role used by the application. The unified connection API includes `noxtls_tls_connection_set_server_private_mldsa87()` for server signing material and `noxtls_tls_connection_set_client_cert_mldsa87()` for client certificate material. The client setter takes a DER certificate and expanded ML-DSA-87 private key; both setters retain application-owned buffers by pointer and take explicit lengths. Preserve those buffers for the lifetime of the connection. Set peer verification with `noxtls_tls_connection_set_tls13_peer_verify_policy()` before the handshake; this setter retains a pointer to the policy object, which in turn references caller-owned trust-anchor and CRL data. Keep the policy and its referenced data alive and unchanged through verification. Supply explicit verification time when required by the policy and device clock design.

The CNSA 2.0 TLS draft requires certificate-based server authentication and requires ML-DSA-87 for signatures in the certificate chain and TLS `CertificateVerify`. Mutual TLS uses X.509 client certificates as well. Generate and validate certificates according to the current CNSA 2.0 certificate profile and the customer's PKI policy. Avoid assuming a generic ML-DSA certificate is interoperable merely because its public key and signature decode.

Application checklist:

- Use ML-DSA-87 keys and certificate chains with the required key usages, extended key usages, constraints, validity, and issuer policy.
- Provision the correct trust anchors for the deployment environment. Keep test roots out of production builds.
- Use a trusted UTC source for certificate validity checks. If the device boots without time, define a secure bootstrap and revalidation policy with the customer PKI owner.
- Verify peer name/identity in addition to certificate-chain signatures.
- Protect signing keys in an appropriate platform key store where available; document whether any key material is exportable to application memory.
- Include the actual leaf, intermediate, and trust-anchor DER lengths in target resource qualification.

## Revocation status

Provision a unique chain to a trusted anchor for each peer. If multiple cross-signed issuers can verify the same certificate, NoxTLS checks the selected path and fails when that path violates the strict policy. Qualify rollover chains against your exact trust bundle before deploying them.

The CNSA 2.0 TLS profile draft requires certificate status information by CRL distribution points or OCSP, and the corresponding certificate profile defines requirements for authenticated revocation information. The NoxTLS implementation in this work supports provisioned CRLs through `noxtls_x509_verify_cnsa2_tls_peer_cert_with_policy()`. It requires an explicit verification time, non-empty caller-supplied trust anchors, and current applicable CRL coverage for every non-anchor certificate in the selected path. There is no OCSP implementation in this scope, so do not assume online OCSP retrieval or stapling is available.

Use an explicit `fullName` distribution point in each non-anchor certificate. Provision the correct issuer CRL for that certificate, including a matching distribution point when the CRL limits its scope. The strict verifier supports direct, full-coverage CRLs.

For a provisioned-CRL deployment, the application and customer PKI process must answer all of the following:

- Who obtains and authenticates the current CRL, and how does the device receive it?
- Which issuer and distribution point does each CRL cover?
- What is the maximum permitted CRL age and how are `thisUpdate`/`nextUpdate` evaluated?
- How does the application handle unavailable, stale, malformed, or wrong-issuer CRLs?
- How are updates made atomic so that a partial or interrupted update cannot replace the last valid CRL?
- What trusted time source is available, and how is a peer rechecked after time becomes valid?
- What persistent storage and rollback protection are used, if applicable?

Document the selected failure behavior. If policy requires revocation checking and current status cannot be established, fail the connection unless the customer has documented another approved procedure.

## Interoperability and negative testing

Use a peer configured for the same revision of the CNSA 2.0 profile and the same certificate profile. The current TLS profile is a work-in-progress Internet-Draft; include the peer product, software version, draft revision, test date, and packet capture digest in the integration record.

Check the actual wire exchange for at least:

- TLS 1.3 only for the strict profile; TLS 1.2 or an earlier protocol must not be reported as a CNSA-compliant session.
- `TLS_AES_256_GCM_SHA384` negotiated as required by the profile.
- ML-KEM-1024 key establishment and ML-DSA-87 authentication, with the expected supported groups, key shares, and signature algorithms from the profile revision under test.
- Valid chain, peer identity, validity times, and current revocation status.
- Full handshake behavior with a production-sized chain and any required client certificate.
- Rejection of wrong parameter sets, invalid signatures, untrusted issuers, expired/not-yet-valid certificates, revoked certificates, malformed key shares, unsupported peers, and policy-incompatible negotiation.
- Correct close/alert and application behavior after a strict-profile failure; no silent retry using a weaker profile.

The IETF hybrid key agreement specification is [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html). It defines hybrid groups for TLS 1.3 but does not itself establish that an exchange follows the CNSA 2.0 TLS profile. NSA's October 2026 FAQ cautions against unapproved or non-standardized hybrids in NSS; consult customer-specific guidance before using any hybrid profile. Keep hybrid-interoperability test results separate from strict-profile results.

## External assurance evidence

The application team should deliver implementation test results and sanitized wire evidence to the product owner. The supplier and customer must separately establish the applicable CAVP, CMVP, NIAP, procurement, and authorization status. See the [procurement evidence record](./cnsa2-procurement-evidence.md).

Successful unit, interoperability, or protocol tests demonstrate the tested behavior in the tested build and environment only. They are not CAVP/CMVP or NIAP certificates. NIST says that neither CAVP nor CMVP tests industry protocol compliance; protocol conformance needs its own evidence.

---
title: Security Considerations
description: "The NoxTLS security posture: default protocol policy, what the library verifies, per-feature risks for 0-RTT, PSK, stateful signatures and post-quantum algorithms, known limitations, and where fixes are announced."
---

# Security considerations

This page describes what NoxTLS does by default, what it leaves to your application, and the specific risks of individual features. It assumes release 0.4.0.

To report a vulnerability, see [Reporting a vulnerability](./security-reporting.md). Fixed issues are listed per release in [Security fixes in 0.4.0](./security-fixes-0.4.0.md) and [Security fixes in 0.3.0](./security-fixes-0.3.0.md).

## Default policy

A build with no options set behaves as follows.

| Area | Default |
|---|---|
| Protocol versions | TLS 1.3, TLS 1.2, DTLS 1.3 and DTLS 1.2 are built. TLS 1.0 and TLS 1.1 are not. |
| TLS 1.2 cipher suites | Forward-secret AEAD suites only: ECDHE-ECDSA, ECDHE-RSA and DHE-RSA with AES-GCM, ChaCha20-Poly1305 or AES-CCM. CBC, static-RSA and 3DES suites are refused even when an application allowlist names them. |
| SHA-1 signatures in TLS 1.2 | Not offered, accepted or produced |
| Server certificate | Always verified by a client. The chain must end at a configured trust anchor. With no anchor configured, verification fails. |
| Hostname | Checked against the certificate when the client sets a server name |
| Validity dates | Checked when `NOXTLS_HAVE_TIME=1` (the default) |
| Client certificates | Not requested unless the server asks for them. When presented, the chain must validate. |
| 0-RTT early data | Off. A server accepts none until it opts in. |
| Entropy | A source failure fails the operation. The library never substitutes predictable bytes. |
| Side-channel profile | `balanced`: constant-time secret comparisons, table-free AES and table-free GHASH |
| Post-quantum algorithms | Not built |
| Key log and record dump | Not built |

The switches that weaken these defaults are all explicit build options. They are listed in the [configuration reference](./configuration-guide.md#tls-12-secure-defaults-and-legacy-compatibility).

## What the profiles select

A profile is an algorithm selection. It is not a certification.

| Profile | Security-relevant effect |
|---|---|
| `default` | The table above, with every classical algorithm available to applications, including legacy ones such as MD5, SHA-1, DES and RC4 for direct use |
| `minimal_tls_client` | Removes legacy hashes and ciphers, RSA, DH and the server role. The smallest attack surface for a client. |
| `tls_server_pki` | Removes legacy hashes and ciphers and finite-field DH |
| `fips_like_profile` | Keeps AES, SHA-2, RSA and NIST-curve ECC. Removes ChaCha20-Poly1305, X25519, Ed25519 and legacy algorithms. The library is not FIPS 140 validated. |
| `cnsa2_tls13` | TLS 1.3 only with ML-KEM, ML-DSA, AES-256-GCM and SHA-384. Every TLS 1.3 context in the build is strict. See [CNSA 2.0 integration](./cnsa2-integration.md). |

Exact feature lists are in the [configuration reference](./configuration-guide.md#profiles).

## What your application must do

The library cannot do these for you.

1. Provide entropy on targets with no operating system, and prove that it works. See [Entropy and RNG](./guides/entropy.md).
2. Configure trust anchors. There is no built-in CA bundle.
3. Provide the time, or decide consciously to run without it. With `NOXTLS_HAVE_TIME=0`, expired certificates are accepted.
4. Set the server name on every client connection. Without it there is no hostname check.
5. Install the DRBG lock before a second thread uses the library. See [Threading](./guides/threading.md).
6. Protect private keys, PSKs and exported sessions at rest. The library holds them in RAM and wipes them when contexts are freed. Storage is yours.
7. Check every return code. A handshake that returns anything other than `NOXTLS_RETURN_SUCCESS` has not authenticated the peer.

## Per-feature considerations

### Certificate verification

- The global trust store is process-wide and has no lock. Set it once at start-up. Do not replace it while a handshake is running.
- Revocation is checked only when you supply a CRL (`noxtls_tls_connection_set_verify_crl()`). By default a chain level with no applicable CRL passes. Call `noxtls_x509_set_crl_require_coverage(1)` or set `require_crl_coverage` in a verify policy to fail in that case.
- When a server requires client certificates under an explicit verify policy, the client leaf must permit client authentication in its Extended Key Usage. This is enforced from 0.4.0.
- A server that disables client chain validation with `noxtls_tls13_set_client_chain_verify_disabled()` must validate or pin the received certificate itself. Proof of key possession still runs.

Details are in [Certificate verification](./guides/certificate-verification.md) and [Mutual TLS](./guides/mutual-tls.md).

### 0-RTT early data

Early data can be replayed by an attacker who captures the first flight. TLS 1.3 gives it no replay protection of its own.

- A server accepts early data only after `noxtls_tls13_set_max_early_data_size()` with a non-zero size.
- From 0.4.0 a session ticket is consumed on first use, which limits replay to a single acceptance per ticket on one server process. It does not help across several servers that share ticket keys.
- Send only idempotent requests as early data. Never send a request that changes state.

See [Session resumption](./guides/session-resumption.md).

### Pre-shared keys

- A PSK is a symmetric secret. Use at least 16 random bytes from a cryptographic source. A password is not a PSK. For password-based pairing use [SPAKE2+](./spake2p.md) or [EC-JPAKE](./ecjpake.md).
- In TLS 1.3 the PSK identity travels in the ClientHello without encryption. Do not put a device serial number or a user name in it if those are sensitive.
- `TLS13_PSK_KE_MODE_PSK_DHE_KE` adds an ephemeral key exchange and gives forward secrecy. `TLS13_PSK_KE_MODE_PSK_KE` does not: a PSK disclosed later exposes every recorded session.
- Give each device its own PSK. A key shared by a fleet lets one extracted device impersonate the server to all the others.

See [Pre-shared keys](./guides/psk.md).

### Sessions and tickets

An exported session (`noxtls_tls13_session_export()`) contains the resumption secret. Store it with the same care as a private key, and delete it when the server certificate or trust policy changes. From 0.4.0 a TLS 1.2 ticket is bound to the server name it was issued for.

### AEAD nonces in direct crypto use

When you call the cipher functions yourself, nonce handling is your responsibility. Never encrypt two messages with the same key and nonce in AES-GCM, AES-CCM or ChaCha20-Poly1305. One repeat in GCM reveals the authentication key. Use a counter that you persist, or a fresh key per session. On decryption, use the plaintext only after the function returns `NOXTLS_RETURN_SUCCESS`.

TLS and DTLS records manage their own nonces. DTLS 1.3 enforces the AEAD usage limits and the 48-bit sequence space from 0.4.0.

### Stateful signatures: LMS, HSS and XMSS

Each one-time key may sign once. Signing two messages with the same one-time key breaks the scheme.

- The signer state must be written to non-volatile storage before the signature leaves the device. The LMS API refuses to sign without a persistence callback.
- Never restore a private key from a backup or clone it to a second device.
- `NOXTLS_RETURN_KEY_EXHAUSTED` means the key has no one-time keys left. Plan the key capacity for the life of the product.

See [LMS](./api/lms.md) and [XMSS](./api/xmss.md). For firmware signing under CNSA 2.0 see [CNSA 2.0 firmware integration](./cnsa2-firmware-integration.md).

### Post-quantum algorithms

- ML-KEM, ML-DSA and SLH-DSA follow the published FIPS standards. HQC follows the HQC team's v5.1.0 specification, and its FIPS standard is pending. Falcon follows the round 3 specification, and its FIPS standard is also pending.
- The HQC groups in TLS 1.3 and DTLS 1.3 use private-use codepoints `0xFE50` to `0xFE58`. Both peers must agree on that mapping, and it can change when codepoints are assigned.
- Falcon signing uses constant-time software IEEE-754 arithmetic from 0.4.0.
- During a migration, prefer a hybrid group such as X25519 with ML-KEM, so that the session stays protected if either component fails.

See the [post-quantum overview](./quantum-crypto.md).

### Legacy algorithms

MD4, MD5, SHA-1, DES, 3DES and RC4 exist for interoperability with old formats and peers. Do not use them in new designs. TLS 1.0 and TLS 1.1 are off by default and, when built, use only CBC suites with MD5 or SHA-1 signatures. The two TLS 1.2 legacy switches re-enable CBC, static-RSA and SHA-1. Each one restores a known weakness, including the CBC padding-oracle class.

### Side channels

`NOXTLS_SIDECHANNEL_PROFILE` controls secret-dependent timing in the software ciphers and comparisons. The `performance` profile uses lookup tables indexed by secret data and is not safe where an attacker can measure cache timing or share the CPU. The [configuration reference](./configuration-guide.md#side-channel-profiles) lists what each profile selects.

Limits of the profile:

- It covers the symmetric ciphers and secret comparisons. Big-number and elliptic-curve code have their own hardening.
- Power and electromagnetic analysis are out of scope for the software implementations. Use a hardware accelerator with countermeasures, or a secure element, when the attacker can probe the device.
- A hardware accelerator port inherits the timing behaviour of the hardware.

### Secrets in memory

- Contexts are wiped when they are freed. Call the matching free function on every path, including error paths.
- The AES block core and the X25519 ladder overwrite the stack they used, because compilers spill secret state there.
- Use `noxtls_secure_zero()` for your own key buffers. A plain `memset()` before a buffer goes out of scope can be removed by the compiler.
- With build-time sized memory, the handshake region is wiped and released when the handshake completes. See [Static memory](./static-memory.md).

### Debugging features

- The key log (`NOXTLS_FEATURE_KEYLOG=1`) writes TLS 1.3 traffic secrets to a file. Anyone with that file can decrypt the captured sessions. Never enable it in a production build.
- The record dump (`NOXTLS_TLS_RECORD_DUMP=1`) writes record bytes to a file.
- `noxtls_debug_printf()` output does not include secrets or traffic keys at any level, but it does include handshake messages, which contain certificates and identities.

### Secure elements

With an ATECC608, the device private key never leaves the chip and ECDHE can run inside it. The chip does not protect the session keys, which are in MCU RAM for the life of the connection. See [ATECC608 secure element](./atecc608-secure-element.md).

## Known limitations

- NoxTLS is not validated or certified under FIPS 140, Common Criteria, ISO 26262 or IEC 61508. MISRA C:2025 status is documented in [MISRA C:2025](./misra-c.md).
- There is no internal locking. Thread safety depends on the rules in [Threading](./guides/threading.md).
- The TLS 1.2 server session caches are process-global and are not covered by the DRBG lock.
- Certificate revocation requires CRLs that your application fetches and supplies. The library does not fetch CRLs or OCSP responses over the network.
- No resistance to power analysis or fault injection is claimed for the software implementations.

## Build recommendations

- Build release firmware with `NOXTLS_DEBUG_PRINTF_STDIO=OFF`, `NOXTLS_FEATURE_KEYLOG=0` and `NOXTLS_TLS_RECORD_DUMP=0`. All three are the defaults.
- Keep `NOXTLS_SIDECHANNEL_PROFILE` at `balanced` or `constant_time_strict`.
- Compile out what you do not use. A feature that is not built cannot be negotiated or attacked. See [Footprint tuning](./guides/footprint-tuning.md).
- Use `-DWARNINGS_AS_ERRORS=ON` in CI, and run the unit tests in the configuration you ship.
- For a CNSA 2.0 deployment, set the mode to `NOXTLS_TLS13_CNSA2_STRICT` with `noxtls_tls_connection_set_cnsa2_mode()`, or build the `cnsa2_tls13` profile.

## Staying current

Security fixes ship in normal releases and are summarized in the [release notes](./release-notes.md). Each release with security fixes has its own page:

- [Security fixes in 0.4.0](./security-fixes-0.4.0.md)
- [Security fixes in 0.3.0](./security-fixes-0.3.0.md)

---
sidebar_position: 4
description: "NoxTLS documentation: security."
---

# Security

## General

Security for systems is mostly about disciplined operations, not only algorithm choice. A strong design can still fail if secrets leak through logs, outdated dependencies are shipped, or a permissive runtime configuration is used in production. Treat security as a lifecycle activity that starts at development time and continues through deployment, monitoring, and incident handling.

Production deployments should run with secure defaults, least privilege, and strict separation between environments. Development and staging are useful for testing controls, but they must not reuse production credentials or trust anchors. Teams should also define clear ownership for patching, key management, and certificate operations so that urgent remediation can happen quickly.

At a minimum, apply the following baseline controls:

- Use current, supported TLS versions and strong cipher suites in production.
- Keep the library and toolchain updated and apply security advisories.
- Store keys and secrets in secure storage where available, and avoid logging or exposing them.
- Run services with least privilege and isolate cryptographic operations from non-trusted components where practical.
- Require explicit opt-in for weaker or legacy behavior.
- Review third-party dependencies regularly, pin versions where appropriate, and remove unused packages.
- Enable auditing for authentication, key management, and configuration changes to support incident response.
- Document an incident process, including key compromise handling and certificate revocation procedures.

For vulnerability intake and coordinated disclosure workflow, see [Security Reporting](/docs/security-reporting).

## Cryptography

Modern cryptography is reliable when it is selected and integrated correctly. The main risk is often misuse, such as weak random generation, missing authentication, or bypassed certificate checks. Choose standard primitives, avoid custom protocol behavior, and make secure verification logic mandatory in production paths.

Core cryptographic expectations:

- Prefer **authenticated encryption** (for example, AES-GCM or ChaCha20-Poly1305) when both confidentiality and integrity are required.
- Use a cryptographically secure DRBG for key and nonce generation.
- Validate certificate chains and host names in TLS clients, and do not disable verification in production.

### TLS 1.2 suite policy (secure by default)

NoxTLS uses a secure-by-default TLS 1.2 cipher-suite posture:

- TLS 1.2 / DTLS 1.2 offer and negotiate only forward-secret AEAD suites (ECDHE-ECDSA, ECDHE-RSA, DHE-RSA with AES-GCM, ChaCha20-Poly1305, AES-CCM, AES-CCM_8). CBC-mode, static-RSA key exchange and 3DES suites are refused, also when an application allowlist names them.
- SHA-1 signatures are neither offered, accepted nor produced in TLS 1.2. A client that omits signature_algorithms (RFC 5246 implicit SHA-1) fails with `handshake_failure`.

Enable the legacy algorithms only when interoperability with older peers is required, and scope that exception tightly:

```bash
cmake -S noxtls -B noxtls/build-legacy \
  -DNOXTLS_CFG_TLS12_ENABLE_LEGACY_CIPHER_SUITES=ON \
  -DNOXTLS_CFG_TLS12_ENABLE_SHA1_SIGNATURES=ON
cmake --build noxtls/build-legacy
```

For non-CMake builds, set `NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES=1` and/or `NOXTLS_TLS12_ENABLE_SHA1_SIGNATURES=1` in `noxtls_config.h` (or equivalent compiler defines). TLS 1.0 / 1.1, when built, keep their CBC suites and MD5/SHA-1 signatures for connections of those versions only.

For full build-time configuration options and profile guidance, see the [Configuration Guide](/docs/configuration-guide).

### Post-quantum deployment guidance

When enabling PQC features:

- Treat current PQ TLS IDs as interoperability/prototyping values unless standards-track assignments are locked for your deployment target.
- Prefer hybrid migration paths (`X25519+ML-KEM`) during staged rollout where compatibility is required.
- Keep a compatibility fallback policy (classical groups/signatures) for peers that do not negotiate PQ paths.
- Track cryptographic agility in your certificate and key-management process so algorithm transitions remain operationally safe.

### Side-channel security

Side-channel attacks recover secret information from implementation behavior instead of breaking the underlying math. Common examples include timing leakage, cache effects, memory access patterns, and observable error behavior. These attacks are practical in some environments, especially on shared hardware or multi-tenant systems.

Reduce this risk by using constant-time implementations for secret-dependent operations, avoiding data-dependent branches and table lookups on secret material, and keeping the cryptographic boundary small. In higher assurance environments, isolate sensitive workloads from untrusted code and validate side-channel assumptions on each target platform.

#### Side-channel profiles and table defaults (0.5.50)

NoxTLS supports build-time side-channel profiles through `NOXTLS_SIDECHANNEL_PROFILE`:

- `performance`: disables constant-time comparisons (`NOXTLS_CT_COMPARE=0`), legacy cipher table scans (`NOXTLS_LEGACY_CIPHER_CONSTANT_TIME=0`), and ECC coordinate randomization (`NOXTLS_ECC_RANDOMIZE_COORDINATES=0`).
- `balanced` *(default)*: enables constant-time secret comparisons (`NOXTLS_CT_COMPARE=1`), constant-time legacy cipher S-box scans (`NOXTLS_LEGACY_CIPHER_CONSTANT_TIME=1`), and ECC Jacobian coordinate randomization (`NOXTLS_ECC_RANDOMIZE_COORDINATES=1`).
- `constant_time_strict`: enforces `NOXTLS_CT_COMPARE=1`, `NOXTLS_ECC_RANDOMIZE_COORDINATES=1`, and `NOXTLS_LEGACY_CIPHER_CONSTANT_TIME=1` at compile time (`noxtls_check_config.h` fails the build if these are overridden).

Starting in **0.5.50**, software **table-based AES** (`NOXTLS_AES_CONSTANT_TIME=0`, with `NOXTLS_AES_ROM_TABLES` defaulting to `0` on Arm Thumb-2 targets for RAM speed and `1` in flash/ROM elsewhere) and **4-bit table GHASH** (`NOXTLS_GCM_TABLE_BITS=4`, `NOXTLS_GCM_TABLE_BYTE_STEP=1`) are the defaults under every side-channel profile. Because table lookups index memory with secret-dependent values, systems with shared or attacker-observable data caches must opt in explicitly to the table-free constant-time software cores (or enable hardware AES/GHASH acceleration such as AES-NI, ARMv8 AES CE, PCLMULQDQ, or a SoC peripheral):

| Opt-in Macro | Default | Constant-Time Setting | Behavior |
|---|---|---|---|
| `NOXTLS_AES_CONSTANT_TIME` | `0` | `1` | Selects the table-free bitsliced Boyar-Peralta software AES core and masked MixColumns (no key- or data-dependent memory accesses or branches, including key expansion; saves ~5 KB of tables). When hardware AES backends (AES-NI, ARMv8 AES CE, or platform ports) are compiled in, they are dispatched first; in pure-software builds (`NOXTLS_AES_SOFTWARE_ONLY` active internally), `NOXTLS_AES_STACK_BURN=1` clears spilled round state after each call. |
| `NOXTLS_GCM_TABLE_BITS` | `4` | `0` | Selects the table-free bit-serial constant-time GHASH multiplier (16 B key state, no secret-indexed table lookups). |
| `NOXTLS_LEGACY_CIPHER_CONSTANT_TIME` | `1` (`0` in `performance`) | `1` | Scans the full 256-entry S-box / state table with masking in ARIA, Camellia, and RC4. DES/3DES always use branch-free bit handling and whole-table S-box scans. |
| `NOXTLS_ECC_RANDOMIZE_COORDINATES` | `1` (`0` in `performance`) | `1` | Randomizes Jacobian coordinates for secret-scalar ECC multiplications. |
| `NOXTLS_CT_COMPARE` | `1` (`0` in `performance`) | `1` | Constant-time comparisons in protocol verification, MAC/tag checks, and secret comparisons. |

Example strict table-free software build:

```bash
cmake -S noxtls -B noxtls/build-ct \
  -DNOXTLS_SIDECHANNEL_PROFILE=constant_time_strict \
  -DCMAKE_C_FLAGS="-DNOXTLS_AES_CONSTANT_TIME=1 -DNOXTLS_GCM_TABLE_BITS=0"
```

#### Post-quantum constant-time barriers (Falcon & ML-DSA)

In Falcon signing (`noxtls-lib/pkc/falcon/noxtls_falcon_internal.c`), software IEEE-754 floating-point conversion, rounding, and comparison masks are wrapped with `falcon_ct_barrier_u64()` and `falcon_ct_barrier_u32()` (`__asm__ volatile("" : "+r"(v))` on GCC/Clang, `volatile` fallback on other toolchains). These zero-instruction compiler barriers prevent aggressive optimizers (including Arm GNU 14.2 and GCC 15+ on Cortex-M0+) from recovering value ranges and lowering branchless masks into secret-dependent branches. Similar opaque constant-time barriers protect ML-DSA rejection sampling and hint generation.

Not covered by any software profile: hardware accelerator ports inherit the timing and DPA properties of the underlying silicon peripheral. For production systems exposed to shared or hostile compute environments, combine `NOXTLS_SIDECHANNEL_PROFILE=constant_time_strict` with `-DNOXTLS_AES_CONSTANT_TIME=1 -DNOXTLS_GCM_TABLE_BITS=0` (or hardware AES/CLMUL) and treat `performance` as an explicit exception.

### Key security

Key management usually determines the real security level of a deployment. Even strong algorithms provide little protection if private keys are copied broadly, rotated infrequently, or retained after compromise. Treat keys as controlled assets with explicit lifecycle and access policy.

Keys should be generated from approved CSPRNG or DRBG sources and sized according to current standards. Private keys should be protected in hardware-backed stores such as HSM, TPM, or secure element devices when available, with tightly restricted export paths. Implement lifecycle controls for creation, activation, rotation, revocation, backup, and secure destruction. Separate long-term identity keys from ephemeral session keys, prefer ephemeral key exchange for forward secrecy, and never hardcode keys in source code, firmware images, or default configuration.

### Memory security

Secrets are vulnerable while they are in memory, even if they are encrypted at rest. Bugs, crash dumps, debug tooling, and accidental telemetry can expose key material or plaintext. For C and systems-level code, memory discipline is a first-class security control.

Minimize the in-memory lifetime of secrets and wipe sensitive buffers immediately after use. Avoid unnecessary copies of key material, and pass references or opaque handles where practical. Disable core dumps and similar diagnostics on systems that process secrets in production. Use static and dynamic analysis to detect buffer misuse and undefined behavior, and ensure logs, crash reports, and telemetry redact secret-containing fields by default.

## Build and deployment

Build and release choices have direct security impact. Compiler warnings, sanitizer coverage, and reproducible release processes help prevent vulnerable artifacts from reaching production. Security hardening should be applied consistently across CI and local release workflows.

Build with warnings enabled and fix or document any suppressions. For additional hardening, consider `-DWARNINGS_AS_ERRORS=ON`, release builds with optimizations, and removal of debug symbols from production binaries when operationally appropriate.

For API details, see the [Crypto API](/docs/api).

## Security reporting and lifecycle

- Use private reporting channels for suspected vulnerabilities.
- Include affected version(s), deployment context, and minimal reproduction data in reports.
- Prepare coordinated fixes across code, tests, and docs/release notes.
- Publish mitigations and affected-range guidance once patches are available.

See:

- [Security Reporting](/docs/security-reporting)
- [Release Notes](/docs/release-notes)

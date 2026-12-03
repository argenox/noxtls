---
sidebar_position: 14
title: CNSA 2.0 TLS Readiness
description: NoxTLS CNSA 2.0 TLS profile, customer integration, resource measurement, and evidence boundaries.
---

# CNSA 2.0 TLS Readiness

This guide describes the NoxTLS TLS 1.3 CNSA 2.0 profile and the work an integrator must complete before deciding whether a product is suitable for a particular deployment. A build profile or successful handshake is implementation evidence. It is not a CAVP result, CMVP validation, NIAP evaluation, CSfC approval, or system authorization.

## CNSA 2.0 algorithm and TLS profile

The October 2026 NSA CNSA 2.0 FAQ, version 2.2, lists AES-256, ML-KEM-1024, ML-DSA-87, and SHA-384 or SHA-512 for general use. It allows ML-DSA-87 for signatures including software and firmware signing; LMS and XMSS are also allowed for software/firmware-signing use under NIST SP 800-208, with LMS SHA-256/192 recommended. SHA3-384/SHA3-512 are limited to internal hardware integrity processes, and SLH-DSA is not approved for NSS use. ([NSA CNSA 2.0 FAQ, version 2.2](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/1/CSI_CNSA_2.0_FAQ_.PDF))

As checked 2 December 2026, the current CNSA 2.0 TLS 1.3 profile is [draft-becker-cnsa2-tls-profile-06](https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/06/). It is an informational Internet-Draft, not an IETF standard. The draft specifies TLS 1.3, `TLS_AES_256_GCM_SHA384`, ML-KEM-1024 for key establishment, and ML-DSA-87 for TLS signatures and certificate signatures. A connection that negotiates TLS 1.2 or lower is not CNSA-compliant under this TLS 1.3 profile. The corresponding [CNSA 2.0 certificate and CRL profile, revision 08](https://datatracker.ietf.org/doc/draft-jenkins-cnsa2-pkix-profile/08/) is also an informational Internet-Draft. Recheck both documents and applicable NSA/CNSS guidance when qualifying a release; draft text, identifiers, and interoperability can change.

IETF hybrid TLS key agreement is now specified in [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html), which defines hybrid ECDHE-MLKEM groups. NSA’s October 2026 FAQ says CNSA 2.0 does not require hybrids for security and cautions against non-standardized hybrid solutions in NSS outside specified exceptions. RFC 10024 standardizes hybrid groups, but a hybrid group is not a substitute for the standalone ML-KEM-1024 key establishment currently required by the CNSA 2.0 TLS profile draft. The [standalone ML-KEM TLS draft](https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/) and the CNSA profile draft should be tracked independently.

## NoxTLS profile scope

`NOXTLS_PROFILE=cnsa2_tls13` is a build-time profile for the NoxTLS CNSA 2.0 TLS 1.3 path. It selects the `NOXTLS_PROFILE_CNSA2_TLS13` compile-time profile marker. Applications using a general build can also explicitly configure the TLS 1.3 or unified connection API with the CNSA policy:

- TLS 1.3 context: `noxtls_tls13_set_cnsa2_mode()` and `noxtls_tls13_is_cnsa2()`.
- Unified connection: `noxtls_tls_connection_set_cnsa2_mode()` and `noxtls_tls_connection_is_cnsa2()`.

Use the corresponding public header for the context type and function signature. A runtime policy does not restore algorithms omitted from a build. For predictable deployment, record both the CMake cache and the runtime policy selected for each connection path. The strict profile is intended to fail closed when the negotiated connection cannot satisfy the configured CNSA policy; applications should not add an automatic classical downgrade after such a failure.

The CMake profile and runtime mode are integration controls only. They do not establish that an entire product uses only CNSA 2.0 algorithms, that all security services are inside a validated cryptographic module, or that the product is approved for an NSS or CSfC use case.

## External validation and authorization gates

The assurance boundary depends on what is being procured and how it is used:

1. **Algorithm implementation:** CAVP validation applies to a defined algorithm implementation and its recorded operational environment. Informal vector testing is useful engineering evidence but is not a NIST validation certificate.
2. **Cryptographic module:** CMVP validates a defined cryptographic module to FIPS 140. The module certificate and Security Policy identify the module version, approved mode, services, algorithm validations, caveats, and operational environment. A library or product does not become FIPS 140 validated merely by implementing FIPS algorithms or obtaining individual algorithm certificates.
3. **Product evaluation:** NIAP evaluates a product/Target of Evaluation against an applicable Protection Profile and Security Target. The evaluated product, release, configuration, platform, and claimed PP/functional packages must match the procurement item. A library profile is not a NIAP product evaluation.
4. **Deployment decision:** NSS procurement and operation remain subject to the customer’s system requirements, applicable CNSS policy, approved product/protection profile, Risk Management Framework, authorizing official, and any required NSA/CSfC direction or waiver. A supplier cannot authorize the customer’s system by shipping a profile or evidence package.

NIST states that CAVP algorithm validation is a prerequisite for algorithms included as approved services in CMVP module validation; it also states that CAVP/CMVP do not test industry-protocol conformance. NIST’s CMVP guidance tells purchasers to verify the exact validation and Security Policy. ([CAVP overview](https://csrc.nist.gov/Projects/Cryptographic-Algorithm-Validation-Program), [CMVP FAQ](https://csrc.nist.gov/Projects/Cryptographic-Module-Validation-Program/FAQs), [validated modules](https://csrc.nist.gov/Projects/cryptographic-module-validation-program/validated-modules))

For NSS, the NSA FAQ says quantum-resistant algorithms should be implemented in NIAP-validated products or in accordance with other implementation-specific guidance, and that this typically includes CMVP-validated modules. It also says commercial products used in NSS must meet the applicable NIAP/CNSSP-11 requirements. Confirm the exact route with the customer’s acquisition authority and authorizing official. ([NSA CNSA 2.0 FAQ v2.2](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/1/CSI_CNSA_2.0_FAQ_.PDF), [NIAP Protection Profiles](https://www.niap-ccevs.org/protectionprofiles))

## Transition dates for NSS planning

The October 2026 NSA FAQ says that new NSS deployments are expected to be CNSA 2.0 compliant beginning 1 January 2027 unless a profile explicitly says otherwise. Equipment and services that cannot support CNSA 2.0 are to be phased out by 31 December 2030 unless an exception applies; CNSA 2.0 algorithms are mandated for use by 31 December 2031 unless otherwise noted. The FAQ also says NIAP will begin archiving partially quantum-resistant and quantum-vulnerable product certificates as fully resistant products become available, expects this to start in late 2027, and expects products certified before 2027 to require revalidation before the end of the decade. These are NSS planning and policy dates, not a blanket commercial-product certification schedule. Apply the current CNSSP 15 text, system-specific guidance, transition provisions, and approved waivers to the customer’s case. ([NSA CNSA 2.0 FAQ v2.2, “Timeframe” and “CNSSP 15”](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/1/CSI_CNSA_2.0_FAQ_.PDF))

## Customer readiness workflow

1. Identify the exact product, use case, NSS status, procurement category, target OS/processor, and applicable NIAP PP or NSA/CSfC capability package.
2. Select the NoxTLS build profile and runtime policy for the TLS endpoint; review the resulting compiled feature set and every alternate connection path.
3. Provision ML-DSA-87 credentials and trust material that match the applicable CNSA certificate profile. Set and maintain reliable UTC for validity checks.
4. Establish an authenticated, freshness-bounded revocation-information lifecycle. If the shipped NoxTLS build supports provisioned CRLs only, own retrieval, authentication, freshness, update, expiry, and outage policy at the application level; do not assume OCSP support.
5. Test the complete client/server exchange with the intended peer implementation and actual certificate chain. Capture sanitized handshake evidence to show negotiated protocol, cipher suite, key establishment group, peer signature scheme, certificate validation, and revocation decision.
6. Measure target memory, flash, stack, handshake time, transport behavior, and sustained operation using the [embedded-resource method](./cnsa2-memory-measurement.md).
7. Assemble the [procurement evidence record](./cnsa2-procurement-evidence.md), then have the customer validate each external certificate, NIAP listing, caveat, and system authorization requirement.

For software or firmware signature verification, use the separate [firmware integration guide](./cnsa2-firmware-integration.md). Its rollback-counter and signing-process requirements are platform responsibilities.

## References

- [NSA CNSA 2.0 FAQ, October 2026 version 2.2 (PDF)](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/1/CSI_CNSA_2.0_FAQ_.PDF)
- [CNSS policy issuances portal](https://www.cnss.gov/CNSS/issuances/Policies.cfm) — obtain and apply the current CNSSP 15 text for the customer’s use case.
- [CNSS Policy 15 background and NSA CSfC resources](https://www.nsa.gov/Resources/Commercial-Solutions-for-Classified-Program/capability-packages/)
- [CNSA 2.0 TLS 1.3 profile, revision 06](https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/06/)
- [CNSA 2.0 certificate and CRL profile, revision 08](https://datatracker.ietf.org/doc/draft-jenkins-cnsa2-pkix-profile/08/)
- [TLS hybrid key agreement, RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)
- [TLS standalone ML-KEM draft](https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/)
- [NIST FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204: ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST CAVP](https://csrc.nist.gov/Projects/Cryptographic-Algorithm-Validation-Program)
- [NIST CMVP FAQs](https://csrc.nist.gov/Projects/Cryptographic-Module-Validation-Program/FAQs)
- [NIAP Protection Profiles](https://www.niap-ccevs.org/protectionprofiles)
- [NIAP Product Compliant List and evaluation FAQ](https://www.niap-ccevs.org/Product/PCL.cfm)

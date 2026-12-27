---
sidebar_position: 17
title: CNSA 2.0 Procurement Evidence Record
description: Fillable evidence template for customer procurement review of products using the NoxTLS CNSA 2.0 TLS profile.
---

# CNSA 2.0 Procurement Evidence Record

Use this template to collect verifiable evidence for one exact product and deployment. Replace every `<fill in>` field. Use `Not claimed`, `Not applicable`, or `Pending` where appropriate; do not leave an unknown status looking like a passed gate. Attach source documents or exact registry records. This record supports the procuring organization’s review but is not itself an authorization, certificate, or claim that NoxTLS or the product is CNSA-compliant.

## A. Procurement item

| Field | Value |
|---|---|
| Procuring organization / system owner | `<fill in>` |
| NSS status and information category | `<fill in>` |
| Product name, vendor, SKU, hardware revision | `<fill in>` |
| Product software/firmware version and artifact hash | `<fill in>` |
| NoxTLS version, commit, patch list, license | `<fill in>` |
| OS/RTOS, CPU, compiler and toolchain version | `<fill in>` |
| CMake build profile and cache/config digest | `<fill in>` |
| Runtime TLS policy and enabled network endpoints | `<fill in>` |
| TLS peer(s), peer version, and interop evidence ID | `<fill in>` |
| Use case (client, server, mutual TLS, DTLS, etc.) | `<fill in>` |
| Applicable CNSSP/NIAP PP/EP/CSfC package or other guidance | `<fill in>` |
| Customer security contact / authorizing official | `<fill in>` |
| Evidence package revision and date | `<fill in>` |

## B. Claims and evidence

| Claim or gate | Evidence to attach or verify | Status / reference |
|---|---|---|
| NoxTLS compile configuration | CMake cache, compiler definitions/compile commands, source commit, final binary hash, effective enabled-feature list | `<Pending / fill in>` |
| Runtime TLS policy | API call-site review; runtime configuration; sanitized packet evidence showing the negotiated version, suite, group, and signature scheme | `<Pending / fill in>` |
| CNSA TLS interoperability | Peer identity/version; exact profile and certificate-profile revisions; positive and negative test cases; test logs and sanitized capture | `<Pending / fill in>` |
| Certificate path and revocation behavior | Trust-anchor provenance, certificate profile/chain, identity and UTC checks, CRL or OCSP design, freshness policy, fail behavior | `<Pending / fill in>` |
| CAVP algorithm validation | NIST CAVP record and certificate/implementation identifier for each claimed algorithm, exact implementation and operational environment | `<Pending / Not claimed / fill in>` |
| CMVP module validation | Active CMVP certificate number, module name/version, Security Policy, approved mode, services, caveats, bound modules, exact operational environment and installation guidance | `<Pending / Not claimed / fill in>` |
| Product uses the validated module as claimed | Signed vendor statement identifying product/version, embedded module boundary, all crypto services and certificate number; verify match against CMVP entry and Security Policy | `<Pending / Not claimed / fill in>` |
| NIAP product evaluation | NIAP validation record and exact product release, Security Target, claimed Protection Profile/functional package, evaluated configuration and platform | `<Pending / Not claimed / fill in>` |
| NSA / CSfC procurement status | Applicable product list, capability package, implementation-specific guidance, system composition evidence, or written waiver/reference if required | `<Pending / Not claimed / fill in>` |
| System authorization | Customer security categorization, RMF package, AO approval, operating conditions, residual risk and transition/waiver decision | `<Customer-owned / fill in>` |
| Embedded resource qualification | Per-target map, heap, stack, timing, certificate/CRL sizes, test conditions and margins; see [measurement guide](./cnsa2-memory-measurement.md) | `<Pending / fill in>` |
| Supply chain and maintenance | SBOM/dependency set, source/build provenance, update and vulnerability response process, signing/update path, support term | `<Pending / fill in>` |

## C. Product/module boundary questions

Record answers with architecture documents and certificate references:

1. What exact bytes and services are inside the claimed cryptographic module boundary? Is the NoxTLS library itself the validated module, part of a validated module, or outside the module boundary?
2. Which component supplies each claimed cryptographic service: NoxTLS, an OS/provider API, a hardware module, accelerator, or another library?
3. Is the product’s NoxTLS build the same source/binary, version, configuration, compiler and operational environment covered by the claimed validation? If porting guidance is relied upon, attach it and have the vendor/lab confirm the permitted environment.
4. Is the required ML-KEM/ML-DSA implementation included in the CMVP certificate’s approved services and CAVP references? If not, state this plainly and ask the customer whether implementation-specific guidance or another validation route applies.
5. Are the requested services used in the exact FIPS-approved mode and documented configuration? Record any non-approved services, caveats, exclusions, or bypasses.
6. Does the NIAP evaluation cover the procured product, version, platform, and actual deployment configuration? Identify the TOE boundary and any platform dependencies.

NIST advises purchasers to check the CMVP validated-module record and Security Policy. It cautions that algorithm certificates alone do not establish FIPS 140 module validation; the module certificate also does not assess supplier reliability or product supply-chain risk. ([NIST validated modules](https://csrc.nist.gov/Projects/cryptographic-module-validation-program/validated-modules), [CMVP FAQ](https://csrc.nist.gov/Projects/Cryptographic-Module-Validation-Program/FAQs), [CAVP overview](https://csrc.nist.gov/Projects/Cryptographic-Algorithm-Validation-Program))

## D. Customer review and disposition

| Decision | Value |
|---|---|
| Procurement requirement / policy citation | `<fill in>` |
| Confirmed product listing and certificate status checked on | `<fill in>` |
| Outstanding external validation/evaluation gates | `<fill in>` |
| Accepted limitations, caveats, and compensating controls | `<fill in>` |
| AO decision, conditions, waiver, or exception reference | `<fill in>` |
| Final disposition (approved for stated scope / rejected / pending) | `<fill in>` |
| Reviewer and date | `<fill in>` |

The customer should recheck the current NSA/CNSS, NIST, NIAP, and CSfC registries immediately before procurement and authorization. Certificate status, product listings, profile revisions, operational environments, and acquisition policy can change.

## Primary sources

- [NSA CNSA 2.0 FAQ, October 2026 version 2.2](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/1/CSI_CNSA_2.0_FAQ_.PDF)
- [CNSS policy issuances portal](https://www.cnss.gov/CNSS/issuances/Policies.cfm)
- [NSA CSfC capability packages and product guidance](https://www.nsa.gov/Resources/Commercial-Solutions-for-Classified-Program/capability-packages/)
- [NIST CAVP](https://csrc.nist.gov/Projects/Cryptographic-Algorithm-Validation-Program)
- [NIST CMVP FAQs](https://csrc.nist.gov/Projects/Cryptographic-Module-Validation-Program/FAQs)
- [NIST validated modules](https://csrc.nist.gov/Projects/cryptographic-module-validation-program/validated-modules)
- [NIAP Protection Profiles](https://www.niap-ccevs.org/protectionprofiles)
- [NIAP Product Compliant List](https://www.niap-ccevs.org/Product/PCL.cfm)
- [CNSA 2.0 TLS 1.3 profile draft, revision 06](https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/06/)
- [CNSA 2.0 certificate and CRL profile draft, revision 08](https://datatracker.ietf.org/doc/draft-jenkins-cnsa2-pkix-profile/08/)

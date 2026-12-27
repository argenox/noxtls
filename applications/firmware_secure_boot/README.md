# CNSA 2.0 secure-boot verification example

`verify_then_boot.c` is a platform-neutral example for the sequence a boot
manager should follow: authenticate a signed manifest, read and hash the
staged image in bounded chunks, enforce a secure monotonic security-version
floor, atomically advance that floor, and only then invoke the platform boot
handoff. It does not update flash or jump to an address itself.

## Signed manifest

The API has a fixed 112-byte canonical encoding. It is not a C struct dump.
All integer fields use network byte order. The signed bytes are:

| Offset | Bytes | Field |
| ---: | ---: | --- |
| 0 | 8 | Domain tag `NOXFWC2\0` |
| 8 | 1 | Format version, currently 1 |
| 9 | 1 | Signature algorithm code |
| 10 | 2 | Reserved zero bytes |
| 12 | 4 | Algorithm parameter |
| 16 | 4 | Second parameter (LM-OTS type for LMS; otherwise zero) |
| 20 | 16 | Product identifier |
| 36 | 16 | Component identifier |
| 52 | 8 | Security version number (SVN) |
| 60 | 4 | Exact image length in bytes |
| 64 | 48 | SHA-384 digest of the exact image bytes |

The boot manager supplies expected product and component IDs from its trusted
platform configuration. It compares them with the authenticated manifest to
prevent a valid image for another device family or component from being
accepted.

## Verification policy

The example accepts ML-DSA-87 and SP 800-208 single-tree LMS / XMSS. LMS type
codes and matching LM-OTS type codes must be from the SP 800-208 parameter
profile. XMSS parameters are checked with NoxTLS metadata and must be marked
SP 800-208 approved and non-multi-tree. HSS, XMSS^MT, SLH-DSA, ML-DSA-44/65,
and unsupported parameter sets are rejected. The October 2026 NSA CNSA 2.0 FAQ
lists ML-DSA-87 and lists all SP 800-208 LMS / XMSS parameters for firmware
signing; this implementation deliberately limits the stateful schemes to
single-tree profiles. See the [NSA FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/1/CSI_CNSA_2.0_FAQ_.PDF)
and [NIST SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final).

The NoxTLS ML-DSA verifier needs caller-owned workspace (11,264 bytes, 4-byte
aligned). LMS and XMSS verification use their streaming verifier contexts and
do not allocate a full image buffer. Image bytes are SHA-384 hashed as the boot
manager reads the staged image.

## Platform integration contract

Call `noxtls_fw_verify_then_boot` only for an immutable staged image. The
`read_image` callback must return the same bytes the boot callback will execute.
The monotonic-counter callbacks must use hardware-backed or otherwise
rollback-resistant storage. `compare_advance` is an atomic compare-and-advance:
it verifies the stored value still equals `expected_floor` and commits
`desired_floor` durably, accepting equality as a no-op. It must reject torn
writes, races, counter rollback, and storage errors. A package whose SVN is
below the stored floor is rejected. Equal SVN is allowed to boot an already
active image; deployments that require unique release numbering should issue
strictly increasing SVN values for each security-relevant release.

The platform must preserve the verified staged image across power loss between
counter advancement and the boot handoff, or implement an equivalent crash-safe
pending-image transaction. Otherwise advancing the floor before boot can make
the prior image unbootable. The hardware root of trust, recovery path, update
atomicity, counter endurance, device identity source, and final handoff remain
vendor-specific and need platform security review.

Production signing keys must remain non-exportable in the release HSM or
approved cryptographic module. LMS/XMSS are stateful: each private key needs a
single authoritative signer and durable anti-rollback signature-index state;
do not clone, snapshot, or restore an older private-key state. The verifier
example intentionally contains no signer or private key. NIST SP 800-208
requires key and signature generation in hardware cryptographic modules that
prevent secret-key export.

The NoxTLS routines provide cryptographic verification and policy checks. This
sample is an integration starting point, not a validated secure-boot product or
a claim of CNSA / FIPS certification.

# Security Policy

## Reporting a Vulnerability

If you believe you have discovered a security vulnerability in NoxTLS,
please report it privately.

Do NOT open a public GitHub issue.

Send reports to:

security@argenox.com

Please include:

- Description of the issue
- Affected versions and build configuration/profile
- Reproduction steps or proof of concept (if available)
- Impact assessment (if known)

We will acknowledge receipt within 2 business days.

## Disclosure Policy & CVE Advisories

Argenox follows a coordinated disclosure process:

1. Acknowledge report (within 2 business days)
2. Validate vulnerability and assess severity/impact
3. Develop and verify fix (with regression tests)
4. Notify affected commercial customers under embargo
5. Publish a security advisory, release notes, and patched community release

For confirmed vulnerabilities affecting a supported release, Argenox publishes
a GitHub Security Advisory and requests a CVE identifier where appropriate
(high/critical protocol, cryptographic, or memory-safety flaws). Historical
and current security fixes are documented in
[docs/docs/security-fixes.md](docs/docs/security-fixes.md).

We request that researchers allow reasonable time for remediation
before public disclosure.

## Supported Versions

| Version | Status | Supported |
|---------|--------|-----------|
| `1.x`   | Planned LTS | Planned (upcoming LTS branch) |
| `0.5.x` (`0.5.50`) | Current release | Yes |
| `< 0.5.0` | End of life | No (upgrade to `0.5.50`) |

## Security Updates

Security fixes are provided:

- To commercial customers immediately
- To GPL community releases after coordinated disclosure

See [Security Fixes](docs/docs/security-fixes.md) for the current release's
security and cryptographic hardening changelog.

## Verifying Release Artifacts

Every official GitHub Release publishes:

- `SHA256SUMS.txt` — SHA-256 checksums for all release archives and the SBOM
- `noxtls-v<version>.cdx.json` — CycloneDX 1.5 JSON Software Bill of Materials (SBOM) recording library/CLI/port components, license expression (`GPL-2.0-or-later OR LicenseRef-NoxTLS-Commercial`), source commit SHA, and SHA-256 digests of every release archive

### Verify Checksums

On Linux:

```bash
sha256sum -c --ignore-missing SHA256SUMS.txt
```

On macOS:

```bash
shasum -a 256 -c --ignore-missing SHA256SUMS.txt
```

On Windows (PowerShell):

```powershell
Get-FileHash .\noxtls-static-library-linux-x64-v0.5.50.tar.gz -Algorithm SHA256
# Compare the lowercase hash against the matching entry in SHA256SUMS.txt
```

### Inspect the CycloneDX 1.5 SBOM

Verify the SBOM file itself via `SHA256SUMS.txt`, then inspect provenance,
license, and recorded archive hashes (for example with `jq` or Python):

```bash
python3 -c 'import json, sys; b = json.load(open(sys.argv[1])); print(b["bomFormat"], b["specVersion"], b["metadata"]["component"]["version"], b["metadata"]["component"]["licenses"])' noxtls-v0.5.50.cdx.json
```

## Encryption and Key Handling

All cryptographic operations are designed for embedded
constrained environments. Configuration must be reviewed
carefully for production deployments.

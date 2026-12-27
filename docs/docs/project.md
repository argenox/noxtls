---
title: Project
description: "NoxTLS project information: where releases are published, how the documentation is versioned, and the steps maintainers follow for a release."
---

# Project

This page covers project-level information for NoxTLS: the release model and the documentation lifecycle.

## Release model

- Releases are published on [GitHub Releases](https://github.com/argenox/noxtls/releases). The release tag matches the version in `noxtls_version.h`.
- [Release notes](./release-notes.md) list the changes, fixes and known issues for the version you are reading.
- Security fixes are described per release. See [security reporting](./security-reporting.md) for how to report a vulnerability.

## Documentation versions

- The docs in `docs/docs` describe the current release.
- Each release has a frozen snapshot. Use the version dropdown in the navigation bar to read the docs for an older release.

## Documentation lifecycle

Maintainers follow these steps for a release:

1. Update the docs for the code changes: API pages, guides and release notes.
2. Run `python3 scripts/check_docs_style.py` and build the site to check links.
3. Add the release to `docs/changelog.json`.
4. Generate the release notes with `node scripts/generate-release-notes.js .`.
5. Create the version snapshot.

The full procedure is in [`docs/VERSIONING.md`](https://github.com/argenox/noxtls/blob/master/docs/VERSIONING.md). The API reference pipeline is described in the [API reference](./api/README.md#how-the-pages-are-maintained).

## Scope

- TLS 1.0 to 1.3 and DTLS 1.2 and 1.3
- X.509 certificates and certificate tooling
- Symmetric ciphers, message digests, MAC and key derivation
- Public key cryptography, classical and post-quantum
- Embedded integration: ports, hardware acceleration and sample applications

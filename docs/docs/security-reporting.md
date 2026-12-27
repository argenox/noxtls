---
title: Reporting a Vulnerability
description: "How to report a suspected NoxTLS vulnerability privately, what to include, and how Argenox handles coordinated disclosure."
---

# Reporting a vulnerability

Report suspected vulnerabilities in NoxTLS privately. Do not open a public GitHub issue and do not publish details before a fix is available.

## How to report

Send email to [security@argenox.com](mailto:security@argenox.com) with the subject line "Security Report: noxtls".

Argenox acknowledges a report within 2 business days.

## What to include

- A description of the issue
- The affected version or versions, and the build profile and options
- The environment: operating system or RTOS, compiler, target CPU
- Steps to reproduce, or a minimal test case or proof of concept if you have one
- Your assessment of the impact on confidentiality, integrity or availability, if known
- Any mitigation you already use

## What happens next

Argenox follows a coordinated disclosure process:

1. The report is acknowledged.
2. The vulnerability is validated and its severity assessed.
3. A fix is developed and tested.
4. Affected commercial customers are notified.
5. An advisory is published after the fix is available.

Please allow reasonable time for a fix before public disclosure.

The policy of record, including the supported version table, is [SECURITY.md](https://github.com/argenox/noxtls/blob/master/SECURITY.md) in the repository.

## Where fixes are announced

- [Release notes](./release-notes.md)
- [Security fixes in 0.4.0](./security-fixes-0.4.0.md)
- [Security fixes in 0.3.0](./security-fixes-0.3.0.md)
- [Security considerations](./security.md)

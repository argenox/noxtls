---
sidebar_position: 14
title: TLS test
description: "NoxTLS TLS test sample application: build, usage, and command-line options."
---

# TLS test

TLS test client: handshake and encryption/decryption verification.

In-process test: creates TLS server and client, connects via callbacks,
performs handshake and verifies encryption/decryption. No command-line
parameters required; run from project or build directory.

TLS test client for exercising the NoxTLS TLS stack.

## Building

Built as part of the main project when `BUILD_APPLICATIONS` is ON. Target name: `tls_test`. Executable: `binary/noxtls-tls_test`.

## Usage

Run `noxtls-tls_test` with no arguments. The test runs in one process and does not open a network connection.

| Option | Description |
| --- | --- |
| `-h`, `--help` | Show the option list. |
| `--noxsight=on` or `--noxsight=off` | Turn NoxSight trace output on or off. The default is on. |
| `--noxsight-on`, `--noxsight-off` | Same as above. |
| `--ns-level=<name or 0-4>` | Trace level: `error`, `warn`, `info`, `debug` or `trace`. The default is `trace`. |
| `--ns-modules=<list>` | Modules to trace, comma-separated, or `all` or `none`. Names: `handshake`, `record`, `x509`, `crypto`, `io`, `session`, `keysched`, `alert`. |
| `--ns-mask=<number>` | Module bitmask in hex or decimal. Overrides `--ns-modules`. |
| `--ns-sink=stdout`, `stderr` or `file` | Where the trace goes. The default is `stdout`. |
| `--ns-file=<path>` | Trace file, with `--ns-sink=file`. |

## Examples

tls_test


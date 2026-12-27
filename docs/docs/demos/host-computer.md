---
sidebar_position: 3
title: Host computer
description: Build NoxTLS on Linux, macOS or Windows, run the sample programs and the unit tests, and enable host AES acceleration.
keywords:
  - host
  - desktop
  - cmake
  - demo
  - linux
  - windows
  - macos
---

# Host computer

You can build and run every part of NoxTLS on Linux, macOS or Windows without a board. Use a host build to learn the API, to test your application logic and to run interoperability tests against other TLS stacks.

The [Quickstart](../start-here/quickstart.md) has the step-by-step build. This page is the reference for what a host build contains.

## Prerequisites

- CMake 3.10 or newer
- A C99 compiler: GCC, Clang, MSVC or MinGW
- Network access, only for samples that contact a remote server

[BUILDING.md](https://github.com/argenox/noxtls/blob/master/BUILDING.md) has the toolchain notes for each platform.

## Build

From the repository root:

```bash
cmake -S . -B build -D BUILD_TESTS=OFF
cmake --build build --config Release
```

The tools are written to `binary/` in the repository root. On macOS with a single target architecture the directory is `binary-arm64/` or `binary-x86_64/`.

On macOS you can build both Apple Silicon and Intel binaries in one step:

```bash
cmake -S . -B build -D BUILD_TESTS=OFF -D NOXTLS_BUILD_MACOS_APPLICATION_SLICES=ON
cmake --build build --target noxtls_macos_application_slices
```

## Sample programs

| Program | What it shows | Page |
|---------|---------------|------|
| `dtls_psk_demo` | DTLS 1.2 and 1.3 PSK exchange in one process, no network | [DTLS PSK demo](../applications/app_dtls_psk_demo.md) |
| `https_client` | HTTPS GET over TLS 1.2 or 1.3 | [HTTPS client](../applications/app_https_client.md) |
| `https_server` | HTTPS server with many options | [HTTPS server](../applications/app_https_server.md) |
| `noxtls-cert` | Inspect, convert and check certificates and keys | [cert tool](../applications/app_cert.md) |
| `certgen` | Generate keys, requests and self-signed certificates | [certgen](../applications/app_certgen.md) |
| `noxtls` | Digests, encryption, key and certificate operations in one tool | [noxtls tool](../applications/app_noxtls.md) |

The three tutorial programs are built into `build/applications/examples/`:

| Program | Tutorial |
|---------|----------|
| `tls_client_min` | [Your first TLS client](../start-here/tls-client.md) |
| `tls_server_min` | [Your first TLS server](../start-here/https-server.md) |
| `dtls_psk_min` | [Your first DTLS endpoint](../start-here/dtls-embedded.md) |

## Smoke tests

DTLS, no network needed:

```bash
./binary/dtls_psk_demo
./binary/dtls_psk_demo 1.3
```

HTTPS against a local server. Create `server.crt` and `server.key` as shown in the [Quickstart](../start-here/quickstart.md#4-run-a-local-https-server-and-client), then run the server and the client in two terminals:

```bash
./binary/https_server 8443 --cert server.crt --key server.key
./binary/https_client https://localhost:8443/ tls13 --ca server.crt
```

HTTPS against a public server. `https_client` has no built-in CA list, so download the root certificate of the site and pass it with `--ca`:

```bash
curl -o isrgrootx1.pem https://letsencrypt.org/certs/isrgrootx1.pem
./binary/https_client https://letsencrypt.org/ 443 tls13 --ca isrgrootx1.pem
```

When the host is `localhost` or `127.0.0.1` and `--ca` is missing, the client loads `server.crt` from the current directory. For any other host a missing `--ca` is an error.

Certificates:

```bash
./binary/noxtls-cert info -i server.crt
./binary/noxtls-cert verify -i server.crt
```

## Unit tests

`BUILD_TESTS` is `ON` by default. Build with tests and run them with CTest:

```bash
cmake -S . -B build
cmake --build build --config Release
ctest --test-dir build
```

Run the tests after you change the configuration, for example after you select a profile or turn features off.

## AES acceleration on the host

| Host | CMake option |
|------|--------------|
| x86 and x86-64 with AES-NI | `NOXTLS_CFG_FEATURE_AES_ACCEL_NI=ON` |
| Apple Silicon | `NOXTLS_CFG_FEATURE_AES_ACCEL_APPLE=ON` |

Both are off by default. See the [Configuration reference](../configuration-guide.md).

## Next step

Move to hardware with [ESP32](./esp32.md) or [STM32F413ZH](./stm32/stm32f413zh.md).

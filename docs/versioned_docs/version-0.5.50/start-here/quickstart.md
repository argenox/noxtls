---
sidebar_position: 2
title: 5 Minute Quickstart
description: Build NoxTLS and run sample TLS/HTTPS applications in a few minutes.
keywords:
  - quickstart
  - cmake
  - build
  - tutorial
---

# 5 Minute Quickstart

This guide gets the NoxTLS library and sample applications built on a desktop host. It assumes CMake and a C compiler are already installed.

## 1. Clone and configure

From the `noxtls` repository root (the directory that contains the top-level `CMakeLists.txt`):

```bash
cmake -S . -B build -D BUILD_TESTS=OFF
```

`BUILD_APPLICATIONS` is **ON** by default, so sample programs are included in the build.

## 2. Build

```bash
cmake --build build --config Release
```

On Linux/macOS you can add `-j` for parallel compilation. Built application binaries are written to:

- **Linux / macOS / MSYS2 (Make or Ninja):** `./build/binary/`
- **Windows (Visual Studio multi-config):** `.\build\binary\Release\`

## 3. Run a smoke test

**DTLS PSK demo** (in-process, no network setup):

```bash
./build/binary/dtls_psk_demo 1.3
./build/binary/dtls_psk_demo 1.2
```

Running `./build/binary/dtls_psk_demo` with no arguments runs both DTLS 1.2 and DTLS 1.3 interactively (pausing for Enter between demos).

**Local HTTPS server and client** (self-contained, no internet required):

Generate a self-signed leaf test certificate directly with the bundled `noxtls` CLI (no OpenSSL required — or use the same flags with `openssl req`):

```bash
./build/binary/noxtls req -x509 -newkey rsa:2048 -keyout server.key -out server.crt -days 365 -nodes \
  -subj "/CN=localhost" \
  -addext "basicConstraints=CA:FALSE" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
```

*(In Git Bash / MSYS2 on Windows, prefix the command with `MSYS_NO_PATHCONV=1` so `/CN=localhost` is not converted to a Windows path.)*

Start the sample server in one terminal and connect with `https_client` in another:

```bash
# Terminal 1
./build/binary/https_server 8443 --cert server.crt --key server.key

# Terminal 2
./build/binary/https_client https://127.0.0.1:8443 --ca server.crt --showcerts
```

`https_client` defaults to `auto` (TLS 1.3 with TLS 1.2 fallback) and does **not** load the operating system trust store automatically — pass a PEM CA bundle (such as `cacert.pem`) or a single PEM/DER trust-anchor certificate with `--ca <ca.pem|der>`.

**Certificate utility** (`noxtls-cert`):

```bash
./build/binary/noxtls-cert info -i server.crt
```

## 4. Optional: enable post-quantum features

Rebuild with ML-KEM and ML-DSA if you need PQC APIs or TLS 1.3 PQ groups:

```bash
cmake -S . -B build -D BUILD_TESTS=OFF \
  -D NOXTLS_CFG_FEATURE_ML_KEM=ON \
  -D NOXTLS_CFG_FEATURE_ML_DSA=ON
cmake --build build --config Release
```

See [Configuration Guide](../configuration-guide) for profiles and other feature gates.

## Troubleshooting

| Issue | What to try |
|-------|-------------|
| CMake too old | Require CMake 3.10+ (`cmake --version`) |
| MSVC link errors on apps | Build from **x64 Native Tools** prompt; see [BUILDING.md](https://github.com/argenox/noxtls/blob/main/BUILDING.md) |
| `https_client` reports no trust anchor or cert failure | Pass `--ca <ca-bundle.pem\|root.crt>` (supports multi-certificate PEM CA bundles as well as single PEM/DER certs). Self-signed test certs must include `basicConstraints=CA:FALSE` and a matching `subjectAltName`. |
| Binaries not found in `./binary/` | Application binaries are placed inside the build tree: `./build/binary/` (Make/Ninja) or `.\build\binary\Release\` (Visual Studio). The cert utility binary is named `noxtls-cert`. |

## Where to go next

| Goal | Guide |
|------|--------|
| TLS client integration | [Build Your First TLS Client](./tls-client) |
| HTTPS server | [Build Your First HTTPS Server](./https-server) |
| DTLS on UDP / embedded | [Run DTLS on Embedded Devices](./dtls-embedded) |
| Certs and PKI | [Configure Certificates](./configure-certificates) |
| Zephyr or custom OS | [Port NoxTLS to Your Platform](./port-to-platform) |

For full build matrices (Linux packages, MSVC, library-only builds), see [BUILDING.md](https://github.com/argenox/noxtls/blob/main/BUILDING.md) and [Getting Started](../getting-started).

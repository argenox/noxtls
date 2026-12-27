---
sidebar_position: 2
title: "Quickstart: build and run"
description: Build NoxTLS with CMake on Linux, macOS or Windows, run the DTLS demo, and fetch a page from a local and a public HTTPS server.
keywords:
  - quickstart
  - cmake
  - build
  - https client
  - install
---

# Quickstart: build and run

This page builds the library and its sample programs on a desktop host and runs three smoke tests. It takes a few minutes.

## Prerequisites

- CMake 3.10 or newer
- A C99 compiler: GCC or Clang on Linux and macOS, MSVC or MinGW on Windows
- OpenSSL command line tool, only to create the test certificate in step 4

[BUILDING.md](https://github.com/argenox/noxtls/blob/master/BUILDING.md) lists the packages to install on each platform.

## 1. Get the source

```bash
git clone https://github.com/argenox/noxtls.git
cd noxtls
```

All commands on this page run from this directory, the one that contains the top-level `CMakeLists.txt`.

## 2. Configure and build

```bash
cmake -S . -B build -D BUILD_TESTS=OFF
cmake --build build --config Release
```

`BUILD_APPLICATIONS` is `ON` by default, so the sample programs are built with the library. `BUILD_TESTS` is also `ON` by default. Turning it off here shortens the build.

The command line tools are written to `binary/` in the repository root. On macOS with a single target architecture the directory is `binary-arm64/` or `binary-x86_64/`. On Windows the files end in `.exe`. The tutorial programs stay in the build tree under `build/applications/examples/`.

## 3. Run the DTLS demo

This test needs no network and no certificate. It runs a DTLS client and server in one process.

```bash
./binary/dtls_psk_demo
./binary/dtls_psk_demo 1.3
```

Each run ends with `Demo completed successfully!`.

## 4. Run a local HTTPS server and client

Create a test certificate for `localhost`. NoxTLS rejects a server certificate that is marked as a CA, so the command sets `CA:FALSE`.

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout server.key -out server.crt -days 365 -nodes \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -addext "basicConstraints=critical,CA:FALSE"
```

Start the server in one terminal:

```bash
./binary/https_server 8443 --cert server.crt --key server.key
```

Fetch a page from a second terminal, in the same directory:

```bash
./binary/https_client https://localhost:8443/ tls13 --ca server.crt
```

The client prints `TLS handshake complete` and the HTML page.

`https_client` has no built-in list of trusted CAs. You name the trust anchor with `--ca`, in PEM or DER. There is one shortcut: when the host is `localhost` or `127.0.0.1` and you omit `--ca`, the client loads `server.crt` from the current directory. For every other host a missing `--ca` ends with `ERROR: No trust anchor configured`.

## 5. Fetch a page from a public server

Download the root certificate that signs the site you want to reach, then pass it with `--ca`. This example uses the ISRG Root X1 certificate, which signs `letsencrypt.org`:

```bash
curl -o isrgrootx1.pem https://letsencrypt.org/certs/isrgrootx1.pem
./binary/https_client https://letsencrypt.org/ 443 tls13 --ca isrgrootx1.pem
```

For another site, find its root with your browser's certificate viewer or with `openssl s_client -connect host:443 -showcerts`, and export that root as PEM.

The arguments are the URL, an optional port, an optional version (`tls12`, `tls13` or `auto`), and the options. The client uses TLS 1.2 when you give no version. When you pass options, give the version first: `https_client https://host/ --ca file` is rejected with `Invalid TLS mode`.

## 6. Inspect a certificate

```bash
./binary/noxtls-cert info -i server.crt
./binary/noxtls-cert verify -i server.crt
```

Several tools carry a `noxtls-` prefix so that their names do not collide with other programs on your `PATH`.

## Install the SDK (optional)

Install the static libraries, headers, CMake package files, pkg-config metadata and tools to a prefix:

```bash
cmake --install build --prefix /usr/local
```

On macOS or Linux you can install a packaged build with Homebrew instead of building from source:

```bash
brew tap argenox/noxtls
brew install noxtls
```

[BUILDING.md](https://github.com/argenox/noxtls/blob/master/BUILDING.md) describes the installed layout and how to consume it from CMake or pkg-config.

## Common build options

| Option | Effect |
|--------|--------|
| `-D BUILD_APPLICATIONS=OFF` | Build only the libraries |
| `-D BUILD_TESTS=OFF` | Skip the unit tests |
| `-D WARNINGS_AS_ERRORS=ON` | Treat compiler warnings as errors (GCC and Clang) |
| `-D NOXTLS_PROFILE=minimal_tls_client` | Apply a feature preset. Others: `tls_server_pki`, `crypto_only`, `fips_like_profile`, `cnsa2_tls13` |
| `-D NOXTLS_CFG_FEATURE_ML_KEM=ON` | Enable ML-KEM and the TLS 1.3 post-quantum key exchange groups |
| `-D NOXTLS_CFG_FEATURE_ML_DSA=ON` | Enable ML-DSA signatures |

The [Configuration reference](../configuration-guide.md) lists every option.

## Troubleshooting

| Symptom | Cause and fix |
|---------|---------------|
| CMake reports that its version is too old | Install CMake 3.10 or newer. Check with `cmake --version`. |
| Link errors for the samples with MSVC | Build from the x64 Native Tools prompt. See [BUILDING.md](https://github.com/argenox/noxtls/blob/master/BUILDING.md). |
| `ERROR: No trust anchor configured` | Pass `--ca` with the root certificate of the server. |
| `ERROR: Failed to load trust anchor` | The file given to `--ca` does not exist or is not a PEM or DER certificate. For the localhost shortcut, run the client in the directory that holds `server.crt`. |
| `TLS 1.3 handshake failed: 21` | Return code 21 is `NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED`. The server certificate does not chain to the file given with `--ca`, or a self-signed server certificate has `CA:TRUE`. Recreate it with the command in step 4. |
| No `binary/` directory | Check that `BUILD_APPLICATIONS` is `ON` and read the build log for the first error. |

## Next step

Write your own client in [Your first TLS client](./tls-client.md).

---
sidebar_position: 0
title: Sample applications
description: "Index of the NoxTLS sample applications: which program to read or run for each task, how to build them and where the executables go."
---

# Sample applications

The repository includes command-line programs under `applications/`. Some are tools you run (an HTTPS client and server, certificate utilities). Others are short programs you read to see how an API is used. This page tells you which one to open for a given task.

## Find a sample by task

| Task | Sample | Key functions shown |
| --- | --- | --- |
| Connect to an HTTPS server and verify its certificate | [HTTPS client](./app_https_client.md) | `noxtls_x509_trust_store_set`, `noxtls_tls_set_io_callbacks`, `noxtls_tls13_connect`, `noxtls_tls13_send`, `noxtls_tls13_recv` |
| Debug a TLS connection: negotiated parameters, key log, record dump, CRL, pinning | [tlscurl](./app_tlscurl.md) | `noxtls_tls13_set_keylog_file`, `noxtls_tls_set_record_dump_file`, `noxtls_cert_verify_failure_get` |
| Serve HTTPS, with optional mutual TLS, ALPN and external PSK | [HTTPS server](./app_https_server.md) | `noxtls_x509_certificate_load_file`, `noxtls_x509_private_key_load_file`, `noxtls_debug_set_level` |
| Walk through the DTLS 1.2 and DTLS 1.3 handshake messages | [DTLS PSK demo](./app_dtls_psk_demo.md) | `noxtls_dtls12_context_init`, `noxtls_dtls_context_init`, `noxtls_tls13_set_prefer_chacha20` |
| Exchange and check DTLS application data in one process | [DTLS PSK test](./app_dtls_psk_test.md) | `noxtls_dtls_send_record`, `noxtls_dtls_recv_record`, `noxtls_dtls_generate_cookie` |
| Run a TLS handshake between two in-process endpoints | [TLS test](./app_tls_test.md) | `noxtls_tls12_context_init`, `noxtls_tls_set_io_callbacks`, `noxtls_tls12_send` |
| Read, convert or verify a certificate or a private key file | [Cert utility](./app_cert.md) | `noxtls_x509_certificate_load_file`, `noxtls_x509_private_key_load_file` |
| Generate RSA or EC keys and a self-signed certificate | [Certgen](./app_certgen.md) | `noxtls_fopen_private`, `noxtls_x509_dn_from_cn` |
| Verify signed firmware and enforce anti-rollback before boot | [Firmware secure boot](./app_firmware_secure_boot.md) | `noxtls_firmware_verify_init`, `noxtls_firmware_verify_update`, `noxtls_firmware_verify_finish`, `noxtls_firmware_authorize_boot` |
| Measure hash, cipher and ECC speed on a host or an MCU | [Benchmark](./app_benchmark.md) | `noxtls_bench_time_now_ns`, `noxtls_bench_log` |
| Hash data from the command line | [SHA utility](./app_sha.md), [NoxTLS CLI](./app_noxtls.md) | message digest API |
| Encrypt with AES from the command line | [AES utility](./app_aes.md), [NoxTLS CLI](./app_noxtls.md) | AES mode APIs |
| Sign and verify with RSA or EdDSA | [PKC utility](./app_pkc.md) | RSA, Ed25519 and Ed448 APIs |
| Encode and decode Base64 | [Base64 utility](./app_base64.md) | Base64 utility API |

If you want the shortest possible starting point for your own code, read the tutorials first: [Your first TLS client](../start-here/tls-client.md), [Your first TLS server](../start-here/https-server.md) and [Your first DTLS endpoint](../start-here/dtls-embedded.md).

## All samples

| Page | Source directory | Executable | Built when |
| --- | --- | --- | --- |
| [AES utility](./app_aes.md) | `applications/aes` | `noxtls-aes` | always |
| [Base64 utility](./app_base64.md) | `applications/base64` | `noxtls-base64` | always |
| [Benchmark](./app_benchmark.md) | `applications/benchmark` | none | not built by the top-level CMake; add the sources to your own project |
| [Cert utility](./app_cert.md) | `applications/cert` | `noxtls-cert` | certificates enabled |
| [Certificate application](./app_certificate.md) | `applications/certificate` | `certificate` | certificates enabled, not with MSVC |
| [Certgen](./app_certgen.md) | `applications/certgen` | `certgen` | certificates enabled |
| [DTLS PSK demo](./app_dtls_psk_demo.md) | `applications/dtls_psk_demo` | `dtls_psk_demo` | TLS 1.2 and DTLS enabled |
| [DTLS PSK test](./app_dtls_psk_test.md) | `applications/dtls_psk_test` | `noxtls-dtls_psk_test` | TLS 1.2 and DTLS enabled |
| [Firmware secure boot](./app_firmware_secure_boot.md) | `applications/firmware_secure_boot` | none (static library `noxtls_firmware_secure_boot_example`) | PKC and SHA-384 enabled |
| [HTTPS client](./app_https_client.md) | `applications/https_client` | `https_client` | TLS 1.2 enabled |
| [HTTPS server](./app_https_server.md) | `applications/https_server` | `https_server` | TLS 1.2 enabled |
| [Noxcrypt utility](./app_noxcrypt.md) | `applications/noxcrypt` | none | not built by the top-level CMake |
| [NoxTLS CLI](./app_noxtls.md) | `applications/noxtls` | `noxtls` | TLS 1.2 enabled |
| [PKC utility](./app_pkc.md) | `applications/pkc` | `pkc` | always |
| [Prime utility](./app_prime.md) | `applications/prime` | `noxtls-prime` | always |
| [SHA utility](./app_sha.md) | `applications/sha` | `noxtls-sha` | always |
| [TLS test](./app_tls_test.md) | `applications/tls_test` | `noxtls-tls_test` | TLS 1.2 enabled |
| [tlscurl](./app_tlscurl.md) | `applications/tlscurl` | `tlscurl` | TLS 1.2 enabled |

Seven programs with short names get a `noxtls-` prefix on the executable so that they do not collide with system tools: `aes`, `base64`, `sha`, `cert`, `prime`, `tls_test` and `dtls_psk_test`. The CMake target keeps the short name, so you build `aes` and run `noxtls-aes`.

## Build

The applications build with the library when `BUILD_APPLICATIONS` is `ON`, which is the default. From the repository root:

```bash
cmake -S . -B build -DBUILD_TESTS=OFF
cmake --build build
```

The executables are written to `binary/` in the repository root, not to the build directory. On macOS they go to `binary-arm64/` or `binary-x86_64/` when you set `CMAKE_OSX_ARCHITECTURES`.

To build one program, name its target:

```bash
cmake --build build --target https_client
```

To build the library without any application:

```bash
cmake -S . -B build -DBUILD_APPLICATIONS=OFF
cmake --build build
```

## Run a first test

Start the server in one terminal and fetch a page from it in another. The server needs a certificate and a private key. The [HTTPS server](./app_https_server.md#create-a-test-certificate) page shows how to create a self-signed pair that the client accepts.

```bash
cd binary
./https_server 8443 --cert server.crt --key server.key
```

```bash
cd binary
./https_client https://localhost:8443/ 8443 tls13 --ca server.crt
```

The client prints the response between `---- Response ----` and `---- End Response ----` and exits with status 0.

---
title: Troubleshooting and FAQ
description: "Symptom, cause and fix for common NoxTLS build, link, handshake, certificate, memory and entropy problems, with steps for decrypting a capture in Wireshark."
---

# Troubleshooting and FAQ

Find your symptom in the tables. Each row gives the usual cause and the fix. If nothing matches, use [Get more detail from a failure](#get-more-detail-from-a-failure) and then the [return code table](../api/return_codes.md).

Numbers in parentheses are the decimal values of `noxtls_return_t`, which is what a sample program prints.

## Build and link

| Symptom | Cause | Fix |
|---|---|---|
| ``undefined reference to `noxtls_abi_...` `` at link time | An object file was compiled with different NoxTLS headers or `NOXTLS_*` definitions than the library. Usually a stale build directory. | Delete the build directory and rebuild everything with one set of definitions. See [ABI fingerprint](../porting-guide.md#abi-fingerprint). |
| `#error` from `noxtls_check_config.h` | A feature is enabled without one it depends on, or a side-channel profile constraint is violated | Read the message. It names the missing feature. Enable it or disable the dependent one. |
| CMake: `cannot be combined with another hardware backend` | Two hardware accelerator options are on | Select one backend |
| CMake: `Unknown NOXTLS_PROFILE` | Misspelled profile | Use `default`, `minimal_tls_client`, `tls_server_pki`, `crypto_only`, `fips_like_profile` or `cnsa2_tls13` |
| CMake cannot find target `noxtls` | The standalone build has no umbrella target | Link `noxtls_tls`. The `noxtls` target exists only in the Zephyr port, and `NoxTLS::noxtls` only in an installed package. |
| The build compiles hundreds of test files | `BUILD_TESTS` and `BUILD_APPLICATIONS` default to `ON` | Add `-DBUILD_TESTS=OFF -DBUILD_APPLICATIONS=OFF` |
| A `-DNOXTLS_FEATURE_X=...` on your application target has no effect | Targets that link NoxTLS get the library's own configuration through `noxtls_build_config.h` | Set the `NOXTLS_CFG_FEATURE_*` cache variable before `add_subdirectory()` |
| A TLS function is missing at link time after you chose a profile | The profile compiled it out, for example the server role in `minimal_tls_client` | Check the [profile table](../configuration-guide.md#profiles) |

## Certificates and trust

| Symptom | Cause | Fix |
|---|---|---|
| `https_client` prints `ERROR: No trust anchor configured` | No `--ca` argument. There is no built-in CA bundle. | Pass `--ca <file>` with the PEM or DER root that signed the server certificate |
| Handshake fails with `CERT_VERIFY_CHAIN_FAILED` (21), no anchors loaded | The trust store is empty. Verification fails closed. | Load anchors with `noxtls_x509_trust_store_set()` before connecting. Check with `noxtls_x509_trust_store_has_anchors()`. |
| `CERT_VERIFY_CHAIN_FAILED` (21) with the right CA loaded | The server did not send an intermediate, or the leaf is not valid for server authentication | Have the server send the full chain. Check the leaf Key Usage and Extended Key Usage. |
| `CERT_VERIFY_CHAIN_FAILED` (21) with a self-signed test certificate | The server certificate is marked as a CA. `openssl req -x509` sets `basicConstraints CA:TRUE` by default, and a leaf with `CA:TRUE` is rejected. | Create the test certificate with `-addext "basicConstraints=critical,CA:FALSE"` |
| `CERT_VERIFY_HOSTNAME_MISMATCH` (18) | The server name you set is not in the certificate | Connect by the name in the certificate, not by IP address. Add a `subjectAltName` to test certificates. |
| `CERT_NOT_YET_VALID` (20) on a device, the same certificate works on a PC | The device clock is not set, so the date is 1970 | Set the RTC or run SNTP before the handshake. If the device has no clock, build with `NOXTLS_HAVE_TIME=0` and accept that validity dates are not checked. |
| `CERT_EXPIRED` (19) | The certificate expired, or the clock is ahead | Check the dates in the failure record |
| `CERT_PARSE_FAILED` (14) when loading a file | PEM passed to a DER function, a truncated file, or an algorithm that is not built | Use `noxtls_x509_certificate_load_file()`, which accepts both encodings. Check that RSA or the curve is enabled in your profile. |
| File-load functions return `FAILED` (1) on the target | `NOXTLS_HAVE_FILE_IO=0`. The `minimal_tls_client` profile sets it. | Parse from memory with `noxtls_x509_certificate_parse_der()` or `_parse_pem()` |
| `noxtls_cert_verify_failure_get()` returns empty strings | `NOXTLS_X509_FAIL_INFO=0`. The `minimal_tls_client` profile sets it. | The return code and certificate index are still valid. Build with `NOXTLS_X509_FAIL_INFO=1` while debugging. |

A working self-signed test certificate for `localhost`:

```bash
openssl req -x509 -newkey rsa:2048 -nodes -keyout server.key -out server.crt -days 365 \
  -subj "/CN=localhost" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "subjectAltName=DNS:localhost"
```

This command was tested with the 0.4.0 `https_server` and `https_client` samples over TLS 1.3 and TLS 1.2, with the same file passed to the client as `--ca server.crt`.

## Handshake and I/O

| Symptom | Cause | Fix |
|---|---|---|
| `noxtls_tls13_connect()` returns `NEGOTIATED_TLS12` (33) | The server selected TLS 1.2. This is not an error. | Use `noxtls_tls_connection_connect()`, which continues in TLS 1.2 on the same connection, or reject the server if you require TLS 1.3 |
| The peer answers with a `handshake_failure` alert (40) in TLS 1.2 | No common cipher suite. NoxTLS offers only forward-secret AEAD suites by default. | Enable an AEAD ECDHE suite on the peer. Only for a peer that cannot change, use the [TLS 1.2 legacy switches](../configuration-guide.md#tls-12-secure-defaults-and-legacy-compatibility). |
| The handshake ends with a `protocol_version` alert (70) | The two sides share no protocol version. A common case is a peer that supports only TLS 1.0 or TLS 1.1. | Upgrade the peer. TLS 1.0 and 1.1 are off by default. |
| `RECORD_OVERFLOW` (27) | The peer sent a record larger than `NOXTLS_TLS_MAX_RECORD_SIZE`, or its certificate chain does not fit in one record of that size | Raise `NOXTLS_TLS_MAX_RECORD_SIZE`, or request a limit with `noxtls_tls_connection_set_maximum_record_payload()` and confirm that the peer honours it |
| `TLS_RECORD_AUTH_FAILED` (31) after a good handshake | Bytes were lost, duplicated or reordered by the transport callbacks | Check that the receive callback never reports more bytes than it wrote and that the send callback reports partial writes correctly |
| A nonblocking loop receives `WANT_READ` (34) forever after the peer disconnects | In nonblocking mode a receive callback that returns `0` is treated as "no data yet" | Return a negative value when the socket reports end of stream, and `TLS_IO_WOULD_BLOCK` only when there is no data |
| A blocking handshake or read fails with `FAILED` (1), sometimes only on slow links or large records | In blocking mode a callback must move every requested byte. A receive callback that wraps one `recv()` returns a short count when TCP splits a record, and the call fails. | Loop inside the callback until `len` bytes are moved, or return a negative value. See [Transport](../porting-guide.md#transport). |
| A blocking handshake fails at once with `FAILED` (1) on a nonblocking socket | The callbacks return `TLS_IO_WOULD_BLOCK` but the connection is in blocking mode | Call `noxtls_tls_connection_set_io_mode(&conn, TLS_IO_MODE_NON_BLOCKING)` and loop on `noxtls_tls_connection_handshake()`. See [Nonblocking I/O](./nonblocking-io.md). |
| `noxtls_tls_connection_recv()` or `_send()` returns `FAILED` (1) before any I/O | The handshake has not completed on this connection | Check the return code of `connect`, `accept` or `handshake` first |
| Each `recv` returns no more bytes than the call before it | `len` was not reset to the buffer size. It is an in/out parameter and holds the previous byte count. | Set `len = sizeof(buf)` before every call |
| TLS 1.2 sessions never resume on a server | The clock does not work. Without a time source, session-ID resumption is refused. | Provide a working `time()` |
| A DTLS handshake stalls | A lost flight is not retransmitted, or datagrams exceed the path MTU | Install the time callback and retransmit settings, and set the MTU. See [DTLS 1.3](../dtls13.md). |
| The handshake fails only when two connections run at the same time | Shared state without a lock | See [Threading](./threading.md) |

## Entropy and memory

| Symptom | Cause | Fix |
|---|---|---|
| Every handshake and key generation fails on a new board | No entropy source. The DRBG fails closed. | Call `noxtls_drbg_get_entropy()` directly. If it returns `FAILED` (1), install a callback. See [Entropy and RNG](./entropy.md). |
| It works on Zephyr `native_sim` and fails on hardware | `CONFIG_TEST_RANDOM_GENERATOR` is not a real source, and the board has no entropy driver enabled | Enable `CONFIG_ENTROPY_GENERATOR=y` and the board's entropy driver |
| `NOT_ENOUGH_MEMORY` (12) during the handshake | The pool or heap is smaller than the handshake peak, which is about twice the steady state | Call `noxtls_mem_get_last_error()` for the size and location. Size the pool from a measured peak. See [Footprint tuning](./footprint-tuning.md). |
| `noxtls_mem_init()` returns `FAILED` (1) | The buffer cannot hold the configured bucket classes | Increase the buffer, or reduce `NOXTLS_MEM_BUCKET_COUNTS`. See [Memory usage](../memory-usage.md). |
| `NOT_ENOUGH_MEMORY` (12) with build-time sized memory | One region is exhausted. Nothing falls back to another region. | `noxtls_mem_get_last_error()` names the region. Raise that size. See [Static memory](../static-memory.md). |
| A hard fault or corrupted variables during the handshake on an MCU | Task stack overflow. Heap figures do not include stack. | Give the TLS task more stack and measure the high-water mark. X25519 alone peaks at about 2.1 KiB of stack in an optimized build ([Memory usage](../memory-usage.md#x25519-stack-burn)). |
| Intermittent bad signatures or failed handshakes under load with several threads | Unsynchronized shared DRBG, or a shared scratch option | Install the lock. Keep `NOXTLS_ECC_SHARED_SCRATCH` and `NOXTLS_ECC_GLOBAL_PRECOMPUTE_CACHE` off. See [Threading](./threading.md). |

## Debugging aids

| Symptom | Cause | Fix |
|---|---|---|
| `noxtls_debug_printf()` prints nothing | The stdio backend is not built | Configure with `-DNOXTLS_DEBUG_PRINTF_STDIO=ON` and call `noxtls_debug_set_level(1)` or `(2)` |
| `keylog=` or `noxtls_tls13_set_keylog_file()` creates no file | `NOXTLS_FEATURE_KEYLOG` is `0` by default, so the setter is a no-op | Build with `-DNOXTLS_FEATURE_KEYLOG=1`. See below. |
| `tlsdump=` or `noxtls_tls_set_record_dump_file()` creates an empty file | The record dump is compiled out by default. In 0.4.0 a build with `NOXTLS_TLS_RECORD_DUMP=1` created the file but wrote no records in our test. | Use a packet capture with the key log |

## Get more detail from a failure

A return code tells you the class of the failure. Three more sources tell you the rest: the last alert, the certificate failure record and the allocator failure record. This file is complete and compiles against the 0.4.0 headers:

```c
#include <stdio.h>

#include "noxtls_common.h"
#include "noxtls_memory.h"
#include "noxtls_x509.h"
#include "noxtls_tls13.h"

/* Call right after a TLS 1.3 call on ctx returned rc != NOXTLS_RETURN_SUCCESS. */
void tls_diagnose(const tls13_context_t *ctx, noxtls_return_t rc)
{
    noxtls_cert_verify_failure_info_t cert;
    noxtls_tls_alert_info_t alert;
    noxtls_mem_error_info_t mem;

    printf("rc=%u %s\n", (unsigned)rc, noxtls_tls_return_name(rc));

    /* 1. Did the peer send an alert, or did we? */
    if ((noxtls_tls_get_last_alert_received(&ctx->base.base, &alert) == NOXTLS_RETURN_SUCCESS) &&
        (alert.valid != 0U)) {
        printf("peer alert: level %u description %u\n",
               (unsigned)alert.level, (unsigned)alert.description);
    }
    if ((noxtls_tls_get_last_alert_sent(&ctx->base.base, &alert) == NOXTLS_RETURN_SUCCESS) &&
        (alert.valid != 0U)) {
        printf("alert sent: level %u description %u\n",
               (unsigned)alert.level, (unsigned)alert.description);
    }

    /* 2. Was it a certificate? */
    noxtls_cert_verify_failure_get(&cert);
    if (cert.populated != 0) {
        printf("certificate %u: %s, subject \"%s\", expected host \"%s\", valid %s to %s\n",
               (unsigned)cert.cert_index, noxtls_tls_return_name(cert.return_code),
               (const char *)cert.subject_dn, (const char *)cert.expected_hostname,
               (const char *)cert.not_before, (const char *)cert.not_after);
    }

    /* 3. Was it memory? */
    if ((rc == NOXTLS_RETURN_NOT_ENOUGH_MEMORY) &&
        (noxtls_mem_get_last_error(&mem) == NOXTLS_RETURN_SUCCESS)) {
        printf("allocation of %lu bytes failed at %s:%u\n",
               (unsigned long)mem.requested_bytes,
               (mem.source_file != NULL) ? mem.source_file : "?",
               (unsigned)mem.source_line);
    }
}
```

The alert description is the wire value from RFC 8446, for example 40 for `handshake_failure`, 42 for `bad_certificate`, 48 for `unknown_ca` and 70 for `protocol_version`. The `TLS_ALERT_*` constants are in `noxtls_tls_common.h`.

The certificate record and the allocator record are process-wide. Read them right after the failing call, and clear them with `noxtls_cert_verify_failure_clear()` and `noxtls_mem_clear_last_error()` before a new attempt.

## Debug output

Debug printing is compiled out by default. To see handshake progress on a host:

```bash
cmake -S . -B build-debug -DNOXTLS_DEBUG_PRINTF_STDIO=ON -DBUILD_TESTS=OFF
cmake --build build-debug
```

Then call `noxtls_debug_set_level()` in your program:

| Level | Output |
|---|---|
| `0` | None |
| `1` | Standard messages, without per-byte hex dumps |
| `2` | Everything, including dumps of public handshake messages |

No level prints secrets or traffic keys. Use the key log for decryption.

## Decrypt a capture in Wireshark

The key log writes TLS 1.3 secrets in the NSS key log format that Wireshark reads. It is a debugging feature. Never ship a build that has it.

1. Build with the key log compiled in:

   ```bash
   cmake -S . -B build-keylog -DBUILD_TESTS=OFF "-DCMAKE_C_FLAGS=-DNOXTLS_FEATURE_KEYLOG=1"
   cmake --build build-keylog
   ```

   The key log needs `NOXTLS_HAVE_FILE_IO=1`, which is the default outside the `minimal_tls_client` profile.

2. Start a capture in Wireshark on the interface the connection uses.

3. Run the connection with a key log path. With the sample client:

   ```bash
   ./binary/https_client https://localhost/ 8443 tls13 --ca server.crt keylog=keylog.txt
   ```

   In your own program call `noxtls_tls13_set_keylog_file((const uint8_t *)"keylog.txt")` before the handshake. If no path is set, the library reads the `SSLKEYLOGFILE` environment variable.

4. In Wireshark open Edit, Preferences, Protocols, TLS and set "(Pre)-Master-Secret log filename" to the key log file.

5. If the server port is not 443, right-click a packet, choose "Decode As" and select TLS for that port.

What you get in 0.4.0: the file contains `CLIENT_HANDSHAKE_TRAFFIC_SECRET` and `SERVER_HANDSHAKE_TRAFFIC_SECRET` lines. Wireshark can then decrypt the encrypted part of the TLS 1.3 handshake: EncryptedExtensions, Certificate, CertificateVerify and Finished. That is where most handshake failures are diagnosed. The application traffic secrets are not written, so application data stays encrypted in the capture. TLS 1.2 connections are not logged.

Without a key log you can still read the unencrypted part of any capture: the ClientHello and ServerHello show the offered and selected versions, cipher suites, groups and extensions, and an alert in the clear shows which side gave up.

## FAQ

### Why does a public HTTPS site fail when my own server works?

There is no built-in CA bundle. Download the root certificate that the site chains to and pass it with `--ca`, or load it into the trust store. A site signed by an RSA root also needs RSA in your build, which the `minimal_tls_client` profile removes.

### Can I turn certificate verification off for a test?

The unified client API has no switch for that. Add your test CA or the server's own certificate to the trust store. It takes one call and keeps the test on the same code path as production.

### Which sample shows what?

`https_client` and `https_server` in `applications/` are the reference for a TLS client and server over sockets, and `dtls_psk_demo` for DTLS with a pre-shared key. See [HTTPS client](../applications/app_https_client.md), [HTTPS server](../applications/app_https_server.md) and [DTLS PSK demo](../applications/app_dtls_psk_demo.md).

### Is one build usable on several products?

Only if they use the same configuration. Context structures change size with the feature set, and the ABI fingerprint stops a mismatched link. Build the library once per configuration.

### Where do I report a suspected security problem?

Not in a public issue. See [Reporting a vulnerability](../security-reporting.md).

## Related

- [Error handling](./error-handling.md)
- [Return codes](../api/return_codes.md)
- [Porting reference](../porting-guide.md)

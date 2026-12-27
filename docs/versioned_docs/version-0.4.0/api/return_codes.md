---
sidebar_position: 0
title: Return codes (noxtls_return_t)
description: "Every noxtls_return_t value with its number and meaning, and how to classify the codes in application code."
---

# Return codes (noxtls_return_t)

Most NoxTLS API functions return `noxtls_return_t`, an unsigned 32-bit status type. Always check the return value: compare with [NOXTLS_RETURN_SUCCESS](#values) for success, or handle specific codes. Some codes are not errors. [Error handling](../guides/error-handling.md) explains which codes mean "call again" and which are fatal.

The type and constants are defined in `noxtls_common.h`.

## Type

`noxtls_return_t` is `typedef uint32_t noxtls_return_t;` with each code defined as an unsigned constant, for example `#define NOXTLS_RETURN_SUCCESS ((noxtls_return_t)0U)`. Use it as the return type of API functions that report status.

:::note Changed in 0.3.0
Before 0.3.0, `noxtls_return_t` was a C `enum`. It became a `uint32_t` typedef so that the return constants have the same essential type as the API return type (MISRA C:2025 Rule 10.3). The numeric values are unchanged. Comparisons and `switch` statements on the constants work as before. Remove any `enum` forward declarations of the type. See [MISRA C:2025](../misra-c.md).
:::

## Values

| Constant | Value | Description |
|----------|-------|-------------|
| `NOXTLS_RETURN_SUCCESS` | 0 | Operation completed successfully. |
| `NOXTLS_RETURN_FAILED` | 1 | General failure (e.g. verification failed, crypto operation failed). |
| `NOXTLS_RETURN_NULL` | 2 | A required pointer argument was NULL. |
| `NOXTLS_RETURN_INVALID_PARAM` | 3 | An argument was invalid (e.g. out of range, inconsistent). |
| `NOXTLS_RETURN_INVALID_BLOCK_SIZE` | 4 | Block or buffer size invalid for the operation. |
| `NOXTLS_RETURN_INVALID_KEY_SIZE` | 5 | Key size invalid for the algorithm or mode. |
| `NOXTLS_RETURN_INVALID_MODE` | 6 | Cipher mode invalid or not supported for this operation. |
| `NOXTLS_RETURN_INVALID_ALGORITHM` | 7 | Requested algorithm not supported or invalid in this context. |
| `NOXTLS_RETURN_BAD_DATA` | 8 | Input data was malformed or invalid (e.g. auth tag mismatch). |
| `NOXTLS_RETURN_TIMEOUT` | 9 | Operation timed out. In DTLS: no datagram is available yet, call the handshake or receive function again. |
| `NOXTLS_RETURN_NOT_SUPPORTED` | 10 | Requested feature or option is not supported. |
| `NOXTLS_RETURN_NOT_INITIALIZED` | 11 | Context or module was not initialized. |
| `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` | 12 | Memory allocation failed. |
| `NOXTLS_RETURN_NOT_ENOUGH_ENTROPY` | 13 | Insufficient entropy for random or key-generation. |
| `NOXTLS_RETURN_CERT_PARSE_FAILED` | 14 | Certificate parsing failed (malformed DER or invalid structure). |
| `NOXTLS_RETURN_CERT_VERIFY_FAILED` | 15 | Certificate verification failed (generic). |
| `NOXTLS_RETURN_TLS_ERROR` | 16 | TLS/protocol error (handshake, record, or unexpected message). |
| `NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED` | 17 | Certificate signature verification failed (invalid or issuer key missing). |
| `NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH` | 18 | Hostname does not match certificate SAN or subject CN. |
| `NOXTLS_RETURN_CERT_EXPIRED` | 19 | Certificate has expired (current time > notAfter). |
| `NOXTLS_RETURN_CERT_NOT_YET_VALID` | 20 | Certificate not yet valid (current time &lt; notBefore). |
| `NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED` | 21 | Certificate chain verification failed (signature or validity of a link). |
| `NOXTLS_RETURN_CERT_REVOKED` | 22 | Certificate serial appears on a supplied CRL (revoked). |
| `NOXTLS_RETURN_CRL_PARSE_FAILED` | 23 | CRL parsing failed (malformed DER/PEM or unsupported structure). |
| `NOXTLS_RETURN_CRL_VERIFY_FAILED` | 24 | CRL signature verification failed against the issuer certificate. |
| `NOXTLS_RETURN_CRL_EXPIRED` | 25 | CRL is outside its validity window (e.g. current time past nextUpdate when nextUpdate is present). |
| `NOXTLS_RETURN_TLS_WEAK_DHE_PARAMS` | 26 | Weak or unsupported DHE parameters in ServerKeyExchange. |
| `NOXTLS_RETURN_RECORD_OVERFLOW` | 27 | TLS record plaintext exceeds the negotiated or protocol maximum. |
| `NOXTLS_RETURN_CERT_REQUIRED` | 28 | A client certificate was required but the peer did not present one. |
| `NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR` | 29 | Malformed handshake message (decode_error). |
| `NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER` | 30 | Invalid handshake field (illegal_parameter). |
| `NOXTLS_RETURN_TLS_RECORD_AUTH_FAILED` | 31 | AEAD record open failed (bad_record_mac). In DTLS 1.3, returned only once the RFC 9147 Section 4.5.3 integrity limit is exceeded; failures below the limit are discarded. |
| `NOXTLS_RETURN_TLS_FINISHED_VERIFY_FAILED` | 32 | Finished verify_data mismatch. |
| `NOXTLS_RETURN_NEGOTIATED_TLS12` | 33 | A TLS 1.3 client received a TLS 1.2 ServerHello: continue as TLS 1.2. The unified API handles this internally. |
| `NOXTLS_RETURN_WANT_READ` | 34 | Nonblocking I/O: more input bytes are needed; call again when readable. |
| `NOXTLS_RETURN_WANT_WRITE` | 35 | Nonblocking I/O: encrypted output is pending; flush when writable. |
| `NOXTLS_RETURN_ECDH_PRIVATE_KEY_INVALID` | 36 | ECDH private-key context invalid. |
| `NOXTLS_RETURN_ECDH_OUTPUT_TOO_SMALL` | 37 | ECDH output buffer too small. |
| `NOXTLS_RETURN_ECDH_PEER_PUBLIC_KEY_INVALID` | 38 | ECDH peer public key invalid. |
| `NOXTLS_RETURN_ECDH_SCALAR_MULTIPLY_FAILED` | 39 | ECDH scalar multiplication failed. |
| `NOXTLS_RETURN_ECDH_SHARED_POINT_INFINITY` | 40 | ECDH result was the point at infinity. |
| `NOXTLS_RETURN_DTLS_RECORD_REPLAYED` | 41 | DTLS record is a duplicate or older than the replay window; discard it without closing the connection. |
| `NOXTLS_RETURN_KEY_EXHAUSTED` | 42 | Stateful signature key (LMS/HSS, XMSS) has no one-time keys left. |
| `NOXTLS_RETURN_BUFFER_TOO_SMALL` | 43 | An output or scratch buffer is smaller than the result needs. |
| `NOXTLS_RETURN_AUTH_FAILED` | 44 | An authentication check failed (for example a PSK binder). |
| `NOXTLS_RETURN_BAD_STATE` | 45 | The call is not valid in the current connection state. |

## Usage

- For success, check `rc == NOXTLS_RETURN_SUCCESS`.
- For verification-style functions (for example a hash verify), `NOXTLS_RETURN_SUCCESS` means the check passed and `NOXTLS_RETURN_FAILED` means it did not.
- `NOXTLS_RETURN_WANT_READ`, `NOXTLS_RETURN_WANT_WRITE` and, in DTLS, `NOXTLS_RETURN_TIMEOUT` are retry codes. `NOXTLS_RETURN_DTLS_RECORD_REPLAYED` means "discard this record and continue". Do not treat them as fatal.
- Use specific codes such as `NOXTLS_RETURN_NULL` and `NOXTLS_RETURN_BAD_DATA` to narrow down errors in logs.
- For TLS and X.509 APIs, the certificate codes distinguish parse, signature, hostname, time, chain, revocation and CRL failures. `NOXTLS_RETURN_TLS_ERROR` is a protocol-level TLS or handshake error.
- For detailed certificate failure information (notBefore, notAfter, subject DN, expected hostname, chain index), call [noxtls_cert_verify_failure_get](./certs.md#noxtls_cert_verify_failure_get) after any X.509 or TLS API that returns a `CERT_*` code.
- `noxtls_tls_return_name()` in `noxtls_tls_common.h` converts a code to a constant name for logs.

```c
#include <stdio.h>
#include "noxtls_common.h"
#include "noxtls_tls_common.h"

void log_result(const char *what, noxtls_return_t rc)
{
    if (rc != NOXTLS_RETURN_SUCCESS) {
        printf("%s failed: %s (%u)\n", what, noxtls_tls_return_name(rc), (unsigned)rc);
    }
}
```

## See also

- [Error handling and return codes](../guides/error-handling.md): classes of codes, a handshake `switch`, and the alerts sent for each code.
- [Common](./common.md): memory and debug utilities that also use `noxtls_return_t`.

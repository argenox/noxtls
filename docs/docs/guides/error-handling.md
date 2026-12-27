---
title: "Error handling and return codes"
description: How to classify NoxTLS return codes, which ones are retryable, which alerts a failed TLS 1.3 handshake sends, and how to get certificate failure detail.
keywords:
  - noxtls
  - return codes
  - error handling
  - tls alerts
  - WANT_READ
---

# Error handling and return codes

Almost every NoxTLS function returns `noxtls_return_t`, a `uint32_t` status defined in `noxtls_common.h`. `NOXTLS_RETURN_SUCCESS` is 0. Every other value is a specific condition, and a small number of them are not errors at all: they tell you to call the function again.

This guide groups the codes by what your code has to do next. The full list with descriptions is in the [return code reference](../api/return_codes.md).

## Rules that apply everywhere

- Check every return value. No NoxTLS function reports failure through `errno` or a global.
- Compare against the named constants. Do not test for "non-zero means fatal" in a handshake or receive loop, because retry codes are non-zero.
- After any fatal code from a handshake, send or receive call, free the context. A context whose state is `TLS_STATE_CLOSED` or `TLS_STATE_ERROR` cannot be reused for a new handshake.
- For logs, convert a code to a short constant name with `noxtls_tls_return_name()`. It returns a string such as `"RECORD_OVERFLOW"`, or `"UNKNOWN"` for a value it does not know. It is declared in `noxtls_tls_common.h`.

## Classes of return code

| Class | Codes | What to do |
|-------|-------|------------|
| Success | `NOXTLS_RETURN_SUCCESS` | Continue. |
| Retry when the transport is ready | `NOXTLS_RETURN_WANT_READ`, `NOXTLS_RETURN_WANT_WRITE` | Nonblocking mode only. Wait for the socket, then call the same function again. See [Nonblocking I/O](./nonblocking-io.md). |
| Retry after a timeout (DTLS) | `NOXTLS_RETURN_TIMEOUT` | In DTLS the receive callback returned 0 (no datagram) and the retransmission timer has not completed the flight. Call the handshake or receive function again. Apply your own overall deadline. |
| Discard and continue | `NOXTLS_RETURN_DTLS_RECORD_REPLAYED` | The record was a duplicate or older than the replay window. Drop it and keep the association open. |
| Version fallback | `NOXTLS_RETURN_NEGOTIATED_TLS12` | A TLS 1.3 client received a TLS 1.2 ServerHello. Continue as TLS 1.2 or close. The unified API handles this for you. |
| Caller error | `NOXTLS_RETURN_NULL`, `NOXTLS_RETURN_INVALID_PARAM`, `NOXTLS_RETURN_INVALID_BLOCK_SIZE`, `NOXTLS_RETURN_INVALID_KEY_SIZE`, `NOXTLS_RETURN_INVALID_MODE`, `NOXTLS_RETURN_INVALID_ALGORITHM`, `NOXTLS_RETURN_NOT_INITIALIZED`, `NOXTLS_RETURN_BAD_STATE`, `NOXTLS_RETURN_NOT_SUPPORTED` | Fix the call or the build configuration. `NOXTLS_RETURN_NOT_SUPPORTED` usually means the feature is compiled out. |
| Resource | `NOXTLS_RETURN_NOT_ENOUGH_MEMORY`, `NOXTLS_RETURN_BUFFER_TOO_SMALL`, `NOXTLS_RETURN_ECDH_OUTPUT_TOO_SMALL`, `NOXTLS_RETURN_NOT_ENOUGH_ENTROPY`, `NOXTLS_RETURN_KEY_EXHAUSTED` | Provide a larger buffer or pool, fix the entropy source, or retire the exhausted stateful key. |
| Fatal protocol | `NOXTLS_RETURN_TLS_ERROR`, `NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR`, `NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER`, `NOXTLS_RETURN_TLS_RECORD_AUTH_FAILED`, `NOXTLS_RETURN_TLS_FINISHED_VERIFY_FAILED`, `NOXTLS_RETURN_TLS_WEAK_DHE_PARAMS`, `NOXTLS_RETURN_RECORD_OVERFLOW`, `NOXTLS_RETURN_AUTH_FAILED` | Close the transport and free the context. |
| Fatal certificate | `NOXTLS_RETURN_CERT_PARSE_FAILED`, `NOXTLS_RETURN_CERT_VERIFY_FAILED`, `NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED`, `NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH`, `NOXTLS_RETURN_CERT_EXPIRED`, `NOXTLS_RETURN_CERT_NOT_YET_VALID`, `NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED`, `NOXTLS_RETURN_CERT_REVOKED`, `NOXTLS_RETURN_CERT_REQUIRED`, `NOXTLS_RETURN_CRL_PARSE_FAILED`, `NOXTLS_RETURN_CRL_VERIFY_FAILED`, `NOXTLS_RETURN_CRL_EXPIRED` | Close. Read the detail with `noxtls_cert_verify_failure_get()` (below). |
| Fatal key exchange | `NOXTLS_RETURN_ECDH_PRIVATE_KEY_INVALID`, `NOXTLS_RETURN_ECDH_PEER_PUBLIC_KEY_INVALID`, `NOXTLS_RETURN_ECDH_SCALAR_MULTIPLY_FAILED`, `NOXTLS_RETURN_ECDH_SHARED_POINT_INFINITY` | Close. A peer key that is invalid or yields the point at infinity must never be retried with the same input. |
| General | `NOXTLS_RETURN_FAILED`, `NOXTLS_RETURN_BAD_DATA` | Treat as fatal unless the function's reference entry says otherwise. In DTLS 1.3 `NOXTLS_RETURN_BAD_DATA` from a record-level function means "invalid record, discard silently". |

### Notes on individual codes

- `NOXTLS_RETURN_TIMEOUT` is returned by the DTLS record layer when the receive callback reports that no datagram is available, and also when the retransmission budget set with `dtls_set_retransmit()` is used up. The library does not end the association by itself in the second case. Your handshake deadline decides when to give up. Source: `dtls_read_datagram()` in `noxtls-lib/tls/noxtls_dtls_common.c`.
- `NOXTLS_RETURN_DTLS_RECORD_REPLAYED` and `NOXTLS_RETURN_BAD_DATA` are produced by `noxtls_tls13_decrypt_dtls13_record()`. `noxtls_tls13_recv()` discards such records itself and keeps reading, so an application that uses only `noxtls_tls13_recv()` does not normally see them. Source: `tls13_recv_body()` in `noxtls-lib/tls/noxtls_tls13.c`.
- A DTLS 1.3 receive call that only discarded invalid or replayed records returns `NOXTLS_RETURN_TIMEOUT` with a zero length, like a read that found no data.
- `NOXTLS_RETURN_TLS_RECORD_AUTH_FAILED` in DTLS 1.3 is returned only after the RFC 9147 Section 4.5.3 integrity limit is exceeded. Failures below the limit are discarded.
- `NOXTLS_RETURN_NEGOTIATED_TLS12` is returned by `noxtls_tls13_connect()`. `noxtls_tls_connection_connect()` catches it and continues the handshake as TLS 1.2 when the version range allows it.
- A hostname mismatch in a TLS 1.3 client handshake is reported as `NOXTLS_RETURN_FAILED`, not as `NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH`. The TLS 1.2 client returns the code from `noxtls_x509_certificate_matches_hostname()` unchanged. In both cases `noxtls_cert_verify_failure_get()` gives the expected hostname. Sources: `noxtls_tls13_recv_certificate_verify()` in `noxtls_tls13.c` and `noxtls_tls12_recv_certificate()` in `noxtls_tls12.c`.
- `noxtls_tls13_recv()` returns `NOXTLS_RETURN_SUCCESS` with `*len` set to 0 when the peer sent `close_notify`. Treat a zero length as end of stream.

## A handshake loop with full classification

This function drives a unified connection in either I/O mode and classifies the result. It is a complete translation unit apart from `wait_readable()` and `wait_writable()`, which are your socket wait functions.

```c
#include <stdio.h>
#include "noxtls_common.h"
#include "noxtls_tls_common.h"
#include "noxtls_tls_unified.h"
#include "noxtls_x509.h"

extern void wait_readable(void *transport);
extern void wait_writable(void *transport);

/* Returns 0 when connected, -1 on a fatal error. */
int handshake_until_done(noxtls_tls_connection_t *conn, void *transport)
{
    for (;;) {
        noxtls_return_t rc = noxtls_tls_connection_handshake(conn);

        switch (rc) {
        case NOXTLS_RETURN_SUCCESS:
            return 0;

        case NOXTLS_RETURN_WANT_READ:
            wait_readable(transport);
            break;

        case NOXTLS_RETURN_WANT_WRITE:
            wait_writable(transport);
            break;

        case NOXTLS_RETURN_CERT_VERIFY_FAILED:
        case NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED:
        case NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH:
        case NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED:
        case NOXTLS_RETURN_CERT_EXPIRED:
        case NOXTLS_RETURN_CERT_NOT_YET_VALID:
        case NOXTLS_RETURN_CERT_REVOKED: {
            noxtls_cert_verify_failure_info_t info;
            noxtls_cert_verify_failure_get(&info);
            if (info.populated != 0) {
                printf("certificate rejected: %s subject=%s notAfter=%s chain index=%u\n",
                       noxtls_tls_return_name(info.return_code),
                       (const char *)info.subject_dn,
                       (const char *)info.not_after,
                       (unsigned)info.cert_index);
            }
            return -1;
        }

        case NOXTLS_RETURN_NOT_ENOUGH_MEMORY:
        case NOXTLS_RETURN_BUFFER_TOO_SMALL:
            printf("resource limit: %s\n", noxtls_tls_return_name(rc));
            return -1;

        default:
            printf("handshake failed: %s (%u)\n", noxtls_tls_return_name(rc), (unsigned)rc);
            return -1;
        }
    }
}
```

In blocking mode the two `WANT` cases never occur and the loop runs once.

:::note Reading alerts after a failure
`noxtls_tls_get_last_alert_received()` and `noxtls_tls_get_last_alert_sent()` take a `tls_context_t`. With a version-specific context pass `&ctx.base.base`, and read the alert before you free the context:

```c
/* Fragment: ctx is a tls13_context_t whose noxtls_tls13_connect() just failed. */
noxtls_tls_alert_info_t alert;
if ((noxtls_tls_get_last_alert_received(&ctx.base.base, &alert) == NOXTLS_RETURN_SUCCESS) &&
    (alert.valid != 0U)) {
    printf("peer alert: level %u description %u\n",
           (unsigned)alert.level, (unsigned)alert.description);
}
```

The unified API frees and wipes its version context when a handshake fails (`unified_abort_active_handshake()` in `noxtls-lib/tls/noxtls_tls_unified.c`), so the recorded alerts are gone when `noxtls_tls_connection_handshake()` returns the error. If you need the alert of a failed handshake, use a version-specific context.
:::

## Certificate failure detail

X.509 verification stores the detail of the last failure in a process-wide record. Read it with `noxtls_cert_verify_failure_get()` right after a `CERT_*` or `CRL_*` code, and before another verification runs.

| Field of `noxtls_cert_verify_failure_info_t` | Content |
|-----------------------------------------------|---------|
| `return_code` | The code that was returned, for example `NOXTLS_RETURN_CERT_EXPIRED`. |
| `not_before`, `not_after` | ASN.1 time strings of the failing certificate. Set on validity failures. |
| `subject_dn` | Subject of the certificate that failed. |
| `expected_hostname` | The name that was checked, on a hostname mismatch. |
| `cert_index` | 0 for the leaf, higher values for certificates further up the chain. |
| `populated` | 1 when a failure was stored. |

Call `noxtls_cert_verify_failure_clear()` before a handshake if you want to be sure the record belongs to it. The record is not per connection. If two threads verify certificates at the same time, serialize the read. See [Certificate verification](./certificate-verification.md) for what each check covers.

## Alerts sent for each code (TLS 1.3 and DTLS 1.3)

When a TLS 1.3 handshake step fails, the library sends one fatal alert and sets the context state to `TLS_STATE_CLOSED`. The alert is chosen from the return code by `tls13_send_handshake_alert_for_error()` in `noxtls-lib/tls/noxtls_tls13.c`:

| Return code of the failing step | Alert sent |
|---------------------------------|------------|
| `NOXTLS_RETURN_TLS_ERROR` | `unexpected_message` (10) |
| `NOXTLS_RETURN_NOT_INITIALIZED` | `missing_extension` (109) |
| `NOXTLS_RETURN_BAD_DATA`, `NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR` | `decode_error` (50) |
| `NOXTLS_RETURN_RECORD_OVERFLOW` | `record_overflow` (22) |
| `NOXTLS_RETURN_TLS_RECORD_AUTH_FAILED` | `bad_record_mac` (20) |
| `NOXTLS_RETURN_INVALID_PARAM`, `NOXTLS_RETURN_INVALID_ALGORITHM`, `NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER` | `illegal_parameter` (47) |
| `NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED` | `decrypt_error` (51) |
| `NOXTLS_RETURN_CERT_REQUIRED` | `certificate_required` (116) |
| `NOXTLS_RETURN_CERT_VERIFY_FAILED`, `NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED`, `NOXTLS_RETURN_CERT_REVOKED`, `NOXTLS_RETURN_CERT_EXPIRED`, `NOXTLS_RETURN_CERT_NOT_YET_VALID` | `handshake_failure` (40) |
| Any other code | `handshake_failure` (40) |
| `NOXTLS_RETURN_WANT_READ`, `NOXTLS_RETURN_WANT_WRITE` | No alert. The handshake is still in progress. |

Things to know about this table:

- No alert is sent when the peer already sent one. The library does not answer an alert with an alert.
- Certificate validation failures are reported to the peer as `handshake_failure`. The peer does not learn whether the certificate was expired, revoked or untrusted. Your own log has the exact code.
- Some steps choose the alert directly instead of using the table. Examples: `protocol_version` (70) when no common version exists, `no_application_protocol` (120) when ALPN has no overlap, `unrecognized_name` (112) from `noxtls_tls13_set_server_expected_client_sni()`, and `decrypt_error` (51) for a PSK binder that does not verify.
- Once handshake traffic keys are installed, alerts are sent encrypted.

TLS 1.3 contexts record alerts in both directions throughout the connection. TLS 1.2 and DTLS 1.2 contexts record the alerts they send, and the alerts they receive after the handshake.

TLS 1.2 chooses the alert at each failing step. It has no single mapping table. To see what was sent on either version, call `noxtls_tls_get_last_alert_sent()` after the failure. The alert description constants are `TLS_ALERT_*` in `noxtls_tls_common.h`.

## Errors after the handshake

| Situation | What `send` or `recv` returns | Action |
|-----------|-------------------------------|--------|
| Peer sent `close_notify` | `NOXTLS_RETURN_SUCCESS` with `*len == 0` | Call the close function, then free the context. |
| Called before the handshake completed | `NOXTLS_RETURN_FAILED` | Complete the handshake first. |
| `recv` called with `*len == 0` | `NOXTLS_RETURN_INVALID_PARAM` | Pass the buffer capacity in `*len`. |
| `noxtls_tls13_send()` with `len` above `NOXTLS_TLS_MAX_RECORD_SIZE` | `NOXTLS_RETURN_INVALID_PARAM` | Split the payload across calls. |
| Record fails authentication (TLS) | `NOXTLS_RETURN_TLS_RECORD_AUTH_FAILED` | Fatal. Close. |
| Peer sent a fatal alert | `NOXTLS_RETURN_FAILED` | Read it with `noxtls_tls_get_last_alert_received()`, then close. |
| More than 32 consecutive post-handshake handshake records without application data | Fatal, alert `unexpected_message` | Close. |

## See also

- [Return code reference](../api/return_codes.md)
- [Nonblocking I/O](./nonblocking-io.md)
- [Certificate verification](./certificate-verification.md)
- [Troubleshooting](./troubleshooting.md)

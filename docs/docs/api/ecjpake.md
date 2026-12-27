---
title: EC-JPAKE
description: "NoxTLS EC-JPAKE API reference: the P-256 password-authenticated key exchange primitive and the DTLS 1.2 TLS_ECJPAKE_WITH_AES_128_CCM_8 functions."
keywords:
  - noxtls
  - ec-jpake
  - pake
  - thread
  - dtls
---

# EC-JPAKE

EC-JPAKE is a password-authenticated key exchange. Two parties that share a low-entropy password derive a strong shared secret, and an attacker who watches or tampers with the exchange gets one online guess per run and nothing to brute-force offline.

This page is the function reference. For the protocol, the wire format and the Thread background, read the [EC-JPAKE guide](../ecjpake.md).

| Header | Contents |
| --- | --- |
| `pake/noxtls_ecjpake.h` | The primitive: two rounds and the premaster derivation, over NIST P-256 with SHA-256 |
| `tls/noxtls_tls12_ecjpake.h` | The `TLS_ECJPAKE_WITH_AES_128_CCM_8` cipher suite on a TLS 1.2 or DTLS 1.2 context |

## Purpose

Use the DTLS functions when you implement Thread MeshCoP commissioning or another protocol that runs `TLS_ECJPAKE_WITH_AES_128_CCM_8`. They drive the primitive for you. Use the primitive directly only when you carry the EC-JPAKE messages in a transport of your own.

## Enablement

| CMake option | Config macro | Default | Requires |
| --- | --- | --- | --- |
| `NOXTLS_CFG_FEATURE_ECJPAKE` | `NOXTLS_FEATURE_ECJPAKE` | `OFF` | PKC, ECC, SHA-256, DRBG |
| `NOXTLS_CFG_FEATURE_DTLS_ECJPAKE` | `NOXTLS_FEATURE_DTLS_ECJPAKE` | `OFF` | ECJPAKE, TLS, TLS12, DTLS, AES_CCM |

```bash
cmake -S . -B build -DNOXTLS_CFG_FEATURE_ECJPAKE=ON -DNOXTLS_CFG_FEATURE_DTLS_ECJPAKE=ON
cmake --build build
```

The `cnsa2_tls13` profile turns `NOXTLS_CFG_FEATURE_DTLS_ECJPAKE` off.

## Types and constants

### Roles

| Macro | Value | Meaning |
| --- | ---: | --- |
| `NOXTLS_ECJPAKE_ROLE_CLIENT` | 0 | TLS client. In Thread: the Joiner or the Commissioner. |
| `NOXTLS_ECJPAKE_ROLE_SERVER` | 1 | TLS server. In Thread: the Joiner Router, the Commissioner or the Border Agent. |

### States

`noxtls_ecjpake_get_state()` returns one of these.

| Macro | Meaning |
| --- | --- |
| `NOXTLS_ECJPAKE_STATE_EMPTY` | Unused or freed context |
| `NOXTLS_ECJPAKE_STATE_ACTIVE` | Initialized, rounds in progress |
| `NOXTLS_ECJPAKE_STATE_DONE` | Premaster secret derived, secrets erased |
| `NOXTLS_ECJPAKE_STATE_FAILED` | Aborted after a protocol or validation error, secrets erased |

### Sizes

All sizes are in bytes.

| Macro | Value | Use |
| --- | ---: | --- |
| `NOXTLS_ECJPAKE_ROUND_ONE_MAX_SIZE` | 330 | Buffer for a round-one message |
| `NOXTLS_ECJPAKE_ROUND_TWO_MAX_SIZE` | 168 | Buffer for a round-two message |
| `NOXTLS_ECJPAKE_PREMASTER_SIZE` | 32 | Premaster secret |
| `NOXTLS_ECJPAKE_PASSWORD_MIN_LEN` | 1 | Shortest password |
| `NOXTLS_ECJPAKE_PASSWORD_MAX_LEN` | 64 | Longest password. Tunable: define it before including the header. |
| `NOXTLS_ECJPAKE_MAX_RANDOM_RETRIES` | 8 | Attempts to draw a usable random scalar. Tunable. |
| `NOXTLS_TLS12_ECJPAKE_KEY_BLOCK_SIZE` | 40 | Key block exported by `noxtls_tls12_ecjpake_export_key_block` |

`TLS_CIPHER_SUITE_ECJPAKE_WITH_AES_128_CCM_8` is `0xC0FF` and `TLS_EXTENSION_ECJPAKE_KEY_KP_PAIR` is `256`. These are the values Thread uses on the wire.

### Context

`noxtls_ecjpake_ctx_t` is allocated by the caller, on the stack or statically. It is 768 bytes. Treat its fields as private. Release it with `noxtls_ecjpake_free()`, which erases every secret it holds. The primitive does not use the heap.

## Example: the primitive

This program runs a full exchange between a client context and a server context in one process. In a product, each message crosses the network between the write call and the read call. It compiles against the 0.4.0 headers with `NOXTLS_CFG_FEATURE_ECJPAKE=ON`.

```c
#include <stdint.h>
#include <stdio.h>
#include "noxtls_common.h"
#include "noxtls_ct.h"
#include "pake/noxtls_ecjpake.h"

/* Move one message from the writer to the reader. In a product the octets cross the network. */
static noxtls_return_t pass_round_one(noxtls_ecjpake_ctx_t *from, noxtls_ecjpake_ctx_t *to)
{
    uint8_t msg[NOXTLS_ECJPAKE_ROUND_ONE_MAX_SIZE];
    uint32_t len = 0U;
    noxtls_return_t rc = noxtls_ecjpake_write_round_one(from, msg, sizeof(msg), &len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_ecjpake_read_round_one(to, msg, len);
    }
    return rc;
}

static noxtls_return_t pass_round_two(noxtls_ecjpake_ctx_t *from, noxtls_ecjpake_ctx_t *to)
{
    uint8_t msg[NOXTLS_ECJPAKE_ROUND_TWO_MAX_SIZE];
    uint32_t len = 0U;
    noxtls_return_t rc = noxtls_ecjpake_write_round_two(from, msg, sizeof(msg), &len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_ecjpake_read_round_two(to, msg, len);
    }
    return rc;
}

int main(void)
{
    static const uint8_t password[] = "J01NME";
    const uint32_t password_len = (uint32_t)sizeof(password) - 1U;
    noxtls_ecjpake_ctx_t client;
    noxtls_ecjpake_ctx_t server;
    uint8_t pms_client[NOXTLS_ECJPAKE_PREMASTER_SIZE];
    uint8_t pms_server[NOXTLS_ECJPAKE_PREMASTER_SIZE];
    uint32_t pms_client_len = 0U;
    uint32_t pms_server_len = 0U;
    int result = 1;
    noxtls_return_t rc;

    rc = noxtls_ecjpake_init(&client, NOXTLS_ECJPAKE_ROLE_CLIENT, password, password_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_ecjpake_init(&server, NOXTLS_ECJPAKE_ROLE_SERVER, password, password_len);
    }

    /* Round one in both directions, then round two in both directions. */
    if(rc == NOXTLS_RETURN_SUCCESS) { rc = pass_round_one(&client, &server); }
    if(rc == NOXTLS_RETURN_SUCCESS) { rc = pass_round_one(&server, &client); }
    if(rc == NOXTLS_RETURN_SUCCESS) { rc = pass_round_two(&server, &client); }
    if(rc == NOXTLS_RETURN_SUCCESS) { rc = pass_round_two(&client, &server); }

    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_ecjpake_derive_premaster(&client, pms_client, sizeof(pms_client), &pms_client_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_ecjpake_derive_premaster(&server, pms_server, sizeof(pms_server), &pms_server_len);
    }

    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("EC-JPAKE failed: %d\n", (int)rc);
    } else if((pms_client_len != pms_server_len) ||
              (noxtls_ct_memcmp(pms_client, pms_server, pms_client_len) != 0)) {
        /* This is what a wrong password looks like: no error, different secrets. */
        printf("premaster secrets differ\n");
    } else {
        printf("EC-JPAKE premaster secret agreed (%u bytes)\n", (unsigned)pms_client_len);
        result = 0;
    }

    noxtls_ecjpake_free(&client);
    noxtls_ecjpake_free(&server);
    noxtls_secure_zero(pms_client, sizeof(pms_client));
    noxtls_secure_zero(pms_server, sizeof(pms_server));
    return result;
}
```

Link the program with the CMake targets `noxtls_pake`, `noxtls_pkc`, `noxtls_drbg`, `noxtls_hash`, `noxtls_encryption` and `noxtls_common`.

The comparison at the end is for the demonstration only. Real peers never see each other's premaster secret. They prove agreement with a key confirmation step, which in TLS is the Finished message.

## Primitive functions

Call order for each side: `init`, `write_round_one` and `read_round_one` in either order, `write_round_two` and `read_round_two` in either order, `derive_premaster`, `free`. A call made out of order returns `NOXTLS_RETURN_NOT_INITIALIZED`.

When a read function reports an error after its state checks, the context moves to `NOXTLS_ECJPAKE_STATE_FAILED` and its secrets are erased. Start again with `noxtls_ecjpake_init()`.

### `noxtls_ecjpake_init`

```c
noxtls_return_t noxtls_ecjpake_init(noxtls_ecjpake_ctx_t *ctx,
                                    noxtls_ecjpake_role_t role,
                                    const uint8_t *password,
                                    uint32_t password_len);
```

Erases the context, sets the role and maps the password to the secret scalar `s = int(password) mod n`. The password octets are read as a big-endian integer.

| Parameter | Direction | Description |
| --- | --- | --- |
| `ctx` | out | Context to initialize. Caller owned. |
| `role` | in | `NOXTLS_ECJPAKE_ROLE_CLIENT` or `NOXTLS_ECJPAKE_ROLE_SERVER`. |
| `password` | in | Shared password octets. In Thread: the PSKc or the PSKd. Not retained after the call. |
| `password_len` | in | 1 to `NOXTLS_ECJPAKE_PASSWORD_MAX_LEN` (64) bytes. |

| Return code | Meaning |
| --- | --- |
| `NOXTLS_RETURN_SUCCESS` | The context is active. |
| `NOXTLS_RETURN_NULL` | `ctx` or `password` is `NULL`. |
| `NOXTLS_RETURN_INVALID_PARAM` | The role or the length is invalid, or the password maps to `s = 0`. |

### `noxtls_ecjpake_write_round_one`

```c
noxtls_return_t noxtls_ecjpake_write_round_one(noxtls_ecjpake_ctx_t *ctx,
                                               uint8_t *out,
                                               uint32_t out_size,
                                               uint32_t *out_len);
```

Produces the local round-one message, which is the body of the `ecjpake_key_kp_pair` extension. The first call generates two key pairs and their zero-knowledge proofs. Later calls return the same octets, which is what a DTLS client needs after a HelloVerifyRequest.

| Parameter | Direction | Description |
| --- | --- | --- |
| `ctx` | in, out | Active context. |
| `out` | out | Receives the message. |
| `out_size` | in | Size of `out`. `NOXTLS_ECJPAKE_ROUND_ONE_MAX_SIZE` (330) is always enough. |
| `out_len` | out | Bytes written, 268 to 330. |

| Return code | Meaning |
| --- | --- |
| `NOXTLS_RETURN_SUCCESS` | The message was written. |
| `NOXTLS_RETURN_NULL` | A pointer is `NULL`. |
| `NOXTLS_RETURN_NOT_INITIALIZED` | The context is not active. |
| `NOXTLS_RETURN_INVALID_PARAM` | `out_size` is too small. |
| other | A random number or ECC failure. The context is then failed. |

### `noxtls_ecjpake_read_round_one`

```c
noxtls_return_t noxtls_ecjpake_read_round_one(noxtls_ecjpake_ctx_t *ctx,
                                              const uint8_t *in,
                                              uint32_t in_len);
```

Parses the peer round-one message and verifies both zero-knowledge proofs against the peer identity.

| Parameter | Direction | Description |
| --- | --- | --- |
| `ctx` | in, out | Active context that has not yet read a peer round one. |
| `in` | in | Peer `ecjpake_key_kp_pair` extension body. |
| `in_len` | in | Length of `in`. |

| Return code | Meaning |
| --- | --- |
| `NOXTLS_RETURN_SUCCESS` | The peer message is valid. |
| `NOXTLS_RETURN_NULL` | A pointer is `NULL`. |
| `NOXTLS_RETURN_NOT_INITIALIZED` | Wrong state. |
| `NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR` | The encoding is malformed. |
| `NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER` | A point is invalid or a proof failed. |

### `noxtls_ecjpake_write_round_two`

```c
noxtls_return_t noxtls_ecjpake_write_round_two(noxtls_ecjpake_ctx_t *ctx,
                                               uint8_t *out,
                                               uint32_t out_size,
                                               uint32_t *out_len);
```

Produces the local round-two message. The server writes ServerECJPAKEParams (the ServerKeyExchange body, with the named curve in front). The client writes ClientECJPAKEParams (the ClientKeyExchange body). The context must hold both round-one messages.

`NOXTLS_ECJPAKE_ROUND_TWO_MAX_SIZE` (168) is always enough for `out`. The return codes match `noxtls_ecjpake_write_round_one`.

### `noxtls_ecjpake_read_round_two`

```c
noxtls_return_t noxtls_ecjpake_read_round_two(noxtls_ecjpake_ctx_t *ctx,
                                              const uint8_t *in,
                                              uint32_t in_len);
```

Parses and verifies the peer round-two message. The client reads ServerECJPAKEParams, where the curve must be the named curve secp256r1. The server reads ClientECJPAKEParams. The return codes match `noxtls_ecjpake_read_round_one`.

### `noxtls_ecjpake_derive_premaster`

```c
noxtls_return_t noxtls_ecjpake_derive_premaster(noxtls_ecjpake_ctx_t *ctx,
                                                uint8_t *out,
                                                uint32_t out_size,
                                                uint32_t *out_len);
```

Derives the TLS premaster secret, the SHA-256 hash of the X coordinate of the shared point. The context must hold both round-two messages. On success it moves to `NOXTLS_ECJPAKE_STATE_DONE` and erases its secrets.

| Parameter | Direction | Description |
| --- | --- | --- |
| `ctx` | in, out | Context with both round-two messages. |
| `out` | out | Receives the premaster secret. Wipe it after you have derived your keys. |
| `out_size` | in | At least `NOXTLS_ECJPAKE_PREMASTER_SIZE` (32). |
| `out_len` | out | Bytes written (32). |

| Return code | Meaning |
| --- | --- |
| `NOXTLS_RETURN_SUCCESS` | The premaster secret was written. |
| `NOXTLS_RETURN_NULL` | A pointer is `NULL`. |
| `NOXTLS_RETURN_NOT_INITIALIZED` | A round is missing. |
| `NOXTLS_RETURN_INVALID_PARAM` | `out_size` is too small. |
| other | An ECC or hash failure. |

A wrong password is not an error here. Both sides get a premaster secret, and the two values differ. You detect the mismatch in the key confirmation step.

### `noxtls_ecjpake_get_state`

```c
noxtls_ecjpake_state_t noxtls_ecjpake_get_state(const noxtls_ecjpake_ctx_t *ctx);
```

Returns the context state for diagnostics. Returns `NOXTLS_ECJPAKE_STATE_EMPTY` for `NULL`.

### `noxtls_ecjpake_free`

```c
void noxtls_ecjpake_free(noxtls_ecjpake_ctx_t *ctx);
```

Erases every secret and returns the context to `NOXTLS_ECJPAKE_STATE_EMPTY`. `NULL` is ignored. Call it on every path, including after a failure.

## DTLS 1.2 functions

These functions work on a `tls12_context_t` created with `noxtls_dtls12_context_init()` or `noxtls_tls12_context_init()`. The rest of the session uses the regular calls in [TLS 1.2](./tls12.md) and [DTLS 1.2](./dtls12.md).

This fragment shows where the calls go. It compiles as part of a larger program with `NOXTLS_CFG_FEATURE_DTLS_ECJPAKE=ON`.

```c
#include "noxtls_common.h"
#include "tls/noxtls_tls12.h"
#include "tls/noxtls_tls12_ecjpake.h"

/* Enable the EC-JPAKE suite on an initialized DTLS 1.2 context, before the handshake. */
noxtls_return_t app_enable_ecjpake(tls12_context_t *ctx, const uint8_t *pskd, uint32_t pskd_len)
{
    return noxtls_tls12_set_ecjpake_password(ctx, pskd, pskd_len);
}

/* After the handshake: export the 40-octet key block that Thread turns into the KEK. */
noxtls_return_t app_export_kek_input(const tls12_context_t *ctx,
                                     uint8_t out[NOXTLS_TLS12_ECJPAKE_KEY_BLOCK_SIZE])
{
    uint32_t out_len = 0U;
    if(noxtls_tls12_ecjpake_negotiated(ctx) == 0) {
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }
    return noxtls_tls12_ecjpake_export_key_block(ctx, out, NOXTLS_TLS12_ECJPAKE_KEY_BLOCK_SIZE, &out_len);
}
```

### `noxtls_tls12_set_ecjpake_password`

```c
noxtls_return_t noxtls_tls12_set_ecjpake_password(tls12_context_t *ctx,
                                                  const uint8_t *password,
                                                  uint32_t password_len);
```

Enables `TLS_ECJPAKE_WITH_AES_128_CCM_8` on the context. After this call a client offers only that suite, and a server accepts only that suite and sends no Certificate. Call it after the context is initialized and before the handshake. A second call replaces the password.

| Parameter | Direction | Description |
| --- | --- | --- |
| `ctx` | in, out | TLS 1.2 or DTLS 1.2 context, client or server. |
| `password` | in | Password octets. Mapped to the EC-JPAKE secret during the call and not retained. |
| `password_len` | in | 1 to `NOXTLS_ECJPAKE_PASSWORD_MAX_LEN` (64) bytes. |

The EC-JPAKE state is allocated with `NOXTLS_MALLOC` and released by `noxtls_tls12_context_free()`.

| Return code | Meaning |
| --- | --- |
| `NOXTLS_RETURN_SUCCESS` | The suite is enabled. |
| `NOXTLS_RETURN_NULL` | A pointer is `NULL`. |
| `NOXTLS_RETURN_INVALID_PARAM` | The password length is invalid or the password maps to zero. |
| `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` | The state allocation failed. |
| `NOXTLS_RETURN_FAILED` | A handshake is already in progress. |

### `noxtls_tls12_ecjpake_negotiated`

```c
int noxtls_tls12_ecjpake_negotiated(const tls12_context_t *ctx);
```

Returns `1` when the selected cipher suite is `TLS_ECJPAKE_WITH_AES_128_CCM_8`, otherwise `0`. `NULL` returns `0`.

### `noxtls_tls12_ecjpake_export_key_block`

```c
noxtls_return_t noxtls_tls12_ecjpake_export_key_block(const tls12_context_t *ctx,
                                                      uint8_t *out,
                                                      uint32_t out_size,
                                                      uint32_t *out_len);
```

Exports the TLS 1.2 key block of an established EC-JPAKE session: client write key, server write key, client write IV, server write IV, 40 bytes in total. Thread derives the MeshCoP KEK from this value.

| Parameter | Direction | Description |
| --- | --- | --- |
| `ctx` | in | Connected context that negotiated EC-JPAKE. |
| `out` | out | Receives the key block. This is key material: wipe it after use. |
| `out_size` | in | At least `NOXTLS_TLS12_ECJPAKE_KEY_BLOCK_SIZE` (40). |
| `out_len` | out | Bytes written. |

| Return code | Meaning |
| --- | --- |
| `NOXTLS_RETURN_SUCCESS` | The key block was written. |
| `NOXTLS_RETURN_NULL` | A pointer is `NULL`. |
| `NOXTLS_RETURN_INVALID_PARAM` | `out_size` is too small. |
| `NOXTLS_RETURN_NOT_INITIALIZED` | The context is not connected or did not negotiate EC-JPAKE. |

### Handshake errors

| Condition | Result |
| --- | --- |
| The peer sends no `ecjpake_key_kp_pair` extension, or a proof fails | The handshake aborts with an `illegal_parameter` or `decode_error` alert. |
| The passwords differ | The Finished check fails with `NOXTLS_RETURN_TLS_FINISHED_VERIFY_FAILED`. |

## Security notes

- Each failed handshake is one password guess for an attacker. Limit and delay retries in your application.
- Use a fresh context for every exchange. Do not reuse a context after `DONE` or `FAILED`.
- Each random scalar comes from its own CTR-DRBG instance seeded from the configured entropy source, so concurrent exchanges on different threads share no generator state.
- The exported key block and the premaster secret are key material. Wipe them with `noxtls_secure_zero()`.

## See also

- [EC-JPAKE guide](../ecjpake.md)
- [SPAKE2+](./spake2p.md)
- [DTLS 1.2](./dtls12.md)
- [Return codes](./return_codes.md)

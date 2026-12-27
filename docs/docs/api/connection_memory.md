---
title: Connection Memory
description: "Reference for noxtls_connection_memory.h: caller-provided, build-time sized memory for TLS 1.3 and DTLS 1.3 connections in static memory builds."
---

# Connection Memory

In a static memory build, a TLS 1.3 or DTLS 1.3 connection takes everything it allocates from one block that you provide. The size of the block is a constant expression, so the block can be a static array. This page is the reference for `noxtls_connection_memory.h`. For the design, the profiles shipped with the library and measured sizes, see [Static memory](../static-memory.md) and [Memory usage](../memory-usage.md).

## Header and build flags

```c
#include "tls/noxtls_connection_memory.h"
```

Everything on this page exists only when `NOXTLS_CONN_MEMORY` is `1`, which requires both of the following:

| Setting | Kind | Default | Notes |
|---|---|---|---|
| `NOXTLS_CONFIG_STATIC_MEMORY` | CMake option | `OFF` | Selects the region allocator. No `malloc`. Mutually exclusive with `NOXTLS_USE_STATIC_BUFFERS`. |
| `NOXTLS_CFG_FEATURE_TLS13` | CMake option | `ON` | TLS 1.3 and DTLS 1.3 are the protocols covered by connection memory. |

Related CMake cache variables:

| Variable | Default | Effect |
|---|---|---|
| `NOXTLS_STATIC_CONNECTION_POOL_COUNT` | `0` | Number of library-owned connection blocks used by the plain init functions (`noxtls_tls13_context_init`, `noxtls_dtls13_context_init`). With `0` those functions return `NOXTLS_RETURN_NOT_SUPPORTED` and you must use the `_static` functions below. |
| `NOXTLS_STATIC_MEMORY_PROFILE` | empty | Path of a profile header with sizing overrides, for example `profiles/static_memory/noxtls_static_profile_node.h`. |

The functions are part of the `noxtls_tls` CMake target.

## Workflow

1. Configure the build with `-DNOXTLS_CONFIG_STATIC_MEMORY=ON`.
2. Pick a profile for each connection (transport and peer authentication).
3. Declare an 8-byte aligned block of `NOXTLS_CONNECTION_MEMORY_SIZE(role, profile)` bytes. An array of `uint64_t` gives the alignment.
4. Initialize the context with `noxtls_tls13_context_init_static` or `noxtls_dtls13_context_init_static`.
5. Configure and use the connection as in a heap build: callbacks, PSK or certificates, handshake, application data.
6. Call `noxtls_tls13_context_free`. It wipes the block, which you can then reuse.

The block has two parts. The steady part holds what record protection needs for the lifetime of the connection. The handshake part holds the handshake state, transcript, key shares, X.509 parsing and the DTLS flight. The library wipes and releases the handshake part when the handshake is complete. After that you can use those bytes for something else, see `noxtls_connection_memory_handshake_region`.

## Types and constants

Profiles. The functions take the numeric constant. The sizing macros take the token without the `NOXTLS_CONN_PROFILE_` prefix.

| Constant | Value | Macro token | Meaning |
|---|---|---|---|
| `NOXTLS_CONN_PROFILE_TLS13_PSK` | 0 | `TLS13_PSK` | TLS 1.3 with an external PSK (PSK-DHE) |
| `NOXTLS_CONN_PROFILE_DTLS13_PSK` | 1 | `DTLS13_PSK` | DTLS 1.3 with an external PSK (PSK-DHE) |
| `NOXTLS_CONN_PROFILE_TLS13_CERT` | 2 | `TLS13_CERT` | TLS 1.3 with X.509 certificates |
| `NOXTLS_CONN_PROFILE_DTLS13_CERT` | 3 | `DTLS13_CERT` | DTLS 1.3 with X.509 certificates |

Sizing macros. All are constant expressions in bytes and multiples of 8. `role` is `TLS_ROLE_CLIENT` or `TLS_ROLE_SERVER`.

| Macro | Value |
|---|---|
| `NOXTLS_CONNECTION_MEMORY_SIZE(role, profile)` | Whole block. This is also the peak (`NOXTLS_CONNECTION_MEMORY_PEAK_SIZE`). |
| `NOXTLS_CONNECTION_MEMORY_STEADY_SIZE(role, profile)` | Header plus steady part, kept until the context is freed. |
| `NOXTLS_CONNECTION_MEMORY_HANDSHAKE_SIZE(role, profile)` | Handshake part, released after the handshake. |
| `NOXTLS_CONNECTION_MEMORY_SIZE_RECORD(role, profile, record)` | Whole block of a DTLS 1.3 profile with a record budget of `record` plaintext bytes. |
| `NOXTLS_CONNECTION_MEMORY_STEADY_SIZE_RECORD(role, profile, record)` | Steady part with a record budget. |
| `NOXTLS_CONNECTION_MEMORY_HANDSHAKE_SIZE_RECORD(role, profile, record)` | Handshake part with a record budget. |
| `NOXTLS_CONN_PROFILE_RECORD(profile, record)` | Profile word that carries a record budget, accepted by `noxtls_connection_memory_size` and `noxtls_connection_memory_footprint` in place of the profile. |
| `NOXTLS_CONN_RECORD_MIN` | 256. Smallest record budget. The largest is `TLS_MAX_RECORD_SIZE`. |

Sizing inputs. Each has a default in the header and can be overridden with a compile definition or a profile header. The most used ones:

| Macro | Default | Meaning |
|---|---|---|
| `NOXTLS_STATIC_MAX_CONNECTIONS` | `4U` | Connections that can hold static memory at once. |
| `NOXTLS_STATIC_CERT_DER_MAX` | `2048U` | Largest DER certificate accepted. Larger ones are refused with `NOXTLS_RETURN_NOT_ENOUGH_MEMORY`. |
| `NOXTLS_STATIC_CERT_CHAIN_DEPTH_MAX` | `4U` | Most certificates in a received chain. |
| `NOXTLS_STATIC_TRUST_ANCHORS_MAX` | `4U` | Trust anchors the global arena is sized for. |
| `NOXTLS_STATIC_PSK_MSG_MAX` | `2048U` | Largest PSK handshake message budgeted. |
| `NOXTLS_STATIC_ARENA_RESERVE_PERCENT` | `25U` | Reserve added on top of the computed handshake arena terms. |
| `NOXTLS_STATIC_RETAIN_PEER_CERT_DER` | `1` | Certificate profiles keep the peer leaf certificate after the handshake. Costs `NOXTLS_STATIC_CERT_DER_MAX` steady bytes. |
| `NOXTLS_STATIC_HS_WORKSPACE_IN_ARENA` | `0` | When `1`, a server has no fixed handshake workspace slot and its handshake part is smaller. |
| `NOXTLS_STATIC_DTLS13_EPOCH2_RETAIN_MS` | `DTLS_FINAL_ACK_RETENTION_MS` | How long a DTLS 1.3 server keeps the client epoch-2 read secret to acknowledge a retransmitted Finished. |

`noxtls_connection_footprint_t` reports a layout. All fields are `size_t` byte counts:

| Field | Meaning |
|---|---|
| `total` | Block size (peak). |
| `steady` | Kept after the handshake. |
| `handshake` | Released after the handshake. |
| `hs_state`, `handshake_workspace`, `flight`, `hs_arena` | Parts of the handshake part. |
| `header`, `tx_record`, `record_workspace`, `steady_fixed_other`, `steady_arena` | Parts of the steady part. |
| `context` | `sizeof(tls13_context_t)`. The context is caller-owned and not included in `total`. |
| `record` | Record budget in plaintext bytes the buffers are sized for. |

`noxtls_connection_memory_stats_t` reports the runtime state of one connection:

| Field | Meaning |
|---|---|
| `layout` | The `noxtls_connection_footprint_t` of the connection. |
| `released` | 1 after the handshake part was released. |
| `hs_arena`, `steady_arena` | `noxtls_mem_region_stats_t` counters (capacity, used, peak, live bytes, live blocks, allocations). |
| `hs_arena_peak_at_release` | Handshake arena high-water mark recorded at release. Use it to tune the arena budget. |
| `dangling_pointers` | Context pointers into the released part. Always 0. |

`noxtls_connection_memory_t` is the header the library writes at the start of the block. Treat it as opaque.

## Example

A DTLS 1.3 PSK server connection in a static block. The example compiles only in a build with `NOXTLS_CONFIG_STATIC_MEMORY=ON`.

```c
/* Build with -DNOXTLS_CONFIG_STATIC_MEMORY=ON. */
#include <stdint.h>
#include <stdio.h>

#include "tls/noxtls_connection_memory.h"

/* One block per connection, sized at build time. uint64_t gives the 8-byte alignment. */
static uint64_t s_conn_mem[NOXTLS_CONNECTION_MEMORY_SIZE(TLS_ROLE_SERVER, DTLS13_PSK) / 8U];
static tls13_context_t s_ctx;

int main(void)
{
    noxtls_connection_footprint_t fp;
    noxtls_connection_memory_stats_t stats;
    noxtls_return_t rc;

    /* Report what the profile costs, in bytes. */
    rc = noxtls_connection_memory_footprint(TLS_ROLE_SERVER, NOXTLS_CONN_PROFILE_DTLS13_PSK, &fp);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    printf("block %u, kept after handshake %u, released %u\n",
           (unsigned)fp.total, (unsigned)fp.steady, (unsigned)fp.handshake);

    /* The context carves everything it needs out of the block. */
    rc = noxtls_dtls13_context_init_static(&s_ctx, TLS_ROLE_SERVER, NOXTLS_CONN_PROFILE_DTLS13_PSK,
                                           s_conn_mem, sizeof(s_conn_mem));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }

    /* Set I/O callbacks, the PSK and run the handshake here (see the DTLS guide). */

    rc = noxtls_connection_memory_get_stats(&s_ctx, &stats);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        printf("handshake part released: %u, handshake arena peak %u of %u\n",
               (unsigned)stats.released, (unsigned)stats.hs_arena.peak, (unsigned)stats.hs_arena.capacity);
    }

    /* Wipes the block. It can be reused for another connection afterwards. */
    (void)noxtls_tls13_context_free(&s_ctx);
    return 0;
}
```

## Functions

### `noxtls_connection_memory_size`

```c
size_t noxtls_connection_memory_size(tls_role_t role, uint32_t profile);
```

Runtime equivalent of `NOXTLS_CONNECTION_MEMORY_SIZE`.

- `role` (in): `TLS_ROLE_CLIENT` or `TLS_ROLE_SERVER`.
- `profile` (in): A `NOXTLS_CONN_PROFILE_*` constant, or a word built with `NOXTLS_CONN_PROFILE_RECORD`.

**Returns:** Block size in bytes, or 0 for an unknown profile.

### `noxtls_connection_memory_footprint`

```c
noxtls_return_t noxtls_connection_memory_footprint(tls_role_t role, uint32_t profile,
                                                   noxtls_connection_footprint_t *footprint);
```

Fills in the layout of a role and profile without creating a connection.

- `role` (in): `TLS_ROLE_CLIENT` or `TLS_ROLE_SERVER`.
- `profile` (in): A `NOXTLS_CONN_PROFILE_*` constant, or a word built with `NOXTLS_CONN_PROFILE_RECORD`.
- `footprint` (out): Caller-allocated structure that receives the sizes.

**Returns:** `NOXTLS_RETURN_SUCCESS`. `NOXTLS_RETURN_NULL` when `footprint` is `NULL`. `NOXTLS_RETURN_INVALID_PARAM` for an unknown profile or a record budget the configured arenas cannot support.

### `noxtls_tls13_context_init_static`

```c
noxtls_return_t noxtls_tls13_context_init_static(tls13_context_t *ctx, tls_role_t role, uint32_t profile,
                                                 void *memory, size_t memory_len);
```

Initializes a TLS 1.3 context whose memory is the caller block.

- `ctx` (out): Caller-allocated context.
- `role` (in): `TLS_ROLE_CLIENT` or `TLS_ROLE_SERVER`.
- `profile` (in): `NOXTLS_CONN_PROFILE_TLS13_PSK` or `NOXTLS_CONN_PROFILE_TLS13_CERT`.
- `memory` (in): Block of at least `noxtls_connection_memory_size(role, profile)` bytes, 8-byte aligned. The library keeps the pointer. The block must stay valid and untouched by the caller until `noxtls_tls13_context_free`, which wipes it.
- `memory_len` (in): Size of `memory` in bytes.

**Returns:** `NOXTLS_RETURN_SUCCESS`. `NOXTLS_RETURN_NULL` when `ctx` or `memory` is `NULL`. `NOXTLS_RETURN_INVALID_PARAM` for a profile of the other transport, or a short or misaligned block. `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` when the block is still used by a live connection or `NOXTLS_STATIC_MAX_CONNECTIONS` connections already hold memory.

### `noxtls_dtls13_context_init_static`

```c
noxtls_return_t noxtls_dtls13_context_init_static(tls13_context_t *ctx, tls_role_t role, uint32_t profile,
                                                  void *memory, size_t memory_len);
```

DTLS 1.3 variant of `noxtls_tls13_context_init_static`. `profile` is `NOXTLS_CONN_PROFILE_DTLS13_PSK` or `NOXTLS_CONN_PROFILE_DTLS13_CERT`. Parameters, ownership and return values are the same. The retransmission flight buffer is part of the block, so `noxtls_dtls_set_flight_buffer` is not needed.

### `noxtls_dtls13_context_init_static_record`

```c
noxtls_return_t noxtls_dtls13_context_init_static_record(tls13_context_t *ctx, tls_role_t role, uint32_t profile,
                                                         uint16_t record_max, void *memory, size_t memory_len);
```

Initializes a DTLS 1.3 context whose record buffers are sized for records of `record_max` plaintext bytes instead of `TLS_MAX_RECORD_SIZE`. Other contexts in the process keep their sizes.

- `ctx` (out): Caller-allocated context.
- `role` (in): `TLS_ROLE_CLIENT` or `TLS_ROLE_SERVER`.
- `profile` (in): `NOXTLS_CONN_PROFILE_DTLS13_PSK` or `NOXTLS_CONN_PROFILE_DTLS13_CERT`.
- `record_max` (in): Record budget in plaintext bytes, from `NOXTLS_CONN_RECORD_MIN` to `TLS_MAX_RECORD_SIZE`.
- `memory` (in): Block of at least `NOXTLS_CONNECTION_MEMORY_SIZE_RECORD(role, profile token, record_max)` bytes, 8-byte aligned. Same ownership as for `noxtls_tls13_context_init_static`.
- `memory_len` (in): Size of `memory` in bytes.

The context sends records of at most `record_max` bytes, fragments handshake messages to fit, advertises a `record_size_limit` of `record_max + 1` (RFC 8449) unless a smaller limit is set, and discards received datagrams larger than `record_max + DTLS_MAX_RECORD_EXPANSION` bytes.

**Returns:** As `noxtls_dtls13_context_init_static`. `NOXTLS_RETURN_INVALID_PARAM` for a budget out of range or a block that is too small.

### `noxtls_tls13_context_init_static_split`

```c
noxtls_return_t noxtls_tls13_context_init_static_split(tls13_context_t *ctx, tls_role_t role, uint32_t profile,
                                                       void *steady, size_t steady_len,
                                                       void *handshake, size_t handshake_len);
```

Initializes a TLS 1.3 context whose steady part and handshake part are two caller blocks, so several connections can take turns with one handshake block.

- `ctx` (out): Caller-allocated context.
- `role` (in): `TLS_ROLE_CLIENT` or `TLS_ROLE_SERVER`.
- `profile` (in): `NOXTLS_CONN_PROFILE_TLS13_PSK` or `NOXTLS_CONN_PROFILE_TLS13_CERT`.
- `steady` (in): At least `NOXTLS_CONNECTION_MEMORY_STEADY_SIZE(role, profile)` bytes, 8-byte aligned. Held by the context until `noxtls_tls13_context_free`, which wipes it.
- `steady_len` (in): Size of `steady` in bytes.
- `handshake` (in): At least `NOXTLS_CONNECTION_MEMORY_HANDSHAKE_SIZE(role, profile)` bytes, 8-byte aligned. Held by the context from this call until its handshake part is released or the context is freed. It is wiped at release, after which another context can be initialized with it.
- `handshake_len` (in): Size of `handshake` in bytes.

Handshakes that share one handshake block are serialized. While a context holds the block, an init with the same block, or with any storage that overlaps a block still held by a connection, fails with `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` and changes nothing. Defer the new connection and try again later. A DTLS peer retransmits its ClientHello.

**Returns:** `NOXTLS_RETURN_SUCCESS`. `NOXTLS_RETURN_NULL` for a `NULL` pointer. `NOXTLS_RETURN_INVALID_PARAM` for a wrong profile, a short or misaligned block, or blocks that overlap each other. `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` when a block is in use or the region registry is full (`NOXTLS_STATIC_MAX_CONNECTIONS`).

### `noxtls_dtls13_context_init_static_split`

```c
noxtls_return_t noxtls_dtls13_context_init_static_split(tls13_context_t *ctx, tls_role_t role, uint32_t profile,
                                                        void *steady, size_t steady_len,
                                                        void *handshake, size_t handshake_len);
```

DTLS 1.3 variant of `noxtls_tls13_context_init_static_split`. `profile` is `NOXTLS_CONN_PROFILE_DTLS13_PSK` or `NOXTLS_CONN_PROFILE_DTLS13_CERT`.

### `noxtls_dtls13_context_init_static_split_record`

```c
noxtls_return_t noxtls_dtls13_context_init_static_split_record(tls13_context_t *ctx, tls_role_t role,
                                                               uint32_t profile, uint16_t record_max,
                                                               void *steady, size_t steady_len,
                                                               void *handshake, size_t handshake_len);
```

`noxtls_dtls13_context_init_static_split` with a record budget. The blocks need `NOXTLS_CONNECTION_MEMORY_STEADY_SIZE_RECORD` and `NOXTLS_CONNECTION_MEMORY_HANDSHAKE_SIZE_RECORD` bytes. `record_max` has the same meaning as for `noxtls_dtls13_context_init_static_record`.

### `noxtls_connection_memory_get_stats`

```c
noxtls_return_t noxtls_connection_memory_get_stats(const tls13_context_t *ctx,
                                                   noxtls_connection_memory_stats_t *stats);
```

Copies the memory statistics of a context that was initialized with static memory.

- `ctx` (in): Initialized context.
- `stats` (out): Caller-allocated structure that receives the statistics.

**Returns:** `NOXTLS_RETURN_SUCCESS`. `NOXTLS_RETURN_NULL` when `ctx` or `stats` is `NULL`. `NOXTLS_RETURN_NOT_INITIALIZED` when the context has no connection memory (not initialized, already freed, or a TLS 1.2 context).

### `noxtls_connection_memory_handshake_region`

```c
noxtls_return_t noxtls_connection_memory_handshake_region(tls13_context_t *ctx, uint8_t **region, size_t *len);
```

After the handshake part has been released, returns its location so the application can use those bytes until it frees the context.

- `ctx` (in): Initialized context.
- `region` (out): Receives a pointer to the first byte of the handshake part. The bytes are zero. Set to `NULL` on failure. The memory still belongs to your block: do not free it.
- `len` (out): Receives the size of the region in bytes. Set to 0 on failure.

**Returns:** `NOXTLS_RETURN_SUCCESS`. `NOXTLS_RETURN_NULL` for a `NULL` pointer. `NOXTLS_RETURN_NOT_INITIALIZED` when the context has no connection memory or the handshake still owns the region. `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` when the handshake part is a separate block (split init) that another connection holds now.

When the handshake part is released:

- TLS: at the Finished exchange.
- DTLS client: when its final flight is acknowledged or its retransmissions are exhausted (RFC 9147, section 5.8).
- DTLS server: when it has the client Finished. It keeps only the client epoch-2 read secret in the steady header, so it can acknowledge a retransmitted Finished until `NOXTLS_STATIC_DTLS13_EPOCH2_RETAIN_MS` elapse.

## Library internals

The header also declares the functions the TLS modules use to manage connection memory. They are listed for completeness. Applications must not call them.

| Function | Purpose |
|---|---|
| `noxtls_conn_mem_of` | Returns the connection memory bound to a context, or `NULL`. |
| `noxtls_conn_mem_enter` | Enters the allocation scope of a connection. A context without connection memory enters the global arena's scope. |
| `noxtls_conn_mem_leave` | Leaves the scope and, at the outermost level, releases the handshake part when due. |
| `noxtls_conn_mem_leave_base` | Leaves a scope entered by a record-layer entry point. A due release happens at the end of the next TLS 1.3 call. |
| `noxtls_conn_mem_check_unused` | Refuses caller memory that a live connection still uses, before the context is touched. |
| `noxtls_conn_mem_bind` | Carves a block for a profile and attaches it to a context. |
| `noxtls_conn_mem_bind_split` | Carves a steady and handshake block pair. |
| `noxtls_conn_mem_pool_bind` | Binds a library pool block for the plain init functions, or returns `NOXTLS_RETURN_NOT_SUPPORTED`. |
| `noxtls_conn_mem_handshake_done` | Called by the TLS 1.3 module at handshake completion. |
| `noxtls_conn_mem_epoch2_secret` | DTLS 1.3 server after release: the retained epoch-2 read secret and sequence-number key, or `NULL`. |
| `noxtls_conn_mem_free` | Wipes and unregisters a connection's memory and returns a pool block. |
| `noxtls_conn_mem_tx_queue` | TLS: transmit queue slot for partial non-blocking writes, or `NULL`. |
| `noxtls_conn_mem_rx_stash` | DTLS: slot for the unread records of the last datagram, or `NULL`. |
| `noxtls_conn_mem_last_ack_ranges` | DTLS: slots for the ranges of the last ACK received, or `NULL`. |

## Notes

- Threading: the active allocation scope is process-wide by default, so NoxTLS calls on different connections must be serialized. Defining `NOXTLS_STATIC_MEMORY_THREAD_LOCAL` as the compiler's thread-local keyword gives each thread its own scope, but the region registry and the global arena are still unlocked. See [Static memory](../static-memory.md) and [Threading](../guides/threading.md).
- An arena that cannot hold a request fails that operation with `NOXTLS_RETURN_NOT_ENOUGH_MEMORY`. Nothing falls back to another region or to the heap. Read `noxtls_mem_get_last_error` to see which region was exhausted (`region_name`).
- Trust anchors and keys that the application parses outside a connection come from the global arena. See [Common](./common.md).
- `noxtls_tls13_context_free` wipes the whole block with `noxtls_secure_zero`.

## See also

- [Static memory](../static-memory.md)
- [Memory usage](../memory-usage.md)
- [Footprint tuning](../guides/footprint-tuning.md)
- [Common](./common.md) for the region and scope functions
- [TLS 1.3](./tls13.md) and [DTLS 1.3](./dtls13.md)

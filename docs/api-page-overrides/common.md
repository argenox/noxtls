The common module is the base layer every other NoxTLS library links against. It provides the allocator, constant-time and bounded byte helpers, the debug print hook, time accessors and hex helpers. Return codes shared by all modules are listed in [Return codes](./return_codes.md).

## Header and build flags

| Header | Contents |
|---|---|
| `noxtls_memory.h` | Allocator (`noxtls_malloc`, `noxtls_free`, ...), allocation diagnostics, static memory regions and scopes. Includes `noxtls_ct.h`. |
| `noxtls_ct.h` | Constant-time comparison, secure zeroing, bounded copy, move and fill, `uint8_t` string helpers. |
| `noxtls_debug_printf.h` | `noxtls_debug_printf`, debug level and log file. |
| `noxtls_time.h` | `noxtls_time_unix_seconds`, `noxtls_time_mono_us`. |
| `string_common.h` | Hex string parsing and hex dump. |
| `getopt_compat.h` | `noxtls_getopt` for the command-line tools (Windows implementation, `getopt` elsewhere). |
| `noxtls_cc13xx_crypto.h` | Callback binding for the TI CC13xx accelerators. See [CC13xx accelerator](../cc13xx-accelerator.md). |

The CMake target is `noxtls_common`. It is always built. These settings change its behavior:

| Setting | Kind | Default | Effect |
|---|---|---|---|
| `NOXTLS_CONFIG_STATIC_MEMORY` | CMake option | `OFF` | Region allocator with build-time sizes and no heap. See [Static memory](../static-memory.md). |
| `NOXTLS_USE_STATIC_BUFFERS` | compile definition in `noxtls_config.h` | `0` | One static pool for all allocations. Mutually exclusive with `NOXTLS_CONFIG_STATIC_MEMORY`. |
| `NOXTLS_STATIC_BUFFER_SIZE` | compile definition | `(64 * 1024)` | Size in bytes of the built-in static pool. |
| `NOXTLS_STATIC_ALLOCATOR_MODE` | compile definition | `NOXTLS_STATIC_ALLOCATOR_MODE_HYBRID` | Static pool layout: `_LEGACY` (free list), `_BUCKETS` (fixed-size buckets) or `_HYBRID` (buckets with a free-list fallback). |
| `NOXTLS_DEBUG_PRINTF_STDIO` | CMake option | `OFF` | Compiles the stdio and `stdarg` backend of `noxtls_debug_printf`. |
| `NOXTLS_HAVE_TIME` | compile definition | `1` | When `0`, `noxtls_time_unix_seconds` returns -1 and no `<time.h>` is used. |
| `NOXTLS_MEM_LOCK()`, `NOXTLS_MEM_UNLOCK()` | macros you define | no-op | Lock hooks around the static allocators' shared state. |

## Allocator model

All library allocations go through `NOXTLS_MALLOC`, `NOXTLS_CALLOC`, `NOXTLS_REALLOC` and `noxtls_free`. The macros forward to the `_at` functions with the caller's file, line and function, so an allocation failure can be traced with `noxtls_mem_get_last_error`. Define `NOXTLS_DISABLE_MEMORY_LOCATION_TRACKING` to make the macros call the plain functions.

One of three backends is selected at build time:

| Backend | Selected by | Storage | `noxtls_mem_init` |
|---|---|---|---|
| Host heap | default | C library `malloc` | No-op, returns `NOXTLS_RETURN_SUCCESS`. |
| Static buffer pool | `NOXTLS_USE_STATIC_BUFFERS=1` | One pool: yours, or the built-in `NOXTLS_STATIC_BUFFER_SIZE` bytes | Call once before the first allocation. If you skip it, the first allocation sets up the built-in pool. |
| Static memory regions | `NOXTLS_CONFIG_STATIC_MEMORY=ON` | A global arena plus per-connection regions | Optional. Replaces the global arena while it is empty. |

Ownership and lifetime rules:

- A block returned by `noxtls_malloc`, `noxtls_calloc` or `noxtls_realloc` belongs to the caller until it is passed to `noxtls_free`.
- API functions that return allocated memory say so in their reference entry. Free such memory with `noxtls_free`, never with the C library `free`: with a static backend the two are different allocators.
- A buffer passed to `noxtls_mem_init` or `noxtls_mem_region_init` is kept by the library by pointer. Do not use it for anything else until the allocator or region is shut down.
- `noxtls_malloc(0)` returns `NULL`.
- The static backends return blocks aligned to 8 bytes (`NOXTLS_MEM_ALIGNMENT`, `NOXTLS_MEM_REGION_ALIGN`).

Clearing of freed memory:

- The static backends clear every block when it is freed, and clear the old block when `noxtls_realloc` moves it.
- The host heap backend does the same when the C library can report the size of a block (macOS, Linux, Android, Windows).
- Use `NOXTLS_SECURE_FREE(ptr, size)` for buffers that hold key material. It zeroes the buffer, frees it and sets `ptr` to `NULL`. `ptr` must be an lvalue.

Allocation diagnostics:

- `noxtls_mem_get_last_error` fills a `noxtls_mem_error_info_t` with the operation, the failure reason (`NOXTLS_MEM_FAILURE_POOL_EXHAUSTED`, `NOXTLS_MEM_FAILURE_SYSTEM_ALLOCATOR`, `NOXTLS_MEM_FAILURE_SIZE_OVERFLOW`, `NOXTLS_MEM_FAILURE_INITIALIZATION`, `NOXTLS_MEM_FAILURE_INJECTED`), the requested bytes, the source location, the allocator mode, pool capacity and usage, the largest available block and the minimum additional bytes needed.
- Sizes the host allocator cannot determine are reported as `NOXTLS_MEM_SIZE_UNKNOWN`.
- The record is module-wide, not per thread, and a later successful allocation does not clear it. Call `noxtls_mem_clear_last_error` at the start of an operation when only its failures matter.

Static memory regions and scopes (`NOXTLS_CONFIG_STATIC_MEMORY=ON` only):

- A region is a fixed byte array. An arena region (`NOXTLS_MEM_REGION_ARENA`) is a bump allocator that reclaims freed blocks from the top. A fixed region (`NOXTLS_MEM_REGION_FIXED`) holds slots the library places itself.
- A scope (`noxtls_mem_scope_t`) names the region that allocations use while it is active. The library enters a connection's scope around each API call on that connection. Outside any scope, allocations use the global arena (`noxtls_mem_global_region`).
- An arena that cannot hold a request returns `NULL`. Nothing falls back to another region or to the C library.
- Applications normally do not call the `noxtls_mem_region_*` and `noxtls_mem_scope_*` functions. Use the [connection memory API](./connection_memory.md), which builds the regions of a connection from one caller block.

The `noxtls_mem_test_*` functions in `noxtls_memory_test.h` exist only in test builds that define `NOXTLS_TEST_ALLOCATOR_FAULT_INJECTION`.

Threading: the allocator state is shared by the whole process. See [Threading](../guides/threading.md) for the locking rules.

## Constant-time and bounded helpers

| Function | Use it for | Notes |
|---|---|---|
| `noxtls_ct_memcmp`, `noxtls_secret_memcmp` | Comparing MACs, tags, PSK binders and other secrets | Returns 0 when equal. Run time depends on the length only. |
| `noxtls_ct_equal` | Same, as a boolean | Returns 1 when equal. |
| `noxtls_secure_zero` | Erasing secrets | The compiler cannot remove the write. |
| `noxtls_copy_u8`, `noxtls_move_u8`, `noxtls_fill_u8` | Replacements for `memcpy`, `memmove`, `memset` (MISRA C:2025 Rule 21.18) | Write `min(n, dst_cap)` bytes. A destination that is too small is truncated without an error, so validate lengths first when truncation would be an error. |
| `noxtls_u8_strlen`, `noxtls_u8_strcmp`, `noxtls_u8_strncmp` | NUL-terminated `uint8_t` text (host names, SNI, ALPN, paths, DN strings) | Not constant time. Do not use them on secrets. |

To erase secrets use `noxtls_secure_zero`, not `noxtls_fill_u8`.

## Debug output

Debug output is off by default. Unless the library is configured with `-DNOXTLS_DEBUG_PRINTF_STDIO=ON`, `noxtls_debug_printf()` is a macro that evaluates to `0` and does not evaluate its arguments, so the library uses neither stdio nor `stdarg` (MISRA C:2025 Rules 17.1 and 21.6). `NOXTLS_DEBUG_PRINTF_ENABLED` is `1` when the function is real. See [MISRA C:2025](../misra-c.md#host-stdio-is-opt-in).

With the stdio backend, the runtime level set by `noxtls_debug_set_level` filters the output:

| Level | Output |
|---|---|
| 0 (default) | Nothing. |
| 1 | Standard debug lines. `[TLS13_DEBUG]` lines and bare hex-byte dumps are dropped. |
| 2 | Everything, including public handshake message dumps. |

The library does not print secrets or traffic keys at any level. To decrypt captures, use the key log support described in [Troubleshooting](../guides/troubleshooting.md). A library compiled with `NDEBUG` prints nothing even with the stdio backend.

The format string type is `const uint8_t *`. `noxtls_debug_vprintf` is declared only with the stdio backend.

## Time

`noxtls_time_unix_seconds` supplies the calendar time for certificate validity checks and TLS 1.2 session lifetimes. It wraps the C library `time()` when `NOXTLS_HAVE_TIME` is `1` and returns `(noxtls_unix_time_t)-1` otherwise. `noxtls_time_mono_us` is a best-effort tick for profiling only. DTLS retransmission timers do not use it: they use the callback you set with `noxtls_tls_set_time_callback`, see [DTLS](./dtls.md).

## Example

Allocate, parse hex, compare in constant time and erase. The program links against `noxtls_common`.

```c
#include <stdint.h>
#include <stdio.h>

#include "noxtls_memory.h"   /* allocator, NOXTLS_SECURE_FREE, pulls in noxtls_ct.h */
#include "string_common.h"   /* noxtls_hex_string_to_bytes */

int main(void)
{
    static const uint8_t expected[4] = { 0xDEU, 0xADU, 0xBEU, 0xEFU };
    noxtls_mem_error_info_t err;
    uint8_t *key;
    uint8_t copy[4];
    int n;

    /* Allocate through the library allocator. The backend is fixed at build time. */
    key = (uint8_t *)NOXTLS_MALLOC(sizeof(expected));
    if(key == NULL) {
        if(noxtls_mem_get_last_error(&err) == NOXTLS_RETURN_SUCCESS) {
            printf("allocation of %u bytes failed, reason %d\n",
                   (unsigned)err.requested_bytes, (int)err.reason);
        }
        return 1;
    }

    /* Parse hex text. The return value is the byte count, or a negative error. */
    n = noxtls_hex_string_to_bytes((const uint8_t *)"deadbeef", key, sizeof(expected));
    if(n != (int)sizeof(expected)) {
        NOXTLS_SECURE_FREE(key, sizeof(expected));
        return 1;
    }

    /* Bounded copy: writes min(n, capacity) bytes. */
    noxtls_copy_u8(copy, sizeof(copy), key, (size_t)n);

    /* Constant-time comparison for secrets: 0 means equal. */
    if(noxtls_ct_memcmp(copy, expected, sizeof(expected)) != 0) {
        NOXTLS_SECURE_FREE(key, sizeof(expected));
        return 1;
    }

    /* Erase secrets before the storage is released or goes out of scope. */
    noxtls_secure_zero(copy, sizeof(copy));
    NOXTLS_SECURE_FREE(key, sizeof(expected)); /* zero, free, set key to NULL */

    printf("common helpers OK\n");
    return (key == NULL) ? 0 : 1;
}
```

## Security notes

- Compare secrets with `noxtls_ct_memcmp`, `noxtls_ct_equal` or `noxtls_secret_memcmp`. The C library `memcmp` and `noxtls_u8_strcmp` stop at the first difference and leak its position through timing.
- `noxtls_secret_memcmp` is constant time in every build, including the performance side-channel profile.
- Erase key material with `noxtls_secure_zero` or `NOXTLS_SECURE_FREE` before the storage is reused.
- `noxtls_process_string_to_bytes` cannot check the size of its output buffer. Prefer `noxtls_hex_string_to_bytes`, which takes the capacity.
- Keep the debug level at 0 in production. Level 2 prints handshake messages.

## See also

- [Return codes](./return_codes.md)
- [Connection memory](./connection_memory.md)
- [Static memory](../static-memory.md)
- [Memory usage](../memory-usage.md)
- [Threading](../guides/threading.md)

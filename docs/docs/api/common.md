---
sidebar_position: 1
title: "Common"
description: "Common C API reference for NoxTLS: functions, parameters and return values."
---

# Common

Memory, debug, and shared utilities.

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

## API

### `noxtls_getopt`

```c
int noxtls_getopt(int argc, uint8_t * const argv[], const uint8_t *optstring);
```

### `noxtls_cc13xx_crypto_has_p256`

```c
bool noxtls_cc13xx_crypto_has_p256(void);
```

Query copied callback availability, not hardware or validation success. A bound engine can still be busy; the request then falls back to software.

**Returns:** True if an optional P-256 callback is bound; not ordered against a concurrent noxtls_cc13xx_crypto_bind().

### `noxtls_cc13xx_crypto_bind`

```c
noxtls_return_t noxtls_cc13xx_crypto_bind(const noxtls_cc13xx_crypto_binding_t *binding);
```

Copy a binding while both engines are idle, or unbind when binding is NULL.

**Parameters:**

- `binding` (in): Optional new callbacks, with at least one non-NULL callback.

**Returns:** NOXTLS_RETURN_SUCCESS when copied; NOXTLS_RETURN_INVALID_PARAM for an empty binding; NOXTLS_RETURN_NOT_INITIALIZED, with the binding unchanged, while either engine is in use (including from inside a callback).

### `noxtls_cc13xx_crypto_bind_aes`

```c
noxtls_return_t noxtls_cc13xx_crypto_bind_aes(noxtls_cc13xx_aes_callback_t callback, void *context);
```

Replace only the AES binding while AES is idle, preserving PKA ownership.

**Parameters:**

- `callback` (in): Synchronous AES operation, or NULL to unbind AES.
- `context` (in, out): Persistent AES-specific context, independent of PKA.

**Returns:** SUCCESS, or NOT_INITIALIZED without mutation while AES is busy.

### `noxtls_cc13xx_crypto_bind_p256`

```c
noxtls_return_t noxtls_cc13xx_crypto_bind_p256(noxtls_cc13xx_p256_callback_t callback, void *context);
```

Replace only the PKA binding while PKA is idle, preserving AES ownership.

**Parameters:**

- `callback` (in): Synchronous P-256 operation, or NULL to unbind PKA.
- `context` (in, out): Persistent PKA-specific context, independent of AES.

**Returns:** SUCCESS, or NOT_INITIALIZED without mutation while PKA is busy.

### `noxtls_cc13xx_crypto_bind_gcm`

```c
noxtls_return_t noxtls_cc13xx_crypto_bind_gcm(noxtls_cc13xx_gcm_callback_t callback, void *context);
```

Replace whole-record GCM while AES is idle, preserving block and PKA callbacks.

**Parameters:**

- `callback` (in): Synchronous authenticated cipher, or NULL to unbind GCM.
- `context` (in, out): Persistent GCM driver context.

**Returns:** SUCCESS, or NOT_INITIALIZED while AES is busy without changing state.

### `noxtls_cc13xx_aes_gcm`

```c
noxtls_return_t noxtls_cc13xx_aes_gcm(const noxtls_cc13xx_gcm_request_t *request);
```

Run a whole authenticated GCM record under the same guard as AES blocks.

**Parameters:**

- `request` (in): Valid input/output and direction-specific authentication tag.

**Returns:** Checked callback result. NOT_SUPPORTED means no output was touched and software fallback is safe. Hard errors erase output and encryption tag.

### `noxtls_cc13xx_crypto_bind_ccm`

```c
noxtls_return_t noxtls_cc13xx_crypto_bind_ccm(noxtls_cc13xx_ccm_callback_t callback, void *context);
```

Replace CCM while shared AES/SHA is idle, preserving other callbacks.

**Parameters:**

- `callback` (in): Native operation or NULL to unbind.
- `context` (in, out): Persistent application binding.

**Returns:** SUCCESS, or NOT_INITIALIZED without mutation while busy.

### `noxtls_cc13xx_crypto_bind_sha256`

```c
noxtls_return_t noxtls_cc13xx_crypto_bind_sha256(noxtls_cc13xx_sha256_callback_t callback, void *context);
```

Replace SHA while shared AES/SHA is idle, preserving other callbacks.

**Parameters:**

- `callback` (in): Native compression or NULL to unbind.
- `context` (in, out): Persistent application binding.

**Returns:** SUCCESS, or NOT_INITIALIZED without mutation while busy.

### `noxtls_cc13xx_crypto_bind_sha512`

```c
noxtls_return_t noxtls_cc13xx_crypto_bind_sha512(noxtls_cc13xx_sha512_callback_t callback, void *context);
```

Replace SHA-384/512 while shared AES/SHA is idle.

**Parameters:**

- `callback` (in): Native compression or NULL to unbind.
- `context` (in, out): Persistent application binding.

**Returns:** SUCCESS, or NOT_INITIALIZED without mutation while busy.

### `noxtls_cc13xx_sha512_blocks`

```c
noxtls_return_t noxtls_cc13xx_sha512_blocks(uint64_t state[8], const uint8_t *input, uint32_t blocks);
```

Compress full 128-byte blocks under the shared AES/SHA guard.

**Parameters:**

- `state` (in, out): Eight numerical chaining words, preserved on error.
- `input` (in): Complete blocks; padding belongs to the algorithm core.
- `blocks` (in): Nonzero count whose byte span fits uint32_t.

**Returns:** Callback result; NOT_SUPPORTED only before admission.

### `noxtls_cc13xx_aes_ccm`

```c
noxtls_return_t noxtls_cc13xx_aes_ccm(const noxtls_cc13xx_ccm_request_t *request);
```

Authenticate a whole CCM record under the shared AES/SHA guard.

**Parameters:**

- `request` (in): Valid input and direction-specific tag.

**Returns:** Actual callback result; hard errors erase output and encryption tag.

### `noxtls_cc13xx_sha256_blocks`

```c
noxtls_return_t noxtls_cc13xx_sha256_blocks(uint32_t state[8], const uint8_t *input, uint32_t blocks);
```

Compress full SHA blocks under the shared AES/SHA guard.

**Parameters:**

- `state` (in, out): Eight SHA chaining words, preserved on error.
- `input` (in): Full blocks.
- `blocks` (in): Nonzero block count.

**Returns:** Actual callback result; NOT_SUPPORTED starts no work.

### `noxtls_cc13xx_aes_block`

```c
noxtls_return_t noxtls_cc13xx_aes_block(bool decrypt, const uint8_t *key, uint32_t key_length, const uint8_t input[NOXTLS_CC13XX_AES_BLOCK_BYTES], uint8_t output[NOXTLS_CC13XX_AES_BLOCK_BYTES]);
```

Run one block on the AES engine, or report that software must do it.

**Parameters:**

- `decrypt` (in): True for decryption.
- `key` (in): Key with key_length readable bytes.
- `key_length` (in): Exactly 16, 24, or 32 bytes.
- `input` (in): One readable AES block.
- `output` (out): One output block; written only by the callback.

**Returns:** Actual callback result; NOXTLS_RETURN_NOT_SUPPORTED, without calling anything, when no AES callback is bound or the AES engine is busy; NOXTLS_RETURN_NULL or NOXTLS_RETURN_INVALID_KEY_SIZE for malformed arguments.

### `noxtls_cc13xx_aes_blocks`

```c
noxtls_return_t noxtls_cc13xx_aes_blocks(bool decrypt, const uint8_t *key, uint32_t key_length, const uint8_t *input, uint8_t *output, uint32_t block_count);
```

Run a bounded batch of blocks while holding the AES engine throughout. Each block is staged and copied to output only after callback success, so exact in-place operation (input == output) is allowed. Because the engine is held for the whole batch, a busy engine can only be reported before any block is processed.

**Parameters:**

- `decrypt` (in): True for decryption.
- `key` (in): Key with key_length readable bytes.
- `key_length` (in): Exactly 16, 24, or 32 bytes.
- `input` (in): block_count readable blocks.
- `output` (out): block_count writable blocks.
- `block_count` (in): Number of blocks, at most NOXTLS_CC13XX_AES_MAX_BLOCKS.

**Returns:** NOXTLS_RETURN_SUCCESS (also for zero blocks); NOXTLS_RETURN_NOT_SUPPORTED, with output untouched, when no callback is bound, the engine is busy, the batch exceeds the bound, or the first block's callback declines; otherwise the first callback error with the whole output erased, where a later NOT_SUPPORTED becomes NOXTLS_RETURN_FAILED because in-place input may already be overwritten; NOXTLS_RETURN_NULL or NOXTLS_RETURN_INVALID_KEY_SIZE for malformed arguments.

### `noxtls_cc13xx_p256_multiply`

```c
noxtls_return_t noxtls_cc13xx_p256_multiply( const uint8_t scalar[NOXTLS_CC13XX_P256_BYTES], const uint8_t x[NOXTLS_CC13XX_P256_BYTES], const uint8_t y[NOXTLS_CC13XX_P256_BYTES], uint8_t result_x[NOXTLS_CC13XX_P256_BYTES], uint8_t result_y[NOXTLS_CC13XX_P256_BYTES]);
```

Run one secp256r1 multiplication on the PKA, or report software fallback.

**Parameters:**

- `scalar` (in): Big-endian 32-byte scalar; port must validate its range.
- `x` (in): Big-endian 32-byte input x; port must validate the point.
- `y` (in): Big-endian 32-byte input y.
- `result_x` (out): Big-endian 32-byte output x.
- `result_y` (out): Big-endian 32-byte output y.

**Returns:** Actual callback result; NOXTLS_RETURN_NOT_SUPPORTED, without calling anything, when no P-256 callback is bound or the PKA is busy; NOXTLS_RETURN_NULL for malformed pointers.

### `noxtls_cc13xx_crypto_bind_x25519`

```c
noxtls_return_t noxtls_cc13xx_crypto_bind_x25519(noxtls_cc13xx_x25519_callback_t callback, void *context);
```

Replace X25519 while PKA is idle, preserving P-256 and AES/SHA.

**Parameters:**

- `callback` (in): Synchronous operation or NULL to unbind.
- `context` (in, out): Persistent X25519-specific binding.

**Returns:** SUCCESS, or NOT_INITIALIZED without mutation while PKA is busy.

### `noxtls_cc13xx_x25519`

```c
noxtls_return_t noxtls_cc13xx_x25519(const uint8_t scalar[32], const uint8_t u[32], uint8_t output[32]);
```

Run native X25519 under the same PKA guard as P-256.

**Parameters:**

- `scalar` (in): Thirty-two little-endian bytes, clamped by callback.
- `u` (in): Thirty-two little-endian bytes, high bit masked by callback.
- `output` (out): Thirty-two result bytes, erased on hard failure.

**Returns:** Checked callback result; NOT_SUPPORTED starts no work.

### `noxtls_crypto_set_hooks`

```c
noxtls_return_t noxtls_crypto_set_hooks(const noxtls_crypto_hooks_t *hooks);
```

Install (copy) the hooks, or remove them with NULL. A configuration setter: call during start-up, before other threads use the library.

**Returns:** NOXTLS_RETURN_SUCCESS.

### `noxtls_crypto_get_hooks`

```c
const noxtls_crypto_hooks_t *noxtls_crypto_get_hooks(void);
```

### `noxtls_ct_memcmp`

```c
int noxtls_ct_memcmp(const void *a, const void *b, size_t len);
```

Constant-time comparison of two buffers (no early exit on first difference).

**Parameters:**

- `a` (in): First buffer; if NULL, comparison fails (non-zero return).
- `b` (in): Second buffer; if NULL, comparison fails (non-zero return).
- `len` (in): Number of bytes to compare.

**Returns:** 0 if `a` and `b` compare equal over `len` bytes; otherwise non-zero.

### `noxtls_ct_equal`

```c
int noxtls_ct_equal(const void *a, const void *b, size_t len);
```

Equality test built on noxtls_ct_memcmp.

**Parameters:**

- `a` (in): First buffer.
- `b` (in): Second buffer.
- `len` (in): Number of bytes to compare.

**Returns:** 1 if buffers are equal over `len` bytes, 0 if not equal or if either pointer is NULL.

### `noxtls_secret_memcmp`

```c
int noxtls_secret_memcmp(const void *a, const void *b, size_t len);
```

Secret comparison; uses constant-time compare when `NOXTLS_CT_COMPARE` is enabled.

**Parameters:**

- `a` (in): First buffer.
- `b` (in): Second buffer.
- `len` (in): Number of bytes to compare.

**Returns:** Same as noxtls_ct_memcmp: 0 if equal over `len` bytes, otherwise non-zero. Always constant-time.

### `noxtls_secure_zero`

```c
void noxtls_secure_zero(void *ptr, size_t len);
```

Clears a buffer using a volatile store sequence to reduce risk of the compiler removing the zeroing. Word stores over the aligned middle of the buffer (GCC/Clang), byte stores for the unaligned head and tail and on other compilers. Every store is volatile.

**Parameters:**

- `ptr` (in, out): Region to overwrite; no-op if NULL.
- `len` (in): Size in bytes; no-op if zero.

**Returns:** None.

### `noxtls_copy_u8`

```c
void noxtls_copy_u8(uint8_t *dst, size_t dst_cap, const uint8_t *src, size_t n);
```

### `noxtls_fill_u8`

```c
void noxtls_fill_u8(uint8_t *dst, size_t dst_cap, uint8_t fill_byte, size_t n);
```

### `noxtls_move_u8`

```c
void noxtls_move_u8(uint8_t *dst, size_t dst_cap, const uint8_t *src, size_t n);
```

### `noxtls_u8_strlen`

```c
size_t noxtls_u8_strlen(const uint8_t *s);
```

### `noxtls_u8_strcmp`

```c
int noxtls_u8_strcmp(const uint8_t *a, const uint8_t *b);
```

### `noxtls_u8_strncmp`

```c
int noxtls_u8_strncmp(const uint8_t *a, const uint8_t *b, size_t n);
```

### `noxtls_platform_set_time`

```c
void noxtls_platform_set_time(noxtls_time_fn_t time_fn);
```

Install the wall-clock source used instead of libc time(). Call during start-up, before other threads use the library; the function is then called from any thread that needs the time. It serves certificate and CRL validity checks, OCSP freshness, TLS session and ticket lifetimes, also with NOXTLS_HAVE_TIME 0. See also NOXTLS_TIME_NO_LIBC and noxtls_time_source_configured().

**Parameters:**

- `time_fn` (in): Clock function, or NULL to restore the compile-time default.

### `noxtls_time_unix_seconds`

```c
noxtls_unix_time_t noxtls_time_unix_seconds(void);
```

Current calendar time in Unix seconds.

**Returns:** Seconds since epoch, or (noxtls_unix_time_t)-1 on failure / no time support.

### `noxtls_time_source_configured`

```c
int noxtls_time_source_configured(void);
```

Whether there is a wall clock to judge certificate, CRL and OCSP times with. 1 when a function is installed with noxtls_platform_set_time(), or NOXTLS_HAVE_TIME is 1. 0 only in a NOXTLS_HAVE_TIME 0 build without an installed function: the current-clock verification modes then skip the time checks and report it (NOXTLS_X509_VERIFY_FLAG_TIME_NOT_CHECKED). A configured clock that returns a negative value is unavailable: verification fails.

### `noxtls_time_mono_us`

```c
uint64_t noxtls_time_mono_us(void);
```

Monotonic microsecond tick: elapsed time, not processor time. ESP-IDF uses esp_timer_get_time() and Zephyr the kernel uptime. Hosted builds with NOXTLS_HAVE_TIME=1 and NOXTLS_TIME_NO_LIBC=0 use QueryPerformanceCounter() on Windows and clock_gettime(CLOCK_MONOTONIC) on POSIX. Other targets fall back to clock(), which is only best-effort.

**Returns:** Microseconds from an arbitrary epoch; 0 if unavailable.

### `noxtls_debug_printf`

```c
int noxtls_debug_printf(const uint8_t *format, ...);
```

### `noxtls_debug_set_level`

```c
void noxtls_debug_set_level(unsigned char level);
```

Set runtime debug verbosity level for noxtls_debug_printf. Levels: 0 = disabled 1 = standard debug: drops [TLS13_DEBUG] lines (including their per-byte continuation calls) and every bare hex-byte dump ("%02X" style formats) 2 = full debug output, including public handshake message dumps. The library does not print secrets or traffic keys at any level; use the SSLKEYLOGFILE support for decrypting captures

**Parameters:**

- `level` (in): Debug level.

### `noxtls_debug_get_level`

```c
unsigned char noxtls_debug_get_level(void);
```

Get runtime debug verbosity level.

**Returns:** Current debug level.

### `noxtls_debug_set_log_file`

```c
int noxtls_debug_set_log_file(const uint8_t *path);
```

Configure optional debug log output file. When configured, debug output is still printed to stdout and also appended to the specified file. Pass NULL or an empty string to disable file logging.

**Parameters:**

- `path` (in): Log file path to open in append mode, or NULL/empty to disable.

**Returns:** 0 on success, -1 on failure (e.g., file open error).

### `noxtls_debug_vprintf`

```c
int noxtls_debug_vprintf(const uint8_t *format, va_list args);
```

### `noxtls_mem_get_last_error`

```c
noxtls_return_t noxtls_mem_get_last_error(noxtls_mem_error_info_t *info);
```

### `noxtls_mem_clear_last_error`

```c
void noxtls_mem_clear_last_error(void);
```

### `noxtls_mem_test_fail_after`

```c
void noxtls_mem_test_fail_after(size_t allocations_before_failure);
```

### `noxtls_mem_test_fail_reset`

```c
void noxtls_mem_test_fail_reset(void);
```

### `noxtls_mem_test_stats_reset`

```c
void noxtls_mem_test_stats_reset(void);
```

### `noxtls_mem_test_get_stats`

```c
void noxtls_mem_test_get_stats(noxtls_mem_test_stats_t *stats);
```

### `noxtls_platform_set_allocator`

```c
noxtls_return_t noxtls_platform_set_allocator(noxtls_calloc_fn_t calloc_fn, noxtls_free_fn_t free_fn);
```

Route library allocations to application functions instead of libc. Call during start-up, before the library allocates anything: a block obtained from libc must not be released after hooks are installed. Every hooked block carries a 16-byte size header so that noxtls_free() and noxtls_realloc() still wipe the whole block. The functions must be thread-safe and return memory aligned like malloc().

**Parameters:**

- `calloc_fn` (in): Allocation function, or NULL together with `free_fn` to restore libc.
- `free_fn` (in): Release function.

**Returns:** NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_INVALID_PARAM when only one function is NULL; NOXTLS_RETURN_FAILED while blocks from the currently installed hooks are still allocated; NOXTLS_RETURN_NOT_SUPPORTED in static memory and static buffer builds (the hooks are not used).

### `noxtls_malloc_at`

```c
void *noxtls_malloc_at(size_t size, const char *file, uint32_t line, const char *function);
```

### `noxtls_malloc`

```c
void *noxtls_malloc(size_t size);
```

Allocate memory

**Parameters:**

- `size`: Number of bytes to allocate

**Returns:** Pointer to allocated memory, or NULL on failure

### `noxtls_calloc_at`

```c
void *noxtls_calloc_at(size_t nmemb, size_t size, const char *file, uint32_t line, const char *function);
```

Allocates `nmemb * size` bytes and zero-initializes the block.

**Parameters:**

- `nmemb` (in): Number of elements.
- `size` (in): Element size in bytes.

**Returns:** Pointer to zeroed allocation, or NULL on failure or zero total size.

### `noxtls_calloc`

```c
void *noxtls_calloc(size_t nmemb, size_t size);
```

Allocate and zero-initialize memory

**Parameters:**

- `nmemb`: Number of elements
- `size`: Size of each element

**Returns:** Pointer to allocated memory, or NULL on failure

### `noxtls_free`

```c
void noxtls_free(void *ptr);
```

Free allocated memory

**Parameters:**

- `ptr`: Pointer to memory to free (can be NULL)

### `noxtls_realloc_at`

```c
void *noxtls_realloc_at(void *ptr, size_t size, const char *file, uint32_t line, const char *function);
```

Resizes a host heap block. When the C library reports the old block size, the block is moved by hand (allocate, copy, clear, free) so the released block keeps no caller data; otherwise host `realloc` is used.

**Parameters:**

- `ptr` (in, out): Existing block or NULL for a fresh allocation.
- `size` (in): New size; zero frees `ptr` and returns NULL.

**Returns:** Pointer to the resized block, or NULL on failure (`ptr` is then unchanged).

### `noxtls_realloc`

```c
void *noxtls_realloc(void *ptr, size_t size);
```

Reallocate memory

**Parameters:**

- `ptr`: Pointer to previously allocated memory (can be NULL)
- `size`: New size in bytes

**Returns:** Pointer to reallocated memory, or NULL on failure

### `noxtls_mem_region_init`

```c
noxtls_return_t noxtls_mem_region_init(noxtls_mem_region_t *region, uint8_t *base, size_t capacity, uint8_t kind, const char *name);
```

### `noxtls_mem_region_release`

```c
void noxtls_mem_region_release(noxtls_mem_region_t *region);
```

### `noxtls_mem_region_deinit`

```c
void noxtls_mem_region_deinit(noxtls_mem_region_t *region);
```

### `noxtls_mem_region_unregister`

```c
void noxtls_mem_region_unregister(noxtls_mem_region_t *region);
```

### `noxtls_mem_region_overlaps_live`

```c
int noxtls_mem_region_overlaps_live(const void *base, size_t len);
```

### `noxtls_mem_region_get_stats`

```c
noxtls_return_t noxtls_mem_region_get_stats(const noxtls_mem_region_t *region, noxtls_mem_region_stats_t *stats);
```

### `noxtls_mem_region_contains`

```c
int noxtls_mem_region_contains(const noxtls_mem_region_t *region, const void *ptr);
```

### `noxtls_mem_scope_enter`

```c
noxtls_mem_scope_t *noxtls_mem_scope_enter(noxtls_mem_scope_t *scope);
```

### `noxtls_mem_scope_exit`

```c
void noxtls_mem_scope_exit(noxtls_mem_scope_t *previous);
```

### `noxtls_mem_global_region`

```c
noxtls_mem_region_t *noxtls_mem_global_region(void);
```

### `noxtls_mem_static_live_bytes`

```c
size_t noxtls_mem_static_live_bytes(void);
```

### `noxtls_mem_static_allocation_count`

```c
size_t noxtls_mem_static_allocation_count(void);
```

### `noxtls_mem_init`

```c
noxtls_return_t noxtls_mem_init(uint8_t *buffer, size_t buffer_size);
```

Initialize static buffer memory allocator

**Parameters:**

- `buffer`: Pre-allocated buffer to use (can be NULL to use internal allocation)
- `buffer_size`: Size of the buffer in bytes

**Returns:** NOXTLS_RETURN_SUCCESS on success, error code on failure Note: If buffer is NULL, an internal buffer of size buffer_size will be allocated. If buffer_size is 0, NOXTLS_STATIC_BUFFER_SIZE will be used.

### `noxtls_mem_cleanup`

```c
noxtls_return_t noxtls_mem_cleanup(void);
```

Cleanup static buffer memory allocator

**Returns:** NOXTLS_RETURN_SUCCESS on success

### `noxtls_mem_get_stats`

```c
noxtls_return_t noxtls_mem_get_stats(size_t *total_allocated, size_t *total_used, size_t *max_used);
```

Get memory usage statistics

**Parameters:**

- `total_allocated`: Output: Total bytes allocated
- `total_used`: Output: Total bytes currently in use
- `max_used`: Output: Maximum bytes used at peak

**Returns:** NOXTLS_RETURN_SUCCESS on success

### `noxtls_mem_get_bucket_stats`

```c
noxtls_return_t noxtls_mem_get_bucket_stats(noxtls_mem_bucket_stats_t *stats);
```

### `noxtls_mutex_init`

```c
noxtls_return_t noxtls_mutex_init(noxtls_mutex_t *m);
```

Initialize a mutex with the installed operations (no-op without any).

**Parameters:**

- `m` (out): Mutex.

**Returns:** NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL or the adapter error.

### `noxtls_mutex_free`

```c
void noxtls_mutex_free(noxtls_mutex_t *m);
```

### `noxtls_mutex_lock`

```c
noxtls_return_t noxtls_mutex_lock(noxtls_mutex_t *m);
```

Lock a mutex.

**Returns:** NOXTLS_RETURN_SUCCESS (also when no operations are installed), NOXTLS_RETURN_NULL, NOXTLS_RETURN_NOT_INITIALIZED for a mutex that was not initialized with the installed operations, or the adapter error.

### `noxtls_mutex_unlock`

```c
noxtls_return_t noxtls_mutex_unlock(noxtls_mutex_t *m);
```

### `noxtls_threading_set_ops`

```c
noxtls_return_t noxtls_threading_set_ops(const noxtls_threading_ops_t *ops);
```

Install the mutex operations and create the library's internal mutexes. Call before any other NoxTLS call that can run concurrently, and only while no other thread is inside the library. The structure is copied.

**Parameters:**

- `ops` (in): Operations, or NULL to destroy the internal mutexes and restore the no-op behaviour.

**Returns:** NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_INVALID_PARAM when a member of `ops` is NULL; NOXTLS_RETURN_NOT_SUPPORTED for a non-NULL `ops` when NOXTLS_FEATURE_THREADING is 0; or the mutex_init error (no operations are then installed).

### `noxtls_global_lock`

```c
noxtls_return_t noxtls_global_lock(uint32_t id);
```

### `noxtls_global_unlock`

```c
void noxtls_global_unlock(uint32_t id);
```

### `noxtls_threading_pthread_ops`

```c
const noxtls_threading_ops_t *noxtls_threading_pthread_ops(void);
```

### `noxtls_threading_win32_ops`

```c
const noxtls_threading_ops_t *noxtls_threading_win32_ops(void);
```

### `noxtls_threading_default_ops`

```c
const noxtls_threading_ops_t *noxtls_threading_default_ops(void);
```

### `noxtls_hex_string_to_bytes`

```c
extern int noxtls_hex_string_to_bytes(const uint8_t * string, uint8_t * out_buf, size_t out_length);
```

Parse a null-terminated hex string into binary bytes.

**Parameters:**

- `string` (in): Null-terminated string of hex digit pairs (no separators); length must be even.
- `out_buf` (out): Output buffer for decoded bytes.
- `out_length` (in): Capacity of `out_buf` in bytes; must be at least `noxtls_u8_strlen(string) / 2`.

**Returns:** Number of bytes written on success; -1 on NULL input, -2 if `out_buf` is too small, -3 if odd-length string, -4 on overflow guard, -5 if any character is not a hex digit (output untouched).

### `noxtls_process_string_to_bytes`

```c
extern int noxtls_process_string_to_bytes(const uint8_t *string, uint8_t *output);
```

Hex string to bytes using an implicit output length of half the string length.

**Parameters:**

- `string` (in): Same format as noxtls_hex_string_to_bytes.
- `output` (out): Buffer sized for `noxtls_u8_strlen(string) / 2` bytes.

**Returns:** Same conventions as noxtls_hex_string_to_bytes; -1 if `string` or `output` is NULL.

### `noxtls_print_data`

```c
void noxtls_print_data(const uint8_t * data, size_t len);
```

Print a byte buffer as uppercase hex via the library debug printf (for diagnostics).

**Parameters:**

- `data` (in): Bytes to print; if NULL or `len` is zero, no output.
- `len` (in): Number of bytes to print.


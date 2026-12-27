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

Minimal POSIX-style getopt for Windows builds of the command-line tools.

Declared only when _WIN32 is defined. On other platforms getopt_compat.h maps noxtls_getopt to the C library getopt. State is kept in the globals optarg, optind, opterr and optopt, so the function is not reentrant.

**Parameters:**

- `argc` (in): Argument count as passed to main.
- `argv` (in): Argument vector as passed to main. Not modified.
- `optstring` (in): NUL-terminated option letters. A letter followed by a colon takes an argument.

**Returns:** The next option letter, the character ? for an unknown option or a missing argument, or -1 when there are no more options.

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

### `noxtls_ct_memcmp`

```c
int noxtls_ct_memcmp(const void *a, const void *b, size_t len);
```

Compare two buffers in constant time.

Every byte is read and the differences are accumulated, so the run time depends on len only and not on where the buffers differ. The result carries no ordering: do not use it to sort.

**Parameters:**

- `a` (in): First buffer, len readable bytes. NULL makes the call return non-zero.
- `b` (in): Second buffer, len readable bytes. NULL makes the call return non-zero.
- `len` (in): Number of bytes to compare. Zero compares equal.

**Returns:** 0 when the buffers are equal over len bytes. Non-zero when they differ or when a or b is NULL.

### `noxtls_ct_equal`

```c
int noxtls_ct_equal(const void *a, const void *b, size_t len);
```

Test two buffers for equality in constant time.

**Parameters:**

- `a` (in): First buffer, len readable bytes.
- `b` (in): Second buffer, len readable bytes.
- `len` (in): Number of bytes to compare.

**Returns:** 1 when the buffers are equal over len bytes. 0 when they differ or when a or b is NULL.

### `noxtls_secret_memcmp`

```c
int noxtls_secret_memcmp(const void *a, const void *b, size_t len);
```

Compare two secret values (MACs, AEAD tags, Finished data, PSK binders).

Always constant time: this function calls noxtls_ct_memcmp() in every build, whatever side-channel profile is selected.

**Parameters:**

- `a` (in): First buffer, len readable bytes.
- `b` (in): Second buffer, len readable bytes.
- `len` (in): Number of bytes to compare.

**Returns:** 0 when the buffers are equal over len bytes. Non-zero when they differ or when a or b is NULL.

### `noxtls_secure_zero`

```c
void noxtls_secure_zero(void *ptr, size_t len);
```

Overwrite a buffer with zeros in a way the compiler cannot remove.

Use it to erase keys and other secrets before a buffer goes out of scope or is freed. The bytes are written through a volatile pointer.

**Parameters:**

- `ptr` (out): Buffer to clear, len writable bytes. NULL is a no-op.
- `len` (in): Number of bytes to clear. Zero is a no-op.

### `noxtls_copy_u8`

```c
void noxtls_copy_u8(uint8_t *dst, size_t dst_cap, const uint8_t *src, size_t n);
```

Copy bytes between two buffers that do not overlap, bounded by the destination capacity.

Copies the smaller of n and dst_cap bytes. A destination that is too small is truncated without an error, so check lengths first when truncation is not acceptable. This is the string.h-free replacement for memcpy (MISRA C:2025 Rule 21.18). For overlapping buffers use noxtls_move_u8().

**Parameters:**

- `dst` (out): Destination, dst_cap writable bytes. NULL is a no-op.
- `dst_cap` (in): Capacity of dst in bytes. Zero is a no-op.
- `src` (in): Source, at least the copied number of readable bytes. NULL is a no-op.
- `n` (in): Number of bytes requested.

### `noxtls_fill_u8`

```c
void noxtls_fill_u8(uint8_t *dst, size_t dst_cap, uint8_t fill_byte, size_t n);
```

Fill a buffer with one byte value, bounded by the destination capacity.

Writes fill_byte to the smaller of n and dst_cap bytes. This is the string.h-free replacement for memset. To erase secrets use noxtls_secure_zero(), which the compiler cannot remove.

**Parameters:**

- `dst` (out): Destination, dst_cap writable bytes. NULL is a no-op.
- `dst_cap` (in): Capacity of dst in bytes. Zero is a no-op.
- `fill_byte` (in): Value written to each byte.
- `n` (in): Number of bytes requested.

### `noxtls_move_u8`

```c
void noxtls_move_u8(uint8_t *dst, size_t dst_cap, const uint8_t *src, size_t n);
```

Move bytes between buffers that may overlap, bounded by the destination capacity.

Moves the smaller of n and dst_cap bytes with memmove semantics: the copy direction is chosen so an overlapping source is read before it is overwritten.

**Parameters:**

- `dst` (out): Destination, dst_cap writable bytes. NULL is a no-op.
- `dst_cap` (in): Capacity of dst in bytes. Zero is a no-op.
- `src` (in): Source, at least the moved number of readable bytes. NULL is a no-op.
- `n` (in): Number of bytes requested.

### `noxtls_u8_strlen`

```c
size_t noxtls_u8_strlen(const uint8_t *s);
```

Length of a NUL-terminated uint8_t string.

**Parameters:**

- `s` (in): NUL-terminated text. NULL is treated as an empty string.

**Returns:** Number of bytes before the terminating NUL. 0 when s is NULL.

### `noxtls_u8_strcmp`

```c
int noxtls_u8_strcmp(const uint8_t *a, const uint8_t *b);
```

Compare two NUL-terminated uint8_t strings (strcmp semantics, not constant time).

**Parameters:**

- `a` (in): First NUL-terminated string, or NULL.
- `b` (in): Second NUL-terminated string, or NULL.

**Returns:** 0 when the strings are equal or a and b are the same pointer. A negative value when a sorts first or a is NULL. A positive value when b sorts first or b is NULL. Bytes compare as unsigned values.

### `noxtls_u8_strncmp`

```c
int noxtls_u8_strncmp(const uint8_t *a, const uint8_t *b, size_t n);
```

Compare at most n bytes of two NUL-terminated uint8_t strings (strncmp semantics, not constant time).

**Parameters:**

- `a` (in): First NUL-terminated string, or NULL.
- `b` (in): Second NUL-terminated string, or NULL.
- `n` (in): Largest number of bytes to compare. Zero returns 0.

**Returns:** 0 when the first n bytes are equal, the strings are equal, or a and b are the same pointer. A negative value when a sorts first or a is NULL. A positive value when b sorts first or b is NULL.

### `noxtls_time_unix_seconds`

```c
noxtls_unix_time_t noxtls_time_unix_seconds(void);
```

Current calendar time in Unix seconds.

Wraps the C library time() when NOXTLS_HAVE_TIME is 1. The library uses it for certificate validity checks. Builds with NOXTLS_HAVE_TIME set to 0 have no clock and always get the failure value.

**Returns:** Seconds since 1970-01-01 UTC, or (noxtls_unix_time_t)-1 when the clock fails or the build has no time support.

### `noxtls_time_mono_us`

```c
uint64_t noxtls_time_mono_us(void);
```

Best-effort microsecond tick for profiling.

Source by platform: esp_timer_get_time() on ESP-IDF, the kernel uptime on Zephyr, the C library clock() elsewhere when NOXTLS_HAVE_TIME is 1 (processor time, not wall time). Do not use it for protocol timeouts.

**Returns:** Microseconds from an arbitrary starting point, or 0 when no source is available.

### `noxtls_debug_printf`

```c
int noxtls_debug_printf(const uint8_t *format, ...);
```

Print formatted debug output (printf semantics).

A real function only when the library is built with the CMake option NOXTLS_DEBUG_PRINTF_STDIO=ON (or the port defines NOXTLS_DEBUG_PRINTF_IMPLEMENTATION and supplies its own). In the default build it is a macro that evaluates to 0 and does not evaluate its arguments, so the library uses neither stdio nor stdarg. With the stdio backend, output goes to stdout and to the log file set with noxtls_debug_set_log_file(). Nothing is printed at debug level 0 (the default) or when the library is compiled with NDEBUG.

**Parameters:**

- `format` (in): NUL-terminated printf format string. Not retained. NULL prints nothing.
- `...` (in): Arguments matching the conversions in format.

**Returns:** Number of characters written to stdout, 0 when the call was suppressed, or a negative value when the C library reports an output error.

### `noxtls_debug_set_level`

```c
void noxtls_debug_set_level(unsigned char level);
```

Set runtime debug verbosity level for noxtls_debug_printf. Levels: 0 = disabled 1 = standard debug: drops [TLS13_DEBUG] lines (including their per-byte continuation calls) and every bare hex-byte dump ("%02X" style formats) 2 = full debug output, including public handshake message dumps. The library does not print secrets or traffic keys at any level; use the SSLKEYLOGFILE support for decrypting captures The level is process-wide and starts at 0. Changing it is not synchronized with printing from other threads.

**Parameters:**

- `level` (in): Debug level: 0, 1 or 2. Values above 2 behave as 2.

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

Configure optional debug log output file. When configured, debug output is still printed to stdout and also appended to the specified file. Pass NULL or an empty string to disable file logging. Has an effect only with the stdio backend (NOXTLS_DEBUG_PRINTF_STDIO=ON) and without NDEBUG. A previously configured file is closed first.

**Parameters:**

- `path` (in): NUL-terminated log file path, opened in append mode. The string is not retained. NULL or an empty string disables file logging.

**Returns:** 0 on success or when file logging was disabled. -1 when the file cannot be opened.

### `noxtls_debug_vprintf`

```c
int noxtls_debug_vprintf(const uint8_t *format, va_list args);
```

Print formatted debug output from a va_list (vprintf semantics).

Declared only when the library is built with NOXTLS_DEBUG_PRINTF_STDIO=ON. Use it to build your own variadic logging wrapper. The same level filtering as noxtls_debug_printf() applies.

**Parameters:**

- `format` (in): NUL-terminated printf format string. Not retained. NULL prints nothing.
- `args` (in): Argument list started by the caller with va_start. The caller calls va_end.

**Returns:** Number of characters written to stdout, 0 when the call was suppressed, or a negative value when the C library reports an output error.

### `noxtls_mem_get_last_error`

```c
noxtls_return_t noxtls_mem_get_last_error(noxtls_mem_error_info_t *info);
```

Copy the most recent allocation failure diagnostic.

The record is module-wide, not per thread, and a later successful allocation does not clear it. Call noxtls_mem_clear_last_error() before an operation when only failures from that operation matter. The string pointers in the record refer to static storage and must not be freed.

**Parameters:**

- `info` (out): Caller-allocated structure that receives the record. Zeroed when no failure is recorded.

**Returns:** NOXTLS_RETURN_SUCCESS when a failure is available, NOXTLS_RETURN_NOT_INITIALIZED when none has been recorded, or NOXTLS_RETURN_NULL when info is NULL.

### `noxtls_mem_clear_last_error`

```c
void noxtls_mem_clear_last_error(void);
```

Clear the module-wide saved allocation failure diagnostic.

### `noxtls_mem_test_fail_after`

```c
void noxtls_mem_test_fail_after(size_t allocations_before_failure);
```

Make every non-zero allocation fail after a number of allocation attempts.

Test builds only (NOXTLS_TEST_ALLOCATOR_FAULT_INJECTION). Failures are recorded with reason NOXTLS_MEM_FAILURE_INJECTED.

**Parameters:**

- `allocations_before_failure` (in): Number of allocation attempts that still succeed. Zero fails the next one.

### `noxtls_mem_test_fail_reset`

```c
void noxtls_mem_test_fail_reset(void);
```

Disable deterministic allocation failures.

### `noxtls_mem_test_stats_reset`

```c
void noxtls_mem_test_stats_reset(void);
```

Reset the allocation counters without changing the configured failure point.

### `noxtls_mem_test_get_stats`

```c
void noxtls_mem_test_get_stats(noxtls_mem_test_stats_t *stats);
```

Copy the allocation counters collected since the last statistics reset.

**Parameters:**

- `stats` (out): Caller-allocated structure that receives the counters.

### `noxtls_malloc_at`

```c
void *noxtls_malloc_at(size_t size, const char *file, uint32_t line, const char *function);
```

noxtls_malloc() with the caller's source location for failure diagnostics.

Normally reached through the NOXTLS_MALLOC macro, which fills in the location. The strings are stored by pointer in the last-error record, so they must have static storage duration.

**Parameters:**

- `size` (in): Number of bytes to allocate. Zero returns NULL.
- `file` (in): Source file name with static storage duration, or NULL.
- `line` (in): Source line number, or 0.
- `function` (in): Function name with static storage duration, or NULL.

**Returns:** Pointer to the block, or NULL on failure. Release it with noxtls_free().

### `noxtls_malloc`

```c
void *noxtls_malloc(size_t size);
```

Allocate a block of memory from the configured NoxTLS allocator.

The backend is chosen at build time: the C library heap (default), the static buffer pool (NOXTLS_USE_STATIC_BUFFERS) or static memory regions (NOXTLS_CONFIG_STATIC_MEMORY). The contents of the block are not initialized. A failure is recorded and can be read with noxtls_mem_get_last_error().

**Parameters:**

- `size` (in): Number of bytes to allocate. Zero returns NULL.

**Returns:** Pointer to the block, aligned for any object type on the host heap and to 8 bytes in the static backends. NULL when size is zero or no memory is available. Release it with noxtls_free().

### `noxtls_calloc_at`

```c
void *noxtls_calloc_at(size_t nmemb, size_t size, const char *file, uint32_t line, const char *function);
```

noxtls_calloc() with the caller's source location for failure diagnostics.

Normally reached through the NOXTLS_CALLOC macro.

**Parameters:**

- `nmemb` (in): Number of elements.
- `size` (in): Size of each element in bytes.
- `file` (in): Source file name with static storage duration, or NULL.
- `line` (in): Source line number, or 0.
- `function` (in): Function name with static storage duration, or NULL.

**Returns:** Pointer to zeroed memory, or NULL on overflow or allocation failure.

### `noxtls_calloc`

```c
void *noxtls_calloc(size_t nmemb, size_t size);
```

Allocate a zero-filled array.

**Parameters:**

- `nmemb` (in): Number of elements.
- `size` (in): Size of each element in bytes.

**Returns:** Pointer to nmemb times size zeroed bytes. NULL when the product overflows size_t (recorded as NOXTLS_MEM_FAILURE_SIZE_OVERFLOW), when the static backends are asked for zero bytes, or when no memory is available. Release it with noxtls_free().

### `noxtls_free`

```c
void noxtls_free(void *ptr);
```

Release a block obtained from noxtls_malloc(), noxtls_calloc() or noxtls_realloc().

The static backends clear the whole block before it is reused. The host backend clears it first when the C library can report the block size (macOS, Linux, Android, Windows). With static memory, a pointer into a fixed region or a released region is ignored.

**Parameters:**

- `ptr` (in): Block to release. NULL is a no-op. The pointer must not be used afterwards.

### `noxtls_realloc_at`

```c
void *noxtls_realloc_at(void *ptr, size_t size, const char *file, uint32_t line, const char *function);
```

noxtls_realloc() with the caller's source location for failure diagnostics.

Normally reached through the NOXTLS_REALLOC macro.

**Parameters:**

- `ptr` (in): Block to resize, or NULL to allocate a new block.
- `size` (in): New size in bytes. Zero frees ptr and returns NULL.
- `file` (in): Source file name with static storage duration, or NULL.
- `line` (in): Source line number, or 0.
- `function` (in): Function name with static storage duration, or NULL.

**Returns:** Pointer to the resized block, or NULL on failure with ptr unchanged.

### `noxtls_realloc`

```c
void *noxtls_realloc(void *ptr, size_t size);
```

Change the size of a block, moving it when needed.

The contents are preserved up to the smaller of the old and new sizes. When the block moves, the old block is cleared before it is released (static backends always, host backend when the C library reports the block size). A block that shrinks in place has its discarded tail cleared in the static backends.

**Parameters:**

- `ptr` (in): Block to resize, or NULL to allocate a new block.
- `size` (in): New size in bytes. Zero frees ptr and returns NULL.

**Returns:** Pointer to the resized block, which may differ from ptr. NULL on failure, in which case ptr is still valid and unchanged.

### `noxtls_mem_region_init`

```c
noxtls_return_t noxtls_mem_region_init(noxtls_mem_region_t *region, uint8_t *base, size_t capacity, uint8_t kind, const char *name);
```

Prepare a static memory region over a caller buffer and register it.

Static memory builds only. The buffer is wiped. Connection regions are normally created for you by the connection memory API; call this directly only for custom regions.

**Parameters:**

- `region` (out): Caller-allocated region descriptor. The library keeps the pointer until noxtls_mem_region_deinit() or noxtls_mem_region_unregister().
- `base` (in): Region storage, capacity bytes, aligned to NOXTLS_MEM_REGION_ALIGN (8). Caller-owned and kept by the library while the region is registered.
- `capacity` (in): Size of base in bytes. Must be non-zero. An arena is limited to UINT32_MAX bytes.
- `kind` (in): NOXTLS_MEM_REGION_ARENA or NOXTLS_MEM_REGION_FIXED.
- `name` (in): Diagnostic name with static storage duration, reported in allocation failures. May be NULL.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when region or base is NULL. NOXTLS_RETURN_INVALID_PARAM for a misaligned base, zero capacity, unknown kind or oversized arena. NOXTLS_RETURN_NOT_ENOUGH_MEMORY when NOXTLS_STATIC_MAX_REGIONS regions are already registered.

### `noxtls_mem_region_release`

```c
void noxtls_mem_region_release(noxtls_mem_region_t *region);
```

Wipe a region and mark it released, keeping it registered.

The whole storage is cleared with noxtls_secure_zero(). Afterwards noxtls_free() on a pointer into the region does nothing and an arena no longer allocates.

**Parameters:**

- `region` (in, out): Region to release. NULL is a no-op.

### `noxtls_mem_region_deinit`

```c
void noxtls_mem_region_deinit(noxtls_mem_region_t *region);
```

Wipe a region and remove it from the registry.

The storage and the descriptor are both cleared. The caller may reuse the storage afterwards.

**Parameters:**

- `region` (in, out): Region to remove. NULL is a no-op.

### `noxtls_mem_region_unregister`

```c
void noxtls_mem_region_unregister(noxtls_mem_region_t *region);
```

Remove a region from the registry without touching storage that was already released.

For a released region only the descriptor is cleared: the storage was wiped by noxtls_mem_region_release() and another region may be using it now (a handshake part shared by several connections). A region that was not released is wiped as noxtls_mem_region_deinit() does.

**Parameters:**

- `region` (in, out): Region to remove. NULL is a no-op.

### `noxtls_mem_region_overlaps_live`

```c
int noxtls_mem_region_overlaps_live(const void *base, size_t len);
```

Test whether a byte range overlaps a registered region that is still live.

**Parameters:**

- `base` (in): First byte of the range. Not dereferenced.
- `len` (in): Length of the range in bytes.

**Returns:** 1 when the range intersects a registered region that is not released. 0 otherwise, and when base is NULL or len is 0.

### `noxtls_mem_region_get_stats`

```c
noxtls_return_t noxtls_mem_region_get_stats(const noxtls_mem_region_t *region, noxtls_mem_region_stats_t *stats);
```

Copy the usage counters of one region.

**Parameters:**

- `region` (in): Region to read.
- `stats` (out): Caller-allocated structure that receives capacity, used and peak bytes, live bytes, live blocks and the allocation count.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when region or stats is NULL.

### `noxtls_mem_region_contains`

```c
int noxtls_mem_region_contains(const noxtls_mem_region_t *region, const void *ptr);
```

Test whether a pointer lies inside a region's storage.

**Parameters:**

- `region` (in): Region to test against.
- `ptr` (in): Pointer to test. Not dereferenced.

**Returns:** 1 when ptr is inside the region. 0 otherwise, and when region or ptr is NULL.

### `noxtls_mem_scope_enter`

```c
noxtls_mem_scope_t *noxtls_mem_scope_enter(noxtls_mem_scope_t *scope);
```

Make an allocation scope active.

While a scope is active, noxtls_malloc() and related calls allocate from its current region. The library enters a connection's scope around each API call on that connection. Pair every call with noxtls_mem_scope_exit(). The active scope is process-wide unless NOXTLS_STATIC_MEMORY_THREAD_LOCAL is defined.

**Parameters:**

- `scope` (in): Scope to activate, kept by pointer until the matching exit. NULL selects the global arena.

**Returns:** The previously active scope, or NULL when the global arena was active.

### `noxtls_mem_scope_exit`

```c
void noxtls_mem_scope_exit(noxtls_mem_scope_t *previous);
```

Restore the scope that was active before noxtls_mem_scope_enter().

**Parameters:**

- `previous` (in): Value returned by the matching noxtls_mem_scope_enter(). NULL selects the global arena.

### `noxtls_mem_global_region`

```c
noxtls_mem_region_t *noxtls_mem_global_region(void);
```

Get the global arena used outside any scope.

**Returns:** Pointer to the library-owned global region descriptor. Never NULL. Use it with noxtls_mem_region_get_stats(). Do not deinitialize it.

### `noxtls_mem_static_live_bytes`

```c
size_t noxtls_mem_static_live_bytes(void);
```

Sum the live payload bytes of every registered arena.

**Returns:** Bytes currently allocated across all arena regions. Use it for leak checks: the value returns to its starting point when everything is freed.

### `noxtls_mem_static_allocation_count`

```c
size_t noxtls_mem_static_allocation_count(void);
```

Count successful arena allocations since start-up, across all regions.

**Returns:** Number of allocations. Compare two readings to prove that a code path allocates nothing.

### `noxtls_mem_init`

```c
noxtls_return_t noxtls_mem_init(uint8_t *buffer, size_t buffer_size);
```

Give the static allocator its pool. A no-op with the host heap backend.

Static buffer pool (NOXTLS_USE_STATIC_BUFFERS): call once before the first allocation. A NULL buffer selects the built-in pool of NOXTLS_STATIC_BUFFER_SIZE bytes, and a buffer_size of 0 means NOXTLS_STATIC_BUFFER_SIZE. If the call is skipped, the first allocation initializes the built-in pool. Static memory (NOXTLS_CONFIG_STATIC_MEMORY): replaces the global arena, which is allowed only while it holds no live block. A NULL buffer selects the built-in arena of NOXTLS_STATIC_GLOBAL_POOL_SIZE bytes. Host heap: nothing is stored and the call succeeds.

**Parameters:**

- `buffer` (in): Caller-owned pool, or NULL for the built-in pool. The library keeps the pointer: the memory must stay valid and must not be used by the caller until noxtls_mem_cleanup(). With static memory it must be 8-byte aligned.
- `buffer_size` (in): Size of buffer in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success. Static buffer pool: NOXTLS_RETURN_FAILED when already initialized, when the size is not larger than one block header, or when buffer is NULL and buffer_size exceeds NOXTLS_STATIC_BUFFER_SIZE. Static memory: NOXTLS_RETURN_FAILED while the global arena has live blocks, NOXTLS_RETURN_INVALID_PARAM for a misaligned or zero-size buffer.

### `noxtls_mem_cleanup`

```c
noxtls_return_t noxtls_mem_cleanup(void);
```

Shut the static allocator down. A no-op with the host heap backend.

Static buffer pool: the whole pool, including blocks still allocated, is cleared to zero and the allocator returns to the uninitialized state, so every pointer obtained from it becomes invalid. Static memory: only checks that the global arena holds no live block and changes nothing.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_FAILED when the static buffer pool was not initialized, or when the static memory global arena still has live blocks.

### `noxtls_mem_get_stats`

```c
noxtls_return_t noxtls_mem_get_stats(size_t *total_allocated, size_t *total_used, size_t *max_used);
```

Read usage counters of the static allocator.

Static buffer pool: counters of the pool. Static memory: capacity, current top and high-water mark of the global arena (connection regions are read with noxtls_mem_region_get_stats()). The host heap backend keeps no counters.

**Parameters:**

- `total_allocated` (out): Receives the total bytes allocated (static memory: the arena capacity). May be NULL.
- `total_used` (out): Receives the bytes currently in use. May be NULL.
- `max_used` (out): Receives the peak bytes in use. May be NULL.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_FAILED when the static buffer pool is not initialized, and always with the host heap backend (the outputs are then set to 0).

### `noxtls_mem_get_bucket_stats`

```c
noxtls_return_t noxtls_mem_get_bucket_stats(noxtls_mem_bucket_stats_t *stats);
```

Read per-bucket counters of the static buffer pool.

Meaningful only with NOXTLS_USE_STATIC_BUFFERS in the bucket or hybrid allocator mode. The other backends have no buckets.

**Parameters:**

- `stats` (out): Caller-allocated structure that receives the allocator mode, the bucket table and the fallback heap usage.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_FAILED when stats is NULL, when the pool is not initialized, and always with the host heap and static memory backends.

### `noxtls_hex_string_to_bytes`

```c
extern int noxtls_hex_string_to_bytes(const uint8_t * string, uint8_t * out_buf, size_t out_length);
```

Parse a NUL-terminated hex string into binary bytes.

The whole string is validated before anything is written, so on any error the output buffer is untouched. Upper and lower case digits are accepted.

**Parameters:**

- `string` (in): NUL-terminated string of hex digit pairs with no separators and no 0x prefix. The length must be even.
- `out_buf` (out): Caller-allocated buffer that receives the decoded bytes.
- `out_length` (in): Capacity of out_buf in bytes. Must be at least half the string length.

**Returns:** Number of bytes written on success. -1 when string or out_buf is NULL, -2 when out_buf is too small, -3 for an odd-length string, -4 when the byte count does not fit in int, -5 when a character is not a hex digit.

### `noxtls_process_string_to_bytes`

```c
extern int noxtls_process_string_to_bytes(const uint8_t *string, uint8_t *output);
```

Parse a hex string into bytes without passing an output capacity.

Calls noxtls_hex_string_to_bytes() with a capacity of half the string length. The function cannot check the real size of output: the caller must guarantee it.

**Parameters:**

- `string` (in): NUL-terminated hex string, same format as for noxtls_hex_string_to_bytes().
- `output` (out): Caller-allocated buffer of at least half the string length in bytes.

**Returns:** Number of bytes written on success, or the negative error values of noxtls_hex_string_to_bytes(). -1 when string or output is NULL.

### `noxtls_print_data`

```c
void noxtls_print_data(const uint8_t * data, size_t len);
```

Print a byte buffer as uppercase hex through noxtls_debug_printf(), followed by a newline.

Each byte is printed with the X conversion and no zero padding, so a byte below 0x10 prints as one digit. Output appears only when debug printing is compiled in and the debug level is 2: level 1 drops bare hex dumps.

**Parameters:**

- `data` (in): Bytes to print. NULL prints nothing.
- `len` (in): Number of bytes to print. Zero prints nothing.


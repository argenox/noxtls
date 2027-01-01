---
sidebar_position: 7
title: Memory Usage
description: "NoxTLS documentation: Memory Usage."
---

# Memory Usage

This guide describes how to configure and use the NoxTLS memory management system: system allocator vs. static buffer pool, bucket pools, configuration, and examples.

## Overview

The NoxTLS library provides a configurable memory management system that can use either:

- **System malloc/free** (default) - Standard system memory allocation
- **Static buffer pool** - Pre-allocated buffer managed by the library

For devices that must not use a heap at all, `NOXTLS_CONFIG_STATIC_MEMORY` sizes
every byte at build time instead: per-connection blocks supplied by the caller,
handshake storage released after the handshake, and fixed certificate pools. See
[Static Memory](./static-memory.md).

When static buffers are enabled, the pool can use one of three allocator strategies:

| Mode | `NOXTLS_STATIC_ALLOCATOR_MODE` | Behavior |
|------|--------------------------------|----------|
| **HYBRID** (default) | `NOXTLS_STATIC_ALLOCATOR_MODE_HYBRID` | Fixed-size **bucket pools** for common allocation sizes; remaining buffer space is a **fallback** first-fit pool for larger or overflow allocations |
| **BUCKETS** | `NOXTLS_STATIC_ALLOCATOR_MODE_BUCKETS` | Bucket pools only; allocations that do not fit any bucket class fail |
| **LEGACY** | `NOXTLS_STATIC_ALLOCATOR_MODE_LEGACY` | Original single first-fit pool over the entire buffer (no buckets) |

Bucket allocation is **O(1)** and avoids fragmentation for the size classes you configure. HYBRID is recommended for embedded TLS workloads where most allocations are small but occasional larger handshake buffers are still needed.

## Configuration

Edit `noxtls_config.h` to enable static buffers and tune the allocator:

```c
#define NOXTLS_USE_STATIC_BUFFERS 1
#define NOXTLS_STATIC_BUFFER_SIZE (64 * 1024)  /* 64KB default */

/* Default: try buckets first, then fallback pool */
#define NOXTLS_STATIC_ALLOCATOR_MODE NOXTLS_STATIC_ALLOCATOR_MODE_HYBRID
```

### Bucket pool settings

Bucket classes are defined at compile time. Each class has a block size and a block count. At `noxtls_mem_init()`, the library lays out fixed blocks for every class from the start of your pool buffer; in HYBRID mode, any bytes left after bucket layout become the fallback pool.

Default configuration (from `noxtls_config.h`):

```c
#define NOXTLS_MEM_BUCKET_COUNT 9U
#define NOXTLS_MEM_BUCKET_SIZES  32U, 64U, 128U, 256U, 512U, 1024U, 2048U, 4096U, 8192U
#define NOXTLS_MEM_BUCKET_COUNTS 16U, 16U, 12U, 10U, 8U, 6U, 4U, 2U, 1U
#define NOXTLS_MEM_BUCKET_ALIGNMENT 8U
```

**Sizing a pool buffer:** ensure `NOXTLS_STATIC_BUFFER_SIZE` (or the buffer you pass to `noxtls_mem_init()`) is large enough for:

1. Every bucket block: `(sizeof(header) + aligned_block_size) × count` for each class
2. In HYBRID or LEGACY mode, additional space for the fallback first-fit allocator (including alignment padding)

If the buffer is too small, `noxtls_mem_init()` returns `NOXTLS_RETURN_FAILED`. Increase `NOXTLS_STATIC_BUFFER_SIZE` or reduce `NOXTLS_MEM_BUCKET_COUNTS` / `NOXTLS_MEM_BUCKET_COUNT` for tighter RAM budgets.

**Choosing a mode:**

- Use **HYBRID** when you want predictable small allocations plus occasional large TLS records or certificate buffers.
- Use **BUCKETS** when you want hard upper bounds on allocation size and can size every class explicitly (no fallback).
- Use **LEGACY** only when you need backward-compatible behavior identical to pre-0.2.56 static pools.

## Usage with Static Buffers

### Option 1: Provide Your Own Buffer

Supply a pre-allocated buffer to the library. All internal allocations then use this buffer instead of system malloc.

```c
#include "noxtls_memory.h"

uint8_t my_buffer[64 * 1024];  /* 64KB static buffer */

int main(void) {
    /* Initialize with your buffer */
    noxtls_return_t rc = noxtls_mem_init(my_buffer, sizeof(my_buffer));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        /* Handle error */
        return -1;
    }
    
    /* Use library functions - all malloc/free calls will use your buffer */
    /* ... your code ... */
    
    /* Cleanup when done */
    noxtls_mem_cleanup();
    
    return 0;
}
```

### Option 2: Let Library Allocate Buffer

Pass `NULL` as the buffer and a size; the library allocates the pool internally (via system malloc). Useful when you want a fixed cap on NoxTLS heap usage without managing the buffer yourself.

```c
#include "noxtls_memory.h"

int main(void) {
    /* Initialize with NULL - library will allocate buffer internally */
    noxtls_return_t rc = noxtls_mem_init(NULL, 128 * 1024);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        /* Handle error */
        return -1;
    }
    
    /* Use library functions */
    /* ... your code ... */
    
    /* Cleanup - will free internally allocated buffer */
    noxtls_mem_cleanup();
    
    return 0;
}
```

## Memory Statistics

You can query memory usage statistics at runtime (static-buffer mode):

```c
#include "noxtls_memory.h"
#include <stdio.h>

size_t total_allocated, total_used, max_used;
if(noxtls_mem_get_stats(&total_allocated, &total_used, &max_used) == NOXTLS_RETURN_SUCCESS) {
    printf("Total allocated: %zu bytes\n", total_allocated);
    printf("Currently used: %zu bytes\n", total_used);
    printf("Peak usage: %zu bytes\n", max_used);
}
```

### Bucket pool statistics

When bucket pools are enabled (BUCKETS or HYBRID), use `noxtls_mem_get_bucket_stats()` to inspect per-class utilization and fallback usage:

```c
#include "noxtls_memory.h"
#include <stdio.h>

noxtls_mem_bucket_stats_t stats;
if(noxtls_mem_get_bucket_stats(&stats) == NOXTLS_RETURN_SUCCESS) {
    size_t i;
    printf("Allocator mode: %u\n", (unsigned)stats.allocator_mode);
    printf("Fallback used: %zu / peak %zu (pool size %zu)\n",
           stats.fallback_used, stats.fallback_max_used, stats.fallback_size);
    for(i = 0; i < stats.bucket_count; ++i) {
        const noxtls_mem_bucket_stat_t *b = &stats.buckets[i];
        printf("Bucket %zu: size=%zu total=%zu used=%zu free=%zu\n",
               i, b->block_size, b->total_blocks, b->used_blocks, b->free_blocks);
    }
}
```

Use these counters during bring-up to tune `NOXTLS_MEM_BUCKET_SIZES` and `NOXTLS_MEM_BUCKET_COUNTS`. If the fallback pool shows sustained high usage in HYBRID mode, add blocks to the matching bucket class or increase the overall buffer size.

## Last Allocation Failure

Use `NOXTLS_MALLOC`, `NOXTLS_CALLOC`, and `NOXTLS_REALLOC` at call sites to
capture source file, function, and line. These macros have distinct names from
the exported allocation functions, as required by the MISRA identifier rules.
The lowercase `noxtls_malloc`, `noxtls_calloc`, and `noxtls_realloc` functions
remain available with their existing ABI and record failures without a source
location. Defining `NOXTLS_DISABLE_MEMORY_LOCATION_TRACKING` makes the uppercase
macros call those functions directly.

After an API returns `NOXTLS_RETURN_NOT_ENOUGH_MEMORY`, query the allocator's
most recent failure:

```c
#include "noxtls_memory.h"
#include <stdio.h>

noxtls_mem_error_info_t error;

if(noxtls_mem_get_last_error(&error) == NOXTLS_RETURN_SUCCESS) {
    printf("allocation failed at %s:%u in %s\n",
           error.source_file != NULL ? error.source_file : "<unknown>",
           (unsigned)error.source_line,
           error.source_function != NULL ? error.source_function : "<unknown>");
    printf("requested=%zu, largest-block=%zu, additional=%zu\n",
           error.requested_bytes,
           error.largest_available_block,
           error.minimum_additional_bytes);
}
```

The record persists across successful allocations so cleanup cannot erase the
evidence. Call `noxtls_mem_clear_last_error()` before an operation when you want
to distinguish a new failure from an older one. The static allocator reports an
exact contiguous-payload shortfall. A system allocator may report
`NOXTLS_MEM_SIZE_UNKNOWN` because the host does not expose remaining heap capacity.
The record is module-wide; concurrent callers must serialize diagnostic access if
they need to associate a failure with a particular thread.

## Embedded Heap Profiles

The unit-test build includes four algorithm profile executables with fixed static
heap pools of 32, 64, 128, and 256 KiB. Run them with the normal all-tests script,
or select only the profiles:

```powershell
.\run_tests_all.ps1 -Filter "embedded_memory"
```

Every enabled hash, block/stream cipher variant, AEAD/MAC, DRBG, finite-field DH,
RSA size, DSA size, modern curve, and supported ECC curve is exercised with a
fresh pool. Output reports context-state bytes, allocator peak/live bytes,
allocation count, cumulative requested bytes, and largest single request. A real
pool exhaustion reports the allocation location and exact contiguous-payload
shortfall from `noxtls_mem_get_last_error()`.

Every configured Weierstrass ECC curve performs scalar multiplication. The curve
profiles also include a full P-256 workflow (two public-key derivations,
bidirectional ECDH, and ECDSA/SHA-256 sign/verify), X25519 and X448 key-agreement
round trips, and Ed25519 and Ed448 public-key/sign/verify round trips. These
operations run without injected failures, so any OOM result is caused by the
selected embedded heap limit.

These profiles use the LEGACY first-fit allocator so the entire stated pool is
available to the algorithm; allocator-policy behavior is covered separately by
the LEGACY, BUCKETS, HYBRID, and system allocator tests. The pool limit covers
NoxTLS heap allocations. `state=` reports explicit context storage separately;
compiler stack-frame usage is not included in the heap cap.

### P-256 flash and low-RAM modes

The P-256 generator table lives in flash and ECDSA verification uses the
low-RAM path by default:

```cmake
-DNOXTLS_ECC_P256_FLASH_PRECOMPUTE=ON      # default
-DNOXTLS_ECC_P256_LOW_RAM_VERIFY=ON        # default (requires the flash table)
-DNOXTLS_ECC_GLOBAL_PRECOMPUTE_CACHE=OFF   # default
```

`NOXTLS_ECC_P256_FLASH_PRECOMPUTE` stores a 2048-byte constant affine generator
comb table in flash. `NOXTLS_ECC_P256_LOW_RAM_VERIFY` computes the generator side
from that table and builds only a small compact table for the runtime public key,
released after each operation. All precompute tables store affine X||Y entries
(64 bytes per P-256 point) with constant-time selection.

Measured heap peaks (host, default configuration): P-256 ECDSA verify 2,056 bytes
(was 20,056), an ECDHE key kept alive while two certificates are verified 2,792
bytes (was 30,184), and 32 bytes held per P-256 key (was 6,864). Host timing for
sign, verify and ECDH is equal or faster than the previous cache-based defaults.
`NOXTLS_ECC_GLOBAL_PRECOMPUTE_CACHE=1` keeps a per-curve cache for workloads that
sign repeatedly with one long-lived key.

### P-384 dedicated arithmetic and generator table

secp384r1 uses dedicated 32-bit limb arithmetic and no heap for scalar
multiplication. The settings live in `noxtls_config.h` (or the generated
Kconfig options of the Zephyr and ESP-IDF ports):

```c
#define NOXTLS_ECC_P384_FAST 1              /* default */
#define NOXTLS_ECC_P384_FLASH_PRECOMPUTE 1  /* default */
#define NOXTLS_ECC_P384_COMB_WIDTH 6        /* default; 4 = smaller table */
#define NOXTLS_ECC_P384_ASM 1               /* default */
```

- `NOXTLS_ECC_P384_FAST` keeps field elements as 12 limbs for a whole scalar
  multiplication. Secret scalars (key generation, ECDH, ECDSA nonces) use
  constant-time windows with constant-time table selection; ECDSA verification
  uses an interleaved wNAF double multiplication, which is variable time and
  only ever sees public values. On 32-bit Arm with GCC or Clang the limb
  products use `UMAAL` (cores with the DSP extension) and the carry chains are
  written in assembly (`NOXTLS_ECC_P384_ASM`); every other target runs the
  portable C code.
- `NOXTLS_ECC_P384_FLASH_PRECOMPUTE` stores an affine comb table of the generator
  in read-only data: 6048 bytes for comb width 6, 1440 bytes for width 4. It
  serves key generation, ECDSA signing and the generator side of verification.
- Each operation keeps one workspace of about 4 KiB on the stack and wipes it once
  on return. Measured on a Cortex-M33 (`-Os`, `NOXTLS_ECC_RANDOMIZE_COORDINATES=1`),
  deepest stack / peak heap in bytes: key generation 4548 / 0, ECDH 4644 / 0, ECDSA
  sign 5212 / 1074, ECDSA verify 5548 / 832 (the generic code without randomization
  needed 5324 / 3072, 5388 / 3072, 5740 / 3714 and 5988 / 3472).
- With `NOXTLS_ECC_RANDOMIZE_COORDINATES` the secret-scalar paths start from a
  randomized Jacobian representation (one field element from the PKC DRBG per
  multiplication); a generator table point that enters an empty accumulator is scaled
  by the same element. Verification is not randomized.

The constant-time property assumes a 32x32->64 multiplier whose timing does not
depend on its operands. That holds on Cortex-M4, M7, M33 and later cores; the
Cortex-M3 multiplier terminates early and is not constant time for any big-number
code. On Armv8.4-A and later application processors (including Apple silicon)
set `PSTATE.DIT` in the calling thread.

## Measured 0.5.50 Flash & RAM Footprints

Isolated single-library measurements across all five live embedded platforms (see [Benchmarks](./benchmarks/index.mdx) for methodology, full anonymized reference library legend, and per-platform performance tables).

### 1. Nordic nRF52840 DK (64 MHz Cortex-M4F, `arm-none-eabi-gcc` 14.2.1, `-O2`)

| Library | `.text` (B) | `.data` (B) | `.bss` (B) | Flash (`text+data`) | Static RAM (`data+bss`) | Algorithm & HW Scope |
|---|---:|---:|---:|---:|---:|---|
| **`NoxTLS-SW`** | 194,028 | 464 | 23,308 | 194,492 B (**189.9 KB**) | 23,772 B (23.2 KB) | Full classical + **ML-KEM-768 + ML-DSA-65** (100% SW) |
| **`NoxTLS-HW`** | 221,524 | 464 | 23,348 | 221,988 B (**216.8 KB**) | 23,812 B (23.3 KB) | Same full classical + PQC + clean-room CC310 Bulk DMA + PKA RSA CRT & Jacobian P-256/P-384 |
| `Library A (SW)` | 84,140 | 468 | 11,392 | 84,608 B (82.6 KB) | 11,860 B (11.6 KB) | Classical SW only *(no Ed25519, no PQC)* |
| `Vendor HW SDK` | 102,668 | 604 | 8,984 | 103,272 B (100.9 KB) | 9,588 B (9.4 KB) | Binary CC310 HW *(no GCM, no SHA-384/512/SHA-3, no PQC)* |
| `Library B (SW ASM)` | 305,812 | 492 | 21,312 | 306,304 B (299.1 KB) | 21,804 B (21.3 KB) | Full classical + **ML-KEM-768 + ML-DSA-65** (SP Cortex-M4 ASM) |

With identical classical + PQC coverage, `NoxTLS-SW` uses **36.5% less Flash** (`109.2 KB` saved) and `NoxTLS-HW` (with complete Bulk DMA + PKA RSA/ECC) uses **27.5% less Flash** (`82.3 KB` saved) than `Library B (SW ASM)`.

### 2. Nordic nRF54L15 DK (128 MHz Cortex-M33F + Zephyr, `arm-zephyr-eabi-gcc` 14.3.0, `-O2`)

All 4 images share identical Zephyr RTOS + console + 96 KB benchmark memory pools:

| Library | `.text` (B) | `.data` (B) | `.bss` (B) | Flash (`text+data`) | Static RAM (`data+bss`) | Algorithm & HW Scope |
|---|---:|---:|---:|---:|---:|---|
| **`NoxTLS-SW`** | 218,280 | 512 | 125,286 | 218,792 B (**213.7 KB**) | 125,798 B (**122.8 KB**) | Full classical + **ML-KEM-768 + ML-DSA-65** |
| **`NoxTLS-HW`** | 242,784 | 600 | 129,495 | 243,384 B (**237.7 KB**) | 130,095 B (**127.0 KB**) | Same full classical + PQC + full clean-room CRACEN suite (`BA411`/`413`/`417`/`418`/`414EP`) |
| `Vendor HW SDK` | 94,256 | 744 | 125,168 | 95,000 B (92.8 KB) | 125,912 B (123.0 KB) | Classical suite only via PSA Crypto + CRACEN HW *(no PQC)* |
| `Vendor SW ASM` | 134,464 | 552 | 148,728 | 135,016 B (131.9 KB) | 149,280 B (145.8 KB) | Full classical + **ML-KEM-768 + ML-DSA-65** (Cortex-M33 ASM) |

With full classical + PQC, `NoxTLS-SW` and `NoxTLS-HW` use **18.8–23.0 KB less static RAM** than `Vendor SW ASM`.

### 3. Espressif ESP32-S31 + NoxOS (320 MHz RV32, `riscv32-esp-elf-gcc` 15.2.0, `-O3`)

RAM-loaded full crypto + RTOS images (`HP SRAM` window: 429,056 B):

| Image / Variant | OS & Accel | `.text` (B) | `.data` (B) | `.bss` (B) | Total RAM (`dec`, B) | `.esp.bin` (B) | HP SRAM % |
|---|---|---:|---:|---:|---:|---:|---:|
| `hw_noxtls` (0.5.50) | Bare-metal + S31 HW (forced HW) | 155,736 | 500 | 16,960 | **173,196** | 156,272 | 40.4% |
| **`NoxTLS-SW` + NoxOS** | NoxOS + Threading (SW) | 349,632 | 556 | 57,704 | **407,892** | 350,224 | 95.1% |
| **`NoxTLS-HW` + NoxOS** | NoxOS + Threading + S31 HW smart-dispatch | 360,700 | 556 | 57,736 | **418,992** | 361,296 | 97.7% |
| `Library A (SW)` + NoxOS | NoxOS (SW, no Ed25519) | 137,212 | 560 | 74,664 | 212,436 | 137,856 | 49.5% |
| `Library A (HW ALT)` + NoxOS | NoxOS + S31 HW ALT (no Ed25519) | 126,572 | 560 | 53,656 | 180,788 | 127,184 | 42.1% |
| `Library B (SW)` + NoxOS | NoxOS (SW, SP-C32 + T-table AES) | 349,548 | 556 | 65,928 | 416,032 | 350,192 | 97.0% |

`NoxTLS-SW + NoxOS` uses **8,140 B less total RAM** than `Library B (SW) + NoxOS`, and `NoxTLS-HW + NoxOS` fits inside HP SRAM with 10,064 B heap headroom.

### 4. STM32F439ZI Nucleo-144 (180 MHz Cortex-M4F, `arm-none-eabi-gcc` 14.2.1, `-O2`)

| Library | `.text` (B) | `.data` (B) | `.bss` (B) | Flash (`text+data`) | Static RAM (`data+bss`) | Algorithm & HW Scope |
|---|---:|---:|---:|---:|---:|---|
| **`NoxTLS-SW`** | 199,188 | 464 | 24,092 | 199,652 B (**195.0 KB**) | 24,556 B (24.0 KB) | Full classical + **ML-KEM-768 + ML-DSA-65** (100% SW) |
| **`NoxTLS-HW`** | 213,708 | 464 | 24,136 | 214,172 B (**209.2 KB**) | 24,600 B (24.0 KB) | Same + clean-room pipelined CRYP + HASH HW (`+14.2 KB` Flash, `+44 B` RAM) |
| `Library A (SW)` | 86,588 | 468 | 12,172 | 87,056 B (85.0 KB) | 12,640 B (12.3 KB) | Classical SW only *(no Ed25519, no PQC)* |
| `Library A (HW ALT)` | 82,964 | 468 | 3,436 | 83,432 B (81.5 KB) | 3,904 B (3.8 KB) | Classical + CRYP & HASH HW ALT *(no Ed25519, no PQC)* |
| `Library B (SW ASM)` | 310,628 | 492 | 22,092 | 311,120 B (303.8 KB) | 22,584 B (22.1 KB) | Full classical + **ML-KEM-768 + ML-DSA-65** (SP Cortex-M4 ASM) |

With full classical + PQC + clean-room pipelined CRYP/HASH drivers, `NoxTLS-HW` uses **31.1% less Flash** (`94.7 KB` saved) than `Library B (SW ASM)`.

### 5. STM32U575ZI-Q Nucleo-144 (160 MHz Cortex-M33F, `arm-none-eabi-gcc` 14.2.1, `-O2`)

| Library | `.text` (B) | `.data` (B) | `.bss` (B) | Flash (`text+data`) | Static RAM (`data+bss`) | Algorithm & HW Scope |
|---|---:|---:|---:|---:|---:|---|
| **`NoxTLS-SW`** | 201,252 | 464 | 23,060 | 201,716 B (**197.0 KB**) | 23,524 B (23.0 KB) | Full 33 ops (Classical + Ed25519 + **ML-KEM-768 + ML-DSA-65**) |
| **`NoxTLS-HW`** | 202,380 | 464 | 23,076 | 202,844 B (**198.1 KB**) | 23,540 B (23.0 KB) | Same 33 ops + clean-room STM32U5 HASH HW (`+1,128 B` Flash, `+16 B` RAM) |
| `Library A (SW)` | 85,396 | 468 | 11,140 | 85,864 B (83.9 KB) | 11,608 B (11.3 KB) | Classical only (26 ops; no Ed25519, no PQC) |
| `Library A (HW ALT)` | 83,748 | 468 | 11,148 | 84,216 B (82.2 KB) | 11,616 B (11.3 KB) | Classical only (26 ops) + STM32U5 HASH HW ALT |
| `Library B (SW ASM)` | 307,084 | 492 | 21,060 | 307,576 B (300.4 KB) | 21,552 B (21.0 KB) | Full 33 ops (SP Cortex-M ASM + Ed25519 + **ML-KEM-768 + ML-DSA-65**) |

With identical 33-op Classical + PQC coverage, `NoxTLS-SW` uses **34.4% less Flash** (`105.9 KB` saved) and `NoxTLS-HW` uses **34.1% less Flash** than `Library B (SW ASM)`, while enabling hardware HASH adds only **+1,128 bytes Flash and +16 bytes RAM** (and circular-buffer SHA-256 reduces peak stack by **-192 bytes**).

## RAM tuning reference

The defaults below favour embedded targets. Profile presets
(`NOXTLS_PROFILE_*`) only supply values that are not already defined, so any
setting can be adjusted on top of a profile with `-D`.

| Setting | Default | Effect |
|---|---|---|
| `NOXTLS_FEATURE_TLS_CLIENT` / `NOXTLS_FEATURE_TLS_SERVER` | 1 / 1 | Compile out the unused TLS role, including the server caches. |
| `NOXTLS_TLS12_SESSION_CACHE_SIZE` | 16 | TLS 1.2 server session-ID cache entries (0 compiles it out). Entries expire after `TLS12_SESSION_LIFETIME_SECONDS` (default 86400); when the cache is full the oldest entry is replaced. Without a working clock (`noxtls_time_unix_seconds()` fails) session-ID resumption is refused and every connection takes a full handshake. |
| `NOXTLS_TLS12_TICKET_CACHE_SIZE` / `NOXTLS_TLS12_TICKET_MAX_LEN` | 32 / 256 | TLS 1.2 server ticket cache entries and ticket length. |
| `NOXTLS_TLS13_PSK_TICKET_STORE_MAX` | 64 | TLS 1.3 server ticket store entries (0..64). |
| `NOXTLS_TLS_MAX_RECORD_SIZE` | 16384 | Record payload limit; sizes the single lazily allocated transmit buffer. |
| `NOXTLS_TLS13_SERVER_MAX_EARLY_DATA` | 16384 | 0-RTT data a TLS 1.3 server buffers. |
| `NOXTLS_DTLS_REASSEMBLY_MAX_BYTES` | 2 x `NOXTLS_TLS_MAX_HANDSHAKE_SIZE` | Total DTLS handshake reassembly memory a peer can pin. |
| `NOXTLS_TLS_RETAIN_PEER_CERT` | 0 | Keep the parsed peer certificate after the handshake (the DER is always kept). |
| `NOXTLS_X509_FAIL_INFO` | 1 | Detailed certificate failure strings (556 bytes of static RAM when on). |
| `NOXTLS_X509_CHAIN_INITIAL_CAPACITY` | 1 | Linear growth step for certificate chains (chains allocate lazily). |
| `NOXTLS_ECC_ENABLE_<curve>` | 1 | Per-curve switches; `ECC_MAX_KEY_SIZE` follows the largest enabled curve (P-256 only: 32 bytes, halving every ECC point and table). |
| `NOXTLS_PKC_SHARED_DRBG` | 1 | One CTR-DRBG instance for all public-key modules. For concurrent handshakes enable `NOXTLS_FEATURE_THREADING=1` with `noxtls_threading_set_ops()` (or install a DRBG lock with `noxtls_drbg_set_lock_callbacks()`; see [Porting guide](./porting-guide.md#threading-noxtls_threading_set_ops-and-shared-state)). |
| `NOXTLS_BN_MONT_WINDOW_BITS` | 4 | Window width of the private-key Montgomery exponentiation (1..6). |
| `NOXTLS_AES_CONSTANT_TIME` | 0 | `0` selects the T-table software AES core; set `1` explicitly for the table-free constant-time Boyar-Peralta core (~5 KB less tables). |
| `NOXTLS_AES_ROM_TABLES` | 0 (Thumb-2) / 1 (elsewhere) | `1` places AES T-tables in flash/ROM; `0` builds them in RAM at first use (2 KB with Thumb-2 ASM or compact tables; 5 KB otherwise). Applies when `NOXTLS_AES_CONSTANT_TIME=0`. |
| `NOXTLS_AES_COMPACT_TABLES` | 0 | Keep one 1 KB T-table and derive the others by rotation. Only with `NOXTLS_AES_CONSTANT_TIME=0`. |
| `NOXTLS_GCM_TABLE_BITS` | 4 | `4` selects the 4-bit stack GHASH table (512 B with `NOXTLS_GCM_TABLE_BYTE_STEP=1`, 256 B with `0`); set `0` explicitly for table-free constant-time GHASH. |
| `NOXTLS_MLDSA_SIGN_CACHE` | 0 | ML-DSA signing cache level when `ws == NULL`: `0` = minimum RAM (7–11 KB), `1` = cache matrix `A` (27–76 KB), `2` = cache `A` + NTT secret vectors (40–99 KB). |
| `NOXTLS_AES_CTX_RAW_KEY` | 1 | 0 drops the raw key copy from AES contexts in software-only builds. |
| `NOXTLS_ED25519_READONLY_COMB` | 1 | Ed25519 base tables as constant data in flash (9.6 KB moved out of RAM). |
| `NOXTLS_FEATURE_KEYLOG` | 0 | SSLKEYLOGFILE support (debug builds only). |

`NOXTLS_PROFILE_MINIMAL_TLS_CLIENT` selects TLS 1.2/1.3 client-only with
ECDHE (X25519, P-256), ECDSA P-256 server authentication, AES-GCM and SHA-256,
no stdio and no certificate failure strings. Enable RSA, SHA-384 or more curves
with `-D` when the servers you connect to need them.

Measured on the host (`ut/ram_budget`, default configuration, 16 KB records), a
TLS 1.3 client uses about 33 KB of heap at the handshake peak and about 17 KB
after the handshake, of which about 16.5 KB is the record transmit buffer; with
`NOXTLS_TLS_MAX_RECORD_SIZE=4096` the steady state is about 4.7 KB. The
connection object is 2,816 bytes on Cortex-M4 (1,488 bytes in the minimal
client profile).

## Notes

- When `NOXTLS_USE_STATIC_BUFFERS` is **0** (default), all allocation functions use system malloc/free.
- When `NOXTLS_USE_STATIC_BUFFERS` is **1**, all library malloc/free calls are routed to the static buffer allocator.
- In static-buffer mode, if `noxtls_mem_init()` is not called explicitly, the allocator lazily initializes on first allocation using `noxtls_mem_init(NULL, 0)` and `NOXTLS_STATIC_BUFFER_SIZE`.
- Bucket frees return blocks to their class free list; fallback frees use coalescing first-fit logic (LEGACY and HYBRID fallback only).
- Library code calls the NoxTLS allocator explicitly (`NOXTLS_MALLOC`, `NOXTLS_CALLOC`, `NOXTLS_REALLOC`, `noxtls_free()`). Since 0.3.0, `noxtls_memory_compat.h` no longer `#define`s `malloc`/`free`/`calloc`/`realloc` (MISRA C:2025 Rule 21.2). Raw allocator calls are allowed only in `noxtls_memory.c` and `noxtls_memory_stdlib.c`, which `scripts/check_allocator_policy.py` (CTest `allocator_policy_check`) enforces. See [MISRA C:2025](./misra-c.md#allocator-routing-no-raw-allocator-calls).
- With `NOXTLS_USE_STATIC_BUFFERS=1`, the allocator translation unit does not include `<stdlib.h>`, so static-pool builds never reference `malloc`/`free`.
- Application code can still use standard malloc/free if needed.

### Concurrent crypto scratch storage

HMAC contexts embed their hash state and the precomputed key-pad chaining values, so HMAC never allocates and independent streaming contexts may be interleaved; contexts are wiped on final or free. `NOXTLS_HMAC_SHA256_SHARED_STATE` is deprecated and has no effect.

ECC inversion and the P-256 bignum inversion fast path use private, bounded scratch arrays. With ARM GNU 16.1, Cortex-M4 and `-O2`, the measured function frames were 512 and 232 bytes respectively; callers and callees require additional stack. Check the complete call-chain budget on each embedded target. These changes do not make the shared static allocator or module-wide diagnostics thread-safe; applications using those facilities concurrently must provide synchronization.

For externally serialized builds, the ECC scratch can be shared (default `OFF`):

```sh
-DNOXTLS_ECC_SHARED_SCRATCH=ON
```

The equivalent preprocessor setting is `NOXTLS_ECC_SHARED_SCRATCH=1`; it is also exposed by the generated ESP-IDF and Zephyr configuration.

The ECC option moves the inversion scratch to fixed storage, reducing stack use. All access to the affected ECC and P-256 bignum inversion paths must be externally serialized, including interrupt callers. Shared mode does not support reentrant calls. Keep private mode for concurrent handshakes unless the integration supplies suitable serialization at the crypto-operation boundaries.

### X25519 stack burn

After each software X25519 ladder, `noxtls_x25519_public_key` and `noxtls_x25519_shared_secret` overwrite the stack region the ladder used, because spilled field-multiply locals hold limbs of the shared secret that no named wipe can reach. The burn depth is `NOXTLS_X25519_STACK_BURN_BYTES`: 2048 bytes in optimized builds and 4096 bytes without optimization. It sits at the same depth as the ladder, so peak X25519 stack is about 2.1 KiB optimized (previously about 1.7 KiB on Cortex-M0+ with GCC `-O2`). Define a larger value if a toolchain produces deeper ladder frames.

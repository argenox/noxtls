---
sidebar_position: 5
title: Porting Guide
description: "NoxTLS documentation: Porting Guide."
---

# Porting Guide

Having ported many libraries to a variety of platforms, we know that getting a library working quickly and reliably in your own platform is one of the most important things. 

We designed NoxTLS to be easy to port to a variety of platforms, especially embedded devices.

This guide will help you bring up NoxTLS to a new platform or integrate it with your build system and runtime environment.

## Overview

NoxTLS is written in C99 and uses a small set of abstractions for memory, I/O, and optional platform hooks. Porting typically involves:

- **Build integration**: CMake or your own build (Makefile, Meson, etc.)
- **Platform APIs**: Replace or configure memory allocator, entropy source, and (for TLS) socket/network layer
- **Configuration**: Enable or disable features via macros or config headers to control the space utilization

## Build integration

### CMake

The library provides a top-level `CMakeLists.txt`. To use NoxTLS as a subdirectory or fetched dependency:

```cmake
add_subdirectory(noxtls)
target_link_libraries(your_app noxtls)
```

Or with FetchContent:

```cmake
include(FetchContent)
FetchContent_Declare(noxtls
  GIT_REPOSITORY https://github.com/your-org/noxtls.git
  GIT_TAG        v1.0.0
)
FetchContent_MakeAvailable(noxtls)
target_link_libraries(your_app noxtls)
```

### Custom builds

- Add all sources under `noxtls-lib/` (and optionally `utility/`) to your build.
- Define the same macros and include paths your CMake build would use (see Configuration Guide).
- Exclude optional modules (e.g. TLS, PKC) by not compiling their sources if not needed.

## Platform abstractions

### Memory

All library allocations go through the NoxTLS allocator (`noxtls_malloc()` / `noxtls_calloc()` / `noxtls_realloc()` / `noxtls_free()`, called through the `NOXTLS_MALLOC`-style macros). By default it forwards to the C library `malloc`/`free`. To use a fixed pool instead, set `NOXTLS_USE_STATIC_BUFFERS=1` and call `noxtls_mem_init()`. See [Memory usage](./memory-usage.md).

Since 0.3.0 the library no longer remaps `malloc`/`free` with `#define` wrappers (MISRA C:2025 Rule 21.2), and `scripts/check_allocator_policy.py` rejects raw allocator calls outside the allocator implementation. Port code that relied on the old remap should call `noxtls_malloc()`/`noxtls_free()` explicitly. See [MISRA C:2025](./misra-c.md).

### Entropy and random

Cryptographic operations that need randomness (key generation, nonces, etc.) depend on a secure random source. The library may call a platform abstraction (e.g. `noxtls_rand_bytes` or similar). Implement this with your OS or hardware RNG (e.g. `/dev/urandom`, CSPRNG, or HWRNG).

### Threading (`noxtls_threading_set_ops`) and shared state

Per-connection objects (TLS/DTLS contexts, hash/cipher contexts, PAKE contexts) require no locking when each context is owned by a single thread or RTOS task at a time. To run concurrent handshakes or crypto operations safely across multiple threads/tasks, NoxTLS provides a library-wide mutex abstraction in `noxtls_threading.h` (`NOXTLS_FEATURE_THREADING=1`).

Install your platform mutex operations once at start-up, before spawning concurrent worker threads:

```c
#include "noxtls_threading.h"

/* Built-in POSIX (NOXTLS_THREADING_PTHREAD=1) or Win32 SRWLOCK (NOXTLS_THREADING_WIN32=1): */
noxtls_threading_set_ops(noxtls_threading_default_ops());
```

For RTOS targets (FreeRTOS, Zephyr, NoxOS, etc.), populate a `noxtls_threading_ops_t` structure with four non-recursive mutex hooks (`mutex_init`, `mutex_free`, `mutex_lock`, `mutex_unlock`) and pass it to `noxtls_threading_set_ops(&my_rtos_ops)`. Recommended single-threaded start-up order:

1. `noxtls_platform_set_allocator()` (optional, `noxtls_memory.h`)
2. `noxtls_threading_set_ops()` (`noxtls_threading.h`)
3. `noxtls_platform_set_time()` (optional, `noxtls_time.h`), entropy setup, and remaining configuration calls

When `NOXTLS_FEATURE_THREADING=1` and ops are installed, the library automatically locks all process-global state:

- TLS 1.2 session, ticket, and client-session caches
- TLS 1.3 server ticket store and shared PKC CTR-DRBG
- Entropy pool and global X.509 trust store (`NOXTLS_THREADING_TRUST_STORE_SLOTS`, default `4`)
- Opt-in ECC precompute caches, lazily built AES/Ed25519 tables, and opaque-key table
- Static-memory / static-pool allocators and static connection pool
- Per-thread diagnostics via `NOXTLS_THREAD_LOCAL` where supported

**Legacy / DRBG-only lock hook:** For minimal builds with `NOXTLS_FEATURE_THREADING=0`, you can still protect only the shared PKC CTR-DRBG and TLS 1.3 server ticket store via `noxtls_drbg_set_lock_callbacks(lock_cb, unlock_cb, user_ctx)` (which takes precedence over `noxtls_threading_set_ops()` for the DRBG lock when both are installed):

```c
#include "drbg/noxtls_drbg.h"

static pthread_mutex_t s_drbg_mutex = PTHREAD_MUTEX_INITIALIZER;
static void drbg_lock(void *user)   { (void)pthread_mutex_lock((pthread_mutex_t *)user); }
static void drbg_unlock(void *user) { (void)pthread_mutex_unlock((pthread_mutex_t *)user); }

noxtls_drbg_set_lock_callbacks(drbg_lock, drbg_unlock, &s_drbg_mutex);
```

- User callbacks (entropy, time, allocator, crypto provider) may be invoked concurrently and must be thread-safe.
- Shared scratch modes (`NOXTLS_ECC_SHARED_SCRATCH`) remain caller-serialized; see [Memory usage](./memory-usage.md).

### TLS / networking

For TLS and DTLS, the library needs:

- A way to send and receive encrypted data (often over sockets).
- Optional callbacks for certificate verification, PSK, or ALPN.

Porting usually means implementing the TLS transport layer (sockets or equivalent) and wiring the library's send/receive and callback interfaces to your stack.

## Testing on the new platform

- Run the project's test suite (e.g. unit tests and any integration tests) on the target.
- If you use a simulator or emulator, run the same tests there before moving to real hardware.

## Zephyr RTOS

NoxTLS ships as a [Zephyr west module](https://docs.zephyrproject.org/latest/develop/modules.html). Add the repository to your manifest at `modules/crypto/noxtls`, enable `CONFIG_NOXTLS=y` in your application, and link with `target_link_libraries(app PRIVATE noxtls)`.

Integration files live under `ports/zephyr/`; the required `zephyr/module.yml` at the NoxTLS repository root points the Zephyr build system at that port. Entropy is wired to Zephyr's CSRNG via `sys_csrand_get()` when `CONFIG_NOXTLS_USE_ZEPHYR_ENTROPY` is enabled.

See **ports/zephyr/README.md** in the NoxTLS repository for the west manifest snippet, sample application, and Twister tests.

## ESP-IDF (v5.5.1 / v6.0.1+)

NoxTLS ships as an ESP-IDF component under `ports/esp-idf/` (component registry: `argenox/noxtls: "^0.5.50"`). Add the directory to `EXTRA_COMPONENT_DIRS` or `idf_component.yml`, enable `CONFIG_NOXTLS=y` in `sdkconfig`, and depend on the component from your app.

Entropy is wired to the ESP hardware RNG via `esp_fill_random()` when `CONFIG_NOXTLS_USE_ESP_ENTROPY` is enabled.

**ESP-IDF v5.5.1 / v6.0.1 hardware acceleration upgrades (0.5.50):**

- **RSA / FFDHE MPI (`noxtls_esp32_bignum_mpi.c`)**: Lifted the 32-byte limit to full `SOC_RSA_MAX_BIT_LEN / 8` (up to **4096-bit RSA** and FFDHE), with clean software fallback for even or oversized moduli and full compatibility with both ESP-IDF v5.x and v6.0.1 (TF-PSA-Crypto).
- **DMA AES modes (`noxtls_esp32_aes_accel.c`)**: Implements `noxtls_aes_mode_accel_port` (`NOXTLS_PORT_AES_MODE_ACCEL`) for DMA-accelerated AES-CBC, AES-CTR, and AES-ECB, plus clean software fallback for AES-192 on SoCs without 192-bit hardware.
- **SHA-384 / SHA-512 (`noxtls_esp32_sha256_accel.c`)**: Implements `noxtls_sha512_blocks_accel_port` (`NOXTLS_PORT_SHA512_ACCEL`) via `esp_sha_dma` / `esp_sha_block` when `SOC_SHA_SUPPORT_SHA512` and `SOC_SHA_SUPPORT_RESUME` are available.
- **NIST P-384 ECC (`noxtls_esp32_ecc_accel.c`)**: Adds P-384 (48-byte) scalar multiply offload alongside P-256 on SoCs with `SOC_ECC_SUPPORT_CURVE_P384`.
- **Hardware ECDSA verify (`noxtls_esp32_ecdsa_accel.c`)**: Accelerates P-192 / P-256 / P-384 ECDSA verification via `ecdsa_hal_verify_signature` (guarded by `ecdsa_ll_is_supported`, with peripheral clock/lock management and buffer wiping).

See **ports/esp-idf/README.md** in the NoxTLS repository for setup, `esp-tls` custom stack integration (ESP-IDF 6.0+), and Kconfig / RAM tuning.

## ESP32-S31 & NoxOS Hardware Port

NoxTLS 0.5.50 includes a native bare-metal / NoxOS hardware accelerator port under `noxtls-lib/vendor/espressif/esp32s31/` (`NOXTLS_CFG_FEATURE_ESP32S31_HW_ACCEL=ON`, public control and telemetry header `noxtls_esp32s31_accel.h`):

- **AES (`noxtls_esp32s31_port_aes.c`)**: Accelerates AES-128/256 ECB, CBC, and CTR via `esp32s31_aes_*` (`NOXTLS_PORT_AES_MODE_ACCEL`), plus **16-block batched HW AES-ECB CTR-DRBG** (`noxtls_drbg.c`, achieving 10.7 MB/s on 320 MHz silicon).
- **SHA-2 (`noxtls_esp32s31_port_hash.c`)**: Accelerates SHA-256, SHA-384, and SHA-512 block compression via `esp32s31_sha_blocks()` (`NOXTLS_PORT_SHA512_ACCEL`).
- **ECC, ECDSA & RSA/MPI PKA (`noxtls_esp32s31_port_ecc.c`)**: Accelerates NIST P-192/P-256/P-384 point multiplication, ECDSA sign/verify (deterministic RFC 6979-style nonce by default, or TRNG nonce with `NOXTLS_ESP32S31_ECDSA_RANDOMIZED=1`), and modular exponentiation (`noxtls_esp32s31_bn_mod_exp()`) for 4..512-byte odd moduli (up to 4096-bit RSA).
- **Automatic registration & concurrency**: `noxtls_esp32s31_bn_register()` registers automatically with `noxtls_bn_platform` via `__attribute__((constructor))` (suppress with `-DNOXTLS_ESP32S31_NO_AUTO_BN_REGISTER` to register manually). All peripheral locks are non-blocking atomics; busy or unsupported shapes fall back cleanly to software. Pair with `noxtls_threading_set_ops()` (e.g., NoxOS mutex adapter) for multi-task safety.
- **Telemetry**: `noxtls_esp32s31_aes_op_count()`, `noxtls_esp32s31_hash_block_count()`, `noxtls_ecc_accel_operation_count()`, `noxtls_esp32s31_rsa_op_count()`, and `noxtls_esp32s31_rsa_fallback_count()`.

## Nordic CC310 / CC312 Clean-Room Bulk DMA & PKA Backend

NoxTLS provides a clean-room register-level CryptoCell driver in `noxtls-lib/pkc/ecc/noxtls_ecc_accel_nordic_cc31x.c` (and bulk DMA AES/SHA-256 drivers) for Nordic nRF52840 (`NOXTLS_NRF52840_CC310_ECC=1`, CC310 2 KiB PKA SRAM) and nRF5340 (`NOXTLS_NRF53_CC312_P256_ACCEL=1`, CC312 4 KiB PKA SRAM), with zero dependency on proprietary vendor binary CryptoCell libraries:

- **Bulk DMA AES & SHA-256**: Accelerates AES-CBC, AES-CTR, AES-GCM (CTR phase), AES-CCM, AES-CMAC, SHA-256, and HMAC-SHA256 via direct CC310 DMA descriptors (up to 18.97 MB/s AES-CTR and 10.76 MB/s SHA-256 on 64 MHz nRF52840 DK), while keeping tiny 16B/64B requests on the faster Thumb-2 SW path.
- **RSA / DH `MOD_EXP`**: `noxtls_cc31x_pka_mod_exp()` and `noxtls_cc31x_bn_register()` accelerate modular exponentiation up to **2048-bit** on CC310 (and RSA-4096 CRT factors) and up to **3072-bit** on CC312.
- **Constant-time P-256 & smart dispatch**: Implements constant-time 4-bit signed Booth windowed P-256 scalar multiplication (`1P..8P` with Montgomery batch inversion). On Cortex-M4/M33 DSP builds where `NOXTLS_ECC_P256_FAST` and `NOXTLS_ECC_P256_ASM` are enabled, the backend automatically delegates P-256 point multiplication to NoxTLS's faster Thumb-2 UMAAL Montgomery software kernel while keeping CC31x Bulk DMA and PKA active for AES/SHA/RSA.

## Next steps

- See the **[Benchmarks](./benchmarks/index.mdx)** section for live hardware numbers across nRF52840 DK, nRF54L15 DK, ESP32-S31 + NoxOS, STM32F439ZI, STM32U575ZI-Q, and Host x86_64.
- See the **[Configuration Guide](./configuration-guide.md)** for build options, feature macros, and optional components.
- See **[Getting Started](./getting-started.md)** for a minimal build and **[Crypto API](/docs/api)** for the public API.

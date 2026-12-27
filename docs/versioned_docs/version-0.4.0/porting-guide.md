---
title: Porting Reference
description: "Reference for bringing NoxTLS up on a new platform: build integration, CMake targets, memory, entropy, time, transport callbacks, locking, and the Zephyr and ESP-IDF ports."
---

# Porting reference

This page is the reference for running NoxTLS on a new target or inside your own build system. For the short ordered list of steps, start with the [porting checklist](./start-here/port-to-platform.md) and come back here for the details of each step.

NoxTLS is written in C99. It has no operating system dependency of its own. A port supplies up to six things:

| What the library needs | What you provide | Required |
|---|---|---|
| A build | CMake, a Zephyr module, an ESP-IDF component, or your own list of sources | Always |
| Heap | C library `malloc`, a static pool, or build-time sized static memory | Always |
| Entropy | An operating system CSPRNG or a callback over your TRNG | Always for TLS, key generation and signing |
| Transport | Two callbacks that send and receive bytes | TLS and DTLS only |
| Wall-clock time | A working `time()` | Certificate validity checks |
| A lock | Two callbacks around a mutex | Only when several threads use the library |

## Build integration

### CMake subdirectory

The top-level `CMakeLists.txt` builds one static library per module. There is no umbrella `noxtls` target in the standalone build. Link the module you use and CMake pulls in the modules it depends on.

| Target | Contents |
|---|---|
| `noxtls_tls` | TLS 1.2, TLS 1.3, DTLS and the unified connection API. Links every library below that it needs, including `noxtls_cert` when certificates are enabled. |
| `noxtls_cert` | X.509 parsing, verification and writing. `noxtls_certificates` holds the DER and PEM helpers it builds on. |
| `noxtls_pkc` | RSA, ECC, ECDSA, ECDH, X25519, X448, EdDSA, DH, DSA and the post-quantum algorithms |
| `noxtls_encryption` | AES and its modes, ChaCha20-Poly1305, ARIA, Camellia, DES, RC4 |
| `noxtls_hash`, `noxtls_sha3` | Message digests |
| `noxtls_mac`, `noxtls_kdf` | HMAC; HKDF and PBKDF2 |
| `noxtls_drbg` | CTR-DRBG and entropy source selection |
| `noxtls_pake` | SPAKE2+ and EC-JPAKE. Built only when one of them is enabled. |
| `noxtls_common`, `noxtls_utility` | Allocator, return codes and constant-time helpers; Base64 and file helpers |

A TLS application links `noxtls_tls` and nothing else:

```cmake
set(BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(BUILD_APPLICATIONS OFF CACHE BOOL "" FORCE)
add_subdirectory(noxtls)

add_executable(your_app main.c)
target_link_libraries(your_app PRIVATE noxtls_tls)
```

`BUILD_TESTS` and `BUILD_APPLICATIONS` both default to `ON`. Turn them off when NoxTLS is a dependency, or your build also compiles the unit tests and the sample programs.

With FetchContent:

```cmake
include(FetchContent)
set(BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(BUILD_APPLICATIONS OFF CACHE BOOL "" FORCE)
FetchContent_Declare(noxtls
  GIT_REPOSITORY https://github.com/argenox/noxtls.git
  GIT_TAG        v0.4.0
)
FetchContent_MakeAvailable(noxtls)

target_link_libraries(your_app PRIVATE noxtls_tls)
```

A target outside the NoxTLS source tree that links a NoxTLS library is compiled with the library's own configuration. The build generates `noxtls_build_config.h` and passes it to consumers, so feature macros that you define only on your own target do not change how the NoxTLS headers are read. Set features with the `NOXTLS_CFG_FEATURE_*` cache variables before `add_subdirectory()`. See the [configuration reference](./configuration-guide.md).

### Installed package

`cmake --install` installs the static libraries, headers, a CMake package and a pkg-config file. An installed NoxTLS is consumed through one imported target:

```cmake
find_package(NoxTLS REQUIRED)
target_link_libraries(your_app PRIVATE NoxTLS::noxtls)
```

or `pkg-config --cflags --libs noxtls`. Installation steps are in [BUILDING.md](https://github.com/argenox/noxtls/blob/master/BUILDING.md).

### Your own build system

1. Compile the sources under `noxtls-lib/` for the modules you need. Leave out the directories of modules you disable (for example `noxtls-lib/tls` in a crypto-only build).
2. Add the repository root, `noxtls-lib/` and the module directories to the include path. The list in the top-level `CMakeLists.txt` (`include_directories(...)`) is the reference.
3. Put your settings in a copy of `noxtls_config.h`, or pass them as `-D` definitions. Use the same definitions for every translation unit, including your application files that include NoxTLS headers.
4. Compile `noxtls-lib/common/noxtls_abi.c`. It defines the link-time fingerprint described under [ABI fingerprint](#abi-fingerprint).

`noxtls_check_config.h` stops the build with `#error` when a feature is enabled without something it depends on.

### ABI fingerprint

TLS contexts are plain structures that your code allocates, so the application and the library must agree on their layout. Every translation unit that includes `noxtls_tls_common.h` references a symbol named `noxtls_abi_<layout>_<knobs>`, and the library defines the one that matches its own build. A mismatch fails at link time:

```
undefined reference to `noxtls_abi_12345678_9c41'
```

The usual cause is a stale object file or an application compiled with different `NOXTLS_*` definitions than the library. Rebuild in a clean build directory with one set of definitions. The full description is in [BUILDING.md](https://github.com/argenox/noxtls/blob/master/BUILDING.md).

## Memory

All library allocations go through the NoxTLS allocator: `noxtls_malloc()`, `noxtls_calloc()`, `noxtls_realloc()` and `noxtls_free()`, declared in `noxtls_memory.h`. You choose where the memory comes from:

| Mode | Setting | Use when |
|---|---|---|
| C library heap | default | The platform has a `malloc` you trust |
| Static pool | `NOXTLS_USE_STATIC_BUFFERS=1`, then `noxtls_mem_init()` | You want a fixed cap on NoxTLS heap use. See [Memory usage](./memory-usage.md). |
| Build-time sized memory | `NOXTLS_CONFIG_STATIC_MEMORY=ON` | No heap at all. See [Static memory](./static-memory.md). |

The library does not remap `malloc` or `free` with macros (MISRA C:2025 Rule 21.2). Port code that needs library-compatible memory calls `noxtls_malloc()` and `noxtls_free()` directly. `scripts/check_allocator_policy.py` rejects raw allocator calls outside the allocator implementation. See [MISRA C:2025](./misra-c.md).

For sizing, see [Footprint tuning](./guides/footprint-tuning.md).

## Entropy

The DRBG behind every key, nonce and signature needs a seed from a real entropy source. On Windows, Linux, macOS and other POSIX hosts the library reads the operating system CSPRNG and you do nothing. On a bare-metal or RTOS target you install a callback:

```c
#include "noxtls_drbg.h"

noxtls_drbg_set_entropy_callback(board_entropy);
noxtls_drbg_set_entropy_source(NOXTLS_ENTROPY_SOURCE_CUSTOM);
```

This is a fragment. `board_entropy` has the type `noxtls_entropy_cb_t`:

```c
typedef noxtls_return_t (*noxtls_entropy_cb_t)(uint8_t *entropy_cb_out, uint32_t entropy_cb_out_len);
```

The callback must fill the whole buffer with full-entropy bytes and return `NOXTLS_RETURN_SUCCESS`, or return another code. If the source fails, the DRBG fails closed and the calling operation returns an error. The library never falls back to predictable bytes.

The complete contract, a full example, the built-in sources and the default wiring on Zephyr and ESP-IDF are in [Entropy and RNG](./guides/entropy.md).

## Time

X.509 validity checks, CRL freshness checks and the TLS 1.2 session cache lifetime read the wall clock through the C library `time()`.

| Setting | Default | Effect |
|---|---|---|
| `NOXTLS_HAVE_TIME` (macro and CMake option) | `1` / `ON` | `1`: the library calls `time(NULL)`. `0`: certificate validity dates (`notBefore`, `notAfter`) are not checked, and functions that need the time return an error. |

If your target has a clock, make sure `time()` returns real UTC seconds before the first handshake (set the RTC, or run SNTP first). A clock stuck at 1970 makes every certificate look not yet valid. If your target has no clock, set `NOXTLS_HAVE_TIME=0` and understand that expired certificates are then accepted. A per-connection policy can supply an explicit verification time instead. See [Certificate verification](./guides/certificate-verification.md).

DTLS retransmission timers use a separate monotonic millisecond callback of type `tls_time_callback_t`, installed with `noxtls_tls_set_time_callback()`.

## Transport

TLS and DTLS never touch a socket. You give each connection a send callback and a receive callback:

```c
typedef int32_t (*tls_send_callback_t)(void *send_user_data, const uint8_t *send_data, uint32_t send_len);
typedef int32_t (*tls_recv_callback_t)(void *recv_user_data, uint8_t *recv_data, uint32_t recv_len);
```

The return value depends on the I/O mode of the connection:

| Mode | The callback returns |
|---|---|
| Blocking (`TLS_IO_MODE_BLOCKING`, the default) | Exactly the requested length, after moving every byte, or a negative value on error. A short count fails the TLS call, so loop inside the callback until all bytes are sent or received. |
| Nonblocking (`TLS_IO_MODE_NON_BLOCKING`) | The number of bytes moved, which can be fewer than requested. `TLS_IO_WOULD_BLOCK` or `0` when it can make no progress. A negative value other than `TLS_IO_WOULD_BLOCK` on error, including a closed connection. |

 Install the pair with `noxtls_tls_connection_set_io_callbacks()` on the unified API, or `noxtls_tls_set_io_callbacks()` on a version-specific context. The same two callbacks work over BSD sockets, lwIP, a UART, or a radio link.

Complete callbacks over POSIX sockets are in [Your first TLS client](./start-here/tls-client.md). Polling without blocking is in [Nonblocking I/O](./guides/nonblocking-io.md). Datagram transports are in [DTLS 1.3](./dtls13.md).

## Threads

NoxTLS creates no threads and contains no mutex. One connection used by one thread at a time needs nothing. If handshakes or public-key operations run on more than one thread or RTOS task, install a lock once at start-up with `noxtls_drbg_set_lock_callbacks()`. The lock, the list of shared state it covers, the state it does not cover, and FreeRTOS and Zephyr examples are in [Threading](./guides/threading.md).

### Cooperative schedulers

On a cooperative RTOS a long software P-256 operation blocks every other task until it returns. The firmware can override `noxtls_ecc_yield()` (declared in `noxtls_ecc.h`) and yield from the worker task at arithmetic boundaries. The portable default does nothing. It is a weak symbol on GCC and Clang, so a strong definition in your port replaces it.

`NOXTLS_ECC_COOPERATIVE_SERVICE_VERSION` is `3`. At this version the hook is called from the point precomputation and comb loops, at field-multiply boundaries, and inside P-256 field inversion. The hook never receives scalar bits or operand buffers. For modular exponentiation, `noxtls_bn_mod_exp_service()` takes the same kind of callback per call.

Rules for an override:

- Yield only in task context with interrupts enabled, and never inside an allocator call or while a hardware accelerator is owned.
- Keep all inputs and temporary storage intact until the operation returns.
- If the tasks you yield to can also use ECC, turn off `NOXTLS_ECC_GLOBAL_PRECOMPUTE_CACHE` and `NOXTLS_ECC_SHARED_SCRATCH`, or serialize those callers.
- Bind the hook to the identity of the worker task, so a nested ECC call from another task does not yield on the wrong task state.

The hook does not split an individual field multiply and does not change hardware accelerator arbitration. Measure the longest gap between yields on your own CPU and profile before you derive a scheduling budget from it. In one board bring-up, a version that yielded only in the point loops still left gaps of 145 ms and dropped two FIFO entries, which is why the hook now also covers field multiplication and inversion.

The regression tests under `tests/regression` check exact P-256 products, an affine inverse, ECDH, nested ECC calls with private storage, per-call modular exponentiation with odd and even moduli, aliasing, `NULL` callbacks and invalid input. They establish arithmetic and callback behaviour. They are not a radio qualification.

## Hardware acceleration

Accelerator backends are optional and off by default. Each replaces software AES, SHA, ECC or entropy on one device family, and each falls back to software when the hardware cannot serve a request.

| Hardware | Option | Page |
|---|---|---|
| x86 AES-NI, Apple Silicon ARMv8 AES | `NOXTLS_CFG_FEATURE_AES_ACCEL_NI`, `NOXTLS_CFG_FEATURE_AES_ACCEL_APPLE` | [Configuration reference](./configuration-guide.md#hardware-acceleration) |
| TI CC13xx | `NOXTLS_CFG_FEATURE_CC13XX_HW_ACCEL` | [CC13xx accelerator](./cc13xx-accelerator.md) |
| Silicon Labs EFR32xG2x | `NOXTLS_CFG_FEATURE_EFR32XG2X_HW_ACCEL` | [EFR32xG2x accelerator](./efr32xg2x-accelerator.md) |
| STM32WB5x | `NOXTLS_CFG_FEATURE_STM32WB_HW_ACCEL` | [STM32WB accelerator](./stm32wb-accelerator.md) |
| Microchip ATECC608B/C | `NOXTLS_CFG_FEATURE_ATECC608` | [ATECC608 secure element](./atecc608-secure-element.md) |
| NoxV | `NOXTLS_CFG_FEATURE_NOXV_HW_ACCEL` | [NoxV CCM acceleration](./noxv-ccm-acceleration.md) |

Vendor backends live under `noxtls-lib/vendor/`. Only one hardware backend can be selected in a build. CMake stops with an error when two are combined.

## Zephyr

NoxTLS is a [Zephyr west module](https://docs.zephyrproject.org/latest/develop/modules.html). This is the supported way to use it on Zephyr.

1. Add the project to your `west.yml` at `modules/crypto/noxtls` and run `west update`.
2. Enable it in `prj.conf`:

   ```ini
   CONFIG_NOXTLS=y
   CONFIG_ENTROPY_GENERATOR=y
   CONFIG_NOXTLS_USE_ZEPHYR_ENTROPY=y
   CONFIG_COMMON_LIBC_MALLOC=y
   ```

3. Link it from your application `CMakeLists.txt`:

   ```cmake
   target_link_libraries(app PRIVATE noxtls)
   ```

The `noxtls` interface target exists only in the Zephyr port. Integration files are in `ports/zephyr/`. The `zephyr/module.yml` file at the repository root points the Zephyr build at that directory.

With `CONFIG_NOXTLS_USE_ZEPHYR_ENTROPY=y` (the default) the port registers an entropy callback over `sys_csrand_get()` during `POST_KERNEL` initialization. Features are selected with `CONFIG_NOXTLS_*` Kconfig symbols, which the port maps to the same `NOXTLS_CFG_*` variables and `NOXTLS_*` macros as the standalone build.

The west manifest snippet, the sample application and the Twister tests are in [ports/zephyr/README.md](https://github.com/argenox/noxtls/blob/master/ports/zephyr/README.md).

## ESP-IDF

NoxTLS is an ESP-IDF component in `ports/esp-idf/`.

1. Add the dependency with `idf.py add-dependency "argenox/noxtls"`, or add `ports/esp-idf` to `EXTRA_COMPONENT_DIRS` in your project `CMakeLists.txt`.
2. Enable `CONFIG_NOXTLS=y` in `sdkconfig` or `menuconfig`.
3. Add `REQUIRES esp-idf` to the `idf_component_register()` call of each component that uses NoxTLS. `esp-idf` is the name of the component folder.

With `CONFIG_NOXTLS_USE_ESP_ENTROPY=y` (the default) the port registers an entropy callback over `esp_fill_random()` before `app_main` runs. Set the system time (SNTP or RTC) before you verify certificates.

Hardware crypto options, target support and RAM tuning are in [ports/esp-idf/README.md](https://github.com/argenox/noxtls/blob/master/ports/esp-idf/README.md). A walkthrough is in the [ESP32 demo](./demos/esp32.md).

## Testing the port

1. Build the unit tests for the host first (`BUILD_TESTS=ON`, the default) and run `ctest --test-dir build --output-on-failure`. This confirms your configuration before the target is involved.
2. On the target, check the entropy source on its own. Call `noxtls_drbg_get_entropy()` twice and confirm that both calls succeed and return different data.
3. Run one handshake against a server you control and watch the return code. [Troubleshooting](./guides/troubleshooting.md) lists the common first-boot failures.
4. Measure heap and stack at the handshake peak before you fix the pool sizes. See [Footprint tuning](./guides/footprint-tuning.md).

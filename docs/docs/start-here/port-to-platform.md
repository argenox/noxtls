---
sidebar_position: 7
title: Port to your platform
description: Checklist for bringing NoxTLS up on Zephyr, ESP-IDF, an RTOS or bare metal. Covers build integration, configuration, memory, entropy, time and transport.
keywords:
  - porting
  - zephyr
  - esp-idf
  - embedded
  - platform
---

# Port to your platform

NoxTLS is C99 with no operating system dependency in the core. A port connects six things: the build, the configuration, memory, entropy, time and the transport. This page is the checklist. The [Porting reference](../porting-guide.md) has the details for each item.

## Checklist

| Step | What to do | Details |
|------|------------|---------|
| 1. Build | Add the library to your build with CMake, the Zephyr module or the ESP-IDF component | Below |
| 2. Configure | Enable only the protocols and algorithms you ship | [Configuration reference](../configuration-guide.md), [Footprint tuning](../guides/footprint-tuning.md) |
| 3. Memory | Choose the system heap, a static buffer pool or build-time sized static memory | [Memory usage](../memory-usage.md), [Static memory](../static-memory.md) |
| 4. Entropy | Install a callback that returns full-entropy random bytes | [Entropy and RNG](../guides/entropy.md) |
| 5. Time | Provide wall-clock time for certificate validity and a millisecond clock for DTLS | Below |
| 6. Transport | Write the send and receive callbacks for your network stack | [Your first TLS client](./tls-client.md), [Your first DTLS endpoint](./dtls-embedded.md) |
| 7. Threads | If several threads use the library, install the locks | [Threading](../guides/threading.md) |
| 8. Test | Run a handshake against a host you control | Below |

## 1. Build integration

### CMake project

```cmake
set(BUILD_APPLICATIONS OFF CACHE BOOL "" FORCE)
set(BUILD_TESTS OFF CACHE BOOL "" FORCE)
add_subdirectory(path/to/noxtls noxtls)

target_link_libraries(your_app PRIVATE noxtls_tls)
```

`noxtls_tls` carries its include directories and the libraries it depends on. A product that uses only cryptography links the narrower targets instead, for example `noxtls_encryption`, `noxtls_hash` or `noxtls_pkc`.

A target that links the NoxTLS targets compiles the NoxTLS headers with the configuration the library was built with. The `NOXTLS_` settings are written to `noxtls_build_config/noxtls_build_config.h` in the build tree, and the NoxTLS targets pass `NOXTLS_BUILD_CONFIG=1` and that directory to every consumer outside the NoxTLS source tree. A source file that includes NoxTLS headers but is compiled without linking these targets does not get the settings. It must use the same definitions itself, or the link fails on the ABI fingerprint symbol `noxtls_abi_*`.

For a library-only build from the command line:

```bash
cmake -S . -B build -D BUILD_APPLICATIONS=OFF -D BUILD_TESTS=OFF
cmake --build build
```

Set `-D NOXTLS_OMIT_UT_SOURCES=ON` for firmware builds to leave out sources that only the unit tests and debug helpers use.

### Zephyr

NoxTLS is a Zephyr module. Add it to the west manifest of your workspace:

```yaml
manifest:
  projects:
    - name: noxtls
      url: https://github.com/argenox/noxtls
      revision: master
      path: modules/crypto/noxtls
```

Run `west update`, then enable the module in `prj.conf`:

```ini
CONFIG_NOXTLS=y
CONFIG_ENTROPY_GENERATOR=y
CONFIG_NOXTLS_USE_ZEPHYR_ENTROPY=y
CONFIG_COMMON_LIBC_MALLOC=y
```

Link it from the application `CMakeLists.txt`:

```cmake
target_link_libraries(app PRIVATE noxtls)
```

With `CONFIG_NOXTLS_USE_ZEPHYR_ENTROPY=y` the module registers the Zephyr entropy driver at start-up. Features and buffer sizes are set with `CONFIG_NOXTLS_` options in `prj.conf` or `menuconfig`. The [Zephyr port README](https://github.com/argenox/noxtls/blob/master/ports/zephyr/README.md) covers the sample, Twister tests and the Kconfig options.

### ESP-IDF

NoxTLS is an ESP-IDF component in the ESP Component Registry:

```bash
idf.py add-dependency "argenox/noxtls"
```

Enable it with `CONFIG_NOXTLS=y` and `CONFIG_NOXTLS_USE_ESP_ENTROPY=y`. See the [ESP32 page](../demos/esp32.md) and the [ESP-IDF port README](https://github.com/argenox/noxtls/blob/master/ports/esp-idf/README.md).

### Other build systems

Compile the sources under `noxtls-lib/` that match your configuration and add the same include directories as the CMake targets. The `CMakeLists.txt` file in each module directory lists the sources and the feature option that selects each one. Define the same `NOXTLS_` macros for the library and for your application.

## 2. Configuration

Each feature is a CMake option named `NOXTLS_CFG_FEATURE_` followed by the feature, and a matching `NOXTLS_FEATURE_` macro in `noxtls_config.h`. Presets set many of them at once:

| Preset | Contents |
|--------|----------|
| `minimal_tls_client` | TLS 1.2 and 1.3 with AES-GCM, SHA-256, ECDSA and ECDH on the NIST curves, and X25519. No RSA, SHA-384, ChaCha20-Poly1305, EdDSA or DTLS. |
| `tls_server_pki` | TLS and DTLS with RSA, ECDSA, Ed25519 and certificate writing. No legacy ciphers, SHA-1, MD5 or SHA-3. |
| `crypto_only` | Algorithms without certificates, TLS or DTLS. |
| `fips_like_profile` | NIST algorithm families only. No ChaCha20-Poly1305, X25519, X448, Ed25519 or DTLS. |
| `cnsa2_tls13` | TLS 1.3 with ML-KEM, ML-DSA, AES-256-GCM and SHA-384. No TLS 1.2. See [CNSA 2.0 readiness](../cnsa2-readiness.md). |

Select one with `-D NOXTLS_PROFILE=name`. Check that a preset contains what your peers need before you adopt it: a client built with `minimal_tls_client` cannot verify a server whose certificate chain uses RSA or SHA-384.

## 3. Memory

| Mode | Setting | Behavior |
|------|---------|----------|
| System heap | default | Allocations go through `noxtls_malloc()` to `malloc()` and `free()` |
| Static buffer pool | `NOXTLS_USE_STATIC_BUFFERS=1` | The library allocator serves requests from one buffer that you pass to `noxtls_mem_init()` |
| Static memory | `NOXTLS_CONFIG_STATIC_MEMORY=ON` | Every byte is sized at build time. Each connection gets a caller-provided block and nothing reaches a heap |

A `tls13_context_t` is a few kilobytes (about 3.3 KB on a 64-bit host). Place contexts in static storage or on a heap, not on a small task stack.

## 4. Entropy

Key generation, handshake randoms and DTLS cookies need unpredictable bytes. On Linux, macOS and Windows the library reads the operating system generator. The Zephyr and ESP-IDF ports install their platform source. Everywhere else, install a callback before the first cryptographic call:

```c
#include "noxtls_drbg.h"

/* Fill out with len bytes from the hardware TRNG. Return another code on failure. */
static noxtls_return_t board_entropy(uint8_t *out, uint32_t len)
{
    return board_trng_read(out, len) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_FAILED;
}

void board_crypto_init(void)
{
    noxtls_drbg_set_entropy_callback(board_entropy);
    noxtls_drbg_set_entropy_source(NOXTLS_ENTROPY_SOURCE_CUSTOM);
}
```

This is a fragment: `board_trng_read()` stands for your driver. The callback must fill exactly `len` bytes and every byte must carry full entropy. Never ship a build that uses `NOXTLS_ENTROPY_SOURCE_DUMMY`. It is predictable and exists for tests.

## 5. Time

- Certificate validity. With `NOXTLS_HAVE_TIME=1` (the default) the library calls `time()`. Set the system clock from an RTC or the network before the first handshake. With `NOXTLS_HAVE_TIME=0` the validity dates are not checked.
- DTLS retransmission. Register a monotonic millisecond clock with `noxtls_tls_set_time_callback()`.

## 6. Transport

NoxTLS does not own sockets. For TLS you provide two functions that move a byte stream. For DTLS each call moves one datagram, and the receive function returns 0 when nothing arrived in time. The tutorials show both with BSD sockets, and the callback bodies are the only part you rewrite for lwIP, Zephyr sockets or a modem driver.

## Hardware acceleration

Acceleration is selected at build time and falls back to the portable C code for operations the hardware does not support.

| Platform | Option or page |
|----------|----------------|
| x86 and x86-64 with AES-NI | `NOXTLS_CFG_FEATURE_AES_ACCEL_NI=ON` |
| Apple Silicon | `NOXTLS_CFG_FEATURE_AES_ACCEL_APPLE=ON` |
| ESP32 family | Enabled by the ESP-IDF component. See [ESP32](../demos/esp32.md) |
| STM32 | `NOXTLS_CFG_FEATURE_STM32_HW_ACCEL=ON`. See [STM32F413ZH](../demos/stm32/stm32f413zh.md) and [STM32WB](../stm32wb-accelerator.md) |
| TI CC13xx | [CC13xx accelerator](../cc13xx-accelerator.md) |
| Silicon Labs EFR32xG2x | [EFR32xG2x accelerator](../efr32xg2x-accelerator.md) |
| Microchip ATECC608 | [ATECC608 secure element](../atecc608-secure-element.md) |

The backends are in `noxtls-lib/vendor/`. The ESP32 backends are in `ports/esp-idf/target/`.

## 8. Test on the target

Bring the port up in this order, so that each step tests one new thing:

1. Run a known-answer test for one hash and one AEAD, for example SHA-256 and AES-GCM. This proves the build and the configuration.
2. Generate random bytes twice across a reset and compare. Identical output means the entropy source is not connected.
3. Run a TLS client against `https_server` on your development machine. Start it with `-if` and the address of the network interface the device can reach, because it listens on `127.0.0.1` by default.
4. For DTLS, run `dtls_psk_min server` on the host and your client on the device, then repeat with packet loss.
5. Measure heap and stack at the handshake peak and compare with [Memory usage](../memory-usage.md).

## Next step

The [Porting reference](../porting-guide.md) describes each hook in detail. For problems during bring-up, see [Troubleshooting](../guides/troubleshooting.md).

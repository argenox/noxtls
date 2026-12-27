---
sidebar_position: 1
title: STM32F413ZH
description: Integrate NoxTLS into STM32F413ZH firmware built with the STM32Cube HAL. Covers the build, configuration, platform hooks and bring-up order.
keywords:
  - stm32
  - stm32f413
  - stm32f4
  - nucleo
  - demo
  - embedded
---

# STM32F413ZH

The STM32F413ZH is a Cortex-M4 microcontroller of the STM32F4 family, available on the NUCLEO-F413ZH board. NoxTLS is linked into your firmware as a library. You provide the HAL initialization, entropy, time and network I/O.

This page applies to STM32F413 parts and, with the noted differences, to other STM32F4 parts. NoxTLS does not ship a CubeMX project. You add the library to a new or existing project.

## What you need

| Item | Notes |
|------|-------|
| Board | NUCLEO-F413ZH or a custom board |
| Toolchain | GNU Arm Embedded (`arm-none-eabi-gcc`) |
| HAL | STM32CubeF4 |
| Programmer | ST-LINK, on board on the Nucleo |
| Network | An lwIP port, a Wi-Fi or cellular module, or another stack that gives you a byte stream or datagrams |

## 1. Create the project

1. Generate a project for STM32F413ZHTx in STM32CubeMX or STM32CubeIDE.
2. Enable the clocks, a UART for logs, the RNG peripheral and the peripheral that carries your network traffic.
3. Reserve RAM for TLS. A TLS 1.3 client with the default 16 KB records needs about 33 KB of heap at the handshake peak. See [Memory usage](../../memory-usage.md) for the figures and for the settings that reduce them.

## 2. Add NoxTLS

If the firmware is built with CMake:

```cmake
set(BUILD_APPLICATIONS OFF CACHE BOOL "" FORCE)
set(BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(NOXTLS_OMIT_UT_SOURCES ON CACHE BOOL "" FORCE)
add_subdirectory(path/to/noxtls noxtls)

target_link_libraries(${CMAKE_PROJECT_NAME} PRIVATE noxtls_tls)
```

`noxtls_tls` brings the include directories and the other NoxTLS libraries.

If the firmware is built by STM32CubeIDE, add the sources under `noxtls-lib/` that match your configuration and the include directories to the project. The `CMakeLists.txt` file in each module directory lists the sources and the option that selects each one. Define the same `NOXTLS_` macros for all files.

## 3. Configure for the flash budget

Start from the default configuration and turn off what the product does not use: TLS 1.2 if all peers support TLS 1.3, DTLS if you use TCP only, RSA if all certificates are ECDSA, and the legacy ciphers and hashes. The [Footprint tuning](../../guides/footprint-tuning.md) guide gives the order, and the [Configuration reference](../../configuration-guide.md) lists every option.

## 4. Hardware acceleration

The STM32 backends are in `noxtls-lib/vendor/st/` and are enabled with `NOXTLS_CFG_FEATURE_STM32_HW_ACCEL=ON`. The header `noxtls_target_detect.h` selects the family from the ST device macro, for example `STM32F413xx`.

The STM32F413 has no CRYP peripheral, so AES runs in software on this part. In the F4 family the CRYP block exists on the STM32F415, F417, F437 and F439, and NoxTLS uses it only there. The STM32F413 does have the RNG peripheral, which you use for entropy.

## 5. Platform hooks

| Hook | On STM32F413 |
|------|--------------|
| Entropy | Read the RNG peripheral in a callback installed with `noxtls_drbg_set_entropy_callback()`. Check the HAL error flags and return a failure code on a clock or seed error. See [Entropy and RNG](../../guides/entropy.md). |
| Time | Set the RTC and provide `time()` for certificate validity checks, or build with `NOXTLS_HAVE_TIME=0` on a device without a time source. |
| Memory | The newlib heap, a static buffer pool or build-time sized static memory. See [Static memory](../../static-memory.md). |
| TLS I/O | Send and receive callbacks on lwIP sockets or on your module driver. |

[Port to your platform](../../start-here/port-to-platform.md) shows each hook with code.

## 6. Bring-up order

1. Cryptography. Run a known-answer test for SHA-256 and AES-GCM on the target.
2. Entropy. Print a few random blocks after several resets and check that they differ.
3. TLS client. Connect to `https_server` on your development machine with the code from [Your first TLS client](../../start-here/tls-client.md) and your socket layer.
4. DTLS, if you use it. Set the MTU and the retransmission timing for your link as described in [Your first DTLS endpoint](../../start-here/dtls-embedded.md).

## Release checklist

- The configuration contains only the features the product ships.
- Stack and heap are sized for the handshake peak, with margin, and measured on the target.
- Trust anchors and the device certificate are stored as DER in flash.
- Clients set `server_name`, so the host name is verified.
- The entropy source is the hardware RNG, not a test source.
- Debug logging is off in release builds.

## Next step

See [ESP32](../esp32.md) for a port with a ready example project, or [STM32WB](../../stm32wb-accelerator.md) for an STM32 family with AES and public key hardware.

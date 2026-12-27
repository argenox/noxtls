---
title: Benchmark
description: "NoxTLS benchmark sample: a portable speed test for hashes, AES, ChaCha20, ECDSA and ECDH that runs on a host or on a microcontroller."
---

# Benchmark

The benchmark sample times a fixed set of primitives and prints nanoseconds per operation and bytes per second. It has no command-line options and no operating system dependency beyond a timer and an output function, so the same source runs on a PC and on a bare-metal target.

Source: [`applications/benchmark`](https://github.com/argenox/noxtls/tree/master/applications/benchmark).

| File | Contents |
| --- | --- |
| `noxtls_benchmark_main.c` | `main()`, the list of cases and the timing loop |
| `noxtls_bench_platform.h` | The three platform functions the benchmark needs |
| `noxtls_bench_platform.c` | Default timer and output implementation |

This sample measures speed. For flash and RAM size, use the size benchmark described in [Footprint tuning](../guides/footprint-tuning.md).

## What it measures

| Case | Work per iteration | Iterations | Needs |
| --- | --- | ---: | --- |
| `MD5` | Hash 1024 bytes | 3000 | `NOXTLS_FEATURE_MD5` |
| `SHA1` | Hash 1024 bytes | 3000 | `NOXTLS_FEATURE_SHA1` |
| `SHA256` | Hash 1024 bytes | 3000 | `NOXTLS_FEATURE_SHA256` |
| `SHA512` | Hash 1024 bytes | 1500 | `NOXTLS_FEATURE_SHA512` |
| `SHA3-256` | Hash 1024 bytes | 1500 | `NOXTLS_FEATURE_SHA3` |
| `AES-128-ECB` | Encrypt 1024 bytes with a 128-bit key | 2000 | `NOXTLS_FEATURE_AES`, `NOXTLS_FEATURE_AES_ECB`, `NOXTLS_FEATURE_AES_128` |
| `ChaCha20` | Encrypt 1024 bytes | 2000 | `NOXTLS_FEATURE_CHACHA20_POLY1305` |
| `ECDSA-P256-SIGN` | One P-256 signature | 100 | `NOXTLS_FEATURE_ECDSA`, `NOXTLS_FEATURE_ECC` |
| `ECDH-P256` | One P-256 key agreement | 100 | `NOXTLS_FEATURE_ECC` |

Each case runs once as a warm-up and is then timed over its iteration count. A case whose feature is not in the build prints `not supported`.

## Build

The top-level CMake does not build this sample. Add the two source files to your own project and link the NoxTLS libraries. This fragment goes in a CMake project that already includes NoxTLS:

```cmake
add_executable(noxtls_benchmark
    ${NOXTLS_ROOT}/applications/benchmark/noxtls_benchmark_main.c
    ${NOXTLS_ROOT}/applications/benchmark/noxtls_bench_platform.c)
target_include_directories(noxtls_benchmark PRIVATE ${NOXTLS_ROOT}/applications/benchmark)
target_link_libraries(noxtls_benchmark PRIVATE
    noxtls_pkc noxtls_drbg noxtls_hash noxtls_encryption noxtls_common)
```

`NOXTLS_ROOT` is your path to the NoxTLS checkout. On an MCU, add the two files to the firmware project next to the library sources and call the benchmark `main()` from your startup code or rename it.

## Output

```text
NoxTLS benchmark demo
primitive            |      ops |      ns/op |        B/s
---------------------+----------+------------+------------
SHA256               | ops=    3000 | ns/op=      5356 | B/s= 191170796
ECDSA-P256-SIGN      | ops=     100 | ns/op=    705368 | B/s=     90732

Done.
```

The numbers above are from one run on a development PC and are only there to show the format. They are not reference figures.

A case that fails prints `ERROR rc=` and the NoxTLS return code.

## Platform functions

`noxtls_bench_platform.h` declares the three functions that tie the benchmark to a platform:

```c
void noxtls_bench_platform_init(void);
uint64_t noxtls_bench_time_now_ns(void);
void noxtls_bench_log(const uint8_t *fmt, ...);
```

The default implementation in `noxtls_bench_platform.c` picks a timer in this order:

1. The Cortex-M DWT cycle counter, when the CMSIS `DWT` and `SystemCoreClock` symbols are available.
2. `QueryPerformanceCounter` on Windows, or `clock_gettime(CLOCK_MONOTONIC)` on POSIX systems.
3. The HAL millisecond tick, when you define `NOXTLS_BENCH_USE_HAL_TICK`. Its 1 ms resolution is too coarse for the short cases.

Output goes through `printf()`. Define `NOXTLS_BENCH_USE_SEGGER_RTT` and add the SEGGER RTT sources to send it to RTT channel 0 instead. For any other timer or output channel, replace `noxtls_bench_platform.c` with your own implementation of the three functions.

## Hardware acceleration

The benchmark measures whatever backend the build selects, so run it once with software crypto and once with your accelerator enabled to compare. See the accelerator pages for [CC13xx](../cc13xx-accelerator.md), [EFR32xG2x](../efr32xg2x-accelerator.md) and [STM32WB](../stm32wb-accelerator.md).

On STM32 targets the configuration header can detect the device and select accelerators automatically. Define `NOXTLS_DISABLE_PLATFORM_AUTOCONFIG=1` to turn detection off. Define `NOXTLS_HW_ACCEL_USER_OVERRIDE=1` to set `NOXTLS_FEATURE_AES_ACCEL_STM32`, `NOXTLS_FEATURE_HASH_ACCEL_STM32` and `NOXTLS_FEATURE_ECC_ACCEL_STM32` yourself.

## Getting useful numbers

- Build with the optimization level you ship with.
- On an MCU, run from the final clock configuration and with interrupts that you can account for.
- Run the benchmark several times and compare. The iteration counts are small, so a single run on a busy PC is noisy.

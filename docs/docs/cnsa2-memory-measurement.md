---
sidebar_position: 16
title: Measure CNSA 2.0 Embedded Resources
description: Repeatable target-specific flash, RAM, heap, stack, and handshake measurement for NoxTLS CNSA 2.0 TLS.
---

# Measure CNSA 2.0 Embedded Resources

This method helps an integrator estimate whether a particular NoxTLS build fits a particular embedded target. It does not provide a universal RAM or flash estimate. ML-KEM-1024, ML-DSA-87, X.509 chains, CRLs, records, compiler ABI, allocator, and RTOS configuration all affect the result. Measure the release build on the target toolchain and, for peak RAM and timing, on the actual hardware.

## Freeze the test configuration

Make one measurement record per target variant. Record:

| Item | Record |
|---|---|
| Product / board / silicon revision | `<fill in>` |
| CPU, clock, RAM/flash map, external memory and cache state | `<fill in>` |
| OS / RTOS / libc / allocator / task priority | `<fill in>` |
| NoxTLS source commit and local patches | `<fill in>` |
| CMake profile, feature options, generated config, runtime CNSA policy | `<fill in>` |
| Compiler, assembler, linker, versions, ABI and target flags | `<fill in>` |
| Optimization, LTO, section-GC, debug/strip settings | `<fill in>` |
| TLS peer product/version and profile/draft revision | `<fill in>` |
| Test certificate chain and CRL sizes/depth | `<fill in>` |
| TLS record size, transport buffer sizes, concurrency | `<fill in>` |
| Test revision, date, firmware hash and raw-log location | `<fill in>` |

Use the same application features, cryptographic acceleration, allocator, certificates, record sizing, and concurrency that the product will ship. Preserve both the build cache and final map file so someone else can repeat the result.

## Measure flash and static RAM

Build with the release compiler and linker flags. Save the linker map and use the toolchain's section report (`size -A`, `objdump -h`, or its vendor equivalent). Separate at least:

- Flash-resident code and read-only data, including NoxTLS and the application.
- RAM-resident `.data`, `.bss`, and no-init sections.
- Alignment, startup copy/zero requirements, and reserved bootloader/OTA partitions.
- Optional accelerator or lookup-table sections and whether they are kept in flash or copied to RAM.
- Debug metadata and symbols, separately from the actual release image.

Report the actual linked product image, not the sum of source-level estimates. Repeat for each compiler/target combination intended for procurement; host section totals do not predict embedded image totals.

## Measure heap and allocator high-water

Run the following representative connection phases, measuring after each phase and recording peak values:

1. Process startup and library initialization.
2. Trust-store / CRL provisioning and certificate parsing.
3. Client or server TLS object creation before a handshake.
4. A complete authenticated TLS 1.3 handshake using ML-KEM-1024 and ML-DSA-87.
5. Steady-state application records at the production record size.
6. Peer close, cleanup, reconnect, and repeated handshakes.
7. Maximum expected simultaneous connections and other concurrent application load.

For NoxTLS static-buffer builds, collect `noxtls_mem_get_stats()` high-water values and `noxtls_mem_get_bucket_stats()` where enabled. For a system allocator or RTOS heap, use allocator/RTOS high-water instrumentation or a link-time wrapper that records allocation size and peak outstanding bytes. Include metadata, alignment, fragmentation, allocator fallback, and application-owned TLS buffers in the reported total. Record allocation failures and bucket exhaustion; a successful run without the maximum chain or concurrency is not a capacity result.

Report separately: total reserved pool/heap, peak live bytes, peak by allocation class if available, internal fragmentation, largest allocation, and safety margin. Do not add independently measured maxima if they occurred at different times; also report the actual simultaneous peak.

## Measure stack high-water

Measure stack for every task or thread that can parse certificates, perform a handshake, or execute the selected ML-KEM/ML-DSA operation. Use the RTOS watermark/high-water API during repeated full handshakes and error paths. Capture compiler stack-usage output (for example GCC `-fstack-usage`) as supporting evidence, then validate the runtime high-water on hardware. Include interrupts and nested callbacks that can run during cryptographic operations. Record configured stack size, measured high-water, remaining margin, compiler build flags, and the worst test case.

Do not substitute desktop stack measurements for a target. Different ABI, optimization, inlining, interrupt use, compiler runtime, FPU support, and RTOS task design can change stack use materially.

## Measure time and transport behavior

On the actual target, measure whole-handshake latency and individual phases where instrumentation is available: key-share generation, server encapsulation/client decapsulation, certificate parsing and validation, ML-DSA signing/verification, and record processing. Record clock, power mode, cache state, temperature if relevant, transport, packet loss, retries, certificate sizes, and any crypto accelerator. Report the distribution across repeated runs and the slowest observed valid run; do not extrapolate timings from a different MCU family or host.

Exercise the real transport path with the actual chain and record limits. Capture ClientHello size, certificate flight size, TCP buffering or DTLS fragmentation/retransmission behavior, and CRL storage/update overhead. Check the customer’s MTU and network equipment; a handshake that fits on a desktop link may fail on a constrained radio or proxy path.

## Results table

Fill this table with measured values and link the raw reports:

| Metric | Test condition | Measured result | Limit / margin | Evidence file |
|---|---|---:|---:|---|
| Linked flash image | `<release target>` | `<fill in>` | `<fill in>` | `<map/size output>` |
| Static RAM | `<release target>` | `<fill in>` | `<fill in>` | `<map output>` |
| Peak heap / pool live bytes | `<full handshake>` | `<fill in>` | `<fill in>` | `<allocator log>` |
| Peak TLS task stack | `<worst path>` | `<fill in>` | `<fill in>` | `<watermark/stack log>` |
| Client handshake latency | `<peer and repetitions>` | `<fill in>` | `<fill in>` | `<timing log>` |
| Server handshake latency | `<peer and repetitions>` | `<fill in>` | `<fill in>` | `<timing log>` |
| ClientHello / certificate flight | `<transport>` | `<fill in>` | `<fill in>` | `<pcap summary>` |
| Maximum concurrent sessions | `<target load>` | `<fill in>` | `<fill in>` | `<stress log>` |

Repeat after compiler, feature, certificate, record-size, allocator, or hardware changes. Keep results for each operating environment separate. The CAVP/CMVP operational environment is a validation boundary; this resource report is engineering evidence and does not extend that boundary.

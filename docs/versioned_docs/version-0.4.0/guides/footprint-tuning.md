---
title: Footprint Tuning
description: "An ordered recipe for reducing NoxTLS flash and RAM: pick a profile, drop protocol versions and algorithms, limit the record size, choose a memory model, and measure the result."
---

# Footprint tuning

This page is a recipe. Work through the steps in order and measure after each one. The reference tables for every setting are in the [configuration reference](../configuration-guide.md) and the [RAM tuning reference](../memory-usage.md#ram-tuning-reference).

Every number on this page was measured by the project and is quoted from a file in the repository. The source is named next to each number. Your figures will differ with compiler, optimization level and CPU, so treat them as a starting point and measure your own build.

## Where the memory goes

For a TLS 1.3 client with the default configuration and 16 KB records, measured on a 64-bit host by `ut/ram_budget`:

| Item | Bytes | Source |
|---|---|---|
| Heap at the handshake peak | about 33,000 | [Memory usage](../memory-usage.md#ram-tuning-reference) |
| Heap after the handshake | about 17,000 | same |
| Of which the record transmit buffer | about 16,500 | same |
| Heap after the handshake with `NOXTLS_TLS_MAX_RECORD_SIZE=4096` | about 4,700 | same |
| Connection object on Cortex-M4 | 2,816 | same |
| Connection object on Cortex-M4, `minimal_tls_client` profile | 1,488 | same |

Two facts follow from the table. The record buffer dominates steady-state RAM, so the record size is the most effective single setting. The handshake peak is about twice the steady state, so the peak, not the idle figure, sizes your heap.

## Step 1: pick a profile

Start from the profile closest to your product, not from `default`.

```bash
cmake -S . -B build -DNOXTLS_PROFILE=minimal_tls_client -DBUILD_TESTS=OFF -DBUILD_APPLICATIONS=OFF
cmake --build build
```

| You are building | Profile |
|---|---|
| A TLS client that talks to servers with ECDSA P-256 certificates | `minimal_tls_client` |
| A TLS server | `tls_server_pki` |
| Crypto primitives with no TLS | `crypto_only` |
| A CNSA 2.0 TLS 1.3 endpoint | `cnsa2_tls13` |

`minimal_tls_client` keeps TLS 1.2 and TLS 1.3, ECDHE with X25519 and P-256, ECDSA P-256, AES-GCM and SHA-256. It compiles out the server role, stdio file helpers and certificate failure strings. If your servers present RSA certificates or sign with SHA-384, the profile cannot connect to them. In that case start from `default` and turn features off one at a time, because a profile overrides the features it lists.

The exact feature set of each profile is in the [configuration reference](../configuration-guide.md#profiles).

## Step 2: drop protocol versions and roles

Each row removes code and, where noted, RAM.

| If you do not need | Set |
|---|---|
| TLS 1.2 | `-DNOXTLS_CFG_FEATURE_TLS12=OFF` |
| TLS 1.3 | `-DNOXTLS_CFG_FEATURE_TLS13=OFF` |
| DTLS | `-DNOXTLS_CFG_FEATURE_DTLS=OFF` |
| The server role | `NOXTLS_FEATURE_TLS_SERVER=0`. This also removes the server session caches and ticket store. |
| The client role | `NOXTLS_FEATURE_TLS_CLIENT=0` |
| Certificates (PSK-only product) | `-DNOXTLS_CFG_FEATURE_CERT=OFF`, or `-DNOXTLS_TLS13_PEER_CERTIFICATES=OFF` to keep X.509 parsing but make TLS 1.3 PSK-only |
| Certificate generation on the device | `-DNOXTLS_CFG_HAVE_CERT_WRITE=OFF` |

A server that keeps TLS 1.2 but does not resume sessions can shrink the caches: `NOXTLS_TLS12_SESSION_CACHE_SIZE` (default 16 entries, 0 compiles it out), `NOXTLS_TLS12_TICKET_CACHE_SIZE` (default 32) and `NOXTLS_TLS13_PSK_TICKET_STORE_MAX` (default 64).

## Step 3: drop algorithms

Keep one algorithm per job and remove the rest. A typical embedded TLS 1.3 client needs one key exchange, one signature algorithm, one AEAD and one hash.

| Group | Options | Notes |
|---|---|---|
| Legacy hashes | `NOXTLS_CFG_FEATURE_MD4`, `_MD5`, `_SHA1`, `_RIPEMD160` | Off unless a peer or file format requires them |
| Other hashes | `NOXTLS_CFG_FEATURE_SHA3`, `_BLAKE2`, `_SHA384`, `_SHA512` | SHA-384 is needed for `TLS_AES_256_GCM_SHA384` and P-384 chains |
| Legacy ciphers | `NOXTLS_CFG_FEATURE_DES`, `_RC4`, `_ARIA`, `_CAMELLIA` | |
| AES modes | `NOXTLS_CFG_FEATURE_AES_XTS`, `_AES_CFB`, `_AES_OFB`, `_AES_ECB`, `_AES_CCM`, `_AES_CMAC` | TLS needs GCM, or CCM for the CCM suites |
| AES key sizes | `NOXTLS_CFG_FEATURE_AES_192`, `_AES_256` | |
| Public key | `NOXTLS_CFG_FEATURE_RSA`, `_DH`, `_DSA`, `_X448`, `_ED25519`, `_ED448` | RSA is the largest. Check what your server certificates use before you remove it. |
| Curves | `NOXTLS_ECC_ENABLE_<curve>` | With P-256 only, `ECC_MAX_KEY_SIZE` is 32 bytes, which halves every ECC point and table ([Memory usage](../memory-usage.md#ram-tuning-reference)) |

Smaller settings with a known cost, each quoted from `noxtls_config.h` or the CMake option text:

| Setting | Saves | Cost |
|---|---|---|
| `NOXTLS_AES_CONSTANT_TIME=1` (default) | About 5 KB of flash: no T-tables are linked | Slower software AES. See [side-channel profiles](../configuration-guide.md#side-channel-profiles). |
| `NOXTLS_GCM_TABLE_BITS=0` (default) | The 256-byte GHASH table built on the stack per GCM call | About 8 times slower GHASH |
| `NOXTLS_X509_FAIL_INFO=0` | 556 bytes of static RAM on Cortex-M4 (12 bytes remain) | `noxtls_cert_verify_failure_get()` returns the code and index but no text |
| `NOXTLS_ED25519_READONLY_SMALL_BASE=ON` | Ed25519 base tables of 4.4 KiB in place of 9.4 KiB of flash | About 3 times slower Ed25519 signing and key generation |
| `NOXTLS_AES_CTX_RAW_KEY=0` | 32 bytes in every AES context | Software-only builds. Accelerator ports are not used for context-based operations. |
| `NOXTLS_HAVE_FILE_IO=0` | The stdio dependency | Certificates and keys must be parsed from memory |

## Step 4: limit the record size

`NOXTLS_TLS_MAX_RECORD_SIZE` (default 16384) sizes the transmit buffer of every connection. Lowering it to 4096 takes the measured steady state of a TLS 1.3 client from about 17 KB to about 4.7 KB.

Three constraints apply:

1. The largest handshake message must fit in one record. This is normally the Certificate message, which carries the whole chain. Add up the DER sizes of the certificates your peer sends before you choose a value.
2. The peer must agree to send small records. A peer that ignores the limit and sends a 16 KB record causes the connection to fail. Request the limit with `noxtls_tls_connection_set_maximum_record_payload()`. TLS 1.3 uses the RFC 8449 `record_size_limit` extension. TLS 1.2 uses the RFC 6066 maximum fragment length and accepts 512, 1024, 2048 or 4096.
3. Set `NOXTLS_TLS_MAX_HANDSHAKE_SIZE` (default 65536) to the same value or to your largest certificate chain. It is a bounds check, not a buffer, so lowering it costs nothing and rejects oversized messages early.

For DTLS, also bound reassembly with `NOXTLS_DTLS_REASSEMBLY_MAX_BYTES` (default 2 x `NOXTLS_TLS_MAX_HANDSHAKE_SIZE`).

## Step 5: choose the memory model

| Model | Choose it when | Page |
|---|---|---|
| C library heap | You have a heap and other code shares it | default |
| Static pool (`NOXTLS_USE_STATIC_BUFFERS=1`) | You want a hard cap on NoxTLS heap use and per-allocation statistics | [Memory usage](../memory-usage.md) |
| Build-time sized memory (`NOXTLS_CONFIG_STATIC_MEMORY=ON`) | No heap is allowed, or you need the handshake memory back after the handshake | [Static memory](../static-memory.md) |

Build-time sized memory splits each connection block into a steady part and a handshake part, and releases the handshake part when the handshake completes. Measured with the footprint tool for a DTLS 1.3 PSK server on a Cortex-M4F with 512-byte records (the node profile in [Static memory](../static-memory.md#profiles)):

| Item | Bytes |
|---|---|
| Connection block at the handshake peak | 24,664 |
| Steady part, kept for the life of the connection | 5,736 |
| Released after the handshake | 18,928 |
| Caller `tls13_context_t` | 2,648 |

For P-256, the defaults already favour RAM. With `NOXTLS_ECC_P256_FLASH_PRECOMPUTE` and `NOXTLS_ECC_P256_LOW_RAM_VERIFY` on, the measured heap peak of one ECDSA P-256 verification on the host is 2,056 bytes, and a P-256 key holds 32 bytes ([Memory usage](../memory-usage.md#p-256-flash-and-low-ram-modes)). Leave `NOXTLS_ECC_GLOBAL_PRECOMPUTE_CACHE` off unless one long-lived key signs repeatedly.

## Step 6: measure

### Measure RAM on the host

The `ram_budget` test runs real TLS 1.3 and TLS 1.2 handshakes with a 16 KB exchange through an accounting allocator and prints one table. It is the quickest way to see the effect of a setting.

```bash
cmake -S . -B build -DBUILD_APPLICATIONS=OFF
cmake --build build
ctest --test-dir build -R ram_budget --output-on-failure
```

The test compares each value with a budget. The budgets in `ut/ram_budget/CMakeLists.txt` are the values measured on the default host configuration (x86-64, default `noxtls_config.h`, 16384-byte records) plus about 10 percent, so they are an upper bound on the measurement, not the measurement itself:

| Metric | Budget (bytes) |
|---|---|
| `sizeof` TLS 1.3 context | 3,309 |
| `sizeof` TLS 1.2 context | 3,028 |
| `sizeof` unified connection | 3,800 |
| Trust store with one anchor | 805 |
| TLS 1.3 client, live heap after init | 12,963 |
| TLS 1.3 client, handshake peak | 35,975 |
| TLS 1.3 client, steady state | 18,719 |
| TLS 1.3 server, handshake peak | 33,806 |
| TLS 1.3 server, steady state | 18,125 |
| TLS 1.2 client, handshake peak | 32,037 |
| TLS 1.2 client, steady state | 18,772 |
| TLS 1.2 server, handshake peak | 32,359 |
| TLS 1.2 server, steady state | 18,178 |
| TLS 1.2 mutual TLS, client / server handshake peak | 32,743 / 33,874 |

These are 64-bit host figures. Pointers and structures are smaller on a 32-bit MCU. When you enable non-default features or pass `-DNOXTLS_*` overrides, the test prints the table without enforcing the budgets.

### Measure RAM on the target

- With the static pool, call `noxtls_mem_get_stats()` after a handshake. The third output is the peak. `noxtls_mem_get_bucket_stats()` shows which size classes are used. See [Memory usage](../memory-usage.md#memory-statistics).
- With build-time sized memory, run `tools/static_memory_footprint/static_memory_footprint.py` with your cross compiler and flags. It prints the block, steady and released sizes using the target's own `sizeof` values. See [Static memory](../static-memory.md#footprint-report).
- Measure stack separately. Heap figures do not include it. Fill the task stack with a pattern before the handshake and check the high-water mark afterwards.

### Measure flash with the size benchmark

The size benchmark cross-compiles a bare-metal image that links every enabled library whole, so the image size is the full cost of a feature set and not only the functions one application happens to call.

```bash
cmake -S . -B build-size -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/arm-none-eabi-cortex-m4.cmake \
  -DNOXTLS_BUILD_SIZE_BENCHMARKS=ON \
  -DNOXTLS_SIZE_PROFILE=tls13_only \
  -DNOXTLS_BENCH_OPT_LEVEL=Os \
  -DNOXTLS_BENCH_TARGET=cortex-m4-nrf52840 \
  -DBUILD_TESTS=OFF -DBUILD_APPLICATIONS=OFF
cmake --build build-size --target noxtls_size_benchmark
```

The linker prints memory usage, and the ELF and map file are written to `build-size/benchmarks-artifacts/`. The name encodes the target, profile and optimization level.

| Option | Values |
|---|---|
| `NOXTLS_SIZE_PROFILE` | `crypto_only`, `tls12_only`, `tls13_only`, `tls12_tls13`, `full_quantum`, `pq_baseline`, `pq_ml_kem`, `pq_ml_dsa`, `pq_slh_dsa`, `pq_falcon`, `pq_lms_hss`, `pq_xmss` |
| `NOXTLS_BENCH_TARGET` | `cortex-m4-nrf52840` (default), `cortex-m33-efr32xg26`, `riscv-esp32c6` |
| `NOXTLS_BENCH_OPT_LEVEL` | `O0`, `O1`, `O3` (default), `Os` |

Build `pq_baseline` and one `pq_*` profile and subtract to get the cost of a single post-quantum algorithm. `scripts/size_report.py` turns an ELF into a JSON and Markdown section report.

The repository does not publish flash totals per profile, because they depend on the compiler and options. Build the profiles you are choosing between and compare the numbers from your own toolchain.

For your real firmware, the linker map of the final image is the authority. Link with `-ffunction-sections -fdata-sections` and `--gc-sections` so that unused functions are dropped.

## Checklist

1. Profile chosen, tests and samples off.
2. Unused protocol versions and the unused role compiled out.
3. One key exchange, one signature algorithm, one AEAD, one hash.
4. Record size set to the largest certificate chain you must receive, and requested from the peer.
5. Memory model chosen, pool sized from a measured handshake peak plus margin.
6. Heap peak, steady state and stack measured on the target.

## Related

- [Configuration reference](../configuration-guide.md)
- [Memory usage](../memory-usage.md)
- [Static memory](../static-memory.md)
- [CNSA 2.0 memory measurement](../cnsa2-memory-measurement.md)

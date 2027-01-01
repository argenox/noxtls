# NoxTLS Coverage-Guided Fuzzing Suite

This directory provides self-contained CMake-managed **libFuzzer + ASan/UBSan** harnesses and deterministic **standalone corpus replay** targets linked directly against the parent NoxTLS library tree.

## Fuzz Targets

| Target | Surface Covered |
| --- | --- |
| `fuzz_x509_cert_der` | X.509 certificate DER/PEM/zero-copy parsing, SAN extraction, extension walking, DN/validity, and hostname matching |
| `fuzz_x509_crl_der` | X.509 CRL DER/PEM/zero-copy parsing, issuer DN rendering, and revoked serial enumeration |
| `fuzz_x509_privkey` | PKCS#1/PKCS#8/SEC1 private key DER/PEM parsing and password-protected key decryption |
| `fuzz_asn1_parser` | ASN.1 DER TLV structural parser (`noxtls_parse_der`), DN/time parsers, strict X.509 extension walker, and DER encoder round-trips |
| `fuzz_tls13_handshake` | TLS 1.3 client/server handshake state machines (`accept`, `connect`, `recv_client_hello`, `recv_server_hello`, `recv_certificate_verify`, `recv`) and TLS extension parsers |
| `fuzz_tls12_handshake` | TLS 1.2 client/server handshake state machines (`accept`, `connect`, `recv_client_hello`, `recv_server_hello`, `recv_certificate`, `recv_server_key_exchange`) and TLS record framing |
| `fuzz_dtls_reassemble` | DTLS 1.2/1.3 datagram record layer (`noxtls_dtls_recv_record`), fragmented/out-of-order handshake reassembly (`noxtls_dtls_reassemble_handshake`), replay/cookie handling, and DTLS 1.3 stateless HRR |
| `fuzz_pqc_decaps` | Post-quantum decapsulation and signature verification: HQC-128/192/256 (`noxtls_hqc_decaps`), ML-KEM-512/768/1024 (`noxtls_mlkem_decaps`), and ML-DSA-44/65/87 (`noxtls_mldsa_verify`) |

## Building and Running Locally

### 1. Coverage-Guided Fuzzing (`libfuzzer` + ASan/UBSan)

Requires Clang with `libFuzzer` runtime support (on Linux, install `clang` and `llvm`; on macOS, install Homebrew LLVM via `brew install llvm` and use `/opt/homebrew/opt/llvm/bin/clang`).

```bash
# Linux (system Clang)
cmake -S tests/fuzz -B build-fuzz -G Ninja \
  -DCMAKE_C_COMPILER=clang \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DNOXTLS_FUZZ_ENGINE=libfuzzer \
  -DNOXTLS_FUZZ_SANITIZERS=address,undefined
cmake --build build-fuzz --parallel
```

Run a target against a working copy of its seed corpus so mutated inputs are not written back into the repository:

```bash
mkdir -p /tmp/noxtls-corpus-x509
cp -r tests/fuzz/corpus/fuzz_x509_cert_der/. /tmp/noxtls-corpus-x509/

ASAN_OPTIONS=detect_leaks=1:abort_on_error=1:symbolize=1 \
UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
./build-fuzz/fuzz_x509_cert_der -max_total_time=30 /tmp/noxtls-corpus-x509
```

To reproduce a crash artifact:

```bash
./build-fuzz/fuzz_x509_cert_der ./crash-<hash>
```

### 2. Deterministic Standalone Corpus Replay (CTest)

Works with Clang or GCC without requiring `libFuzzer` runtime libraries:

```bash
# Linux / macOS (Clang + ASan/UBSan)
cmake -S tests/fuzz -B build-fuzz-standalone -G Ninja \
  -DCMAKE_C_COMPILER=clang \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DNOXTLS_FUZZ_ENGINE=standalone \
  -DNOXTLS_FUZZ_SANITIZERS=address,undefined
cmake --build build-fuzz-standalone --parallel
ctest --test-dir build-fuzz-standalone --output-on-failure

# Windows MinGW64 GCC (sanitizers disabled)
cmake -S tests/fuzz -B _build_fuzz -G Ninja \
  -DNOXTLS_FUZZ_ENGINE=standalone \
  -DNOXTLS_FUZZ_SANITIZERS=OFF
cmake --build _build_fuzz --parallel
ctest --test-dir _build_fuzz --output-on-failure
```

## CMake Options

| Option | Default | Description |
| --- | --- | --- |
| `NOXTLS_FUZZ_ENGINE` | `auto` | `libfuzzer`, `standalone`, or `auto` (uses `libfuzzer` when Clang supports `-fsanitize=fuzzer`, otherwise `standalone`) |
| `NOXTLS_FUZZ_SANITIZERS` | `address,undefined` | Comma-separated sanitizers passed to `-fsanitize=...`, or `OFF`/empty to disable |
| `NOXTLS_SOURCE_DIR` | `../..` | Path to the parent NoxTLS repository root |

## Continuous Integration

GitHub Actions runs this suite alongside full-library sanitizer CTest via `.github/workflows/sanitizers.yml`:
- **`asan-ubsan-ctest`**: Full NoxTLS unit test suite under Clang ASan + UBSan with the system `malloc`/`free` allocator (`NOXTLS_CONFIG_STATIC_MEMORY=OFF`).
- **`libfuzzer-smoke`**: 15 seconds per fuzz target on PRs/pushes (or `max_total_time`, default 300s, on nightly schedule/manual dispatch) with `libFuzzer` + ASan/UBSan, plus full CTest standalone corpus replay under ASan/UBSan.

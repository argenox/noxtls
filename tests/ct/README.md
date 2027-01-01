# NoxTLS Constant-Time Verification (`tests/ct`)

Automated side-channel and constant-time verification suite for NoxTLS, combining:

1. **Dynamic Taint Analysis (`noxtls_ct_timecop`)** — TIMECOP / `ctgrind` pattern using Valgrind `memcheck` (`VALGRIND_MAKE_MEM_UNDEFINED` / `VALGRIND_MAKE_MEM_DEFINED`) to detect secret-dependent branches, conditional moves, and secret-indexed memory accesses.
2. **Statistical Timing Analysis (`noxtls_ct_dudect`)** — `dudect`-style Welch's two-sample *t*-test with randomized class interleaving and 5% top/bottom OS-jitter outlier cropping.

## Covered Algorithms

### TIMECOP / Valgrind Suite (`noxtls_ct_timecop`)

| Case | Algorithm / API | Poisoned Secrets | Notes |
| --- | --- | --- | --- |
| `ct_primitives` | `noxtls_ct_memcmp`, `noxtls_secret_memcmp` | Both input buffers (`a`, `b`) | Equal + first/middle/last byte diffs |
| `aes_gcm` | AES-128-GCM, AES-256-GCM | Key, plaintext, tampered tag | Encrypt + valid decrypt + tampered-tag decrypt |
| `chacha20_poly1305` | ChaCha20-Poly1305 (RFC 8439) | Key, plaintext, tampered tag | Encrypt + valid decrypt + tampered-tag decrypt |
| `x25519` | `noxtls_x25519_shared_secret` | 32-byte private scalar | RFC 7748 Montgomery ladder |
| `x448` | `noxtls_x448_shared_secret` | 56-byte private scalar | RFC 7748 Montgomery ladder |
| `ed25519` | `noxtls_ed25519_sign` | 32-byte private seed | RFC 8032 PureEdDSA |
| `ed448` | `noxtls_ed448_sign` | 57-byte private seed | RFC 8032 PureEdDSA |
| `ecc_ecdh` | `noxtls_ecdh_compute_shared_secret` | Private scalar `d` | NIST P-256, P-384, P-521 |
| `ecc_ecdsa` | `noxtls_ecdsa_sign` | Private scalar `d` | NIST P-256, P-384, P-521 |
| `rsa_pkcs1_oaep` | `noxtls_rsa_decrypt`, `noxtls_rsa_sign_pss` | `d, p, q, dp, dq, qi` | RSA-2048 valid + malformed PKCS#1 v1.5 decrypt & PSS sign (NoxTLS exposes PKCS#1 v1.5 decrypt and PSS rather than OAEP) |
| `mlkem_decaps` | `noxtls_mlkem_decaps` | `s_hat` and implicit-reject seed `z` | ML-KEM-512/768/1024 valid + corrupted ciphertext implicit rejection |
| `hqc_decaps` | `noxtls_hqc_decaps` | 32-byte secret key | HQC-128 valid + corrupted ciphertext implicit rejection |
| `mldsa_sign` | `noxtls_mldsa_sign` | `K`, `s1`, `s2`, `t0` | ML-DSA-44/65/87 (Fiat-Shamir rejection sampling; advisory under Valgrind) |
| `falcon_sign` | `noxtls_falcon_sign` | Secret polynomials (`sk[1..]`) | Falcon-512 (Gaussian/encoding rejection sampling; advisory under Valgrind) |

#### Narrow Public-Verdict Declassification (`valgrind_ct.supp`)

Because the NoxTLS library is verified without modifying library source files, three APIs perform a single legitimate public accept/reject or fault-injection check whose boolean depends on outputs derived from a poisoned key:
- `noxtls_aes_gcm_decrypt`: final `noxtls_secret_memcmp(expected_tag, tag, 16) != 0` accept/reject verdict.
- `noxtls_chacha20_poly1305_decrypt_impl`: final `tag_match == 0` accept/reject verdict.
- `rsa_private_op` / `noxtls_rsa_decrypt`: CRT component presence check, Bellcore fault-check (`m^e == c`), and final PKCS#1 v1.5 return status after constant-time unpadding.

`valgrind_ct.supp` matches **only** when those exact functions are at the top of the call stack (no wildcard `...`), so any secret-dependent branch inside inner primitives (AES, GHASH, ChaCha20, Poly1305, `noxtls_ct_memcmp`, bignum arithmetic, `rsa_crt_exp`, `rsa_pkcs1_v15_unpad_ct`, etc.) still fails immediately.

### Statistical Timing Suite (`noxtls_ct_dudect`)

| Case | Class 0 | Class 1 |
| --- | --- | --- |
| `ct_memcmp` | Equal 32-byte buffers | Mismatch at byte 0 (batched x256) |
| `aes_gcm_encrypt` | Fixed zero AES-256 key & plaintext | Random key & plaintext (batched x16) |
| `aes_gcm_decrypt_tag` | Invalid tag differing at byte 0 | Invalid tag differing only at byte 15 (batched x16) |
| `chacha20_poly1305_tag` | Invalid tag differing at byte 0 | Invalid tag differing only at byte 15 (batched x16) |
| `x25519_ecdh` | Fixed low-Hamming-weight clamped scalar | Random clamped scalar |
| `ed25519_sign` | Fixed zero 32-byte seed | Random 32-byte seed |
| `ecc_p256_ecdh` | Fixed sparse small scalar (`d = 5`) | Random full-width scalar in `[1, n-1]` |
| `mlkem768_decaps` | Valid ciphertext | Corrupted ciphertext (implicit rejection) |

Thresholds follow standard `dudect` conventions:
- `|t| < 4.5`: **PASS** (no detectable timing difference)
- `4.5 <= |t| < 10.0`: **WARN** (advisory; fails under `--strict`)
- `|t| >= 10.0`: **FAIL** (statistically significant timing leak)

## Building & Running Locally

### Release Build (macOS / Linux / Windows)

```bash
cmake -S tests/ct -B build-ct -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build-ct
ctest --test-dir build-ct --output-on-failure
```

### Linux Valgrind TIMECOP Run

```bash
cmake -S tests/ct -B build-ct-vg -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DNOXTLS_CT_VALGRIND=ON
cmake --build build-ct-vg

# Strict zero-suppression check (example: ML-KEM decapsulation)
valgrind --error-exitcode=1 --leak-check=no --track-origins=yes \
  ./build-ct-vg/noxtls_ct_timecop mlkem_decaps

# AEAD/RSA decrypt cases with narrow public-verdict declassification
valgrind --error-exitcode=1 --leak-check=no --track-origins=yes \
  --suppressions=tests/ct/valgrind_ct.supp \
  ./build-ct-vg/noxtls_ct_timecop aes_gcm
```

### Statistical Timing Run (`dudect`)

```bash
./build-ct/noxtls_ct_dudect --samples 5000 --threshold 10.0
./build-ct/noxtls_ct_dudect --samples 10000 --strict --case mlkem768_decaps
```

### ASan + UBSan Functional Verification

```bash
cmake -S tests/ct -B build-ct-asan -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DNOXTLS_CT_VALGRIND=OFF \
  -DCMAKE_C_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer"
cmake --build build-ct-asan
./build-ct-asan/noxtls_ct_timecop all
```

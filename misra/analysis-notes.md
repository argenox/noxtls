Notes kept by the NoxTLS maintainers next to the automated scan. Update them when the code, the analyzer or the assessment changes.

### Baseline

`misra/misra-baseline.json` was regenerated on 2026-12-28 for NoxTLS 0.5.0, from commit `c0b2bb5` with CodeNox 0.2.1. It holds 5,352 findings: 34 Mandatory (0 conclusive), 969 Required (224 conclusive, 745 inconclusive) and 4,349 Advisory. The gate fails only when a conclusive Mandatory or Required count rises above the baseline. The baselined findings remain open and are counted in every report.

### 0.5.50 scan summary

Scanned on 2026-12-31 on the final 0.5.50 release branch (`30b8920`) with CodeNox 0.2.1 (Arm Cortex-M4, arm-gnu 14.2, `-std=gnu99`, all PQ features enabled): **155 translation units**, analysis complete, **gate passed (exit 0)** with **0 conclusive Mandatory or Required regressions** against `misra/misra-baseline.json`:

- **Total findings:** **6,086** (**59** Mandatory, **1,098** Required, **4,929** Advisory).
- **Mandatory:** **0 conclusive**, 59 inconclusive (34 baselined + 25 net new Rule 21.18 findings from word-wise `memcpy()` and in-place `memset()` optimizations in PR #342 and 0.5.50, all reviewed below).
- **Required, conclusive:** **17** (down from 224 in 0.5.0 — **207 fewer conclusive Required findings, −92.4%**). Every conclusive Required finding across all 153 cryptography, TLS, DTLS, X.509, CMS, PKCS#12, PKC, PQC, DRBG, and utility-logic translation units was resolved directly in C (including converting Falcon's `falcon_ffsampling_dyn()` to an iterative 11-frame stack for Rule 17.2, removing `<stdio.h>`/`<errno.h>` from `noxtls_x509.c`, removing bare-metal `<time.h>` from `noxtls_ct.c`, clearing all Rule 2.1, 5.4, 8.3, 8.5, 8.6, 9.3, 10.1, 10.6–10.8, 15.7, and Dir 4.7 findings). The only 17 remaining entries in the default host-capable M4 profile are:
  - `utility/utility.c`: `11×` Rule 21.6 (`fopen`/`fseek`/`ftell`/`fread`/`fwrite`/`fflush`/`ferror`/`fclose` strictly inside `#if NOXTLS_HAVE_FILE_IO` — **0** when `-DNOXTLS_HAVE_FILE_IO=0`).
  - `noxtls-lib/common/noxtls_memory.c`: `3×` Rule 21.3 + `3×` Dir 4.12 (three single-call wrappers for `malloc`/`realloc`/`free` — **0** when `-DNOXTLS_CONFIG_STATIC_MEMORY=1` or `-DNOXTLS_USE_STATIC_BUFFERS=1`).
- **Required, inconclusive:** **1,081** (up from 745 in 0.5.0), driven by Rule 17.5 array-parameter checks in `noxtls_ecc_p256_fast.h` (286), `noxtls_ecc_p384_fast.h` (+14), `noxtls_mldsa_backend.c` (+2), `noxtls_chacha20.c` (1), and `noxtls_chacha20_poly1305.c` (1); Rule 12.2 shift-range checks in `noxtls_ecc_p256_fast.h` (8), `noxtls_ecc_p384_fast.h` (+5), `noxtls_ed25519_ge.c` (1), and `noxtls_bignum.c` (+9); Rule 13.5 checks in `noxtls_ecc_p256_fast.h` (3) and `noxtls_ecc_p384_fast.h` (3); Rule 18.2 pointer-difference checks in `noxtls_mldsa_sampling.c` (1) and `noxtls_mlkem.c` (1); and Dir 4.3 inline assembly documented in the deviation records below.
- **Advisory:** **4,929** (`2,249` conclusive, `2,680` inconclusive).

Compared with the 0.3.15 baseline (4,145 findings), on a tree that grew by the 0.5.0 features:

- **Required, conclusive:** 519 to 224. Behaviour-neutral fixes across the library removed most of the old ones (#304).
- **Mandatory:** none conclusive. The 34 inconclusive findings (28 before) are reviewed below, including the four Rule 9.1 findings in the secp384r1 code.
- **Required, inconclusive:** 421 to 745. Most of the growth is the secp384r1 code added late in 0.5.0: Rule 17.5 (289) and Rule 12.2 (3), plus the 12 Dir 4.3 findings covered by DEV-DIR4.3-P384-01. **Advisory:** 3,177 to 4,349, mostly in new code.
- **Accepted above the old baseline:** 23 conclusive Required findings in 14 (rule, file) pairs. The project owner approved accepting the remainder after the fixes ("Rebaseline after fixes", 2026-12-27):
  - Rule 5.4 in `noxtls_connection_memory.h` (7), `noxtls_tls12.c` (2), `noxtls_cms.c`, `noxtls_pkcs12.c`, `noxtls_memory.h` and `noxtls_tls_srtp.h` (1 each). CodeNox reports a macro parameter collision on object-like macros; no colliding name was found, so this looks like analyzer noise, but that is not proven.
  - Rule 21.6 in `utility/utility.c` (27 to 29): stdio file access, including the `fflush()` added for #326.
  - Rules 21.3 and Dir 4.12 in `noxtls_memory.c` (6 to 7 each): the heap allocator back end.
  - Rule 8.6 in `noxtls_crypto_provider.h` (2): accelerator and port functions declared for optional back ends.
  - Rule 2.1 in `noxtls_tls12.c` (5 to 6): a branch that is constant for a given build configuration.
  - Rules 8.3 and 8.5 on `noxtls_dtls13_last_record_is_newest()` (`noxtls_tls13.c`, `noxtls_tls13.h`): one declaration and one definition, both returning `bool`; this looks like an analyzer artefact.

The 0.3.15 baseline was regenerated on 2026-10-24 from the 0.3.15 scan (PR #58) with CodeNox 0.2.1. The first baseline (an earlier tree of PR #58, CodeNox 0.2.0, 5,060 findings) included about 935 Rule 5.3 false positives; see below.

### Scope

- **What is analyzed:** every library source (`noxtls-lib/`, `utility/`) compiled for an Arm Cortex-M4 build with all post-quantum features enabled.
- **What is not analyzed:**
  - vendor SDK code under `noxtls-lib/vendor/`;
  - optional hardware back ends that this configuration does not compile;
  - applications, unit tests and host tools.
- **Features off in this configuration:** EC-JPAKE, SPAKE2+, PBKDF2, Ed448, MD4 and TLS 1.0/1.1 are off by default, so their sources are only partly covered.

### Fixed analyzer issue: Rule 5.3 false positives (CodeNox 0.2.0, fixed in 0.2.1)

- **The defect.** CodeNox 0.2.0 treats parameter names declared inside a function-pointer type (a `typedef` or a struct member, which only have function-prototype scope) as if they were file-scope identifiers. Every later parameter with the same name is then reported as hiding it.
- **Reproduction:** a header containing `typedef int32_t (*cb_t)(const int32_t *ctx, int32_t n);` followed by `int32_t f(const int32_t *ctx, int32_t n);` reports Rule 5.3 on `f`'s parameters.
- **Effect in NoxTLS.** The function-pointer types in `noxtls-lib/tls/noxtls_dtls_common.h` (and similar callback types) name parameters `ctx`, `type`, `in`, `in_len`, `out`, `out_len`, `epoch`, `inner`, `length` and `sequence`. This accounted for about 935 of the 947 Rule 5.3 findings in the first 0.3.15 scan.
- **Real findings.** The 12 Rule 5.3 findings that remain are genuine: parameters named `index`, `y0`, `y1` and `j1` hide the C library functions of the same name (`<strings.h>` and `<math.h>` under `-std=gnu99`), in `noxtls_x509.c`/`.h`, `noxtls_falcon_internal.c` and `noxtls_tls_common.c`.
- **Status:** fixed in CodeNox 0.2.1, which gives function-type parameters their own prototype scope. Rule 5.3 went from 947 findings to 12. CodeNox 0.2.1 also tells colliding fingerprints apart by order instead of by line and column, so they no longer change when unrelated lines move.

### Mandatory findings

All Mandatory findings in the 0.3.15 scan are *inconclusive*:

- **Rule 21.18:** string or memory operation sizes that could not be proven valid for every object, mostly in Falcon.
- **Rule 22.2:** a release of storage that could not be proven dynamically allocated, in the allocator implementation.

Each one needs a manual review record. None is yet confirmed as a defect.

### Manual review of Mandatory findings new since 0.3.15 (0.5.0)

Reviewed on 2026-12-27 on the merged 0.5.0 tree. "New" means the flagged line was added or last changed after the 0.3.15 baseline scan.

| File | Rule | Function | Verdict | Reason |
|---|---|---|---|---|
| `noxtls-lib/pkc/falcon/noxtls_falcon_internal.c` | 21.18 (inconclusive) | `falcon_d2f()` | Not a defect | Copies `sizeof(falcon_fpr_t)` bytes (`uint64_t`, 8) from a `double` to a `uint64_t`. `double` is the 64-bit IEEE-754 type on the supported targets, so both objects are 8 bytes. A port with a 32-bit `double` cannot use this Falcon implementation. |
| `noxtls-lib/pkc/falcon/noxtls_falcon_internal.c` | 21.18 (inconclusive) | `falcon_f2d()` | Not a defect | The same copy in the other direction, `sizeof(double)` bytes from a `uint64_t`. |
| `noxtls-lib/common/noxtls_memory.c` | 22.2 (inconclusive) | `noxtls_free_at()` | Not a defect | `free(ptr)` is reached only when no allocator hooks are installed, so `ptr` is NULL or a block from `malloc`, `calloc` or `realloc`. |
| `noxtls-lib/common/noxtls_memory.c` | 22.2 (inconclusive) | `noxtls_realloc_at()`, release of the old block | Not a defect | Reached only without hooks and when the C library reports a size for `ptr`, so `ptr` is a live host heap block. It is wiped and freed once, only after the new block was allocated. |
| `noxtls-lib/common/noxtls_memory.c` | 22.2 (inconclusive) | `noxtls_realloc_at()`, `realloc` fallback | Not a defect | Reached only without hooks; `ptr` is NULL or a host heap block. On failure the old block stays valid and is not released. |

The three allocator verdicts depend on the documented precondition of `noxtls_platform_set_allocator()`: install the hooks before the library allocates anything, so a libc block is never released through a hook or the reverse. The function itself refuses a change only while hooked blocks are still live.

One conclusive Mandatory finding was also new: Rule 22.5 in `utility/utility.c`, where the newlib `ferror()` macro reads the `FILE` object. The code now calls the function (`(ferror)(fp)`), which removes the finding.

### Manual review of Rule 9.1 findings in the secp384r1 code (0.5.0)

Reviewed on 2026-12-28, `noxtls-lib/pkc/ecc/noxtls_ecc_p384_fast.h`. Rule 9.1 is Mandatory, so these records explain analyzer findings; they are not deviations.

| Lines | Confidence | Function | Verdict | Reason |
|---|---|---|---|---|
| 271 | conclusive | `p384f_add_n()`, `return carry` | Not a defect | `carry` is an output operand (`"=&r"`) of the asm statement above, which writes it with `adc` on its only path. The analyzer does not treat asm outputs as assignments. |
| 304 | conclusive | `p384f_sub_n()`, `return mask` | Not a defect | `mask` is an asm output written by `sbc`. |
| 340 | conclusive | `p384f_lt_p()`, `return mask` | Not a defect | `mask` is an asm output written by `sbc`. |
| 495 | conclusive | `p384f_fold()`, `return (int32_t)cout - ...` | Not a defect | `cout` is an asm output written by `adc`. |
| 1146, 1147, 1158, 1159 | inconclusive | `p384f_mul_var()`, `digit` and `sign` | Not a defect | `p384f_booth5()` writes both through its pointer arguments on every path, and it is called before each of these reads. |

One finding of the same scan was a formal read of an indeterminate value and was fixed: `(void)i;` in the assembly branch of `p384f_fold()`. The loop counter is now declared in the portable branch, where it is used.

While reviewing the assembly, a separate defect was found and fixed (#331): the asm statement of `p384f_lt_p()` read its operand without a `"memory"` clobber, so the compiler could drop earlier stores to it.

### Manual review of the Rule 21.18 findings in the performance work (0.5.0)

Reviewed on 2026-12-28 on the performance branch (#342). Rule 21.18 is Mandatory, so these records explain analyzer findings; they are not deviations. All eleven are *inconclusive*: the analyzer cannot see the size of an object reached through a pointer parameter. The copies replace byte loops, because a fixed-size `memcpy()` compiles to word loads and stores.

| File | Function | Copy | Verdict | Reason |
|---|---|---|---|---|
| `noxtls-lib/encryption/aes/noxtls_aes_internal.h` | `noxtls_aes_xor_block()` (three calls) | 16 bytes between a block pointer and a local `uint32_t[4]` | Not a defect | The size is `sizeof` of the local array, 16. Every caller passes whole AES blocks (`NOXTLS_AES_BLOCK_LENGTH`, 16 bytes): a local block array, a context block, or an offset into a buffer whose length was checked as a multiple of the block size. |
| `noxtls-lib/encryption/aes/noxtls_aes_cbc.c` | CBC decryption, `chain` from `iv` | 16 bytes | Not a defect | `chain` is a local 16-byte array and the size is `sizeof(chain)`. The IV is a full block by the contract of the function, as it was for the loop this replaces. |
| `noxtls-lib/encryption/aes/noxtls_aes_cbc.c` | CBC decryption, `next_chain` from `data` | 16 bytes | Not a defect | `cur_block + blk` is the start of a whole ciphertext block inside `data_len`, which was checked as a multiple of the block size. |
| `noxtls-lib/encryption/aes/noxtls_aes_cmac.c` | `cmac_absorb_block()` | 16 bytes into `ctx->state` | Not a defect | Both objects are 16-byte arrays; the size is `sizeof(ctx->state)`. |
| `noxtls-lib/encryption/aes/noxtls_aes_ctr.c` | CTR, counter block into `keystream` | 16 bytes at `b * 16`, `b` < 4 | Not a defect | `keystream` holds four blocks and `group_blocks` is limited to 4 just above the loop. |
| `noxtls-lib/encryption/aes/noxtls_aes_gcm.c` | GCM, counter block into `stream` | 16 bytes at `b * 16`, `b` < 4 | Not a defect | `stream` holds four blocks and `blocks` is limited to 4 just above the loop. |
| `noxtls-lib/encryption/chacha20/noxtls_chacha20.c` | `chacha20_load_le32()`, `chacha20_store_le32()` | 4 bytes between a byte pointer and a `uint32_t` | Not a defect | The size is `sizeof(uint32_t)`. Callers pass offsets into the 32-byte key, the 12-byte nonce and 64-byte blocks, always with four bytes left. Compiled only for little-endian targets. |
| `noxtls-lib/common/noxtls_ct.c` | `noxtls_copy_u8()` | `memmove()` of `lim` bytes | Not a defect | `lim` is the smaller of the requested length and the destination capacity, and both pointers were checked for NULL. The source length is the caller's `n`, as before the change. `memmove` keeps overlapping copies defined. |

### Manual review of Rule 21.18 findings new in 0.5.50

Reviewed on 2026-12-30 on the final post-Phase-2 0.5.50 release branch. Rule 21.18 is Mandatory, so these records explain analyzer findings; they are not deviations. Together with the PR #342 table above, these cover all 32 above-baseline Rule 21.18 findings across 15 files (all *inconclusive*, where the analyzer cannot prove bounds on pointer parameters or variable-index slices; the earlier 2 `noxtls_aes_cbc.c` `memcpy()` findings were eliminated when CBC switched to aligned word helpers, and `aes_load_be32_key()` in `noxtls_aes.c` uses portable byte shifts that lower to `ldr` + `rev` without `memcpy()`).

| File | Function | Calls | Verdict | Reason |
|---|---|---|---|---|
| `noxtls-lib/drbg/noxtls_drbg.c` | `drbg_ctr_generate_blocks()` (6 calls: lines 471, 475, 482, 509, 513, 521) | 16-byte (`DRBG_BLOCKLEN`) `memcpy()` between `v`, `next_v[16]`, and `ctr_blocks[b * 16]` | Not a defect | `ctr_blocks` holds `DRBG_PORT_BATCH_BLOCKS * 16` bytes, `chunk` is clamped to `[1, DRBG_PORT_BATCH_BLOCKS]`, `b < chunk`, and `v` is the 16-byte DRBG counter block `state->V`. Every source and destination has at least `DRBG_BLOCKLEN` (16) bytes available. |
| `noxtls-lib/encryption/aead/noxtls_ghash.c` | `noxtls_ghash_update()` (3 calls: lines 750, 751, 756) | 16-byte `memcpy()` between `x`, `blk`, and local `uint32_t[4]` (`xw`, `dw`) | Not a defect | `sizeof(xw)` and `sizeof(dw)` are 16 bytes; `x` is the 16-byte GHASH state and `blk = &data[b * 16]` with `b < blocks`, where callers supply `blocks * 16` valid bytes. |
| `noxtls-lib/encryption/aes/noxtls_aes_ccm.c` | `ccm_ctr_crypt()` (line 141) | 16-byte `memcpy()` of `ctr_block` into `&stream[b * 16]` | Not a defect | `stream` has size `CCM_CTR_BATCH_BLOCKS * 16` bytes and `blocks` is clamped to `CCM_CTR_BATCH_BLOCKS` above the loop; `ctr_block` is a 16-byte AES block. |
| `noxtls-lib/encryption/aes/noxtls_aes_xts.c` | `xts_load_le32()`, `xts_store_le32()` (lines 77, 87) | 4-byte `memcpy()` between `uint32_t` and byte pointer `p` | Not a defect | Compiled only on little-endian targets; called only on offsets `0, 4, 8, 12` of the 16-byte XTS tweak block in `gf128_multiply_alpha()`. |
| `noxtls-lib/encryption/aes/noxtls_aes_xts.c` | `aes_xts_crypt_sw()` (line 264) | 16-byte (`block_sz`) `memcpy()` of `tweak` into `&tweaks[b * 16]` | Not a defect | `tweaks` has size `AES_XTS_BATCH_BLOCKS * 16`, `batch` is clamped to `AES_XTS_BATCH_BLOCKS`, `b < batch`, and `tweak` is a 16-byte local array. |
| `noxtls-lib/encryption/chacha20/noxtls_chacha20_poly1305.c` | `poly1305_load_le32()` (line 159) | 4-byte `memcpy()` from byte pointer `p` into local `uint32_t w` | Not a defect | Compiled only on little-endian targets; callers pass offsets into 16-byte Poly1305 blocks and 16-byte key halves `r`/`s`, always with at least 4 bytes remaining. |
| `noxtls-lib/mdigest/sha256/noxtls_sha256.c` | `noxtls_sha256_final()` (3 calls: lines 1298, 1303, 1306) | In-place `memset()` of padding zero bytes in `ctx->u.md32.data` (64 bytes) | Not a defect | `used < block_size` (64) is verified immediately before padding; each `memset()` operates strictly on `[used + 1, block_size)` or `[0, block_size - 8)` or `[used + 1, block_size - 8)` with guards ensuring non-negative lengths inside the 64-byte buffer. |
| `noxtls-lib/mdigest/sha3/noxtls_sha3.c` | `sha3_load_le64()`, `sha3_store_le64()` (lines 73, 92) | 8-byte `memcpy()` between `sha3_lane_t` (`uint64_t`) and byte pointer `p` | Not a defect | Compiled only on little-endian targets; callers pass lane-aligned offsets `i * 8` within the Keccak rate buffer (`rate <= 200`, multiple of 8). |
| `noxtls-lib/mdigest/sha512/noxtls_sha512.c` | `noxtls_sha512_final()` (3 calls: lines 2690, 2694, 2697) | In-place `memset()` of padding zero bytes in `ctx->data` (128 bytes) | Not a defect | `used < block_size` (128) is verified immediately before padding; each `memset()` operates strictly on `[used + 1, block_size)` or `[0, block_size - 16)` or `[used + 1, block_size - 16)` with guards ensuring non-negative lengths inside the 128-byte buffer. |
| `noxtls-lib/pkc/ecc/noxtls_ecc_p256_fast.h` | `p256f_point_muladd_vartime()` (line 2922) | `memset(&ctx.ws, 0, sizeof(ctx.ws))` | Not a defect | Zeroes the local stack struct member `ctx.ws` with its exact `sizeof(ctx.ws)` byte size. |
| `noxtls-lib/pkc/ecc/noxtls_ecc_p384_fast.h` | `p384f_point_muladd_vartime()` (line 2981) | `memset(&ctx.ws, 0, sizeof(ctx.ws))` | Not a defect | Zeroes the local stack struct member `ctx.ws` with its exact `sizeof(ctx.ws)` byte size. |

### Deviation records

#### DEV-DIR4.3-FALCON-01: empty assembler value barriers in Falcon

- **Directive:** MISRA C:2025 Dir 4.3 (Required): assembly language shall be encapsulated and isolated.
- **Location:** `noxtls-lib/pkc/falcon/noxtls_falcon_internal.c`, `falcon_ct_barrier_u64()` and `falcon_ct_barrier_u32()`.
- **Code:** `__asm__ volatile("" : "+r"(v));`, compiled only for GCC and Clang. Other compilers use a `volatile` copy instead.
- **Why it is needed:** the Falcon signing code works on secret values with masks and shifts so that its timing does not depend on the key. An optimizing compiler can see through the masks and turn them back into branches or table lookups on secret data. The empty statement emits no instruction. It only tells the compiler that `v` may have changed, so the value is opaque and the constant-time form is kept.
- **Why the asm is acceptable here:** each statement is the whole body of a small `static` function that does nothing else, so the assembly is encapsulated and isolated, which is what the directive asks for. It emits no machine code and has no side effects besides the opaque value. The portable `volatile` fallback is kept for compilers without GNU inline assembly, but it costs a memory access per use, and on GCC and Clang it does not stop every value-range optimization.
- **Checks:** the Falcon known-answer tests, and the constant-time review that covered these helpers, run with the barriers in place.
- **Approved by:** the project owner, Gustavo, on 2026-12-27, for NoxTLS 0.5.0.

#### DEV-DIR4.3-P384-01: Thumb-2 carry-chain and UMAAL Montgomery assembly in secp384r1

- **Directive:** MISRA C:2025 Dir 4.3 (Required): assembly language shall be encapsulated and isolated (naked kernels are also flagged as advisory Dir 1.2 / Dir 4.2 by CodeNox).
- **Location:** `noxtls-lib/pkc/ecc/noxtls_ecc_p384_fast.h`:
  - inline carry-chain helpers: `p384f_sub_n()`, `p384f_lt_p()`, and `p384f_sub_p_masked()` (3 Dir 4.3 findings);
  - naked Thumb-2 / UMAAL Montgomery kernels (Phase-2 0.5.50): `p384f_add()`, `p384f_sub()`, `p384f_dbl2()`, `p384f_halve()`, `p384f_mont_mul_arm()`, and `p384f_mont_sqr_arm()` (6 naked functions, 9 total asm blocks flagged under Dir 1.2 / Dir 4.2).
- **Code:** `adds`/`adcs`, `subs`/`sbcs` chains over 12 32-bit limbs, and fused 384-bit `umaal` Montgomery multiplication and squaring. Compiled only for 32-bit Arm Thumb-2 with GCC or Clang and `NOXTLS_ECC_P384_ASM` / `P384F_USE_UMAAL`; all other builds use the portable C code beside them.
- **Why it is needed:** C has no access to the carry flag or to `umaal`. The portable code propagates carries through 64-bit arithmetic, which is much slower on Cortex-M, and leaves the compiler free to choose instructions for secret data. The assembly gives a fixed instruction sequence with no branch or memory index that depends on a value.
- **Why the asm is acceptable here:** all statements are in one private header included only by `noxtls_ecc.c`; the carry-chain helpers have explicit operand constraints and `"cc"`/`"memory"` clobbers, and the six Montgomery kernels are isolated `naked, noinline` AAPCS functions with zero mixed C/asm statements and a portable equivalent beside them.
- **Checks:** the secp384r1 tests (NIST CAVP and Wycheproof vectors, edge scalars) on the host and on the Cortex-M4 and M33 QEMU images, and `ecc_p384_asm_test` for the memory clobber.
- **Approved by:** the project owner, Gustavo, on 2026-12-28 for NoxTLS 0.5.0; Phase-2 naked Montgomery kernels pending owner sign-off for NoxTLS 0.5.50 (matches approved pattern).

#### DEV-DIR4.3-P256-01: Thumb-2 carry-chain and UMAAL Montgomery assembly in secp256r1

- **Directive:** MISRA C:2025 Dir 4.3 (Required): assembly language shall be encapsulated and isolated (naked kernels are also flagged as advisory Dir 1.2 / Dir 4.2 by CodeNox).
- **Location:** `noxtls-lib/pkc/ecc/noxtls_ecc_p256_fast.h`:
  - inline carry-chain helpers: `p256f_sub_n()`, `p256f_lt_p()`, and `p256f_sub_p_masked()` (3 Dir 4.3 findings);
  - naked Thumb-2 / UMAAL Montgomery kernels: `p256f_add()`, `p256f_sub()`, `p256f_dbl2()`, `p256f_mul3()`, `p256f_sub_dbl()`, `p256f_halve()`, `p256f_mont_mul_arm()`, and `p256f_mont_sqr_arm()` (8 naked functions, 11 total asm blocks flagged under Dir 1.2 / Dir 4.2).
- **Code:** `adds`/`adcs`, `subs`/`sbcs` carry chains over 8 32-bit limbs, constant-time masked P-256 Montgomery reduction, and fused 256-bit `umaal` product-scanning multiplication and squaring. Compiled only for 32-bit Arm Thumb-2 with GCC or Clang when `P256F_USE_ARM_ASM` / `P256F_USE_UMAAL` is enabled; all other builds use the portable C (64-bit limb or 32-bit limb) paths beside them.
- **Why it is needed:** standard C exposes neither the CPU carry flag nor the single-cycle `umaal` multiply-accumulate-accumulate instruction. Using fused Thumb-2 Montgomery kernels cuts Cortex-M4/M33 P-256 cycles substantially while executing a fixed branchless instruction sequence independent of secret scalars and coordinates.
- **Why the asm is acceptable here:** all statements are isolated in one private header included only by `noxtls_ecc.c`; the carry-chain helpers have explicit operand constraints and `"cc"`/`"memory"` clobbers, and the eight Montgomery kernels are isolated `naked, noinline` functions following AAPCS with zero mixed C/asm statements and complete portable C fallbacks beside them.
- **Checks:** `ecc_p256_test`, `ecc_p256_comb4_test`, `ecc_p256_comb6_test`, `ecc_p256_notable_test`, `ecc_p256_norand_test`, `ecc_p256_limb32_test`, `ecc_p256_limb64_test`, `ecc_p256_generic_test`, and Cortex-M4 / RV32 cross-compile verification.
- **Approved by:** pending owner sign-off for NoxTLS 0.5.50 (matches approved pattern of `DEV-DIR4.3-P384-01`).

#### DEV-DIR4.3-BN-01: UMAAL and 4-row block Montgomery assembly in bignum arithmetic

- **Directive:** MISRA C:2025 Dir 4.3 (Required): assembly language shall be encapsulated and isolated.
- **Location:** `noxtls-lib/pkc/rsa/noxtls_bignum.c`:
  - `bn_muladd_hlp()` and `BN_MULADD2()` macro expansions in Montgomery multiplication/squaring/reduction/inversion loops;
  - 4-row UMAAL block Montgomery kernels: `bn_limbs_sub_arm()`, `bn_umaal_mul4_arm()`, `bn_umaal_addmul4_arm()`, `bn_umaal_sqr_offdiag4_arm()`, `bn_umaal_sqr_dbl_diag_arm()`, and `bn_umaal_mont_red4_arm()` (17 Dir 4.3 findings total).
- **Code:** single-instruction `__asm__("umaal ...")` helpers and 4-row register-tiled Thumb-2 `umaal` / `subs`/`sbcs` inner loops, compiled only when `NOXTLS_BN_UMAAL` / `BN_MUL_HAS_ARM_UMAAL` is enabled (32-bit Arm Thumb-2 with `__ARM_FEATURE_DSP` and 32-bit limbs). All other targets use the portable `bn_dlimb_t` C implementations directly beside them.
- **Why it is needed:** `umaal` computes `x * y + lo + hi` into `(hi, lo)` in a single constant-time cycle on Cortex-M4/M7/M33, and 4-row block tiling amortizes limb loads across four accumulator rows to eliminate memory-bandwidth stalls in RSA/DH Montgomery exponentiation.
- **Why the asm is acceptable here:** every assembly block is encapsulated in a single-purpose `static` arithmetic kernel or macro with exact register constraints, `"cc"`/`"memory"` clobbers, fixed data-independent instruction flow, and a portable C equivalent directly alongside it.
- **Checks:** `bn_mont_test`, `bn_mont_w1_test`, `bn_mont_w2_test`, `bn_mont_w6_test`, `bn_mont_limb32_test`, RSA/DH TLS 1.2 & TLS 1.3 loopback tests, and Cortex-M4 / RV32 cross-compile verification.
- **Approved by:** pending owner sign-off for NoxTLS 0.5.50.

#### DEV-DIR4.3-MLDSA-01: constant-time barriers, register-opacity helpers, and Thumb-2 NTT/dot-product kernels in ML-DSA

- **Directive:** MISRA C:2025 Dir 4.3 (Required): assembly language shall be encapsulated and isolated (naked kernels are also flagged as advisory Dir 1.2 / Dir 4.2 by CodeNox).
- **Location:**
  - CT barriers and register-opacity helpers (6 Dir 4.3 findings): `noxtls-lib/pkc/mldsa/noxtls_mldsa_backend.c` (`mldsa_backend_ct_barrier_u32()`, `mldsa_backend_opaque_q()`), `noxtls-lib/pkc/mldsa/noxtls_mldsa_hint.c` (`mldsa_hint_ct_barrier_u32()`), `noxtls-lib/pkc/mldsa/noxtls_mldsa_polyarith.c` (`mldsa_poly_ct_barrier_u32()`, `mldsa_poly_opaque_q()`), and `noxtls-lib/pkc/mldsa/noxtls_mldsa_ntt.c` (`mldsa_opaque_u32()`);
  - naked Thumb-2 merged-layer NTT, pointwise Montgomery, SMLAL dot-product, and tomont kernels in `noxtls-lib/pkc/mldsa/noxtls_mldsa_ntt.c`: `mldsa_poly_ntt_thumb2_asm()`, `mldsa_poly_invntt_thumb2_asm()`, `mldsa_poly_pw_thumb2_asm()`, `mldsa_poly_pw_acc_thumb2_asm()`, `mldsa_polyvec_acc_l4_thumb2_asm()`, `mldsa_polyvec_acc_l5_thumb2_asm()`, `mldsa_polyvec_acc_l7_thumb2_asm()`, and `mldsa_poly_tomont_thumb2_asm()` (8 naked functions, 9 total asm blocks in `noxtls_mldsa_ntt.c` flagged under Dir 1.2 / Dir 4.2).
- **Code:** empty operand barriers (`__asm__ volatile("" : "+r"(v))` / `__asm__("" : "+r"(v))`) plus eight `__attribute__((naked, noinline))` Thumb-2 routines using `smull`/`smlal` Montgomery butterflies and 64-bit fused dot-product accumulation over 32-bit ML-DSA coefficients. Compiled only for 32-bit Arm Thumb-2 (ARMv7-M / ARMv8-M Mainline) under GCC/Clang when `NOXTLS_MLDSA_ARM_THUMB2_ASM` is enabled; complete portable C implementations sit directly beside them.
- **Why it is needed:** the CT barriers stop compilers from lowering branchless masks into secret-dependent branches; the `opaque_q` / `opaque_u32` helpers prevent shift-add expansion of modulus constants; and merged-layer Thumb-2 NTT and 64-bit SMLAL dot-product kernels keep coefficients in `r4..r11` and defer Montgomery reduction across all `l` terms to halve memory passes on Cortex-M4/M7/M33.
- **Why the asm is acceptable here:** each barrier is a 1-statement `static` helper emitting zero instructions, and each Thumb-2 NTT/dot-product/tomont kernel is an isolated `naked, noinline` AAPCS function with zero mixed C/asm statements, documented register allocation, and a portable C fallback beside it.
- **Checks:** `pq_mldsa_kat`, `pq_mldsa_cache1_kat`, `pq_mldsa_cache2_kat`, `pq_pqcurve_hardening`, and Cortex-M4 / RV32 cross-compile verification.
- **Approved by:** pending owner sign-off for NoxTLS 0.5.50 (matches approved patterns of `DEV-DIR4.3-FALCON-01` and `DEV-DIR4.3-THUMB2-01`).

#### DEV-DIR4.3-CHACHA-POLY-01: Thumb-2 ChaCha20 and UMAAL Poly1305 assembly cores

- **Directive:** MISRA C:2025 Dir 4.3 (Required): assembly language shall be encapsulated and isolated (naked kernels are also flagged as advisory Dir 1.2 / Dir 4.2 by CodeNox).
- **Location:**
  - `noxtls-lib/encryption/chacha20/noxtls_chacha20.c`: naked `chacha20_blocks_xor_thumb2()` plus compiler memory fences (`__asm__ volatile("" ::: "memory")`) bracketing calls in `chacha20_block()` and `noxtls_chacha20_crypt()` (4 Dir 4.3 findings, 5 total asm blocks flagged under Dir 1.2 / Dir 4.2);
  - `noxtls-lib/encryption/chacha20/noxtls_chacha20_poly1305.c`: naked `poly1305_blocks_umaal_thumb2()` plus compiler memory fences bracketing its call in `poly1305_blocks_impl()` (2 Dir 4.3 findings, 3 total asm blocks flagged under Dir 1.2 / Dir 4.2).
- **Code:** `chacha20_blocks_xor_thumb2()` is an `__attribute__((naked, noinline))` Thumb-2 routine using delayed row-1/row-3 barrel-shifter rotates (`ror #25`/`#24` fused into `add`/`eor`) with GAS `.macro chacha20_t2_qr` (purged via `.purgem`) and explicit stack wipe on exit; `poly1305_blocks_umaal_thumb2()` is an `__attribute__((naked, noinline))` Thumb-2 DSP routine using `umaal` for 130-bit Poly1305 multiply-accumulate and explicit stack wipe on exit. Both compile only for little-endian 32-bit Arm Thumb-2 (Poly1305 additionally requires `__ARM_FEATURE_DSP`) under GCC/Clang; portable C implementations remain directly beside them.
- **Why it is needed:** Cortex-M4/M7/M33 have 13 general-purpose registers; delayed barrel-shifter quarter-rounds cut each ChaCha20 QR from 12 to 8 single-cycle instructions while keeping 14 of 16 state words live in registers, and `umaal` evaluates the 130-bit Poly1305 limb products without C 64-bit carry expansion. The empty `"memory"` fences around the naked calls guarantee all preceding state stores are visible before the naked call and subsequent reads reload updated state.
- **Why the asm is acceptable here:** each core is isolated in its own `naked, noinline` AAPCS function with zero mixed C/asm statements, strict unaligned-safe word `ldr`/`str` buffer access, explicit stack/register wipe on return, and a complete portable C fallback beside it.
- **Checks:** `crypto_sym_aead_test`, `sym_poly1305_splitmul_test`, full `heap-full` / `static-memory` TLS 1.3 ChaCha20-Poly1305 loopback tests, and Cortex-M4 / RV32 cross-compile verification.
- **Approved by:** pending owner sign-off for NoxTLS 0.5.50 (matches approved pattern of `DEV-DIR4.3-THUMB2-01`).

#### DEV-DIR4.3-THUMB2-01: Thumb-2 assembly cores for AES, SHA-256, SHA-512, and SHA-3 (Keccak)

- **Directive:** MISRA C:2025 Dir 4.3 (Required): assembly language shall be encapsulated and isolated (also flagged as advisory Dir 1.2 / Dir 4.2 by CodeNox for naked functions).
- **Location:**
  - `noxtls-lib/encryption/aes/noxtls_aes.c`: `noxtls_aes_encrypt_blocks_thumb2()` and `noxtls_aes_decrypt_blocks_thumb2()`;
  - `noxtls-lib/mdigest/sha256/noxtls_sha256.c`: `noxtls_sha256_compress_thumb2()` (load-use-scheduled circular 64-byte `W[0..15]` ring-buffer core with straight-line 64-byte frame wipe);
  - `noxtls-lib/mdigest/sha512/noxtls_sha512.c`: `noxtls_sha512_compress_thumb2()`;
  - `noxtls-lib/mdigest/sha3/noxtls_sha3.c`: `noxtls_sha3_keccak_f1600_thumb2()` (bit-interleaved half-plane, Theta-fused, lazy-rotation 4-round-unrolled Keccak-f[1600] core; disabled automatically when `NOXTLS_PORT_SHA3_ACCEL` is enabled).
- **Code:** `__attribute__((naked, noinline))` functions containing a single `__asm__(...)` block generated by `scripts/gen_aes_thumb2.py`, `scripts/gen_sha256_thumb2.py`, `scripts/gen_sha512_thumb2.py`, and `scripts/gen_keccak_thumb2.py`. Compiled only for 32-bit Arm Thumb-2 (ARMv7-M / ARMv8-M Mainline) under GCC/Clang when the corresponding Thumb-2 knob is enabled; every algorithm retains a complete portable C core beside it.
- **Why it is needed:** Cortex-M4/M7/M33 have 13 general-purpose registers; hand-scheduled Thumb-2 assembly keeps working state in registers, eliminates stack spills (including shrinking the SHA-256 frame from 264 B to 72 B via the circular ring buffer), folds Keccak 64-bit lane rotations into single-cycle 32-bit barrel-shifter `ror`/`eor`/`bic` instructions, and clears stack working frames before return, delivering 2–4× speedup on hot symmetric and hash primitives.
- **Why the asm is acceptable here:** each routine is completely isolated in its own `naked, noinline` function following AAPCS calling conventions with zero mixed C/asm statements (0 Dir 4.3 findings in `noxtls_sha256.c` and `noxtls_sha3.c`; only 1 advisory Dir 1.2 / Dir 4.2 per kernel), documented register allocation, explicit stack wipe on exit, and a portable C fallback selected on all other targets or when disabled.
- **Checks:** `crypto_sym_aes_test`, `crypto_sym_aes_inplace_test`, `crypto_sym_hash_test`, `crypto_sym_hash_paths_test`, `crypto_sym_wipe_test`, `pq_mlkem_kat`, `pq_mldsa_kat`, and Cortex-M4/M33 build verification.
- **Approved by:** pending owner sign-off for NoxTLS 0.5.50.

#### DEV-DIR4.3-CURVE25519-01: ARMv7E-M packed field arithmetic assembly in X25519 and Ed25519

- **Directive:** MISRA C:2025 Dir 4.3 (Required): assembly language shall be encapsulated and isolated (naked kernels are also flagged as advisory Dir 1.2 / Dir 4.2 by CodeNox).
- **Location:**
  - `noxtls-lib/pkc/x25519/noxtls_x25519.c`: four naked single-pass Thumb-2 kernels — `fe25519_cswap2_arm()`, `fe25519_add_arm()`, `fe25519_sub_arm()`, and `fe25519_mul_small_arm()` (0 Dir 4.3 findings; 4 advisory Dir 1.2 / Dir 4.2);
  - `noxtls-lib/pkc/ed25519/noxtls_ed25519_fe.c`: `fe25519_native_add()` and `fe25519_native_sub()` (4 Dir 4.3 findings);
  - `noxtls-lib/pkc/ed25519/noxtls_fe25519_armv7em.c`: naked `fe25519_mul_asm()` and `fe25519_square_asm()` (0 Dir 4.3 findings; 2 advisory Dir 1.2 / Dir 4.2; derived from public-domain `asm/noxtls_fe25519_{mul,sqr}_armv7em.S`, declared in `noxtls_fe25519_asm.h`).
- **Code:** single-pass 8-limb `adds`/`adcs`, `subs`/`sbcs`, fused constant-time `cswap2`, single-instruction `umaal` in `fe25519_mul_small_arm()`, and tightened naked Thumb-2 UMAAL product-scanning multiply/square routines. Compiled only for ARMv7E-M / ARMv8-M Mainline with DSP under GCC (`NOXTLS_X25519_USE_ARMV7EM` / `NOXTLS_ED25519_FE_USE_PACKED_ASM`); all other targets use the 5×51-bit (`__int128`) or portable 10-limb C backends.
- **Why it is needed:** keeping X25519 and Ed25519 natively in packed `uint32_t[8]` limbs on Cortex-M4/M7/M33 avoids per-multiply limb conversions, fuses Montgomery-ladder conditional swaps into a single constant-time pass, and uses constant-time `umaal` and carry-chain instructions not expressible in standard C.
- **Why the asm is acceptable here:** the X25519 and `fe25519_armv7em` routines are isolated `naked, noinline` AAPCS functions with zero mixed C/asm statements, fixed branchless instruction flow, and a single shared header (`noxtls_fe25519_asm.h`); the Ed25519 carry-chain helpers have explicit operand constraints and `"cc"`/`"memory"` clobbers, with complete portable C fallbacks beside them.
- **Checks:** `x25519_fe51_0_test`, `x25519_fe51_1_test`, `ed25519_rfc8032_test`, `ed25519_fe51_0_test`, `ed25519_fe51_1_test`, `tls13_ed25519_server`, `tls13_x25519_aes128gcm`, `x509_ed25519_fields`, and Cortex-M4/M33 build verification.
- **Approved by:** pending owner sign-off for NoxTLS 0.5.50.

#### DEV-DIR4.3-MLKEM-01: register-opacity helper and Thumb-2 DSP NTT/basemul kernels in ML-KEM

- **Directive:** MISRA C:2025 Dir 4.3 (Required): assembly language shall be encapsulated and isolated (naked kernels are also flagged as advisory Dir 1.2 / Dir 4.2 by CodeNox).
- **Location:** `noxtls-lib/pkc/mlkem/noxtls_mlkem.c`:
  - `mlkem_opaque_u32()` (1 Dir 4.3 finding);
  - six naked Thumb-2 DSP packed 2×16-bit kernels: `mlkem_poly_ntt_dsp_asm()`, `mlkem_poly_invntt_dsp_asm()`, `mlkem_poly_basemul_acc_dsp_asm()`, `mlkem_poly_basemul_acc_packed_dsp_asm()`, `mlkem_poly_reduce_dsp_asm()`, and `mlkem_poly_tomont_dsp_asm()` (6 naked functions, 7 total asm blocks flagged under Dir 1.2 / Dir 4.2).
- **Code:** `__asm__("" : "+r"(v));` in `mlkem_opaque_u32()`, plus six `__attribute__((naked, noinline))` Thumb-2 DSP kernels using `smulbb`/`smulbt`/`smultt`/`smlabb`/`smladx`/`pkhbt`/`pkhtb` over packed pairs of `int16_t` coefficients. Compiled only for little-endian 32-bit Arm Thumb-2 with `__ARM_FEATURE_DSP` under GCC/Clang (`NOXTLS_MLKEM_ARM_DSP_ASM`); all other targets use the portable C implementations directly beside them.
- **Why it is needed:** `mlkem_opaque_u32()` prevents shift-add expansion of `MLKEM_Q` / `MLKEM_QINV` / `MLKEM_BARRETT_V`, and the Arm DSP dual-16-bit instructions (`smul*`, `smladx`, `pkh*`) execute two butterfly/basemul lanes per instruction with half the memory traffic on Cortex-M4/M7/M33 — instructions not emitted from portable C99.
- **Why the asm is acceptable here:** `mlkem_opaque_u32()` emits zero instructions, and all six DSP kernels are isolated `naked, noinline` AAPCS functions with zero mixed C/asm statements, 4-byte aligned polynomial storage (`MLKEM_ALIGN4`), and complete portable C fallbacks beside them.
- **Checks:** `pq_mlkem_kat`, `pq_pqcurve_hardening`, and Cortex-M4 / RV32 cross-compile verification.
- **Approved by:** pending owner sign-off for NoxTLS 0.5.50 (matches approved patterns of `DEV-DIR4.3-FALCON-01` and `DEV-DIR4.3-THUMB2-01`).

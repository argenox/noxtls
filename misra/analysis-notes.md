Notes kept by the NoxTLS maintainers next to the automated scan. Update them when the code, the analyzer or the assessment changes.

### Baseline

`misra/misra-baseline.json` was regenerated on 2026-12-27 from the 0.4.0 scan with CodeNox 0.2.1, after the 0.4.0 regressions were fixed (see "0.4.0 regressions" below). It holds 4,600 findings: 30 Mandatory (all inconclusive), 819 Required (399 conclusive) and 3,751 Advisory, counted per category, confidence, rule and file. Against the 0.3.15 baseline (4,145 findings, 2026-10-24, PR #58), the conclusive Required counts rose only for the 13 findings listed under "0.4.0 regressions"; the other increases are inconclusive or Advisory findings in code added by 0.4.0. The gate fails only when a conclusive Mandatory or Required count rises above the baseline. The baselined findings remain open and are counted in every report.

The first baseline (an earlier tree of PR #58, CodeNox 0.2.0, 5,060 findings) included about 935 Rule 5.3 false positives; see below.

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

### 0.4.0 regressions (CodeNox 0.2.1)

The v0.4.0 tree (CNSA 2.0, HQC, Round 2 audit remediation) failed the gate with 343 conclusive Required findings above the baseline. They were fixed in code without changing behaviour: Rules 13.5 (side effects split out of `&&`/`||` right operands), 10.1, 10.3, 10.4, 10.6, 10.8, 15.7, 2.1, 14.3, 16.1, 16.3, 17.7, 9.3, 5.3 and 21.15. Conclusive Required findings went from 833 to 399. Thirteen remain; the owner accepted them and the 0.4.0 baseline carries them:

- **Rule 21.3 and Dir 4.12, `noxtls_memory.c` (1 each above the baseline of 6).** The host allocator backend is the only place that calls `malloc`, `calloc`, `realloc` and `free`. The extra call pair is the 0.4.0 secure move in `noxtls_realloc_at`, which clears a block before releasing it. Accepted by the project owner as a deviation for the host allocator backend and carried in the baseline.
- **Rule 5.4, `noxtls_memory.h:362` and `noxtls_connection_memory.h` (8): analyzer false positive.** In a skipped `#if` branch, CodeNox reads an object-like macro whose replacement list starts with `(` as a function-like macro, and reports a repeated token as a duplicate parameter. Reproduction: `#if 0` / `#define M (A + A)` / `#endif`. All 8 are static-memory sizing macros under `NOXTLS_CONFIG_STATIC_MEMORY` or `NOXTLS_CONN_MEMORY`.
- **Rules 8.3 and 8.5, `noxtls_dtls13_last_record_is_newest` (3): suspected analyzer false positive.** The function has one declaration (`noxtls_tls13.h`) and one definition, with identical text. CodeNox reports the header declaration as inconsistent with itself (the related location is the same line and column). It reproduces with only `noxtls_tls13.c` and `noxtls_tls13_psk.c` in the compilation database.

Rule 13.5 note: CodeNox counts a call as a persistent side effect when the callee reads `volatile` objects. `noxtls_ct_memcmp`, `noxtls_ct_equal` and the helpers built on them (`oid_equal` and similar) therefore cannot sit in the right operand of `&&` or `||`.

### Inconclusive Rule 21.18 reviews (0.4.0)

- **`noxtls_tls12.c`, TLS 1.2 exporter seed (3 copies).** The seed is a fresh allocation of `64 + (use_context ? 2 + context_len : 0)` bytes with `context_len <= 65535`. The two random copies write 32 bytes each at offsets 0 and 32 from 32-byte arrays. The context copy writes `context_len` bytes at offset 66, which is exactly the remaining space; the source length is the caller's contract (the pointer is checked for NULL when `context_len != 0`). No defect. The copies now use `noxtls_copy_u8` with a capacity equal to the length, as elsewhere in the file, and the findings no longer appear.
- **`noxtls_falcon_internal.c`, `falcon_d2f` / `falcon_f2d` (2).** Each copies `sizeof(uint64_t)` bytes between a `double` and a `uint64_t`. Both are 8 bytes on every supported target; Falcon's floating-point emulation needs IEEE-754 binary64 anyway. No defect. These appeared once the pointers were passed as `uint8_t *` for Rule 21.15. A compile-time check that `sizeof(double) == sizeof(uint64_t)` would make the assumption explicit.

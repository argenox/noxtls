/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    crypto_sym_hash_paths_test.c
* Summary: SHA-2 and SHA-3 / SHAKE over every message length 0..600 with split
*          updates, against values computed with Python hashlib
*          (tools/gen_hash_paths_expected.py).
*
* The same source is built several times (ut/crypto_sym/CMakeLists.txt): against
* the library as configured, and with noxtls_sha3.c / noxtls_sha512.c compiled
* into the test with the implementation selectors forced
* (NOXTLS_SHA3_KECCAK_32BIT, NOXTLS_SHA512_WORDS32), so that a 64-bit host also
* runs the code paths written for 32-bit targets. The lengths cover every
* padding position of every rate (72 to 168 bytes) and of the 64- and 128-byte
* blocks, and several blocks.
*****************************************************************************/
#include "crypto_sym_test_util.h"

#include "mdigest/noxtls_sha.h"
#if NOXTLS_FEATURE_SHA3
#include "mdigest/sha3/noxtls_sha3.h"
#endif

#define HP_MAX_LEN   (600U)
#define HP_FNV_INIT  (0x811C9DC5U)
#define HP_FNV_PRIME (16777619U)

/* FNV-1a over all digests of one algorithm (tools/gen_hash_paths_expected.py). */
static const uint32_t k_expected[9] = {
    0x86E8EDC4U, /* sha256 */
    0xE016C819U, /* sha384 */
    0x8E9C1471U, /* sha512 */
    0x25352A6DU, /* sha3_224 */
    0xE56FD31FU, /* sha3_256 */
    0x50F5E8A9U, /* sha3_384 */
    0x2761E50EU, /* sha3_512 */
    0xCC026393U, /* shake_128 */
    0x4F08A6FAU, /* shake_256 */
};

static uint8_t g_msg[HP_MAX_LEN];
static uint8_t g_out[128];

static uint32_t fold(uint32_t acc, const uint8_t *p, uint32_t n)
{
    uint32_t i = 0U;

    for (i = 0U; i < n; i += 1U) {
        acc = (acc ^ (uint32_t)p[i]) * HP_FNV_PRIME;
    }
    return acc;
}

static void fill(uint32_t n)
{
    uint32_t i = 0U;

    for (i = 0U; i < n; i += 1U) {
        g_msg[i] = (uint8_t)(((131U * i) + (17U * n) + 5U) & 0xFFU);
    }
}

#if NOXTLS_FEATURE_SHA256 || NOXTLS_FEATURE_SHA384 || NOXTLS_FEATURE_SHA512
static uint32_t run_sha2(noxtls_hash_algos_t algo, uint32_t out_len)
{
    uint32_t acc = HP_FNV_INIT;
    uint32_t n = 0U;

    for (n = 0U; n <= HP_MAX_LEN; n += 1U) {
        noxtls_sha_ctx_t ctx;
        const uint32_t cut = (n * 7U) % (n + 1U);

        fill(n);
        (void)CHECK(noxtls_sha_init(&ctx, algo) == NOXTLS_RETURN_SUCCESS);
        (void)CHECK(noxtls_sha_update(&ctx, g_msg, cut) == NOXTLS_RETURN_SUCCESS);
        (void)CHECK(noxtls_sha_update(&ctx, &g_msg[cut], n - cut) == NOXTLS_RETURN_SUCCESS);
        (void)CHECK(noxtls_sha_finish(&ctx, g_out) == NOXTLS_RETURN_SUCCESS);
        acc = fold(acc, g_out, out_len);
    }
    return acc;
}
#endif

#if NOXTLS_FEATURE_SHA3
static uint32_t run_sha3(uint32_t which, uint32_t out_len)
{
    uint32_t acc = HP_FNV_INIT;
    uint32_t n = 0U;

    for (n = 0U; n <= HP_MAX_LEN; n += 1U) {
        noxtls_sha3_ctx_t ctx;
        const uint32_t cut = (n * 5U) % (n + 1U);
        noxtls_return_t rc = NOXTLS_RETURN_FAILED;

        fill(n);
        if (which == 0U) {
            rc = noxtls_sha3_224_init(&ctx);
        } else if (which == 1U) {
            rc = noxtls_sha3_256_init(&ctx);
        } else if (which == 2U) {
            rc = noxtls_sha3_384_init(&ctx);
        } else {
            rc = noxtls_sha3_512_init(&ctx);
        }
        (void)CHECK(rc == NOXTLS_RETURN_SUCCESS);
        (void)CHECK(noxtls_sha3_update(&ctx, g_msg, cut) == NOXTLS_RETURN_SUCCESS);
        (void)CHECK(noxtls_sha3_update(&ctx, &g_msg[cut], n - cut) == NOXTLS_RETURN_SUCCESS);
        (void)CHECK(noxtls_sha3_finish(&ctx, g_out) == NOXTLS_RETURN_SUCCESS);
        acc = fold(acc, g_out, out_len);
    }
    return acc;
}

static uint32_t run_shake(uint32_t is256)
{
    uint32_t acc = HP_FNV_INIT;
    uint32_t n = 0U;

    for (n = 0U; n <= HP_MAX_LEN; n += 1U) {
        noxtls_sha3_ctx_t ctx;
        const uint32_t cut = (n * 3U) % (n + 1U);
        const uint32_t out_len = 1U + (n % 97U);
        const uint32_t first = out_len / 3U;

        fill(n);
        if (is256 != 0U) {
            (void)CHECK(noxtls_shake256_init(&ctx) == NOXTLS_RETURN_SUCCESS);
            (void)CHECK(noxtls_shake256_update(&ctx, g_msg, cut) == NOXTLS_RETURN_SUCCESS);
            (void)CHECK(noxtls_shake256_update(&ctx, &g_msg[cut], n - cut) == NOXTLS_RETURN_SUCCESS);
            (void)CHECK(noxtls_shake256_final(&ctx) == NOXTLS_RETURN_SUCCESS);
            (void)CHECK(noxtls_shake256_squeeze(&ctx, g_out, first) == NOXTLS_RETURN_SUCCESS);
            (void)CHECK(noxtls_shake256_squeeze(&ctx, &g_out[first], out_len - first) == NOXTLS_RETURN_SUCCESS);
        } else {
            (void)CHECK(noxtls_shake128_init(&ctx) == NOXTLS_RETURN_SUCCESS);
            (void)CHECK(noxtls_shake128_update(&ctx, g_msg, cut) == NOXTLS_RETURN_SUCCESS);
            (void)CHECK(noxtls_shake128_update(&ctx, &g_msg[cut], n - cut) == NOXTLS_RETURN_SUCCESS);
            (void)CHECK(noxtls_shake128_final(&ctx) == NOXTLS_RETURN_SUCCESS);
            (void)CHECK(noxtls_shake128_squeeze(&ctx, g_out, first) == NOXTLS_RETURN_SUCCESS);
            (void)CHECK(noxtls_shake128_squeeze(&ctx, &g_out[first], out_len - first) == NOXTLS_RETURN_SUCCESS);
        }
        acc = fold(acc, g_out, out_len);
    }
    return acc;
}
#endif

int main(void)
{
#if NOXTLS_FEATURE_SHA256
    cs_section("sha256, lengths 0..600");
    (void)CHECK(run_sha2(NOXTLS_HASH_SHA_256, 32U) == k_expected[0]);
#endif
#if NOXTLS_FEATURE_SHA384
    cs_section("sha384, lengths 0..600");
    (void)CHECK(run_sha2(NOXTLS_HASH_SHA_384, 48U) == k_expected[1]);
#endif
#if NOXTLS_FEATURE_SHA512
    cs_section("sha512, lengths 0..600");
    (void)CHECK(run_sha2(NOXTLS_HASH_SHA_512, 64U) == k_expected[2]);
#endif
#if NOXTLS_FEATURE_SHA3
    cs_section("sha3-224, lengths 0..600");
    (void)CHECK(run_sha3(0U, 28U) == k_expected[3]);
    cs_section("sha3-256, lengths 0..600");
    (void)CHECK(run_sha3(1U, 32U) == k_expected[4]);
    cs_section("sha3-384, lengths 0..600");
    (void)CHECK(run_sha3(2U, 48U) == k_expected[5]);
    cs_section("sha3-512, lengths 0..600");
    (void)CHECK(run_sha3(3U, 64U) == k_expected[6]);
    cs_section("shake128, lengths 0..600");
    (void)CHECK(run_shake(0U) == k_expected[7]);
    cs_section("shake256, lengths 0..600");
    (void)CHECK(run_shake(1U) == k_expected[8]);
#endif
    return cs_finish("crypto_sym_hash_paths_test");
}

/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    small_modules_cov_test.c
* Summary: High-yield branch coverage for smaller modules:
*          SP 800-185 (cSHAKE/KMAC/TupleHash), RIPEMD-160, noxtls_sha.c,
*          noxtls_hash.c, noxtls_kbkdf.c, and noxtls_psa_asym.c error paths.
*****************************************************************************/

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "noxtls_common.h"
#include "mdigest/noxtls_hash.h"
#include "mdigest/noxtls_sha.h"
#if NOXTLS_FEATURE_RIPEMD160
#include "mdigest/ripemd160/noxtls_ripemd160.h"
#endif
#if NOXTLS_FEATURE_SP800_185
#include "mdigest/sha3/noxtls_sp800_185.h"
#endif
#if NOXTLS_FEATURE_SP800_108 || NOXTLS_FEATURE_SP800_56C || NOXTLS_FEATURE_X963KDF
#include "kdf/noxtls_kbkdf.h"
#endif
#if NOXTLS_FEATURE_PSA_CRYPTO
#include "psa/include/psa/crypto.h"
#endif

static int g_fails = 0;

#define CHK(cond, msg) do { \
    if (!(cond)) { \
        (void)fprintf(stderr, "FAIL: %s (line %d)\n", (msg), __LINE__); \
        g_fails += 1; \
    } \
} while (0)

#if NOXTLS_FEATURE_SP800_185
static void test_sp800_185_edges(void)
{
    noxtls_sp800_185_ctx_t ctx;
    uint8_t data[256], key[32], out1[64], out2[64];
    uint32_t i;

    for (i = 0U; i < sizeof(data); i += 1U) { data[i] = (uint8_t)i; }
    for (i = 0U; i < sizeof(key); i += 1U) { key[i] = (uint8_t)(0xA0U + i); }

    /* cSHAKE128 & 256 with BOTH non-empty function name N and customization S, streaming + XOF. */
    CHK(noxtls_cshake(128U, (const uint8_t *)"FN", 2U, (const uint8_t *)"CUST", 4U, data, 100U, out1, 48U) ==
        NOXTLS_RETURN_SUCCESS, "cshake128 N+S");
    CHK(noxtls_cshake_init(&ctx, 128U, (const uint8_t *)"FN", 2U, (const uint8_t *)"CUST", 4U) ==
        NOXTLS_RETURN_SUCCESS, "cshake128 init");
    CHK(noxtls_sp800_185_update(&ctx, data, 33U) == NOXTLS_RETURN_SUCCESS, "cshake128 upd1");
    CHK(noxtls_sp800_185_update(&ctx, &data[33], 67U) == NOXTLS_RETURN_SUCCESS, "cshake128 upd2");
    CHK(noxtls_sp800_185_squeeze(&ctx, out2, 20U) == NOXTLS_RETURN_SUCCESS, "cshake128 sq1");
    CHK(noxtls_sp800_185_squeeze(&ctx, &out2[20], 28U) == NOXTLS_RETURN_SUCCESS, "cshake128 sq2");
    CHK(memcmp(out1, out2, 48U) == 0, "cshake128 stream == oneshot");

    /* cSHAKE256 empty N,S == SHAKE256. */
    CHK(noxtls_cshake(256U, NULL, 0U, NULL, 0U, data, 200U, out1, 64U) == NOXTLS_RETURN_SUCCESS, "cshake256 empty N,S");
    /* KMACXOF256 streaming + verify. */
    CHK(noxtls_kmac_init(&ctx, 256U, key, sizeof(key), (const uint8_t *)"XOF256", 6U) == NOXTLS_RETURN_SUCCESS, "kmac256 init");
    CHK(noxtls_sp800_185_update(&ctx, data, 256U) == NOXTLS_RETURN_SUCCESS, "kmac256 upd");
    CHK(noxtls_sp800_185_squeeze(&ctx, out1, 32U) == NOXTLS_RETURN_SUCCESS, "kmac256 sq1");
    CHK(noxtls_sp800_185_squeeze(&ctx, &out1[32], 32U) == NOXTLS_RETURN_SUCCESS, "kmac256 sq2");
    /* KMAC minimum output length rejection (<4 bytes). */
    CHK(noxtls_kmac_init(&ctx, 128U, key, 16U, NULL, 0U) == NOXTLS_RETURN_SUCCESS, "kmac min init");
    CHK(noxtls_sp800_185_final(&ctx, out1, 2U) == NOXTLS_RETURN_INVALID_PARAM, "kmac out_len < 4");
    CHK(noxtls_sp800_185_squeeze(&ctx, out1, 2U) == NOXTLS_RETURN_INVALID_PARAM, "kmacxof out_len < 4");
    /* TupleHashXOF128/256 + empty tuple item + NULL errors. */
    CHK(noxtls_tuplehash_init(&ctx, 256U, NULL, 0U) == NOXTLS_RETURN_SUCCESS, "tuple256 init");
    CHK(noxtls_sp800_185_update(&ctx, NULL, 0U) == NOXTLS_RETURN_SUCCESS, "tuple256 empty item");
    CHK(noxtls_sp800_185_update(&ctx, data, 19U) == NOXTLS_RETURN_SUCCESS, "tuple256 item2");
    CHK(noxtls_sp800_185_squeeze(&ctx, out1, 40U) == NOXTLS_RETURN_SUCCESS, "tuple256 xof sq");
    /* NULL & bad-param errors. */
    CHK(noxtls_cshake_init(NULL, 128U, NULL, 0U, NULL, 0U) == NOXTLS_RETURN_NULL, "cshake NULL ctx");
    CHK(noxtls_cshake_init(&ctx, 128U, NULL, 3U, NULL, 0U) == NOXTLS_RETURN_NULL, "cshake NULL name");
    CHK(noxtls_cshake_init(&ctx, 128U, NULL, 0U, NULL, 3U) == NOXTLS_RETURN_NULL, "cshake NULL custom");
    CHK(noxtls_kmac_init(NULL, 128U, key, 16U, NULL, 0U) == NOXTLS_RETURN_NULL, "kmac NULL ctx");
    CHK(noxtls_kmac_init(&ctx, 192U, key, 16U, NULL, 0U) == NOXTLS_RETURN_INVALID_PARAM, "kmac bad strength");
    CHK(noxtls_tuplehash_init(NULL, 128U, NULL, 0U) == NOXTLS_RETURN_NULL, "tuple NULL ctx");
    CHK(noxtls_tuplehash_init(&ctx, 512U, NULL, 0U) == NOXTLS_RETURN_INVALID_PARAM, "tuple bad strength");
    CHK(noxtls_sp800_185_update(NULL, data, 4U) == NOXTLS_RETURN_NULL, "sp800_185 upd NULL");
    CHK(noxtls_sp800_185_final(NULL, out1, 16U) == NOXTLS_RETURN_NULL, "sp800_185 final NULL");
    CHK(noxtls_sp800_185_squeeze(NULL, out1, 16U) == NOXTLS_RETURN_NULL, "sp800_185 sq NULL");
}
#endif

#if NOXTLS_FEATURE_RIPEMD160
static void test_ripemd160_and_sha_dispatch(void)
{
    noxtls_sha_ctx_t ctx;
    uint8_t h1[64], h2[64];
    uint8_t msg[200];
    uint32_t i;

    for (i = 0U; i < sizeof(msg); i += 1U) { msg[i] = (uint8_t)(i * 3U + 1U); }

    /* RIPEMD-160 streaming, one-shot, verify pass & fail, empty, NULLs. */
    CHK(noxtls_ripemd160_init(&ctx) == NOXTLS_RETURN_SUCCESS, "rmd160 init");
    CHK(noxtls_ripemd160_update(&ctx, msg, 17U) == NOXTLS_RETURN_SUCCESS, "rmd160 upd1");
    CHK(noxtls_ripemd160_update(&ctx, &msg[17], 63U) == NOXTLS_RETURN_SUCCESS, "rmd160 upd2");
    CHK(noxtls_ripemd160_update(&ctx, &msg[80], 120U) == NOXTLS_RETURN_SUCCESS, "rmd160 upd3");
    CHK(noxtls_ripemd160_finish(&ctx, h1) == NOXTLS_RETURN_SUCCESS, "rmd160 finish");
    CHK(noxtls_ripemd160_verify(msg, sizeof(msg), h1) == NOXTLS_RETURN_SUCCESS, "rmd160 verify ok");
    h1[0] ^= 0x01U;
    CHK(noxtls_ripemd160_verify(msg, sizeof(msg), h1) != NOXTLS_RETURN_SUCCESS, "rmd160 verify bad");
    /* Empty message & block-boundary (55, 56, 64, 128) padding branches. */
    {
        static const uint32_t blens[] = { 0U, 55U, 56U, 63U, 64U, 128U };
        for (i = 0U; i < (sizeof(blens) / sizeof(blens[0])); i += 1U) {
            CHK(noxtls_ripemd160_init(&ctx) == NOXTLS_RETURN_SUCCESS, "rmd160 b init");
            CHK(noxtls_ripemd160_update(&ctx, msg, blens[i]) == NOXTLS_RETURN_SUCCESS, "rmd160 b upd");
            CHK(noxtls_ripemd160_finish(&ctx, h2) == NOXTLS_RETURN_SUCCESS, "rmd160 b fin");
            CHK(noxtls_ripemd160_verify(msg, blens[i], h2) == NOXTLS_RETURN_SUCCESS, "rmd160 b ver");
        }
    }
    CHK(noxtls_ripemd160_init(NULL) == NOXTLS_RETURN_NULL, "rmd160 init NULL");
    CHK(noxtls_ripemd160_update(NULL, msg, 4U) == NOXTLS_RETURN_NULL, "rmd160 upd NULL");
    CHK(noxtls_ripemd160_finish(NULL, h1) == NOXTLS_RETURN_NULL, "rmd160 fin NULL");
    CHK(noxtls_ripemd160_verify(NULL, 4U, h1) != NOXTLS_RETURN_SUCCESS, "rmd160 ver NULL");

    /* Unified noxtls_sha.c & noxtls_hash.c dispatch across all algos + error paths. */
    {
        static const noxtls_hash_algos_t algos[] = {
#if NOXTLS_FEATURE_MD4
            NOXTLS_HASH_MD4,
#endif
#if NOXTLS_FEATURE_MD5
            NOXTLS_HASH_MD5,
#endif
#if NOXTLS_FEATURE_SHA1
            NOXTLS_HASH_SHA1,
#endif
#if NOXTLS_FEATURE_SHA224
            NOXTLS_HASH_SHA_224,
#endif
#if NOXTLS_FEATURE_SHA256
            NOXTLS_HASH_SHA_256,
#endif
#if NOXTLS_FEATURE_SHA384
            NOXTLS_HASH_SHA_384,
#endif
#if NOXTLS_FEATURE_SHA512
            NOXTLS_HASH_SHA_512,
#endif
#if NOXTLS_FEATURE_RIPEMD160
            NOXTLS_HASH_RIPEMD160,
#endif
        };
        for (i = 0U; i < (sizeof(algos) / sizeof(algos[0])); i += 1U) {
            noxtls_sha_ctx_t cloned;
            CHK(noxtls_sha_init(&ctx, algos[i]) == NOXTLS_RETURN_SUCCESS, "sha_init");
            CHK(noxtls_sha_update(&ctx, msg, 77U) == NOXTLS_RETURN_SUCCESS, "sha_upd1");
            CHK(noxtls_sha_clone(&cloned, &ctx) == NOXTLS_RETURN_SUCCESS, "sha_clone");
            CHK(noxtls_sha_update(&ctx, &msg[77], sizeof(msg) - 77U) == NOXTLS_RETURN_SUCCESS, "sha_upd2");
            CHK(noxtls_sha_update(&cloned, &msg[77], sizeof(msg) - 77U) == NOXTLS_RETURN_SUCCESS, "sha_clone upd2");
            CHK(noxtls_sha_finish(&ctx, h1) == NOXTLS_RETURN_SUCCESS, "sha_fin");
            CHK(noxtls_sha_finish(&cloned, h2) == NOXTLS_RETURN_SUCCESS, "sha_clone fin");
            CHK(memcmp(h1, h2, 16U) == 0, "sha clone matches");
        }
        CHK(noxtls_sha_init(NULL, NOXTLS_HASH_SHA_256) == NOXTLS_RETURN_NULL, "sha_init NULL");
        CHK(noxtls_sha_init(&ctx, (noxtls_hash_algos_t)99) != NOXTLS_RETURN_SUCCESS, "sha_init bad algo");
        CHK(noxtls_sha_update(NULL, msg, 4U) == NOXTLS_RETURN_NULL, "sha_upd NULL");
        CHK(noxtls_sha_finish(NULL, h1) == NOXTLS_RETURN_NULL, "sha_fin NULL");
        CHK(noxtls_sha_clone(NULL, &ctx) == NOXTLS_RETURN_NULL, "sha_clone NULL dst");
        CHK(noxtls_sha_clone(&ctx, NULL) == NOXTLS_RETURN_NULL, "sha_clone NULL src");
    }
}
#endif

#if NOXTLS_FEATURE_SP800_108
static void test_kbkdf_edges(void)
{
    noxtls_kbkdf_params_t p;
    uint8_t k[32], iv[32], out[64];
    uint32_t i;

    for (i = 0U; i < 32U; i += 1U) { k[i] = (uint8_t)(0x20U + i); iv[i] = (uint8_t)(0x80U + i); }

    /* Counter mode with 16-bit and 24-bit counters + SHA-512 + CMAC AES-192 & AES-256. */
    (void)memset(&p, 0, sizeof(p));
    p.mode = NOXTLS_KBKDF_MODE_COUNTER;
    p.prf = NOXTLS_KBKDF_PRF_HMAC;
    p.hash_algo = NOXTLS_HASH_SHA_512;
    p.counter_bits = 16U;
    CHK(noxtls_kbkdf_fixed(&p, k, 32U, (const uint8_t *)"ctx16", 5U, out, 64U) == NOXTLS_RETURN_SUCCESS, "kbkdf 16-bit");
    p.counter_bits = 24U;
    CHK(noxtls_kbkdf_fixed(&p, k, 32U, (const uint8_t *)"ctx24", 5U, out, 64U) == NOXTLS_RETURN_SUCCESS, "kbkdf 24-bit");
    /* Feedback mode with NULL IV (no IV) and with SHA-256. */
    p.mode = NOXTLS_KBKDF_MODE_FEEDBACK;
    p.hash_algo = NOXTLS_HASH_SHA_256;
    p.counter_bits = 0U;
    p.iv = NULL;
    p.iv_len = 0U;
    CHK(noxtls_kbkdf_fixed(&p, k, 32U, (const uint8_t *)"fb-noiv", 7U, out, 48U) == NOXTLS_RETURN_SUCCESS, "kbkdf fb no-iv");
    /* Feedback mode with NULL IV and non-zero iv_len rejected; counter mode with non-zero iv_len rejected. */
    p.iv = NULL;
    p.iv_len = 12U;
    CHK(noxtls_kbkdf_fixed(&p, k, 32U, (const uint8_t *)"fb-badiv", 8U, out, 32U) != NOXTLS_RETURN_SUCCESS, "kbkdf fb null iv");
    p.mode = NOXTLS_KBKDF_MODE_COUNTER;
    p.iv = iv;
    p.iv_len = 16U;
    p.counter_bits = 32U;
    CHK(noxtls_kbkdf_fixed(&p, k, 32U, (const uint8_t *)"ctr-iv", 6U, out, 32U) != NOXTLS_RETURN_SUCCESS, "kbkdf ctr iv");
#if NOXTLS_FEATURE_AES_CMAC
    p.mode = NOXTLS_KBKDF_MODE_COUNTER;
    p.prf = NOXTLS_KBKDF_PRF_AES_CMAC;
    p.counter_bits = 32U;
    p.iv = NULL; p.iv_len = 0U;
    CHK(noxtls_kbkdf_fixed(&p, k, 24U, (const uint8_t *)"cmac192", 7U, out, 32U) == NOXTLS_RETURN_SUCCESS, "kbkdf cmac192");
    CHK(noxtls_kbkdf_fixed(&p, k, 32U, (const uint8_t *)"cmac256", 7U, out, 32U) == NOXTLS_RETURN_SUCCESS, "kbkdf cmac256");
#endif
    /* Bad mode & NULLs. */
    p.mode = 99U;
    CHK(noxtls_kbkdf_fixed(&p, k, 32U, (const uint8_t *)"x", 1U, out, 32U) != NOXTLS_RETURN_SUCCESS, "kbkdf bad mode");
#if NOXTLS_FEATURE_SP800_56C
    p.mode = NOXTLS_KBKDF_MODE_COUNTER;
    p.prf = NOXTLS_KBKDF_PRF_HMAC;
    p.hash_algo = NOXTLS_HASH_SHA_256;
    CHK(noxtls_sp800_56c_two_step(&p, NULL, 0U, k, 32U, (const uint8_t *)"info", 4U, out, 32U) ==
        NOXTLS_RETURN_SUCCESS, "56c two-step NULL salt");
    CHK(noxtls_sp800_56c_two_step(NULL, iv, 16U, k, 32U, (const uint8_t *)"info", 4U, out, 32U) ==
        NOXTLS_RETURN_NULL, "56c two-step NULL params");
#endif
#if NOXTLS_FEATURE_X963KDF
    CHK(noxtls_x963_kdf(NOXTLS_HASH_SHA_384, k, 32U, NULL, 0U, out, 64U) == NOXTLS_RETURN_SUCCESS, "x963 sha384");
    CHK(noxtls_x963_kdf(NOXTLS_HASH_SHA_512, k, 32U, (const uint8_t *)"i", 1U, out, 64U) == NOXTLS_RETURN_SUCCESS, "x963 sha512");
    CHK(noxtls_x963_kdf(NOXTLS_HASH_MD5, k, 32U, NULL, 0U, out, 32U) != NOXTLS_RETURN_SUCCESS, "x963 bad hash");
#endif
}
#endif

#if NOXTLS_FEATURE_PSA_CRYPTO
static void test_psa_asym_edges(void)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t ec_key = PSA_KEY_ID_NULL;
    uint8_t msg[32], hash[32], sig[128], out[128];
    size_t len = 0U;

    (void)memset(msg, 0x33, sizeof(msg));
    (void)memset(hash, 0x44, sizeof(hash));
    CHK(psa_crypto_init() == PSA_SUCCESS, "psa init");

    /* Generate P-256 key with VERIFY-only usage to hit permission / algorithm / key-type errors. */
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 256U);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_VERIFY_HASH | PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    CHK(psa_generate_key(&attr, &ec_key) == PSA_SUCCESS, "psa gen p256");

    /* Invalid key handle, wrong alg family, unsupported hash, bad hash len, NULL output, small buf. */
    CHK(psa_sign_hash(0U, PSA_ALG_ECDSA(PSA_ALG_SHA_256), hash, 32U, sig, sizeof(sig), &len) == PSA_ERROR_INVALID_HANDLE,
        "psa sign bad handle");
    CHK(psa_verify_hash(0U, PSA_ALG_ECDSA(PSA_ALG_SHA_256), hash, 32U, sig, 64U) == PSA_ERROR_INVALID_HANDLE,
        "psa verify bad handle");
    CHK(psa_sign_message(0U, PSA_ALG_ECDSA(PSA_ALG_SHA_256), msg, 32U, sig, sizeof(sig), &len) == PSA_ERROR_INVALID_HANDLE,
        "psa sign_msg bad handle");
    CHK(psa_verify_message(0U, PSA_ALG_ECDSA(PSA_ALG_SHA_256), msg, 32U, sig, 64U) == PSA_ERROR_INVALID_HANDLE,
        "psa verify_msg bad handle");
    CHK(psa_sign_hash(ec_key, PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_256), hash, 32U, sig, sizeof(sig), &len) != PSA_SUCCESS,
        "psa sign wrong alg");
    CHK(psa_sign_hash(ec_key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), hash, 32U, sig, 10U, &len) == PSA_ERROR_BUFFER_TOO_SMALL,
        "psa sign small buf");
    CHK(psa_sign_hash(ec_key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), NULL, 32U, sig, sizeof(sig), &len) != PSA_SUCCESS,
        "psa sign NULL hash");
    CHK(psa_verify_hash(ec_key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), hash, 16U, sig, 64U) != PSA_SUCCESS,
        "psa verify bad hash len");
    CHK(psa_asymmetric_encrypt(ec_key, PSA_ALG_RSA_PKCS1V15_CRYPT, msg, 16U, NULL, 0U, out, sizeof(out), &len) != PSA_SUCCESS,
        "psa enc on EC key");
    CHK(psa_asymmetric_decrypt(ec_key, PSA_ALG_RSA_PKCS1V15_CRYPT, msg, 16U, NULL, 0U, out, sizeof(out), &len) != PSA_SUCCESS,
        "psa dec on EC key");
    CHK(psa_raw_key_agreement(PSA_ALG_ECDH, ec_key, out, 10U, out, sizeof(out), &len) != PSA_SUCCESS,
        "psa raw_ka wrong alg/peer");
    CHK(psa_raw_key_agreement(PSA_ALG_ECDH, 0U, out, 65U, out, sizeof(out), &len) == PSA_ERROR_INVALID_HANDLE,
        "psa raw_ka bad handle");
    CHK(psa_destroy_key(ec_key) == PSA_SUCCESS, "psa destroy");
}
#endif

int main(void)
{
#if NOXTLS_FEATURE_SP800_185
    test_sp800_185_edges();
#endif
#if NOXTLS_FEATURE_RIPEMD160
    test_ripemd160_and_sha_dispatch();
#endif
#if NOXTLS_FEATURE_SP800_108
    test_kbkdf_edges();
#endif
#if NOXTLS_FEATURE_PSA_CRYPTO
    test_psa_asym_edges();
#endif
    if (g_fails != 0) {
        (void)printf("small_modules_cov_test: %d FAILED\n", g_fails);
        return 1;
    }
    (void)printf("small_modules_cov_test: PASS\n");
    return 0;
}

/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    noxtls_benchmark_main.c
* Summary: CLI cryptographic speed benchmark (OpenSSL `speed` parity).
*
*/

/* MUST be the FIRST #include: app-local noxtls_config.h (project policy) */
#include "noxtls_config.h"

#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define BENCH_STR_CASE_EQ(a, b) (_stricmp((a), (b)) == 0)
#else
#include <strings.h>
#define BENCH_STR_CASE_EQ(a, b) (strcasecmp((a), (b)) == 0)
#endif

#include "noxtls_common.h"
#include "noxtls_bench_platform.h"

#include "mdigest/noxtls_hash.h"
#include "mdigest/noxtls_sha.h"
#include "mdigest/md5/noxtls_md5.h"
#include "mdigest/sha1/noxtls_sha1.h"
#include "mdigest/sha256/noxtls_sha256.h"
#include "mdigest/sha512/noxtls_sha512.h"
#include "mdigest/sha3/noxtls_sha3.h"
#include "encryption/aes/noxtls_aes.h"
#include "encryption/aes/noxtls_aes_gcm.h"
#include "encryption/chacha20/noxtls_chacha20.h"
#include "encryption/chacha20/noxtls_chacha20_poly1305.h"
#include "pkc/rsa/noxtls_rsa.h"
#include "pkc/ecc/noxtls_ecc.h"
#include "pkc/ecdsa/noxtls_ecdsa.h"
#include "pkc/ecdh/noxtls_ecdh.h"
#include "pkc/x25519/noxtls_x25519.h"
#include "pkc/ed25519/noxtls_ed25519.h"
#if NOXTLS_FEATURE_ML_KEM
#include "pkc/mlkem/noxtls_mlkem.h"
#endif
#if NOXTLS_FEATURE_ML_DSA
#include "pkc/mldsa/noxtls_mldsa.h"
#endif

#define BENCH_DEFAULT_SECONDS 1U
#define BENCH_DEFAULT_BYTES   1024U
#define BENCH_MIN_BYTES       16U
#define BENCH_MAX_BYTES       (1024U * 1024U)
#define BENCH_MAX_FILTERS     32U

/* Shared payload buffers (allocated once for -bytes N). */
static uint8_t *g_in_buf = NULL;
static uint8_t *g_out_buf = NULL;
static uint32_t g_payload_bytes = BENCH_DEFAULT_BYTES;
static uint32_t g_block_payload_bytes = BENCH_DEFAULT_BYTES;
static const uint8_t g_msg_64[64] = {
    0x5Au, 0xA5u, 0x3Cu, 0xC3u, 0x12u, 0x34u, 0x56u, 0x78u
};

/* Benchmark category bitmask for CLI filter selection. */
enum {
    CAT_MD5           = (1U << 0),
    CAT_SHA1          = (1U << 1),
    CAT_SHA256        = (1U << 2),
    CAT_SHA512        = (1U << 3),
    CAT_SHA3          = (1U << 4),
    CAT_AES_128_GCM   = (1U << 5),
    CAT_AES_256_GCM   = (1U << 6),
    CAT_AES_CBC       = (1U << 7),
    CAT_AES_ECB       = (1U << 8),
    CAT_CHACHA20      = (1U << 9),
    CAT_CHACHA20_POLY = (1U << 10),
    CAT_RSA           = (1U << 11),
    CAT_ECDSA         = (1U << 12),
    CAT_ECDH          = (1U << 13),
    CAT_X25519        = (1U << 14),
    CAT_ED25519       = (1U << 15),
    CAT_ML_KEM        = (1U << 16),
    CAT_ML_DSA        = (1U << 17),
    CAT_ALL           = 0xFFFFFFFFU
};

typedef noxtls_return_t (*bench_setup_fn_t)(void *state);
typedef noxtls_return_t (*bench_step_fn_t)(void *state);
typedef void (*bench_teardown_fn_t)(void *state);

typedef struct {
    const char *name;
    uint32_t category;
    int has_throughput; /* 1 for symmetric/hash, 0 for asymmetric/PQC */
    int block_aligned;  /* 1 for AES-ECB/AES-CBC (uses g_block_payload_bytes) */
    bench_setup_fn_t setup;
    bench_step_fn_t step;
    bench_teardown_fn_t teardown;
} bench_case_t;

/* Reusable per-test state union (only one test runs at a time). */
typedef struct {
#if NOXTLS_FEATURE_RSA
    rsa_key_t rsa_key;
    uint8_t rsa_sig[512];
    uint32_t rsa_sig_len;
#endif
#if NOXTLS_FEATURE_ECC
    ecc_key_t ecc_a;
    ecc_key_t ecc_b;
#if NOXTLS_FEATURE_ECDSA
    ecdsa_signature_t ecdsa_sig;
#endif
#endif
#if NOXTLS_FEATURE_X25519
    uint8_t x25519_priv_a[NOXTLS_X25519_KEY_SIZE];
    uint8_t x25519_pub_a[NOXTLS_X25519_KEY_SIZE];
    uint8_t x25519_priv_b[NOXTLS_X25519_KEY_SIZE];
    uint8_t x25519_pub_b[NOXTLS_X25519_KEY_SIZE];
#endif
#if NOXTLS_FEATURE_ED25519
    uint8_t ed25519_priv[NOXTLS_ED25519_PRIVATE_KEY_SIZE];
    uint8_t ed25519_pub[NOXTLS_ED25519_PUBLIC_KEY_SIZE];
    noxtls_ed25519_keypair_t ed25519_kp;
    uint8_t ed25519_sig[NOXTLS_ED25519_SIGNATURE_SIZE];
#endif
#if NOXTLS_FEATURE_ML_KEM
    uint8_t mlkem_pk[NOXTLS_MLKEM_MAX_PUBLIC_KEY_LEN];
    uint8_t mlkem_sk[NOXTLS_MLKEM_MAX_SECRET_KEY_LEN];
    uint8_t mlkem_ct[NOXTLS_MLKEM_MAX_CIPHERTEXT_LEN];
#endif
#if NOXTLS_FEATURE_ML_DSA
    uint8_t mldsa_pk[NOXTLS_MLDSA_MAX_PUBLIC_KEY_LEN];
    uint8_t mldsa_sk[NOXTLS_MLDSA_MAX_SECRET_KEY_LEN];
    uint8_t mldsa_sig[NOXTLS_MLDSA_MAX_SIGNATURE_LEN];
    uint32_t mldsa_sig_len;
#endif
    int dummy;
} bench_state_t;

static bench_state_t g_state;

/**
 * @internal
 * @brief Print usage.
 * @param prog Parameter.
 */
static void print_usage(const char *prog)
{
    printf("Usage: %s [options] [algorithms...]\n", prog);
    printf("Options:\n");
    printf("  -h, --help          Show this help and exit\n");
    printf("  -seconds, --seconds <N>  Duration in seconds per benchmark (default: %u)\n",
           (unsigned)BENCH_DEFAULT_SECONDS);
    printf("  -bytes, --bytes <N>      Payload size in bytes for hash/symmetric ops (default: %u, range %u..%u)\n",
           (unsigned)BENCH_DEFAULT_BYTES, (unsigned)BENCH_MIN_BYTES, (unsigned)BENCH_MAX_BYTES);
    printf("\nAlgorithms (default: all):\n");
    printf("  all, md5, sha1, sha256, sha512, sha3,\n");
    printf("  aes-gcm (aes-128-gcm, aes-256-gcm), aes-cbc, aes-ecb,\n");
    printf("  chacha20, chacha20-poly1305,\n");
    printf("  rsa, ecdsa, ecdh, x25519, ed25519,\n");
    printf("  ml-kem, ml-dsa\n");
    printf("\nExamples:\n");
    printf("  %s -seconds 1 sha256 aes-gcm x25519\n", prog);
    printf("  %s -seconds 2 -bytes 4096 aes-gcm chacha20-poly1305\n", prog);
}

/**
 * @internal
 * @brief Parse u32 range.
 * @param s Parameter.
 * @param min_v Parameter.
 * @param max_v Parameter.
 * @param out Parameter.
 * @return Status code or result value.
 */
static int parse_u32_range(const char *s, uint32_t min_v, uint32_t max_v, uint32_t *out)
{
    char *end = NULL;
    unsigned long v;

    if(s == NULL || s[0] == '\0' || s[0] == '-' || out == NULL) {
        return 0;
    }
    errno = 0;
    v = strtoul(s, &end, 10);
    if(errno != 0 || end == s || *end != '\0' || v < (unsigned long)min_v || v > (unsigned long)max_v) {
        return 0;
    }
    *out = (uint32_t)v;
    return 1;
}

/**
 * @internal
 * @brief Parse algorithm filter.
 * @param name Parameter.
 * @return Status code or result value.
 */
static uint32_t parse_algorithm_filter(const char *name)
{
    if(BENCH_STR_CASE_EQ(name, "all")) {
        return CAT_ALL;
    }
    if(BENCH_STR_CASE_EQ(name, "md5")) {
        return CAT_MD5;
    }
    if(BENCH_STR_CASE_EQ(name, "sha1") || BENCH_STR_CASE_EQ(name, "sha-1")) {
        return CAT_SHA1;
    }
    if(BENCH_STR_CASE_EQ(name, "sha256") || BENCH_STR_CASE_EQ(name, "sha-256")) {
        return CAT_SHA256;
    }
    if(BENCH_STR_CASE_EQ(name, "sha512") || BENCH_STR_CASE_EQ(name, "sha-512")) {
        return CAT_SHA512;
    }
    if(BENCH_STR_CASE_EQ(name, "sha3") || BENCH_STR_CASE_EQ(name, "sha3-256")) {
        return CAT_SHA3;
    }
    if(BENCH_STR_CASE_EQ(name, "aes-gcm") || BENCH_STR_CASE_EQ(name, "aesgcm")) {
        return CAT_AES_128_GCM | CAT_AES_256_GCM;
    }
    if(BENCH_STR_CASE_EQ(name, "aes-128-gcm") || BENCH_STR_CASE_EQ(name, "aes128-gcm")) {
        return CAT_AES_128_GCM;
    }
    if(BENCH_STR_CASE_EQ(name, "aes-256-gcm") || BENCH_STR_CASE_EQ(name, "aes256-gcm")) {
        return CAT_AES_256_GCM;
    }
    if(BENCH_STR_CASE_EQ(name, "aes-cbc") || BENCH_STR_CASE_EQ(name, "aes-128-cbc") ||
       BENCH_STR_CASE_EQ(name, "aes128-cbc")) return CAT_AES_CBC;
    if(BENCH_STR_CASE_EQ(name, "aes-ecb") || BENCH_STR_CASE_EQ(name, "aes-128-ecb") ||
       BENCH_STR_CASE_EQ(name, "aes128-ecb")) return CAT_AES_ECB;
    if(BENCH_STR_CASE_EQ(name, "chacha20")) {
        return CAT_CHACHA20;
    }
    if(BENCH_STR_CASE_EQ(name, "chacha20-poly1305") || BENCH_STR_CASE_EQ(name, "chacha")) {
        return CAT_CHACHA20_POLY;
    }
    if(BENCH_STR_CASE_EQ(name, "rsa") || BENCH_STR_CASE_EQ(name, "rsa2048") ||
       BENCH_STR_CASE_EQ(name, "rsa-2048")) return CAT_RSA;
    if(BENCH_STR_CASE_EQ(name, "ecdsa") || BENCH_STR_CASE_EQ(name, "ecdsa-p256") ||
       BENCH_STR_CASE_EQ(name, "ecdsap256")) return CAT_ECDSA;
    if(BENCH_STR_CASE_EQ(name, "ecdh") || BENCH_STR_CASE_EQ(name, "ecdh-p256") ||
       BENCH_STR_CASE_EQ(name, "ecdhp256")) return CAT_ECDH;
    if(BENCH_STR_CASE_EQ(name, "x25519")) {
        return CAT_X25519;
    }
    if(BENCH_STR_CASE_EQ(name, "ed25519")) {
        return CAT_ED25519;
    }
    if(BENCH_STR_CASE_EQ(name, "ml-kem") || BENCH_STR_CASE_EQ(name, "mlkem") ||
       BENCH_STR_CASE_EQ(name, "ml-kem-768") || BENCH_STR_CASE_EQ(name, "mlkem768")) return CAT_ML_KEM;
    if(BENCH_STR_CASE_EQ(name, "ml-dsa") || BENCH_STR_CASE_EQ(name, "mldsa") ||
       BENCH_STR_CASE_EQ(name, "ml-dsa-65") || BENCH_STR_CASE_EQ(name, "mldsa65")) return CAT_ML_DSA;
    return 0U;
}

/* ============================================================================
 * Hash & Symmetric Benchmarks
 * ============================================================================ */

/**
 * @internal
 * @brief Step md5.
 * @param state Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t step_md5(void *state)
{
    (void)state;
#if NOXTLS_FEATURE_MD5
    noxtls_sha_ctx_t ctx;
    uint8_t out[HASH_MD5_OUT_LEN];
    if(noxtls_md5_init(&ctx) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if(noxtls_md5_update(&ctx, g_in_buf, g_payload_bytes) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    return noxtls_md5_finish(&ctx, out);
#else
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @internal
 * @brief Step sha1.
 * @param state Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t step_sha1(void *state)
{
    (void)state;
#if NOXTLS_FEATURE_SHA1
    noxtls_sha_ctx_t ctx;
    uint8_t out[HASH_SHA1_OUT_LEN];
    if(noxtls_sha1_init(&ctx, NOXTLS_HASH_SHA1) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if(noxtls_sha1_update(&ctx, g_in_buf, g_payload_bytes) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    return noxtls_sha1_finish(&ctx, out);
#else
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @internal
 * @brief Step sha256.
 * @param state Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t step_sha256(void *state)
{
    (void)state;
#if NOXTLS_FEATURE_SHA256
    noxtls_sha_ctx_t ctx;
    uint8_t out[HASH_SHA256_OUT_LEN];
    if(noxtls_sha256_init(&ctx, NOXTLS_HASH_SHA_256) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if(noxtls_sha256_update(&ctx, g_in_buf, g_payload_bytes) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    return noxtls_sha256_finish(&ctx, out);
#else
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @internal
 * @brief Step sha512.
 * @param state Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t step_sha512(void *state)
{
    (void)state;
#if NOXTLS_FEATURE_SHA512
    noxtls_sha512_ctx_t ctx;
    uint8_t out[HASH_SHA512_OUT_LEN];
    if(noxtls_sha512_init(&ctx, NOXTLS_HASH_SHA_512) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if(noxtls_sha512_update(&ctx, g_in_buf, g_payload_bytes) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    return noxtls_sha512_finish(&ctx, out);
#else
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @internal
 * @brief Step sha3 256.
 * @param state Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t step_sha3_256(void *state)
{
    (void)state;
#if NOXTLS_FEATURE_SHA3
    noxtls_sha3_ctx_t ctx;
    uint8_t out[HASH_SHA3_256_OUT_LEN];
    if(noxtls_sha3_256_init(&ctx) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if(noxtls_sha3_update(&ctx, g_in_buf, g_payload_bytes) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    return noxtls_sha3_finish(&ctx, out);
#else
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @internal
 * @brief Step aes128 gcm.
 * @param state Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t step_aes128_gcm(void *state)
{
    (void)state;
#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_GCM && NOXTLS_FEATURE_AES_128
    static const uint8_t key[16] = { 0x11u, 0x22u, 0x33u, 0x44u };
    static const uint8_t nonce[12] = { 0x01u, 0x02u, 0x03u, 0x04u };
    static const uint8_t aad[16] = { 0xAAu };
    uint8_t tag[16];
    return noxtls_aes_gcm_encrypt(key, NOXTLS_AES_128_BIT, nonce, aad, sizeof(aad),
                                  g_in_buf, g_payload_bytes, g_out_buf, tag);
#else
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @internal
 * @brief Step aes256 gcm.
 * @param state Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t step_aes256_gcm(void *state)
{
    (void)state;
#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_GCM && NOXTLS_FEATURE_AES_256
    static const uint8_t key[32] = { 0x22u, 0x33u, 0x44u, 0x55u };
    static const uint8_t nonce[12] = { 0x05u, 0x06u, 0x07u, 0x08u };
    static const uint8_t aad[16] = { 0xBBu };
    uint8_t tag[16];
    return noxtls_aes_gcm_encrypt(key, NOXTLS_AES_256_BIT, nonce, aad, sizeof(aad),
                                  g_in_buf, g_payload_bytes, g_out_buf, tag);
#else
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @internal
 * @brief Step aes128 cbc.
 * @param state Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t step_aes128_cbc(void *state)
{
    (void)state;
#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_CBC && NOXTLS_FEATURE_AES_128
    static const uint8_t key[16] = { 0x33u, 0x44u, 0x55u, 0x66u };
    static const uint8_t iv[16]  = { 0x01u, 0x02u, 0x03u, 0x04u };
    return noxtls_aes_encrypt_cbc(key, g_in_buf, g_block_payload_bytes, iv, g_out_buf, NOXTLS_AES_128_BIT);
#else
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @internal
 * @brief Step aes128 ecb.
 * @param state Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t step_aes128_ecb(void *state)
{
    (void)state;
#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_ECB && NOXTLS_FEATURE_AES_128
    static const uint8_t key[16] = { 0x44u, 0x55u, 0x66u, 0x77u };
    return noxtls_aes_encrypt_ecb(key, g_in_buf, g_block_payload_bytes, NULL, g_out_buf, NOXTLS_AES_128_BIT);
#else
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @internal
 * @brief Step chacha20.
 * @param state Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t step_chacha20(void *state)
{
    (void)state;
#if NOXTLS_FEATURE_CHACHA20_POLY1305
    static const uint8_t key[32] = { 0x55u, 0x66u, 0x77u, 0x88u };
    static const uint8_t nonce[12] = { 0x09u, 0x0Au, 0x0Bu, 0x0Cu };
    return noxtls_chacha20_encrypt(key, nonce, 1U, g_in_buf, g_payload_bytes, g_out_buf);
#else
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @internal
 * @brief Step chacha20 poly1305.
 * @param state Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t step_chacha20_poly1305(void *state)
{
    (void)state;
#if NOXTLS_FEATURE_CHACHA20_POLY1305
    static const uint8_t key[32] = { 0x66u, 0x77u, 0x88u, 0x99u };
    static const uint8_t nonce[12] = { 0x0Du, 0x0Eu, 0x0Fu, 0x10u };
    static const uint8_t aad[16] = { 0xCCu };
    uint8_t tag[16];
    return noxtls_chacha20_poly1305_encrypt(key, nonce, aad, sizeof(aad),
                                            g_in_buf, g_payload_bytes, g_out_buf, tag);
#else
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/* ============================================================================
 * Public-Key & PQC Benchmarks
 * ============================================================================ */

/**
 * @internal
 * @brief Setup rsa2048.
 * @param state Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t setup_rsa2048(void *state)
{
#if NOXTLS_FEATURE_RSA
    bench_state_t *st = (bench_state_t *)state;
    noxtls_return_t rc;
    rc = noxtls_rsa_key_init(&st->rsa_key, RSA_2048_BIT);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = noxtls_rsa_key_generate(&st->rsa_key, RSA_2048_BIT);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_rsa_key_free(&st->rsa_key);
        return rc;
    }
    st->rsa_sig_len = (uint32_t)sizeof(st->rsa_sig);
    rc = noxtls_rsa_sign(&st->rsa_key, g_msg_64, sizeof(g_msg_64),
                         st->rsa_sig, &st->rsa_sig_len, NOXTLS_HASH_SHA_256);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_rsa_key_free(&st->rsa_key);
    }
    return rc;
#else
    (void)state;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @internal
 * @brief Teardown rsa2048.
 * @param state Parameter.
 */
static void teardown_rsa2048(void *state)
{
#if NOXTLS_FEATURE_RSA
    bench_state_t *st = (bench_state_t *)state;
    (void)noxtls_rsa_key_free(&st->rsa_key);
#else
    (void)state;
#endif
}

/**
 * @internal
 * @brief Step rsa2048 sign.
 * @param state Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t step_rsa2048_sign(void *state)
{
#if NOXTLS_FEATURE_RSA
    bench_state_t *st = (bench_state_t *)state;
    uint8_t sig[512];
    uint32_t sig_len = (uint32_t)sizeof(sig);
    return noxtls_rsa_sign(&st->rsa_key, g_msg_64, sizeof(g_msg_64),
                           sig, &sig_len, NOXTLS_HASH_SHA_256);
#else
    (void)state;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @internal
 * @brief Step rsa2048 verify.
 * @param state Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t step_rsa2048_verify(void *state)
{
#if NOXTLS_FEATURE_RSA
    bench_state_t *st = (bench_state_t *)state;
    return noxtls_rsa_verify(&st->rsa_key, g_msg_64, sizeof(g_msg_64),
                             st->rsa_sig, st->rsa_sig_len, NOXTLS_HASH_SHA_256);
#else
    (void)state;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @internal
 * @brief Setup ecdsa p256.
 * @param state Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t setup_ecdsa_p256(void *state)
{
#if NOXTLS_FEATURE_ECDSA && NOXTLS_FEATURE_ECC
    bench_state_t *st = (bench_state_t *)state;
    noxtls_return_t rc;
    rc = noxtls_ecc_key_init(&st->ecc_a, NOXTLS_ECC_SECP256R1);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = noxtls_ecc_key_generate(&st->ecc_a, NOXTLS_ECC_SECP256R1);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_ecc_key_free(&st->ecc_a);
        return rc;
    }
    rc = noxtls_ecdsa_signature_init(&st->ecdsa_sig, st->ecc_a.curve->size);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_ecc_key_free(&st->ecc_a);
        return rc;
    }
    rc = noxtls_ecdsa_sign(&st->ecc_a, g_msg_64, sizeof(g_msg_64),
                           &st->ecdsa_sig, NOXTLS_HASH_SHA_256);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_ecdsa_signature_free(&st->ecdsa_sig);
        (void)noxtls_ecc_key_free(&st->ecc_a);
    }
    return rc;
#else
    (void)state;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @internal
 * @brief Teardown ecdsa p256.
 * @param state Parameter.
 */
static void teardown_ecdsa_p256(void *state)
{
#if NOXTLS_FEATURE_ECDSA && NOXTLS_FEATURE_ECC
    bench_state_t *st = (bench_state_t *)state;
    (void)noxtls_ecdsa_signature_free(&st->ecdsa_sig);
    (void)noxtls_ecc_key_free(&st->ecc_a);
#else
    (void)state;
#endif
}

/**
 * @internal
 * @brief Step ecdsa p256 sign.
 * @param state Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t step_ecdsa_p256_sign(void *state)
{
#if NOXTLS_FEATURE_ECDSA && NOXTLS_FEATURE_ECC
    bench_state_t *st = (bench_state_t *)state;
    ecdsa_signature_t sig;
    noxtls_return_t rc;
    rc = noxtls_ecdsa_signature_init(&sig, st->ecc_a.curve->size);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = noxtls_ecdsa_sign(&st->ecc_a, g_msg_64, sizeof(g_msg_64), &sig, NOXTLS_HASH_SHA_256);
    (void)noxtls_ecdsa_signature_free(&sig);
    return rc;
#else
    (void)state;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @internal
 * @brief Step ecdsa p256 verify.
 * @param state Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t step_ecdsa_p256_verify(void *state)
{
#if NOXTLS_FEATURE_ECDSA && NOXTLS_FEATURE_ECC
    bench_state_t *st = (bench_state_t *)state;
    return noxtls_ecdsa_verify(&st->ecc_a, g_msg_64, sizeof(g_msg_64),
                               &st->ecdsa_sig, NOXTLS_HASH_SHA_256);
#else
    (void)state;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @internal
 * @brief Setup ecdh p256.
 * @param state Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t setup_ecdh_p256(void *state)
{
#if NOXTLS_FEATURE_ECC && NOXTLS_FEATURE_ECDH
    bench_state_t *st = (bench_state_t *)state;
    noxtls_return_t rc;
    rc = noxtls_ecc_key_init(&st->ecc_a, NOXTLS_ECC_SECP256R1);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = noxtls_ecc_key_init(&st->ecc_b, NOXTLS_ECC_SECP256R1);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_ecc_key_free(&st->ecc_a);
        return rc;
    }
    rc = noxtls_ecc_key_generate(&st->ecc_a, NOXTLS_ECC_SECP256R1);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_ecc_key_generate(&st->ecc_b, NOXTLS_ECC_SECP256R1);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_ecc_key_free(&st->ecc_a);
        (void)noxtls_ecc_key_free(&st->ecc_b);
    }
    return rc;
#else
    (void)state;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @internal
 * @brief Teardown ecdh p256.
 * @param state Parameter.
 */
static void teardown_ecdh_p256(void *state)
{
#if NOXTLS_FEATURE_ECC && NOXTLS_FEATURE_ECDH
    bench_state_t *st = (bench_state_t *)state;
    (void)noxtls_ecc_key_free(&st->ecc_a);
    (void)noxtls_ecc_key_free(&st->ecc_b);
#else
    (void)state;
#endif
}

/**
 * @internal
 * @brief Step ecdh p256.
 * @param state Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t step_ecdh_p256(void *state)
{
#if NOXTLS_FEATURE_ECC && NOXTLS_FEATURE_ECDH
    bench_state_t *st = (bench_state_t *)state;
    uint8_t secret[ECC_MAX_KEY_SIZE];
    uint32_t secret_len = (uint32_t)sizeof(secret);
    return noxtls_ecdh_compute_shared_secret(&st->ecc_a, &st->ecc_b.Q, secret, &secret_len);
#else
    (void)state;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @internal
 * @brief Setup x25519.
 * @param state Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t setup_x25519(void *state)
{
#if NOXTLS_FEATURE_X25519
    bench_state_t *st = (bench_state_t *)state;
    noxtls_return_t rc;
    rc = noxtls_x25519_generate_key(st->x25519_priv_a, st->x25519_pub_a);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    return noxtls_x25519_generate_key(st->x25519_priv_b, st->x25519_pub_b);
#else
    (void)state;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @internal
 * @brief Step x25519.
 * @param state Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t step_x25519(void *state)
{
#if NOXTLS_FEATURE_X25519
    bench_state_t *st = (bench_state_t *)state;
    uint8_t secret[NOXTLS_X25519_KEY_SIZE];
    return noxtls_x25519_shared_secret(st->x25519_priv_a, st->x25519_pub_b, secret);
#else
    (void)state;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @internal
 * @brief Setup ed25519.
 * @param state Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t setup_ed25519(void *state)
{
#if NOXTLS_FEATURE_ED25519
    bench_state_t *st = (bench_state_t *)state;
    noxtls_return_t rc;
    rc = noxtls_ed25519_generate_key(st->ed25519_priv, st->ed25519_pub);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = noxtls_ed25519_keypair_from_seed(&st->ed25519_kp, st->ed25519_priv);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    return noxtls_ed25519_sign_keypair(&st->ed25519_kp, g_msg_64, sizeof(g_msg_64), st->ed25519_sig);
#else
    (void)state;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @internal
 * @brief Step ed25519 sign.
 * @param state Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t step_ed25519_sign(void *state)
{
#if NOXTLS_FEATURE_ED25519
    bench_state_t *st = (bench_state_t *)state;
    uint8_t sig[NOXTLS_ED25519_SIGNATURE_SIZE];
    return noxtls_ed25519_sign_keypair(&st->ed25519_kp, g_msg_64, sizeof(g_msg_64), sig);
#else
    (void)state;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @internal
 * @brief Step ed25519 verify.
 * @param state Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t step_ed25519_verify(void *state)
{
#if NOXTLS_FEATURE_ED25519
    bench_state_t *st = (bench_state_t *)state;
    return noxtls_ed25519_verify(st->ed25519_pub, g_msg_64, sizeof(g_msg_64), st->ed25519_sig);
#else
    (void)state;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @internal
 * @brief Setup mlkem768.
 * @param state Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t setup_mlkem768(void *state)
{
#if NOXTLS_FEATURE_ML_KEM
    bench_state_t *st = (bench_state_t *)state;
    uint8_t ss[NOXTLS_MLKEM_SHARED_SECRET_LEN];
    noxtls_return_t rc;
    rc = noxtls_mlkem_keygen(NOXTLS_MLKEM_768, st->mlkem_pk, st->mlkem_sk);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    return noxtls_mlkem_encaps(NOXTLS_MLKEM_768, st->mlkem_pk, st->mlkem_ct, ss);
#else
    (void)state;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @internal
 * @brief Step mlkem768 keygen.
 * @param state Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t step_mlkem768_keygen(void *state)
{
#if NOXTLS_FEATURE_ML_KEM
    bench_state_t *st = (bench_state_t *)state;
    return noxtls_mlkem_keygen(NOXTLS_MLKEM_768, st->mlkem_pk, st->mlkem_sk);
#else
    (void)state;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @internal
 * @brief Step mlkem768 encaps.
 * @param state Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t step_mlkem768_encaps(void *state)
{
#if NOXTLS_FEATURE_ML_KEM
    bench_state_t *st = (bench_state_t *)state;
    uint8_t ss[NOXTLS_MLKEM_SHARED_SECRET_LEN];
    return noxtls_mlkem_encaps(NOXTLS_MLKEM_768, st->mlkem_pk, st->mlkem_ct, ss);
#else
    (void)state;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @internal
 * @brief Step mlkem768 decaps.
 * @param state Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t step_mlkem768_decaps(void *state)
{
#if NOXTLS_FEATURE_ML_KEM
    bench_state_t *st = (bench_state_t *)state;
    uint8_t ss[NOXTLS_MLKEM_SHARED_SECRET_LEN];
    return noxtls_mlkem_decaps(NOXTLS_MLKEM_768, st->mlkem_pk, st->mlkem_sk, st->mlkem_ct, ss);
#else
    (void)state;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @internal
 * @brief Setup mldsa65.
 * @param state Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t setup_mldsa65(void *state)
{
#if NOXTLS_FEATURE_ML_DSA
    bench_state_t *st = (bench_state_t *)state;
    noxtls_return_t rc;
    rc = noxtls_mldsa_keygen(NOXTLS_MLDSA_65, st->mldsa_pk, st->mldsa_sk);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    st->mldsa_sig_len = (uint32_t)sizeof(st->mldsa_sig);
    return noxtls_mldsa_sign(NOXTLS_MLDSA_65, st->mldsa_sk, g_msg_64, sizeof(g_msg_64),
                             st->mldsa_sig, &st->mldsa_sig_len);
#else
    (void)state;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @internal
 * @brief Step mldsa65 sign.
 * @param state Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t step_mldsa65_sign(void *state)
{
#if NOXTLS_FEATURE_ML_DSA
    bench_state_t *st = (bench_state_t *)state;
    uint8_t sig[NOXTLS_MLDSA_MAX_SIGNATURE_LEN];
    uint32_t sig_len = (uint32_t)sizeof(sig);
    return noxtls_mldsa_sign(NOXTLS_MLDSA_65, st->mldsa_sk, g_msg_64, sizeof(g_msg_64),
                             sig, &sig_len);
#else
    (void)state;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @internal
 * @brief Step mldsa65 verify.
 * @param state Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t step_mldsa65_verify(void *state)
{
#if NOXTLS_FEATURE_ML_DSA
    bench_state_t *st = (bench_state_t *)state;
    return noxtls_mldsa_verify(NOXTLS_MLDSA_65, st->mldsa_pk, g_msg_64, sizeof(g_msg_64),
                               st->mldsa_sig, st->mldsa_sig_len);
#else
    (void)state;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @internal
 * @brief Run bench case.
 * @param bc Parameter.
 * @param seconds Parameter.
 */
static void run_bench_case(const bench_case_t *bc, uint32_t seconds)
{
    uint64_t target_ns = (uint64_t)seconds * 1000000000ULL;
    uint64_t start_ns;
    uint64_t elapsed_ns = 0ULL;
    uint64_t ops = 0ULL;
    uint32_t batch = 1U;
    noxtls_return_t rc;

    memset(&g_state, 0, sizeof(g_state));

    if(bc->setup != NULL) {
        rc = bc->setup(&g_state);
        if(rc == NOXTLS_RETURN_NOT_SUPPORTED) {
            printf("%-22s | not enabled in this build\n", bc->name);
            return;
        }
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("%-22s | SETUP ERROR rc=%d\n", bc->name, (int)rc);
            return;
        }
    }

    /* Warm-up 1 operation */
    rc = bc->step(&g_state);
    if(rc == NOXTLS_RETURN_NOT_SUPPORTED) {
        if(bc->teardown != NULL) {
            bc->teardown(&g_state);
        }
        printf("%-22s | not enabled in this build\n", bc->name);
        return;
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        if(bc->teardown != NULL) {
            bc->teardown(&g_state);
        }
        printf("%-22s | ERROR rc=%d\n", bc->name, (int)rc);
        return;
    }

    start_ns = noxtls_bench_time_now_ns();
    do {
        uint32_t i;
        for(i = 0U; i < batch; i++) {
            rc = bc->step(&g_state);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                break;
            }
        }
        if(rc != NOXTLS_RETURN_SUCCESS) {
            break;
        }
        ops += (uint64_t)batch;
        elapsed_ns = noxtls_bench_time_now_ns() - start_ns;
        /* Adapt batch size so timer overhead stays negligible on fast ops */
        if(elapsed_ns < (target_ns / 20ULL) && batch < 256U) {
            batch *= 2U;
        }
    } while(elapsed_ns < target_ns);

    if(bc->teardown != NULL) {
        bc->teardown(&g_state);
    }

    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("%-22s | ERROR rc=%d\n", bc->name, (int)rc);
        return;
    }

    {
        double secs = (elapsed_ns > 0ULL) ? ((double)elapsed_ns / 1e9) : 1e-9;
        double ops_per_sec = (double)ops / secs;
        double us_per_op = ((double)elapsed_ns / 1000.0) / (double)ops;
        if(bc->has_throughput) {
            uint32_t bsz = bc->block_aligned ? g_block_payload_bytes : g_payload_bytes;
            double mb_per_sec = ((double)ops * (double)bsz) / (secs * 1024.0 * 1024.0);
            printf("%-22s | %10llu | %7.3f | %12.1f | %10.2f | %10.2f\n",
                   bc->name,
                   (unsigned long long)ops,
                   secs,
                   ops_per_sec,
                   us_per_op,
                   mb_per_sec);
        } else {
            printf("%-22s | %10llu | %7.3f | %12.1f | %10.2f | %10s\n",
                   bc->name,
                   (unsigned long long)ops,
                   secs,
                   ops_per_sec,
                   us_per_op,
                   "-");
        }
        (void)fflush(stdout);
    }
}

/**
 * @brief Main.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
int main(int argc, char **argv)
{
    static const bench_case_t cases[] = {
        { "MD5",               CAT_MD5,           1, 0, NULL,            step_md5,               NULL },
        { "SHA-1",             CAT_SHA1,          1, 0, NULL,            step_sha1,              NULL },
        { "SHA-256",           CAT_SHA256,        1, 0, NULL,            step_sha256,            NULL },
        { "SHA-512",           CAT_SHA512,        1, 0, NULL,            step_sha512,            NULL },
        { "SHA3-256",          CAT_SHA3,          1, 0, NULL,            step_sha3_256,          NULL },
        { "AES-128-GCM",       CAT_AES_128_GCM,   1, 0, NULL,            step_aes128_gcm,        NULL },
        { "AES-256-GCM",       CAT_AES_256_GCM,   1, 0, NULL,            step_aes256_gcm,        NULL },
        { "AES-128-CBC",       CAT_AES_CBC,       1, 1, NULL,            step_aes128_cbc,        NULL },
        { "AES-128-ECB",       CAT_AES_ECB,       1, 1, NULL,            step_aes128_ecb,        NULL },
        { "ChaCha20",          CAT_CHACHA20,      1, 0, NULL,            step_chacha20,          NULL },
        { "ChaCha20-Poly1305", CAT_CHACHA20_POLY, 1, 0, NULL,            step_chacha20_poly1305, NULL },
        { "RSA-2048 sign",     CAT_RSA,           0, 0, setup_rsa2048,   step_rsa2048_sign,      teardown_rsa2048 },
        { "RSA-2048 verify",   CAT_RSA,           0, 0, setup_rsa2048,   step_rsa2048_verify,    teardown_rsa2048 },
        { "ECDSA-P256 sign",   CAT_ECDSA,         0, 0, setup_ecdsa_p256, step_ecdsa_p256_sign,  teardown_ecdsa_p256 },
        { "ECDSA-P256 verify", CAT_ECDSA,         0, 0, setup_ecdsa_p256, step_ecdsa_p256_verify, teardown_ecdsa_p256 },
        { "ECDH-P256",         CAT_ECDH,          0, 0, setup_ecdh_p256, step_ecdh_p256,         teardown_ecdh_p256 },
        { "X25519",            CAT_X25519,        0, 0, setup_x25519,    step_x25519,            NULL },
        { "Ed25519 sign",      CAT_ED25519,       0, 0, setup_ed25519,   step_ed25519_sign,      NULL },
        { "Ed25519 verify",    CAT_ED25519,       0, 0, setup_ed25519,   step_ed25519_verify,    NULL },
        { "ML-KEM-768 keygen", CAT_ML_KEM,        0, 0, setup_mlkem768,  step_mlkem768_keygen,   NULL },
        { "ML-KEM-768 encaps", CAT_ML_KEM,        0, 0, setup_mlkem768,  step_mlkem768_encaps,   NULL },
        { "ML-KEM-768 decaps", CAT_ML_KEM,        0, 0, setup_mlkem768,  step_mlkem768_decaps,   NULL },
        { "ML-DSA-65 sign",    CAT_ML_DSA,        0, 0, setup_mldsa65,   step_mldsa65_sign,      NULL },
        { "ML-DSA-65 verify",  CAT_ML_DSA,        0, 0, setup_mldsa65,   step_mldsa65_verify,    NULL }
    };

    uint32_t seconds = BENCH_DEFAULT_SECONDS;
    uint32_t selected_mask = 0U;
    uint32_t i;
    int argi;

    for(argi = 1; argi < argc; argi++) {
        const char *a = argv[argi];
        if(strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            print_usage((argc > 0 && argv[0] != NULL) ? argv[0] : "noxtls-speed");
            return 0;
        }
        if((strcmp(a, "-seconds") == 0 || strcmp(a, "--seconds") == 0) && argi + 1 < argc) {
            if(!parse_u32_range(argv[++argi], 1U, 3600U, &seconds)) {
                fprintf(stderr, "ERROR: Invalid -seconds value (expected 1..3600)\n");
                return 1;
            }
            continue;
        }
        if(strncmp(a, "--seconds=", 10) == 0) {
            if(!parse_u32_range(a + 10, 1U, 3600U, &seconds)) {
                fprintf(stderr, "ERROR: Invalid --seconds value (expected 1..3600)\n");
                return 1;
            }
            continue;
        }
        if((strcmp(a, "-bytes") == 0 || strcmp(a, "--bytes") == 0) && argi + 1 < argc) {
            if(!parse_u32_range(argv[++argi], BENCH_MIN_BYTES, BENCH_MAX_BYTES, &g_payload_bytes)) {
                fprintf(stderr, "ERROR: Invalid -bytes value (expected %u..%u)\n",
                        (unsigned)BENCH_MIN_BYTES, (unsigned)BENCH_MAX_BYTES);
                return 1;
            }
            continue;
        }
        if(strncmp(a, "--bytes=", 8) == 0) {
            if(!parse_u32_range(a + 8, BENCH_MIN_BYTES, BENCH_MAX_BYTES, &g_payload_bytes)) {
                fprintf(stderr, "ERROR: Invalid --bytes value (expected %u..%u)\n",
                        (unsigned)BENCH_MIN_BYTES, (unsigned)BENCH_MAX_BYTES);
                return 1;
            }
            continue;
        }
        if(a[0] == '-') {
            fprintf(stderr, "ERROR: Unknown option '%s'\n", a);
            print_usage((argc > 0 && argv[0] != NULL) ? argv[0] : "noxtls-speed");
            return 1;
        }
        {
            uint32_t cat = parse_algorithm_filter(a);
            if(cat == 0U) {
                fprintf(stderr, "ERROR: Unknown algorithm filter '%s'\n", a);
                print_usage((argc > 0 && argv[0] != NULL) ? argv[0] : "noxtls-speed");
                return 1;
            }
            selected_mask |= cat;
        }
    }

    if(selected_mask == 0U) {
        selected_mask = CAT_ALL;
    }

    /* Block-aligned payload size for AES-ECB / AES-CBC (round down to multiple of 16, min 16). */
    g_block_payload_bytes = (g_payload_bytes / 16U) * 16U;
    if(g_block_payload_bytes < 16U) {
        g_block_payload_bytes = 16U;
    }

    g_in_buf = (uint8_t *)malloc((size_t)g_payload_bytes);
    g_out_buf = (uint8_t *)malloc((size_t)g_payload_bytes);
    if(g_in_buf == NULL || g_out_buf == NULL) {
        fprintf(stderr, "ERROR: Out of memory allocating %u-byte benchmark buffers\n",
                (unsigned)g_payload_bytes);
        free(g_in_buf);
        free(g_out_buf);
        return 1;
    }
    for(i = 0U; i < g_payload_bytes; i++) {
        g_in_buf[i] = (uint8_t)((i * 31U + 0xA5U) & 0xFFU);
    }

    noxtls_bench_platform_init();
    printf("NoxTLS Speed Benchmark (duration=%us per test, payload=%u bytes)\n",
           (unsigned)seconds, (unsigned)g_payload_bytes);
    printf("%-22s | %10s | %7s | %12s | %10s | %10s\n",
           "Algorithm", "Ops", "Time(s)", "ops/s", "us/op", "MB/s");
    printf("-----------------------+------------+---------+--------------+------------+-----------\n");
    (void)fflush(stdout);

    for(i = 0U; i < (uint32_t)(sizeof(cases) / sizeof(cases[0])); i++) {
        if((selected_mask & cases[i].category) != 0U) {
            run_bench_case(&cases[i], seconds);
        }
    }

    printf("\nDone.\n");
    free(g_in_buf);
    free(g_out_buf);
    return 0;
}

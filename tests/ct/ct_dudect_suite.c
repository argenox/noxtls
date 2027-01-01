/*
 * NoxTLS Statistical Constant-Time Timing Suite (dudect / Welch's t-test)
 *
 * Implements the dudect methodology (Reparaz, Balasch, Verbauwhede 2017):
 *   1. Interleaves Class 0 (fixed / early-mismatch / valid) and Class 1
 *      (random / late-mismatch / tampered) inputs in random order.
 *   2. Performs warmup iterations before recording timestamps.
 *   3. Trims the top and bottom 5% OS-jitter outliers per class.
 *   4. Computes Welch's two-sample t-statistic.
 *
 * Usage:
 *   noxtls_ct_dudect [--samples N] [--threshold T] [--strict] [--case NAME | list]
 */

#if !defined(_WIN32) && !defined(__APPLE__)
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__APPLE__)
#include <mach/mach_time.h>
#elif defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <time.h>
#endif

#include "noxtls_config.h"
#include "noxtls_common.h"
#include "noxtls_ct.h"
#include "noxtls_aes.h"
#include "noxtls_aes_gcm.h"
#include "noxtls_chacha20_poly1305.h"
#include "noxtls_x25519.h"
#include "noxtls_ed25519.h"
#include "noxtls_ecc.h"
#include "noxtls_ecdh.h"

#if defined(NOXTLS_FEATURE_ML_KEM) && NOXTLS_FEATURE_ML_KEM
#include "noxtls_mlkem.h"
#endif

/* Prevent dead-code elimination of timed operations */
static volatile uint32_t g_sink = 0U;

/* -------------------------------------------------------------------------
 * High-resolution platform timer (returns nanoseconds as double)
 * ------------------------------------------------------------------------- */
#if defined(__APPLE__)
static mach_timebase_info_data_t g_timebase = { 0, 0 };
static void timer_init(void)
{
    if (g_timebase.denom == 0) {
        (void)mach_timebase_info(&g_timebase);
    }
}
static double timer_now_ns(void)
{
    uint64_t ticks = mach_absolute_time();
    return ((double)ticks * (double)g_timebase.numer) / (double)g_timebase.denom;
}
#elif defined(_WIN32)
static LARGE_INTEGER g_qpc_freq;
static void timer_init(void)
{
    (void)QueryPerformanceFrequency(&g_qpc_freq);
}
static double timer_now_ns(void)
{
    LARGE_INTEGER now;
    (void)QueryPerformanceCounter(&now);
    return ((double)now.QuadPart * 1e9) / (double)g_qpc_freq.QuadPart;
}
#else
static void timer_init(void) {}
static double timer_now_ns(void)
{
    struct timespec ts;
#if defined(CLOCK_MONOTONIC_RAW)
    (void)clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
#else
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
#endif
    return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}
#endif

/* -------------------------------------------------------------------------
 * Fast deterministic xorshift64 PRNG (for test interleaving & Class 1 inputs)
 * ------------------------------------------------------------------------- */
static uint64_t g_rng_state = 0x9E3779B97F4A7C15ULL;

static uint64_t rng_next64(void)
{
    uint64_t x = g_rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    g_rng_state = x;
    return x;
}

static void rng_fill(uint8_t *buf, size_t len)
{
    size_t i = 0U;
    while (i < len) {
        uint64_t v = rng_next64();
        size_t j;
        for (j = 0U; j < 8U && i < len; j += 1U, i += 1U) {
            buf[i] = (uint8_t)(v >> (j * 8U));
        }
    }
}

/* -------------------------------------------------------------------------
 * Welch's t-test with top/bottom 5% outlier cropping
 * ------------------------------------------------------------------------- */
static int cmp_double(const void *a, const void *b)
{
    double da = *(const double *)a;
    double db = *(const double *)b;
    if (da < db) {
        return -1;
    }
    if (da > db) {
        return 1;
    }
    return 0;
}

typedef struct {
    double mean0_ns;
    double mean1_ns;
    double abs_t;
    size_t used_samples;
} dudect_stats_t;

static void compute_welch_stats(double *c0, double *c1, size_t n,
                                size_t inner_reps, dudect_stats_t *out)
{
    size_t trim = n / 20U; /* 5% top and 5% bottom crop */
    size_t start = trim;
    size_t end = n - trim;
    size_t m;
    size_t i;
    double sum0 = 0.0, sum1 = 0.0;
    double mean0, mean1;
    double var0 = 0.0, var1 = 0.0;
    double denom;
    double t_val = 0.0;

    if (end <= start + 2U) {
        start = 0U;
        end = n;
    }
    m = end - start;

    qsort(c0, n, sizeof(double), cmp_double);
    qsort(c1, n, sizeof(double), cmp_double);

    for (i = start; i < end; i += 1U) {
        sum0 += c0[i];
        sum1 += c1[i];
    }
    mean0 = sum0 / (double)m;
    mean1 = sum1 / (double)m;

    for (i = start; i < end; i += 1U) {
        double d0 = c0[i] - mean0;
        double d1 = c1[i] - mean1;
        var0 += d0 * d0;
        var1 += d1 * d1;
    }
    if (m > 1U) {
        var0 /= (double)(m - 1U);
        var1 /= (double)(m - 1U);
    }

    denom = sqrt((var0 / (double)m) + (var1 / (double)m));
    if (denom > 0.0) {
        t_val = fabs((mean0 - mean1) / denom);
    } else if (mean0 != mean1) {
        t_val = 1e9;
    }

    out->mean0_ns = mean0 / (double)inner_reps;
    out->mean1_ns = mean1 / (double)inner_reps;
    out->abs_t = t_val;
    out->used_samples = m;
}

/* -------------------------------------------------------------------------
 * Generic interleaved measurement runner
 * ------------------------------------------------------------------------- */
typedef int (*dudect_init_fn_t)(void *ctx);
typedef void (*dudect_prep_fn_t)(void *ctx, int cls);
typedef void (*dudect_exec_fn_t)(void *ctx, int cls);
typedef void (*dudect_cleanup_fn_t)(void *ctx);

typedef struct {
    const char *name;
    size_t inner_reps;
    size_t warmup_iters;
    dudect_init_fn_t init;
    dudect_prep_fn_t prep;
    dudect_exec_fn_t exec;
    dudect_cleanup_fn_t cleanup;
    size_t ctx_size;
    const char *description;
} dudect_case_t;

static int run_dudect_case(const dudect_case_t *tc, size_t samples, dudect_stats_t *stats)
{
    void *ctx = NULL;
    double *c0 = NULL;
    double *c1 = NULL;
    uint8_t *order = NULL;
    size_t total = samples * 2U;
    size_t i, r;
    size_t idx0 = 0U, idx1 = 0U;

    ctx = calloc(1U, tc->ctx_size);
    c0 = (double *)malloc(samples * sizeof(double));
    c1 = (double *)malloc(samples * sizeof(double));
    order = (uint8_t *)malloc(total);
    if (ctx == NULL || c0 == NULL || c1 == NULL || order == NULL) {
        fprintf(stderr, "Allocation failed for case %s\n", tc->name);
        free(ctx);
        free(c0);
        free(c1);
        free(order);
        return -1;
    }

    if (tc->init != NULL && tc->init(ctx) != 0) {
        fprintf(stderr, "Initialization failed for case %s\n", tc->name);
        if (tc->cleanup != NULL) {
            tc->cleanup(ctx);
        }
        free(ctx);
        free(c0);
        free(c1);
        free(order);
        return -1;
    }

    /* Exact 50/50 balanced class schedule, Fisher-Yates shuffled */
    for (i = 0U; i < samples; i += 1U) {
        order[i] = 0U;
        order[samples + i] = 1U;
    }
    for (i = total - 1U; i > 0U; i -= 1U) {
        size_t j = (size_t)(rng_next64() % (uint64_t)(i + 1U));
        uint8_t tmp = order[i];
        order[i] = order[j];
        order[j] = tmp;
    }

    /* Warmup rounds */
    for (i = 0U; i < tc->warmup_iters; i += 1U) {
        int cls = (int)(i & 1U);
        if (tc->prep != NULL) {
            tc->prep(ctx, cls);
        }
        for (r = 0U; r < tc->inner_reps; r += 1U) {
            tc->exec(ctx, cls);
        }
    }

    /* Interleaved timed measurement rounds */
    for (i = 0U; i < total; i += 1U) {
        int cls = (int)order[i];
        double t0, t1, dt;

        if (tc->prep != NULL) {
            tc->prep(ctx, cls);
        }
        t0 = timer_now_ns();
        for (r = 0U; r < tc->inner_reps; r += 1U) {
            tc->exec(ctx, cls);
        }
        t1 = timer_now_ns();
        dt = t1 - t0;

        if (cls == 0) {
            c0[idx0++] = dt;
        } else {
            c1[idx1++] = dt;
        }
    }

    compute_welch_stats(c0, c1, samples, tc->inner_reps, stats);

    if (tc->cleanup != NULL) {
        tc->cleanup(ctx);
    }
    free(ctx);
    free(c0);
    free(c1);
    free(order);
    return 0;
}

/* =========================================================================
 * Case 1: ct_memcmp (Class 0: all equal vs Class 1: mismatch at byte 0)
 * ========================================================================= */
typedef struct {
    uint8_t ref[32];
    uint8_t eq[32];
    uint8_t neq[32];
    uint8_t candidate[32];
} ctx_ct_memcmp_t;

static int init_ct_memcmp(void *vctx)
{
    ctx_ct_memcmp_t *c = (ctx_ct_memcmp_t *)vctx;
    rng_fill(c->ref, sizeof(c->ref));
    memcpy(c->eq, c->ref, sizeof(c->eq));
    memcpy(c->neq, c->ref, sizeof(c->neq));
    c->neq[0] ^= 0xFFU;
    return 0;
}

static void prep_ct_memcmp(void *vctx, int cls)
{
    ctx_ct_memcmp_t *c = (ctx_ct_memcmp_t *)vctx;
    memcpy(c->candidate, (cls == 0) ? c->eq : c->neq, sizeof(c->candidate));
}

static void exec_ct_memcmp(void *vctx, int cls)
{
    ctx_ct_memcmp_t *c = (ctx_ct_memcmp_t *)vctx;
    (void)cls;
    g_sink ^= (uint32_t)noxtls_ct_memcmp(c->ref, c->candidate, sizeof(c->ref));
}

/* =========================================================================
 * Case 2: aes_gcm_encrypt (Class 0: fixed zero key/pt vs Class 1: random)
 * ========================================================================= */
typedef struct {
    uint8_t key0[32];
    uint8_t pt0[64];
    uint8_t key1[32];
    uint8_t pt1[64];
    uint8_t nonce[12];
    uint8_t aad[16];
    uint8_t ct[64];
    uint8_t tag[16];
} ctx_aes_gcm_enc_t;

static int init_aes_gcm_enc(void *vctx)
{
    ctx_aes_gcm_enc_t *c = (ctx_aes_gcm_enc_t *)vctx;
    memset(c->key0, 0x00, sizeof(c->key0));
    memset(c->pt0, 0x00, sizeof(c->pt0));
    rng_fill(c->nonce, sizeof(c->nonce));
    rng_fill(c->aad, sizeof(c->aad));
    return 0;
}

static void prep_aes_gcm_enc(void *vctx, int cls)
{
    ctx_aes_gcm_enc_t *c = (ctx_aes_gcm_enc_t *)vctx;
    if (cls != 0) {
        rng_fill(c->key1, sizeof(c->key1));
        rng_fill(c->pt1, sizeof(c->pt1));
    }
}

static void exec_aes_gcm_enc(void *vctx, int cls)
{
    ctx_aes_gcm_enc_t *c = (ctx_aes_gcm_enc_t *)vctx;
    const uint8_t *key = (cls == 0) ? c->key0 : c->key1;
    const uint8_t *pt = (cls == 0) ? c->pt0 : c->pt1;
    noxtls_return_t rc = noxtls_aes_gcm_encrypt(key, NOXTLS_AES_256_BIT, c->nonce,
                                                c->aad, (uint32_t)sizeof(c->aad),
                                                pt, (uint32_t)sizeof(c->pt0),
                                                c->ct, c->tag);
    g_sink ^= (uint32_t)rc ^ (uint32_t)c->tag[0];
}

/* =========================================================================
 * Case 3: aes_gcm_decrypt_tag
 *   Class 0: invalid tag differing at byte 0
 *   Class 1: invalid tag differing ONLY at byte 15 (tests tag-forging oracle)
 * ========================================================================= */
typedef struct {
    uint8_t key[32];
    uint8_t nonce[12];
    uint8_t aad[16];
    uint8_t pt[64];
    uint8_t ct[64];
    uint8_t tag_bad0[16];
    uint8_t tag_bad15[16];
    uint8_t tag_active[16];
    uint8_t dec[64];
} ctx_aes_gcm_tag_t;

static int init_aes_gcm_tag(void *vctx)
{
    ctx_aes_gcm_tag_t *c = (ctx_aes_gcm_tag_t *)vctx;
    uint8_t valid_tag[16];
    rng_fill(c->key, sizeof(c->key));
    rng_fill(c->nonce, sizeof(c->nonce));
    rng_fill(c->aad, sizeof(c->aad));
    rng_fill(c->pt, sizeof(c->pt));
    if (noxtls_aes_gcm_encrypt(c->key, NOXTLS_AES_256_BIT, c->nonce,
                               c->aad, (uint32_t)sizeof(c->aad),
                               c->pt, (uint32_t)sizeof(c->pt),
                               c->ct, valid_tag) != NOXTLS_RETURN_SUCCESS) {
        return -1;
    }
    memcpy(c->tag_bad0, valid_tag, 16U);
    memcpy(c->tag_bad15, valid_tag, 16U);
    c->tag_bad0[0] ^= 0x01U;
    c->tag_bad15[15] ^= 0x01U;
    return 0;
}

static void prep_aes_gcm_tag(void *vctx, int cls)
{
    ctx_aes_gcm_tag_t *c = (ctx_aes_gcm_tag_t *)vctx;
    memcpy(c->tag_active, (cls == 0) ? c->tag_bad0 : c->tag_bad15, 16U);
}

static void exec_aes_gcm_tag(void *vctx, int cls)
{
    ctx_aes_gcm_tag_t *c = (ctx_aes_gcm_tag_t *)vctx;
    (void)cls;
    noxtls_return_t rc = noxtls_aes_gcm_decrypt(c->key, NOXTLS_AES_256_BIT, c->nonce,
                                                c->aad, (uint32_t)sizeof(c->aad),
                                                c->ct, (uint32_t)sizeof(c->ct),
                                                c->tag_active, c->dec);
    g_sink ^= (uint32_t)rc;
}

/* =========================================================================
 * Case 4: chacha20_poly1305_tag
 *   Class 0: invalid tag differing at byte 0
 *   Class 1: invalid tag differing ONLY at byte 15 (tests tag-forging oracle)
 * ========================================================================= */
typedef struct {
    uint8_t key[NOXTLS_CHACHA20_POLY1305_KEY_SIZE];
    uint8_t nonce[NOXTLS_CHACHA20_POLY1305_NONCE_SIZE];
    uint8_t aad[16];
    uint8_t pt[64];
    uint8_t ct[64];
    uint8_t tag_bad0[NOXTLS_CHACHA20_POLY1305_TAG_SIZE];
    uint8_t tag_bad15[NOXTLS_CHACHA20_POLY1305_TAG_SIZE];
    uint8_t tag_active[NOXTLS_CHACHA20_POLY1305_TAG_SIZE];
    uint8_t dec[64];
} ctx_chacha_tag_t;

static int init_chacha_tag(void *vctx)
{
    ctx_chacha_tag_t *c = (ctx_chacha_tag_t *)vctx;
    uint8_t valid_tag[NOXTLS_CHACHA20_POLY1305_TAG_SIZE];
    rng_fill(c->key, sizeof(c->key));
    rng_fill(c->nonce, sizeof(c->nonce));
    rng_fill(c->aad, sizeof(c->aad));
    rng_fill(c->pt, sizeof(c->pt));
    if (noxtls_chacha20_poly1305_encrypt(c->key, c->nonce,
                                         c->aad, (uint32_t)sizeof(c->aad),
                                         c->pt, (uint32_t)sizeof(c->pt),
                                         c->ct, valid_tag) != NOXTLS_RETURN_SUCCESS) {
        return -1;
    }
    memcpy(c->tag_bad0, valid_tag, sizeof(valid_tag));
    memcpy(c->tag_bad15, valid_tag, sizeof(valid_tag));
    c->tag_bad0[0] ^= 0x01U;
    c->tag_bad15[15] ^= 0x01U;
    return 0;
}

static void prep_chacha_tag(void *vctx, int cls)
{
    ctx_chacha_tag_t *c = (ctx_chacha_tag_t *)vctx;
    memcpy(c->tag_active, (cls == 0) ? c->tag_bad0 : c->tag_bad15, sizeof(c->tag_active));
}

static void exec_chacha_tag(void *vctx, int cls)
{
    ctx_chacha_tag_t *c = (ctx_chacha_tag_t *)vctx;
    (void)cls;
    noxtls_return_t rc = noxtls_chacha20_poly1305_decrypt(c->key, c->nonce,
                                                          c->aad, (uint32_t)sizeof(c->aad),
                                                          c->ct, (uint32_t)sizeof(c->ct),
                                                          c->tag_active, c->dec);
    g_sink ^= (uint32_t)rc;
}

/* =========================================================================
 * Case 5: x25519_ecdh (Class 0: fixed sparse scalar vs Class 1: random scalar)
 * ========================================================================= */
typedef struct {
    uint8_t priv0[NOXTLS_X25519_KEY_SIZE];
    uint8_t priv1[NOXTLS_X25519_KEY_SIZE];
    uint8_t peer_pub[NOXTLS_X25519_KEY_SIZE];
    uint8_t ss[NOXTLS_X25519_KEY_SIZE];
} ctx_x25519_t;

static int init_x25519(void *vctx)
{
    ctx_x25519_t *c = (ctx_x25519_t *)vctx;
    uint8_t peer_priv[NOXTLS_X25519_KEY_SIZE];
    memset(c->priv0, 0x00, sizeof(c->priv0));
    noxtls_x25519_clamp_scalar(c->priv0);
    if (noxtls_x25519_generate_key(peer_priv, c->peer_pub) != NOXTLS_RETURN_SUCCESS) {
        return -1;
    }
    return 0;
}

static void prep_x25519(void *vctx, int cls)
{
    ctx_x25519_t *c = (ctx_x25519_t *)vctx;
    if (cls != 0) {
        rng_fill(c->priv1, sizeof(c->priv1));
        noxtls_x25519_clamp_scalar(c->priv1);
    }
}

static void exec_x25519(void *vctx, int cls)
{
    ctx_x25519_t *c = (ctx_x25519_t *)vctx;
    const uint8_t *sk = (cls == 0) ? c->priv0 : c->priv1;
    noxtls_return_t rc = noxtls_x25519_shared_secret(sk, c->peer_pub, c->ss);
    g_sink ^= (uint32_t)rc ^ (uint32_t)c->ss[0];
}

/* =========================================================================
 * Case 6: ed25519_sign (Class 0: fixed zero seed vs Class 1: random seed)
 * ========================================================================= */
typedef struct {
    uint8_t seed0[NOXTLS_ED25519_PRIVATE_KEY_SIZE];
    uint8_t seed1[NOXTLS_ED25519_PRIVATE_KEY_SIZE];
    uint8_t msg[64];
    uint8_t sig[NOXTLS_ED25519_SIGNATURE_SIZE];
} ctx_ed25519_t;

static int init_ed25519(void *vctx)
{
    ctx_ed25519_t *c = (ctx_ed25519_t *)vctx;
    memset(c->seed0, 0x00, sizeof(c->seed0));
    rng_fill(c->msg, sizeof(c->msg));
    return 0;
}

static void prep_ed25519(void *vctx, int cls)
{
    ctx_ed25519_t *c = (ctx_ed25519_t *)vctx;
    if (cls != 0) {
        rng_fill(c->seed1, sizeof(c->seed1));
    }
}

static void exec_ed25519(void *vctx, int cls)
{
    ctx_ed25519_t *c = (ctx_ed25519_t *)vctx;
    const uint8_t *seed = (cls == 0) ? c->seed0 : c->seed1;
    noxtls_return_t rc = noxtls_ed25519_sign(seed, c->msg, (uint32_t)sizeof(c->msg), c->sig);
    g_sink ^= (uint32_t)rc ^ (uint32_t)c->sig[0];
}

/* =========================================================================
 * Case 7: ecc_p256_ecdh (Class 0: sparse small scalar vs Class 1: random scalar)
 * ========================================================================= */
typedef struct {
    ecc_key_t key0;
    ecc_key_t key1;
    ecc_key_t peer;
    uint8_t ss[ECC_MAX_KEY_SIZE];
} ctx_ecc_p256_t;

static int init_ecc_p256(void *vctx)
{
    ctx_ecc_p256_t *c = (ctx_ecc_p256_t *)vctx;
    uint8_t d_sparse[32];
    uint8_t d_init[32];

    memset(d_sparse, 0x00, sizeof(d_sparse));
    d_sparse[31] = 0x05U; /* Low-Hamming-weight scalar = 5 */

    rng_fill(d_init, sizeof(d_init));
    d_init[0] &= 0x7FU;
    d_init[31] |= 0x01U;

    if (noxtls_ecc_key_import_private(&c->key0, NOXTLS_ECC_SECP256R1, d_sparse, 32U) != NOXTLS_RETURN_SUCCESS ||
        noxtls_ecc_key_import_private(&c->key1, NOXTLS_ECC_SECP256R1, d_init, 32U) != NOXTLS_RETURN_SUCCESS ||
        noxtls_ecc_key_generate(&c->peer, NOXTLS_ECC_SECP256R1) != NOXTLS_RETURN_SUCCESS) {
        return -1;
    }
    return 0;
}

static void prep_ecc_p256(void *vctx, int cls)
{
    ctx_ecc_p256_t *c = (ctx_ecc_p256_t *)vctx;
    if (cls != 0) {
        /* Guaranteed in [1, n-1] for P-256 (n starts with 0xFFFFFFFF...) */
        rng_fill(c->key1.d, 32U);
        c->key1.d[0] &= 0x7FU;
        c->key1.d[31] |= 0x01U;
    }
}

static void exec_ecc_p256(void *vctx, int cls)
{
    ctx_ecc_p256_t *c = (ctx_ecc_p256_t *)vctx;
    ecc_key_t *k = (cls == 0) ? &c->key0 : &c->key1;
    uint32_t ss_len = (uint32_t)sizeof(c->ss);
    noxtls_return_t rc = noxtls_ecdh_compute_shared_secret(k, &c->peer.Q, c->ss, &ss_len);
    g_sink ^= (uint32_t)rc ^ (uint32_t)c->ss[0];
}

static void cleanup_ecc_p256(void *vctx)
{
    ctx_ecc_p256_t *c = (ctx_ecc_p256_t *)vctx;
    noxtls_ecc_key_free(&c->key0);
    noxtls_ecc_key_free(&c->key1);
    noxtls_ecc_key_free(&c->peer);
}

/* =========================================================================
 * Case 8: mlkem768_decaps (Class 0: valid ct vs Class 1: tampered implicit reject)
 * ========================================================================= */
#if defined(NOXTLS_FEATURE_ML_KEM) && NOXTLS_FEATURE_ML_KEM
typedef struct {
    uint8_t pk[NOXTLS_MLKEM_MAX_PUBLIC_KEY_LEN];
    uint8_t sk[NOXTLS_MLKEM_MAX_SECRET_KEY_LEN];
    uint8_t ct_valid[NOXTLS_MLKEM_MAX_CIPHERTEXT_LEN];
    uint8_t ct_bad[NOXTLS_MLKEM_MAX_CIPHERTEXT_LEN];
    uint8_t ss[NOXTLS_MLKEM_SHARED_SECRET_LEN];
    uint32_t ct_len;
} ctx_mlkem768_t;

static int init_mlkem768(void *vctx)
{
    ctx_mlkem768_t *c = (ctx_mlkem768_t *)vctx;
    uint8_t ss_enc[NOXTLS_MLKEM_SHARED_SECRET_LEN];
    c->ct_len = noxtls_mlkem_ciphertext_len(NOXTLS_MLKEM_768);
    if (noxtls_mlkem_keygen(NOXTLS_MLKEM_768, c->pk, c->sk) != NOXTLS_RETURN_SUCCESS ||
        noxtls_mlkem_encaps(NOXTLS_MLKEM_768, c->pk, c->ct_valid, ss_enc) != NOXTLS_RETURN_SUCCESS) {
        return -1;
    }
    memcpy(c->ct_bad, c->ct_valid, c->ct_len);
    c->ct_bad[0] ^= 0xFFU;
    c->ct_bad[c->ct_len / 2U] ^= 0x55U;
    return 0;
}

static void prep_mlkem768(void *vctx, int cls)
{
    ctx_mlkem768_t *c = (ctx_mlkem768_t *)vctx;
    if (cls != 0) {
        /* Vary the corrupted byte slightly while remaining an invalid ciphertext */
        c->ct_bad[0] = (uint8_t)(c->ct_valid[0] ^ (uint8_t)((rng_next64() & 0xFEU) | 0x01U));
    }
}

static void exec_mlkem768(void *vctx, int cls)
{
    ctx_mlkem768_t *c = (ctx_mlkem768_t *)vctx;
    const uint8_t *ct = (cls == 0) ? c->ct_valid : c->ct_bad;
    noxtls_return_t rc = noxtls_mlkem_decaps(NOXTLS_MLKEM_768, c->pk, c->sk, ct, c->ss);
    g_sink ^= (uint32_t)rc ^ (uint32_t)c->ss[0];
}
#endif

static const dudect_case_t g_dudect_cases[] = {
    {
        "ct_memcmp", 256U, 64U,
        init_ct_memcmp, prep_ct_memcmp, exec_ct_memcmp, NULL, sizeof(ctx_ct_memcmp_t),
        "Equal 32B vs byte-0 mismatch (batched x256)"
    },
    {
        "aes_gcm_encrypt", 16U, 64U,
        init_aes_gcm_enc, prep_aes_gcm_enc, exec_aes_gcm_enc, NULL, sizeof(ctx_aes_gcm_enc_t),
        "AES-256-GCM fixed zero key/pt vs random key/pt (batched x16)"
    },
    {
        "aes_gcm_decrypt_tag", 16U, 64U,
        init_aes_gcm_tag, prep_aes_gcm_tag, exec_aes_gcm_tag, NULL, sizeof(ctx_aes_gcm_tag_t),
        "AES-256-GCM invalid tag byte-0 diff vs byte-15 diff (batched x16)"
    },
    {
        "chacha20_poly1305_tag", 16U, 64U,
        init_chacha_tag, prep_chacha_tag, exec_chacha_tag, NULL, sizeof(ctx_chacha_tag_t),
        "ChaCha20-Poly1305 invalid tag byte-0 diff vs byte-15 diff (batched x16)"
    },
    {
        "x25519_ecdh", 1U, 32U,
        init_x25519, prep_x25519, exec_x25519, NULL, sizeof(ctx_x25519_t),
        "X25519 fixed low-HW scalar vs random scalar"
    },
    {
        "ed25519_sign", 1U, 32U,
        init_ed25519, prep_ed25519, exec_ed25519, NULL, sizeof(ctx_ed25519_t),
        "Ed25519 fixed zero seed vs random seed"
    },
    {
        "ecc_p256_ecdh", 1U, 16U,
        init_ecc_p256, prep_ecc_p256, exec_ecc_p256, cleanup_ecc_p256, sizeof(ctx_ecc_p256_t),
        "NIST P-256 ECDH sparse scalar vs random full-width scalar"
    },
#if defined(NOXTLS_FEATURE_ML_KEM) && NOXTLS_FEATURE_ML_KEM
    {
        "mlkem768_decaps", 1U, 32U,
        init_mlkem768, prep_mlkem768, exec_mlkem768, NULL, sizeof(ctx_mlkem768_t),
        "ML-KEM-768 valid ciphertext vs tampered ciphertext (implicit reject)"
    },
#endif
};

static const size_t g_dudect_case_count = sizeof(g_dudect_cases) / sizeof(g_dudect_cases[0]);

static void print_usage(const char *prog)
{
    printf("Usage: %s [options]\n"
           "  --samples N     Samples per class (default: 2000, range: 100..100000)\n"
           "  --threshold T   Hard failure |t| threshold (default: 10.0; advisory warn at 4.5)\n"
           "  --strict        Set hard failure threshold to 4.5\n"
           "  --case NAME     Run only the named case (or 'all' / 'list')\n"
           "  --help          Show this help\n", prog);
}

int main(int argc, char **argv)
{
    size_t samples = 2000U;
    double threshold = 10.0;
    const double advisory_threshold = 4.5;
    const char *filter = "all";
    int argi;
    int failures = 0;
    int warnings = 0;
    int executed = 0;
    size_t i;

    for (argi = 1; argi < argc; argi += 1) {
        if (strcmp(argv[argi], "--samples") == 0 && argi + 1 < argc) {
            long v = strtol(argv[++argi], NULL, 10);
            if (v < 100L || v > 100000L) {
                fprintf(stderr, "Invalid --samples value (expected 100..100000)\n");
                return 2;
            }
            samples = (size_t)v;
        } else if (strcmp(argv[argi], "--threshold") == 0 && argi + 1 < argc) {
            threshold = strtod(argv[++argi], NULL);
            if (threshold <= 0.0) {
                fprintf(stderr, "Invalid --threshold value\n");
                return 2;
            }
        } else if (strcmp(argv[argi], "--strict") == 0) {
            threshold = 4.5;
        } else if (strcmp(argv[argi], "--case") == 0 && argi + 1 < argc) {
            filter = argv[++argi];
        } else if (strcmp(argv[argi], "list") == 0) {
            filter = "list";
        } else if (strcmp(argv[argi], "--help") == 0 || strcmp(argv[argi], "-h") == 0) {
            print_usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[argi]);
            print_usage(argv[0]);
            return 2;
        }
    }

    if (strcmp(filter, "list") == 0) {
        for (i = 0U; i < g_dudect_case_count; i += 1U) {
            printf("%-22s %s\n", g_dudect_cases[i].name, g_dudect_cases[i].description);
        }
        return 0;
    }

    timer_init();

    printf("NoxTLS dudect Welch's t-test Suite (samples/class=%zu, trim=5%%, warn>=%.1f, fail>=%.1f)\n",
           samples, advisory_threshold, threshold);
    printf("%-22s | %7s | %12s | %12s | %8s | %s\n",
           "case", "samples", "mean0 (ns)", "mean1 (ns)", "max |t|", "status");
    printf("-----------------------+---------+--------------+--------------+----------+--------\n");
    fflush(stdout);

    for (i = 0U; i < g_dudect_case_count; i += 1U) {
        const dudect_case_t *tc = &g_dudect_cases[i];
        dudect_stats_t st;
        const char *status;

        if (strcmp(filter, "all") != 0 && strcmp(filter, tc->name) != 0) {
            continue;
        }

        executed += 1;
        if (run_dudect_case(tc, samples, &st) != 0) {
            printf("%-22s | %7zu | %12s | %12s | %8s | ERROR\n",
                   tc->name, samples, "-", "-", "-");
            failures += 1;
            continue;
        }

        if (st.abs_t >= threshold) {
            status = "FAIL";
            failures += 1;
        } else if (st.abs_t >= advisory_threshold) {
            status = "WARN";
            warnings += 1;
        } else {
            status = "PASS";
        }

        printf("%-22s | %7zu | %12.1f | %12.1f | %8.2f | %s\n",
               tc->name, st.used_samples, st.mean0_ns, st.mean1_ns, st.abs_t, status);
        fflush(stdout);
    }

    if (executed == 0) {
        fprintf(stderr, "No matching case for --case '%s'. Use '--case list' to inspect cases.\n", filter);
        return 2;
    }

    printf("-----------------------+---------+--------------+--------------+----------+--------\n");
    printf("dudect summary: %d executed, %d warnings (|t|>=%.1f), %d failures (|t|>=%.1f)\n",
           executed, warnings, advisory_threshold, failures, threshold);
    return (failures == 0) ? 0 : 1;
}

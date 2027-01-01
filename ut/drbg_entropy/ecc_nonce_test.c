/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    ecc_nonce_test.c
* Summary: RFC 6979 and hedged ECDSA vectors, SEC1 point codec, blinded scalar multiplication
*****************************************************************************/
#include <stdint.h>
#include <string.h>

#include "crypto_sym_test_util.h"
#include "noxtls_config.h"
#include "drbg/noxtls_drbg.h"
#include "pkc/ecc/noxtls_ecc.h"
#include "pkc/ecdsa/noxtls_ecdsa.h"
#include "pkc/ecdh/noxtls_ecdh.h"
#include "ecdsa_rfc6979_vectors.h"

#define N(a) ((uint32_t)(sizeof(a) / sizeof((a)[0])))

static int hash_enabled(noxtls_hash_algos_t h)
{
    if (h == NOXTLS_HASH_SHA1) { return NOXTLS_FEATURE_SHA1; }
    if (h == NOXTLS_HASH_SHA_224) { return NOXTLS_FEATURE_SHA224; }
    if (h == NOXTLS_HASH_SHA_384) { return NOXTLS_FEATURE_SHA384; }
    if (h == NOXTLS_HASH_SHA_512) { return NOXTLS_FEATURE_SHA512; }
    return 1;
}

#if NOXTLS_FEATURE_HMAC_DRBG
static void rfc6979_vectors(void)
{
    uint32_t i;
    uint32_t ran = 0U;

    cs_section("RFC 6979");
    for (i = 0U; i < N(k_rfc6979_vectors); i += 1U) {
        const rfc6979_vector_t *v = &k_rfc6979_vectors[i];
        const uint8_t *msg = (const uint8_t *)v->msg;
        const uint32_t msg_len = (uint32_t)strlen(v->msg);
        ecc_key_t key;
        ecdsa_signature_t sig;
        uint32_t size;

        if ((noxtls_ecc_curve_get(v->curve) == NULL) || (hash_enabled(v->hash) == 0)) {
            continue;
        }
        size = noxtls_ecc_curve_get(v->curve)->size;
        ran += 1U;
        CHECK_RC(noxtls_ecc_key_import_private(&key, v->curve, v->d, size), NOXTLS_RETURN_SUCCESS);
        (void)memset(&sig, 0, sizeof(sig));
        sig.size = size;
        CHECK_RC(noxtls_ecdsa_sign_ex(&key, msg, msg_len, &sig, v->hash, NOXTLS_ECDSA_NONCE_DETERMINISTIC),
                 NOXTLS_RETURN_SUCCESS);
        if (!CHECK((memcmp(sig.r, v->r, size) == 0) && (memcmp(sig.s, v->s, size) == 0))) {
            (void)fprintf(stderr, "  vector %u (curve %u hash %u %s)\n", (unsigned)i,
                          (unsigned)v->curve, (unsigned)v->hash, v->msg);
        }
        CHECK_RC(noxtls_ecdsa_verify(&key, msg, msg_len, &sig, v->hash), NOXTLS_RETURN_SUCCESS);
        (void)noxtls_ecc_key_free(&key);
    }
    CHECK(ran != 0U);
}

static void hedged_vectors(void)
{
    uint32_t i;

    cs_section("hedged ECDSA");
    for (i = 0U; i < N(k_hedged_vectors); i += 1U) {
        const hedged_vector_t *v = &k_hedged_vectors[i];
        ecc_key_t key;
        ecdsa_signature_t sig;
        ecdsa_signature_t other;
        uint32_t size;

        if ((noxtls_ecc_curve_get(v->curve) == NULL) || (hash_enabled(v->hash) == 0)) {
            continue;
        }
        size = noxtls_ecc_curve_get(v->curve)->size;
        CHECK_RC(noxtls_ecc_key_import_private(&key, v->curve, v->d, size), NOXTLS_RETURN_SUCCESS);
        (void)memset(&sig, 0, sizeof(sig));
        (void)memset(&other, 0, sizeof(other));
        CHECK_RC(noxtls_ecdsa_sign_digest_noise(&key, v->digest, v->digest_len, &sig, v->hash, v->z, v->z_len),
                 NOXTLS_RETURN_SUCCESS);
        CHECK((memcmp(sig.r, v->r, size) == 0) && (memcmp(sig.s, v->s, size) == 0));
        /* Fresh noise: a different, valid signature. */
        CHECK_RC(noxtls_ecdsa_sign_digest_ex(&key, v->digest, v->digest_len, &other, v->hash,
                                             NOXTLS_ECDSA_NONCE_HEDGED), NOXTLS_RETURN_SUCCESS);
        CHECK(memcmp(other.r, sig.r, size) != 0);
        CHECK_RC(noxtls_ecdsa_verify_digest(&key, v->digest, v->digest_len, &other), NOXTLS_RETURN_SUCCESS);
        (void)noxtls_ecc_key_free(&key);
    }
}
#endif

static void nonce_api(void)
{
    const rfc6979_vector_t *v = NULL;
    ecc_key_t key;
    ecdsa_signature_t a;
    ecdsa_signature_t b;
    uint8_t digest[32] = { 9U, 8U, 7U };
    uint32_t size;
    uint32_t i;

    for (i = 0U; (i < N(k_rfc6979_vectors)) && (v == NULL); i += 1U) {
        if (noxtls_ecc_curve_get(k_rfc6979_vectors[i].curve) != NULL) {
            v = &k_rfc6979_vectors[i];
        }
    }
    if (v == NULL) {
        return;
    }
    cs_section("nonce API");
    size = noxtls_ecc_curve_get(v->curve)->size;
    CHECK_RC(noxtls_ecc_key_import_private(&key, v->curve, v->d, size), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_ecdsa_sign_digest_ex(&key, digest, 32U, &a, NOXTLS_HASH_SHA_256, 3U),
             NOXTLS_RETURN_INVALID_PARAM);
    CHECK_RC(noxtls_ecdsa_sign_digest_ex(&key, digest, 65U, &a, NOXTLS_HASH_SHA_256, NOXTLS_ECDSA_NONCE_RANDOM),
             NOXTLS_RETURN_INVALID_PARAM);
    CHECK_RC(noxtls_ecdsa_sign_digest_ex(&key, digest, 32U, &a, NOXTLS_HASH_SHA_256, NOXTLS_ECDSA_NONCE_RANDOM),
             NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_ecdsa_verify_digest(&key, digest, 32U, &a), NOXTLS_RETURN_SUCCESS);
    /* The configured default mode. */
    CHECK_RC(noxtls_ecdsa_sign_digest(&key, digest, 32U, &a), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_ecdsa_sign_digest(&key, digest, 32U, &b), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_ecdsa_verify_digest(&key, digest, 32U, &b), NOXTLS_RETURN_SUCCESS);
#if NOXTLS_ECDSA_NONCE_MODE == NOXTLS_ECDSA_NONCE_DETERMINISTIC
    CHECK(memcmp(a.r, b.r, size) == 0);
#else
    CHECK(memcmp(a.r, b.r, size) != 0);
#endif
#if NOXTLS_FEATURE_HMAC_DRBG
    CHECK_RC(noxtls_ecdsa_sign_digest_noise(&key, digest, 32U, &a, NOXTLS_HASH_SHA_256, NULL, 32U),
             NOXTLS_RETURN_NULL);
    CHECK_RC(noxtls_ecdsa_sign_digest_noise(&key, digest, 32U, &a, NOXTLS_HASH_SHA_256, digest, 0U),
             NOXTLS_RETURN_INVALID_PARAM);
#else
    CHECK_RC(noxtls_ecdsa_sign_digest_ex(&key, digest, 32U, &a, NOXTLS_HASH_SHA_256,
                                         NOXTLS_ECDSA_NONCE_DETERMINISTIC), NOXTLS_RETURN_NOT_SUPPORTED);
#endif
    (void)noxtls_ecc_key_free(&key);
}

static void point_codec(void)
{
    uint32_t i;

    cs_section("SEC1 points");
    for (i = 0U; i < N(k_ec_point_vectors); i += 1U) {
        const ec_point_vector_t *v = &k_ec_point_vectors[i];
        const ecc_curve_params_t *c = noxtls_ecc_curve_get(v->curve);
        uint8_t in[1U + (2U * 66U)];
        uint8_t comp[1U + 66U];
        uint8_t out[1U + (2U * 66U)];
        uint32_t len;
        uint32_t size;
        ecc_point_t p;
        ecc_key_t key;

        if (c == NULL) {
            continue;
        }
        size = c->size;
        in[0] = 0x04U;
        (void)memcpy(&in[1], v->xy, (size_t)(2U * size));
        CHECK_RC(noxtls_ecc_point_decode(&p, c, in, 1U + (2U * size)), NOXTLS_RETURN_SUCCESS);
        len = sizeof(out);
        CHECK_RC(noxtls_ecc_point_encode(&p, c, 0U, out, &len), NOXTLS_RETURN_SUCCESS);
        CHECK((len == (1U + (2U * size))) && (memcmp(out, in, len) == 0));
        len = 2U * size;
        CHECK_RC(noxtls_ecc_point_encode(&p, c, 0U, out, &len), NOXTLS_RETURN_INVALID_PARAM);
        CHECK_RC(noxtls_ecc_point_decode(&p, c, in, 2U * size), NOXTLS_RETURN_INVALID_PARAM);
        in[2U * size] ^= 1U; /* off curve */
        CHECK_RC(noxtls_ecc_point_decode(&p, c, in, 1U + (2U * size)), NOXTLS_RETURN_FAILED);
        in[2U * size] ^= 1U;
        in[0] = 0x06U; /* hybrid */
        CHECK_RC(noxtls_ecc_point_decode(&p, c, in, 1U + (2U * size)), NOXTLS_RETURN_INVALID_PARAM);

        comp[0] = (uint8_t)(0x02U | (v->xy[(2U * size) - 1U] & 1U));
        (void)memcpy(&comp[1], v->xy, (size_t)size);
#if NOXTLS_FEATURE_ECC_POINT_COMPRESSION
        CHECK_RC(noxtls_ecc_key_import_public(&key, v->curve, comp, 1U + size), NOXTLS_RETURN_SUCCESS);
        CHECK(memcmp(key.Q.y, &v->xy[size], (size_t)size) == 0);
        len = sizeof(out);
        CHECK_RC(noxtls_ecc_point_encode(&key.Q, c, 1U, out, &len), NOXTLS_RETURN_SUCCESS);
        CHECK((len == (1U + size)) && (memcmp(out, comp, len) == 0));
        (void)noxtls_ecc_key_free(&key);
        /* The other parity gives the negated point. */
        comp[0] ^= 1U;
        CHECK_RC(noxtls_ecc_point_decode(&p, c, comp, 1U + size), NOXTLS_RETURN_SUCCESS);
        CHECK(memcmp(p.y, &v->xy[size], (size_t)size) != 0);
        CHECK_RC(noxtls_ecc_point_decode(&p, c, comp, size), NOXTLS_RETURN_INVALID_PARAM);
        /* x >= p */
        (void)memset(&comp[1], 0xFF, (size_t)size);
        CHECK_RC(noxtls_ecc_point_decode(&p, c, comp, 1U + size), NOXTLS_RETURN_FAILED);
        /* About half of all x have no point: each result is valid or cleanly rejected. */
        {
            uint32_t x;
            uint32_t rejected = 0U;

            (void)memset(&comp[1], 0, (size_t)size);
            for (x = 1U; x <= 24U; x += 1U) {
                noxtls_return_t rc;

                comp[size] = (uint8_t)x;
                rc = noxtls_ecc_point_decode(&p, c, comp, 1U + size);
                if (rc == NOXTLS_RETURN_SUCCESS) {
                    CHECK_RC(noxtls_ecc_point_validate_public(&p, c), NOXTLS_RETURN_SUCCESS);
                } else {
                    CHECK_RC(rc, NOXTLS_RETURN_FAILED);
                    rejected += 1U;
                }
            }
            CHECK((rejected != 0U) && (rejected != 24U));
        }
#else
        CHECK_RC(noxtls_ecc_key_import_public(&key, v->curve, comp, 1U + size), NOXTLS_RETURN_NOT_SUPPORTED);
        len = sizeof(out);
        in[0] = 0x04U;
        CHECK_RC(noxtls_ecc_point_decode(&p, c, in, 1U + (2U * size)), NOXTLS_RETURN_SUCCESS);
        CHECK_RC(noxtls_ecc_point_encode(&p, c, 1U, out, &len), NOXTLS_RETURN_NOT_SUPPORTED);
#endif
    }
}

/* The blinded (secret) and unblinded (public) paths must agree, for G and another point. */
static void blinded_multiply(void)
{
    uint32_t i;

    cs_section("blinded scalar multiplication");
    for (i = 0U; i < N(k_ec_point_vectors); i += 2U) {
        const ecc_curve_params_t *c = noxtls_ecc_curve_get(k_ec_point_vectors[i].curve);
        uint8_t k[66];
        uint8_t in[1U + (2U * 66U)];
        ecc_point_t q;
        ecc_point_t a;
        ecc_point_t b;
        uint32_t size;
        uint32_t round;

        if (c == NULL) {
            continue;
        }
        size = c->size;
        in[0] = 0x04U;
        (void)memcpy(&in[1], k_ec_point_vectors[i].xy, (size_t)(2U * size));
        CHECK_RC(noxtls_ecc_point_decode(&q, c, in, 1U + (2U * size)), NOXTLS_RETURN_SUCCESS);
        for (round = 0U; round < 6U; round += 1U) {
            const ecc_point_t *p = ((round & 1U) == 0U) ? &c->G : &q;
            uint32_t j;

            for (j = 0U; j < size; j += 1U) {
                k[j] = (uint8_t)((j * 29U) + (round * 71U) + i + 1U);
            }
            if (round >= 4U) {
                (void)memset(k, 0, (size_t)size);
                k[size - 1U] = (uint8_t)(round - 4U); /* 0 and 1 */
            }
            CHECK_RC(noxtls_ecc_point_multiply(&a, k, p, c), NOXTLS_RETURN_SUCCESS);
            CHECK_RC(noxtls_ecc_point_multiply_public(&b, k, p, c), NOXTLS_RETURN_SUCCESS);
            CHECK((memcmp(a.x, b.x, (size_t)size) == 0) && (memcmp(a.y, b.y, (size_t)size) == 0));
        }
    }
}

#if NOXTLS_FEATURE_ECC_RESTARTABLE
/* Drive one operation to completion; returns its final status and counts the calls. */
#define RUN_RESTART(rc_var, calls, call)                       \
    do {                                                       \
        (calls) = 0U;                                          \
        do {                                                   \
            (rc_var) = (call);                                 \
            (calls) += 1U;                                     \
        } while (((rc_var) == NOXTLS_RETURN_IN_PROGRESS) && ((calls) < 5000U)); \
    } while (0)

static void restartable(void)
{
    uint32_t i;

    cs_section("restartable ECC");
    for (i = 0U; i < N(k_ec_point_vectors); i += 2U) {
        const ecc_curve_params_t *c = noxtls_ecc_curve_get(k_ec_point_vectors[i].curve);
        const ecc_curve_t curve = k_ec_point_vectors[i].curve;
        ecc_key_t a;
        ecc_key_t b;
        ecdsa_signature_t sig;
        noxtls_ecc_restart_t ctx;
        uint8_t digest[32] = { 1U, 2U, 3U };
        uint8_t s1[66];
        uint8_t s2[66];
        uint32_t s1_len = sizeof(s1);
        uint32_t s2_len = sizeof(s2);
        uint32_t calls = 0U;
        noxtls_return_t rc;

        if (c == NULL) {
            continue;
        }
        CHECK_RC(noxtls_ecc_key_generate(&a, curve), NOXTLS_RETURN_SUCCESS);
        CHECK_RC(noxtls_ecc_key_generate(&b, curve), NOXTLS_RETURN_SUCCESS);

        noxtls_ecc_restart_init(&ctx, 16U);
        RUN_RESTART(rc, calls, noxtls_ecdsa_sign_restartable(&ctx, &a, digest, 32U, &sig, NOXTLS_HASH_SHA_256));
        CHECK_RC(rc, NOXTLS_RETURN_SUCCESS);
        CHECK(calls > 8U);
        CHECK_RC(noxtls_ecdsa_verify_digest(&a, digest, 32U, &sig), NOXTLS_RETURN_SUCCESS);
        RUN_RESTART(rc, calls, noxtls_ecdsa_verify_restartable(&ctx, &a, digest, 32U, &sig));
        CHECK_RC(rc, NOXTLS_RETURN_SUCCESS);
        CHECK(calls > 16U);
        digest[0] ^= 1U;
        RUN_RESTART(rc, calls, noxtls_ecdsa_verify_restartable(&ctx, &a, digest, 32U, &sig));
        CHECK_RC(rc, NOXTLS_RETURN_FAILED);

        CHECK_RC(noxtls_ecdh_compute_shared_secret(&a, &b.Q, s1, &s1_len), NOXTLS_RETURN_SUCCESS);
        RUN_RESTART(rc, calls, noxtls_ecdh_compute_shared_secret_restartable(&ctx, &b, &a.Q, s2, &s2_len));
        CHECK_RC(rc, NOXTLS_RETURN_SUCCESS);
        CHECK((s1_len == s2_len) && (memcmp(s1, s2, s1_len) == 0));

        /* A pending operation rejects another one until it is freed. */
        CHECK_RC(noxtls_ecdsa_sign_restartable(&ctx, &a, digest, 32U, &sig, NOXTLS_HASH_SHA_256),
                 NOXTLS_RETURN_IN_PROGRESS);
        CHECK_RC(noxtls_ecdsa_verify_restartable(&ctx, &a, digest, 32U, &sig), NOXTLS_RETURN_BAD_STATE);
        noxtls_ecc_restart_free(&ctx);
        CHECK(ctx.op == NOXTLS_ECC_RESTART_IDLE);
        /* No limit: one call. */
        noxtls_ecc_restart_init(&ctx, 0U);
        CHECK_RC(noxtls_ecdsa_sign_restartable(&ctx, &a, digest, 32U, &sig, NOXTLS_HASH_SHA_256),
                 NOXTLS_RETURN_SUCCESS);
        CHECK_RC(noxtls_ecdsa_verify_restartable(&ctx, &a, digest, 32U, &sig), NOXTLS_RETURN_SUCCESS);
        (void)noxtls_ecc_key_free(&a);
        (void)noxtls_ecc_key_free(&b);
    }
}
#endif

int main(void)
{
#if NOXTLS_FEATURE_HMAC_DRBG
    rfc6979_vectors();
    hedged_vectors();
#endif
    nonce_api();
    point_codec();
    blinded_multiply();
#if NOXTLS_FEATURE_ECC_RESTARTABLE
    restartable();
#endif
    return cs_finish("ecc_nonce_test");
}

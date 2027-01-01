/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    drbg_mech_test.c
* Summary: HMAC_DRBG (NIST CAVP) and Hash_DRBG (OpenSSL) vectors, limits and self-tests
*****************************************************************************/
#include <stdint.h>
#include <string.h>

#include "crypto_sym_test_util.h"
#include "noxtls_config.h"
#include "drbg/noxtls_drbg.h"

static uint32_t g_entropy_calls;
static int g_entropy_fail;

static noxtls_return_t test_entropy(uint8_t *out, uint32_t len)
{
    uint32_t i;

    if (g_entropy_fail != 0) {
        return NOXTLS_RETURN_FAILED;
    }
    g_entropy_calls += 1U;
    for (i = 0U; i < len; i += 1U) {
        out[i] = (uint8_t)((i * 37U) + (g_entropy_calls * 101U));
    }
    return NOXTLS_RETURN_SUCCESS;
}

#if NOXTLS_FEATURE_HMAC_DRBG
#include "drbg_hmac_vectors.h"

static void hmac_vectors(void)
{
    uint32_t i;
    uint32_t ran = 0U;

    cs_section("HMAC_DRBG CAVP");
    for (i = 0U; i < (sizeof(k_drbg_hmac_vectors) / sizeof(k_drbg_hmac_vectors[0])); i += 1U) {
        const drbg_hmac_vector_t *v = &k_drbg_hmac_vectors[i];
        noxtls_hmac_drbg_state_t st;
        uint8_t out[256];
        const uint32_t flags = (v->mode == 2U) ? DRBG_FLAG_PREDICTION_RESISTANCE : 0U;
        const uint8_t *reseed = &v->ent[48];
        noxtls_return_t rc;

        /* entropy_input (32) || nonce (16), passed as one entropy input. */
        rc = noxtls_hmac_drbg_instantiate(&st, v->hash, flags, v->ent, 32U, &v->ent[32], 16U,
                                          (v->pers_len != 0U) ? v->pers : NULL, v->pers_len);
        if (rc == NOXTLS_RETURN_INVALID_ALGORITHM) {
            continue; /* hash not in this build */
        }
        ran += 1U;
        CHECK_RC(rc, NOXTLS_RETURN_SUCCESS);
        if (v->mode == 1U) {
            CHECK_RC(noxtls_hmac_drbg_reseed(&st, reseed, 32U, (v->radd_len != 0U) ? v->radd : NULL,
                                             v->radd_len), NOXTLS_RETURN_SUCCESS);
        }
        if (v->mode == 2U) {
            /* Prediction resistance with vector entropy: reseed, then generate without
             * additional input (SP 800-90A 9.3.1 step 7). */
            st.flags = 0U;
            CHECK_RC(noxtls_hmac_drbg_reseed(&st, reseed, 32U, (v->add1_len != 0U) ? v->add1 : NULL,
                                             v->add1_len), NOXTLS_RETURN_SUCCESS);
            CHECK_RC(noxtls_hmac_drbg_generate(&st, out, v->out_len * 8U, NULL, 0U), NOXTLS_RETURN_SUCCESS);
            CHECK_RC(noxtls_hmac_drbg_reseed(&st, &reseed[32], 32U, (v->add2_len != 0U) ? v->add2 : NULL,
                                             v->add2_len), NOXTLS_RETURN_SUCCESS);
            CHECK_RC(noxtls_hmac_drbg_generate(&st, out, v->out_len * 8U, NULL, 0U), NOXTLS_RETURN_SUCCESS);
        } else {
            CHECK_RC(noxtls_hmac_drbg_generate(&st, out, v->out_len * 8U,
                                               (v->add1_len != 0U) ? v->add1 : NULL, v->add1_len),
                     NOXTLS_RETURN_SUCCESS);
            CHECK_RC(noxtls_hmac_drbg_generate(&st, out, v->out_len * 8U,
                                               (v->add2_len != 0U) ? v->add2 : NULL, v->add2_len),
                     NOXTLS_RETURN_SUCCESS);
        }
        CHECK(memcmp(out, v->out, v->out_len) == 0);
        (void)noxtls_hmac_drbg_uninstantiate(&st);
    }
    CHECK(ran != 0U);
}
#endif

#if NOXTLS_FEATURE_HASH_DRBG
#include "drbg_hash_vectors.h"

static void hash_vectors(void)
{
    uint32_t i;

    cs_section("Hash_DRBG vectors");
    for (i = 0U; i < (sizeof(k_drbg_hash_vectors) / sizeof(k_drbg_hash_vectors[0])); i += 1U) {
        const drbg_hash_vector_t *v = &k_drbg_hash_vectors[i];
        noxtls_hash_drbg_state_t st;
        uint8_t out[128];
        const uint32_t n = (v->use_inputs != 0U) ? 32U : 0U;
        noxtls_return_t rc;

        rc = noxtls_hash_drbg_instantiate(&st, v->hash, 0U, v->ent, 48U, v->nonce, 16U,
                                          (n != 0U) ? v->pers : NULL, n);
        if (rc == NOXTLS_RETURN_INVALID_ALGORITHM) {
            continue;
        }
        CHECK_RC(rc, NOXTLS_RETURN_SUCCESS);
        if (v->mode == 1U) {
            CHECK_RC(noxtls_hash_drbg_reseed(&st, v->reseed, 32U, (n != 0U) ? v->radd : NULL, n),
                     NOXTLS_RETURN_SUCCESS);
        }
        if (v->mode == 2U) {
            CHECK_RC(noxtls_hash_drbg_reseed(&st, v->pr1, 32U, (n != 0U) ? v->add1 : NULL, n),
                     NOXTLS_RETURN_SUCCESS);
            CHECK_RC(noxtls_hash_drbg_generate(&st, out, 1024U, NULL, 0U), NOXTLS_RETURN_SUCCESS);
            CHECK_RC(noxtls_hash_drbg_reseed(&st, v->pr2, 32U, (n != 0U) ? v->add2 : NULL, n),
                     NOXTLS_RETURN_SUCCESS);
            CHECK_RC(noxtls_hash_drbg_generate(&st, out, 1024U, NULL, 0U), NOXTLS_RETURN_SUCCESS);
        } else {
            CHECK_RC(noxtls_hash_drbg_generate(&st, out, 1024U, (n != 0U) ? v->add1 : NULL, n),
                     NOXTLS_RETURN_SUCCESS);
            CHECK_RC(noxtls_hash_drbg_generate(&st, out, 1024U, (n != 0U) ? v->add2 : NULL, n),
                     NOXTLS_RETURN_SUCCESS);
        }
        CHECK(memcmp(out, v->out, sizeof(out)) == 0);
        (void)noxtls_hash_drbg_uninstantiate(&st);
    }
}
#endif

/* Behaviour common to both mechanisms. */
#define MECH_TESTS(prefix, name)                                                                        \
static void prefix##_behaviour(void)                                                                    \
{                                                                                                       \
    noxtls_##prefix##_state_t st;                                                                       \
    uint8_t a[40];                                                                                      \
    uint8_t ent[48] = { 1U, 2U, 3U };                                                                   \
    uint32_t calls;                                                                                     \
                                                                                                        \
    cs_section(name);                                                                                   \
    CHECK_RC(noxtls_##prefix##_instantiate(NULL, NOXTLS_HASH_SHA_256, 0U, NULL, 0U, NULL, 0U,           \
                                           NULL, 0U), NOXTLS_RETURN_NULL);                              \
    CHECK_RC(noxtls_##prefix##_instantiate(&st, NOXTLS_HASH_SHA1, 0U, NULL, 0U, NULL, 0U, NULL, 0U),    \
             NOXTLS_RETURN_INVALID_ALGORITHM);                                                          \
    CHECK_RC(noxtls_##prefix##_instantiate(&st, NOXTLS_HASH_SHA_256, DRBG_FLAG_NO_DF, NULL, 0U,         \
                                           NULL, 0U, NULL, 0U), NOXTLS_RETURN_INVALID_PARAM);           \
    CHECK_RC(noxtls_##prefix##_instantiate(&st, NOXTLS_HASH_SHA_256, 0U, ent, 31U, NULL, 0U,            \
                                           NULL, 0U), NOXTLS_RETURN_NOT_ENOUGH_ENTROPY);                \
    CHECK_RC(noxtls_##prefix##_instantiate(&st, NOXTLS_HASH_SHA_256, 0U, ent, 32U, NULL, 0U,            \
                                           NULL, 0U), NOXTLS_RETURN_NOT_ENOUGH_ENTROPY);                \
    CHECK_RC(noxtls_##prefix##_generate(&st, a, 320U, NULL, 0U), NOXTLS_RETURN_FAILED);                 \
                                                                                                        \
    CHECK_RC(noxtls_##prefix##_instantiate(&st, NOXTLS_HASH_SHA_256, 0U, NULL, 0U, NULL, 0U,            \
                                           NULL, 0U), NOXTLS_RETURN_SUCCESS);                           \
    CHECK_RC(noxtls_##prefix##_generate(&st, a, DRBG_MAX_BITS_PER_REQUEST + 1U, NULL, 0U),              \
             NOXTLS_RETURN_INVALID_PARAM);                                                              \
    CHECK_RC(noxtls_##prefix##_generate(&st, a, 13U, NULL, 0U), NOXTLS_RETURN_SUCCESS);                 \
    CHECK((a[1] & 0x07U) == 0U);                                                                        \
    CHECK(st.reseed_counter == 2U);                                                                     \
    CHECK_RC(noxtls_##prefix##_reseed(&st, ent, 31U, NULL, 0U), NOXTLS_RETURN_NOT_ENOUGH_ENTROPY);      \
    /* Exhausted reseed interval: generate draws fresh entropy first. */                                \
    st.reseed_counter = (uint64_t)DRBG_RESEED_INTERVAL + 1U;                                            \
    calls = g_entropy_calls;                                                                            \
    CHECK_RC(noxtls_##prefix##_generate(&st, a, 320U, NULL, 0U), NOXTLS_RETURN_SUCCESS);                \
    CHECK(g_entropy_calls == (calls + 1U));                                                             \
    CHECK(st.reseed_counter == 2U);                                                                     \
    /* A needed reseed that cannot get entropy fails and leaves no output. */                           \
    st.reseed_counter = (uint64_t)DRBG_RESEED_INTERVAL + 1U;                                            \
    g_entropy_fail = 1;                                                                                 \
    (void)memset(a, 0xAA, sizeof(a));                                                                   \
    CHECK_RC(noxtls_##prefix##_generate(&st, a, 320U, NULL, 0U), NOXTLS_RETURN_FAILED);                 \
    CHECK(cs_all_byte(a, sizeof(a), 0U));                                                               \
    g_entropy_fail = 0;                                                                                 \
    (void)noxtls_##prefix##_uninstantiate(&st);                                                         \
    CHECK(cs_all_byte((const uint8_t *)&st, sizeof(st), 0U));                                           \
    /* Prediction resistance reseeds on every request. */                                               \
    CHECK_RC(noxtls_##prefix##_instantiate(&st, NOXTLS_HASH_SHA_256, DRBG_FLAG_PREDICTION_RESISTANCE,   \
                                           NULL, 0U, NULL, 0U, NULL, 0U), NOXTLS_RETURN_SUCCESS);       \
    calls = g_entropy_calls;                                                                            \
    CHECK_RC(noxtls_##prefix##_generate(&st, a, 320U, NULL, 0U), NOXTLS_RETURN_SUCCESS);                \
    CHECK_RC(noxtls_##prefix##_generate(&st, a, 320U, NULL, 0U), NOXTLS_RETURN_SUCCESS);                \
    CHECK(g_entropy_calls == (calls + 2U));                                                             \
    (void)noxtls_##prefix##_uninstantiate(&st);                                                         \
    CHECK_RC(noxtls_##prefix##_self_test(), NOXTLS_RETURN_SUCCESS);                                     \
}

#if NOXTLS_FEATURE_HMAC_DRBG
MECH_TESTS(hmac_drbg, "HMAC_DRBG behaviour")
#endif
#if NOXTLS_FEATURE_HASH_DRBG
MECH_TESTS(hash_drbg, "Hash_DRBG behaviour")
#endif

/* The drbg_*() interface in whichever mechanism serves it. */
static void interface_behaviour(void)
{
    drbg_state_t st;
    uint8_t a[32];
    uint8_t b[32];

    cs_section("drbg_* interface");
    CHECK_RC(drbg_instantiate(&st, DRBG_AES256, NULL, 0U, NULL, 0U, NULL, 0U), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(drbg_generate(&st, a, 256U, NULL, 0U), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(drbg_reseed(&st, NULL, 0U, NULL, 0U), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(drbg_generate(&st, b, 256U, NULL, 0U), NOXTLS_RETURN_SUCCESS);
    CHECK(memcmp(a, b, sizeof(a)) != 0);
    CHECK_RC(noxtls_drbg_uninstantiate(&st), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(drbg_generate(&st, a, 256U, NULL, 0U), NOXTLS_RETURN_FAILED);
    CHECK_RC(drbg_instantiate(&st, (drbg_aes_type_t)7U, NULL, 0U, NULL, 0U, NULL, 0U),
             NOXTLS_RETURN_INVALID_ALGORITHM);
#if NOXTLS_FEATURE_CTR_DRBG
    CHECK_RC(noxtls_ctr_drbg_self_test(), NOXTLS_RETURN_SUCCESS);
#endif
}

int main(void)
{
    noxtls_drbg_set_entropy_callback(test_entropy);
    noxtls_drbg_set_entropy_source(NOXTLS_ENTROPY_SOURCE_CUSTOM);
#if NOXTLS_FEATURE_HMAC_DRBG
    hmac_vectors();
    hmac_drbg_behaviour();
#endif
#if NOXTLS_FEATURE_HASH_DRBG
    hash_vectors();
    hash_drbg_behaviour();
#endif
    interface_behaviour();
    return cs_finish("drbg_mech_test");
}

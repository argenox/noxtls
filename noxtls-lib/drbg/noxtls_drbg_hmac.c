/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
*
* This file is part of the NoxTLS Library.
*
* Licensed under the GNU General Public License v2.0 or later,
* or alternatively under a commercial license from
* Argenox Technologies LLC.
*
* See the LICENSE file in the project root for full details.
* CONTACT: info@argenox.com
*
*
* File:    noxtls_drbg_hmac.c
* Summary: HMAC_DRBG per NIST SP 800-90A Rev.1 section 10.1.2
*
*****************************************************************************/

#include <stdint.h>
#include "noxtls_config.h"
#include "noxtls_common.h"

#if NOXTLS_FEATURE_HMAC_DRBG

#include "common/noxtls_ct.h"
#include "mac/noxtls_hmac.h"
#include "noxtls_drbg.h"
#include "noxtls_drbg_internal.h"
#include "noxtls_drbg_hmac.h"
#include "noxtls_drbg_kat.h"
#if NOXTLS_FEATURE_ENTROPY_FRAMEWORK
#include "noxtls_entropy.h"
#endif

/* Largest entropy draw: entropy input and nonce, 3/2 x 256 bits. */
#define HMAC_DRBG_MAX_DRAW  48U

/* Feed one segment (zeros when data is NULL) into a running HMAC. */
static noxtls_return_t hmac_drbg_absorb(noxtls_hmac_context_t *ctx, const noxtls_drbg_seg_t *seg)
{
    static const uint8_t k_zeros[32] = { 0U };
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if (seg->data != NULL) {
        if (seg->len != 0U) {
            rc = noxtls_hmac_update(ctx, seg->data, seg->len);
        }
    } else {
        uint32_t left = seg->len;
        while ((left != 0U) && (rc == NOXTLS_RETURN_SUCCESS)) {
            uint32_t n = (left > (uint32_t)sizeof(k_zeros)) ? (uint32_t)sizeof(k_zeros) : left;
            rc = noxtls_hmac_update(ctx, k_zeros, n);
            left -= n;
        }
    }
    return rc;
}

noxtls_return_t noxtls_hmac_drbg_core_update(uint8_t *K, uint8_t *V, noxtls_hash_algos_t hash_algo,
                                             uint32_t outlen, const noxtls_drbg_seg_t *segs,
                                             uint32_t seg_count)
{
    noxtls_hmac_context_t ctx;
    uint8_t mac[NOXTLS_HMAC_DRBG_MAX_OUTLEN];
    uint8_t tag = 0U;
    uint32_t provided = 0U;
    uint32_t rounds;
    uint32_t round;
    uint32_t i;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if ((K == NULL) || (V == NULL) || (outlen == 0U) || (outlen > NOXTLS_HMAC_DRBG_MAX_OUTLEN)) {
        return NOXTLS_RETURN_NULL;
    }
    for (i = 0U; i < seg_count; i += 1U) {
        provided |= segs[i].len;
    }
    rounds = (provided != 0U) ? 2U : 1U;

    for (round = 0U; (round < rounds) && (rc == NOXTLS_RETURN_SUCCESS); round += 1U) {
        uint32_t mac_len = (uint32_t)sizeof(mac);

        tag = (uint8_t)round;
        /* K = HMAC(K, V || tag || provided_data) */
        rc = noxtls_hmac_init(&ctx, hash_algo, K, outlen);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_hmac_update(&ctx, V, outlen);
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_hmac_update(&ctx, &tag, 1U);
        }
        for (i = 0U; (i < seg_count) && (rc == NOXTLS_RETURN_SUCCESS); i += 1U) {
            rc = hmac_drbg_absorb(&ctx, &segs[i]);
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_hmac_final(&ctx, mac, &mac_len);
        }
        (void)noxtls_hmac_free(&ctx);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            noxtls_copy_u8(K, (size_t)outlen, mac, (size_t)outlen);
            /* V = HMAC(K, V) */
            rc = noxtls_hmac_drbg_core_generate(K, V, hash_algo, outlen, mac, outlen);
        }
    }
    noxtls_secure_zero(mac, sizeof(mac));
    return rc;
}

noxtls_return_t noxtls_hmac_drbg_core_generate(const uint8_t *K, uint8_t *V, noxtls_hash_algos_t hash_algo,
                                               uint32_t outlen, uint8_t *out, uint32_t out_len)
{
    noxtls_hmac_context_t ctx;
    uint32_t pos = 0U;
    noxtls_return_t rc;

    if ((K == NULL) || (V == NULL) || (out == NULL) || (outlen == 0U) || (outlen > NOXTLS_HMAC_DRBG_MAX_OUTLEN)) {
        return NOXTLS_RETURN_NULL;
    }
    rc = noxtls_hmac_init(&ctx, hash_algo, K, outlen);
    while ((rc == NOXTLS_RETURN_SUCCESS) && (pos < out_len)) {
        uint32_t mac_len = outlen;
        uint32_t n = ((out_len - pos) < outlen) ? (out_len - pos) : outlen;

        if (pos != 0U) {
            rc = noxtls_hmac_reset(&ctx);
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_hmac_update(&ctx, V, outlen);
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_hmac_final(&ctx, V, &mac_len);
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            noxtls_copy_u8(&out[pos], (size_t)n, V, (size_t)n);
            pos += n;
        }
    }
    (void)noxtls_hmac_free(&ctx);
    return rc;
}

static uint32_t hmac_drbg_outlen(noxtls_hash_algos_t hash_algo)
{
#if NOXTLS_FEATURE_SHA256
    if (hash_algo == NOXTLS_HASH_SHA_256) {
        return 32U;
    }
#endif
#if NOXTLS_FEATURE_SHA384
    if (hash_algo == NOXTLS_HASH_SHA_384) {
        return 48U;
    }
#endif
#if NOXTLS_FEATURE_SHA512
    if (hash_algo == NOXTLS_HASH_SHA_512) {
        return 64U;
    }
#endif
    (void)hash_algo;
    return 0U;
}

noxtls_return_t noxtls_hmac_drbg_uninstantiate(noxtls_hmac_drbg_state_t *state)
{
    if (state == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    noxtls_secure_zero(state, sizeof(*state));
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_hmac_drbg_internal_instantiate(noxtls_hmac_drbg_state_t *state,
                                                      noxtls_hash_algos_t hash_algo, uint32_t strength,
                                                      uint32_t flags,
                                                      const uint8_t *entropy_input, uint32_t entropy_input_len,
                                                      const uint8_t *nonce, uint32_t nonce_len,
                                                      const uint8_t *pers, uint32_t pers_len)
{
    uint8_t draw[HMAC_DRBG_MAX_DRAW];
    noxtls_drbg_seg_t segs[3];
    uint32_t outlen;
    uint32_t i;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if (state == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    noxtls_secure_zero(state, sizeof(*state));
    outlen = hmac_drbg_outlen(hash_algo);
    if (outlen == 0U) {
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    if (((flags & ~(uint32_t)DRBG_FLAG_PREDICTION_RESISTANCE) != 0U) ||
        (strength == 0U) || (strength > 32U) ||
        ((nonce == NULL) && (nonce_len != 0U)) || ((pers == NULL) && (pers_len != 0U)) ||
        ((entropy_input == NULL) && (entropy_input_len != 0U))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    segs[0].data = entropy_input;
    segs[0].len = entropy_input_len;
    if (entropy_input == NULL) {
        segs[0].data = draw;
        segs[0].len = strength + (strength / 2U);
        rc = noxtls_drbg_internal_fetch_entropy(draw, segs[0].len);
    } else if ((entropy_input_len < strength) ||
               ((nonce_len < (strength / 2U)) && (entropy_input_len < (strength + (strength / 2U))))) {
        return NOXTLS_RETURN_NOT_ENOUGH_ENTROPY;
    } else {
        /* MISRA 15.7: caller entropy is long enough */
    }
    segs[1].data = nonce;
    segs[1].len = (nonce != NULL) ? nonce_len : 0U;
    segs[2].data = pers;
    segs[2].len = (pers != NULL) ? pers_len : 0U;

    if (rc == NOXTLS_RETURN_SUCCESS) {
        for (i = 0U; i < outlen; i += 1U) {
            state->K[i] = 0x00U;
            state->V[i] = 0x01U;
        }
        rc = noxtls_hmac_drbg_core_update(state->K, state->V, hash_algo, outlen, segs, 3U);
    }
    noxtls_secure_zero(draw, sizeof(draw));
    if (rc == NOXTLS_RETURN_SUCCESS) {
        state->hash_algo = hash_algo;
        state->outlen = outlen;
        state->strength = strength;
        state->flags = (uint8_t)flags;
        state->reseed_counter = 1U;
        state->fork_id = noxtls_drbg_internal_fork_id();
        state->instantiated = 1U;
    } else {
        noxtls_secure_zero(state, sizeof(*state));
    }
    return rc;
}

noxtls_return_t noxtls_hmac_drbg_instantiate(noxtls_hmac_drbg_state_t *state, noxtls_hash_algos_t hash_algo,
                                             uint32_t flags,
                                             const uint8_t *entropy_input, uint32_t entropy_input_len,
                                             const uint8_t *nonce, uint32_t nonce_len,
                                             const uint8_t *personalization_string, uint32_t pers_len)
{
    return noxtls_hmac_drbg_internal_instantiate(state, hash_algo, 32U, flags, entropy_input, entropy_input_len,
                                                 nonce, nonce_len, personalization_string, pers_len);
}

noxtls_return_t noxtls_hmac_drbg_reseed(noxtls_hmac_drbg_state_t *state,
                                        const uint8_t *entropy_input, uint32_t entropy_input_len,
                                        const uint8_t *additional_input, uint32_t add_input_len)
{
    uint8_t draw[HMAC_DRBG_MAX_DRAW];
    noxtls_drbg_seg_t segs[2];
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if (state == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if (state->instantiated == 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    if (((additional_input == NULL) && (add_input_len != 0U)) ||
        ((entropy_input == NULL) && (entropy_input_len != 0U))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    segs[0].data = entropy_input;
    segs[0].len = entropy_input_len;
    if (entropy_input == NULL) {
        segs[0].data = draw;
        segs[0].len = state->strength;
        rc = noxtls_drbg_internal_fetch_entropy(draw, segs[0].len);
    } else if (entropy_input_len < state->strength) {
        return NOXTLS_RETURN_NOT_ENOUGH_ENTROPY;
    } else {
        /* MISRA 15.7: caller entropy is long enough */
    }
    segs[1].data = additional_input;
    segs[1].len = (additional_input != NULL) ? add_input_len : 0U;

    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hmac_drbg_core_update(state->K, state->V, state->hash_algo, state->outlen, segs, 2U);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            state->reseed_counter = 1U;
            state->fork_id = noxtls_drbg_internal_fork_id();
        } else {
            noxtls_secure_zero(state, sizeof(*state));
        }
    }
    noxtls_secure_zero(draw, sizeof(draw));
    return rc;
}

noxtls_return_t noxtls_hmac_drbg_generate(noxtls_hmac_drbg_state_t *state,
                                          uint8_t *output_buffer, uint32_t requested_bits,
                                          const uint8_t *additional_input, uint32_t add_input_len)
{
    noxtls_drbg_seg_t seg;
    uint32_t out_len;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if ((state == NULL) || (output_buffer == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if (state->instantiated == 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    if ((requested_bits > DRBG_MAX_BITS_PER_REQUEST) ||
        ((additional_input == NULL) && (add_input_len != 0U))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    out_len = (requested_bits + 7U) / 8U;
#if NOXTLS_FEATURE_ENTROPY_FRAMEWORK
    if (noxtls_entropy_has_failed() != 0) {
        noxtls_secure_zero(output_buffer, (size_t)out_len);
        return NOXTLS_RETURN_FAILED;
    }
#endif
    seg.data = additional_input;
    seg.len = (additional_input != NULL) ? add_input_len : 0U;

    if (((state->flags & (uint8_t)DRBG_FLAG_PREDICTION_RESISTANCE) != 0U) ||
        (state->reseed_counter > (uint64_t)DRBG_RESEED_INTERVAL) ||
        (state->fork_id != noxtls_drbg_internal_fork_id())) {
        rc = noxtls_hmac_drbg_reseed(state, NULL, 0U, additional_input, seg.len);
        if (rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(output_buffer, (size_t)out_len);
            return rc;
        }
        seg.data = NULL;
        seg.len = 0U;
    }

    if (seg.len != 0U) {
        rc = noxtls_hmac_drbg_core_update(state->K, state->V, state->hash_algo, state->outlen, &seg, 1U);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hmac_drbg_core_generate(state->K, state->V, state->hash_algo, state->outlen,
                                            output_buffer, out_len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hmac_drbg_core_update(state->K, state->V, state->hash_algo, state->outlen, &seg, 1U);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        state->reseed_counter += 1U;
        if ((requested_bits % 8U) != 0U) {
            output_buffer[out_len - 1U] &= (uint8_t)(0xFFU << (8U - (requested_bits % 8U)));
        }
    } else {
        noxtls_secure_zero(output_buffer, (size_t)out_len);
        noxtls_secure_zero(state, sizeof(*state));
    }
    return rc;
}

noxtls_return_t noxtls_hmac_drbg_self_test(void)
{
    noxtls_hmac_drbg_state_t state;
    uint8_t out[NOXTLS_DRBG_KAT_OUTPUT_LEN];
    uint32_t i;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    for (i = 0U; (i < NOXTLS_DRBG_KAT_HASH_COUNT) && (rc == NOXTLS_RETURN_SUCCESS); i += 1U) {
        const noxtls_hash_algos_t algo = k_noxtls_drbg_kat_hashes[i];

        if (hmac_drbg_outlen(algo) == 0U) {
            continue;
        }
        rc = noxtls_hmac_drbg_instantiate(&state, algo, 0U,
                                          k_noxtls_drbg_kat_entropy, (uint32_t)sizeof(k_noxtls_drbg_kat_entropy),
                                          k_noxtls_drbg_kat_nonce, (uint32_t)sizeof(k_noxtls_drbg_kat_nonce),
                                          NULL, 0U);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_hmac_drbg_reseed(&state, k_noxtls_drbg_kat_reseed,
                                         (uint32_t)sizeof(k_noxtls_drbg_kat_reseed), NULL, 0U);
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_hmac_drbg_generate(&state, out, NOXTLS_DRBG_KAT_OUTPUT_LEN * 8U, NULL, 0U);
        }
        int matched = (rc == NOXTLS_RETURN_SUCCESS) ? 1 : 0;
        if(matched != 0) {
            matched = (noxtls_ct_equal(out, k_noxtls_hmac_drbg_kat_expected[i], sizeof(out)) == 0) ? 1 : 0;
        }
        if(matched != 0) {
            rc = NOXTLS_RETURN_FAILED;
        }
        (void)noxtls_hmac_drbg_uninstantiate(&state);
    }
    noxtls_secure_zero(out, sizeof(out));
    return (rc == NOXTLS_RETURN_SUCCESS) ? rc : NOXTLS_RETURN_FAILED;
}

#endif /* NOXTLS_FEATURE_HMAC_DRBG */

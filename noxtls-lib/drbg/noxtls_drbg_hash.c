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
* File:    noxtls_drbg_hash.c
* Summary: Hash_DRBG per NIST SP 800-90A Rev.1 section 10.1.1
*
*****************************************************************************/

#include <stdint.h>
#include "noxtls_config.h"
#include "noxtls_common.h"

#if NOXTLS_FEATURE_HASH_DRBG

#include "common/noxtls_ct.h"
#include "noxtls_drbg.h"
#include "noxtls_drbg_internal.h"
#include "noxtls_drbg_hash.h"
#include "noxtls_drbg_kat.h"
#if NOXTLS_FEATURE_ENTROPY_FRAMEWORK
#include "noxtls_entropy.h"
#endif
#if NOXTLS_FEATURE_SHA256
#include "mdigest/sha256/noxtls_sha256.h"
#endif
#if NOXTLS_FEATURE_SHA384 || NOXTLS_FEATURE_SHA512
#include "mdigest/sha512/noxtls_sha512.h"
#endif

#define HASH_DRBG_MAX_OUTLEN    64U
#define HASH_DRBG_MAX_DRAW      48U
#define HASH_DRBG_DF_SEGMENTS   5U

typedef union
{
#if NOXTLS_FEATURE_SHA256
    noxtls_sha_ctx_t sha256;
#endif
#if NOXTLS_FEATURE_SHA384 || NOXTLS_FEATURE_SHA512
    noxtls_sha512_ctx_t sha512;
#endif
} hash_drbg_ctx_t;

static uint32_t hash_drbg_outlen(noxtls_hash_algos_t hash_algo)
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

/* digest = Hash(segments); data == NULL segments are skipped (none are zero runs here). */
static noxtls_return_t hash_drbg_hash(noxtls_hash_algos_t hash_algo, const noxtls_drbg_seg_t *segs,
                                      uint32_t seg_count, uint8_t *digest)
{
    hash_drbg_ctx_t ctx;
    noxtls_return_t rc = NOXTLS_RETURN_INVALID_ALGORITHM;
    uint32_t i;

#if NOXTLS_FEATURE_SHA256
    if (hash_algo == NOXTLS_HASH_SHA_256) {
        rc = noxtls_sha256_init(&ctx.sha256, hash_algo);
        for (i = 0U; (i < seg_count) && (rc == NOXTLS_RETURN_SUCCESS); i += 1U) {
            if ((segs[i].data != NULL) && (segs[i].len != 0U)) {
                rc = noxtls_sha256_update(&ctx.sha256, segs[i].data, segs[i].len);
            }
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_sha256_finish(&ctx.sha256, digest);
        }
    }
#endif
#if NOXTLS_FEATURE_SHA384 || NOXTLS_FEATURE_SHA512
    if ((hash_algo == NOXTLS_HASH_SHA_384) || (hash_algo == NOXTLS_HASH_SHA_512)) {
        rc = noxtls_sha512_init(&ctx.sha512, hash_algo);
        for (i = 0U; (i < seg_count) && (rc == NOXTLS_RETURN_SUCCESS); i += 1U) {
            if ((segs[i].data != NULL) && (segs[i].len != 0U)) {
                rc = noxtls_sha512_update(&ctx.sha512, segs[i].data, segs[i].len);
            }
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_sha512_finish(&ctx.sha512, digest);
        }
    }
#endif
    noxtls_secure_zero(&ctx, sizeof(ctx));
    return rc;
}

/* Hash_df (10.3.1): leftmost out_len bytes of Hash(counter || bits || input) blocks. */
static noxtls_return_t hash_drbg_df(noxtls_hash_algos_t hash_algo, uint32_t outlen,
                                    const noxtls_drbg_seg_t *input, uint32_t input_count,
                                    uint8_t *out, uint32_t out_len)
{
    noxtls_drbg_seg_t segs[HASH_DRBG_DF_SEGMENTS];
    uint8_t prefix[5];
    uint8_t digest[HASH_DRBG_MAX_OUTLEN];
    const uint32_t bits = out_len * 8U;
    uint32_t pos = 0U;
    uint32_t i;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if ((input_count + 1U) > HASH_DRBG_DF_SEGMENTS) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    prefix[0] = 1U;
    prefix[1] = (uint8_t)(bits >> 24U);
    prefix[2] = (uint8_t)(bits >> 16U);
    prefix[3] = (uint8_t)(bits >> 8U);
    prefix[4] = (uint8_t)bits;
    segs[0].data = prefix;
    segs[0].len = (uint32_t)sizeof(prefix);
    for (i = 0U; i < input_count; i += 1U) {
        segs[i + 1U] = input[i];
    }
    while ((rc == NOXTLS_RETURN_SUCCESS) && (pos < out_len)) {
        uint32_t n = ((out_len - pos) < outlen) ? (out_len - pos) : outlen;

        rc = hash_drbg_hash(hash_algo, segs, input_count + 1U, digest);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            noxtls_copy_u8(&out[pos], (size_t)n, digest, (size_t)n);
            pos += n;
            prefix[0] = (uint8_t)(prefix[0] + 1U);
        }
    }
    noxtls_secure_zero(digest, sizeof(digest));
    return rc;
}

/* v = (v + add) mod 2^(8 * len); add is big-endian and right aligned. No secret-dependent branch. */
static void hash_drbg_add(uint8_t *v, uint32_t len, const uint8_t *add, uint32_t add_len)
{
    uint32_t carry = 0U;
    uint32_t i;

    for (i = 0U; i < len; i += 1U) {
        uint32_t sum = (uint32_t)v[len - 1U - i] + carry;
        if (i < add_len) {
            sum += (uint32_t)add[add_len - 1U - i];
        }
        v[len - 1U - i] = (uint8_t)(sum & 0xFFU);
        carry = sum >> 8U;
    }
}

/* Derive V from the input string, then C = Hash_df(0x00 || V) (10.1.1.2 and 10.1.1.3). */
static noxtls_return_t hash_drbg_seed(noxtls_hash_drbg_state_t *state, const noxtls_drbg_seg_t *segs,
                                      uint32_t seg_count)
{
    static const uint8_t k_zero = 0x00U;
    uint8_t seed[NOXTLS_HASH_DRBG_MAX_SEEDLEN];
    noxtls_drbg_seg_t cv[2];
    noxtls_return_t rc;

    rc = hash_drbg_df(state->hash_algo, state->outlen, segs, seg_count, seed, state->seedlen);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_copy_u8(state->V, sizeof(state->V), seed, (size_t)state->seedlen);
        cv[0].data = &k_zero;
        cv[0].len = 1U;
        cv[1].data = state->V;
        cv[1].len = state->seedlen;
        rc = hash_drbg_df(state->hash_algo, state->outlen, cv, 2U, state->C, state->seedlen);
    }
    noxtls_secure_zero(seed, sizeof(seed));
    if (rc == NOXTLS_RETURN_SUCCESS) {
        state->reseed_counter = 1U;
        state->fork_id = noxtls_drbg_internal_fork_id();
    }
    return rc;
}

noxtls_return_t noxtls_hash_drbg_uninstantiate(noxtls_hash_drbg_state_t *state)
{
    if (state == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    noxtls_secure_zero(state, sizeof(*state));
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_hash_drbg_internal_instantiate(noxtls_hash_drbg_state_t *state,
                                                      noxtls_hash_algos_t hash_algo, uint32_t strength,
                                                      uint32_t flags,
                                                      const uint8_t *entropy_input, uint32_t entropy_input_len,
                                                      const uint8_t *nonce, uint32_t nonce_len,
                                                      const uint8_t *pers, uint32_t pers_len)
{
    uint8_t draw[HASH_DRBG_MAX_DRAW];
    noxtls_drbg_seg_t segs[3];
    uint32_t outlen;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if (state == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    noxtls_secure_zero(state, sizeof(*state));
    outlen = hash_drbg_outlen(hash_algo);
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
        state->hash_algo = hash_algo;
        state->outlen = outlen;
        state->seedlen = (hash_algo == NOXTLS_HASH_SHA_256) ?
                         NOXTLS_HASH_DRBG_SEEDLEN_SHA256 : NOXTLS_HASH_DRBG_MAX_SEEDLEN;
        state->strength = strength;
        state->flags = (uint8_t)flags;
        rc = hash_drbg_seed(state, segs, 3U);
    }
    noxtls_secure_zero(draw, sizeof(draw));
    if (rc == NOXTLS_RETURN_SUCCESS) {
        state->instantiated = 1U;
    } else {
        noxtls_secure_zero(state, sizeof(*state));
    }
    return rc;
}

noxtls_return_t noxtls_hash_drbg_instantiate(noxtls_hash_drbg_state_t *state, noxtls_hash_algos_t hash_algo,
                                             uint32_t flags,
                                             const uint8_t *entropy_input, uint32_t entropy_input_len,
                                             const uint8_t *nonce, uint32_t nonce_len,
                                             const uint8_t *personalization_string, uint32_t pers_len)
{
    return noxtls_hash_drbg_internal_instantiate(state, hash_algo, 32U, flags, entropy_input, entropy_input_len,
                                                 nonce, nonce_len, personalization_string, pers_len);
}

noxtls_return_t noxtls_hash_drbg_reseed(noxtls_hash_drbg_state_t *state,
                                        const uint8_t *entropy_input, uint32_t entropy_input_len,
                                        const uint8_t *additional_input, uint32_t add_input_len)
{
    static const uint8_t k_one = 0x01U;
    uint8_t draw[HASH_DRBG_MAX_DRAW];
    uint8_t old_v[NOXTLS_HASH_DRBG_MAX_SEEDLEN];
    noxtls_drbg_seg_t segs[4];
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
    segs[2].data = entropy_input;
    segs[2].len = entropy_input_len;
    if (entropy_input == NULL) {
        segs[2].data = draw;
        segs[2].len = state->strength;
        rc = noxtls_drbg_internal_fetch_entropy(draw, segs[2].len);
    } else if (entropy_input_len < state->strength) {
        return NOXTLS_RETURN_NOT_ENOUGH_ENTROPY;
    } else {
        /* MISRA 15.7: caller entropy is long enough */
    }

    if (rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_copy_u8(old_v, sizeof(old_v), state->V, (size_t)state->seedlen);
        segs[0].data = &k_one;
        segs[0].len = 1U;
        segs[1].data = old_v;
        segs[1].len = state->seedlen;
        segs[3].data = additional_input;
        segs[3].len = (additional_input != NULL) ? add_input_len : 0U;
        rc = hash_drbg_seed(state, segs, 4U);
        if (rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(state, sizeof(*state));
        }
        noxtls_secure_zero(old_v, sizeof(old_v));
    }
    noxtls_secure_zero(draw, sizeof(draw));
    return rc;
}

/* Hashgen (10.1.1.4): data = V; output Hash(data), data = data + 1, ... */
static noxtls_return_t hash_drbg_hashgen(const noxtls_hash_drbg_state_t *state, uint8_t *out, uint32_t out_len)
{
    static const uint8_t k_one = 0x01U;
    uint8_t data[NOXTLS_HASH_DRBG_MAX_SEEDLEN];
    uint8_t digest[HASH_DRBG_MAX_OUTLEN];
    noxtls_drbg_seg_t seg;
    uint32_t pos = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    noxtls_copy_u8(data, sizeof(data), state->V, (size_t)state->seedlen);
    seg.data = data;
    seg.len = state->seedlen;
    while ((rc == NOXTLS_RETURN_SUCCESS) && (pos < out_len)) {
        uint32_t n = ((out_len - pos) < state->outlen) ? (out_len - pos) : state->outlen;

        rc = hash_drbg_hash(state->hash_algo, &seg, 1U, digest);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            noxtls_copy_u8(&out[pos], (size_t)n, digest, (size_t)n);
            pos += n;
            hash_drbg_add(data, state->seedlen, &k_one, 1U);
        }
    }
    noxtls_secure_zero(data, sizeof(data));
    noxtls_secure_zero(digest, sizeof(digest));
    return rc;
}

noxtls_return_t noxtls_hash_drbg_generate(noxtls_hash_drbg_state_t *state,
                                          uint8_t *output_buffer, uint32_t requested_bits,
                                          const uint8_t *additional_input, uint32_t add_input_len)
{
    static const uint8_t k_two = 0x02U;
    static const uint8_t k_three = 0x03U;
    uint8_t digest[HASH_DRBG_MAX_OUTLEN];
    uint8_t counter[8];
    noxtls_drbg_seg_t segs[3];
    uint32_t out_len;
    uint32_t add_len;
    uint32_t i;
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
    add_len = (additional_input != NULL) ? add_input_len : 0U;
    if (((state->flags & (uint8_t)DRBG_FLAG_PREDICTION_RESISTANCE) != 0U) ||
        (state->reseed_counter > (uint64_t)DRBG_RESEED_INTERVAL) ||
        (state->fork_id != noxtls_drbg_internal_fork_id())) {
        rc = noxtls_hash_drbg_reseed(state, NULL, 0U, additional_input, add_len);
        if (rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(output_buffer, (size_t)out_len);
            return rc;
        }
        add_len = 0U;
    }

    segs[1].data = state->V;
    segs[1].len = state->seedlen;
    if (add_len != 0U) {
        /* w = Hash(0x02 || V || additional_input); V = V + w */
        segs[0].data = &k_two;
        segs[0].len = 1U;
        segs[2].data = additional_input;
        segs[2].len = add_len;
        rc = hash_drbg_hash(state->hash_algo, segs, 3U, digest);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            hash_drbg_add(state->V, state->seedlen, digest, state->outlen);
        }
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = hash_drbg_hashgen(state, output_buffer, out_len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        /* H = Hash(0x03 || V); V = V + H + C + reseed_counter */
        segs[0].data = &k_three;
        segs[0].len = 1U;
        rc = hash_drbg_hash(state->hash_algo, segs, 2U, digest);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        for (i = 0U; i < 8U; i += 1U) {
            counter[i] = (uint8_t)(state->reseed_counter >> (56U - (8U * i)));
        }
        hash_drbg_add(state->V, state->seedlen, digest, state->outlen);
        hash_drbg_add(state->V, state->seedlen, state->C, state->seedlen);
        hash_drbg_add(state->V, state->seedlen, counter, 8U);
        state->reseed_counter += 1U;
        if ((requested_bits % 8U) != 0U) {
            output_buffer[out_len - 1U] &= (uint8_t)(0xFFU << (8U - (requested_bits % 8U)));
        }
    } else {
        noxtls_secure_zero(output_buffer, (size_t)out_len);
        noxtls_secure_zero(state, sizeof(*state));
    }
    noxtls_secure_zero(digest, sizeof(digest));
    return rc;
}

noxtls_return_t noxtls_hash_drbg_self_test(void)
{
    noxtls_hash_drbg_state_t state;
    uint8_t out[NOXTLS_DRBG_KAT_OUTPUT_LEN];
    uint32_t i;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    for (i = 0U; (i < NOXTLS_DRBG_KAT_HASH_COUNT) && (rc == NOXTLS_RETURN_SUCCESS); i += 1U) {
        const noxtls_hash_algos_t algo = k_noxtls_drbg_kat_hashes[i];

        if (hash_drbg_outlen(algo) == 0U) {
            continue;
        }
        rc = noxtls_hash_drbg_instantiate(&state, algo, 0U,
                                          k_noxtls_drbg_kat_entropy, (uint32_t)sizeof(k_noxtls_drbg_kat_entropy),
                                          k_noxtls_drbg_kat_nonce, (uint32_t)sizeof(k_noxtls_drbg_kat_nonce),
                                          NULL, 0U);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_hash_drbg_reseed(&state, k_noxtls_drbg_kat_reseed,
                                         (uint32_t)sizeof(k_noxtls_drbg_kat_reseed), NULL, 0U);
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_hash_drbg_generate(&state, out, NOXTLS_DRBG_KAT_OUTPUT_LEN * 8U, NULL, 0U);
        }
        int matched = (rc == NOXTLS_RETURN_SUCCESS) ? 1 : 0;
        if(matched != 0) {
            matched = (noxtls_ct_equal(out, k_noxtls_hash_drbg_kat_expected[i], sizeof(out)) == 0) ? 1 : 0;
        }
        if(matched != 0) {
            rc = NOXTLS_RETURN_FAILED;
        }
        (void)noxtls_hash_drbg_uninstantiate(&state);
    }
    noxtls_secure_zero(out, sizeof(out));
    return (rc == NOXTLS_RETURN_SUCCESS) ? rc : NOXTLS_RETURN_FAILED;
}

#endif /* NOXTLS_FEATURE_HASH_DRBG */

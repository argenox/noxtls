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
* File:    noxtls_mldsa_backend.c
* Summary: ML-DSA KeyGen_internal, Sign_internal and Verify_internal
*          (FIPS 204 Alg. 6-8) in a streaming, low-RAM form.
*
* Memory strategy
*   - The matrix A is never materialised: every entry A[i][j] is regenerated
*     from rho when it is consumed (one polynomial of scratch).
*   - Secret polynomials s1, s2, t0 are unpacked from the encoded secret key
*     one polynomial at a time.
*   - Signing keeps only w (k polynomials) between the commitment and the
*     hint computation; y is regenerated from rho'' instead of being stored,
*     and z / the hint are written straight into the signature buffer.
*   - Verification keeps NTT(z) (l polynomials) and streams w1' into SHAKE256.
*   All large state lives in a caller-provided workspace of 1 KiB polynomials.
*
*****************************************************************************/

#include <stdint.h>
#include <stddef.h>

#include "noxtls_mldsa_internal.h"

#if NOXTLS_FEATURE_ML_DSA

#include "noxtls_ct.h"

/**
 * @brief Workspace bytes needed by noxtls_mldsa_backend_keygen.
 * @param[in] spec Parameter set.
 * @return Size in bytes.
 */
uint32_t noxtls_mldsa_backend_keygen_ws_len(const noxtls_mldsa_param_spec_t *spec)
{
    (void)spec;
    return 3U * NOXTLS_MLDSA_POLY_BYTES;
}

/**
 * @brief Workspace bytes needed by noxtls_mldsa_backend_sign.
 * @param[in] spec Parameter set.
 * @return Size in bytes.
 */
uint32_t noxtls_mldsa_backend_sign_ws_len(const noxtls_mldsa_param_spec_t *spec)
{
    return (spec->k + 3U) * NOXTLS_MLDSA_POLY_BYTES;
}

/**
 * @brief Workspace bytes for signing with a cache.
 *
 * Level 1 adds, to the minimum workspace, k * l polynomials for the expanded matrix A (public)
 * and l for the mask vector y of the current attempt (secret): k + 3 + (k + 1) * l polynomials,
 * 27,648 / 45,056 / 75,776 bytes for ML-DSA-44 / -65 / -87. Level 2 also keeps NTT(s1),
 * NTT(s2) and NTT(t0) (secret), l + 2k more: 39,936 / 62,464 / 99,328 bytes.
 *
 * @param[in] spec Parameter set.
 * @param[in] level 0 (minimum), 1 or 2.
 * @return Size in bytes.
 */
uint32_t noxtls_mldsa_backend_sign_cache_ws_len(const noxtls_mldsa_param_spec_t *spec, uint32_t level)
{
    uint32_t polys = spec->k + 3U;

    if(level >= 1U) {
        polys += (spec->k + 1U) * spec->l;
    }
    if(level >= 2U) {
        polys += spec->l + (2U * spec->k);
    }
    return polys * NOXTLS_MLDSA_POLY_BYTES;
}

/**
 * @brief Workspace bytes needed by noxtls_mldsa_backend_verify.
 * @param[in] spec Parameter set.
 * @return Size in bytes.
 */
uint32_t noxtls_mldsa_backend_verify_ws_len(const noxtls_mldsa_param_spec_t *spec)
{
    return (spec->l + 3U) * NOXTLS_MLDSA_POLY_BYTES;
}

/**
 * @brief ML-DSA.KeyGen_internal(xi).
 *
 * @param[in] spec Parameter set.
 * @param[in] xi 32-byte seed.
 * @param[out] public_key Encoded public key (spec->public_key_len bytes).
 * @param[out] secret_key Encoded secret key (spec->secret_key_len bytes).
 * @param[in] ws Workspace of noxtls_mldsa_backend_keygen_ws_len() bytes.
 * @return NOXTLS_RETURN_SUCCESS or a hashing error.
 */
noxtls_return_t noxtls_mldsa_backend_keygen(const noxtls_mldsa_param_spec_t *spec,
                                            const uint8_t xi[NOXTLS_MLDSA_SEEDBYTES],
                                            uint8_t *public_key,
                                            uint8_t *secret_key,
                                            noxtls_mldsa_poly_t *ws)
{
    noxtls_mldsa_poly_t *acc = &ws[0];
    noxtls_mldsa_poly_t *a_tmp = &ws[1];
    noxtls_mldsa_poly_t *v = &ws[2];
    uint8_t seed_in[NOXTLS_MLDSA_SEEDBYTES + 2U];
    uint8_t seeds[2U * NOXTLS_MLDSA_SEEDBYTES + NOXTLS_MLDSA_CRHBYTES];
    const uint8_t *rho = &seeds[0];
    const uint8_t *rhoprime = &seeds[NOXTLS_MLDSA_SEEDBYTES];
    const uint8_t *key = &seeds[NOXTLS_MLDSA_SEEDBYTES + NOXTLS_MLDSA_CRHBYTES];
    uint32_t i = 0U;
    uint32_t j = 0U;
    uint32_t c = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    noxtls_copy_u8(seed_in, sizeof(seed_in), xi, NOXTLS_MLDSA_SEEDBYTES);
    seed_in[NOXTLS_MLDSA_SEEDBYTES] = (uint8_t)spec->k;
    seed_in[NOXTLS_MLDSA_SEEDBYTES + 1U] = (uint8_t)spec->l;
    rc = noxtls_mldsa_shake256(seeds, (uint32_t)sizeof(seeds), seed_in, (uint32_t)sizeof(seed_in), NULL, 0U);

    if(rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_copy_u8(public_key, NOXTLS_MLDSA_SEEDBYTES, rho, NOXTLS_MLDSA_SEEDBYTES);
        noxtls_copy_u8(secret_key, NOXTLS_MLDSA_SEEDBYTES, rho, NOXTLS_MLDSA_SEEDBYTES);
        noxtls_copy_u8(&secret_key[NOXTLS_MLDSA_SEEDBYTES], NOXTLS_MLDSA_SEEDBYTES, key, NOXTLS_MLDSA_SEEDBYTES);
    }
    /* s1 and s2 go straight into the secret key encoding. */
    for(j = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (j < (spec->l + spec->k)); j += 1U) {
        rc = noxtls_mldsa_poly_uniform_eta(spec, v, rhoprime, j);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            noxtls_mldsa_polyeta_pack(spec, &secret_key[noxtls_mldsa_sk_s1_offset(spec, j)], v);
        }
    }
    /* t = NTT^-1(A o NTT(s1)) + s2, one row at a time. */
    for(i = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (i < spec->k); i += 1U) {
        noxtls_mldsa_poly_zero(acc);
        for(j = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (j < spec->l); j += 1U) {
            noxtls_mldsa_polyeta_unpack(spec, v, &secret_key[noxtls_mldsa_sk_s1_offset(spec, j)]);
            noxtls_mldsa_poly_ntt(v);
            rc = noxtls_mldsa_matrix_acc(acc, a_tmp, rho, i, j, v);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            noxtls_mldsa_poly_reduce(acc);
            noxtls_mldsa_poly_invntt_tomont(acc);
            noxtls_mldsa_polyeta_unpack(spec, v, &secret_key[noxtls_mldsa_sk_s2_offset(spec, i)]);
            noxtls_mldsa_poly_add(acc, v);
            noxtls_mldsa_poly_caddq(acc);
            for(c = 0U; c < NOXTLS_MLDSA_N; c += 1U) {
                a_tmp->coeff[c] = noxtls_mldsa_power2round(acc->coeff[c], &v->coeff[c]);
            }
            noxtls_mldsa_bitpack(&public_key[NOXTLS_MLDSA_SEEDBYTES + (i * NOXTLS_MLDSA_POLYT1_BYTES)],
                                 a_tmp, 10U, 0, 0U);
            noxtls_mldsa_bitpack(&secret_key[noxtls_mldsa_sk_t0_offset(spec, i)],
                                 v, NOXTLS_MLDSA_D, (int32_t)((uint32_t)1U << (NOXTLS_MLDSA_D - 1U)), 1U);
        }
    }
    /* tr = H(pk, 64) */
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_mldsa_shake256(&secret_key[2U * NOXTLS_MLDSA_SEEDBYTES], NOXTLS_MLDSA_TRBYTES,
                                   public_key, spec->public_key_len, NULL, 0U);
    }
    noxtls_secure_zero(seed_in, sizeof(seed_in));
    noxtls_secure_zero(seeds, sizeof(seeds));
    return rc;
}

/**
 * @internal
 * @brief One signing attempt for nonce offset kappa.
 *
 * @param v V parameter.
 * @return NOXTLS_RETURN_SUCCESS (check *accepted) or a hashing error.
 */
static uint32_t mldsa_backend_ct_barrier_u32(uint32_t v)
{
#if defined(__GNUC__) || defined(__clang__)
    __asm__ volatile("" : "+r"(v));
    return v;
#else
    volatile uint32_t tmp = v;
    return tmp;
#endif
}

/**
 * @internal
 * @brief ML-DSA backend opaque q.
 * @return Computed result or status value.
 */
static inline int32_t mldsa_backend_opaque_q(void)
{
    int32_t q = NOXTLS_MLDSA_Q;
#if (defined(__GNUC__) || defined(__clang__)) && defined(__arm__) && defined(__thumb2__)
    __asm__("" : "+r"(q));
#endif
    return q;
}

/**
 * @internal
 * @brief ML-DSA backend reduce32 q.
 * @param a A parameter.
 * @param q Q parameter.
 * @return Computed result or status value.
 */
static inline int32_t mldsa_backend_reduce32_q(int32_t a, int32_t q)
{
    uint32_t u = ((uint32_t)a + 0x80400000U) >> 23U;
    int32_t t = (int32_t)u - 256;

    return a - (t * q);
}

/**
 * @internal
 * @brief ML-DSA backend make hint.
 * @param a0 A0 parameter.
 * @param a1 A1 parameter.
 * @param gamma2 Gamma2 parameter.
 * @return Computed result or status value.
 */
static inline uint32_t mldsa_backend_make_hint(int32_t a0, int32_t a1, int32_t gamma2)
{
    uint32_t gt = (((uint32_t)gamma2 - (uint32_t)a0) >> 31U) & 1U;
    uint32_t sum = (uint32_t)a0 + (uint32_t)gamma2;
    uint32_t lt = (sum >> 31U) & 1U;
    uint32_t eq_neg = 1U ^ (((sum | (0U - sum)) >> 31U) & 1U);
    uint32_t ua1 = (uint32_t)a1;
    uint32_t a1_nz = ((ua1 | (0U - ua1)) >> 31U) & 1U;

    return mldsa_backend_ct_barrier_u32(gt | lt | (eq_neg & a1_nz));
}

/**
 * @internal
 * @brief Decompose w in-place into packed (a1 << 24) | (a0 + gamma2) and encode w1.
 *
 * Eliminates two redundant Decompose() passes per row during signing (w0 and make_hint
 * unpack a0 and a1 directly from the same buffer with zero extra RAM).
 * @param spec Parameter specification.
 * @param w1buf W1buf parameter.
 * @param w W parameter.
 */
static void mldsa_decompose_and_pack_w1(const noxtls_mldsa_param_spec_t *spec,
                                        uint8_t *w1buf,
                                        noxtls_mldsa_poly_t *w)
{
    const int32_t gamma2 = spec->gamma2;
    const uint32_t two_gamma2_u = 2U * (uint32_t)gamma2;
    uint32_t c = 0U;

    if(gamma2 == ((NOXTLS_MLDSA_Q - 1) / 32)) {
        /* 4 bits per w1 coefficient -> 2 coeffs per byte (128 bytes); fuse caddq in-place. */
        for(c = 0U; c < NOXTLS_MLDSA_N; c += 2U) {
            int32_t raw_0 = w->coeff[c];
            uint32_t addq_0 = (0U - ((uint32_t)raw_0 >> 31U)) & (uint32_t)NOXTLS_MLDSA_Q;
            int32_t a_0 = raw_0 + (int32_t)addq_0;
            uint32_t ua_0 = (uint32_t)a_0;
            uint32_t a1_0 = (ua_0 + 127U) >> 7U;
            uint32_t prod_0 = 0U;
            int32_t a0_0 = 0;
            int32_t d0_0 = 0;
            uint32_t mask0_0 = 0U;
            uint32_t sub0_0 = 0U;
            int32_t low_0 = 0;
            uint32_t packed_0 = 0U;
            int32_t raw_1 = w->coeff[c + 1U];
            uint32_t addq_1 = (0U - ((uint32_t)raw_1 >> 31U)) & (uint32_t)NOXTLS_MLDSA_Q;
            int32_t a_1 = raw_1 + (int32_t)addq_1;
            uint32_t ua_1 = (uint32_t)a_1;
            uint32_t a1_1 = (ua_1 + 127U) >> 7U;
            uint32_t prod_1 = 0U;
            int32_t a0_1 = 0;
            int32_t d0_1 = 0;
            uint32_t mask0_1 = 0U;
            uint32_t sub0_1 = 0U;
            int32_t low_1 = 0;
            uint32_t packed_1 = 0U;

            a1_0 = ((a1_0 * 1025U) + ((uint32_t)1U << 21U)) >> 22U;
            a1_0 &= 15U;
            prod_0 = a1_0 * two_gamma2_u;
            a0_0 = a_0 - (int32_t)prod_0;
            d0_0 = ((NOXTLS_MLDSA_Q - 1) / 2) - a0_0;
            mask0_0 = 0U - ((uint32_t)d0_0 >> 31U);
            sub0_0 = mask0_0 & (uint32_t)NOXTLS_MLDSA_Q;
            a0_0 -= (int32_t)sub0_0;
            low_0 = a0_0 + gamma2;
            packed_0 = (a1_0 << 24U) | (uint32_t)low_0;
            w->coeff[c] = (int32_t)packed_0;

            a1_1 = ((a1_1 * 1025U) + ((uint32_t)1U << 21U)) >> 22U;
            a1_1 &= 15U;
            prod_1 = a1_1 * two_gamma2_u;
            a0_1 = a_1 - (int32_t)prod_1;
            d0_1 = ((NOXTLS_MLDSA_Q - 1) / 2) - a0_1;
            mask0_1 = 0U - ((uint32_t)d0_1 >> 31U);
            sub0_1 = mask0_1 & (uint32_t)NOXTLS_MLDSA_Q;
            a0_1 -= (int32_t)sub0_1;
            low_1 = a0_1 + gamma2;
            packed_1 = (a1_1 << 24U) | (uint32_t)low_1;
            w->coeff[c + 1U] = (int32_t)packed_1;

            w1buf[c >> 1U] = (uint8_t)(a1_0 | (a1_1 << 4U));
        }
    } else {
        /* 6 bits per w1 coefficient -> 4 coeffs per 3 bytes (192 bytes); fuse caddq in-place. */
        uint32_t o = 0U;
        for(c = 0U; c < NOXTLS_MLDSA_N; c += 4U) {
            uint32_t hi[4];
            uint32_t k = 0U;
            for(k = 0U; k < 4U; k += 1U) {
                int32_t raw = w->coeff[c + k];
                uint32_t addq = (0U - ((uint32_t)raw >> 31U)) & (uint32_t)NOXTLS_MLDSA_Q;
                int32_t a = raw + (int32_t)addq;
                uint32_t ua = (uint32_t)a;
                uint32_t a1 = (ua + 127U) >> 7U;
                int32_t d1 = 0;
                uint32_t mask1 = 0U;
                uint32_t prod = 0U;
                int32_t a0 = 0;
                int32_t d0 = 0;
                uint32_t mask0 = 0U;
                uint32_t sub0 = 0U;
                int32_t low = 0;
                uint32_t packed = 0U;

                a1 = ((a1 * 11275U) + ((uint32_t)1U << 23U)) >> 24U;
                d1 = 43 - (int32_t)a1;
                mask1 = 0U - ((uint32_t)d1 >> 31U);
                a1 ^= mask1 & a1;
                prod = a1 * two_gamma2_u;
                a0 = a - (int32_t)prod;
                d0 = ((NOXTLS_MLDSA_Q - 1) / 2) - a0;
                mask0 = 0U - ((uint32_t)d0 >> 31U);
                sub0 = mask0 & (uint32_t)NOXTLS_MLDSA_Q;
                a0 -= (int32_t)sub0;
                low = a0 + gamma2;
                packed = (a1 << 24U) | (uint32_t)low;
                w->coeff[c + k] = (int32_t)packed;
                hi[k] = a1;
            }
            w1buf[o] = (uint8_t)(hi[0] | ((hi[1] & 0x03U) << 6U));
            w1buf[o + 1U] = (uint8_t)((hi[1] >> 2U) | ((hi[2] & 0x0FU) << 4U));
            w1buf[o + 2U] = (uint8_t)((hi[2] >> 4U) | (hi[3] << 2U));
            o += 3U;
        }
    }
}

/**
 * @internal
 * @brief ML-DSA sign attempt.
 * @param spec Parameter specification.
 * @param secret_key Secret key buffer.
 * @param mu Mu input.
 * @param rhopp Rhopp input.
 * @param kappa Kappa parameter.
 * @param signature Signature buffer.
 * @param ws Scratch workspace buffer.
 * @param a_cache A cache input.
 * @param y_cache Y cache parameter.
 * @param key_cache Key cache input.
 * @param accepted Accepted parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t mldsa_sign_attempt(const noxtls_mldsa_param_spec_t *spec,
                                          const uint8_t *secret_key,
                                          const uint8_t mu[NOXTLS_MLDSA_MUBYTES],
                                          const uint8_t rhopp[NOXTLS_MLDSA_CRHBYTES],
                                          uint32_t kappa,
                                          uint8_t *signature,
                                          noxtls_mldsa_poly_t *ws,
                                          const noxtls_mldsa_poly_t *a_cache,
                                          noxtls_mldsa_poly_t *y_cache,
                                          const noxtls_mldsa_poly_t *key_cache,
                                          uint32_t *accepted)
{
    noxtls_mldsa_poly_t *w = &ws[0];
    noxtls_mldsa_poly_t *chat = &ws[spec->k];
    noxtls_mldsa_poly_t *t1 = &ws[spec->k + 1U];
    noxtls_mldsa_poly_t *t2 = &ws[spec->k + 2U];
    const uint8_t *rho = secret_key;
    uint8_t *zsig = &signature[spec->ctilde_len];
    uint8_t *hsig = &signature[spec->ctilde_len + (spec->l * spec->poly_z_bytes)];
    uint8_t w1buf[192];
    uint8_t hbuf[81];
    noxtls_sha3_ctx_t ctx;
    uint32_t i = 0U;
    uint32_t j = 0U;
    uint32_t c = 0U;
    uint32_t n = 0U;
    uint32_t reject = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    *accepted = 0U;
    if(spec->omega > 80U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    /* w = NTT^-1(A o NTT(y)).
     * With cache >= 1, NTT(y) lives in-place in y_cache[0..l-1] (zero memcpy) and
     * each row w[i] = sum_j A[i][j] * yhat[j] uses a single 64-bit Montgomery reduction,
     * which guarantees |w[i]| < q directly (no poly_reduce pass needed before invNTT). */
    if((a_cache != NULL) && (y_cache != NULL)) {
        for(j = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (j < spec->l); j += 1U) {
            rc = noxtls_mldsa_poly_uniform_gamma1(spec, &y_cache[j], rhopp, kappa + j);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                noxtls_mldsa_poly_ntt(&y_cache[j]);
            }
        }
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        for(i = 0U; i < spec->k; i += 1U) {
            noxtls_mldsa_polyvec_acc_montgomery(&w[i], &a_cache[i * spec->l], y_cache, spec->l);
            noxtls_mldsa_poly_invntt_tomont(&w[i]);
        }
    } else {
        for(i = 0U; i < spec->k; i += 1U) {
            noxtls_mldsa_poly_zero(&w[i]);
        }
        for(j = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (j < spec->l); j += 1U) {
            rc = noxtls_mldsa_poly_uniform_gamma1(spec, t1, rhopp, kappa + j);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                noxtls_mldsa_poly_ntt(t1);
            }
            for(i = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (i < spec->k); i += 1U) {
                rc = noxtls_mldsa_matrix_acc(&w[i], t2, rho, i, j, t1);
            }
        }
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        for(i = 0U; i < spec->k; i += 1U) {
            noxtls_mldsa_poly_reduce(&w[i]);
            noxtls_mldsa_poly_invntt_tomont(&w[i]);
        }
    }

    /* c~ = H(mu || w1Encode(HighBits(w))) and cache (a1, a0) packed in w[i]. */
    rc = noxtls_shake256_init(&ctx);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_shake256_update(&ctx, mu, NOXTLS_MLDSA_MUBYTES);
    }
    for(i = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (i < spec->k); i += 1U) {
        mldsa_decompose_and_pack_w1(spec, w1buf, &w[i]);
        rc = noxtls_shake256_update(&ctx, w1buf, spec->poly_w1_bytes);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_shake256_final(&ctx);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_shake256_squeeze(&ctx, signature, spec->ctilde_len);
    }
    noxtls_secure_zero(&ctx, sizeof(ctx));
    noxtls_secure_zero(w1buf, sizeof(w1buf));
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_mldsa_poly_challenge(spec, chat, signature);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    noxtls_mldsa_poly_ntt(chat);

    /* Check r0 BEFORE z: ||r0||_inf >= gamma2 - beta rejects ~68% of attempts (vs ~38% for z),
     * skipping z computation, polyz_pack, and (at cache=0) second y sampling on >2/3 of attempts.
     * FIPS 204 Alg. 7 rejects on (||z|| >= gamma1 - beta || ||r0|| >= gamma2 - beta) symmetrically. */
    {
        const int32_t q = mldsa_backend_opaque_q();
        const int32_t gamma2 = spec->gamma2;
        const int32_t r0_lim = gamma2 - spec->beta;
        const int32_t z_lim = spec->gamma1 - spec->beta;
        const uint32_t r0_bound_m1 = (uint32_t)r0_lim - 1U;
        const uint32_t z_bound_m1 = (uint32_t)z_lim - 1U;

        for(i = 0U; i < spec->k; i += 1U) {
            uint32_t bad = 0U;

            if(key_cache != NULL) {
                noxtls_mldsa_poly_pointwise_montgomery(t1, chat, &key_cache[spec->l + i]);
            } else {
                noxtls_mldsa_polyeta_unpack(spec, t1, &secret_key[noxtls_mldsa_sk_s2_offset(spec, i)]);
                noxtls_mldsa_poly_ntt(t1);
                noxtls_mldsa_poly_pointwise_montgomery(t1, chat, t1);
            }
            noxtls_mldsa_poly_invntt_tomont(t1);
            for(c = 0U; c < NOXTLS_MLDSA_N; c += 1U) {
                uint32_t packed = (uint32_t)w[i].coeff[c];
                uint32_t low_u = packed & 0x00FFFFFFU;
                int32_t a0 = (int32_t)low_u - gamma2;
                int32_t r0 = mldsa_backend_reduce32_q(a0 - t1->coeff[c], q);
                uint32_t ur0 = (uint32_t)r0;
                uint32_t neg = 0U - (ur0 >> 31U);
                uint32_t abs_r0 = (ur0 ^ neg) - neg;
                int32_t r0_shifted = r0 + gamma2;
                uint32_t new_packed = (packed & 0xFF000000U) | ((uint32_t)r0_shifted & 0x00FFFFFFU);

                bad |= (r0_bound_m1 - abs_r0);
                w[i].coeff[c] = (int32_t)new_packed;
            }
            if(mldsa_backend_ct_barrier_u32((bad >> 31U) & 1U) != 0U) {
                return NOXTLS_RETURN_SUCCESS;
            }
        }

        /* z = y + c*s1: only executed after all k rows of r0 pass (~32% of attempts).
         * With y_cache != NULL, y_cache holds NTT(y), so z = invNTT_norm(NTT(y) + mont(chat*R, s1hat)). */
        if((a_cache != NULL) && (y_cache != NULL)) {
            noxtls_mldsa_poly_tomont(t2, chat);
            for(j = 0U; j < spec->l; j += 1U) {
                uint32_t bad = 0U;

                if(key_cache != NULL) {
                    noxtls_mldsa_poly_pointwise_montgomery(t1, t2, &key_cache[j]);
                } else {
                    noxtls_mldsa_polyeta_unpack(spec, t1, &secret_key[noxtls_mldsa_sk_s1_offset(spec, j)]);
                    noxtls_mldsa_poly_ntt(t1);
                    noxtls_mldsa_poly_pointwise_montgomery(t1, t2, t1);
                }
                for(c = 0U; c < NOXTLS_MLDSA_N; c += 1U) {
                    t1->coeff[c] = mldsa_backend_reduce32_q(t1->coeff[c] + y_cache[j].coeff[c], q);
                }
                noxtls_mldsa_poly_invntt_norm(t1);
                for(c = 0U; c < NOXTLS_MLDSA_N; c += 1U) {
                    int32_t zc = mldsa_backend_reduce32_q(t1->coeff[c], q);
                    uint32_t uz = (uint32_t)zc;
                    uint32_t neg = 0U - (uz >> 31U);
                    uint32_t abs_z = (uz ^ neg) - neg;

                    t1->coeff[c] = zc;
                    bad |= (z_bound_m1 - abs_z);
                }
                if(mldsa_backend_ct_barrier_u32((bad >> 31U) & 1U) != 0U) {
                    return NOXTLS_RETURN_SUCCESS;
                }
                noxtls_mldsa_polyz_pack(spec, &zsig[j * spec->poly_z_bytes], t1);
            }
        } else {
            for(j = 0U; j < spec->l; j += 1U) {
                uint32_t bad = 0U;

                if(key_cache != NULL) {
                    noxtls_mldsa_poly_pointwise_montgomery(t1, chat, &key_cache[j]);
                } else {
                    noxtls_mldsa_polyeta_unpack(spec, t1, &secret_key[noxtls_mldsa_sk_s1_offset(spec, j)]);
                    noxtls_mldsa_poly_ntt(t1);
                    noxtls_mldsa_poly_pointwise_montgomery(t1, chat, t1);
                }
                noxtls_mldsa_poly_invntt_tomont(t1);
                rc = noxtls_mldsa_poly_uniform_gamma1(spec, t2, rhopp, kappa + j);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                for(c = 0U; c < NOXTLS_MLDSA_N; c += 1U) {
                    int32_t zc = mldsa_backend_reduce32_q(t1->coeff[c] + t2->coeff[c], q);
                    uint32_t uz = (uint32_t)zc;
                    uint32_t neg = 0U - (uz >> 31U);
                    uint32_t abs_z = (uz ^ neg) - neg;

                    t1->coeff[c] = zc;
                    bad |= (z_bound_m1 - abs_z);
                }
                if(mldsa_backend_ct_barrier_u32((bad >> 31U) & 1U) != 0U) {
                    return NOXTLS_RETURN_SUCCESS;
                }
                noxtls_mldsa_polyz_pack(spec, &zsig[j * spec->poly_z_bytes], t1);
            }
        }
    }

    /* c*t0 norm check and hints: only executed after both z and r0 pass (~20% of attempts). */
    noxtls_fill_u8(hsig, spec->omega + spec->k, 0U, spec->omega + spec->k);
    noxtls_fill_u8(hbuf, sizeof(hbuf), 0U, sizeof(hbuf));
    for(i = 0U; i < spec->k; i += 1U) {
        /* t2 <- c*t0 */
        if(key_cache != NULL) {
            noxtls_mldsa_poly_pointwise_montgomery(t2, chat, &key_cache[spec->l + spec->k + i]);
        } else {
            noxtls_mldsa_bitunpack(t2, &secret_key[noxtls_mldsa_sk_t0_offset(spec, i)],
                                   NOXTLS_MLDSA_D, (int32_t)((uint32_t)1U << (NOXTLS_MLDSA_D - 1U)), 1U);
            noxtls_mldsa_poly_ntt(t2);
            noxtls_mldsa_poly_pointwise_montgomery(t2, chat, t2);
        }
        noxtls_mldsa_poly_invntt_tomont(t2);
        noxtls_mldsa_poly_reduce(t2);
        if(noxtls_mldsa_poly_chknorm(t2, spec->gamma2) != 0U) {
            noxtls_secure_zero(hbuf, sizeof(hbuf));
            return NOXTLS_RETURN_SUCCESS;
        }

        for(c = 0U; c < NOXTLS_MLDSA_N; c += 1U) {
            uint32_t packed = (uint32_t)w[i].coeff[c];
            uint32_t low_u = packed & 0x00FFFFFFU;
            uint32_t hi_u = packed >> 24U;
            int32_t r0 = (int32_t)low_u - spec->gamma2;
            int32_t a1 = (int32_t)hi_u;
            uint32_t h = mldsa_backend_make_hint(r0 + t2->coeff[c], a1, spec->gamma2);
            uint32_t room = mldsa_backend_ct_barrier_u32(((n - spec->omega) >> 31U) & 1U);
            uint32_t can_write = h & room;
            uint32_t write_mask = mldsa_backend_ct_barrier_u32(0U - can_write);
            uint32_t room_mask = 0U - room;
            uint32_t idx = (n & room_mask) | (spec->omega & ~room_mask);

            hbuf[idx] = (uint8_t)((write_mask & c) | (~write_mask & (uint32_t)hbuf[idx]));
            n += can_write;
            reject |= h & (1U ^ room);
        }
        hsig[spec->omega + i] = (uint8_t)n;
    }
    noxtls_copy_u8(hsig, spec->omega, hbuf, spec->omega);
    noxtls_secure_zero(hbuf, sizeof(hbuf));
    *accepted = 1U ^ (mldsa_backend_ct_barrier_u32(reject) & 1U);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief ML-DSA.Sign_internal with a precomputed message representative mu.
 *
 * @param[in] spec Parameter set.
 * @param[in] secret_key Encoded secret key.
 * @param[in] mu 64-byte message representative.
 * @param[in] rnd 32 bytes of fresh randomness (all-zero for deterministic signing).
 * @param[out] signature Output signature (spec->signature_len bytes).
 * @param[in] ws Workspace of noxtls_mldsa_backend_sign_cache_ws_len(spec, cache) bytes.
 * @param[in] cache 0: minimum memory (the matrix is expanded again in every attempt, the mask
 *                  is sampled twice, the key vectors are unpacked and transformed again).
 *                  1: the matrix is expanded once and the mask is kept. 2: the transformed
 *                  key vectors are kept too. The signature is the same at every level.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_FAILED (attempt cap) or a hashing error.
 */
noxtls_return_t noxtls_mldsa_backend_sign(const noxtls_mldsa_param_spec_t *spec,
                                          const uint8_t *secret_key,
                                          const uint8_t mu[NOXTLS_MLDSA_MUBYTES],
                                          const uint8_t rnd[NOXTLS_MLDSA_RND_LEN],
                                          uint8_t *signature,
                                          noxtls_mldsa_poly_t *ws,
                                          uint32_t cache)
{
    noxtls_mldsa_poly_t *a_cache = NULL;
    noxtls_mldsa_poly_t *y_cache = NULL;
    noxtls_mldsa_poly_t *key_cache = NULL;
    uint32_t row = 0U;
    uint32_t col = 0U;
    uint8_t keyrnd[NOXTLS_MLDSA_SEEDBYTES + NOXTLS_MLDSA_RND_LEN];
    uint8_t rhopp[NOXTLS_MLDSA_CRHBYTES];
    uint32_t attempt = 0U;
    uint32_t accepted = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    noxtls_copy_u8(keyrnd, sizeof(keyrnd), &secret_key[NOXTLS_MLDSA_SEEDBYTES], NOXTLS_MLDSA_SEEDBYTES);
    noxtls_copy_u8(&keyrnd[NOXTLS_MLDSA_SEEDBYTES], NOXTLS_MLDSA_RND_LEN, rnd, NOXTLS_MLDSA_RND_LEN);
    rc = noxtls_mldsa_shake256(rhopp, NOXTLS_MLDSA_CRHBYTES, keyrnd, (uint32_t)sizeof(keyrnd),
                               mu, NOXTLS_MLDSA_MUBYTES);
    noxtls_secure_zero(keyrnd, sizeof(keyrnd));

    if(cache != 0U) {
        /* A = ExpandA(rho), once for all attempts (rho is the first 32 bytes of the key). */
        a_cache = &ws[spec->k + 3U];
        y_cache = &ws[spec->k + 3U + (spec->k * spec->l)];
        for(row = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (row < spec->k); row += 1U) {
            for(col = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (col < spec->l); col += 1U) {
                rc = noxtls_mldsa_poly_uniform(&a_cache[(row * spec->l) + col], secret_key, row, col);
            }
        }
    }
    if(cache >= 2U) {
        /* NTT(s1), NTT(s2), NTT(t0), once for all attempts. */
        key_cache = &y_cache[spec->l];
        for(col = 0U; col < spec->l; col += 1U) {
            noxtls_mldsa_polyeta_unpack(spec, &key_cache[col], &secret_key[noxtls_mldsa_sk_s1_offset(spec, col)]);
            noxtls_mldsa_poly_ntt(&key_cache[col]);
        }
        for(row = 0U; row < spec->k; row += 1U) {
            noxtls_mldsa_polyeta_unpack(spec, &key_cache[spec->l + row],
                                        &secret_key[noxtls_mldsa_sk_s2_offset(spec, row)]);
            noxtls_mldsa_poly_ntt(&key_cache[spec->l + row]);
            noxtls_mldsa_bitunpack(&key_cache[spec->l + spec->k + row],
                                   &secret_key[noxtls_mldsa_sk_t0_offset(spec, row)],
                                   NOXTLS_MLDSA_D, (int32_t)((uint32_t)1U << (NOXTLS_MLDSA_D - 1U)), 1U);
            noxtls_mldsa_poly_ntt(&key_cache[spec->l + spec->k + row]);
        }
    }
    for(attempt = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (accepted == 0U) &&
                      (attempt < NOXTLS_MLDSA_SIGN_MAX_ATTEMPTS); attempt += 1U) {
        rc = mldsa_sign_attempt(spec, secret_key, mu, rhopp, attempt * spec->l, signature, ws,
                                a_cache, y_cache, key_cache, &accepted);
    }
    noxtls_secure_zero(rhopp, sizeof(rhopp));
    if((rc == NOXTLS_RETURN_SUCCESS) && (accepted == 0U)) {
        rc = NOXTLS_RETURN_FAILED;
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(signature, spec->signature_len);
    }
    return rc;
}

/**
 * @brief ML-DSA.Verify_internal with a precomputed message representative mu.
 *
 * @param[in] spec Parameter set.
 * @param[in] public_key Encoded public key.
 * @param[in] mu 64-byte message representative (computed with tr = H(pk)).
 * @param[in] signature Signature of exactly spec->signature_len bytes.
 * @param[in] ws Workspace of noxtls_mldsa_backend_verify_ws_len() bytes.
 * @return NOXTLS_RETURN_SUCCESS if valid, NOXTLS_RETURN_FAILED if invalid, or a hashing error.
 */
noxtls_return_t noxtls_mldsa_backend_verify(const noxtls_mldsa_param_spec_t *spec,
                                            const uint8_t *public_key,
                                            const uint8_t mu[NOXTLS_MLDSA_MUBYTES],
                                            const uint8_t *signature,
                                            noxtls_mldsa_poly_t *ws)
{
    noxtls_mldsa_poly_t *zhat = &ws[0];
    noxtls_mldsa_poly_t *chat = &ws[spec->l];
    noxtls_mldsa_poly_t *acc = &ws[spec->l + 1U];
    noxtls_mldsa_poly_t *tmp = &ws[spec->l + 2U];
    const uint8_t *rho = public_key;
    const uint8_t *zsig = &signature[spec->ctilde_len];
    const uint8_t *hsig = &signature[spec->ctilde_len + (spec->l * spec->poly_z_bytes)];
    uint8_t w1buf[192];
    uint8_t c2[64];
    noxtls_sha3_ctx_t ctx;
    uint32_t i = 0U;
    uint32_t j = 0U;
    noxtls_return_t rc = noxtls_mldsa_hint_validate(spec, hsig);

    for(j = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (j < spec->l); j += 1U) {
        noxtls_mldsa_polyz_unpack(spec, &zhat[j], &zsig[j * spec->poly_z_bytes]);
        if(noxtls_mldsa_poly_chknorm(&zhat[j], spec->gamma1 - spec->beta) != 0U) {
            rc = NOXTLS_RETURN_FAILED;
        } else {
            noxtls_mldsa_poly_ntt(&zhat[j]);
        }
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_mldsa_poly_challenge(spec, chat, signature);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    noxtls_mldsa_poly_ntt(chat);

    rc = noxtls_shake256_init(&ctx);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_shake256_update(&ctx, mu, NOXTLS_MLDSA_MUBYTES);
    }
    for(i = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (i < spec->k); i += 1U) {
        uint32_t start = (i == 0U) ? 0U : (uint32_t)hsig[spec->omega + i - 1U];
        uint32_t end = (uint32_t)hsig[spec->omega + i];

        noxtls_mldsa_poly_zero(acc);
        for(j = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (j < spec->l); j += 1U) {
            rc = noxtls_mldsa_matrix_acc(acc, tmp, rho, i, j, &zhat[j]);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            /* acc -= c * t1 * 2^d */
            noxtls_mldsa_bitunpack(tmp, &public_key[NOXTLS_MLDSA_SEEDBYTES + (i * NOXTLS_MLDSA_POLYT1_BYTES)],
                                   10U, 0, 0U);
            noxtls_mldsa_poly_shiftl(tmp);
            noxtls_mldsa_poly_ntt(tmp);
            noxtls_mldsa_poly_pointwise_montgomery(tmp, chat, tmp);
            noxtls_mldsa_poly_sub(acc, tmp);
            noxtls_mldsa_poly_reduce(acc);
            noxtls_mldsa_poly_invntt_tomont(acc);
            noxtls_mldsa_poly_caddq(acc);
            noxtls_mldsa_polyw1_pack(spec, w1buf, acc, hsig, start, end);
            rc = noxtls_shake256_update(&ctx, w1buf, spec->poly_w1_bytes);
        }
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_shake256_final(&ctx);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_shake256_squeeze(&ctx, c2, spec->ctilde_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = (noxtls_ct_memcmp(c2, signature, (size_t)spec->ctilde_len) == 0) ?
             NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_FAILED;
    }
    noxtls_secure_zero(&ctx, sizeof(ctx));
    return rc;
}

#endif /* NOXTLS_FEATURE_ML_DSA */

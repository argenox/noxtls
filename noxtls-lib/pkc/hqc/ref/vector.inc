/**
 * @file vector.c
 * @brief Implementation of vectors sampling and some utilities for the HQC scheme
 */

#include "vector.h"
#include <stdint.h>
#include <string.h>
#include "parameters.h"
#include "crypto_memset.h"

static inline uint32_t is_equal(const uint32_t v1, const uint32_t v2);
static inline uint32_t is_less(const uint32_t v1, const uint32_t v2);

/**
 * @brief Constant-time comparison of two integers v1 and v2
 *
 * Returns 1 if v1 is equal to v2 and 0 otherwise
 * https://gist.github.com/sneves/10845247
 *
 * @param[in] v1
 * @param[in] v2
 */
static inline uint32_t hqc_ct_barrier_u32(uint32_t v) {
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(v));
    return v;
#else
    volatile uint32_t tmp = v;
    return tmp;
#endif
}

static inline uint32_t is_equal(const uint32_t v1, const uint32_t v2) {
    return hqc_ct_barrier_u32(1U ^ (((v1 - v2) | (v2 - v1)) >> 31));
}

/**
 * @brief Constant-time check that v1 is smaller than v2
 *
 * Returns 1 if v1 is smaller than v2 and 0 otherwise: v1 - v2 borrows exactly when v1 < v2, and the borrow shows in
 * bit 31 as long as both values are below 2^31.
 *
 * @param[in] v1 Value below 2^31
 * @param[in] v2 Value below 2^31
 */
static inline uint32_t is_less(const uint32_t v1, const uint32_t v2) {
    return hqc_ct_barrier_u32((v1 - v2) >> 31);
}

/**
 * @brief Constant-time Barrett reduction modulo PARAM_N.
 *
 * Reduces \p x modulo PARAM_N using the precomputed value PARAM_N_MU = ⌊2^32 / PARAM_N⌋.
 *
 * @param[in] x Input value to reduce.
 * @return x mod PARAM_N in constant time.
 */
static inline uint32_t barrett_reduce(uint32_t x) {
    uint64_t q = ((uint64_t)x * PARAM_N_MU) >> 32;
    uint32_t r = x - (uint32_t)(q * PARAM_N);

    uint32_t reduce_flag = (((r - PARAM_N) >> 31) ^ 1);
    uint32_t mask = -reduce_flag;
    r -= mask & PARAM_N;
    return r;
}

/**
 * @brief Generates a random support set of distinct indices.
 *
 * This implements the **GenerateRandomSupport** algorithm from the specification.
 *
 * @param[in,out] ctx     Initialized SHAKE256 XOF context used for randomness.
 * @param[out]    support Output array of unique indices (the support set).
 * @param[in]     weight  Number of elements to generate (Hamming weight).
 */
static void vect_generate_random_support2(shake256_xof_ctx *ctx, uint32_t *support, uint16_t weight) {
    uint32_t rand_u32[PARAM_OMEGA_R] = {0};

    xof_get_bytes(ctx, (uint8_t *)&rand_u32, 4 * weight);

    for (size_t i = 0; i < weight; ++i) {
        uint64_t buff = rand_u32[i];
        support[i] = i + ((buff * (PARAM_N - i)) >> 32);
    }

    for (int32_t i = (weight - 1); i-- > 0;) {
        uint32_t found = 0;

        for (size_t j = i + 1; j < weight; ++j) {
            found |= is_equal(support[j], support[i]);
        }

        uint32_t mask = -found;
        support[i] = (mask & i) ^ (~mask & support[i]);
    }
    memset_zero(rand_u32, sizeof(rand_u32));
}

/**
 * @brief Sets bits in a vector based on a support set.
 *
 * Writes `weight` positions from `support` into the bit-vector `v`.
 * Each index in `support` sets a corresponding bit in `v`.
 *
 * @param[out] v       Output vector.
 * @param[in]  support Array of bit indices to set.
 * @param[in]  weight  Number of positions to set.
 */
static void vect_write_support_to_vector(uint64_t *v, const uint32_t *support, uint16_t weight) {
    uint32_t index_tab[PARAM_OMEGA_R] = {0};
    uint64_t bit_tab[PARAM_OMEGA_R] = {0};

    for (size_t i = 0; i < weight; i++) {
        index_tab[i] = support[i] >> 6;
        int32_t pos = support[i] & 0x3f;
        bit_tab[i] = ((uint64_t)1) << pos;
    }

    uint64_t val = 0;
    for (uint32_t i = 0; i < VEC_N_SIZE_64; i++) {
        val = 0;
        for (uint32_t j = 0; j < weight; j++) {
            uint32_t tmp = i - index_tab[j];
            int val1 = 1 ^ ((tmp | -tmp) >> 31);
            uint64_t mask = -val1;
            val |= (bit_tab[j] & mask);
        }
        v[i] |= val;
    }
    memset_zero(index_tab, sizeof(index_tab));
    memset_zero(bit_tab, sizeof(bit_tab));
}

/*
 * The reference sampler consumes the first PARAM_OMEGA accepted indices
 * for y, then the first PARAM_OMEGA for x from the same XOF. Preserve that
 * stream and duplicate test while scanning a fixed candidate budget and
 * touching every support slot, including after both supports are full.
 *
 * A budget of four times the per-vector weight gives twice as many draws
 * as accepted values needed. Even at the highest rejection rate (threshold
 * plus duplicates), exhausting the budget is negligible.
 */
static uint8_t vect_sample_key_pair(shake256_xof_ctx *ctx, uint64_t *y, uint64_t *x)
{
    static const uint32_t total = 2U * PARAM_OMEGA;
    uint8_t random_bytes[3U * 4U * PARAM_OMEGA];
    uint32_t support[2U * PARAM_OMEGA] = {0U};
    uint32_t used = 0U;
    xof_get_bytes(ctx, random_bytes, sizeof(random_bytes));
    for(uint32_t i = 0U; i < 4U * PARAM_OMEGA; ++i) {
        const uint8_t *draw = &random_bytes[3U * i];
        const uint32_t raw = (uint32_t)draw[0] | ((uint32_t)draw[1] << 8U) | ((uint32_t)draw[2] << 16U);
        const uint32_t value = barrett_reduce(raw);
        const uint32_t start = (1U ^ is_less(used, PARAM_OMEGA)) * PARAM_OMEGA;
        uint32_t duplicate = 0U;
        for(uint32_t j = 0U; j < total; ++j) {
            const uint32_t active = (1U ^ is_less(j, start)) & is_less(j, used);
            duplicate |= active & is_equal(support[j], value);
        }
        const uint32_t accept = is_less(raw, UTILS_REJECTION_THRESHOLD) &
                                (1U ^ duplicate) & is_less(used, total);
        for(uint32_t j = 0U; j < total; ++j) {
            const uint32_t mask = 0U - (accept & is_equal(j, used));
            support[j] ^= mask & (support[j] ^ value);
        }
        used += accept;
    }
    vect_write_support_to_vector(y, support, PARAM_OMEGA);
    vect_write_support_to_vector(x, &support[PARAM_OMEGA], PARAM_OMEGA);
    memset_zero(support, sizeof(support));
    memset_zero(random_bytes, sizeof(random_bytes));
    return (uint8_t)(1U ^ is_equal(used, total));
}

/**
 * @brief Generate a random binary vector of fixed Hamming weight.
 *
 * Implementation of Algorithm 5 in https://eprint.iacr.org/2021/1631.pdf
 * This sampling procedure is used **exclusively during encryption** to generate
 * the vectors **r1**, **r2**, and **e**.
 *
 * @param[in,out] ctx     Pointer to a previously initialized SHAKE-256 XOF context.
 * @param[out]    v       Pointer to an array of ⌈PARAM_N/64⌉ 64-bit words.
 *                        On return, **v** is a mask with exactly **weight**
 *                        bits set to 1.
 * @param[in]     weight  Desired Hamming weight.
 */
static void vect_sample_fixed_weight2(shake256_xof_ctx *ctx, uint64_t *v, uint16_t weight) {
    uint32_t support[PARAM_OMEGA_R] = {0};
    vect_generate_random_support2(ctx, support, weight);
    vect_write_support_to_vector(v, support, weight);
    memset_zero(support, sizeof(support));
}

/**
 * @brief Generates a random vector of dimension <b>PARAM_N</b>
 *
 * This function generates a random binary vector of dimension <b>PARAM_N</b>. It generates a random
 * array of bytes using the xof, and drop the extra bits using a mask.
 *
 * @param[in] ctx Pointer to the context of the xof
 * @param[in] v Pointer to an array
 */
static void vect_set_random(shake256_xof_ctx *ctx, uint64_t *v) {
    xof_get_bytes(ctx, (uint8_t *)v, VEC_N_SIZE_BYTES);
    v[VEC_N_SIZE_64 - 1] &= BITMASK(PARAM_N, 64);
}

/**
 * @brief Adds two vectors
 *
 * @param[out] o Pointer to an array that is the result
 * @param[in] v1 Pointer to an array that is the first vector
 * @param[in] v2 Pointer to an array that is the second vector
 * @param[in] size Integer that is the size of the vectors
 */
static void vect_add(uint64_t *o, const uint64_t *v1, const uint64_t *v2, uint32_t size) {
    for (uint32_t i = 0; i < size; ++i) {
        o[i] = v1[i] ^ v2[i];
    }
}

/**
 * @brief Compares two vectors
 *
 * Function borrowed from liboqs:
 * https://github.com/open-quantum-safe/liboqs/commit/cce1bfde4e52c524b087b9687020d283fbde0f24
 *
 * @param[in] v1 Pointer to an array that is first vector
 * @param[in] v2 Pointer to an array that is second vector
 * @param[in] size Integer that is the size of the vectors
 * @returns 0 if the vectors are equals and 1 otherwise
 */
static uint8_t vect_compare(const uint8_t *v1, const uint8_t *v2, uint32_t size) {
    uint16_t r = 0x0100;

    for (size_t i = 0; i < size; i++) {
        r |= v1[i] ^ v2[i];
    }

    return (r - 1) >> 8;
}

/**
 * Truncate the bit-array v in-place to PARAM_N1N2 bits,
 * zeroing out all bits beyond that.
 *
 * @param[in,out] v         Pointer to the uint64_t array containing the bits.
 */
static void vect_truncate(uint64_t *v) {
    size_t orig_words = (PARAM_N + 63) / 64;
    size_t new_full_words = PARAM_N1N2 / 64;
    size_t remaining_bits = PARAM_N1N2 % 64;

    // Mask the last word if there's a partial word
    if (remaining_bits > 0) {
        uint64_t mask = (UINT64_C(1) << remaining_bits) - 1;
        v[new_full_words] &= mask;
        new_full_words++;  // keep that partial word
    }

    // Zero out all subsequent words up to the original length
    for (size_t i = new_full_words; i < orig_words; i++) {
        v[i] = 0;
    }
}

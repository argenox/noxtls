/**
 * @file reed_muller.c
 * @brief Constant time implementation of Reed-Muller code RM(1,7)
 */

#include "reed_muller.h"
#include <stdint.h>
#include <string.h>
#include "data_structures.h"
#include "crypto_memset.h"
#include "parameters.h"

/**
 * @brief Number of repeated 128-bit codeword blocks.
 *
 * Calculates the ceiling of PARAM_N2/128 to determine how many
 * copies of each 128-bit codeword are used in the code expansion.
 */
#define MULTIPLICITY CEIL_DIVIDE(PARAM_N2, 128)

/**
 * @typedef rm_expanded_cdw
 * @brief Internal representation of a codeword with each bit expanded to a 16-bit signed value.
 */
typedef int16_t rm_expanded_cdw[128];

// clang-format off
/**
 * @def BIT0MASK(x)
 * @brief Broadcast the least significant bit of \p x to a 32-bit mask.
 *
 * @param x  An integer expression; only bit 0 is examined.
 * @return   A 32-bit value of all ones (if \p x&1 == 1) or all zeros (if \p x&1 == 0).
 */
#define BIT0MASK(x) (int32_t)(-((x) & 1))
// clang-format on

static void encode(rm_codeword_t *word, int32_t message);
static void hadamard(rm_expanded_cdw *src, rm_expanded_cdw *dst);
static void expand_and_sum(rm_expanded_cdw *dest, rm_codeword_t src[]);
static int32_t find_peaks(rm_expanded_cdw *transform);

/**
 * @brief Encode a single byte into a single codeword using RM(1,7)
 *
 * Generator matrix:
 *     ffffffff ffffffff ffffffff ffffffff
 *     ffffffff ffffffff 00000000 00000000
 *     ffffffff 00000000 ffffffff 00000000
 *     ffff0000 ffff0000 ffff0000 ffff0000
 *     ff00ff00 ff00ff00 ff00ff00 ff00ff00
 *     0f0f0f0f 0f0f0f0f 0f0f0f0f 0f0f0f0f
 *     33333333 33333333 33333333 33333333
 *     55555555 55555555 55555555 55555555
 *
 * @param[out] word An RM(1,7) codeword
 * @param[in] message A message
 */
static void encode(rm_codeword_t *word, int32_t message) {
    int32_t first_word;

    first_word = BIT0MASK(message >> 7);

    first_word ^= BIT0MASK(message >> 0) & 0x55555555;
    first_word ^= BIT0MASK(message >> 1) & 0x33333333;
    first_word ^= BIT0MASK(message >> 2) & 0x0f0f0f0f;
    first_word ^= BIT0MASK(message >> 3) & 0xff00ff00;
    first_word ^= BIT0MASK(message >> 4) & 0xffff0000;

    word->u32[0] = first_word;

    first_word ^= BIT0MASK(message >> 5);
    word->u32[1] = first_word;
    first_word ^= BIT0MASK(message >> 6);
    word->u32[3] = first_word;
    first_word ^= BIT0MASK(message >> 5);
    word->u32[2] = first_word;
    return;
}

/**
 * @brief Hadamard transform
 *
 * Perform hadamard transform of src and store result in dst
 * src is overwritten
 *
 * @param[out] src Structure that contain the expanded codeword
 * @param[out] dst Structure that contain the expanded codeword
 */
static void hadamard(rm_expanded_cdw *src, rm_expanded_cdw *dst) {
    // the passes move data:
    // src -> dst -> src -> dst -> src -> dst -> src -> dst
    // using p1 and p2 alternately
    rm_expanded_cdw *p1 = src;
    rm_expanded_cdw *p2 = dst;
    for (int32_t pass = 0; pass < 7; pass++) {
        for (int32_t i = 0; i < 64; i++) {
            (*p2)[i] = (*p1)[2 * i] + (*p1)[2 * i + 1];
            (*p2)[i + 64] = (*p1)[2 * i] - (*p1)[2 * i + 1];
        }
        // swap p1, p2 for next round
        rm_expanded_cdw *p3 = p1;
        p1 = p2;
        p2 = p3;
    }
}

/**
 * @brief Add multiple codewords into expanded codeword
 *
 * Accesses memory in order
 * Note: this does not write the codewords as -1 or +1 as the green machine does
 * instead, just 0 and 1 is used.
 * The resulting hadamard transform has:
 * all values are halved
 * the first entry is 64 too high
 *
 * @param[out] dest Structure that contain the expanded codeword
 * @param[in] src Structure that contain the codeword
 */
static void expand_and_sum(rm_expanded_cdw *dest, rm_codeword_t src[]) {
    // start with the first copy
    for (int32_t part = 0; part < 4; part++) {
        for (int32_t bit = 0; bit < 32; bit++) {
            (*dest)[part * 32 + bit] = src[0].u32[part] >> (bit ^ 7) & 1;
        }
    }
    // sum the rest of the copies
    for (int32_t copy = 1; copy < MULTIPLICITY; copy++) {
        for (int32_t part = 0; part < 4; part++) {
            for (int32_t bit = 0; bit < 32; bit++) {
                (*dest)[part * 32 + bit] += src[copy].u32[part] >> (bit ^ 7) & 1;
            }
        }
    }
}

/**
 * @brief Finding the location of the highest value
 *
 * This is the final step of the green machine: find the location of the highest value,
 * and add 128 if the peak is positive
 * if there are two identical peaks, the peak with smallest value
 * in the lowest 7 bits it taken
 * @param[in] transform Structure that contain the expanded codeword
 */
static uint32_t hqc_rm_ct_barrier_u32(uint32_t v) {
#if defined(__GNUC__) || defined(__clang__)
    __asm__ volatile("" : "+r"(v));
    return v;
#else
    volatile uint32_t tmp = v;
    return tmp;
#endif
}

static int32_t find_peaks(rm_expanded_cdw *transform) {
    uint32_t peak_abs_value = 0U;
    uint32_t peak_value = 0U;
    uint32_t peak_pos = 0U;
    for (uint32_t i = 0U; i < 128U; i++) {
        /* Branchless absolute value and max selection (NX-B24). */
        uint32_t t = (uint32_t)(int32_t)(*transform)[i];
        uint32_t neg_mask = hqc_rm_ct_barrier_u32(0U - (t >> 31U));
        uint32_t absolute = (t ^ neg_mask) - neg_mask;
        uint32_t gt_mask = hqc_rm_ct_barrier_u32(0U - ((peak_abs_value - absolute) >> 31U));
        peak_value = (gt_mask & t) | (~gt_mask & peak_value);
        peak_pos = (gt_mask & i) | (~gt_mask & peak_pos);
        peak_abs_value = (gt_mask & absolute) | (~gt_mask & peak_abs_value);
    }
    /* Set bit 7 iff peak_value > 0 (branchless). */
    uint32_t peak_pos_bit = hqc_rm_ct_barrier_u32((0U - peak_value) >> 31U);
    peak_pos |= (peak_pos_bit << 7U);
    return (int32_t)peak_pos;
}

/**
 * @brief Encodes the received word
 *
 * The message consists of N1 bytes each byte is encoded into PARAM_N2 bits,
 * or MULTIPLICITY repeats of 128 bits
 *
 * @param[out] cdw Array of size VEC_N1N2_SIZE_64 receiving the encoded message
 * @param[in] msg Array of size VEC_N1_SIZE_64 storing the message
 */
static void reed_muller_encode(uint64_t *cdw, const uint64_t *msg) {
    const uint8_t *message_array = (const uint8_t *)msg;
    uint8_t *encoded = (uint8_t *)cdw;
    for (size_t i = 0; i < VEC_N1_SIZE_BYTES; i++) {
        rm_codeword_t word;
        encode(&word, message_array[i]);
        for (size_t copy = 0; copy < MULTIPLICITY; copy++) {
            memcpy(&encoded[(i * MULTIPLICITY + copy) * sizeof(word)], &word, sizeof(word));
        }
        memset_zero(&word, sizeof(word));
    }
}

/**
 * @brief Decodes the received word
 *
 * Decoding uses fast hadamard transform, for a more complete picture on Reed-Muller decoding, see MacWilliams, Florence
 * Jessie, and Neil James Alexander Sloane. The theory of error-correcting codes codes @cite macwilliams1977theory
 *
 * @param[out] msg Array of size VEC_N1_SIZE_64 receiving the decoded message
 * @param[in] cdw Array of size VEC_N1N2_SIZE_64 storing the received word
 */
static void reed_muller_decode(uint64_t *msg, const uint64_t *cdw) {
    uint8_t *message_array = (uint8_t *)msg;
    const uint8_t *encoded = (const uint8_t *)cdw;
    rm_codeword_t words[MULTIPLICITY];
    rm_expanded_cdw expanded;
    rm_expanded_cdw transform;
    for (size_t i = 0; i < VEC_N1_SIZE_BYTES; i++) {
        memcpy(words, &encoded[i * sizeof(words)], sizeof(words));
        expand_and_sum(&expanded, words);
        hadamard(&expanded, &transform);
        transform[0] -= 64 * MULTIPLICITY;
        message_array[i] = (uint8_t)find_peaks(&transform);
    }
    memset_zero(words, sizeof(words));
    memset_zero(&expanded, sizeof(expanded));
    memset_zero(&transform, sizeof(transform));
}

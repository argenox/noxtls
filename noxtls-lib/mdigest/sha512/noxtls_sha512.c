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
* File:    noxtls_sha512.c
* Summary: SHA-384, SHA-512, SHA-512/224 and SHA-512/256 Hash Implementation
*
*
*****************************************************************************/

/** @addtogroup noxtls_mdigest */

/* SHA-384, SHA-512, SHA-512/224 and SHA-512/256 */

#include <stdint.h>
#include <string.h>

#include "noxtls_common.h"
#include "common/noxtls_accel_port.h"
#include "common/noxtls_debug_printf.h"
#include "noxtls_sha.h"
#include "noxtls_sha512.h"
#include "noxtls_ct.h"
#if NOXTLS_FEATURE_CRYPTO_HOOKS
#include "common/noxtls_crypto_provider.h"
#endif

#if (NOXTLS_FEATURE_SHA384 || NOXTLS_FEATURE_SHA512)

/* Module Debug Level */
static uint8_t sha512_debug_lvl = 0U;

/* SHA-512 operations (FIPS 180-4 section 4.1.3). Ch and Maj in their three- and four-gate forms. */
#define SHA_CH(X, Y, Z)     ((Z) ^ ((X) & ((Y) ^ (Z))))
#define SHA_MAJ(X,Y, Z)     (((X) & (Y)) | ((Z) & ((X) | (Y))))

/*
 * NOXTLS_SHA512_WORDS32 = 1 computes the four sigma functions on the two 32-bit halves of a
 * word: a rotation is then two shifted XOR operands per half, which a 32-bit compiler turns
 * into single instructions (the generic 64-bit rotate costs it about twice as many). 0 uses
 * 64-bit rotates. Default: 1 when pointers are 32 bits wide, else 0. Both give the same result.
 */
#ifndef NOXTLS_SHA512_WORDS32
#if defined(UINTPTR_MAX) && (UINTPTR_MAX <= 0xFFFFFFFFU)
#define NOXTLS_SHA512_WORDS32 1
#else
#define NOXTLS_SHA512_WORDS32 0
#endif
#endif
#if (NOXTLS_SHA512_WORDS32 != 0) && (NOXTLS_SHA512_WORDS32 != 1)
#error "NOXTLS_SHA512_WORDS32 must be 0 or 1"
#endif

#if NOXTLS_SHA512_WORDS32
/* Low word of (H:L) rotated right by N (1..31); with H and L exchanged, the high word.
 * A rotation by 32 + N is the same with the two result words exchanged. */
#define SHA512_RL(L, H, N) (((L) >> (N)) ^ ((H) << (32U - (N))))

/**
 * @brief Join two 32-bit halves into a 64-bit word.
 */
static inline uint64_t sha512_join(uint32_t hi, uint32_t lo)
{
    return ((uint64_t)hi << 32U) | (uint64_t)lo;
}

/**
 * @brief Sigma0: ROTR 28 ^ ROTR 34 ^ ROTR 39.
 */
static inline uint64_t sha512_sum0(uint64_t x)
{
    uint32_t l = (uint32_t)(x & 0xFFFFFFFFU);
    uint32_t h = (uint32_t)(x >> 32U);

    return sha512_join(SHA512_RL(h, l, 28U) ^ SHA512_RL(l, h, 2U) ^ SHA512_RL(l, h, 7U),
                       SHA512_RL(l, h, 28U) ^ SHA512_RL(h, l, 2U) ^ SHA512_RL(h, l, 7U));
}

/**
 * @brief Sigma1: ROTR 14 ^ ROTR 18 ^ ROTR 41.
 */
static inline uint64_t sha512_sum1(uint64_t x)
{
    uint32_t l = (uint32_t)(x & 0xFFFFFFFFU);
    uint32_t h = (uint32_t)(x >> 32U);

    return sha512_join(SHA512_RL(h, l, 14U) ^ SHA512_RL(h, l, 18U) ^ SHA512_RL(l, h, 9U),
                       SHA512_RL(l, h, 14U) ^ SHA512_RL(l, h, 18U) ^ SHA512_RL(h, l, 9U));
}

/**
 * @brief sigma0: ROTR 1 ^ ROTR 8 ^ SHR 7.
 */
static inline uint64_t sha512_sigma0(uint64_t x)
{
    uint32_t l = (uint32_t)(x & 0xFFFFFFFFU);
    uint32_t h = (uint32_t)(x >> 32U);

    return sha512_join(SHA512_RL(h, l, 1U) ^ SHA512_RL(h, l, 8U) ^ (h >> 7U),
                       SHA512_RL(l, h, 1U) ^ SHA512_RL(l, h, 8U) ^ SHA512_RL(l, h, 7U));
}

/**
 * @brief sigma1: ROTR 19 ^ ROTR 61 ^ SHR 6.
 */
static inline uint64_t sha512_sigma1(uint64_t x)
{
    uint32_t l = (uint32_t)(x & 0xFFFFFFFFU);
    uint32_t h = (uint32_t)(x >> 32U);

    return sha512_join(SHA512_RL(h, l, 19U) ^ SHA512_RL(l, h, 29U) ^ (h >> 6U),
                       SHA512_RL(l, h, 19U) ^ SHA512_RL(h, l, 29U) ^ SHA512_RL(l, h, 6U));
}
#define SHA_SUM_FROM_0(X)   sha512_sum0(X)
#define SHA_SUM_FROM_1(X)   sha512_sum1(X)
#define SHA_SIGMA_FROM_0(X) sha512_sigma0(X)
#define SHA_SIGMA_FROM_1(X) sha512_sigma1(X)
#else
#define SHA_ROTR(X, N)      (((X) >> (N)) | ((X) << (64U - (N))))
#define SHA_SUM_FROM_0(X)   (SHA_ROTR((X), 28U)  ^ SHA_ROTR((X), 34U) ^ SHA_ROTR((X), 39U))
#define SHA_SUM_FROM_1(X)   (SHA_ROTR((X), 14U)  ^ SHA_ROTR((X), 18U) ^ SHA_ROTR((X), 41U))
#define SHA_SIGMA_FROM_0(X) (SHA_ROTR((X), 1U)   ^ SHA_ROTR((X), 8U)  ^ ((X) >> 7U))
#define SHA_SIGMA_FROM_1(X) (SHA_ROTR((X), 19U)  ^ SHA_ROTR((X), 61U) ^ ((X) >> 6U))
#endif

/* One round: the working variables rotate through the argument list, not through moves. */
#define SHA512_STEP(A, B, C, D, E, F, G, H, WT, KT) do { \
        (H) += (WT) + (KT) + SHA_CH((E), (F), (G)) + SHA_SUM_FROM_1(E); \
        (D) += (H); \
        (H) += SHA_SUM_FROM_0(A) + SHA_MAJ((A), (B), (C)); \
    } while (0 == 1)

/* Schedule word for round i in the 16-word ring with compile-time constant index I. */
#define SHA512_SCHED_C(I) \
    (w[(I)] += SHA_SIGMA_FROM_1(w[((I) + 14U) & 0x0FU]) + \
               w[((I) + 9U) & 0x0FU] + \
               SHA_SIGMA_FROM_0(w[((I) + 1U) & 0x0FU]))

#if defined(__GNUC__) || defined(__clang__)
typedef uint32_t __attribute__((may_alias)) sha512_u32_alias_t;
#define SHA512_BSWAP32(X) __builtin_bswap32(X)
#define SHA512_NOINLINE __attribute__((noinline))
#else
#define SHA512_BSWAP32(X) \
    ((((X) & 0x000000FFU) << 24U) | (((X) & 0x0000FF00U) << 8U) | \
     (((X) & 0x00FF0000U) >> 8U)  | (((X) & 0xFF000000U) >> 24U))
#define SHA512_NOINLINE
#endif

static noxtls_return_t noxtls_sha512_round(noxtls_sha512_ctx_t * ctx, const uint8_t * input);
static noxtls_return_t noxtls_sha512_compress_blocks(noxtls_sha512_ctx_t * ctx, const uint8_t * input, uint32_t blocks);

/**
 * @brief Set SHA-512 debug level
 * 
 * @param lvl Debug level
 */
void noxtls_sha512_set_debug(uint8_t lvl)
{
    sha512_debug_lvl = lvl;
}

/**
 * @brief Initialize SHA-512
 * 
 * @param ctx SHA-512 context
 * @param algo Algorithm to use
 * @return noxtls_return_t NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if ctx is NULL
 */
noxtls_return_t noxtls_sha512_init(noxtls_sha512_ctx_t * ctx, noxtls_hash_algos_t algo)
{
    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    
    ctx->algo = (uint8_t)algo;
    
    if ((noxtls_hash_algos_t)ctx->algo == NOXTLS_HASH_SHA_512) {
        ctx->h[0] = 0x6a09e667f3bcc908ULL;
        ctx->h[1] = 0xbb67ae8584caa73bULL;
        ctx->h[2] = 0x3c6ef372fe94f82bULL;
        ctx->h[3] = 0xa54ff53a5f1d36f1ULL;
        ctx->h[4] = 0x510e527fade682d1ULL;
        ctx->h[5] = 0x9b05688c2b3e6c1fULL;
        ctx->h[6] = 0x1f83d9abfb41bd6bULL;
        ctx->h[7] = 0x5be0cd19137e2179ULL;
    } else if ((noxtls_hash_algos_t)ctx->algo == NOXTLS_HASH_SHA_384) {
        ctx->h[0] = 0xcbbb9d5dc1059ed8ULL;
        ctx->h[1] = 0x629a292a367cd507ULL;
        ctx->h[2] = 0x9159015a3070dd17ULL;
        ctx->h[3] = 0x152fecd8f70e5939ULL;
        ctx->h[4] = 0x67332667ffc00b31ULL;
        ctx->h[5] = 0x8eb44a8768581511ULL;
        ctx->h[6] = 0xdb0c2e0d64f98fa7ULL;
        ctx->h[7] = 0x47b5481dbefa4fa4ULL;
    } else if ((noxtls_hash_algos_t)ctx->algo == NOXTLS_HASH_SHA_512_224) {
        ctx->h[0] = 0x8c3d37c819544da2ULL;
        ctx->h[1] = 0x73e1996689dcd4d6ULL;
        ctx->h[2] = 0x1dfab7ae32ff9c82ULL;
        ctx->h[3] = 0x679dd514582f9fcfULL;
        ctx->h[4] = 0x0f6d2b697bd44da8ULL;
        ctx->h[5] = 0x77e36f7304c48942ULL;
        ctx->h[6] = 0x3f9d85a86a1d36c8ULL;
        ctx->h[7] = 0x1112e6ad91d692a1ULL;
    } else if ((noxtls_hash_algos_t)ctx->algo == NOXTLS_HASH_SHA_512_256) {
        ctx->h[0] = 0x22312194fc2bf72cULL;
        ctx->h[1] = 0x9f555fa3c84c64c2ULL;
        ctx->h[2] = 0x2393b86b6f53b151ULL;
        ctx->h[3] = 0x963877195940eabdULL;
        ctx->h[4] = 0x96283ee2a88effe3ULL;
        ctx->h[5] = 0xbe5e1e2553863992ULL;
        ctx->h[6] = 0x2b0199fc2c85b8aaULL;
        ctx->h[7] = 0x0eb72ddc81c52ca2ULL;
    } else {
         /* MISRA 15.7: final else path */
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }

    ctx->data_len = 0U;
    ctx->length = 0U;
    
    return NOXTLS_RETURN_SUCCESS;
}

/* Runs on every block of 512 bits */
/* Runtime SHA-512 block hook. Works on a copy of the state, so a hook that fails
 * part way leaves the context as it was and the blocks are done here instead. */
static uint32_t sha512_hook_blocks(noxtls_sha512_ctx_t *ctx, const uint8_t *blocks, uint32_t block_count)
{
    uint32_t done = 0U;
#if NOXTLS_FEATURE_CRYPTO_HOOKS
    const noxtls_crypto_hooks_t *hooks = noxtls_crypto_get_hooks();

    if (hooks->sha512_blocks != NULL) {
        uint64_t work[8];
        uint32_t i = 0U;

        for (i = 0U; i < 8U; i += 1U) {
            work[i] = ctx->h[i];
        }
        if (hooks->sha512_blocks(hooks->ctx, work, blocks, block_count) == NOXTLS_RETURN_SUCCESS) {
            for (i = 0U; i < 8U; i += 1U) {
                ctx->h[i] = work[i];
            }
            done = 1U;
        }
        noxtls_secure_zero(work, sizeof(work));
    }
#else
    (void)ctx;
    (void)blocks;
    (void)block_count;
#endif
    return done;
}

/**
 * @brief Update SHA-512
 * 
 * @param ctx SHA-512 context
 * @param data Data to update
 * @param len Length of data to update
 * @return noxtls_return_t NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if ctx is NULL
 */
noxtls_return_t noxtls_sha512_update(noxtls_sha512_ctx_t * ctx, const uint8_t * data, uint32_t len)
{
    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if ((data == NULL) || (len == 0U)) {
        return NOXTLS_RETURN_SUCCESS;
    }

    uint32_t offset = 0U;
    uint32_t in_left = len;

    /* Fill existing buffer if present */
    if (ctx->data_len > 0U) {
        uint32_t to_copy = 0U;
    {
        uint32_t used = ctx->data_len;
        to_copy = HASH_SHA512_BLOCK_SIZE - used;
    }
        if (to_copy > in_left) {
            to_copy = in_left;
        }
        noxtls_copy_u8(&ctx->data[ctx->data_len], sizeof(ctx->data) - (size_t)(ctx->data_len), data, (size_t)to_copy);
        ctx->data_len = (uint8_t)(ctx->data_len + to_copy);
        offset += to_copy;
        in_left -= to_copy;
        if (ctx->data_len == HASH_SHA512_BLOCK_SIZE) {
            noxtls_return_t rc = noxtls_sha512_round(ctx, ctx->data);
            if (rc != NOXTLS_RETURN_SUCCESS) {
                return rc;
            }
            ctx->length += HASH_SHA512_BLOCK_SIZE;
            ctx->data_len = 0U;
        }
    }

    if (in_left >= HASH_SHA512_BLOCK_SIZE) {
        const uint32_t blocks = in_left / HASH_SHA512_BLOCK_SIZE;

        if (sha512_hook_blocks(ctx, &data[offset], blocks) != 0U) {
            const uint32_t hooked = blocks * HASH_SHA512_BLOCK_SIZE;

            ctx->length += hooked;
            offset += hooked;
            in_left -= hooked;
        }
    }

    /* Process full blocks directly from data */
#if NOXTLS_PORT_SHA512_ACCEL
    if (in_left >= HASH_SHA512_BLOCK_SIZE) {
        uint32_t full_blocks = in_left / HASH_SHA512_BLOCK_SIZE;
        uint32_t full_bytes = full_blocks * HASH_SHA512_BLOCK_SIZE;

        /* Platform block hook: all whole blocks in one request (software on NOT_SUPPORTED). */
        noxtls_return_t accelerated = noxtls_sha512_blocks_accel_port(ctx, &data[offset], full_blocks);
#if (NOXTLS_FEATURE_CC13XX_HW_ACCEL || NOXTLS_FEATURE_CC13XX_AES_ACCEL)
        if (accelerated != NOXTLS_RETURN_SUCCESS && accelerated != NOXTLS_RETURN_NOT_SUPPORTED) { return accelerated; }
#endif
        if (accelerated == NOXTLS_RETURN_SUCCESS) {
            ctx->length += full_bytes;
            offset += full_bytes;
            in_left -= full_bytes;
        }
    }
#endif
    if (in_left >= HASH_SHA512_BLOCK_SIZE) {
        uint32_t full_blocks = in_left / HASH_SHA512_BLOCK_SIZE;
        uint32_t full_bytes = full_blocks * HASH_SHA512_BLOCK_SIZE;
        noxtls_return_t rc = noxtls_sha512_compress_blocks(ctx, &data[offset], full_blocks);
        if (rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        ctx->length += full_bytes;
        offset += full_bytes;
        in_left -= full_bytes;
    }

    /* Store remainder */
    if (in_left > 0U) {
        noxtls_copy_u8(ctx->data, sizeof(ctx->data), &data[offset], (size_t)in_left);
        ctx->data_len = (uint8_t)in_left;
    }

    return NOXTLS_RETURN_SUCCESS;
}

/*
 * NOXTLS_SHA512_ASM = 1 uses a Thumb-2 compression function (generated by
 * scripts/gen_sha512_thumb2.py) where the compiler is GCC or Clang and the target has Thumb-2
 * (Armv7-M, Armv8-M Mainline). It keeps the two variables that every round produces in
 * registers and reads the other six from fixed stack slots, which avoids most of the moves
 * and spills of compiled 64-bit code. Its frame is 200 bytes (16-word schedule ring buffer).
 * Other targets, and 0, use the C compression function. Default: 1.
 */
#ifndef NOXTLS_SHA512_ASM
#define NOXTLS_SHA512_ASM 1
#endif
#if NOXTLS_SHA512_ASM && (defined(__GNUC__) || defined(__clang__)) && defined(__arm__) && defined(__thumb2__) && \
    defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
#define SHA512_THUMB2 1
#else
#define SHA512_THUMB2 0
#endif

#if SHA512_THUMB2
void noxtls_sha512_compress_thumb2(uint64_t state[8], const uint8_t *block, const uint64_t *k);

/**
 * @brief SHA-512 compression of one 128-byte block in Thumb-2 assembly.
 *
 * See scripts/gen_sha512_thumb2.py for the frame and register use. The block may be unaligned.
 * The frame (working variables and schedule) is cleared before return. No branch or address
 * depends on the block or the state.
 *
 * @param[in,out] state Chaining value h0..h7 (64-bit words, little-endian in memory).
 * @param[in] block 128-byte input block.
 * @param[in] k Round constants K[0..79].
 */
__attribute__((naked, noinline)) void noxtls_sha512_compress_thumb2(uint64_t state[8] __attribute__((unused)),
                                                                    const uint8_t *block __attribute__((unused)),
                                                                    const uint64_t *k __attribute__((unused)))
{
    __asm__(
        "push {r4-r11, lr}\n"
        "sub sp, sp, #200\n"
        "str r0, [sp, #192]\n"
        "mov r12, r2\n"
        "ldrd r2, r3, [r0, #0]\n"
        "strd r2, r3, [sp, #0]\n"
        "ldrd r2, r3, [r0, #8]\n"
        "strd r2, r3, [sp, #8]\n"
        "ldrd r2, r3, [r0, #16]\n"
        "strd r2, r3, [sp, #16]\n"
        "ldrd r2, r3, [r0, #24]\n"
        "strd r2, r3, [sp, #24]\n"
        "ldrd r2, r3, [r0, #32]\n"
        "strd r2, r3, [sp, #32]\n"
        "ldrd r2, r3, [r0, #40]\n"
        "strd r2, r3, [sp, #40]\n"
        "ldrd r2, r3, [r0, #48]\n"
        "strd r2, r3, [sp, #48]\n"
        "ldrd r2, r3, [r0, #56]\n"
        "strd r2, r3, [sp, #56]\n"
        "add r0, sp, #64\n"
        "1:\n"
        "ldrd r2, r3, [sp, #0]\n"
        "ldrd r4, r5, [sp, #32]\n"
        "ldr r7, [r1], #4\n"
        "ldr r6, [r1], #4\n"
        "rev r7, r7\n"
        "rev r6, r6\n"
        "strd r6, r7, [r0], #8\n"
        "ldrd r8, r9, [sp, #56]\n"
        "adds r8, r8, r6\n"
        "adc r9, r9, r7\n"
        "lsr r10, r4, #14\n"
        "eor r10, r10, r5, lsl #18\n"
        "eor r10, r10, r4, lsr #18\n"
        "eor r10, r10, r5, lsl #14\n"
        "eor r10, r10, r5, lsr #9\n"
        "eor r10, r10, r4, lsl #23\n"
        "lsr r11, r5, #14\n"
        "eor r11, r11, r4, lsl #18\n"
        "eor r11, r11, r5, lsr #18\n"
        "eor r11, r11, r4, lsl #14\n"
        "eor r11, r11, r4, lsr #9\n"
        "eor r11, r11, r5, lsl #23\n"
        "adds r8, r8, r10\n"
        "adc r9, r9, r11\n"
        "ldrd lr, r6, [sp, #40]\n"
        "ldrd r7, r10, [sp, #48]\n"
        "eor lr, lr, r7\n"
        "and lr, lr, r4\n"
        "eor lr, lr, r7\n"
        "eor r6, r6, r10\n"
        "and r6, r6, r5\n"
        "eor r6, r6, r10\n"
        "adds r8, r8, lr\n"
        "adc r9, r9, r6\n"
        "ldrd r11, lr, [r12], #8\n"
        "adds r8, r8, r11\n"
        "adc r9, r9, lr\n"
        "ldrd r11, lr, [sp, #24]\n"
        "adds r11, r11, r8\n"
        "adc lr, lr, r9\n"
        "strd r11, lr, [sp, #24]\n"
        "lsr r6, r2, #28\n"
        "eor r6, r6, r3, lsl #4\n"
        "eor r6, r6, r3, lsr #2\n"
        "eor r6, r6, r2, lsl #30\n"
        "eor r6, r6, r3, lsr #7\n"
        "eor r6, r6, r2, lsl #25\n"
        "lsr r7, r3, #28\n"
        "eor r7, r7, r2, lsl #4\n"
        "eor r7, r7, r2, lsr #2\n"
        "eor r7, r7, r3, lsl #30\n"
        "eor r7, r7, r2, lsr #7\n"
        "eor r7, r7, r3, lsl #25\n"
        "adds r8, r8, r6\n"
        "adc r9, r9, r7\n"
        "ldrd r10, r4, [sp, #8]\n"
        "ldrd r5, r6, [sp, #16]\n"
        "orr r7, r2, r10\n"
        "and r5, r5, r7\n"
        "and r10, r2, r10\n"
        "orr r5, r5, r10\n"
        "orr r7, r3, r4\n"
        "and r6, r6, r7\n"
        "and r4, r3, r4\n"
        "orr r6, r6, r4\n"
        "adds r8, r8, r5\n"
        "adc r9, r9, r6\n"
        "strd r8, r9, [sp, #56]\n"
        "ldr r4, [r1], #4\n"
        "ldr r10, [r1], #4\n"
        "rev r4, r4\n"
        "rev r10, r10\n"
        "strd r10, r4, [r0], #8\n"
        "ldrd r5, r6, [sp, #48]\n"
        "adds r5, r5, r10\n"
        "adc r6, r6, r4\n"
        "lsr r7, r11, #14\n"
        "eor r7, r7, lr, lsl #18\n"
        "eor r7, r7, r11, lsr #18\n"
        "eor r7, r7, lr, lsl #14\n"
        "eor r7, r7, lr, lsr #9\n"
        "eor r7, r7, r11, lsl #23\n"
        "lsr r2, lr, #14\n"
        "eor r2, r2, r11, lsl #18\n"
        "eor r2, r2, lr, lsr #18\n"
        "eor r2, r2, r11, lsl #14\n"
        "eor r2, r2, r11, lsr #9\n"
        "eor r2, r2, lr, lsl #23\n"
        "adds r5, r5, r7\n"
        "adc r6, r6, r2\n"
        "ldrd r3, r10, [sp, #32]\n"
        "ldrd r4, r7, [sp, #40]\n"
        "eor r3, r3, r4\n"
        "and r3, r3, r11\n"
        "eor r3, r3, r4\n"
        "eor r10, r10, r7\n"
        "and r10, r10, lr\n"
        "eor r10, r10, r7\n"
        "adds r5, r5, r3\n"
        "adc r6, r6, r10\n"
        "ldrd r2, r3, [r12], #8\n"
        "adds r5, r5, r2\n"
        "adc r6, r6, r3\n"
        "ldrd r2, r3, [sp, #16]\n"
        "adds r2, r2, r5\n"
        "adc r3, r3, r6\n"
        "strd r2, r3, [sp, #16]\n"
        "lsr r10, r8, #28\n"
        "eor r10, r10, r9, lsl #4\n"
        "eor r10, r10, r9, lsr #2\n"
        "eor r10, r10, r8, lsl #30\n"
        "eor r10, r10, r9, lsr #7\n"
        "eor r10, r10, r8, lsl #25\n"
        "lsr r4, r9, #28\n"
        "eor r4, r4, r8, lsl #4\n"
        "eor r4, r4, r8, lsr #2\n"
        "eor r4, r4, r9, lsl #30\n"
        "eor r4, r4, r8, lsr #7\n"
        "eor r4, r4, r9, lsl #25\n"
        "adds r5, r5, r10\n"
        "adc r6, r6, r4\n"
        "ldrd r7, r11, [sp, #0]\n"
        "ldrd lr, r10, [sp, #8]\n"
        "orr r4, r8, r7\n"
        "and lr, lr, r4\n"
        "and r7, r8, r7\n"
        "orr lr, lr, r7\n"
        "orr r4, r9, r11\n"
        "and r10, r10, r4\n"
        "and r11, r9, r11\n"
        "orr r10, r10, r11\n"
        "adds r5, r5, lr\n"
        "adc r6, r6, r10\n"
        "strd r5, r6, [sp, #48]\n"
        "ldr r11, [r1], #4\n"
        "ldr r7, [r1], #4\n"
        "rev r11, r11\n"
        "rev r7, r7\n"
        "strd r7, r11, [r0], #8\n"
        "ldrd lr, r10, [sp, #40]\n"
        "adds lr, lr, r7\n"
        "adc r10, r10, r11\n"
        "lsr r4, r2, #14\n"
        "eor r4, r4, r3, lsl #18\n"
        "eor r4, r4, r2, lsr #18\n"
        "eor r4, r4, r3, lsl #14\n"
        "eor r4, r4, r3, lsr #9\n"
        "eor r4, r4, r2, lsl #23\n"
        "lsr r8, r3, #14\n"
        "eor r8, r8, r2, lsl #18\n"
        "eor r8, r8, r3, lsr #18\n"
        "eor r8, r8, r2, lsl #14\n"
        "eor r8, r8, r2, lsr #9\n"
        "eor r8, r8, r3, lsl #23\n"
        "adds lr, lr, r4\n"
        "adc r10, r10, r8\n"
        "ldrd r9, r7, [sp, #24]\n"
        "ldrd r11, r4, [sp, #32]\n"
        "eor r9, r9, r11\n"
        "and r9, r9, r2\n"
        "eor r9, r9, r11\n"
        "eor r7, r7, r4\n"
        "and r7, r7, r3\n"
        "eor r7, r7, r4\n"
        "adds lr, lr, r9\n"
        "adc r10, r10, r7\n"
        "ldrd r8, r9, [r12], #8\n"
        "adds lr, lr, r8\n"
        "adc r10, r10, r9\n"
        "ldrd r8, r9, [sp, #8]\n"
        "adds r8, r8, lr\n"
        "adc r9, r9, r10\n"
        "strd r8, r9, [sp, #8]\n"
        "lsr r7, r5, #28\n"
        "eor r7, r7, r6, lsl #4\n"
        "eor r7, r7, r6, lsr #2\n"
        "eor r7, r7, r5, lsl #30\n"
        "eor r7, r7, r6, lsr #7\n"
        "eor r7, r7, r5, lsl #25\n"
        "lsr r11, r6, #28\n"
        "eor r11, r11, r5, lsl #4\n"
        "eor r11, r11, r5, lsr #2\n"
        "eor r11, r11, r6, lsl #30\n"
        "eor r11, r11, r5, lsr #7\n"
        "eor r11, r11, r6, lsl #25\n"
        "adds lr, lr, r7\n"
        "adc r10, r10, r11\n"
        "ldrd r4, r2, [sp, #56]\n"
        "ldrd r3, r7, [sp, #0]\n"
        "orr r11, r5, r4\n"
        "and r3, r3, r11\n"
        "and r4, r5, r4\n"
        "orr r3, r3, r4\n"
        "orr r11, r6, r2\n"
        "and r7, r7, r11\n"
        "and r2, r6, r2\n"
        "orr r7, r7, r2\n"
        "adds lr, lr, r3\n"
        "adc r10, r10, r7\n"
        "strd lr, r10, [sp, #40]\n"
        "ldr r2, [r1], #4\n"
        "ldr r4, [r1], #4\n"
        "rev r2, r2\n"
        "rev r4, r4\n"
        "strd r4, r2, [r0], #8\n"
        "ldrd r3, r7, [sp, #32]\n"
        "adds r3, r3, r4\n"
        "adc r7, r7, r2\n"
        "lsr r11, r8, #14\n"
        "eor r11, r11, r9, lsl #18\n"
        "eor r11, r11, r8, lsr #18\n"
        "eor r11, r11, r9, lsl #14\n"
        "eor r11, r11, r9, lsr #9\n"
        "eor r11, r11, r8, lsl #23\n"
        "lsr r5, r9, #14\n"
        "eor r5, r5, r8, lsl #18\n"
        "eor r5, r5, r9, lsr #18\n"
        "eor r5, r5, r8, lsl #14\n"
        "eor r5, r5, r8, lsr #9\n"
        "eor r5, r5, r9, lsl #23\n"
        "adds r3, r3, r11\n"
        "adc r7, r7, r5\n"
        "ldrd r6, r4, [sp, #16]\n"
        "ldrd r2, r11, [sp, #24]\n"
        "eor r6, r6, r2\n"
        "and r6, r6, r8\n"
        "eor r6, r6, r2\n"
        "eor r4, r4, r11\n"
        "and r4, r4, r9\n"
        "eor r4, r4, r11\n"
        "adds r3, r3, r6\n"
        "adc r7, r7, r4\n"
        "ldrd r5, r6, [r12], #8\n"
        "adds r3, r3, r5\n"
        "adc r7, r7, r6\n"
        "ldrd r5, r6, [sp, #0]\n"
        "adds r5, r5, r3\n"
        "adc r6, r6, r7\n"
        "strd r5, r6, [sp, #0]\n"
        "lsr r4, lr, #28\n"
        "eor r4, r4, r10, lsl #4\n"
        "eor r4, r4, r10, lsr #2\n"
        "eor r4, r4, lr, lsl #30\n"
        "eor r4, r4, r10, lsr #7\n"
        "eor r4, r4, lr, lsl #25\n"
        "lsr r2, r10, #28\n"
        "eor r2, r2, lr, lsl #4\n"
        "eor r2, r2, lr, lsr #2\n"
        "eor r2, r2, r10, lsl #30\n"
        "eor r2, r2, lr, lsr #7\n"
        "eor r2, r2, r10, lsl #25\n"
        "adds r3, r3, r4\n"
        "adc r7, r7, r2\n"
        "ldrd r11, r8, [sp, #48]\n"
        "ldrd r9, r4, [sp, #56]\n"
        "orr r2, lr, r11\n"
        "and r9, r9, r2\n"
        "and r11, lr, r11\n"
        "orr r9, r9, r11\n"
        "orr r2, r10, r8\n"
        "and r4, r4, r2\n"
        "and r8, r10, r8\n"
        "orr r4, r4, r8\n"
        "adds r3, r3, r9\n"
        "adc r7, r7, r4\n"
        "strd r3, r7, [sp, #32]\n"
        "ldr r8, [r1], #4\n"
        "ldr r11, [r1], #4\n"
        "rev r8, r8\n"
        "rev r11, r11\n"
        "strd r11, r8, [r0], #8\n"
        "ldrd r9, r4, [sp, #24]\n"
        "adds r9, r9, r11\n"
        "adc r4, r4, r8\n"
        "lsr r2, r5, #14\n"
        "eor r2, r2, r6, lsl #18\n"
        "eor r2, r2, r5, lsr #18\n"
        "eor r2, r2, r6, lsl #14\n"
        "eor r2, r2, r6, lsr #9\n"
        "eor r2, r2, r5, lsl #23\n"
        "lsr lr, r6, #14\n"
        "eor lr, lr, r5, lsl #18\n"
        "eor lr, lr, r6, lsr #18\n"
        "eor lr, lr, r5, lsl #14\n"
        "eor lr, lr, r5, lsr #9\n"
        "eor lr, lr, r6, lsl #23\n"
        "adds r9, r9, r2\n"
        "adc r4, r4, lr\n"
        "ldrd r10, r11, [sp, #8]\n"
        "ldrd r8, r2, [sp, #16]\n"
        "eor r10, r10, r8\n"
        "and r10, r10, r5\n"
        "eor r10, r10, r8\n"
        "eor r11, r11, r2\n"
        "and r11, r11, r6\n"
        "eor r11, r11, r2\n"
        "adds r9, r9, r10\n"
        "adc r4, r4, r11\n"
        "ldrd lr, r10, [r12], #8\n"
        "adds r9, r9, lr\n"
        "adc r4, r4, r10\n"
        "ldrd lr, r10, [sp, #56]\n"
        "adds lr, lr, r9\n"
        "adc r10, r10, r4\n"
        "strd lr, r10, [sp, #56]\n"
        "lsr r11, r3, #28\n"
        "eor r11, r11, r7, lsl #4\n"
        "eor r11, r11, r7, lsr #2\n"
        "eor r11, r11, r3, lsl #30\n"
        "eor r11, r11, r7, lsr #7\n"
        "eor r11, r11, r3, lsl #25\n"
        "lsr r8, r7, #28\n"
        "eor r8, r8, r3, lsl #4\n"
        "eor r8, r8, r3, lsr #2\n"
        "eor r8, r8, r7, lsl #30\n"
        "eor r8, r8, r3, lsr #7\n"
        "eor r8, r8, r7, lsl #25\n"
        "adds r9, r9, r11\n"
        "adc r4, r4, r8\n"
        "ldrd r2, r5, [sp, #40]\n"
        "ldrd r6, r11, [sp, #48]\n"
        "orr r8, r3, r2\n"
        "and r6, r6, r8\n"
        "and r2, r3, r2\n"
        "orr r6, r6, r2\n"
        "orr r8, r7, r5\n"
        "and r11, r11, r8\n"
        "and r5, r7, r5\n"
        "orr r11, r11, r5\n"
        "adds r9, r9, r6\n"
        "adc r4, r4, r11\n"
        "strd r9, r4, [sp, #24]\n"
        "ldr r5, [r1], #4\n"
        "ldr r2, [r1], #4\n"
        "rev r5, r5\n"
        "rev r2, r2\n"
        "strd r2, r5, [r0], #8\n"
        "ldrd r6, r11, [sp, #16]\n"
        "adds r6, r6, r2\n"
        "adc r11, r11, r5\n"
        "lsr r8, lr, #14\n"
        "eor r8, r8, r10, lsl #18\n"
        "eor r8, r8, lr, lsr #18\n"
        "eor r8, r8, r10, lsl #14\n"
        "eor r8, r8, r10, lsr #9\n"
        "eor r8, r8, lr, lsl #23\n"
        "lsr r3, r10, #14\n"
        "eor r3, r3, lr, lsl #18\n"
        "eor r3, r3, r10, lsr #18\n"
        "eor r3, r3, lr, lsl #14\n"
        "eor r3, r3, lr, lsr #9\n"
        "eor r3, r3, r10, lsl #23\n"
        "adds r6, r6, r8\n"
        "adc r11, r11, r3\n"
        "ldrd r7, r2, [sp, #0]\n"
        "ldrd r5, r8, [sp, #8]\n"
        "eor r7, r7, r5\n"
        "and r7, r7, lr\n"
        "eor r7, r7, r5\n"
        "eor r2, r2, r8\n"
        "and r2, r2, r10\n"
        "eor r2, r2, r8\n"
        "adds r6, r6, r7\n"
        "adc r11, r11, r2\n"
        "ldrd r3, r7, [r12], #8\n"
        "adds r6, r6, r3\n"
        "adc r11, r11, r7\n"
        "ldrd r3, r7, [sp, #48]\n"
        "adds r3, r3, r6\n"
        "adc r7, r7, r11\n"
        "strd r3, r7, [sp, #48]\n"
        "lsr r2, r9, #28\n"
        "eor r2, r2, r4, lsl #4\n"
        "eor r2, r2, r4, lsr #2\n"
        "eor r2, r2, r9, lsl #30\n"
        "eor r2, r2, r4, lsr #7\n"
        "eor r2, r2, r9, lsl #25\n"
        "lsr r5, r4, #28\n"
        "eor r5, r5, r9, lsl #4\n"
        "eor r5, r5, r9, lsr #2\n"
        "eor r5, r5, r4, lsl #30\n"
        "eor r5, r5, r9, lsr #7\n"
        "eor r5, r5, r4, lsl #25\n"
        "adds r6, r6, r2\n"
        "adc r11, r11, r5\n"
        "ldrd r8, lr, [sp, #32]\n"
        "ldrd r10, r2, [sp, #40]\n"
        "orr r5, r9, r8\n"
        "and r10, r10, r5\n"
        "and r8, r9, r8\n"
        "orr r10, r10, r8\n"
        "orr r5, r4, lr\n"
        "and r2, r2, r5\n"
        "and lr, r4, lr\n"
        "orr r2, r2, lr\n"
        "adds r6, r6, r10\n"
        "adc r11, r11, r2\n"
        "strd r6, r11, [sp, #16]\n"
        "ldr lr, [r1], #4\n"
        "ldr r8, [r1], #4\n"
        "rev lr, lr\n"
        "rev r8, r8\n"
        "strd r8, lr, [r0], #8\n"
        "ldrd r10, r2, [sp, #8]\n"
        "adds r10, r10, r8\n"
        "adc r2, r2, lr\n"
        "lsr r5, r3, #14\n"
        "eor r5, r5, r7, lsl #18\n"
        "eor r5, r5, r3, lsr #18\n"
        "eor r5, r5, r7, lsl #14\n"
        "eor r5, r5, r7, lsr #9\n"
        "eor r5, r5, r3, lsl #23\n"
        "lsr r9, r7, #14\n"
        "eor r9, r9, r3, lsl #18\n"
        "eor r9, r9, r7, lsr #18\n"
        "eor r9, r9, r3, lsl #14\n"
        "eor r9, r9, r3, lsr #9\n"
        "eor r9, r9, r7, lsl #23\n"
        "adds r10, r10, r5\n"
        "adc r2, r2, r9\n"
        "ldrd r4, r8, [sp, #56]\n"
        "ldrd lr, r5, [sp, #0]\n"
        "eor r4, r4, lr\n"
        "and r4, r4, r3\n"
        "eor r4, r4, lr\n"
        "eor r8, r8, r5\n"
        "and r8, r8, r7\n"
        "eor r8, r8, r5\n"
        "adds r10, r10, r4\n"
        "adc r2, r2, r8\n"
        "ldrd r9, r4, [r12], #8\n"
        "adds r10, r10, r9\n"
        "adc r2, r2, r4\n"
        "ldrd r9, r4, [sp, #40]\n"
        "adds r9, r9, r10\n"
        "adc r4, r4, r2\n"
        "strd r9, r4, [sp, #40]\n"
        "lsr r8, r6, #28\n"
        "eor r8, r8, r11, lsl #4\n"
        "eor r8, r8, r11, lsr #2\n"
        "eor r8, r8, r6, lsl #30\n"
        "eor r8, r8, r11, lsr #7\n"
        "eor r8, r8, r6, lsl #25\n"
        "lsr lr, r11, #28\n"
        "eor lr, lr, r6, lsl #4\n"
        "eor lr, lr, r6, lsr #2\n"
        "eor lr, lr, r11, lsl #30\n"
        "eor lr, lr, r6, lsr #7\n"
        "eor lr, lr, r11, lsl #25\n"
        "adds r10, r10, r8\n"
        "adc r2, r2, lr\n"
        "ldrd r5, r3, [sp, #24]\n"
        "ldrd r7, r8, [sp, #32]\n"
        "orr lr, r6, r5\n"
        "and r7, r7, lr\n"
        "and r5, r6, r5\n"
        "orr r7, r7, r5\n"
        "orr lr, r11, r3\n"
        "and r8, r8, lr\n"
        "and r3, r11, r3\n"
        "orr r8, r8, r3\n"
        "adds r10, r10, r7\n"
        "adc r2, r2, r8\n"
        "strd r10, r2, [sp, #8]\n"
        "ldr r3, [r1], #4\n"
        "ldr r5, [r1], #4\n"
        "rev r3, r3\n"
        "rev r5, r5\n"
        "strd r5, r3, [r0], #8\n"
        "ldrd r7, r8, [sp, #0]\n"
        "adds r7, r7, r5\n"
        "adc r8, r8, r3\n"
        "lsr lr, r9, #14\n"
        "eor lr, lr, r4, lsl #18\n"
        "eor lr, lr, r9, lsr #18\n"
        "eor lr, lr, r4, lsl #14\n"
        "eor lr, lr, r4, lsr #9\n"
        "eor lr, lr, r9, lsl #23\n"
        "lsr r6, r4, #14\n"
        "eor r6, r6, r9, lsl #18\n"
        "eor r6, r6, r4, lsr #18\n"
        "eor r6, r6, r9, lsl #14\n"
        "eor r6, r6, r9, lsr #9\n"
        "eor r6, r6, r4, lsl #23\n"
        "adds r7, r7, lr\n"
        "adc r8, r8, r6\n"
        "ldrd r11, r5, [sp, #48]\n"
        "ldrd r3, lr, [sp, #56]\n"
        "eor r11, r11, r3\n"
        "and r11, r11, r9\n"
        "eor r11, r11, r3\n"
        "eor r5, r5, lr\n"
        "and r5, r5, r4\n"
        "eor r5, r5, lr\n"
        "adds r7, r7, r11\n"
        "adc r8, r8, r5\n"
        "ldrd r6, r11, [r12], #8\n"
        "adds r7, r7, r6\n"
        "adc r8, r8, r11\n"
        "ldrd r6, r11, [sp, #32]\n"
        "adds r6, r6, r7\n"
        "adc r11, r11, r8\n"
        "strd r6, r11, [sp, #32]\n"
        "lsr r5, r10, #28\n"
        "eor r5, r5, r2, lsl #4\n"
        "eor r5, r5, r2, lsr #2\n"
        "eor r5, r5, r10, lsl #30\n"
        "eor r5, r5, r2, lsr #7\n"
        "eor r5, r5, r10, lsl #25\n"
        "lsr r3, r2, #28\n"
        "eor r3, r3, r10, lsl #4\n"
        "eor r3, r3, r10, lsr #2\n"
        "eor r3, r3, r2, lsl #30\n"
        "eor r3, r3, r10, lsr #7\n"
        "eor r3, r3, r2, lsl #25\n"
        "adds r7, r7, r5\n"
        "adc r8, r8, r3\n"
        "ldrd lr, r9, [sp, #16]\n"
        "ldrd r4, r5, [sp, #24]\n"
        "orr r3, r10, lr\n"
        "and r4, r4, r3\n"
        "and lr, r10, lr\n"
        "orr r4, r4, lr\n"
        "orr r3, r2, r9\n"
        "and r5, r5, r3\n"
        "and r9, r2, r9\n"
        "orr r5, r5, r9\n"
        "adds r7, r7, r4\n"
        "adc r8, r8, r5\n"
        "strd r7, r8, [sp, #0]\n"
        "add r2, sp, #192\n"
        "cmp r0, r2\n"
        "bne 1b\n"
        "add r0, r12, #512\n"
        "2:\n"
        "ldrd lr, r9, [sp, #0]\n"
        "ldrd r4, r5, [sp, #32]\n"
        "ldrd r3, r10, [sp, #176]\n"
        "lsr r2, r3, #19\n"
        "eor r2, r2, r10, lsl #13\n"
        "eor r2, r2, r10, lsr #29\n"
        "eor r2, r2, r3, lsl #3\n"
        "eor r2, r2, r3, lsr #6\n"
        "eor r2, r2, r10, lsl #26\n"
        "lsr r7, r10, #19\n"
        "eor r7, r7, r3, lsl #13\n"
        "eor r7, r7, r3, lsr #29\n"
        "eor r7, r7, r10, lsl #3\n"
        "eor r7, r7, r10, lsr #6\n"
        "ldrd r3, r10, [sp, #136]\n"
        "adds r2, r2, r3\n"
        "adc r7, r7, r10\n"
        "ldrd r3, r10, [sp, #72]\n"
        "lsr r8, r3, #1\n"
        "eor r8, r8, r10, lsl #31\n"
        "eor r8, r8, r3, lsr #8\n"
        "eor r8, r8, r10, lsl #24\n"
        "eor r8, r8, r3, lsr #7\n"
        "eor r8, r8, r10, lsl #25\n"
        "lsr r6, r10, #1\n"
        "eor r6, r6, r3, lsl #31\n"
        "eor r6, r6, r10, lsr #8\n"
        "eor r6, r6, r3, lsl #24\n"
        "eor r6, r6, r10, lsr #7\n"
        "adds r2, r2, r8\n"
        "adc r7, r7, r6\n"
        "ldrd r3, r10, [sp, #64]\n"
        "adds r2, r2, r3\n"
        "adc r7, r7, r10\n"
        "strd r2, r7, [sp, #64]\n"
        "ldrd r11, r8, [sp, #56]\n"
        "adds r11, r11, r2\n"
        "adc r8, r8, r7\n"
        "lsr r6, r4, #14\n"
        "eor r6, r6, r5, lsl #18\n"
        "eor r6, r6, r4, lsr #18\n"
        "eor r6, r6, r5, lsl #14\n"
        "eor r6, r6, r5, lsr #9\n"
        "eor r6, r6, r4, lsl #23\n"
        "lsr r3, r5, #14\n"
        "eor r3, r3, r4, lsl #18\n"
        "eor r3, r3, r5, lsr #18\n"
        "eor r3, r3, r4, lsl #14\n"
        "eor r3, r3, r4, lsr #9\n"
        "eor r3, r3, r5, lsl #23\n"
        "adds r11, r11, r6\n"
        "adc r8, r8, r3\n"
        "ldrd r10, r2, [sp, #40]\n"
        "ldrd r7, r6, [sp, #48]\n"
        "eor r10, r10, r7\n"
        "and r10, r10, r4\n"
        "eor r10, r10, r7\n"
        "eor r2, r2, r6\n"
        "and r2, r2, r5\n"
        "eor r2, r2, r6\n"
        "adds r11, r11, r10\n"
        "adc r8, r8, r2\n"
        "ldrd r3, r10, [r12], #8\n"
        "adds r11, r11, r3\n"
        "adc r8, r8, r10\n"
        "ldrd r3, r10, [sp, #24]\n"
        "adds r3, r3, r11\n"
        "adc r10, r10, r8\n"
        "strd r3, r10, [sp, #24]\n"
        "lsr r2, lr, #28\n"
        "eor r2, r2, r9, lsl #4\n"
        "eor r2, r2, r9, lsr #2\n"
        "eor r2, r2, lr, lsl #30\n"
        "eor r2, r2, r9, lsr #7\n"
        "eor r2, r2, lr, lsl #25\n"
        "lsr r7, r9, #28\n"
        "eor r7, r7, lr, lsl #4\n"
        "eor r7, r7, lr, lsr #2\n"
        "eor r7, r7, r9, lsl #30\n"
        "eor r7, r7, lr, lsr #7\n"
        "eor r7, r7, r9, lsl #25\n"
        "adds r11, r11, r2\n"
        "adc r8, r8, r7\n"
        "ldrd r6, r4, [sp, #8]\n"
        "ldrd r5, r2, [sp, #16]\n"
        "orr r7, lr, r6\n"
        "and r5, r5, r7\n"
        "and r6, lr, r6\n"
        "orr r5, r5, r6\n"
        "orr r7, r9, r4\n"
        "and r2, r2, r7\n"
        "and r4, r9, r4\n"
        "orr r2, r2, r4\n"
        "adds r11, r11, r5\n"
        "adc r8, r8, r2\n"
        "strd r11, r8, [sp, #56]\n"
        "ldrd r6, r4, [sp, #184]\n"
        "lsr r5, r6, #19\n"
        "eor r5, r5, r4, lsl #13\n"
        "eor r5, r5, r4, lsr #29\n"
        "eor r5, r5, r6, lsl #3\n"
        "eor r5, r5, r6, lsr #6\n"
        "eor r5, r5, r4, lsl #26\n"
        "lsr r2, r4, #19\n"
        "eor r2, r2, r6, lsl #13\n"
        "eor r2, r2, r6, lsr #29\n"
        "eor r2, r2, r4, lsl #3\n"
        "eor r2, r2, r4, lsr #6\n"
        "ldrd r6, r4, [sp, #144]\n"
        "adds r5, r5, r6\n"
        "adc r2, r2, r4\n"
        "ldrd r6, r4, [sp, #80]\n"
        "lsr r7, r6, #1\n"
        "eor r7, r7, r4, lsl #31\n"
        "eor r7, r7, r6, lsr #8\n"
        "eor r7, r7, r4, lsl #24\n"
        "eor r7, r7, r6, lsr #7\n"
        "eor r7, r7, r4, lsl #25\n"
        "lsr lr, r4, #1\n"
        "eor lr, lr, r6, lsl #31\n"
        "eor lr, lr, r4, lsr #8\n"
        "eor lr, lr, r6, lsl #24\n"
        "eor lr, lr, r4, lsr #7\n"
        "adds r5, r5, r7\n"
        "adc r2, r2, lr\n"
        "ldrd r6, r4, [sp, #72]\n"
        "adds r5, r5, r6\n"
        "adc r2, r2, r4\n"
        "strd r5, r2, [sp, #72]\n"
        "ldrd r9, r7, [sp, #48]\n"
        "adds r9, r9, r5\n"
        "adc r7, r7, r2\n"
        "lsr lr, r3, #14\n"
        "eor lr, lr, r10, lsl #18\n"
        "eor lr, lr, r3, lsr #18\n"
        "eor lr, lr, r10, lsl #14\n"
        "eor lr, lr, r10, lsr #9\n"
        "eor lr, lr, r3, lsl #23\n"
        "lsr r6, r10, #14\n"
        "eor r6, r6, r3, lsl #18\n"
        "eor r6, r6, r10, lsr #18\n"
        "eor r6, r6, r3, lsl #14\n"
        "eor r6, r6, r3, lsr #9\n"
        "eor r6, r6, r10, lsl #23\n"
        "adds r9, r9, lr\n"
        "adc r7, r7, r6\n"
        "ldrd r4, r5, [sp, #32]\n"
        "ldrd r2, lr, [sp, #40]\n"
        "eor r4, r4, r2\n"
        "and r4, r4, r3\n"
        "eor r4, r4, r2\n"
        "eor r5, r5, lr\n"
        "and r5, r5, r10\n"
        "eor r5, r5, lr\n"
        "adds r9, r9, r4\n"
        "adc r7, r7, r5\n"
        "ldrd r6, r4, [r12], #8\n"
        "adds r9, r9, r6\n"
        "adc r7, r7, r4\n"
        "ldrd r6, r4, [sp, #16]\n"
        "adds r6, r6, r9\n"
        "adc r4, r4, r7\n"
        "strd r6, r4, [sp, #16]\n"
        "lsr r5, r11, #28\n"
        "eor r5, r5, r8, lsl #4\n"
        "eor r5, r5, r8, lsr #2\n"
        "eor r5, r5, r11, lsl #30\n"
        "eor r5, r5, r8, lsr #7\n"
        "eor r5, r5, r11, lsl #25\n"
        "lsr r2, r8, #28\n"
        "eor r2, r2, r11, lsl #4\n"
        "eor r2, r2, r11, lsr #2\n"
        "eor r2, r2, r8, lsl #30\n"
        "eor r2, r2, r11, lsr #7\n"
        "eor r2, r2, r8, lsl #25\n"
        "adds r9, r9, r5\n"
        "adc r7, r7, r2\n"
        "ldrd lr, r3, [sp, #0]\n"
        "ldrd r10, r5, [sp, #8]\n"
        "orr r2, r11, lr\n"
        "and r10, r10, r2\n"
        "and lr, r11, lr\n"
        "orr r10, r10, lr\n"
        "orr r2, r8, r3\n"
        "and r5, r5, r2\n"
        "and r3, r8, r3\n"
        "orr r5, r5, r3\n"
        "adds r9, r9, r10\n"
        "adc r7, r7, r5\n"
        "strd r9, r7, [sp, #48]\n"
        "ldrd lr, r3, [sp, #64]\n"
        "lsr r10, lr, #19\n"
        "eor r10, r10, r3, lsl #13\n"
        "eor r10, r10, r3, lsr #29\n"
        "eor r10, r10, lr, lsl #3\n"
        "eor r10, r10, lr, lsr #6\n"
        "eor r10, r10, r3, lsl #26\n"
        "lsr r5, r3, #19\n"
        "eor r5, r5, lr, lsl #13\n"
        "eor r5, r5, lr, lsr #29\n"
        "eor r5, r5, r3, lsl #3\n"
        "eor r5, r5, r3, lsr #6\n"
        "ldrd lr, r3, [sp, #152]\n"
        "adds r10, r10, lr\n"
        "adc r5, r5, r3\n"
        "ldrd lr, r3, [sp, #88]\n"
        "lsr r2, lr, #1\n"
        "eor r2, r2, r3, lsl #31\n"
        "eor r2, r2, lr, lsr #8\n"
        "eor r2, r2, r3, lsl #24\n"
        "eor r2, r2, lr, lsr #7\n"
        "eor r2, r2, r3, lsl #25\n"
        "lsr r11, r3, #1\n"
        "eor r11, r11, lr, lsl #31\n"
        "eor r11, r11, r3, lsr #8\n"
        "eor r11, r11, lr, lsl #24\n"
        "eor r11, r11, r3, lsr #7\n"
        "adds r10, r10, r2\n"
        "adc r5, r5, r11\n"
        "ldrd lr, r3, [sp, #80]\n"
        "adds r10, r10, lr\n"
        "adc r5, r5, r3\n"
        "strd r10, r5, [sp, #80]\n"
        "ldrd r8, r2, [sp, #40]\n"
        "adds r8, r8, r10\n"
        "adc r2, r2, r5\n"
        "lsr r11, r6, #14\n"
        "eor r11, r11, r4, lsl #18\n"
        "eor r11, r11, r6, lsr #18\n"
        "eor r11, r11, r4, lsl #14\n"
        "eor r11, r11, r4, lsr #9\n"
        "eor r11, r11, r6, lsl #23\n"
        "lsr lr, r4, #14\n"
        "eor lr, lr, r6, lsl #18\n"
        "eor lr, lr, r4, lsr #18\n"
        "eor lr, lr, r6, lsl #14\n"
        "eor lr, lr, r6, lsr #9\n"
        "eor lr, lr, r4, lsl #23\n"
        "adds r8, r8, r11\n"
        "adc r2, r2, lr\n"
        "ldrd r3, r10, [sp, #24]\n"
        "ldrd r5, r11, [sp, #32]\n"
        "eor r3, r3, r5\n"
        "and r3, r3, r6\n"
        "eor r3, r3, r5\n"
        "eor r10, r10, r11\n"
        "and r10, r10, r4\n"
        "eor r10, r10, r11\n"
        "adds r8, r8, r3\n"
        "adc r2, r2, r10\n"
        "ldrd lr, r3, [r12], #8\n"
        "adds r8, r8, lr\n"
        "adc r2, r2, r3\n"
        "ldrd lr, r3, [sp, #8]\n"
        "adds lr, lr, r8\n"
        "adc r3, r3, r2\n"
        "strd lr, r3, [sp, #8]\n"
        "lsr r10, r9, #28\n"
        "eor r10, r10, r7, lsl #4\n"
        "eor r10, r10, r7, lsr #2\n"
        "eor r10, r10, r9, lsl #30\n"
        "eor r10, r10, r7, lsr #7\n"
        "eor r10, r10, r9, lsl #25\n"
        "lsr r5, r7, #28\n"
        "eor r5, r5, r9, lsl #4\n"
        "eor r5, r5, r9, lsr #2\n"
        "eor r5, r5, r7, lsl #30\n"
        "eor r5, r5, r9, lsr #7\n"
        "eor r5, r5, r7, lsl #25\n"
        "adds r8, r8, r10\n"
        "adc r2, r2, r5\n"
        "ldrd r11, r6, [sp, #56]\n"
        "ldrd r4, r10, [sp, #0]\n"
        "orr r5, r9, r11\n"
        "and r4, r4, r5\n"
        "and r11, r9, r11\n"
        "orr r4, r4, r11\n"
        "orr r5, r7, r6\n"
        "and r10, r10, r5\n"
        "and r6, r7, r6\n"
        "orr r10, r10, r6\n"
        "adds r8, r8, r4\n"
        "adc r2, r2, r10\n"
        "strd r8, r2, [sp, #40]\n"
        "ldrd r11, r6, [sp, #72]\n"
        "lsr r4, r11, #19\n"
        "eor r4, r4, r6, lsl #13\n"
        "eor r4, r4, r6, lsr #29\n"
        "eor r4, r4, r11, lsl #3\n"
        "eor r4, r4, r11, lsr #6\n"
        "eor r4, r4, r6, lsl #26\n"
        "lsr r10, r6, #19\n"
        "eor r10, r10, r11, lsl #13\n"
        "eor r10, r10, r11, lsr #29\n"
        "eor r10, r10, r6, lsl #3\n"
        "eor r10, r10, r6, lsr #6\n"
        "ldrd r11, r6, [sp, #160]\n"
        "adds r4, r4, r11\n"
        "adc r10, r10, r6\n"
        "ldrd r11, r6, [sp, #96]\n"
        "lsr r5, r11, #1\n"
        "eor r5, r5, r6, lsl #31\n"
        "eor r5, r5, r11, lsr #8\n"
        "eor r5, r5, r6, lsl #24\n"
        "eor r5, r5, r11, lsr #7\n"
        "eor r5, r5, r6, lsl #25\n"
        "lsr r9, r6, #1\n"
        "eor r9, r9, r11, lsl #31\n"
        "eor r9, r9, r6, lsr #8\n"
        "eor r9, r9, r11, lsl #24\n"
        "eor r9, r9, r6, lsr #7\n"
        "adds r4, r4, r5\n"
        "adc r10, r10, r9\n"
        "ldrd r11, r6, [sp, #88]\n"
        "adds r4, r4, r11\n"
        "adc r10, r10, r6\n"
        "strd r4, r10, [sp, #88]\n"
        "ldrd r7, r5, [sp, #32]\n"
        "adds r7, r7, r4\n"
        "adc r5, r5, r10\n"
        "lsr r9, lr, #14\n"
        "eor r9, r9, r3, lsl #18\n"
        "eor r9, r9, lr, lsr #18\n"
        "eor r9, r9, r3, lsl #14\n"
        "eor r9, r9, r3, lsr #9\n"
        "eor r9, r9, lr, lsl #23\n"
        "lsr r11, r3, #14\n"
        "eor r11, r11, lr, lsl #18\n"
        "eor r11, r11, r3, lsr #18\n"
        "eor r11, r11, lr, lsl #14\n"
        "eor r11, r11, lr, lsr #9\n"
        "eor r11, r11, r3, lsl #23\n"
        "adds r7, r7, r9\n"
        "adc r5, r5, r11\n"
        "ldrd r6, r4, [sp, #16]\n"
        "ldrd r10, r9, [sp, #24]\n"
        "eor r6, r6, r10\n"
        "and r6, r6, lr\n"
        "eor r6, r6, r10\n"
        "eor r4, r4, r9\n"
        "and r4, r4, r3\n"
        "eor r4, r4, r9\n"
        "adds r7, r7, r6\n"
        "adc r5, r5, r4\n"
        "ldrd r11, r6, [r12], #8\n"
        "adds r7, r7, r11\n"
        "adc r5, r5, r6\n"
        "ldrd r11, r6, [sp, #0]\n"
        "adds r11, r11, r7\n"
        "adc r6, r6, r5\n"
        "strd r11, r6, [sp, #0]\n"
        "lsr r4, r8, #28\n"
        "eor r4, r4, r2, lsl #4\n"
        "eor r4, r4, r2, lsr #2\n"
        "eor r4, r4, r8, lsl #30\n"
        "eor r4, r4, r2, lsr #7\n"
        "eor r4, r4, r8, lsl #25\n"
        "lsr r10, r2, #28\n"
        "eor r10, r10, r8, lsl #4\n"
        "eor r10, r10, r8, lsr #2\n"
        "eor r10, r10, r2, lsl #30\n"
        "eor r10, r10, r8, lsr #7\n"
        "eor r10, r10, r2, lsl #25\n"
        "adds r7, r7, r4\n"
        "adc r5, r5, r10\n"
        "ldrd r9, lr, [sp, #48]\n"
        "ldrd r3, r4, [sp, #56]\n"
        "orr r10, r8, r9\n"
        "and r3, r3, r10\n"
        "and r9, r8, r9\n"
        "orr r3, r3, r9\n"
        "orr r10, r2, lr\n"
        "and r4, r4, r10\n"
        "and lr, r2, lr\n"
        "orr r4, r4, lr\n"
        "adds r7, r7, r3\n"
        "adc r5, r5, r4\n"
        "strd r7, r5, [sp, #32]\n"
        "ldrd r9, lr, [sp, #80]\n"
        "lsr r3, r9, #19\n"
        "eor r3, r3, lr, lsl #13\n"
        "eor r3, r3, lr, lsr #29\n"
        "eor r3, r3, r9, lsl #3\n"
        "eor r3, r3, r9, lsr #6\n"
        "eor r3, r3, lr, lsl #26\n"
        "lsr r4, lr, #19\n"
        "eor r4, r4, r9, lsl #13\n"
        "eor r4, r4, r9, lsr #29\n"
        "eor r4, r4, lr, lsl #3\n"
        "eor r4, r4, lr, lsr #6\n"
        "ldrd r9, lr, [sp, #168]\n"
        "adds r3, r3, r9\n"
        "adc r4, r4, lr\n"
        "ldrd r9, lr, [sp, #104]\n"
        "lsr r10, r9, #1\n"
        "eor r10, r10, lr, lsl #31\n"
        "eor r10, r10, r9, lsr #8\n"
        "eor r10, r10, lr, lsl #24\n"
        "eor r10, r10, r9, lsr #7\n"
        "eor r10, r10, lr, lsl #25\n"
        "lsr r8, lr, #1\n"
        "eor r8, r8, r9, lsl #31\n"
        "eor r8, r8, lr, lsr #8\n"
        "eor r8, r8, r9, lsl #24\n"
        "eor r8, r8, lr, lsr #7\n"
        "adds r3, r3, r10\n"
        "adc r4, r4, r8\n"
        "ldrd r9, lr, [sp, #96]\n"
        "adds r3, r3, r9\n"
        "adc r4, r4, lr\n"
        "strd r3, r4, [sp, #96]\n"
        "ldrd r2, r10, [sp, #24]\n"
        "adds r2, r2, r3\n"
        "adc r10, r10, r4\n"
        "lsr r8, r11, #14\n"
        "eor r8, r8, r6, lsl #18\n"
        "eor r8, r8, r11, lsr #18\n"
        "eor r8, r8, r6, lsl #14\n"
        "eor r8, r8, r6, lsr #9\n"
        "eor r8, r8, r11, lsl #23\n"
        "lsr r9, r6, #14\n"
        "eor r9, r9, r11, lsl #18\n"
        "eor r9, r9, r6, lsr #18\n"
        "eor r9, r9, r11, lsl #14\n"
        "eor r9, r9, r11, lsr #9\n"
        "eor r9, r9, r6, lsl #23\n"
        "adds r2, r2, r8\n"
        "adc r10, r10, r9\n"
        "ldrd lr, r3, [sp, #8]\n"
        "ldrd r4, r8, [sp, #16]\n"
        "eor lr, lr, r4\n"
        "and lr, lr, r11\n"
        "eor lr, lr, r4\n"
        "eor r3, r3, r8\n"
        "and r3, r3, r6\n"
        "eor r3, r3, r8\n"
        "adds r2, r2, lr\n"
        "adc r10, r10, r3\n"
        "ldrd r9, lr, [r12], #8\n"
        "adds r2, r2, r9\n"
        "adc r10, r10, lr\n"
        "ldrd r9, lr, [sp, #56]\n"
        "adds r9, r9, r2\n"
        "adc lr, lr, r10\n"
        "strd r9, lr, [sp, #56]\n"
        "lsr r3, r7, #28\n"
        "eor r3, r3, r5, lsl #4\n"
        "eor r3, r3, r5, lsr #2\n"
        "eor r3, r3, r7, lsl #30\n"
        "eor r3, r3, r5, lsr #7\n"
        "eor r3, r3, r7, lsl #25\n"
        "lsr r4, r5, #28\n"
        "eor r4, r4, r7, lsl #4\n"
        "eor r4, r4, r7, lsr #2\n"
        "eor r4, r4, r5, lsl #30\n"
        "eor r4, r4, r7, lsr #7\n"
        "eor r4, r4, r5, lsl #25\n"
        "adds r2, r2, r3\n"
        "adc r10, r10, r4\n"
        "ldrd r8, r11, [sp, #40]\n"
        "ldrd r6, r3, [sp, #48]\n"
        "orr r4, r7, r8\n"
        "and r6, r6, r4\n"
        "and r8, r7, r8\n"
        "orr r6, r6, r8\n"
        "orr r4, r5, r11\n"
        "and r3, r3, r4\n"
        "and r11, r5, r11\n"
        "orr r3, r3, r11\n"
        "adds r2, r2, r6\n"
        "adc r10, r10, r3\n"
        "strd r2, r10, [sp, #24]\n"
        "ldrd r8, r11, [sp, #88]\n"
        "lsr r6, r8, #19\n"
        "eor r6, r6, r11, lsl #13\n"
        "eor r6, r6, r11, lsr #29\n"
        "eor r6, r6, r8, lsl #3\n"
        "eor r6, r6, r8, lsr #6\n"
        "eor r6, r6, r11, lsl #26\n"
        "lsr r3, r11, #19\n"
        "eor r3, r3, r8, lsl #13\n"
        "eor r3, r3, r8, lsr #29\n"
        "eor r3, r3, r11, lsl #3\n"
        "eor r3, r3, r11, lsr #6\n"
        "ldrd r8, r11, [sp, #176]\n"
        "adds r6, r6, r8\n"
        "adc r3, r3, r11\n"
        "ldrd r8, r11, [sp, #112]\n"
        "lsr r4, r8, #1\n"
        "eor r4, r4, r11, lsl #31\n"
        "eor r4, r4, r8, lsr #8\n"
        "eor r4, r4, r11, lsl #24\n"
        "eor r4, r4, r8, lsr #7\n"
        "eor r4, r4, r11, lsl #25\n"
        "lsr r7, r11, #1\n"
        "eor r7, r7, r8, lsl #31\n"
        "eor r7, r7, r11, lsr #8\n"
        "eor r7, r7, r8, lsl #24\n"
        "eor r7, r7, r11, lsr #7\n"
        "adds r6, r6, r4\n"
        "adc r3, r3, r7\n"
        "ldrd r8, r11, [sp, #104]\n"
        "adds r6, r6, r8\n"
        "adc r3, r3, r11\n"
        "strd r6, r3, [sp, #104]\n"
        "ldrd r5, r4, [sp, #16]\n"
        "adds r5, r5, r6\n"
        "adc r4, r4, r3\n"
        "lsr r7, r9, #14\n"
        "eor r7, r7, lr, lsl #18\n"
        "eor r7, r7, r9, lsr #18\n"
        "eor r7, r7, lr, lsl #14\n"
        "eor r7, r7, lr, lsr #9\n"
        "eor r7, r7, r9, lsl #23\n"
        "lsr r8, lr, #14\n"
        "eor r8, r8, r9, lsl #18\n"
        "eor r8, r8, lr, lsr #18\n"
        "eor r8, r8, r9, lsl #14\n"
        "eor r8, r8, r9, lsr #9\n"
        "eor r8, r8, lr, lsl #23\n"
        "adds r5, r5, r7\n"
        "adc r4, r4, r8\n"
        "ldrd r11, r6, [sp, #0]\n"
        "ldrd r3, r7, [sp, #8]\n"
        "eor r11, r11, r3\n"
        "and r11, r11, r9\n"
        "eor r11, r11, r3\n"
        "eor r6, r6, r7\n"
        "and r6, r6, lr\n"
        "eor r6, r6, r7\n"
        "adds r5, r5, r11\n"
        "adc r4, r4, r6\n"
        "ldrd r8, r11, [r12], #8\n"
        "adds r5, r5, r8\n"
        "adc r4, r4, r11\n"
        "ldrd r8, r11, [sp, #48]\n"
        "adds r8, r8, r5\n"
        "adc r11, r11, r4\n"
        "strd r8, r11, [sp, #48]\n"
        "lsr r6, r2, #28\n"
        "eor r6, r6, r10, lsl #4\n"
        "eor r6, r6, r10, lsr #2\n"
        "eor r6, r6, r2, lsl #30\n"
        "eor r6, r6, r10, lsr #7\n"
        "eor r6, r6, r2, lsl #25\n"
        "lsr r3, r10, #28\n"
        "eor r3, r3, r2, lsl #4\n"
        "eor r3, r3, r2, lsr #2\n"
        "eor r3, r3, r10, lsl #30\n"
        "eor r3, r3, r2, lsr #7\n"
        "eor r3, r3, r10, lsl #25\n"
        "adds r5, r5, r6\n"
        "adc r4, r4, r3\n"
        "ldrd r7, r9, [sp, #32]\n"
        "ldrd lr, r6, [sp, #40]\n"
        "orr r3, r2, r7\n"
        "and lr, lr, r3\n"
        "and r7, r2, r7\n"
        "orr lr, lr, r7\n"
        "orr r3, r10, r9\n"
        "and r6, r6, r3\n"
        "and r9, r10, r9\n"
        "orr r6, r6, r9\n"
        "adds r5, r5, lr\n"
        "adc r4, r4, r6\n"
        "strd r5, r4, [sp, #16]\n"
        "ldrd r7, r9, [sp, #96]\n"
        "lsr lr, r7, #19\n"
        "eor lr, lr, r9, lsl #13\n"
        "eor lr, lr, r9, lsr #29\n"
        "eor lr, lr, r7, lsl #3\n"
        "eor lr, lr, r7, lsr #6\n"
        "eor lr, lr, r9, lsl #26\n"
        "lsr r6, r9, #19\n"
        "eor r6, r6, r7, lsl #13\n"
        "eor r6, r6, r7, lsr #29\n"
        "eor r6, r6, r9, lsl #3\n"
        "eor r6, r6, r9, lsr #6\n"
        "ldrd r7, r9, [sp, #184]\n"
        "adds lr, lr, r7\n"
        "adc r6, r6, r9\n"
        "ldrd r7, r9, [sp, #120]\n"
        "lsr r3, r7, #1\n"
        "eor r3, r3, r9, lsl #31\n"
        "eor r3, r3, r7, lsr #8\n"
        "eor r3, r3, r9, lsl #24\n"
        "eor r3, r3, r7, lsr #7\n"
        "eor r3, r3, r9, lsl #25\n"
        "lsr r2, r9, #1\n"
        "eor r2, r2, r7, lsl #31\n"
        "eor r2, r2, r9, lsr #8\n"
        "eor r2, r2, r7, lsl #24\n"
        "eor r2, r2, r9, lsr #7\n"
        "adds lr, lr, r3\n"
        "adc r6, r6, r2\n"
        "ldrd r7, r9, [sp, #112]\n"
        "adds lr, lr, r7\n"
        "adc r6, r6, r9\n"
        "strd lr, r6, [sp, #112]\n"
        "ldrd r10, r3, [sp, #8]\n"
        "adds r10, r10, lr\n"
        "adc r3, r3, r6\n"
        "lsr r2, r8, #14\n"
        "eor r2, r2, r11, lsl #18\n"
        "eor r2, r2, r8, lsr #18\n"
        "eor r2, r2, r11, lsl #14\n"
        "eor r2, r2, r11, lsr #9\n"
        "eor r2, r2, r8, lsl #23\n"
        "lsr r7, r11, #14\n"
        "eor r7, r7, r8, lsl #18\n"
        "eor r7, r7, r11, lsr #18\n"
        "eor r7, r7, r8, lsl #14\n"
        "eor r7, r7, r8, lsr #9\n"
        "eor r7, r7, r11, lsl #23\n"
        "adds r10, r10, r2\n"
        "adc r3, r3, r7\n"
        "ldrd r9, lr, [sp, #56]\n"
        "ldrd r6, r2, [sp, #0]\n"
        "eor r9, r9, r6\n"
        "and r9, r9, r8\n"
        "eor r9, r9, r6\n"
        "eor lr, lr, r2\n"
        "and lr, lr, r11\n"
        "eor lr, lr, r2\n"
        "adds r10, r10, r9\n"
        "adc r3, r3, lr\n"
        "ldrd r7, r9, [r12], #8\n"
        "adds r10, r10, r7\n"
        "adc r3, r3, r9\n"
        "ldrd r7, r9, [sp, #40]\n"
        "adds r7, r7, r10\n"
        "adc r9, r9, r3\n"
        "strd r7, r9, [sp, #40]\n"
        "lsr lr, r5, #28\n"
        "eor lr, lr, r4, lsl #4\n"
        "eor lr, lr, r4, lsr #2\n"
        "eor lr, lr, r5, lsl #30\n"
        "eor lr, lr, r4, lsr #7\n"
        "eor lr, lr, r5, lsl #25\n"
        "lsr r6, r4, #28\n"
        "eor r6, r6, r5, lsl #4\n"
        "eor r6, r6, r5, lsr #2\n"
        "eor r6, r6, r4, lsl #30\n"
        "eor r6, r6, r5, lsr #7\n"
        "eor r6, r6, r4, lsl #25\n"
        "adds r10, r10, lr\n"
        "adc r3, r3, r6\n"
        "ldrd r2, r8, [sp, #24]\n"
        "ldrd r11, lr, [sp, #32]\n"
        "orr r6, r5, r2\n"
        "and r11, r11, r6\n"
        "and r2, r5, r2\n"
        "orr r11, r11, r2\n"
        "orr r6, r4, r8\n"
        "and lr, lr, r6\n"
        "and r8, r4, r8\n"
        "orr lr, lr, r8\n"
        "adds r10, r10, r11\n"
        "adc r3, r3, lr\n"
        "strd r10, r3, [sp, #8]\n"
        "ldrd r2, r8, [sp, #104]\n"
        "lsr r11, r2, #19\n"
        "eor r11, r11, r8, lsl #13\n"
        "eor r11, r11, r8, lsr #29\n"
        "eor r11, r11, r2, lsl #3\n"
        "eor r11, r11, r2, lsr #6\n"
        "eor r11, r11, r8, lsl #26\n"
        "lsr lr, r8, #19\n"
        "eor lr, lr, r2, lsl #13\n"
        "eor lr, lr, r2, lsr #29\n"
        "eor lr, lr, r8, lsl #3\n"
        "eor lr, lr, r8, lsr #6\n"
        "ldrd r2, r8, [sp, #64]\n"
        "adds r11, r11, r2\n"
        "adc lr, lr, r8\n"
        "ldrd r2, r8, [sp, #128]\n"
        "lsr r6, r2, #1\n"
        "eor r6, r6, r8, lsl #31\n"
        "eor r6, r6, r2, lsr #8\n"
        "eor r6, r6, r8, lsl #24\n"
        "eor r6, r6, r2, lsr #7\n"
        "eor r6, r6, r8, lsl #25\n"
        "lsr r5, r8, #1\n"
        "eor r5, r5, r2, lsl #31\n"
        "eor r5, r5, r8, lsr #8\n"
        "eor r5, r5, r2, lsl #24\n"
        "eor r5, r5, r8, lsr #7\n"
        "adds r11, r11, r6\n"
        "adc lr, lr, r5\n"
        "ldrd r2, r8, [sp, #120]\n"
        "adds r11, r11, r2\n"
        "adc lr, lr, r8\n"
        "strd r11, lr, [sp, #120]\n"
        "ldrd r4, r6, [sp, #0]\n"
        "adds r4, r4, r11\n"
        "adc r6, r6, lr\n"
        "lsr r5, r7, #14\n"
        "eor r5, r5, r9, lsl #18\n"
        "eor r5, r5, r7, lsr #18\n"
        "eor r5, r5, r9, lsl #14\n"
        "eor r5, r5, r9, lsr #9\n"
        "eor r5, r5, r7, lsl #23\n"
        "lsr r2, r9, #14\n"
        "eor r2, r2, r7, lsl #18\n"
        "eor r2, r2, r9, lsr #18\n"
        "eor r2, r2, r7, lsl #14\n"
        "eor r2, r2, r7, lsr #9\n"
        "eor r2, r2, r9, lsl #23\n"
        "adds r4, r4, r5\n"
        "adc r6, r6, r2\n"
        "ldrd r8, r11, [sp, #48]\n"
        "ldrd lr, r5, [sp, #56]\n"
        "eor r8, r8, lr\n"
        "and r8, r8, r7\n"
        "eor r8, r8, lr\n"
        "eor r11, r11, r5\n"
        "and r11, r11, r9\n"
        "eor r11, r11, r5\n"
        "adds r4, r4, r8\n"
        "adc r6, r6, r11\n"
        "ldrd r2, r8, [r12], #8\n"
        "adds r4, r4, r2\n"
        "adc r6, r6, r8\n"
        "ldrd r2, r8, [sp, #32]\n"
        "adds r2, r2, r4\n"
        "adc r8, r8, r6\n"
        "strd r2, r8, [sp, #32]\n"
        "lsr r11, r10, #28\n"
        "eor r11, r11, r3, lsl #4\n"
        "eor r11, r11, r3, lsr #2\n"
        "eor r11, r11, r10, lsl #30\n"
        "eor r11, r11, r3, lsr #7\n"
        "eor r11, r11, r10, lsl #25\n"
        "lsr lr, r3, #28\n"
        "eor lr, lr, r10, lsl #4\n"
        "eor lr, lr, r10, lsr #2\n"
        "eor lr, lr, r3, lsl #30\n"
        "eor lr, lr, r10, lsr #7\n"
        "eor lr, lr, r3, lsl #25\n"
        "adds r4, r4, r11\n"
        "adc r6, r6, lr\n"
        "ldrd r5, r7, [sp, #16]\n"
        "ldrd r9, r11, [sp, #24]\n"
        "orr lr, r10, r5\n"
        "and r9, r9, lr\n"
        "and r5, r10, r5\n"
        "orr r9, r9, r5\n"
        "orr lr, r3, r7\n"
        "and r11, r11, lr\n"
        "and r7, r3, r7\n"
        "orr r11, r11, r7\n"
        "adds r4, r4, r9\n"
        "adc r6, r6, r11\n"
        "strd r4, r6, [sp, #0]\n"
        "ldrd r5, r7, [sp, #0]\n"
        "ldrd r9, r11, [sp, #32]\n"
        "ldrd lr, r10, [sp, #112]\n"
        "lsr r3, lr, #19\n"
        "eor r3, r3, r10, lsl #13\n"
        "eor r3, r3, r10, lsr #29\n"
        "eor r3, r3, lr, lsl #3\n"
        "eor r3, r3, lr, lsr #6\n"
        "eor r3, r3, r10, lsl #26\n"
        "lsr r4, r10, #19\n"
        "eor r4, r4, lr, lsl #13\n"
        "eor r4, r4, lr, lsr #29\n"
        "eor r4, r4, r10, lsl #3\n"
        "eor r4, r4, r10, lsr #6\n"
        "ldrd lr, r10, [sp, #72]\n"
        "adds r3, r3, lr\n"
        "adc r4, r4, r10\n"
        "ldrd lr, r10, [sp, #136]\n"
        "lsr r6, lr, #1\n"
        "eor r6, r6, r10, lsl #31\n"
        "eor r6, r6, lr, lsr #8\n"
        "eor r6, r6, r10, lsl #24\n"
        "eor r6, r6, lr, lsr #7\n"
        "eor r6, r6, r10, lsl #25\n"
        "lsr r2, r10, #1\n"
        "eor r2, r2, lr, lsl #31\n"
        "eor r2, r2, r10, lsr #8\n"
        "eor r2, r2, lr, lsl #24\n"
        "eor r2, r2, r10, lsr #7\n"
        "adds r3, r3, r6\n"
        "adc r4, r4, r2\n"
        "ldrd lr, r10, [sp, #128]\n"
        "adds r3, r3, lr\n"
        "adc r4, r4, r10\n"
        "strd r3, r4, [sp, #128]\n"
        "ldrd r8, r6, [sp, #56]\n"
        "adds r8, r8, r3\n"
        "adc r6, r6, r4\n"
        "lsr r2, r9, #14\n"
        "eor r2, r2, r11, lsl #18\n"
        "eor r2, r2, r9, lsr #18\n"
        "eor r2, r2, r11, lsl #14\n"
        "eor r2, r2, r11, lsr #9\n"
        "eor r2, r2, r9, lsl #23\n"
        "lsr lr, r11, #14\n"
        "eor lr, lr, r9, lsl #18\n"
        "eor lr, lr, r11, lsr #18\n"
        "eor lr, lr, r9, lsl #14\n"
        "eor lr, lr, r9, lsr #9\n"
        "eor lr, lr, r11, lsl #23\n"
        "adds r8, r8, r2\n"
        "adc r6, r6, lr\n"
        "ldrd r10, r3, [sp, #40]\n"
        "ldrd r4, r2, [sp, #48]\n"
        "eor r10, r10, r4\n"
        "and r10, r10, r9\n"
        "eor r10, r10, r4\n"
        "eor r3, r3, r2\n"
        "and r3, r3, r11\n"
        "eor r3, r3, r2\n"
        "adds r8, r8, r10\n"
        "adc r6, r6, r3\n"
        "ldrd lr, r10, [r12], #8\n"
        "adds r8, r8, lr\n"
        "adc r6, r6, r10\n"
        "ldrd lr, r10, [sp, #24]\n"
        "adds lr, lr, r8\n"
        "adc r10, r10, r6\n"
        "strd lr, r10, [sp, #24]\n"
        "lsr r3, r5, #28\n"
        "eor r3, r3, r7, lsl #4\n"
        "eor r3, r3, r7, lsr #2\n"
        "eor r3, r3, r5, lsl #30\n"
        "eor r3, r3, r7, lsr #7\n"
        "eor r3, r3, r5, lsl #25\n"
        "lsr r4, r7, #28\n"
        "eor r4, r4, r5, lsl #4\n"
        "eor r4, r4, r5, lsr #2\n"
        "eor r4, r4, r7, lsl #30\n"
        "eor r4, r4, r5, lsr #7\n"
        "eor r4, r4, r7, lsl #25\n"
        "adds r8, r8, r3\n"
        "adc r6, r6, r4\n"
        "ldrd r2, r9, [sp, #8]\n"
        "ldrd r11, r3, [sp, #16]\n"
        "orr r4, r5, r2\n"
        "and r11, r11, r4\n"
        "and r2, r5, r2\n"
        "orr r11, r11, r2\n"
        "orr r4, r7, r9\n"
        "and r3, r3, r4\n"
        "and r9, r7, r9\n"
        "orr r3, r3, r9\n"
        "adds r8, r8, r11\n"
        "adc r6, r6, r3\n"
        "strd r8, r6, [sp, #56]\n"
        "ldrd r2, r9, [sp, #120]\n"
        "lsr r11, r2, #19\n"
        "eor r11, r11, r9, lsl #13\n"
        "eor r11, r11, r9, lsr #29\n"
        "eor r11, r11, r2, lsl #3\n"
        "eor r11, r11, r2, lsr #6\n"
        "eor r11, r11, r9, lsl #26\n"
        "lsr r3, r9, #19\n"
        "eor r3, r3, r2, lsl #13\n"
        "eor r3, r3, r2, lsr #29\n"
        "eor r3, r3, r9, lsl #3\n"
        "eor r3, r3, r9, lsr #6\n"
        "ldrd r2, r9, [sp, #80]\n"
        "adds r11, r11, r2\n"
        "adc r3, r3, r9\n"
        "ldrd r2, r9, [sp, #144]\n"
        "lsr r4, r2, #1\n"
        "eor r4, r4, r9, lsl #31\n"
        "eor r4, r4, r2, lsr #8\n"
        "eor r4, r4, r9, lsl #24\n"
        "eor r4, r4, r2, lsr #7\n"
        "eor r4, r4, r9, lsl #25\n"
        "lsr r5, r9, #1\n"
        "eor r5, r5, r2, lsl #31\n"
        "eor r5, r5, r9, lsr #8\n"
        "eor r5, r5, r2, lsl #24\n"
        "eor r5, r5, r9, lsr #7\n"
        "adds r11, r11, r4\n"
        "adc r3, r3, r5\n"
        "ldrd r2, r9, [sp, #136]\n"
        "adds r11, r11, r2\n"
        "adc r3, r3, r9\n"
        "strd r11, r3, [sp, #136]\n"
        "ldrd r7, r4, [sp, #48]\n"
        "adds r7, r7, r11\n"
        "adc r4, r4, r3\n"
        "lsr r5, lr, #14\n"
        "eor r5, r5, r10, lsl #18\n"
        "eor r5, r5, lr, lsr #18\n"
        "eor r5, r5, r10, lsl #14\n"
        "eor r5, r5, r10, lsr #9\n"
        "eor r5, r5, lr, lsl #23\n"
        "lsr r2, r10, #14\n"
        "eor r2, r2, lr, lsl #18\n"
        "eor r2, r2, r10, lsr #18\n"
        "eor r2, r2, lr, lsl #14\n"
        "eor r2, r2, lr, lsr #9\n"
        "eor r2, r2, r10, lsl #23\n"
        "adds r7, r7, r5\n"
        "adc r4, r4, r2\n"
        "ldrd r9, r11, [sp, #32]\n"
        "ldrd r3, r5, [sp, #40]\n"
        "eor r9, r9, r3\n"
        "and r9, r9, lr\n"
        "eor r9, r9, r3\n"
        "eor r11, r11, r5\n"
        "and r11, r11, r10\n"
        "eor r11, r11, r5\n"
        "adds r7, r7, r9\n"
        "adc r4, r4, r11\n"
        "ldrd r2, r9, [r12], #8\n"
        "adds r7, r7, r2\n"
        "adc r4, r4, r9\n"
        "ldrd r2, r9, [sp, #16]\n"
        "adds r2, r2, r7\n"
        "adc r9, r9, r4\n"
        "strd r2, r9, [sp, #16]\n"
        "lsr r11, r8, #28\n"
        "eor r11, r11, r6, lsl #4\n"
        "eor r11, r11, r6, lsr #2\n"
        "eor r11, r11, r8, lsl #30\n"
        "eor r11, r11, r6, lsr #7\n"
        "eor r11, r11, r8, lsl #25\n"
        "lsr r3, r6, #28\n"
        "eor r3, r3, r8, lsl #4\n"
        "eor r3, r3, r8, lsr #2\n"
        "eor r3, r3, r6, lsl #30\n"
        "eor r3, r3, r8, lsr #7\n"
        "eor r3, r3, r6, lsl #25\n"
        "adds r7, r7, r11\n"
        "adc r4, r4, r3\n"
        "ldrd r5, lr, [sp, #0]\n"
        "ldrd r10, r11, [sp, #8]\n"
        "orr r3, r8, r5\n"
        "and r10, r10, r3\n"
        "and r5, r8, r5\n"
        "orr r10, r10, r5\n"
        "orr r3, r6, lr\n"
        "and r11, r11, r3\n"
        "and lr, r6, lr\n"
        "orr r11, r11, lr\n"
        "adds r7, r7, r10\n"
        "adc r4, r4, r11\n"
        "strd r7, r4, [sp, #48]\n"
        "ldrd r5, lr, [sp, #128]\n"
        "lsr r10, r5, #19\n"
        "eor r10, r10, lr, lsl #13\n"
        "eor r10, r10, lr, lsr #29\n"
        "eor r10, r10, r5, lsl #3\n"
        "eor r10, r10, r5, lsr #6\n"
        "eor r10, r10, lr, lsl #26\n"
        "lsr r11, lr, #19\n"
        "eor r11, r11, r5, lsl #13\n"
        "eor r11, r11, r5, lsr #29\n"
        "eor r11, r11, lr, lsl #3\n"
        "eor r11, r11, lr, lsr #6\n"
        "ldrd r5, lr, [sp, #88]\n"
        "adds r10, r10, r5\n"
        "adc r11, r11, lr\n"
        "ldrd r5, lr, [sp, #152]\n"
        "lsr r3, r5, #1\n"
        "eor r3, r3, lr, lsl #31\n"
        "eor r3, r3, r5, lsr #8\n"
        "eor r3, r3, lr, lsl #24\n"
        "eor r3, r3, r5, lsr #7\n"
        "eor r3, r3, lr, lsl #25\n"
        "lsr r8, lr, #1\n"
        "eor r8, r8, r5, lsl #31\n"
        "eor r8, r8, lr, lsr #8\n"
        "eor r8, r8, r5, lsl #24\n"
        "eor r8, r8, lr, lsr #7\n"
        "adds r10, r10, r3\n"
        "adc r11, r11, r8\n"
        "ldrd r5, lr, [sp, #144]\n"
        "adds r10, r10, r5\n"
        "adc r11, r11, lr\n"
        "strd r10, r11, [sp, #144]\n"
        "ldrd r6, r3, [sp, #40]\n"
        "adds r6, r6, r10\n"
        "adc r3, r3, r11\n"
        "lsr r8, r2, #14\n"
        "eor r8, r8, r9, lsl #18\n"
        "eor r8, r8, r2, lsr #18\n"
        "eor r8, r8, r9, lsl #14\n"
        "eor r8, r8, r9, lsr #9\n"
        "eor r8, r8, r2, lsl #23\n"
        "lsr r5, r9, #14\n"
        "eor r5, r5, r2, lsl #18\n"
        "eor r5, r5, r9, lsr #18\n"
        "eor r5, r5, r2, lsl #14\n"
        "eor r5, r5, r2, lsr #9\n"
        "eor r5, r5, r9, lsl #23\n"
        "adds r6, r6, r8\n"
        "adc r3, r3, r5\n"
        "ldrd lr, r10, [sp, #24]\n"
        "ldrd r11, r8, [sp, #32]\n"
        "eor lr, lr, r11\n"
        "and lr, lr, r2\n"
        "eor lr, lr, r11\n"
        "eor r10, r10, r8\n"
        "and r10, r10, r9\n"
        "eor r10, r10, r8\n"
        "adds r6, r6, lr\n"
        "adc r3, r3, r10\n"
        "ldrd r5, lr, [r12], #8\n"
        "adds r6, r6, r5\n"
        "adc r3, r3, lr\n"
        "ldrd r5, lr, [sp, #8]\n"
        "adds r5, r5, r6\n"
        "adc lr, lr, r3\n"
        "strd r5, lr, [sp, #8]\n"
        "lsr r10, r7, #28\n"
        "eor r10, r10, r4, lsl #4\n"
        "eor r10, r10, r4, lsr #2\n"
        "eor r10, r10, r7, lsl #30\n"
        "eor r10, r10, r4, lsr #7\n"
        "eor r10, r10, r7, lsl #25\n"
        "lsr r11, r4, #28\n"
        "eor r11, r11, r7, lsl #4\n"
        "eor r11, r11, r7, lsr #2\n"
        "eor r11, r11, r4, lsl #30\n"
        "eor r11, r11, r7, lsr #7\n"
        "eor r11, r11, r4, lsl #25\n"
        "adds r6, r6, r10\n"
        "adc r3, r3, r11\n"
        "ldrd r8, r2, [sp, #56]\n"
        "ldrd r9, r10, [sp, #0]\n"
        "orr r11, r7, r8\n"
        "and r9, r9, r11\n"
        "and r8, r7, r8\n"
        "orr r9, r9, r8\n"
        "orr r11, r4, r2\n"
        "and r10, r10, r11\n"
        "and r2, r4, r2\n"
        "orr r10, r10, r2\n"
        "adds r6, r6, r9\n"
        "adc r3, r3, r10\n"
        "strd r6, r3, [sp, #40]\n"
        "ldrd r8, r2, [sp, #136]\n"
        "lsr r9, r8, #19\n"
        "eor r9, r9, r2, lsl #13\n"
        "eor r9, r9, r2, lsr #29\n"
        "eor r9, r9, r8, lsl #3\n"
        "eor r9, r9, r8, lsr #6\n"
        "eor r9, r9, r2, lsl #26\n"
        "lsr r10, r2, #19\n"
        "eor r10, r10, r8, lsl #13\n"
        "eor r10, r10, r8, lsr #29\n"
        "eor r10, r10, r2, lsl #3\n"
        "eor r10, r10, r2, lsr #6\n"
        "ldrd r8, r2, [sp, #96]\n"
        "adds r9, r9, r8\n"
        "adc r10, r10, r2\n"
        "ldrd r8, r2, [sp, #160]\n"
        "lsr r11, r8, #1\n"
        "eor r11, r11, r2, lsl #31\n"
        "eor r11, r11, r8, lsr #8\n"
        "eor r11, r11, r2, lsl #24\n"
        "eor r11, r11, r8, lsr #7\n"
        "eor r11, r11, r2, lsl #25\n"
        "lsr r7, r2, #1\n"
        "eor r7, r7, r8, lsl #31\n"
        "eor r7, r7, r2, lsr #8\n"
        "eor r7, r7, r8, lsl #24\n"
        "eor r7, r7, r2, lsr #7\n"
        "adds r9, r9, r11\n"
        "adc r10, r10, r7\n"
        "ldrd r8, r2, [sp, #152]\n"
        "adds r9, r9, r8\n"
        "adc r10, r10, r2\n"
        "strd r9, r10, [sp, #152]\n"
        "ldrd r4, r11, [sp, #32]\n"
        "adds r4, r4, r9\n"
        "adc r11, r11, r10\n"
        "lsr r7, r5, #14\n"
        "eor r7, r7, lr, lsl #18\n"
        "eor r7, r7, r5, lsr #18\n"
        "eor r7, r7, lr, lsl #14\n"
        "eor r7, r7, lr, lsr #9\n"
        "eor r7, r7, r5, lsl #23\n"
        "lsr r8, lr, #14\n"
        "eor r8, r8, r5, lsl #18\n"
        "eor r8, r8, lr, lsr #18\n"
        "eor r8, r8, r5, lsl #14\n"
        "eor r8, r8, r5, lsr #9\n"
        "eor r8, r8, lr, lsl #23\n"
        "adds r4, r4, r7\n"
        "adc r11, r11, r8\n"
        "ldrd r2, r9, [sp, #16]\n"
        "ldrd r10, r7, [sp, #24]\n"
        "eor r2, r2, r10\n"
        "and r2, r2, r5\n"
        "eor r2, r2, r10\n"
        "eor r9, r9, r7\n"
        "and r9, r9, lr\n"
        "eor r9, r9, r7\n"
        "adds r4, r4, r2\n"
        "adc r11, r11, r9\n"
        "ldrd r8, r2, [r12], #8\n"
        "adds r4, r4, r8\n"
        "adc r11, r11, r2\n"
        "ldrd r8, r2, [sp, #0]\n"
        "adds r8, r8, r4\n"
        "adc r2, r2, r11\n"
        "strd r8, r2, [sp, #0]\n"
        "lsr r9, r6, #28\n"
        "eor r9, r9, r3, lsl #4\n"
        "eor r9, r9, r3, lsr #2\n"
        "eor r9, r9, r6, lsl #30\n"
        "eor r9, r9, r3, lsr #7\n"
        "eor r9, r9, r6, lsl #25\n"
        "lsr r10, r3, #28\n"
        "eor r10, r10, r6, lsl #4\n"
        "eor r10, r10, r6, lsr #2\n"
        "eor r10, r10, r3, lsl #30\n"
        "eor r10, r10, r6, lsr #7\n"
        "eor r10, r10, r3, lsl #25\n"
        "adds r4, r4, r9\n"
        "adc r11, r11, r10\n"
        "ldrd r7, r5, [sp, #48]\n"
        "ldrd lr, r9, [sp, #56]\n"
        "orr r10, r6, r7\n"
        "and lr, lr, r10\n"
        "and r7, r6, r7\n"
        "orr lr, lr, r7\n"
        "orr r10, r3, r5\n"
        "and r9, r9, r10\n"
        "and r5, r3, r5\n"
        "orr r9, r9, r5\n"
        "adds r4, r4, lr\n"
        "adc r11, r11, r9\n"
        "strd r4, r11, [sp, #32]\n"
        "ldrd r7, r5, [sp, #144]\n"
        "lsr lr, r7, #19\n"
        "eor lr, lr, r5, lsl #13\n"
        "eor lr, lr, r5, lsr #29\n"
        "eor lr, lr, r7, lsl #3\n"
        "eor lr, lr, r7, lsr #6\n"
        "eor lr, lr, r5, lsl #26\n"
        "lsr r9, r5, #19\n"
        "eor r9, r9, r7, lsl #13\n"
        "eor r9, r9, r7, lsr #29\n"
        "eor r9, r9, r5, lsl #3\n"
        "eor r9, r9, r5, lsr #6\n"
        "ldrd r7, r5, [sp, #104]\n"
        "adds lr, lr, r7\n"
        "adc r9, r9, r5\n"
        "ldrd r7, r5, [sp, #168]\n"
        "lsr r10, r7, #1\n"
        "eor r10, r10, r5, lsl #31\n"
        "eor r10, r10, r7, lsr #8\n"
        "eor r10, r10, r5, lsl #24\n"
        "eor r10, r10, r7, lsr #7\n"
        "eor r10, r10, r5, lsl #25\n"
        "lsr r6, r5, #1\n"
        "eor r6, r6, r7, lsl #31\n"
        "eor r6, r6, r5, lsr #8\n"
        "eor r6, r6, r7, lsl #24\n"
        "eor r6, r6, r5, lsr #7\n"
        "adds lr, lr, r10\n"
        "adc r9, r9, r6\n"
        "ldrd r7, r5, [sp, #160]\n"
        "adds lr, lr, r7\n"
        "adc r9, r9, r5\n"
        "strd lr, r9, [sp, #160]\n"
        "ldrd r3, r10, [sp, #24]\n"
        "adds r3, r3, lr\n"
        "adc r10, r10, r9\n"
        "lsr r6, r8, #14\n"
        "eor r6, r6, r2, lsl #18\n"
        "eor r6, r6, r8, lsr #18\n"
        "eor r6, r6, r2, lsl #14\n"
        "eor r6, r6, r2, lsr #9\n"
        "eor r6, r6, r8, lsl #23\n"
        "lsr r7, r2, #14\n"
        "eor r7, r7, r8, lsl #18\n"
        "eor r7, r7, r2, lsr #18\n"
        "eor r7, r7, r8, lsl #14\n"
        "eor r7, r7, r8, lsr #9\n"
        "eor r7, r7, r2, lsl #23\n"
        "adds r3, r3, r6\n"
        "adc r10, r10, r7\n"
        "ldrd r5, lr, [sp, #8]\n"
        "ldrd r9, r6, [sp, #16]\n"
        "eor r5, r5, r9\n"
        "and r5, r5, r8\n"
        "eor r5, r5, r9\n"
        "eor lr, lr, r6\n"
        "and lr, lr, r2\n"
        "eor lr, lr, r6\n"
        "adds r3, r3, r5\n"
        "adc r10, r10, lr\n"
        "ldrd r7, r5, [r12], #8\n"
        "adds r3, r3, r7\n"
        "adc r10, r10, r5\n"
        "ldrd r7, r5, [sp, #56]\n"
        "adds r7, r7, r3\n"
        "adc r5, r5, r10\n"
        "strd r7, r5, [sp, #56]\n"
        "lsr lr, r4, #28\n"
        "eor lr, lr, r11, lsl #4\n"
        "eor lr, lr, r11, lsr #2\n"
        "eor lr, lr, r4, lsl #30\n"
        "eor lr, lr, r11, lsr #7\n"
        "eor lr, lr, r4, lsl #25\n"
        "lsr r9, r11, #28\n"
        "eor r9, r9, r4, lsl #4\n"
        "eor r9, r9, r4, lsr #2\n"
        "eor r9, r9, r11, lsl #30\n"
        "eor r9, r9, r4, lsr #7\n"
        "eor r9, r9, r11, lsl #25\n"
        "adds r3, r3, lr\n"
        "adc r10, r10, r9\n"
        "ldrd r6, r8, [sp, #40]\n"
        "ldrd r2, lr, [sp, #48]\n"
        "orr r9, r4, r6\n"
        "and r2, r2, r9\n"
        "and r6, r4, r6\n"
        "orr r2, r2, r6\n"
        "orr r9, r11, r8\n"
        "and lr, lr, r9\n"
        "and r8, r11, r8\n"
        "orr lr, lr, r8\n"
        "adds r3, r3, r2\n"
        "adc r10, r10, lr\n"
        "strd r3, r10, [sp, #24]\n"
        "ldrd r6, r8, [sp, #152]\n"
        "lsr r2, r6, #19\n"
        "eor r2, r2, r8, lsl #13\n"
        "eor r2, r2, r8, lsr #29\n"
        "eor r2, r2, r6, lsl #3\n"
        "eor r2, r2, r6, lsr #6\n"
        "eor r2, r2, r8, lsl #26\n"
        "lsr lr, r8, #19\n"
        "eor lr, lr, r6, lsl #13\n"
        "eor lr, lr, r6, lsr #29\n"
        "eor lr, lr, r8, lsl #3\n"
        "eor lr, lr, r8, lsr #6\n"
        "ldrd r6, r8, [sp, #112]\n"
        "adds r2, r2, r6\n"
        "adc lr, lr, r8\n"
        "ldrd r6, r8, [sp, #176]\n"
        "lsr r9, r6, #1\n"
        "eor r9, r9, r8, lsl #31\n"
        "eor r9, r9, r6, lsr #8\n"
        "eor r9, r9, r8, lsl #24\n"
        "eor r9, r9, r6, lsr #7\n"
        "eor r9, r9, r8, lsl #25\n"
        "lsr r4, r8, #1\n"
        "eor r4, r4, r6, lsl #31\n"
        "eor r4, r4, r8, lsr #8\n"
        "eor r4, r4, r6, lsl #24\n"
        "eor r4, r4, r8, lsr #7\n"
        "adds r2, r2, r9\n"
        "adc lr, lr, r4\n"
        "ldrd r6, r8, [sp, #168]\n"
        "adds r2, r2, r6\n"
        "adc lr, lr, r8\n"
        "strd r2, lr, [sp, #168]\n"
        "ldrd r11, r9, [sp, #16]\n"
        "adds r11, r11, r2\n"
        "adc r9, r9, lr\n"
        "lsr r4, r7, #14\n"
        "eor r4, r4, r5, lsl #18\n"
        "eor r4, r4, r7, lsr #18\n"
        "eor r4, r4, r5, lsl #14\n"
        "eor r4, r4, r5, lsr #9\n"
        "eor r4, r4, r7, lsl #23\n"
        "lsr r6, r5, #14\n"
        "eor r6, r6, r7, lsl #18\n"
        "eor r6, r6, r5, lsr #18\n"
        "eor r6, r6, r7, lsl #14\n"
        "eor r6, r6, r7, lsr #9\n"
        "eor r6, r6, r5, lsl #23\n"
        "adds r11, r11, r4\n"
        "adc r9, r9, r6\n"
        "ldrd r8, r2, [sp, #0]\n"
        "ldrd lr, r4, [sp, #8]\n"
        "eor r8, r8, lr\n"
        "and r8, r8, r7\n"
        "eor r8, r8, lr\n"
        "eor r2, r2, r4\n"
        "and r2, r2, r5\n"
        "eor r2, r2, r4\n"
        "adds r11, r11, r8\n"
        "adc r9, r9, r2\n"
        "ldrd r6, r8, [r12], #8\n"
        "adds r11, r11, r6\n"
        "adc r9, r9, r8\n"
        "ldrd r6, r8, [sp, #48]\n"
        "adds r6, r6, r11\n"
        "adc r8, r8, r9\n"
        "strd r6, r8, [sp, #48]\n"
        "lsr r2, r3, #28\n"
        "eor r2, r2, r10, lsl #4\n"
        "eor r2, r2, r10, lsr #2\n"
        "eor r2, r2, r3, lsl #30\n"
        "eor r2, r2, r10, lsr #7\n"
        "eor r2, r2, r3, lsl #25\n"
        "lsr lr, r10, #28\n"
        "eor lr, lr, r3, lsl #4\n"
        "eor lr, lr, r3, lsr #2\n"
        "eor lr, lr, r10, lsl #30\n"
        "eor lr, lr, r3, lsr #7\n"
        "eor lr, lr, r10, lsl #25\n"
        "adds r11, r11, r2\n"
        "adc r9, r9, lr\n"
        "ldrd r4, r7, [sp, #32]\n"
        "ldrd r5, r2, [sp, #40]\n"
        "orr lr, r3, r4\n"
        "and r5, r5, lr\n"
        "and r4, r3, r4\n"
        "orr r5, r5, r4\n"
        "orr lr, r10, r7\n"
        "and r2, r2, lr\n"
        "and r7, r10, r7\n"
        "orr r2, r2, r7\n"
        "adds r11, r11, r5\n"
        "adc r9, r9, r2\n"
        "strd r11, r9, [sp, #16]\n"
        "ldrd r4, r7, [sp, #160]\n"
        "lsr r5, r4, #19\n"
        "eor r5, r5, r7, lsl #13\n"
        "eor r5, r5, r7, lsr #29\n"
        "eor r5, r5, r4, lsl #3\n"
        "eor r5, r5, r4, lsr #6\n"
        "eor r5, r5, r7, lsl #26\n"
        "lsr r2, r7, #19\n"
        "eor r2, r2, r4, lsl #13\n"
        "eor r2, r2, r4, lsr #29\n"
        "eor r2, r2, r7, lsl #3\n"
        "eor r2, r2, r7, lsr #6\n"
        "ldrd r4, r7, [sp, #120]\n"
        "adds r5, r5, r4\n"
        "adc r2, r2, r7\n"
        "ldrd r4, r7, [sp, #184]\n"
        "lsr lr, r4, #1\n"
        "eor lr, lr, r7, lsl #31\n"
        "eor lr, lr, r4, lsr #8\n"
        "eor lr, lr, r7, lsl #24\n"
        "eor lr, lr, r4, lsr #7\n"
        "eor lr, lr, r7, lsl #25\n"
        "lsr r3, r7, #1\n"
        "eor r3, r3, r4, lsl #31\n"
        "eor r3, r3, r7, lsr #8\n"
        "eor r3, r3, r4, lsl #24\n"
        "eor r3, r3, r7, lsr #7\n"
        "adds r5, r5, lr\n"
        "adc r2, r2, r3\n"
        "ldrd r4, r7, [sp, #176]\n"
        "adds r5, r5, r4\n"
        "adc r2, r2, r7\n"
        "strd r5, r2, [sp, #176]\n"
        "ldrd r10, lr, [sp, #8]\n"
        "adds r10, r10, r5\n"
        "adc lr, lr, r2\n"
        "lsr r3, r6, #14\n"
        "eor r3, r3, r8, lsl #18\n"
        "eor r3, r3, r6, lsr #18\n"
        "eor r3, r3, r8, lsl #14\n"
        "eor r3, r3, r8, lsr #9\n"
        "eor r3, r3, r6, lsl #23\n"
        "lsr r4, r8, #14\n"
        "eor r4, r4, r6, lsl #18\n"
        "eor r4, r4, r8, lsr #18\n"
        "eor r4, r4, r6, lsl #14\n"
        "eor r4, r4, r6, lsr #9\n"
        "eor r4, r4, r8, lsl #23\n"
        "adds r10, r10, r3\n"
        "adc lr, lr, r4\n"
        "ldrd r7, r5, [sp, #56]\n"
        "ldrd r2, r3, [sp, #0]\n"
        "eor r7, r7, r2\n"
        "and r7, r7, r6\n"
        "eor r7, r7, r2\n"
        "eor r5, r5, r3\n"
        "and r5, r5, r8\n"
        "eor r5, r5, r3\n"
        "adds r10, r10, r7\n"
        "adc lr, lr, r5\n"
        "ldrd r4, r7, [r12], #8\n"
        "adds r10, r10, r4\n"
        "adc lr, lr, r7\n"
        "ldrd r4, r7, [sp, #40]\n"
        "adds r4, r4, r10\n"
        "adc r7, r7, lr\n"
        "strd r4, r7, [sp, #40]\n"
        "lsr r5, r11, #28\n"
        "eor r5, r5, r9, lsl #4\n"
        "eor r5, r5, r9, lsr #2\n"
        "eor r5, r5, r11, lsl #30\n"
        "eor r5, r5, r9, lsr #7\n"
        "eor r5, r5, r11, lsl #25\n"
        "lsr r2, r9, #28\n"
        "eor r2, r2, r11, lsl #4\n"
        "eor r2, r2, r11, lsr #2\n"
        "eor r2, r2, r9, lsl #30\n"
        "eor r2, r2, r11, lsr #7\n"
        "eor r2, r2, r9, lsl #25\n"
        "adds r10, r10, r5\n"
        "adc lr, lr, r2\n"
        "ldrd r3, r6, [sp, #24]\n"
        "ldrd r8, r5, [sp, #32]\n"
        "orr r2, r11, r3\n"
        "and r8, r8, r2\n"
        "and r3, r11, r3\n"
        "orr r8, r8, r3\n"
        "orr r2, r9, r6\n"
        "and r5, r5, r2\n"
        "and r6, r9, r6\n"
        "orr r5, r5, r6\n"
        "adds r10, r10, r8\n"
        "adc lr, lr, r5\n"
        "strd r10, lr, [sp, #8]\n"
        "ldrd r3, r6, [sp, #168]\n"
        "lsr r8, r3, #19\n"
        "eor r8, r8, r6, lsl #13\n"
        "eor r8, r8, r6, lsr #29\n"
        "eor r8, r8, r3, lsl #3\n"
        "eor r8, r8, r3, lsr #6\n"
        "eor r8, r8, r6, lsl #26\n"
        "lsr r5, r6, #19\n"
        "eor r5, r5, r3, lsl #13\n"
        "eor r5, r5, r3, lsr #29\n"
        "eor r5, r5, r6, lsl #3\n"
        "eor r5, r5, r6, lsr #6\n"
        "ldrd r3, r6, [sp, #128]\n"
        "adds r8, r8, r3\n"
        "adc r5, r5, r6\n"
        "ldrd r3, r6, [sp, #64]\n"
        "lsr r2, r3, #1\n"
        "eor r2, r2, r6, lsl #31\n"
        "eor r2, r2, r3, lsr #8\n"
        "eor r2, r2, r6, lsl #24\n"
        "eor r2, r2, r3, lsr #7\n"
        "eor r2, r2, r6, lsl #25\n"
        "lsr r11, r6, #1\n"
        "eor r11, r11, r3, lsl #31\n"
        "eor r11, r11, r6, lsr #8\n"
        "eor r11, r11, r3, lsl #24\n"
        "eor r11, r11, r6, lsr #7\n"
        "adds r8, r8, r2\n"
        "adc r5, r5, r11\n"
        "ldrd r3, r6, [sp, #184]\n"
        "adds r8, r8, r3\n"
        "adc r5, r5, r6\n"
        "strd r8, r5, [sp, #184]\n"
        "ldrd r9, r2, [sp, #0]\n"
        "adds r9, r9, r8\n"
        "adc r2, r2, r5\n"
        "lsr r11, r4, #14\n"
        "eor r11, r11, r7, lsl #18\n"
        "eor r11, r11, r4, lsr #18\n"
        "eor r11, r11, r7, lsl #14\n"
        "eor r11, r11, r7, lsr #9\n"
        "eor r11, r11, r4, lsl #23\n"
        "lsr r3, r7, #14\n"
        "eor r3, r3, r4, lsl #18\n"
        "eor r3, r3, r7, lsr #18\n"
        "eor r3, r3, r4, lsl #14\n"
        "eor r3, r3, r4, lsr #9\n"
        "eor r3, r3, r7, lsl #23\n"
        "adds r9, r9, r11\n"
        "adc r2, r2, r3\n"
        "ldrd r6, r8, [sp, #48]\n"
        "ldrd r5, r11, [sp, #56]\n"
        "eor r6, r6, r5\n"
        "and r6, r6, r4\n"
        "eor r6, r6, r5\n"
        "eor r8, r8, r11\n"
        "and r8, r8, r7\n"
        "eor r8, r8, r11\n"
        "adds r9, r9, r6\n"
        "adc r2, r2, r8\n"
        "ldrd r3, r6, [r12], #8\n"
        "adds r9, r9, r3\n"
        "adc r2, r2, r6\n"
        "ldrd r3, r6, [sp, #32]\n"
        "adds r3, r3, r9\n"
        "adc r6, r6, r2\n"
        "strd r3, r6, [sp, #32]\n"
        "lsr r8, r10, #28\n"
        "eor r8, r8, lr, lsl #4\n"
        "eor r8, r8, lr, lsr #2\n"
        "eor r8, r8, r10, lsl #30\n"
        "eor r8, r8, lr, lsr #7\n"
        "eor r8, r8, r10, lsl #25\n"
        "lsr r5, lr, #28\n"
        "eor r5, r5, r10, lsl #4\n"
        "eor r5, r5, r10, lsr #2\n"
        "eor r5, r5, lr, lsl #30\n"
        "eor r5, r5, r10, lsr #7\n"
        "eor r5, r5, lr, lsl #25\n"
        "adds r9, r9, r8\n"
        "adc r2, r2, r5\n"
        "ldrd r11, r4, [sp, #16]\n"
        "ldrd r7, r8, [sp, #24]\n"
        "orr r5, r10, r11\n"
        "and r7, r7, r5\n"
        "and r11, r10, r11\n"
        "orr r7, r7, r11\n"
        "orr r5, lr, r4\n"
        "and r8, r8, r5\n"
        "and r4, lr, r4\n"
        "orr r8, r8, r4\n"
        "adds r9, r9, r7\n"
        "adc r2, r2, r8\n"
        "strd r9, r2, [sp, #0]\n"
        "cmp r12, r0\n"
        "bne 2b\n"
        "ldr r0, [sp, #192]\n"
        "ldrd r2, r3, [r0, #0]\n"
        "ldrd r4, r5, [sp, #0]\n"
        "adds r2, r2, r4\n"
        "adc r3, r3, r5\n"
        "strd r2, r3, [r0, #0]\n"
        "ldrd r2, r3, [r0, #8]\n"
        "ldrd r4, r5, [sp, #8]\n"
        "adds r2, r2, r4\n"
        "adc r3, r3, r5\n"
        "strd r2, r3, [r0, #8]\n"
        "ldrd r2, r3, [r0, #16]\n"
        "ldrd r4, r5, [sp, #16]\n"
        "adds r2, r2, r4\n"
        "adc r3, r3, r5\n"
        "strd r2, r3, [r0, #16]\n"
        "ldrd r2, r3, [r0, #24]\n"
        "ldrd r4, r5, [sp, #24]\n"
        "adds r2, r2, r4\n"
        "adc r3, r3, r5\n"
        "strd r2, r3, [r0, #24]\n"
        "ldrd r2, r3, [r0, #32]\n"
        "ldrd r4, r5, [sp, #32]\n"
        "adds r2, r2, r4\n"
        "adc r3, r3, r5\n"
        "strd r2, r3, [r0, #32]\n"
        "ldrd r2, r3, [r0, #40]\n"
        "ldrd r4, r5, [sp, #40]\n"
        "adds r2, r2, r4\n"
        "adc r3, r3, r5\n"
        "strd r2, r3, [r0, #40]\n"
        "ldrd r2, r3, [r0, #48]\n"
        "ldrd r4, r5, [sp, #48]\n"
        "adds r2, r2, r4\n"
        "adc r3, r3, r5\n"
        "strd r2, r3, [r0, #48]\n"
        "ldrd r2, r3, [r0, #56]\n"
        "ldrd r4, r5, [sp, #56]\n"
        "adds r2, r2, r4\n"
        "adc r3, r3, r5\n"
        "strd r2, r3, [r0, #56]\n"
        "movs r2, #0\n"
        "movs r3, #0\n"
        "mov r12, sp\n"
        "add lr, sp, #192\n"
        "3:\n"
        "strd r2, r3, [r12], #8\n"
        "strd r2, r3, [r12], #8\n"
        "cmp r12, lr\n"
        "bne 3b\n"
        "add sp, sp, #200\n"
        "pop {r4-r11, pc}\n"
    );
}
#endif /* SHA512_THUMB2 */

#if !SHA512_THUMB2
static SHA512_NOINLINE void sha512_sched_lo(uint64_t w[SHA512_WORDS_PER_BLOCK])
{
    (void)SHA512_SCHED_C(0U);
    (void)SHA512_SCHED_C(1U);
    (void)SHA512_SCHED_C(2U);
    (void)SHA512_SCHED_C(3U);
    (void)SHA512_SCHED_C(4U);
    (void)SHA512_SCHED_C(5U);
    (void)SHA512_SCHED_C(6U);
    (void)SHA512_SCHED_C(7U);
}

static SHA512_NOINLINE void sha512_sched_hi(uint64_t w[SHA512_WORDS_PER_BLOCK])
{
    (void)SHA512_SCHED_C(8U);
    (void)SHA512_SCHED_C(9U);
    (void)SHA512_SCHED_C(10U);
    (void)SHA512_SCHED_C(11U);
    (void)SHA512_SCHED_C(12U);
    (void)SHA512_SCHED_C(13U);
    (void)SHA512_SCHED_C(14U);
    (void)SHA512_SCHED_C(15U);
}
#endif

/* Accepts 1024-bit blocks; called by noxtls_sha512_update() and noxtls_sha512_round(). */
static noxtls_return_t noxtls_sha512_compress_blocks(noxtls_sha512_ctx_t * ctx, const uint8_t * input, uint32_t blocks)
{
    /* Tables local to this function (Rule 8.9). */
    /* SHA-384 / SHA-512 / SHA-512/224 / SHA-512/256 round constants K[0..79] (FIPS 180-4); count matches SHA512_ROUND_COUNT. */
    static const uint64_t sha512_k[SHA512_ROUND_COUNT] =
    {
        0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL, 
        0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL, 
        0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL, 
        0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL, 
        0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL, 
        0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL, 
        0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL, 
        0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL, 
        0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL, 
        0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL, 
        0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL, 
        0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL, 
        0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL, 
        0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL, 
        0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL, 
        0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL, 
        0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL, 
        0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL, 
        0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL, 
        0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
    };

    uint32_t blk = 0U;
    const uint8_t *cur = input;
#if !SHA512_THUMB2
    uint32_t t = 0U;
    uint64_t w[SHA512_WORDS_PER_BLOCK]; /* 16-word message schedule ring */
#endif

    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if (blocks == 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }

#if SHA512_THUMB2
    for (blk = 0U; blk < blocks; blk += 1U) {
        noxtls_sha512_compress_thumb2(ctx->h, cur, sha512_k);
        cur = &cur[HASH_SHA512_BLOCK_SIZE];
    }
    return NOXTLS_RETURN_SUCCESS;
#else
    for (blk = 0U; blk < blocks; blk += 1U) {
        uint64_t a = ctx->h[0];
        uint64_t b = ctx->h[1];
        uint64_t c = ctx->h[2];
        uint64_t d = ctx->h[3];
        uint64_t e = ctx->h[4];
        uint64_t f = ctx->h[5];
        uint64_t g = ctx->h[6];
        uint64_t h = ctx->h[7];

        /* Copy the message block to the 16-word schedule ring. */
#if defined(__GNUC__) || defined(__clang__)
        if ((((uintptr_t)cur) & 3U) == 0U) {
            const sha512_u32_alias_t *cur32 = (const sha512_u32_alias_t *)(const void *)cur;
            for (t = 0U; t < SHA512_WORDS_PER_BLOCK; t += 1U) {
                uint32_t hi = SHA512_BSWAP32(cur32[t * 2U]);
                uint32_t lo = SHA512_BSWAP32(cur32[(t * 2U) + 1U]);
                w[t] = ((uint64_t)hi << 32U) | (uint64_t)lo;
            }
        } else
#endif
        {
            for (t = 0U; t < SHA512_WORDS_PER_BLOCK; t += 1U) {
                size_t in_off = (size_t)t * (size_t)SHA512_WORD_BYTES;
                w[t] = ((uint64_t)cur[in_off] << 56U)      |
                       ((uint64_t)cur[in_off + 1U] << 48U) |
                       ((uint64_t)cur[in_off + 2U] << 40U) |
                       ((uint64_t)cur[in_off + 3U] << 32U) |
                       ((uint64_t)cur[in_off + 4U] << 24U) |
                       ((uint64_t)cur[in_off + 5U] << 16U) |
                       ((uint64_t)cur[in_off + 6U] << 8U)  |
                       ((uint64_t)cur[in_off + 7U]);
            }
        }

        /* Rounds 0..15: no schedule expansion needed. */
        for (t = 0U; t < SHA512_WORDS_PER_BLOCK; t += 8U) {
            const uint64_t *k = &sha512_k[t];
            const uint64_t *x = &w[t];

            SHA512_STEP(a, b, c, d, e, f, g, h, x[0], k[0]);
            SHA512_STEP(h, a, b, c, d, e, f, g, x[1], k[1]);
            SHA512_STEP(g, h, a, b, c, d, e, f, x[2], k[2]);
            SHA512_STEP(f, g, h, a, b, c, d, e, x[3], k[3]);
            SHA512_STEP(e, f, g, h, a, b, c, d, x[4], k[4]);
            SHA512_STEP(d, e, f, g, h, a, b, c, x[5], k[5]);
            SHA512_STEP(c, d, e, f, g, h, a, b, x[6], k[6]);
            SHA512_STEP(b, c, d, e, f, g, h, a, x[7], k[7]);
        }

        /* Rounds 16..79: 8-word schedule expansion in dedicated noinline helpers keeps
         * working state a..h in registers with minimal spills on 32-bit targets. */
        for (t = SHA512_WORDS_PER_BLOCK; t < SHA512_ROUND_COUNT; t += 16U) {
            const uint64_t *k = &sha512_k[t];

            sha512_sched_lo(w);
            SHA512_STEP(a, b, c, d, e, f, g, h, w[0], k[0]);
            SHA512_STEP(h, a, b, c, d, e, f, g, w[1], k[1]);
            SHA512_STEP(g, h, a, b, c, d, e, f, w[2], k[2]);
            SHA512_STEP(f, g, h, a, b, c, d, e, w[3], k[3]);
            SHA512_STEP(e, f, g, h, a, b, c, d, w[4], k[4]);
            SHA512_STEP(d, e, f, g, h, a, b, c, w[5], k[5]);
            SHA512_STEP(c, d, e, f, g, h, a, b, w[6], k[6]);
            SHA512_STEP(b, c, d, e, f, g, h, a, w[7], k[7]);

            sha512_sched_hi(w);
            SHA512_STEP(a, b, c, d, e, f, g, h, w[8],  k[8]);
            SHA512_STEP(h, a, b, c, d, e, f, g, w[9],  k[9]);
            SHA512_STEP(g, h, a, b, c, d, e, f, w[10], k[10]);
            SHA512_STEP(f, g, h, a, b, c, d, e, w[11], k[11]);
            SHA512_STEP(e, f, g, h, a, b, c, d, w[12], k[12]);
            SHA512_STEP(d, e, f, g, h, a, b, c, w[13], k[13]);
            SHA512_STEP(c, d, e, f, g, h, a, b, w[14], k[14]);
            SHA512_STEP(b, c, d, e, f, g, h, a, w[15], k[15]);
        }

        ctx->h[0] += a;
        ctx->h[1] += b;
        ctx->h[2] += c;
        ctx->h[3] += d;
        ctx->h[4] += e;
        ctx->h[5] += f;
        ctx->h[6] += g;
        ctx->h[7] += h;
        cur = &cur[HASH_SHA512_BLOCK_SIZE];
    }

    /* Wipe the 16-word schedule ring once after processing all blocks in this call. */
    noxtls_secure_zero(w, sizeof(w));
    return NOXTLS_RETURN_SUCCESS;
#endif /* SHA512_THUMB2 */
}

/* Accepts only 1024-bit data input */
/**
 * @brief SHA-512 round
 * 
 * @param ctx SHA-512 context
 * @param input Data to round
 * @return noxtls_return_t NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if ctx is NULL
 */
static noxtls_return_t noxtls_sha512_round(noxtls_sha512_ctx_t * ctx, const uint8_t * input)
{
    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    if (sha512_hook_blocks(ctx, input, 1U) != 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }

#if NOXTLS_PORT_SHA512_ACCEL
    if (input != NULL) {
        noxtls_return_t accelerated = noxtls_sha512_blocks_accel_port(ctx, input, 1U);
        if (accelerated == NOXTLS_RETURN_SUCCESS) { return accelerated; }
#if (NOXTLS_FEATURE_CC13XX_HW_ACCEL || NOXTLS_FEATURE_CC13XX_AES_ACCEL)
        if (accelerated != NOXTLS_RETURN_NOT_SUPPORTED) { return accelerated; }
#endif
    }
#endif

    return noxtls_sha512_compress_blocks(ctx, input, 1U);
}

/**
 * @brief Finish SHA-512 operation
 * 
 * @details this function must be called 
 * 
 *
 * @param[in] ctx is the SHA context object
 * @param[in] hash is a pointer to the buffer where the SHA result will be placed
 *
 * @return NOXTLS_RETURN_SUCCESS on success, noxtls_return_t otherwise
 */
noxtls_return_t noxtls_sha512_finish(noxtls_sha512_ctx_t * ctx, uint8_t * hash)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if ((ctx == NULL) || (hash == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

#if NOXTLS_PORT_SHA2_FINISH_ACCEL
    if (noxtls_sha512_finish_accel_port(ctx, hash) == NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_SUCCESS;
    }
#endif

    uint32_t used = (uint32_t)ctx->data_len;
    uint64_t total_length = 0U;
    uint32_t i = 0U;
    uint32_t block_size = (uint32_t)(HASH_SHA512_BLOCK_SIZE);
    uint8_t length_size = (uint8_t)(HASH_SHA512_LENGTH_LEN); /* 128-bit length field */

    if (used >= block_size) {
        noxtls_secure_zero(hash, (size_t)HASH_SHA512_OUT_LEN);
        noxtls_secure_zero(ctx, sizeof(*ctx));
        return NOXTLS_RETURN_FAILED;
    }
    total_length = ctx->length + (uint64_t)used;

    /* Pad in place: 0x80, zeros, then the bit length in the last 16 bytes. */
    ctx->data[used] = SHA512_PAD_BYTE;
    rc = NOXTLS_RETURN_SUCCESS;
    if ((used + 1U) > (block_size - (uint32_t)length_size)) {
        /* No room for the length: zero tail, compress this block, length goes in a second one. */
        if ((used + 1U) < block_size) {
            (void)memset(&ctx->data[used + 1U], 0, (size_t)(block_size - (used + 1U)));
        }
        rc = noxtls_sha512_round(ctx, ctx->data);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            (void)memset(ctx->data, 0, (size_t)(block_size - (uint32_t)length_size));
        }
    } else if ((used + 1U) < (block_size - (uint32_t)length_size)) {
        (void)memset(&ctx->data[used + 1U], 0, (size_t)((block_size - (uint32_t)length_size) - (used + 1U)));
    } else {
        /* MISRA 15.7: exact fit before length field */
    }
    /* A second padding block is only processed when the first compression
     * succeeded, so its status can never mask an earlier failure. */
    if (rc == NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_add_padding_length(ctx->data, block_size, total_length, length_size);
        if (sha512_debug_lvl > 0U) {
            for (i = 0U; i < block_size; i += 1U) {
                (void)noxtls_debug_printf((const uint8_t *)"%02x ", ctx->data[i]);
            }
            (void)noxtls_debug_printf((const uint8_t *)"\n");
        }
        rc = noxtls_sha512_round(ctx, ctx->data);
    }
    noxtls_secure_zero(ctx->data, (size_t)block_size);
    ctx->data_len = 0U;

    uint8_t digest_len = (uint8_t)(HASH_SHA512_OUT_LEN);
    if ((noxtls_hash_algos_t)ctx->algo == NOXTLS_HASH_SHA_384) {
        digest_len = 48U;
    } else if ((noxtls_hash_algos_t)ctx->algo == NOXTLS_HASH_SHA_512_224) {
        digest_len = (uint8_t)HASH_SHA512_224_OUT_LEN;
    } else if ((noxtls_hash_algos_t)ctx->algo == NOXTLS_HASH_SHA_512_256) {
        digest_len = (uint8_t)HASH_SHA512_256_OUT_LEN;
    } else {
         /* MISRA 15.7: no remaining alternative */
     }
    if (rc != NOXTLS_RETURN_SUCCESS) {
        /* Never release a partial digest: wipe the output and the state. */
        noxtls_secure_zero(hash, (size_t)digest_len);
        noxtls_secure_zero(ctx, sizeof(*ctx));
        return rc;
    }
    if (sha512_debug_lvl > 0U) {
        uint32_t dbg_words = ((uint32_t)digest_len + (uint32_t)SHA512_WORD_BYTES - 1U) / (uint32_t)SHA512_WORD_BYTES;
        for (i = 0U; i < dbg_words; i += 1U) {
            (void)noxtls_debug_printf((const uint8_t *)"ctx[%u] = %08llx\n", i, (unsigned long long)ctx->h[i]);
        }
    }
    {
        uint32_t full_words = (uint32_t)digest_len / (uint32_t)SHA512_WORD_BYTES;
        for (i = 0U; i < full_words; i += 1U) {
            uint64_t w = ctx->h[i];
            uint32_t off = i * (uint32_t)SHA512_WORD_BYTES;
            hash[off + 0U] = (uint8_t)(w >> 56U);
            hash[off + 1U] = (uint8_t)(w >> 48U);
            hash[off + 2U] = (uint8_t)(w >> 40U);
            hash[off + 3U] = (uint8_t)(w >> 32U);
            hash[off + 4U] = (uint8_t)(w >> 24U);
            hash[off + 5U] = (uint8_t)(w >> 16U);
            hash[off + 6U] = (uint8_t)(w >> 8U);
            hash[off + 7U] = (uint8_t)w;
        }
        if (((uint32_t)digest_len & 7U) != 0U) {
            uint64_t w = ctx->h[full_words];
            uint32_t off = full_words * (uint32_t)SHA512_WORD_BYTES;
            hash[off + 0U] = (uint8_t)(w >> 56U);
            hash[off + 1U] = (uint8_t)(w >> 48U);
            hash[off + 2U] = (uint8_t)(w >> 40U);
            hash[off + 3U] = (uint8_t)(w >> 32U);
        }
    }

    return rc;
}


/**
 * @brief Verify SHA-512
 * 
 * @param data Data to verify
 * @param len Length of data to verify
 * @param expected Expected hash
 * @return noxtls_return_t NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_FAILED if verification fails
 */
noxtls_return_t noxtls_sha512_verify(const uint8_t * data, uint32_t len, const uint8_t * expected)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    
    uint8_t hash[HASH_SHA512_OUT_LEN] = {0};
    noxtls_sha512_ctx_t ctx;
    
    noxtls_return_t hrc = noxtls_sha512_init(&ctx, NOXTLS_HASH_SHA_512);
    if (hrc == NOXTLS_RETURN_SUCCESS) {
        hrc = noxtls_sha512_update(&ctx, data, len);
    }
    if (hrc == NOXTLS_RETURN_SUCCESS) {
        hrc = noxtls_sha512_finish(&ctx, hash);
    }
    
    /* Fail closed: a hashing error is never reported as a match. */
    if (hrc == NOXTLS_RETURN_SUCCESS) {
        if (noxtls_ct_equal(hash, expected, sizeof(hash)) != 0) {
            rc = NOXTLS_RETURN_SUCCESS;
        }
    }

    /* The context and digest describe the (possibly secret) input. */
    noxtls_secure_zero(&ctx, sizeof(ctx));
    noxtls_secure_zero(hash, sizeof(hash));
    return rc;
}

/**
 * @brief Copy a SHA-384/512 context (no pointers inside, so a structure copy is a clone)
 */
noxtls_return_t noxtls_sha512_clone(noxtls_sha512_ctx_t * dst, const noxtls_sha512_ctx_t * src)
{
    if ((dst == NULL) || (src == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *dst = *src;
    return NOXTLS_RETURN_SUCCESS;
}

#endif /* NOXTLS_FEATURE_SHA384 || NOXTLS_FEATURE_SHA512 */

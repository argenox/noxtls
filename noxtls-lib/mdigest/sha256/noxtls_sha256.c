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
* File:    noxtls_sha256.c
* Summary: SHA-256 Hash Implementation
* Based on FIPS 180-4
*
*
*****************************************************************************/

/** @addtogroup noxtls_mdigest */

#include <stdint.h>
#include <string.h>

static const uint8_t s_u8txt_noxtls_sha256_82[] = { (uint8_t)'S', (uint8_t)'W', (uint8_t)'-', (uint8_t)'C', 0 };


#include "noxtls_common.h"
#if defined(NOXTLS_FEATURE_STM32_HW_ACCEL) && NOXTLS_FEATURE_STM32_HW_ACCEL
#include "vendor/st/noxtls_hw_accel_autoconfig.h"
#endif
#include "common/noxtls_accel_port.h"
#include "common/noxtls_debug_printf.h"
#include "noxtls_sha.h"
#include "noxtls_sha256_accel_port.h"
#include "noxtls_sha256.h"
#include "noxtls_sha256_backend.h"
#include "noxtls_ct.h"
#if NOXTLS_FEATURE_CRYPTO_HOOKS
#include "common/noxtls_crypto_provider.h"
#endif

#if (NOXTLS_FEATURE_SHA224 || NOXTLS_FEATURE_SHA256)

#ifndef NOXTLS_FEATURE_STM32_HW_SHA256_ONLY
#define NOXTLS_FEATURE_STM32_HW_SHA256_ONLY 0
#endif
#ifndef NOXTLS_FEATURE_SHA256_CORTEXM7
#define NOXTLS_FEATURE_SHA256_CORTEXM7 0
#endif
#ifndef NOXTLS_SHA256_UNROLL_8
#define NOXTLS_SHA256_UNROLL_8 1
#endif
#if NOXTLS_FEATURE_SHA256_CORTEXM7 && (defined(__ARM_ARCH_7EM__) || defined(__ARM_ARCH_8M_MAIN__))
#define NOXTLS_SHA256_CORTEXM7_AVAILABLE 1
#else
#define NOXTLS_SHA256_CORTEXM7_AVAILABLE 0
#endif

#if defined(__SHA__) && defined(__SSE4_1__) && \
    (defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86))
#define NOXTLS_SHA256_HW_SHANI 1
#include <immintrin.h>
#else
#define NOXTLS_SHA256_HW_SHANI 0
#endif

#if !NOXTLS_SHA256_HW_SHANI && \
    (defined(__aarch64__) || defined(__arm64__) || defined(_M_ARM64)) && \
    defined(__ARM_FEATURE_CRYPTO)
#define NOXTLS_SHA256_HW_ARMV8 1
#include <arm_neon.h>
#else
#define NOXTLS_SHA256_HW_ARMV8 0
#endif

/* Module Debug Level */
static uint8_t sha256_debug_lvl = 0U;

/* SHA-256 Operations */
#define SHA_CH(X, Y, Z)     ((Z) ^ ((X) & ((Y) ^ (Z))))
#define SHA_MAJ(X,Y, Z)     (((X) & (Y)) | ((Z) & ((X) | (Y))))
#define SHA_ROTR(X, N)      (((X) >> (N)) | ((X) << (32U - (N))))
#define SHA_SUM_FROM_0(X)   (SHA_ROTR((X), 2U)  ^ SHA_ROTR((X), 13U) ^ SHA_ROTR((X), 22U))
#define SHA_SUM_FROM_1(X)   (SHA_ROTR((X), 6U)  ^ SHA_ROTR((X), 11U) ^ SHA_ROTR((X), 25U))
#define SHA_SIGMA_FROM_0(X) (SHA_ROTR((X), 7U)  ^ SHA_ROTR((X), 18U) ^ ((X) >> 3U))
#define SHA_SIGMA_FROM_1(X) (SHA_ROTR((X), 17U) ^ SHA_ROTR((X), 19U) ^ ((X) >> 10U))

static noxtls_return_t noxtls_sha256_round(noxtls_sha_ctx_t * ctx, const uint8_t * input);
static noxtls_return_t noxtls_sha256_round_software(noxtls_sha_ctx_t * ctx, const uint8_t * input);
static noxtls_return_t noxtls_sha256_blocks_software(noxtls_sha_ctx_t * ctx, const uint8_t * input, uint32_t block_count);

#if NOXTLS_SHA256_CORTEXM7_AVAILABLE
static uint8_t s_sha256_cortexm7_enabled = 1U;
#endif

#if NOXTLS_SHA256_CORTEXM7_AVAILABLE
static const uint8_t s_u8txt_sha256_sw_m7[] = { (uint8_t)'S', (uint8_t)'W', (uint8_t)'-', (uint8_t)'M', (uint8_t)'7', 0 };
#endif

const uint8_t *noxtls_sha256_backend_name(void)
{
#if NOXTLS_SHA256_CORTEXM7_AVAILABLE
    if (s_sha256_cortexm7_enabled != 0U) {
        return s_u8txt_sha256_sw_m7;
    }
#endif
    return s_u8txt_noxtls_sha256_82;
}

uint8_t noxtls_sha256_backend_is_cortexm7(void)
{
#if NOXTLS_SHA256_CORTEXM7_AVAILABLE
    return s_sha256_cortexm7_enabled;
#else
    return 0U;
#endif
}

void noxtls_sha256_backend_set_cortexm7_enabled(uint8_t enabled)
{
#if NOXTLS_SHA256_CORTEXM7_AVAILABLE
    s_sha256_cortexm7_enabled = (enabled != 0U) ? 1U : 0U;
#else
    (void)enabled;
#endif
}

/**
 * @brief Set the debug level
 * 
 * @param lvl The debug level
 * @return void
 */
void noxtls_sha256_set_debug(uint8_t lvl)
{
    sha256_debug_lvl = lvl;
}

/**
 * @brief Initialize SHA-256
 * 
 * @param ctx SHA-256 context
 * @param algo Algorithm to use
 * @return noxtls_return_t NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if ctx is NULL
 */
noxtls_return_t noxtls_sha256_init(noxtls_sha_ctx_t * ctx, noxtls_hash_algos_t algo)
{
    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    
    ctx->algo = algo;
    
    if (ctx->algo == NOXTLS_HASH_SHA_256) {
        ctx->u.md32.h[0] = 0x6a09e667U;
        ctx->u.md32.h[1] = 0xbb67ae85U;
        ctx->u.md32.h[2] = 0x3c6ef372U;
        ctx->u.md32.h[3] = 0xa54ff53aU;
        ctx->u.md32.h[4] = 0x510e527fU;
        ctx->u.md32.h[5] = 0x9b05688cU;
        ctx->u.md32.h[6] = 0x1f83d9abU;
        ctx->u.md32.h[7] = 0x5be0cd19U;
    } else if (ctx->algo == NOXTLS_HASH_SHA_224)
    {
        ctx->u.md32.h[0] = 0xc1059ed8U;
        ctx->u.md32.h[1] = 0x367cd507U;
        ctx->u.md32.h[2] = 0x3070dd17U;
        ctx->u.md32.h[3] = 0xf70e5939U;
        ctx->u.md32.h[4] = 0xffc00b31U;
        ctx->u.md32.h[5] = 0x68581511U;
        ctx->u.md32.h[6] = 0x64f98fa7U;
        ctx->u.md32.h[7] = 0xbefa4fa4U;
    } else
    {
        /* MISRA 15.7: final else path */
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }

    ctx->u.md32.data_len = 0U;
    ctx->u.md32.length = 0U;
#if defined(NOXTLS_FEATURE_HASH_ACCEL_STM32) && NOXTLS_FEATURE_HASH_ACCEL_STM32
    noxtls_sha256_stm32_release_accel_port(ctx);
#endif
    
    return NOXTLS_RETURN_SUCCESS;
}

/* Runs on every block of 512 bits */
/* Runtime SHA-256 block hook. Works on a copy of the state, so a hook that fails
 * part way leaves the context as it was and the blocks are done here instead. */
static uint32_t sha256_hook_blocks(noxtls_sha_ctx_t *ctx, const uint8_t *blocks, uint32_t block_count)
{
    uint32_t done = 0U;
#if NOXTLS_FEATURE_CRYPTO_HOOKS
    const noxtls_crypto_hooks_t *hooks = noxtls_crypto_get_hooks();

    if (hooks->sha256_blocks != NULL) {
        uint32_t work[8];
        uint32_t i = 0U;

        for (i = 0U; i < 8U; i += 1U) {
            work[i] = ctx->u.md32.h[i];
        }
        if (hooks->sha256_blocks(hooks->ctx, work, blocks, block_count) == NOXTLS_RETURN_SUCCESS) {
            for (i = 0U; i < 8U; i += 1U) {
                ctx->u.md32.h[i] = work[i];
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
 * @brief Update SHA-256
 * 
 * @param ctx SHA-256 context
 * @param data Data to update
 * @param len Length of data to update
 * @return noxtls_return_t NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if ctx is NULL
 */
noxtls_return_t noxtls_sha256_update(noxtls_sha_ctx_t * ctx, const uint8_t * data, uint32_t len)
{
    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if ((data == NULL) || (len == 0U)) {
        return NOXTLS_RETURN_SUCCESS;
    }

#if defined(NOXTLS_FEATURE_HASH_ACCEL_STM32) && NOXTLS_FEATURE_HASH_ACCEL_STM32
    {
        noxtls_return_t stm32_rc = noxtls_sha256_stm32_update_accel_port(ctx, data, len);
        if (stm32_rc == NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_SUCCESS;
        }
        if (stm32_rc != NOXTLS_RETURN_NOT_SUPPORTED) {
            return stm32_rc;
        }
    }
#endif

    uint32_t offset = 0U;
    uint32_t in_left = len;

    /* Fill existing buffer if present */
#if NOXTLS_PORT_SHA2_FINISH_ACCEL
    if (ctx->u.md32.data_len == SHA256_BLOCK_SIZE_BYTES) {
        noxtls_return_t rc = noxtls_sha256_round(ctx, ctx->u.md32.data);
        if (rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        ctx->u.md32.length += SHA256_BLOCK_SIZE_BYTES;
        ctx->u.md32.data_len = 0U;
    }
#endif
    if (ctx->u.md32.data_len > 0U) {
        uint32_t to_copy = SHA256_BLOCK_SIZE_BYTES;
        to_copy -= (uint32_t)ctx->u.md32.data_len;
        if (to_copy > in_left) {
            to_copy = in_left;
        }
        noxtls_copy_u8(&ctx->u.md32.data[ctx->u.md32.data_len], sizeof(ctx->u.md32.data) - (size_t)(ctx->u.md32.data_len), data, (size_t)to_copy);
        ctx->u.md32.data_len = (uint8_t)(ctx->u.md32.data_len + to_copy);
        offset += to_copy;
        in_left -= to_copy;
        if (ctx->u.md32.data_len == SHA256_BLOCK_SIZE_BYTES) {
#if NOXTLS_PORT_SHA2_FINISH_ACCEL
            if ((ctx->u.md32.length == 0U) && (in_left == 0U)) {
                return NOXTLS_RETURN_SUCCESS;
            }
#endif
            noxtls_return_t rc = noxtls_sha256_round(ctx, ctx->u.md32.data);
            if (rc != NOXTLS_RETURN_SUCCESS) {
                return rc;
            }
            ctx->u.md32.length += SHA256_BLOCK_SIZE_BYTES;
            ctx->u.md32.data_len = 0U;
        }
    }

#if NOXTLS_PORT_SHA2_FINISH_ACCEL
    /* Keep an initial single-block message buffered so finish() can run one HW-padded job. */
    if ((ctx->u.md32.length == 0U) && (ctx->u.md32.data_len == 0U) && (in_left == SHA256_BLOCK_SIZE_BYTES)) {
        noxtls_copy_u8(ctx->u.md32.data, sizeof(ctx->u.md32.data), &data[offset], (size_t)SHA256_BLOCK_SIZE_BYTES);
        ctx->u.md32.data_len = (uint8_t)SHA256_BLOCK_SIZE_BYTES;
        return NOXTLS_RETURN_SUCCESS;
    }
#endif

    if (in_left >= SHA256_BLOCK_SIZE_BYTES) {
        const uint32_t blocks = in_left / SHA256_BLOCK_SIZE_BYTES;

        if (sha256_hook_blocks(ctx, &data[offset], blocks) != 0U) {
            const uint32_t hooked = blocks * SHA256_BLOCK_SIZE_BYTES;

            ctx->u.md32.length += hooked;
            offset += hooked;
            in_left -= hooked;
        }
    }

    /* Process full blocks directly from data */
    if (in_left >= SHA256_BLOCK_SIZE_BYTES) {
        uint32_t full_blocks = (uint32_t)(in_left / SHA256_BLOCK_SIZE_BYTES);
        uint32_t full_bytes = (uint32_t)(full_blocks * SHA256_BLOCK_SIZE_BYTES);
        noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

#if (defined(NOXTLS_FEATURE_HASH_ACCEL_STM32) && (NOXTLS_FEATURE_HASH_ACCEL_STM32)) || NOXTLS_PORT_SHA256_ACCEL || NOXTLS_FEATURE_NOXV_HW_ACCEL
        rc = noxtls_sha256_blocks_accel_port(ctx, &data[offset], full_blocks);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            ctx->u.md32.length += full_bytes;
            offset += full_bytes;
            in_left -= full_bytes;
        } else
#if (NOXTLS_FEATURE_CC13XX_HW_ACCEL || NOXTLS_FEATURE_CC13XX_AES_ACCEL)
        if (rc != NOXTLS_RETURN_NOT_SUPPORTED) { return rc; } else
#endif
#endif
        {
#if NOXTLS_FEATURE_STM32_HW_SHA256_ONLY
            return rc;
#else
            rc = noxtls_sha256_blocks_software(ctx, &data[offset], full_blocks);
            if (rc != NOXTLS_RETURN_SUCCESS) {
                return rc;
            }
            ctx->u.md32.length += full_bytes;
            offset += full_bytes;
            in_left -= full_bytes;
#endif
        }
    }

    /* Store remainder */
    if (in_left > 0U) {
        noxtls_copy_u8(ctx->u.md32.data, sizeof(ctx->u.md32.data), &data[offset], (size_t)in_left);
        ctx->u.md32.data_len = (uint8_t)in_left;
    }

    return NOXTLS_RETURN_SUCCESS;
}

/* Accepts only 512-bit input data */
/** 
 * @brief SHA-256 round
 * 
 * @param ctx SHA-256 context
 * @param data Data to round
 * @return noxtls_return_t NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if ctx is NULL
 */
static noxtls_return_t noxtls_sha256_round(noxtls_sha_ctx_t * ctx, const uint8_t * input)
{
    if ((ctx == NULL) || (input == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    if (sha256_hook_blocks(ctx, input, 1U) != 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }

#if ((defined(NOXTLS_FEATURE_HASH_ACCEL_STM32) && (NOXTLS_FEATURE_HASH_ACCEL_STM32)) || NOXTLS_PORT_SHA256_ACCEL || NOXTLS_FEATURE_NOXV_HW_ACCEL) && !NOXTLS_FEATURE_CC31X_DMA_ACCEL
    {
        noxtls_return_t rc = noxtls_sha256_blocks_accel_port(ctx, input, 1U);
#if (NOXTLS_FEATURE_CC13XX_HW_ACCEL || NOXTLS_FEATURE_CC13XX_AES_ACCEL)
        if (rc != NOXTLS_RETURN_SUCCESS && rc != NOXTLS_RETURN_NOT_SUPPORTED) { return rc; }
#endif
        if (rc != NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_sha256_round_accel_port(ctx, input);
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
#if (NOXTLS_FEATURE_CC13XX_HW_ACCEL || NOXTLS_FEATURE_CC13XX_AES_ACCEL)
        if (rc != NOXTLS_RETURN_NOT_SUPPORTED) { return rc; }
#endif
#if NOXTLS_FEATURE_STM32_HW_SHA256_ONLY
        return rc;
#endif
    }
#elif NOXTLS_FEATURE_STM32_HW_SHA256_ONLY
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
#if !NOXTLS_FEATURE_STM32_HW_SHA256_ONLY
    return noxtls_sha256_round_software(ctx, input);
#endif
}

/*
 * NOXTLS_SHA256_ASM = 1 uses a Thumb-2 compression function (generated by
 * scripts/gen_sha256_thumb2.py) where the compiler is GCC or Clang and the target has Thumb-2
 * (Armv7-M, Armv8-M Mainline). The eight working variables stay in registers for all 64
 * rounds. Other targets, and 0, use the C compression function. Default: 1.
 */
#ifndef NOXTLS_SHA256_ASM
#define NOXTLS_SHA256_ASM 1
#endif
#if NOXTLS_SHA256_ASM && (defined(__GNUC__) || defined(__clang__)) && defined(__arm__) && defined(__thumb2__) && \
    !defined(__ARM_ARCH_6M__) && \
    defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
#define SHA256_THUMB2 1
#else
#define SHA256_THUMB2 0
#endif

#if SHA256_THUMB2
void noxtls_sha256_compress_thumb2(uint32_t state[SHA256_STATE_WORDS], const uint8_t *block, const uint32_t *k);

/**
 * @brief SHA-256 compression of one 64-byte block in Thumb-2 assembly
 * (MISRA C:2012 Dir 4.3 encapsulated function; generated by scripts/gen_sha256_thumb2.py).
 *
 * Uses a 16-word (64-byte) circular message schedule ring buffer W[0..15] on the stack
 * (72-byte total frame) with load-use-free scheduling across rounds 0..63. The block may be
 * unaligned (word loads; Armv7-M and Armv8-M Mainline allow them). The 64-byte message
 * schedule on the stack is cleared before return. No branch or address depends on the block
 * or the state.
 *
 * @param[in,out] state Chaining value h0..h7.
 * @param[in] block 64-byte input block.
 * @param[in] k Round constants K[0..63].
 */
__attribute__((naked, noinline)) void noxtls_sha256_compress_thumb2(uint32_t state[SHA256_STATE_WORDS] __attribute__((unused)),
                                                                    const uint8_t *block __attribute__((unused)),
                                                                    const uint32_t *k __attribute__((unused)))
{
    __asm__(
        "push {r4-r11, lr}\n"
        "sub sp, sp, #72\n"
        "ldmia r0, {r4-r11}\n"
        "mov r12, r2\n"
        "add r2, r2, #256\n"
        "str r2, [sp, #64]\n"
        "ldr r2, [r1], #4\n"
        "ldr lr, [r12], #4\n"
        "eor r3, r9, r10\n"
        "and r3, r3, r8\n"
        "eor r3, r3, r10\n"
        "rev r2, r2\n"
        "add r11, r11, lr\n"
        "str r2, [sp, #0]\n"
        "add r11, r11, r3\n"
        "add r11, r11, r2\n"
        "ror r2, r8, #6\n"
        "eor r2, r2, r8, ror #11\n"
        "eor r2, r2, r8, ror #25\n"
        "add r11, r11, r2\n"
        "add r7, r7, r11\n"
        "ror r2, r4, #2\n"
        "eor r2, r2, r4, ror #13\n"
        "eor r2, r2, r4, ror #22\n"
        "add r11, r11, r2\n"
        "orr r3, r4, r5\n"
        "and r3, r3, r6\n"
        "and lr, r4, r5\n"
        "orr r3, r3, lr\n"
        "add r11, r11, r3\n"
        "ldr r2, [r1], #4\n"
        "ldr lr, [r12], #4\n"
        "eor r3, r8, r9\n"
        "and r3, r3, r7\n"
        "eor r3, r3, r9\n"
        "rev r2, r2\n"
        "add r10, r10, lr\n"
        "str r2, [sp, #4]\n"
        "add r10, r10, r3\n"
        "add r10, r10, r2\n"
        "ror r2, r7, #6\n"
        "eor r2, r2, r7, ror #11\n"
        "eor r2, r2, r7, ror #25\n"
        "add r10, r10, r2\n"
        "add r6, r6, r10\n"
        "ror r2, r11, #2\n"
        "eor r2, r2, r11, ror #13\n"
        "eor r2, r2, r11, ror #22\n"
        "add r10, r10, r2\n"
        "orr r3, r11, r4\n"
        "and r3, r3, r5\n"
        "and lr, r11, r4\n"
        "orr r3, r3, lr\n"
        "add r10, r10, r3\n"
        "ldr r2, [r1], #4\n"
        "ldr lr, [r12], #4\n"
        "eor r3, r7, r8\n"
        "and r3, r3, r6\n"
        "eor r3, r3, r8\n"
        "rev r2, r2\n"
        "add r9, r9, lr\n"
        "str r2, [sp, #8]\n"
        "add r9, r9, r3\n"
        "add r9, r9, r2\n"
        "ror r2, r6, #6\n"
        "eor r2, r2, r6, ror #11\n"
        "eor r2, r2, r6, ror #25\n"
        "add r9, r9, r2\n"
        "add r5, r5, r9\n"
        "ror r2, r10, #2\n"
        "eor r2, r2, r10, ror #13\n"
        "eor r2, r2, r10, ror #22\n"
        "add r9, r9, r2\n"
        "orr r3, r10, r11\n"
        "and r3, r3, r4\n"
        "and lr, r10, r11\n"
        "orr r3, r3, lr\n"
        "add r9, r9, r3\n"
        "ldr r2, [r1], #4\n"
        "ldr lr, [r12], #4\n"
        "eor r3, r6, r7\n"
        "and r3, r3, r5\n"
        "eor r3, r3, r7\n"
        "rev r2, r2\n"
        "add r8, r8, lr\n"
        "str r2, [sp, #12]\n"
        "add r8, r8, r3\n"
        "add r8, r8, r2\n"
        "ror r2, r5, #6\n"
        "eor r2, r2, r5, ror #11\n"
        "eor r2, r2, r5, ror #25\n"
        "add r8, r8, r2\n"
        "add r4, r4, r8\n"
        "ror r2, r9, #2\n"
        "eor r2, r2, r9, ror #13\n"
        "eor r2, r2, r9, ror #22\n"
        "add r8, r8, r2\n"
        "orr r3, r9, r10\n"
        "and r3, r3, r11\n"
        "and lr, r9, r10\n"
        "orr r3, r3, lr\n"
        "add r8, r8, r3\n"
        "ldr r2, [r1], #4\n"
        "ldr lr, [r12], #4\n"
        "eor r3, r5, r6\n"
        "and r3, r3, r4\n"
        "eor r3, r3, r6\n"
        "rev r2, r2\n"
        "add r7, r7, lr\n"
        "str r2, [sp, #16]\n"
        "add r7, r7, r3\n"
        "add r7, r7, r2\n"
        "ror r2, r4, #6\n"
        "eor r2, r2, r4, ror #11\n"
        "eor r2, r2, r4, ror #25\n"
        "add r7, r7, r2\n"
        "add r11, r11, r7\n"
        "ror r2, r8, #2\n"
        "eor r2, r2, r8, ror #13\n"
        "eor r2, r2, r8, ror #22\n"
        "add r7, r7, r2\n"
        "orr r3, r8, r9\n"
        "and r3, r3, r10\n"
        "and lr, r8, r9\n"
        "orr r3, r3, lr\n"
        "add r7, r7, r3\n"
        "ldr r2, [r1], #4\n"
        "ldr lr, [r12], #4\n"
        "eor r3, r4, r5\n"
        "and r3, r3, r11\n"
        "eor r3, r3, r5\n"
        "rev r2, r2\n"
        "add r6, r6, lr\n"
        "str r2, [sp, #20]\n"
        "add r6, r6, r3\n"
        "add r6, r6, r2\n"
        "ror r2, r11, #6\n"
        "eor r2, r2, r11, ror #11\n"
        "eor r2, r2, r11, ror #25\n"
        "add r6, r6, r2\n"
        "add r10, r10, r6\n"
        "ror r2, r7, #2\n"
        "eor r2, r2, r7, ror #13\n"
        "eor r2, r2, r7, ror #22\n"
        "add r6, r6, r2\n"
        "orr r3, r7, r8\n"
        "and r3, r3, r9\n"
        "and lr, r7, r8\n"
        "orr r3, r3, lr\n"
        "add r6, r6, r3\n"
        "ldr r2, [r1], #4\n"
        "ldr lr, [r12], #4\n"
        "eor r3, r11, r4\n"
        "and r3, r3, r10\n"
        "eor r3, r3, r4\n"
        "rev r2, r2\n"
        "add r5, r5, lr\n"
        "str r2, [sp, #24]\n"
        "add r5, r5, r3\n"
        "add r5, r5, r2\n"
        "ror r2, r10, #6\n"
        "eor r2, r2, r10, ror #11\n"
        "eor r2, r2, r10, ror #25\n"
        "add r5, r5, r2\n"
        "add r9, r9, r5\n"
        "ror r2, r6, #2\n"
        "eor r2, r2, r6, ror #13\n"
        "eor r2, r2, r6, ror #22\n"
        "add r5, r5, r2\n"
        "orr r3, r6, r7\n"
        "and r3, r3, r8\n"
        "and lr, r6, r7\n"
        "orr r3, r3, lr\n"
        "add r5, r5, r3\n"
        "ldr r2, [r1], #4\n"
        "ldr lr, [r12], #4\n"
        "eor r3, r10, r11\n"
        "and r3, r3, r9\n"
        "eor r3, r3, r11\n"
        "rev r2, r2\n"
        "add r4, r4, lr\n"
        "str r2, [sp, #28]\n"
        "add r4, r4, r3\n"
        "add r4, r4, r2\n"
        "ror r2, r9, #6\n"
        "eor r2, r2, r9, ror #11\n"
        "eor r2, r2, r9, ror #25\n"
        "add r4, r4, r2\n"
        "add r8, r8, r4\n"
        "ror r2, r5, #2\n"
        "eor r2, r2, r5, ror #13\n"
        "eor r2, r2, r5, ror #22\n"
        "add r4, r4, r2\n"
        "orr r3, r5, r6\n"
        "and r3, r3, r7\n"
        "and lr, r5, r6\n"
        "orr r3, r3, lr\n"
        "add r4, r4, r3\n"
        "ldr r2, [r1], #4\n"
        "ldr lr, [r12], #4\n"
        "eor r3, r9, r10\n"
        "and r3, r3, r8\n"
        "eor r3, r3, r10\n"
        "rev r2, r2\n"
        "add r11, r11, lr\n"
        "str r2, [sp, #32]\n"
        "add r11, r11, r3\n"
        "add r11, r11, r2\n"
        "ror r2, r8, #6\n"
        "eor r2, r2, r8, ror #11\n"
        "eor r2, r2, r8, ror #25\n"
        "add r11, r11, r2\n"
        "add r7, r7, r11\n"
        "ror r2, r4, #2\n"
        "eor r2, r2, r4, ror #13\n"
        "eor r2, r2, r4, ror #22\n"
        "add r11, r11, r2\n"
        "orr r3, r4, r5\n"
        "and r3, r3, r6\n"
        "and lr, r4, r5\n"
        "orr r3, r3, lr\n"
        "add r11, r11, r3\n"
        "ldr r2, [r1], #4\n"
        "ldr lr, [r12], #4\n"
        "eor r3, r8, r9\n"
        "and r3, r3, r7\n"
        "eor r3, r3, r9\n"
        "rev r2, r2\n"
        "add r10, r10, lr\n"
        "str r2, [sp, #36]\n"
        "add r10, r10, r3\n"
        "add r10, r10, r2\n"
        "ror r2, r7, #6\n"
        "eor r2, r2, r7, ror #11\n"
        "eor r2, r2, r7, ror #25\n"
        "add r10, r10, r2\n"
        "add r6, r6, r10\n"
        "ror r2, r11, #2\n"
        "eor r2, r2, r11, ror #13\n"
        "eor r2, r2, r11, ror #22\n"
        "add r10, r10, r2\n"
        "orr r3, r11, r4\n"
        "and r3, r3, r5\n"
        "and lr, r11, r4\n"
        "orr r3, r3, lr\n"
        "add r10, r10, r3\n"
        "ldr r2, [r1], #4\n"
        "ldr lr, [r12], #4\n"
        "eor r3, r7, r8\n"
        "and r3, r3, r6\n"
        "eor r3, r3, r8\n"
        "rev r2, r2\n"
        "add r9, r9, lr\n"
        "str r2, [sp, #40]\n"
        "add r9, r9, r3\n"
        "add r9, r9, r2\n"
        "ror r2, r6, #6\n"
        "eor r2, r2, r6, ror #11\n"
        "eor r2, r2, r6, ror #25\n"
        "add r9, r9, r2\n"
        "add r5, r5, r9\n"
        "ror r2, r10, #2\n"
        "eor r2, r2, r10, ror #13\n"
        "eor r2, r2, r10, ror #22\n"
        "add r9, r9, r2\n"
        "orr r3, r10, r11\n"
        "and r3, r3, r4\n"
        "and lr, r10, r11\n"
        "orr r3, r3, lr\n"
        "add r9, r9, r3\n"
        "ldr r2, [r1], #4\n"
        "ldr lr, [r12], #4\n"
        "eor r3, r6, r7\n"
        "and r3, r3, r5\n"
        "eor r3, r3, r7\n"
        "rev r2, r2\n"
        "add r8, r8, lr\n"
        "str r2, [sp, #44]\n"
        "add r8, r8, r3\n"
        "add r8, r8, r2\n"
        "ror r2, r5, #6\n"
        "eor r2, r2, r5, ror #11\n"
        "eor r2, r2, r5, ror #25\n"
        "add r8, r8, r2\n"
        "add r4, r4, r8\n"
        "ror r2, r9, #2\n"
        "eor r2, r2, r9, ror #13\n"
        "eor r2, r2, r9, ror #22\n"
        "add r8, r8, r2\n"
        "orr r3, r9, r10\n"
        "and r3, r3, r11\n"
        "and lr, r9, r10\n"
        "orr r3, r3, lr\n"
        "add r8, r8, r3\n"
        "ldr r2, [r1], #4\n"
        "ldr lr, [r12], #4\n"
        "eor r3, r5, r6\n"
        "and r3, r3, r4\n"
        "eor r3, r3, r6\n"
        "rev r2, r2\n"
        "add r7, r7, lr\n"
        "str r2, [sp, #48]\n"
        "add r7, r7, r3\n"
        "add r7, r7, r2\n"
        "ror r2, r4, #6\n"
        "eor r2, r2, r4, ror #11\n"
        "eor r2, r2, r4, ror #25\n"
        "add r7, r7, r2\n"
        "add r11, r11, r7\n"
        "ror r2, r8, #2\n"
        "eor r2, r2, r8, ror #13\n"
        "eor r2, r2, r8, ror #22\n"
        "add r7, r7, r2\n"
        "orr r3, r8, r9\n"
        "and r3, r3, r10\n"
        "and lr, r8, r9\n"
        "orr r3, r3, lr\n"
        "add r7, r7, r3\n"
        "ldr r2, [r1], #4\n"
        "ldr lr, [r12], #4\n"
        "eor r3, r4, r5\n"
        "and r3, r3, r11\n"
        "eor r3, r3, r5\n"
        "rev r2, r2\n"
        "add r6, r6, lr\n"
        "str r2, [sp, #52]\n"
        "add r6, r6, r3\n"
        "add r6, r6, r2\n"
        "ror r2, r11, #6\n"
        "eor r2, r2, r11, ror #11\n"
        "eor r2, r2, r11, ror #25\n"
        "add r6, r6, r2\n"
        "add r10, r10, r6\n"
        "ror r2, r7, #2\n"
        "eor r2, r2, r7, ror #13\n"
        "eor r2, r2, r7, ror #22\n"
        "add r6, r6, r2\n"
        "orr r3, r7, r8\n"
        "and r3, r3, r9\n"
        "and lr, r7, r8\n"
        "orr r3, r3, lr\n"
        "add r6, r6, r3\n"
        "ldr r2, [r1], #4\n"
        "ldr lr, [r12], #4\n"
        "eor r3, r11, r4\n"
        "and r3, r3, r10\n"
        "eor r3, r3, r4\n"
        "rev r2, r2\n"
        "add r5, r5, lr\n"
        "str r2, [sp, #56]\n"
        "add r5, r5, r3\n"
        "add r5, r5, r2\n"
        "ror r2, r10, #6\n"
        "eor r2, r2, r10, ror #11\n"
        "eor r2, r2, r10, ror #25\n"
        "add r5, r5, r2\n"
        "add r9, r9, r5\n"
        "ror r2, r6, #2\n"
        "eor r2, r2, r6, ror #13\n"
        "eor r2, r2, r6, ror #22\n"
        "add r5, r5, r2\n"
        "orr r3, r6, r7\n"
        "and r3, r3, r8\n"
        "and lr, r6, r7\n"
        "orr r3, r3, lr\n"
        "add r5, r5, r3\n"
        "ldr r2, [r1], #4\n"
        "ldr lr, [r12], #4\n"
        "eor r3, r10, r11\n"
        "and r3, r3, r9\n"
        "eor r3, r3, r11\n"
        "rev r2, r2\n"
        "add r4, r4, lr\n"
        "str r2, [sp, #60]\n"
        "add r4, r4, r3\n"
        "add r4, r4, r2\n"
        "ror r2, r9, #6\n"
        "eor r2, r2, r9, ror #11\n"
        "eor r2, r2, r9, ror #25\n"
        "add r4, r4, r2\n"
        "add r8, r8, r4\n"
        "ror r2, r5, #2\n"
        "eor r2, r2, r5, ror #13\n"
        "eor r2, r2, r5, ror #22\n"
        "add r4, r4, r2\n"
        "orr r3, r5, r6\n"
        "and r3, r3, r7\n"
        "and lr, r5, r6\n"
        "orr r3, r3, lr\n"
        "add r4, r4, r3\n"
        "1:\n"
        "ldr r2, [sp, #56]\n"
        "ldr r3, [sp, #4]\n"
        "ldr r1, [sp, #36]\n"
        "ror lr, r2, #17\n"
        "eor lr, lr, r2, ror #19\n"
        "eor lr, lr, r2, lsr #10\n"
        "ldr r2, [sp, #0]\n"
        "add lr, lr, r1\n"
        "ror r1, r3, #7\n"
        "eor r1, r1, r3, ror #18\n"
        "eor r1, r1, r3, lsr #3\n"
        "add lr, lr, r2\n"
        "ldr r3, [r12], #4\n"
        "add r2, lr, r1\n"
        "str r2, [sp, #0]\n"
        "add r11, r11, r3\n"
        "add r11, r11, r2\n"
        "ror r2, r8, #6\n"
        "eor r2, r2, r8, ror #11\n"
        "eor r2, r2, r8, ror #25\n"
        "add r11, r11, r2\n"
        "eor r3, r9, r10\n"
        "and r3, r3, r8\n"
        "eor r3, r3, r10\n"
        "add r11, r11, r3\n"
        "add r7, r7, r11\n"
        "ror r2, r4, #2\n"
        "eor r2, r2, r4, ror #13\n"
        "eor r2, r2, r4, ror #22\n"
        "add r11, r11, r2\n"
        "orr r3, r4, r5\n"
        "and r3, r3, r6\n"
        "and lr, r4, r5\n"
        "orr r3, r3, lr\n"
        "add r11, r11, r3\n"
        "ldr r2, [sp, #60]\n"
        "ldr r3, [sp, #8]\n"
        "ldr r1, [sp, #40]\n"
        "ror lr, r2, #17\n"
        "eor lr, lr, r2, ror #19\n"
        "eor lr, lr, r2, lsr #10\n"
        "ldr r2, [sp, #4]\n"
        "add lr, lr, r1\n"
        "ror r1, r3, #7\n"
        "eor r1, r1, r3, ror #18\n"
        "eor r1, r1, r3, lsr #3\n"
        "add lr, lr, r2\n"
        "ldr r3, [r12], #4\n"
        "add r2, lr, r1\n"
        "str r2, [sp, #4]\n"
        "add r10, r10, r3\n"
        "add r10, r10, r2\n"
        "ror r2, r7, #6\n"
        "eor r2, r2, r7, ror #11\n"
        "eor r2, r2, r7, ror #25\n"
        "add r10, r10, r2\n"
        "eor r3, r8, r9\n"
        "and r3, r3, r7\n"
        "eor r3, r3, r9\n"
        "add r10, r10, r3\n"
        "add r6, r6, r10\n"
        "ror r2, r11, #2\n"
        "eor r2, r2, r11, ror #13\n"
        "eor r2, r2, r11, ror #22\n"
        "add r10, r10, r2\n"
        "orr r3, r11, r4\n"
        "and r3, r3, r5\n"
        "and lr, r11, r4\n"
        "orr r3, r3, lr\n"
        "add r10, r10, r3\n"
        "ldr r2, [sp, #0]\n"
        "ldr r3, [sp, #12]\n"
        "ldr r1, [sp, #44]\n"
        "ror lr, r2, #17\n"
        "eor lr, lr, r2, ror #19\n"
        "eor lr, lr, r2, lsr #10\n"
        "ldr r2, [sp, #8]\n"
        "add lr, lr, r1\n"
        "ror r1, r3, #7\n"
        "eor r1, r1, r3, ror #18\n"
        "eor r1, r1, r3, lsr #3\n"
        "add lr, lr, r2\n"
        "ldr r3, [r12], #4\n"
        "add r2, lr, r1\n"
        "str r2, [sp, #8]\n"
        "add r9, r9, r3\n"
        "add r9, r9, r2\n"
        "ror r2, r6, #6\n"
        "eor r2, r2, r6, ror #11\n"
        "eor r2, r2, r6, ror #25\n"
        "add r9, r9, r2\n"
        "eor r3, r7, r8\n"
        "and r3, r3, r6\n"
        "eor r3, r3, r8\n"
        "add r9, r9, r3\n"
        "add r5, r5, r9\n"
        "ror r2, r10, #2\n"
        "eor r2, r2, r10, ror #13\n"
        "eor r2, r2, r10, ror #22\n"
        "add r9, r9, r2\n"
        "orr r3, r10, r11\n"
        "and r3, r3, r4\n"
        "and lr, r10, r11\n"
        "orr r3, r3, lr\n"
        "add r9, r9, r3\n"
        "ldr r2, [sp, #4]\n"
        "ldr r3, [sp, #16]\n"
        "ldr r1, [sp, #48]\n"
        "ror lr, r2, #17\n"
        "eor lr, lr, r2, ror #19\n"
        "eor lr, lr, r2, lsr #10\n"
        "ldr r2, [sp, #12]\n"
        "add lr, lr, r1\n"
        "ror r1, r3, #7\n"
        "eor r1, r1, r3, ror #18\n"
        "eor r1, r1, r3, lsr #3\n"
        "add lr, lr, r2\n"
        "ldr r3, [r12], #4\n"
        "add r2, lr, r1\n"
        "str r2, [sp, #12]\n"
        "add r8, r8, r3\n"
        "add r8, r8, r2\n"
        "ror r2, r5, #6\n"
        "eor r2, r2, r5, ror #11\n"
        "eor r2, r2, r5, ror #25\n"
        "add r8, r8, r2\n"
        "eor r3, r6, r7\n"
        "and r3, r3, r5\n"
        "eor r3, r3, r7\n"
        "add r8, r8, r3\n"
        "add r4, r4, r8\n"
        "ror r2, r9, #2\n"
        "eor r2, r2, r9, ror #13\n"
        "eor r2, r2, r9, ror #22\n"
        "add r8, r8, r2\n"
        "orr r3, r9, r10\n"
        "and r3, r3, r11\n"
        "and lr, r9, r10\n"
        "orr r3, r3, lr\n"
        "add r8, r8, r3\n"
        "ldr r2, [sp, #8]\n"
        "ldr r3, [sp, #20]\n"
        "ldr r1, [sp, #52]\n"
        "ror lr, r2, #17\n"
        "eor lr, lr, r2, ror #19\n"
        "eor lr, lr, r2, lsr #10\n"
        "ldr r2, [sp, #16]\n"
        "add lr, lr, r1\n"
        "ror r1, r3, #7\n"
        "eor r1, r1, r3, ror #18\n"
        "eor r1, r1, r3, lsr #3\n"
        "add lr, lr, r2\n"
        "ldr r3, [r12], #4\n"
        "add r2, lr, r1\n"
        "str r2, [sp, #16]\n"
        "add r7, r7, r3\n"
        "add r7, r7, r2\n"
        "ror r2, r4, #6\n"
        "eor r2, r2, r4, ror #11\n"
        "eor r2, r2, r4, ror #25\n"
        "add r7, r7, r2\n"
        "eor r3, r5, r6\n"
        "and r3, r3, r4\n"
        "eor r3, r3, r6\n"
        "add r7, r7, r3\n"
        "add r11, r11, r7\n"
        "ror r2, r8, #2\n"
        "eor r2, r2, r8, ror #13\n"
        "eor r2, r2, r8, ror #22\n"
        "add r7, r7, r2\n"
        "orr r3, r8, r9\n"
        "and r3, r3, r10\n"
        "and lr, r8, r9\n"
        "orr r3, r3, lr\n"
        "add r7, r7, r3\n"
        "ldr r2, [sp, #12]\n"
        "ldr r3, [sp, #24]\n"
        "ldr r1, [sp, #56]\n"
        "ror lr, r2, #17\n"
        "eor lr, lr, r2, ror #19\n"
        "eor lr, lr, r2, lsr #10\n"
        "ldr r2, [sp, #20]\n"
        "add lr, lr, r1\n"
        "ror r1, r3, #7\n"
        "eor r1, r1, r3, ror #18\n"
        "eor r1, r1, r3, lsr #3\n"
        "add lr, lr, r2\n"
        "ldr r3, [r12], #4\n"
        "add r2, lr, r1\n"
        "str r2, [sp, #20]\n"
        "add r6, r6, r3\n"
        "add r6, r6, r2\n"
        "ror r2, r11, #6\n"
        "eor r2, r2, r11, ror #11\n"
        "eor r2, r2, r11, ror #25\n"
        "add r6, r6, r2\n"
        "eor r3, r4, r5\n"
        "and r3, r3, r11\n"
        "eor r3, r3, r5\n"
        "add r6, r6, r3\n"
        "add r10, r10, r6\n"
        "ror r2, r7, #2\n"
        "eor r2, r2, r7, ror #13\n"
        "eor r2, r2, r7, ror #22\n"
        "add r6, r6, r2\n"
        "orr r3, r7, r8\n"
        "and r3, r3, r9\n"
        "and lr, r7, r8\n"
        "orr r3, r3, lr\n"
        "add r6, r6, r3\n"
        "ldr r2, [sp, #16]\n"
        "ldr r3, [sp, #28]\n"
        "ldr r1, [sp, #60]\n"
        "ror lr, r2, #17\n"
        "eor lr, lr, r2, ror #19\n"
        "eor lr, lr, r2, lsr #10\n"
        "ldr r2, [sp, #24]\n"
        "add lr, lr, r1\n"
        "ror r1, r3, #7\n"
        "eor r1, r1, r3, ror #18\n"
        "eor r1, r1, r3, lsr #3\n"
        "add lr, lr, r2\n"
        "ldr r3, [r12], #4\n"
        "add r2, lr, r1\n"
        "str r2, [sp, #24]\n"
        "add r5, r5, r3\n"
        "add r5, r5, r2\n"
        "ror r2, r10, #6\n"
        "eor r2, r2, r10, ror #11\n"
        "eor r2, r2, r10, ror #25\n"
        "add r5, r5, r2\n"
        "eor r3, r11, r4\n"
        "and r3, r3, r10\n"
        "eor r3, r3, r4\n"
        "add r5, r5, r3\n"
        "add r9, r9, r5\n"
        "ror r2, r6, #2\n"
        "eor r2, r2, r6, ror #13\n"
        "eor r2, r2, r6, ror #22\n"
        "add r5, r5, r2\n"
        "orr r3, r6, r7\n"
        "and r3, r3, r8\n"
        "and lr, r6, r7\n"
        "orr r3, r3, lr\n"
        "add r5, r5, r3\n"
        "ldr r2, [sp, #20]\n"
        "ldr r3, [sp, #32]\n"
        "ldr r1, [sp, #0]\n"
        "ror lr, r2, #17\n"
        "eor lr, lr, r2, ror #19\n"
        "eor lr, lr, r2, lsr #10\n"
        "ldr r2, [sp, #28]\n"
        "add lr, lr, r1\n"
        "ror r1, r3, #7\n"
        "eor r1, r1, r3, ror #18\n"
        "eor r1, r1, r3, lsr #3\n"
        "add lr, lr, r2\n"
        "ldr r3, [r12], #4\n"
        "add r2, lr, r1\n"
        "str r2, [sp, #28]\n"
        "add r4, r4, r3\n"
        "add r4, r4, r2\n"
        "ror r2, r9, #6\n"
        "eor r2, r2, r9, ror #11\n"
        "eor r2, r2, r9, ror #25\n"
        "add r4, r4, r2\n"
        "eor r3, r10, r11\n"
        "and r3, r3, r9\n"
        "eor r3, r3, r11\n"
        "add r4, r4, r3\n"
        "add r8, r8, r4\n"
        "ror r2, r5, #2\n"
        "eor r2, r2, r5, ror #13\n"
        "eor r2, r2, r5, ror #22\n"
        "add r4, r4, r2\n"
        "orr r3, r5, r6\n"
        "and r3, r3, r7\n"
        "and lr, r5, r6\n"
        "orr r3, r3, lr\n"
        "add r4, r4, r3\n"
        "ldr r2, [sp, #24]\n"
        "ldr r3, [sp, #36]\n"
        "ldr r1, [sp, #4]\n"
        "ror lr, r2, #17\n"
        "eor lr, lr, r2, ror #19\n"
        "eor lr, lr, r2, lsr #10\n"
        "ldr r2, [sp, #32]\n"
        "add lr, lr, r1\n"
        "ror r1, r3, #7\n"
        "eor r1, r1, r3, ror #18\n"
        "eor r1, r1, r3, lsr #3\n"
        "add lr, lr, r2\n"
        "ldr r3, [r12], #4\n"
        "add r2, lr, r1\n"
        "str r2, [sp, #32]\n"
        "add r11, r11, r3\n"
        "add r11, r11, r2\n"
        "ror r2, r8, #6\n"
        "eor r2, r2, r8, ror #11\n"
        "eor r2, r2, r8, ror #25\n"
        "add r11, r11, r2\n"
        "eor r3, r9, r10\n"
        "and r3, r3, r8\n"
        "eor r3, r3, r10\n"
        "add r11, r11, r3\n"
        "add r7, r7, r11\n"
        "ror r2, r4, #2\n"
        "eor r2, r2, r4, ror #13\n"
        "eor r2, r2, r4, ror #22\n"
        "add r11, r11, r2\n"
        "orr r3, r4, r5\n"
        "and r3, r3, r6\n"
        "and lr, r4, r5\n"
        "orr r3, r3, lr\n"
        "add r11, r11, r3\n"
        "ldr r2, [sp, #28]\n"
        "ldr r3, [sp, #40]\n"
        "ldr r1, [sp, #8]\n"
        "ror lr, r2, #17\n"
        "eor lr, lr, r2, ror #19\n"
        "eor lr, lr, r2, lsr #10\n"
        "ldr r2, [sp, #36]\n"
        "add lr, lr, r1\n"
        "ror r1, r3, #7\n"
        "eor r1, r1, r3, ror #18\n"
        "eor r1, r1, r3, lsr #3\n"
        "add lr, lr, r2\n"
        "ldr r3, [r12], #4\n"
        "add r2, lr, r1\n"
        "str r2, [sp, #36]\n"
        "add r10, r10, r3\n"
        "add r10, r10, r2\n"
        "ror r2, r7, #6\n"
        "eor r2, r2, r7, ror #11\n"
        "eor r2, r2, r7, ror #25\n"
        "add r10, r10, r2\n"
        "eor r3, r8, r9\n"
        "and r3, r3, r7\n"
        "eor r3, r3, r9\n"
        "add r10, r10, r3\n"
        "add r6, r6, r10\n"
        "ror r2, r11, #2\n"
        "eor r2, r2, r11, ror #13\n"
        "eor r2, r2, r11, ror #22\n"
        "add r10, r10, r2\n"
        "orr r3, r11, r4\n"
        "and r3, r3, r5\n"
        "and lr, r11, r4\n"
        "orr r3, r3, lr\n"
        "add r10, r10, r3\n"
        "ldr r2, [sp, #32]\n"
        "ldr r3, [sp, #44]\n"
        "ldr r1, [sp, #12]\n"
        "ror lr, r2, #17\n"
        "eor lr, lr, r2, ror #19\n"
        "eor lr, lr, r2, lsr #10\n"
        "ldr r2, [sp, #40]\n"
        "add lr, lr, r1\n"
        "ror r1, r3, #7\n"
        "eor r1, r1, r3, ror #18\n"
        "eor r1, r1, r3, lsr #3\n"
        "add lr, lr, r2\n"
        "ldr r3, [r12], #4\n"
        "add r2, lr, r1\n"
        "str r2, [sp, #40]\n"
        "add r9, r9, r3\n"
        "add r9, r9, r2\n"
        "ror r2, r6, #6\n"
        "eor r2, r2, r6, ror #11\n"
        "eor r2, r2, r6, ror #25\n"
        "add r9, r9, r2\n"
        "eor r3, r7, r8\n"
        "and r3, r3, r6\n"
        "eor r3, r3, r8\n"
        "add r9, r9, r3\n"
        "add r5, r5, r9\n"
        "ror r2, r10, #2\n"
        "eor r2, r2, r10, ror #13\n"
        "eor r2, r2, r10, ror #22\n"
        "add r9, r9, r2\n"
        "orr r3, r10, r11\n"
        "and r3, r3, r4\n"
        "and lr, r10, r11\n"
        "orr r3, r3, lr\n"
        "add r9, r9, r3\n"
        "ldr r2, [sp, #36]\n"
        "ldr r3, [sp, #48]\n"
        "ldr r1, [sp, #16]\n"
        "ror lr, r2, #17\n"
        "eor lr, lr, r2, ror #19\n"
        "eor lr, lr, r2, lsr #10\n"
        "ldr r2, [sp, #44]\n"
        "add lr, lr, r1\n"
        "ror r1, r3, #7\n"
        "eor r1, r1, r3, ror #18\n"
        "eor r1, r1, r3, lsr #3\n"
        "add lr, lr, r2\n"
        "ldr r3, [r12], #4\n"
        "add r2, lr, r1\n"
        "str r2, [sp, #44]\n"
        "add r8, r8, r3\n"
        "add r8, r8, r2\n"
        "ror r2, r5, #6\n"
        "eor r2, r2, r5, ror #11\n"
        "eor r2, r2, r5, ror #25\n"
        "add r8, r8, r2\n"
        "eor r3, r6, r7\n"
        "and r3, r3, r5\n"
        "eor r3, r3, r7\n"
        "add r8, r8, r3\n"
        "add r4, r4, r8\n"
        "ror r2, r9, #2\n"
        "eor r2, r2, r9, ror #13\n"
        "eor r2, r2, r9, ror #22\n"
        "add r8, r8, r2\n"
        "orr r3, r9, r10\n"
        "and r3, r3, r11\n"
        "and lr, r9, r10\n"
        "orr r3, r3, lr\n"
        "add r8, r8, r3\n"
        "ldr r2, [sp, #40]\n"
        "ldr r3, [sp, #52]\n"
        "ldr r1, [sp, #20]\n"
        "ror lr, r2, #17\n"
        "eor lr, lr, r2, ror #19\n"
        "eor lr, lr, r2, lsr #10\n"
        "ldr r2, [sp, #48]\n"
        "add lr, lr, r1\n"
        "ror r1, r3, #7\n"
        "eor r1, r1, r3, ror #18\n"
        "eor r1, r1, r3, lsr #3\n"
        "add lr, lr, r2\n"
        "ldr r3, [r12], #4\n"
        "add r2, lr, r1\n"
        "str r2, [sp, #48]\n"
        "add r7, r7, r3\n"
        "add r7, r7, r2\n"
        "ror r2, r4, #6\n"
        "eor r2, r2, r4, ror #11\n"
        "eor r2, r2, r4, ror #25\n"
        "add r7, r7, r2\n"
        "eor r3, r5, r6\n"
        "and r3, r3, r4\n"
        "eor r3, r3, r6\n"
        "add r7, r7, r3\n"
        "add r11, r11, r7\n"
        "ror r2, r8, #2\n"
        "eor r2, r2, r8, ror #13\n"
        "eor r2, r2, r8, ror #22\n"
        "add r7, r7, r2\n"
        "orr r3, r8, r9\n"
        "and r3, r3, r10\n"
        "and lr, r8, r9\n"
        "orr r3, r3, lr\n"
        "add r7, r7, r3\n"
        "ldr r2, [sp, #44]\n"
        "ldr r3, [sp, #56]\n"
        "ldr r1, [sp, #24]\n"
        "ror lr, r2, #17\n"
        "eor lr, lr, r2, ror #19\n"
        "eor lr, lr, r2, lsr #10\n"
        "ldr r2, [sp, #52]\n"
        "add lr, lr, r1\n"
        "ror r1, r3, #7\n"
        "eor r1, r1, r3, ror #18\n"
        "eor r1, r1, r3, lsr #3\n"
        "add lr, lr, r2\n"
        "ldr r3, [r12], #4\n"
        "add r2, lr, r1\n"
        "str r2, [sp, #52]\n"
        "add r6, r6, r3\n"
        "add r6, r6, r2\n"
        "ror r2, r11, #6\n"
        "eor r2, r2, r11, ror #11\n"
        "eor r2, r2, r11, ror #25\n"
        "add r6, r6, r2\n"
        "eor r3, r4, r5\n"
        "and r3, r3, r11\n"
        "eor r3, r3, r5\n"
        "add r6, r6, r3\n"
        "add r10, r10, r6\n"
        "ror r2, r7, #2\n"
        "eor r2, r2, r7, ror #13\n"
        "eor r2, r2, r7, ror #22\n"
        "add r6, r6, r2\n"
        "orr r3, r7, r8\n"
        "and r3, r3, r9\n"
        "and lr, r7, r8\n"
        "orr r3, r3, lr\n"
        "add r6, r6, r3\n"
        "ldr r2, [sp, #48]\n"
        "ldr r3, [sp, #60]\n"
        "ldr r1, [sp, #28]\n"
        "ror lr, r2, #17\n"
        "eor lr, lr, r2, ror #19\n"
        "eor lr, lr, r2, lsr #10\n"
        "ldr r2, [sp, #56]\n"
        "add lr, lr, r1\n"
        "ror r1, r3, #7\n"
        "eor r1, r1, r3, ror #18\n"
        "eor r1, r1, r3, lsr #3\n"
        "add lr, lr, r2\n"
        "ldr r3, [r12], #4\n"
        "add r2, lr, r1\n"
        "str r2, [sp, #56]\n"
        "add r5, r5, r3\n"
        "add r5, r5, r2\n"
        "ror r2, r10, #6\n"
        "eor r2, r2, r10, ror #11\n"
        "eor r2, r2, r10, ror #25\n"
        "add r5, r5, r2\n"
        "eor r3, r11, r4\n"
        "and r3, r3, r10\n"
        "eor r3, r3, r4\n"
        "add r5, r5, r3\n"
        "add r9, r9, r5\n"
        "ror r2, r6, #2\n"
        "eor r2, r2, r6, ror #13\n"
        "eor r2, r2, r6, ror #22\n"
        "add r5, r5, r2\n"
        "orr r3, r6, r7\n"
        "and r3, r3, r8\n"
        "and lr, r6, r7\n"
        "orr r3, r3, lr\n"
        "add r5, r5, r3\n"
        "ldr r2, [sp, #52]\n"
        "ldr r3, [sp, #0]\n"
        "ldr r1, [sp, #32]\n"
        "ror lr, r2, #17\n"
        "eor lr, lr, r2, ror #19\n"
        "eor lr, lr, r2, lsr #10\n"
        "ldr r2, [sp, #60]\n"
        "add lr, lr, r1\n"
        "ror r1, r3, #7\n"
        "eor r1, r1, r3, ror #18\n"
        "eor r1, r1, r3, lsr #3\n"
        "add lr, lr, r2\n"
        "ldr r3, [r12], #4\n"
        "add r2, lr, r1\n"
        "str r2, [sp, #60]\n"
        "add r4, r4, r3\n"
        "add r4, r4, r2\n"
        "ror r2, r9, #6\n"
        "eor r2, r2, r9, ror #11\n"
        "eor r2, r2, r9, ror #25\n"
        "add r4, r4, r2\n"
        "eor r3, r10, r11\n"
        "and r3, r3, r9\n"
        "eor r3, r3, r11\n"
        "add r4, r4, r3\n"
        "add r8, r8, r4\n"
        "ror r2, r5, #2\n"
        "eor r2, r2, r5, ror #13\n"
        "eor r2, r2, r5, ror #22\n"
        "add r4, r4, r2\n"
        "orr r3, r5, r6\n"
        "and r3, r3, r7\n"
        "and lr, r5, r6\n"
        "orr r3, r3, lr\n"
        "add r4, r4, r3\n"
        "ldr r2, [sp, #64]\n"
        "cmp r12, r2\n"
        "bne 1b\n"
        "ldrd r1, r2, [r0, #0]\n"
        "ldrd r3, lr, [r0, #8]\n"
        "add r4, r4, r1\n"
        "add r5, r5, r2\n"
        "add r6, r6, r3\n"
        "add r7, r7, lr\n"
        "ldrd r1, r2, [r0, #16]\n"
        "ldrd r3, lr, [r0, #24]\n"
        "add r8, r8, r1\n"
        "add r9, r9, r2\n"
        "add r10, r10, r3\n"
        "add r11, r11, lr\n"
        "stmia r0, {r4-r11}\n"
        "movs r2, #0\n"
        "movs r3, #0\n"
        "strd r2, r3, [sp, #0]\n"
        "strd r2, r3, [sp, #8]\n"
        "strd r2, r3, [sp, #16]\n"
        "strd r2, r3, [sp, #24]\n"
        "strd r2, r3, [sp, #32]\n"
        "strd r2, r3, [sp, #40]\n"
        "strd r2, r3, [sp, #48]\n"
        "strd r2, r3, [sp, #56]\n"
        "str r2, [sp, #64]\n"
        "add sp, sp, #72\n"
        "pop {r4-r11, pc}\n"
    );
}
#endif /* SHA256_THUMB2 */

/* SHA-224 / SHA-256 round constants K[0..63] (FIPS 180-4); count matches SHA256_ROUND_COUNT. */
static const uint32_t sha224_256_k[SHA256_ROUND_COUNT] =
{
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

#if NOXTLS_SHA256_HW_SHANI
#define SHA256_SHANI_STEP(m0, m1, m2, m3, k_off) \
    do { \
        msg = _mm_add_epi32((m0), _mm_loadu_si128((const __m128i *)(const void *)&sha224_256_k[(k_off)])); \
        state1 = _mm_sha256rnds2_epu32(state1, state0, msg); \
        msg = _mm_shuffle_epi32(msg, 0x0E); \
        state0 = _mm_sha256rnds2_epu32(state0, state1, msg); \
    } while (0 == 1)

#define SHA256_SHANI_SCHED(m0, m1, m2, m3) \
    do { \
        (m0) = _mm_sha256msg1_epu32((m0), (m1)); \
        tmp = _mm_alignr_epi8((m3), (m2), 4); \
        (m0) = _mm_add_epi32((m0), tmp); \
        (m0) = _mm_sha256msg2_epu32((m0), (m3)); \
    } while (0 == 1)

/**
 * @brief SHA-256 multi-block compression using x86 SHA-NI instructions.
 */
static void noxtls_sha256_blocks_shani(uint32_t state[SHA256_STATE_WORDS],
                                       const uint8_t *input, uint32_t block_count)
{
    const __m128i shuf_mask = _mm_set_epi8(12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3);
    __m128i s0_rev = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i *)(const void *)&state[0]), 0x1B);
    __m128i s1_rev = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i *)(const void *)&state[4]), 0x1B);
    __m128i state0 = _mm_unpackhi_epi64(s1_rev, s0_rev); /* [A, B, E, F] */
    __m128i state1 = _mm_unpacklo_epi64(s1_rev, s0_rev); /* [C, D, G, H] */
    const uint8_t *p = input;
    uint32_t b = 0U;

    for (b = 0U; b < block_count; b += 1U) {
        const __m128i abef_save = state0;
        const __m128i cdgh_save = state1;
        __m128i msg0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(const void *)&p[0U]), shuf_mask);
        __m128i msg1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(const void *)&p[16U]), shuf_mask);
        __m128i msg2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(const void *)&p[32U]), shuf_mask);
        __m128i msg3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(const void *)&p[48U]), shuf_mask);
        __m128i msg;
        __m128i tmp;

        SHA256_SHANI_STEP(msg0, msg1, msg2, msg3, 0U);
        SHA256_SHANI_SCHED(msg0, msg1, msg2, msg3);
        SHA256_SHANI_STEP(msg1, msg2, msg3, msg0, 4U);
        SHA256_SHANI_SCHED(msg1, msg2, msg3, msg0);
        SHA256_SHANI_STEP(msg2, msg3, msg0, msg1, 8U);
        SHA256_SHANI_SCHED(msg2, msg3, msg0, msg1);
        SHA256_SHANI_STEP(msg3, msg0, msg1, msg2, 12U);
        SHA256_SHANI_SCHED(msg3, msg0, msg1, msg2);

        SHA256_SHANI_STEP(msg0, msg1, msg2, msg3, 16U);
        SHA256_SHANI_SCHED(msg0, msg1, msg2, msg3);
        SHA256_SHANI_STEP(msg1, msg2, msg3, msg0, 20U);
        SHA256_SHANI_SCHED(msg1, msg2, msg3, msg0);
        SHA256_SHANI_STEP(msg2, msg3, msg0, msg1, 24U);
        SHA256_SHANI_SCHED(msg2, msg3, msg0, msg1);
        SHA256_SHANI_STEP(msg3, msg0, msg1, msg2, 28U);
        SHA256_SHANI_SCHED(msg3, msg0, msg1, msg2);

        SHA256_SHANI_STEP(msg0, msg1, msg2, msg3, 32U);
        SHA256_SHANI_SCHED(msg0, msg1, msg2, msg3);
        SHA256_SHANI_STEP(msg1, msg2, msg3, msg0, 36U);
        SHA256_SHANI_SCHED(msg1, msg2, msg3, msg0);
        SHA256_SHANI_STEP(msg2, msg3, msg0, msg1, 40U);
        SHA256_SHANI_SCHED(msg2, msg3, msg0, msg1);
        SHA256_SHANI_STEP(msg3, msg0, msg1, msg2, 44U);
        SHA256_SHANI_SCHED(msg3, msg0, msg1, msg2);

        SHA256_SHANI_STEP(msg0, msg1, msg2, msg3, 48U);
        SHA256_SHANI_STEP(msg1, msg2, msg3, msg0, 52U);
        SHA256_SHANI_STEP(msg2, msg3, msg0, msg1, 56U);
        SHA256_SHANI_STEP(msg3, msg0, msg1, msg2, 60U);

        state0 = _mm_add_epi32(state0, abef_save);
        state1 = _mm_add_epi32(state1, cdgh_save);
        p = &p[SHA256_BLOCK_SIZE_BYTES];
    }

    s0_rev = _mm_unpackhi_epi64(state1, state0);
    s1_rev = _mm_unpacklo_epi64(state1, state0);
    _mm_storeu_si128((__m128i *)(void *)&state[0], _mm_shuffle_epi32(s0_rev, 0x1B));
    _mm_storeu_si128((__m128i *)(void *)&state[4], _mm_shuffle_epi32(s1_rev, 0x1B));
}
#elif NOXTLS_SHA256_HW_ARMV8
#define SHA256_ARMV8_STEP(m0, k_off) \
    do { \
        tmp = vaddq_u32((m0), vld1q_u32(&sha224_256_k[(k_off)])); \
        t0 = abcd; \
        abcd = vsha256hq_u32(abcd, efgh, tmp); \
        efgh = vsha256h2q_u32(efgh, t0, tmp); \
    } while (0 == 1)

/**
 * @brief SHA-256 multi-block compression using ARMv8 SHA-256 Crypto Extensions.
 */
static void noxtls_sha256_blocks_armv8(uint32_t state[SHA256_STATE_WORDS],
                                       const uint8_t *input, uint32_t block_count)
{
    uint32x4_t abcd = vld1q_u32(&state[0]);
    uint32x4_t efgh = vld1q_u32(&state[4]);
    const uint8_t *p = input;
    uint32_t b = 0U;

    for (b = 0U; b < block_count; b += 1U) {
        const uint32x4_t abcd_save = abcd;
        const uint32x4_t efgh_save = efgh;
        uint32x4_t m0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(&p[0U])));
        uint32x4_t m1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(&p[16U])));
        uint32x4_t m2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(&p[32U])));
        uint32x4_t m3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(&p[48U])));
        uint32x4_t tmp;
        uint32x4_t t0;

        SHA256_ARMV8_STEP(m0, 0U);  m0 = vsha256su1q_u32(vsha256su0q_u32(m0, m1), m2, m3);
        SHA256_ARMV8_STEP(m1, 4U);  m1 = vsha256su1q_u32(vsha256su0q_u32(m1, m2), m3, m0);
        SHA256_ARMV8_STEP(m2, 8U);  m2 = vsha256su1q_u32(vsha256su0q_u32(m2, m3), m0, m1);
        SHA256_ARMV8_STEP(m3, 12U); m3 = vsha256su1q_u32(vsha256su0q_u32(m3, m0), m1, m2);

        SHA256_ARMV8_STEP(m0, 16U); m0 = vsha256su1q_u32(vsha256su0q_u32(m0, m1), m2, m3);
        SHA256_ARMV8_STEP(m1, 20U); m1 = vsha256su1q_u32(vsha256su0q_u32(m1, m2), m3, m0);
        SHA256_ARMV8_STEP(m2, 24U); m2 = vsha256su1q_u32(vsha256su0q_u32(m2, m3), m0, m1);
        SHA256_ARMV8_STEP(m3, 28U); m3 = vsha256su1q_u32(vsha256su0q_u32(m3, m0), m1, m2);

        SHA256_ARMV8_STEP(m0, 32U); m0 = vsha256su1q_u32(vsha256su0q_u32(m0, m1), m2, m3);
        SHA256_ARMV8_STEP(m1, 36U); m1 = vsha256su1q_u32(vsha256su0q_u32(m1, m2), m3, m0);
        SHA256_ARMV8_STEP(m2, 40U); m2 = vsha256su1q_u32(vsha256su0q_u32(m2, m3), m0, m1);
        SHA256_ARMV8_STEP(m3, 44U); m3 = vsha256su1q_u32(vsha256su0q_u32(m3, m0), m1, m2);

        SHA256_ARMV8_STEP(m0, 48U);
        SHA256_ARMV8_STEP(m1, 52U);
        SHA256_ARMV8_STEP(m2, 56U);
        SHA256_ARMV8_STEP(m3, 60U);

        abcd = vaddq_u32(abcd, abcd_save);
        efgh = vaddq_u32(efgh, efgh_save);
        p = &p[SHA256_BLOCK_SIZE_BYTES];
    }

    vst1q_u32(&state[0], abcd);
    vst1q_u32(&state[4], efgh);
}
#endif

static noxtls_return_t noxtls_sha256_round_software(noxtls_sha_ctx_t * ctx, const uint8_t * input)
{
#if !SHA256_THUMB2 && !NOXTLS_SHA256_HW_SHANI && !NOXTLS_SHA256_HW_ARMV8
    uint32_t t = 0U;
    uint32_t w[SHA256_WORDS_PER_BLOCK];

    uint32_t a = 0U;
    uint32_t b = 0U;
    uint32_t c = 0U;
    uint32_t d = 0U;
    uint32_t e = 0U;
    uint32_t f = 0U;
    uint32_t g = 0U;
    uint32_t h = 0U;
#endif
    
    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if (input == NULL) {
        return NOXTLS_RETURN_NULL;
    }

#if NOXTLS_SHA256_HW_SHANI
    noxtls_sha256_blocks_shani(ctx->u.md32.h, input, 1U);
    return NOXTLS_RETURN_SUCCESS;
#elif NOXTLS_SHA256_HW_ARMV8
    noxtls_sha256_blocks_armv8(ctx->u.md32.h, input, 1U);
    return NOXTLS_RETURN_SUCCESS;
#elif SHA256_THUMB2
    noxtls_sha256_compress_thumb2(ctx->u.md32.h, input, sha224_256_k);
    return NOXTLS_RETURN_SUCCESS;
#else

    /* Copy the noxtls_message to the first 16 words */    
    for (t = 0U; t < SHA256_WORDS_PER_BLOCK; t += 1U) {
        size_t in_off = (size_t)t * (size_t)SHA256_WORD_BYTES;
        w[t] =
            ((uint32_t)input[in_off] <<24U) |
            ((uint32_t)input[in_off + 1U] <<16U) |
            ((uint32_t)input[in_off + 2U] <<8U) |
            ((uint32_t)input[in_off + 3U]);
    }

    a = ctx->u.md32.h[0];
    b = ctx->u.md32.h[1];
    c = ctx->u.md32.h[2];
    d = ctx->u.md32.h[3];
    e = ctx->u.md32.h[4];
    f = ctx->u.md32.h[5];
    g = ctx->u.md32.h[6];
    h = ctx->u.md32.h[7];
    
#if NOXTLS_SHA256_UNROLL_8
#define SHA256_SOFT_STEP(A, B, C, D, E, F, G, H, WT, KT) do { \
            uint32_t t1 = (uint32_t)((H) + SHA_SUM_FROM_1(E) + SHA_CH((E), (F), (G)) + (KT) + (WT)); \
            uint32_t t2 = (uint32_t)(SHA_SUM_FROM_0(A) + SHA_MAJ((A), (B), (C))); \
            (D) += t1; \
            (H) = t1 + t2; \
        } while (0 == 1)
#define SHA256_SCHED(I) \
    (w[(I) & 0x0FU] += SHA_SIGMA_FROM_1(w[((I) + 14U) & 0x0FU]) + w[((I) + 9U) & 0x0FU] + \
                        SHA_SIGMA_FROM_0(w[((I) + 1U) & 0x0FU]))
    /* Sixteen rounds per iteration: every ring index is a constant. */
    for (t = 0U; t < SHA256_ROUND_COUNT; t += 16U) {
        const uint32_t *k = &sha224_256_k[t];

        if (t != 0U) {
            (void)SHA256_SCHED(0U); (void)SHA256_SCHED(1U); (void)SHA256_SCHED(2U); (void)SHA256_SCHED(3U);
            (void)SHA256_SCHED(4U); (void)SHA256_SCHED(5U); (void)SHA256_SCHED(6U); (void)SHA256_SCHED(7U);
        }
        SHA256_SOFT_STEP(a, b, c, d, e, f, g, h, w[0], k[0]);
        SHA256_SOFT_STEP(h, a, b, c, d, e, f, g, w[1], k[1]);
        SHA256_SOFT_STEP(g, h, a, b, c, d, e, f, w[2], k[2]);
        SHA256_SOFT_STEP(f, g, h, a, b, c, d, e, w[3], k[3]);
        SHA256_SOFT_STEP(e, f, g, h, a, b, c, d, w[4], k[4]);
        SHA256_SOFT_STEP(d, e, f, g, h, a, b, c, w[5], k[5]);
        SHA256_SOFT_STEP(c, d, e, f, g, h, a, b, w[6], k[6]);
        SHA256_SOFT_STEP(b, c, d, e, f, g, h, a, w[7], k[7]);
        if (t != 0U) {
            (void)SHA256_SCHED(8U); (void)SHA256_SCHED(9U); (void)SHA256_SCHED(10U); (void)SHA256_SCHED(11U);
            (void)SHA256_SCHED(12U); (void)SHA256_SCHED(13U); (void)SHA256_SCHED(14U); (void)SHA256_SCHED(15U);
        }
        SHA256_SOFT_STEP(a, b, c, d, e, f, g, h, w[8], k[8]);
        SHA256_SOFT_STEP(h, a, b, c, d, e, f, g, w[9], k[9]);
        SHA256_SOFT_STEP(g, h, a, b, c, d, e, f, w[10], k[10]);
        SHA256_SOFT_STEP(f, g, h, a, b, c, d, e, w[11], k[11]);
        SHA256_SOFT_STEP(e, f, g, h, a, b, c, d, w[12], k[12]);
        SHA256_SOFT_STEP(d, e, f, g, h, a, b, c, w[13], k[13]);
        SHA256_SOFT_STEP(c, d, e, f, g, h, a, b, w[14], k[14]);
        SHA256_SOFT_STEP(b, c, d, e, f, g, h, a, w[15], k[15]);
    }
#else
    for (t = 0U; t < SHA256_ROUND_COUNT; t += 1U) {
        uint32_t wt = 0U;
        if (t < SHA256_WORDS_PER_BLOCK) {
            wt = w[t];
        } else {
            uint32_t wi = (uint32_t)(t & 0x0FU);
            wt = (uint32_t)(SHA_SIGMA_FROM_1(w[(t - 2U) & 0x0FU]) +
                 w[(t - 7U) & 0x0FU] +
                 SHA_SIGMA_FROM_0(w[(t - 15U) & 0x0FU]) +
                 w[wi]);
            w[wi] = wt;
        }
        uint32_t t1 = (uint32_t)(h + SHA_SUM_FROM_1(e) + SHA_CH(e, f, g) + sha224_256_k[t] + wt);
        uint32_t t2 = (uint32_t)(SHA_SUM_FROM_0(a) + SHA_MAJ(a, b, c));
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
#endif
    
    /* Computer the ith internmediate hash value H(i) */
    ctx->u.md32.h[0] += a;
    ctx->u.md32.h[1] += b;
    ctx->u.md32.h[2] += c;
    ctx->u.md32.h[3] += d;
    ctx->u.md32.h[4] += e;
    ctx->u.md32.h[5] += f;
    ctx->u.md32.h[6] += g;
    ctx->u.md32.h[7] += h;

    /* The schedule words are the input block (an HMAC key pad, a PRK): wipe
     * them here, per block; a wipe at finish cannot reach this frame. */
    noxtls_secure_zero(w, sizeof(w));
    return NOXTLS_RETURN_SUCCESS;
#endif /* SHA256_THUMB2 */
}

static noxtls_return_t noxtls_sha256_blocks_software(noxtls_sha_ctx_t * ctx, const uint8_t * input, uint32_t block_count)
{
    uint32_t i = 0U;

    if ((ctx == NULL) || (input == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

#if NOXTLS_SHA256_HW_SHANI
    (void)i;
    noxtls_sha256_blocks_shani(ctx->u.md32.h, input, block_count);
    return NOXTLS_RETURN_SUCCESS;
#elif NOXTLS_SHA256_HW_ARMV8
    (void)i;
    noxtls_sha256_blocks_armv8(ctx->u.md32.h, input, block_count);
    return NOXTLS_RETURN_SUCCESS;
#else
#if NOXTLS_SHA256_CORTEXM7_AVAILABLE
    if (s_sha256_cortexm7_enabled != 0U) {
        noxtls_return_t rc = noxtls_sha256_blocks_cortexm7(ctx, input, block_count);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }
#endif

    for (i = 0U; i < block_count; i += 1U) {
        noxtls_return_t rc = noxtls_sha256_round_software(ctx, &input[((size_t)i * (size_t)SHA256_BLOCK_SIZE_BYTES)]);
        if (rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }

    return NOXTLS_RETURN_SUCCESS;
#endif
}

/**
 * @brief Finish SHA-256 operation
 * 
 * @details this function must be called 
 * 
 *
 * @param[in] ctx is the SHA context object
 * @param[in] hash is a pointer to the buffer where the SHA result will be placed
 *
 * @return NOXTLS_RETURN_SUCCESS on success, noxtls_return_t otherwise
 */
/**
 * @brief Release accelerator state tied to a finished SHA-256 context.
 *
 * @param ctx Finished context.
 * @return None.
 */
static void sha256_accel_release(const noxtls_sha_ctx_t * ctx)
{
#if NOXTLS_FEATURE_NOXV_HW_ACCEL
    noxtls_noxv_sha256_release(ctx);
#elif defined(NOXTLS_FEATURE_HASH_ACCEL_STM32) && NOXTLS_FEATURE_HASH_ACCEL_STM32
    noxtls_sha256_stm32_release_accel_port(ctx);
#else
    (void)ctx;
#endif
}

noxtls_return_t noxtls_sha256_finish(noxtls_sha_ctx_t * ctx, uint8_t * hash)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if ((ctx == NULL) || (hash == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

#if defined(NOXTLS_FEATURE_HASH_ACCEL_STM32) && NOXTLS_FEATURE_HASH_ACCEL_STM32
    {
        noxtls_return_t stm32_rc = noxtls_sha256_stm32_finish_accel_port(ctx, hash);
        if (stm32_rc == NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_SUCCESS;
        }
        if (stm32_rc != NOXTLS_RETURN_NOT_SUPPORTED) {
            noxtls_secure_zero(hash, (size_t)HASH_SHA256_OUT_LEN);
            sha256_accel_release(ctx);
            noxtls_secure_zero(ctx, sizeof(*ctx));
            return stm32_rc;
        }
    }
#endif

#if NOXTLS_PORT_SHA2_FINISH_ACCEL
    if (noxtls_sha256_finish_accel_port(ctx, hash) == NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if (ctx->u.md32.data_len == SHA256_BLOCK_SIZE_BYTES) {
        rc = noxtls_sha256_round(ctx, ctx->u.md32.data);
        if (rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(hash, (size_t)HASH_SHA256_OUT_LEN);
            sha256_accel_release(ctx);
            noxtls_secure_zero(ctx, sizeof(*ctx));
            return rc;
        }
        ctx->u.md32.length += SHA256_BLOCK_SIZE_BYTES;
        ctx->u.md32.data_len = 0U;
    }
#endif

    uint32_t used = (uint32_t)ctx->u.md32.data_len;
    uint64_t total_length = 0U;
    uint32_t i = 0U;
    uint32_t block_size = (uint32_t)(SHA256_BLOCK_SIZE_BYTES);
    uint8_t length_size = (uint8_t)(SHA256_LENGTH_FIELD_BYTES); /* 64-bit length field */

    if (used >= block_size) {
        noxtls_secure_zero(hash, (size_t)HASH_SHA256_OUT_LEN);
        sha256_accel_release(ctx);
        noxtls_secure_zero(ctx, sizeof(*ctx));
        return NOXTLS_RETURN_FAILED;
    }
    total_length = ctx->u.md32.length + (uint64_t)used;

    /* Pad in place in the context block buffer (no stack copy): 0x80, zeros,
     * then the big-endian bit length in the last 8 bytes. */
    ctx->u.md32.data[used] = SHA256_PAD_BYTE;
    rc = NOXTLS_RETURN_SUCCESS;
    if ((used + 1U) > (block_size - (uint32_t)length_size)) {
        /* No room for the length: zero tail, compress this block, length goes in a second one. */
        if ((used + 1U) < block_size) {
            (void)memset(&ctx->u.md32.data[used + 1U], 0, (size_t)(block_size - (used + 1U)));
        }
        rc = noxtls_sha256_round(ctx, ctx->u.md32.data);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            ctx->u.md32.length += SHA256_BLOCK_SIZE_BYTES;
            (void)memset(ctx->u.md32.data, 0, (size_t)(block_size - (uint32_t)length_size));
        }
    } else if ((used + 1U) < (block_size - (uint32_t)length_size)) {
        (void)memset(&ctx->u.md32.data[used + 1U], 0, (size_t)((block_size - (uint32_t)length_size) - (used + 1U)));
    } else {
        /* MISRA 15.7: exact fit before length field */
    }
    /* A second padding block is only processed when the first compression
     * succeeded, so its status can never mask an earlier failure. */
    if (rc == NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_add_padding_length(ctx->u.md32.data, block_size, total_length, length_size);
        if (sha256_debug_lvl > 0U) {
            for (i = 0U; i < block_size; i += 1U) {
                (void)noxtls_debug_printf((const uint8_t *)"%02x ", ctx->u.md32.data[i]);
            }
            (void)noxtls_debug_printf((const uint8_t *)"\n");
        }
        rc = noxtls_sha256_round(ctx, ctx->u.md32.data);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            ctx->u.md32.length += SHA256_BLOCK_SIZE_BYTES;
        }
    }
    noxtls_secure_zero(ctx->u.md32.data, (size_t)block_size);
    ctx->u.md32.data_len = 0U;

    uint8_t alg_sz = (uint8_t)(SHA256_STATE_WORDS);
    if (ctx->algo == NOXTLS_HASH_SHA_224) {
        alg_sz = (uint8_t)SHA224_STATE_WORDS;
    }
    if (rc != NOXTLS_RETURN_SUCCESS) {
        /* Never release a partial digest: wipe the output and the state. */
        noxtls_secure_zero(hash, (size_t)alg_sz * 4U);
        sha256_accel_release(ctx);
        noxtls_secure_zero(ctx, sizeof(*ctx));
        return rc;
    }
    for (i = 0U; i < alg_sz; i += 1U) {
        hash[(i << 2U)]       = (uint8_t)((ctx->u.md32.h[i] & 0xFF000000U) >>24U);
        hash[(i << 2U) + 1U] = (uint8_t)((ctx->u.md32.h[i] & 0x00FF0000U) >>16U);
        hash[(i * 4U) + 2U] = (uint8_t)((ctx->u.md32.h[i] & 0x0000FF00U) >>8U);
        hash[(i << 2U) + 3U] = (uint8_t)(ctx->u.md32.h[i] & 0x000000FFU);
    }

    sha256_accel_release(ctx);
    return rc;
}


/**
 * @brief Verify SHA-256
 * 
 * @param data Data to verify
 * @param len Length of data to verify
 * @param expected Expected hash
 * @return noxtls_return_t NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_FAILED if verification fails
 */
noxtls_return_t noxtls_sha256_verify(const uint8_t * data, uint32_t len, const uint8_t * expected)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    
    uint8_t hash[HASH_SHA256_OUT_LEN] = {0};
    noxtls_sha_ctx_t ctx;
    
    noxtls_return_t hrc = noxtls_sha256_init(&ctx, NOXTLS_HASH_SHA_256);
    if (hrc == NOXTLS_RETURN_SUCCESS) {
        hrc = noxtls_sha256_update(&ctx, data, len);
    }
    if (hrc == NOXTLS_RETURN_SUCCESS) {
        hrc = noxtls_sha256_finish(&ctx, hash);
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
 * @brief Verify SHA-224
 * 
 * @param data Data to verify
 * @param len Length of data to verify
 * @param expected Expected hash
 * @return noxtls_return_t NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_FAILED if verification fails
 */
noxtls_return_t noxtls_sha224_verify(const uint8_t * data, uint32_t len, const uint8_t * expected)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    
    uint8_t hash[HASH_SHA256_OUT_LEN] = {0};
    noxtls_sha_ctx_t ctx;
    
    noxtls_return_t hrc = noxtls_sha256_init(&ctx, NOXTLS_HASH_SHA_224);
    if (hrc == NOXTLS_RETURN_SUCCESS) {
        hrc = noxtls_sha256_update(&ctx, data, len);
    }
    if (hrc == NOXTLS_RETURN_SUCCESS) {
        hrc = noxtls_sha256_finish(&ctx, hash);
    }
    
    /* Fail closed: a hashing error is never reported as a match. */
    if (hrc == NOXTLS_RETURN_SUCCESS) {
        if (noxtls_ct_equal(hash, expected, (size_t)HASH_SHA224_OUT_LEN) != 0) {
            rc = NOXTLS_RETURN_SUCCESS;
        }
    }

    /* The context and digest describe the (possibly secret) input. */
    noxtls_secure_zero(&ctx, sizeof(ctx));
    noxtls_secure_zero(hash, sizeof(hash));
    return rc;
}

noxtls_return_t noxtls_sha256_compress_one_block_sw(noxtls_sha_ctx_t * ctx, const uint8_t * block)
{
    noxtls_return_t rc;

    if ((ctx == NULL) || (block == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    rc = noxtls_sha256_round_software(ctx, block);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        ctx->u.md32.length += SHA256_BLOCK_SIZE_BYTES;
    }
    return rc;
}

#endif /* NOXTLS_FEATURE_SHA224 || NOXTLS_FEATURE_SHA256 */

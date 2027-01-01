/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    noxtls_stm32_hash_core.c
* Summary: Clean-room STM32 hardware HASH (SHA-224/256) driver (RM0456 for
*          STM32U5; RM0090/RM0433 streaming SHA-224/256 & HMAC for F2/F4/F7/H7).
*****************************************************************************/

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "noxtls_stm32_hash_core.h"
#include "noxtls_ct.h"
#include "vendor/st/noxtls_target_detect.h"

static volatile uint32_t s_stm32_hash_hw_blocks;

/**
 * @brief Stm32 hash get hw blocks.
 * @return Operation result or status value.
 */
uint32_t noxtls_stm32_hash_get_hw_blocks(void)
{
    return s_stm32_hash_hw_blocks;
}

#if defined(NOXTLS_STM32_FAMILY_U5)

/* STM32U5 HASH peripheral (RM0456 Section 46).
 * Non-Secure base: 0x420C0400 (RCC 0x46020C00); Secure base: 0x520C0400. */
#define NOXTLS_U5_HASH_POLL_LIMIT        1000000u

#define NOXTLS_U5_HASH_BASE_NS           0x420C0400u
#define NOXTLS_U5_HASH_BASE_S            0x520C0400u
#define NOXTLS_U5_RCC_BASE_NS            0x46020C00u
#define NOXTLS_U5_RCC_BASE_S             0x56020C00u

#define NOXTLS_U5_RCC_AHB2RSTR1_OFF      0x64u
#define NOXTLS_U5_RCC_AHB2ENR1_OFF       0x8Cu
#define NOXTLS_U5_RCC_HASHEN             (1u << 17)
#define NOXTLS_U5_RCC_HASHRST            (1u << 17)

#define NOXTLS_U5_HASH_CR_OFF            0x00u
#define NOXTLS_U5_HASH_DIN_OFF           0x04u
#define NOXTLS_U5_HASH_SR_OFF            0x24u
#define NOXTLS_U5_HASH_CSR_OFF           0xF8u

#define NOXTLS_U5_HASH_CR_INIT           (1u << 2)
#define NOXTLS_U5_HASH_CR_DATATYPE_8B    (2u << 4)
#define NOXTLS_U5_HASH_CR_ALGO_SHA256    (3u << 17)

#define NOXTLS_U5_HASH_SR_DINIS          (1u << 0)
#define NOXTLS_U5_HASH_SR_BUSY           (1u << 3)
#define NOXTLS_U5_HASH_SR_READY_MASK     (NOXTLS_U5_HASH_SR_DINIS | NOXTLS_U5_HASH_SR_BUSY)

/* RM0456 / silicon-verified CSR layout: CSR[6..13] hold chaining state H0..H7
 * and CSR[14..21] hold working state A..H. */
#define NOXTLS_U5_HASH_CSR_H_IDX         6u
#define NOXTLS_U5_HASH_CSR_W_IDX         14u

#define NOXTLS_U5_HASH_REG32(addr)       (*(volatile uint32_t *)(uintptr_t)(addr))

#if defined(NOXTLS_STM32_U5_NONSECURE) && (NOXTLS_STM32_U5_NONSECURE != 0)
#define NOXTLS_U5_HASH_BASE              ((uintptr_t)NOXTLS_U5_HASH_BASE_NS)
#define NOXTLS_U5_HASH_RCC_BASE          ((uintptr_t)NOXTLS_U5_RCC_BASE_NS)
#elif defined(NOXTLS_STM32_U5_SECURE) && (NOXTLS_STM32_U5_SECURE != 0)
#define NOXTLS_U5_HASH_BASE              ((uintptr_t)NOXTLS_U5_HASH_BASE_S)
#define NOXTLS_U5_HASH_RCC_BASE          ((uintptr_t)NOXTLS_U5_RCC_BASE_S)
#elif defined(__ARM_FEATURE_CMSE) && (__ARM_FEATURE_CMSE == 3)
#define NOXTLS_U5_HASH_BASE              ((uintptr_t)NOXTLS_U5_HASH_BASE_S)
#define NOXTLS_U5_HASH_RCC_BASE          ((uintptr_t)NOXTLS_U5_RCC_BASE_S)
#else
#define NOXTLS_U5_HASH_BASE              ((uintptr_t)NOXTLS_U5_HASH_BASE_NS)
#define NOXTLS_U5_HASH_RCC_BASE          ((uintptr_t)NOXTLS_U5_RCC_BASE_NS)
#endif

static uint8_t s_u5_hash_ready;
static volatile uint32_t s_u5_hash_busy;

/**
 * @brief U5 hash try lock.
 * @internal
 * @return Operation result or status value.
 */
static int noxtls_u5_hash_try_lock(void)
{
#if defined(__GNUC__) || defined(__clang__)
    return (__atomic_exchange_n(&s_u5_hash_busy, 1u, __ATOMIC_ACQUIRE) == 0u) ? 1 : 0;
#else
    if(s_u5_hash_busy != 0u) {
        return 0;
    }
    s_u5_hash_busy = 1u;
    return 1;
#endif
}

/**
 * @brief U5 hash unlock.
 * @internal
 */
static void noxtls_u5_hash_unlock(void)
{
#if defined(__GNUC__) || defined(__clang__)
    __atomic_store_n(&s_u5_hash_busy, 0u, __ATOMIC_RELEASE);
#else
    s_u5_hash_busy = 0u;
#endif
}

/**
 * @brief U5 hash load le32.
 * @internal
 * @param src Parameter src.
 * @return Operation result or status value.
 */
static uint32_t noxtls_u5_hash_load_le32(const uint8_t *src)
{
    return ((uint32_t)src[0]) |
           ((uint32_t)src[1] << 8u) |
           ((uint32_t)src[2] << 16u) |
           ((uint32_t)src[3] << 24u);
}

/**
 * @brief U5 hash enable clock.
 * @internal
 */
static void noxtls_u5_hash_enable_clock(void)
{
    volatile uint32_t readback;

    if(s_u5_hash_ready != 0u) {
        return;
    }

    NOXTLS_U5_HASH_REG32(NOXTLS_U5_HASH_RCC_BASE + NOXTLS_U5_RCC_AHB2ENR1_OFF) |= NOXTLS_U5_RCC_HASHEN;
    readback = NOXTLS_U5_HASH_REG32(NOXTLS_U5_HASH_RCC_BASE + NOXTLS_U5_RCC_AHB2ENR1_OFF);
    (void)readback;

    NOXTLS_U5_HASH_REG32(NOXTLS_U5_HASH_RCC_BASE + NOXTLS_U5_RCC_AHB2RSTR1_OFF) |= NOXTLS_U5_RCC_HASHRST;
    readback = NOXTLS_U5_HASH_REG32(NOXTLS_U5_HASH_RCC_BASE + NOXTLS_U5_RCC_AHB2RSTR1_OFF);
    (void)readback;

    NOXTLS_U5_HASH_REG32(NOXTLS_U5_HASH_RCC_BASE + NOXTLS_U5_RCC_AHB2RSTR1_OFF) &= ~NOXTLS_U5_RCC_HASHRST;
    readback = NOXTLS_U5_HASH_REG32(NOXTLS_U5_HASH_RCC_BASE + NOXTLS_U5_RCC_AHB2RSTR1_OFF);
    (void)readback;

    s_u5_hash_ready = 1u;
}

/**
 * @brief U5 hash wait ready.
 * @internal
 * @return Operation result or status value.
 */
static int noxtls_u5_hash_wait_ready(void)
{
    uint32_t spins;

    for(spins = 0u; spins < NOXTLS_U5_HASH_POLL_LIMIT; spins += 1u) {
        uint32_t sr = NOXTLS_U5_HASH_REG32(NOXTLS_U5_HASH_BASE + NOXTLS_U5_HASH_SR_OFF);
        if((sr & NOXTLS_U5_HASH_SR_READY_MASK) == NOXTLS_U5_HASH_SR_DINIS) {
            return 1;
        }
    }
    return 0;
}

/**
 * @brief Stm32 hash core sha256 blocks.
 * @param ctx Parameter ctx.
 * @param input Parameter input.
 * @param block_count Parameter block_count.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_stm32_hash_core_sha256_blocks(noxtls_sha_ctx_t *ctx,
                                                      const uint8_t *input,
                                                      uint32_t block_count)
{
    volatile uint32_t *din_reg = (volatile uint32_t *)(NOXTLS_U5_HASH_BASE + NOXTLS_U5_HASH_DIN_OFF);
    volatile uint32_t *csr_h = (volatile uint32_t *)(NOXTLS_U5_HASH_BASE + NOXTLS_U5_HASH_CSR_OFF +
                                                     (NOXTLS_U5_HASH_CSR_H_IDX * 4u));
    volatile uint32_t *csr_w = (volatile uint32_t *)(NOXTLS_U5_HASH_BASE + NOXTLS_U5_HASH_CSR_OFF +
                                                     (NOXTLS_U5_HASH_CSR_W_IDX * 4u));
    uint32_t b;
    uint32_t i;
    uint32_t cr_init;

    if((ctx == NULL) || (input == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((ctx->algo != NOXTLS_HASH_SHA_256) && (ctx->algo != NOXTLS_HASH_SHA_224)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if(block_count == 0u) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if(block_count > (UINT32_MAX / 64u)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if(noxtls_u5_hash_try_lock() == 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    noxtls_u5_hash_enable_clock();

    /* SHA-224 and SHA-256 share the identical compression function; only the IV
     * differs. Initialize in SHA-256 + 8-bit swap mode and inject ctx->h[0..7]. */
    cr_init = NOXTLS_U5_HASH_CR_ALGO_SHA256 | NOXTLS_U5_HASH_CR_DATATYPE_8B | NOXTLS_U5_HASH_CR_INIT;
    NOXTLS_U5_HASH_REG32(NOXTLS_U5_HASH_BASE + NOXTLS_U5_HASH_CR_OFF) = cr_init;

    if((ctx->algo != NOXTLS_HASH_SHA_256) || (ctx->u.md32.length != 0u)) {
        for(i = 0u; i < 8u; i += 1u) {
            uint32_t hv = ctx->u.md32.h[i];
            csr_h[i] = hv;
            csr_w[i] = hv;
        }
    }

    /* Block 0: FIFO accepts 17 words after INIT (16 words of block 0 + trigger word). */
    for(i = 0u; i < 16u; i += 1u) {
        *din_reg = noxtls_u5_hash_load_le32(&input[(size_t)i * 4u]);
    }
    if(block_count > 1u) {
        *din_reg = noxtls_u5_hash_load_le32(&input[64u]);
    } else {
        *din_reg = 0u;
    }
    if(noxtls_u5_hash_wait_ready() == 0) {
        NOXTLS_U5_HASH_REG32(NOXTLS_U5_HASH_BASE + NOXTLS_U5_HASH_CR_OFF) = cr_init;
        noxtls_u5_hash_unlock();
        return NOXTLS_RETURN_TIMEOUT;
    }

    /* Remaining blocks: word 0 of block b is already in the FIFO; write words 1..15
     * plus word 0 of block (b + 1) (or trailing dummy word on the final block). */
    for(b = 1u; b < block_count; b += 1u) {
        const uint8_t *blk = &input[(size_t)b * 64u];
        for(i = 1u; i < 16u; i += 1u) {
            *din_reg = noxtls_u5_hash_load_le32(&blk[(size_t)i * 4u]);
        }
        if((b + 1u) < block_count) {
            *din_reg = noxtls_u5_hash_load_le32(&blk[64u]);
        } else {
            *din_reg = 0u;
        }
        if(noxtls_u5_hash_wait_ready() == 0) {
            NOXTLS_U5_HASH_REG32(NOXTLS_U5_HASH_BASE + NOXTLS_U5_HASH_CR_OFF) = cr_init;
            noxtls_u5_hash_unlock();
            return NOXTLS_RETURN_TIMEOUT;
        }
    }

    for(i = 0u; i < 8u; i += 1u) {
        ctx->u.md32.h[i] = csr_h[i];
    }

    /* Wipe internal HASH FIFO and state registers before releasing the peripheral. */
    NOXTLS_U5_HASH_REG32(NOXTLS_U5_HASH_BASE + NOXTLS_U5_HASH_CR_OFF) = cr_init;
    s_stm32_hash_hw_blocks += block_count;
    noxtls_u5_hash_unlock();
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Stm32 hash core sha256 round.
 * @param ctx Parameter ctx.
 * @param input Parameter input.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_stm32_hash_core_sha256_round(noxtls_sha_ctx_t *ctx,
                                                     const uint8_t *input)
{
    return noxtls_stm32_hash_core_sha256_blocks(ctx, input, 1u);
}

/**
 * @brief Stm32 hash core sha256 update.
 * @param ctx Parameter ctx.
 * @param data Parameter data.
 * @param len Parameter len.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_stm32_hash_core_sha256_update(noxtls_sha_ctx_t *ctx,
                                                      const uint8_t *data,
                                                      uint32_t len)
{
    /* cppcheck-suppress selfAssignment ; MISRA 8.13: marks the non-const parameter as used */
    if (ctx != NULL) {
        ctx->algo = ctx->algo;
    }
    (void)data;
    (void)len;
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

/**
 * @brief Stm32 hash core sha256 finish.
 * @param ctx Parameter ctx.
 * @param hash Parameter hash.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_stm32_hash_core_sha256_finish(noxtls_sha_ctx_t *ctx,
                                                      uint8_t *hash)
{
    /* cppcheck-suppress selfAssignment ; MISRA 8.13: marks the non-const parameter as used */
    if (ctx != NULL) {
        ctx->algo = ctx->algo;
    }
    (void)hash;
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

/**
 * @brief Stm32 hash core sha256 release.
 * @param ctx Parameter ctx.
 */
void noxtls_stm32_hash_core_sha256_release(const void *ctx)
{
    (void)ctx;
}

/**
 * @brief Stm32 hash core hmac sha256.
 * @param algo Parameter algo.
 * @param key Parameter key.
 * @param key_len Parameter key_len.
 * @param data Parameter data.
 * @param data_len Parameter data_len.
 * @param mac Parameter mac.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_stm32_hash_core_hmac_sha256(noxtls_hash_algos_t algo,
                                                    const uint8_t *key,
                                                    uint32_t key_len,
                                                    const uint8_t *data,
                                                    uint32_t data_len,
                                                    uint8_t *mac)
{
    (void)algo;
    (void)key;
    (void)key_len;
    (void)data;
    (void)data_len;
    (void)mac;
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

#else /* !NOXTLS_STM32_FAMILY_U5 */

#if defined(NOXTLS_STM32_F2_HAS_CRYP) || defined(NOXTLS_STM32_F4_HAS_CRYP) || \
    defined(NOXTLS_STM32_F7_HAS_CRYP) || defined(NOXTLS_STM32_H7_HAS_CRYP_HASH) || \
    defined(NOXTLS_STM32H7_FORCE_CRYP_HASH)
#define NOXTLS_STM32_HW_HASH_AVAILABLE 1
#else
#define NOXTLS_STM32_HW_HASH_AVAILABLE 0
#endif

#if NOXTLS_STM32_HW_HASH_AVAILABLE

#if defined(NOXTLS_STM32_H7_HAS_CRYP_HASH) || defined(NOXTLS_STM32H7_FORCE_CRYP_HASH)
#define NOXTLS_STM32_HASH_BASE         0x48021400u
#define NOXTLS_STM32_HASH_RCC_AHB2ENR  0x580244DCu
#define NOXTLS_STM32_HASH_RCC_AHB2RSTR 0x5802447Cu
#else
#define NOXTLS_STM32_HASH_BASE         0x50060400u
#define NOXTLS_STM32_HASH_RCC_AHB2ENR  0x40023834u
#define NOXTLS_STM32_HASH_RCC_AHB2RSTR 0x40023814u
#endif

#define NOXTLS_STM32_HASH_RCC_BIT      (1u << 5)

#define NOXTLS_HASH_CR_OFF             0x00u
#define NOXTLS_HASH_DIN_OFF            0x04u
#define NOXTLS_HASH_STR_OFF            0x08u
#define NOXTLS_HASH_SR_OFF             0x24u
#define NOXTLS_HASH_HR_OFF             0x310u

#define NOXTLS_HASH_CR_INIT            (1u << 2)
#define NOXTLS_HASH_CR_DATATYPE_8B     (2u << 4)
#define NOXTLS_HASH_CR_MODE_HMAC       (1u << 6)
#define NOXTLS_HASH_CR_LKEY            (1u << 16)
#define NOXTLS_HASH_CR_ALGO_SHA224     (1u << 18)
#define NOXTLS_HASH_CR_ALGO_SHA256     ((1u << 18) | (1u << 7))
#define NOXTLS_HASH_STR_DCAL           (1u << 8)
#define NOXTLS_HASH_SR_DINIS           (1u << 0)
#define NOXTLS_HASH_SR_DCIS            (1u << 1)
#define NOXTLS_HASH_SR_BUSY            (1u << 3)
#define NOXTLS_HASH_POLL_LIMIT         1000000u

#define NOXTLS_HASH_REG32(addr)        (*(volatile uint32_t *)(uintptr_t)(addr))

static const uint32_t s_sha256_iv[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
};

static const uint32_t s_sha224_iv[8] = {
    0xc1059ed8u, 0x367cd507u, 0x3070dd17u, 0xf70e5939u,
    0xffc00b31u, 0x68581511u, 0x64f98fa7u, 0xbefa4fa4u
};

static const noxtls_sha_ctx_t *s_hash_owner;
static uint64_t s_hash_hw_bytes;
static uint8_t s_hash_hw_pending;
static noxtls_hash_algos_t s_hash_algo;
static int8_t s_hash_ip_state;

/**
 * @brief Hash load le32.
 * @internal
 * @param src Parameter src.
 * @return Operation result or status value.
 */
static inline uint32_t noxtls_hash_load_le32(const uint8_t *src)
{
    uint32_t val;
    (void)memcpy(&val, src, sizeof(val));
    return val;
}

/**
 * @brief Hash store be32.
 * @internal
 * @param dst Parameter dst.
 * @param val Parameter val.
 */
static inline void noxtls_hash_store_be32(uint8_t *dst, uint32_t val)
{
    dst[0] = (uint8_t)(val >> 24);
    dst[1] = (uint8_t)(val >> 16);
    dst[2] = (uint8_t)(val >> 8U);
    dst[3] = (uint8_t)(val);
}

/**
 * @brief Hash words equal.
 * @internal
 * @param a Parameter a.
 * @param b Parameter b.
 * @return Operation result or status value.
 */
static int noxtls_hash_words_equal(const uint32_t a[8], const uint32_t b[8])
{
    uint32_t i;
    for(i = 0u; i < 8u; i += 1U) {
        if(a[i] != b[i]) {
            return 0;
        }
    }
    return 1;
}

/**
 * @brief Hash wait sr.
 * @internal
 * @param mask Parameter mask.
 * @return Operation result or status value.
 */
static int noxtls_hash_wait_sr(uint32_t mask)
{
    uint32_t i;
    for(i = 0u; i < NOXTLS_HASH_POLL_LIMIT; i += 1U) {
        if((NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_BASE + NOXTLS_HASH_SR_OFF) & mask) == mask) {
            return 1;
        }
    }
    return 0;
}

/**
 * @brief Stm32 hash ip present.
 * @internal
 * @return Operation result or status value.
 */
static int noxtls_stm32_hash_ip_present(void)
{
    volatile uint32_t readback;
    uint32_t probe;

    if(s_hash_ip_state != 0) {
        return (s_hash_ip_state > 0) ? 1 : 0;
    }

    NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_RCC_AHB2ENR) |= NOXTLS_STM32_HASH_RCC_BIT;
    readback = NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_RCC_AHB2ENR);
    (void)readback;

    NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_RCC_AHB2RSTR) |= NOXTLS_STM32_HASH_RCC_BIT;
    readback = NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_RCC_AHB2RSTR);
    (void)readback;
    NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_RCC_AHB2RSTR) &= ~NOXTLS_STM32_HASH_RCC_BIT;
    readback = NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_RCC_AHB2RSTR);
    (void)readback;

    /* Probe RW NBLW field in HASH_STR (bits 4:0) to detect fuse-disabled parts. */
    NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_BASE + NOXTLS_HASH_STR_OFF) = 0x18u;
    probe = NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_BASE + NOXTLS_HASH_STR_OFF) & 0x1Fu;
    NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_BASE + NOXTLS_HASH_STR_OFF) = 0u;
    s_hash_ip_state = (probe == 0x18u) ? (int8_t)1 : (int8_t)-1;
    return (s_hash_ip_state > 0) ? 1 : 0;
}

/**
 * @brief Hash algo bits.
 * @internal
 * @param algo Parameter algo.
 * @return Operation result or status value.
 */
static uint32_t noxtls_hash_algo_bits(noxtls_hash_algos_t algo)
{
    return (algo == NOXTLS_HASH_SHA_224) ? NOXTLS_HASH_CR_ALGO_SHA224 : NOXTLS_HASH_CR_ALGO_SHA256;
}

/**
 * @brief Hash is fresh ctx.
 * @internal
 * @param ctx Parameter ctx.
 * @return Operation result or status value.
 */
static int noxtls_hash_is_fresh_ctx(const noxtls_sha_ctx_t *ctx)
{
    const uint32_t *iv;

    if(ctx->u.md32.length != 0ULL) {
        return 0;
    }
    if(ctx->algo == NOXTLS_HASH_SHA_256) {
        iv = s_sha256_iv;
    } else if(ctx->algo == NOXTLS_HASH_SHA_224) {
        iv = s_sha224_iv;
    } else {
        return 0;
    }
    return noxtls_hash_words_equal(ctx->u.md32.h, iv);
}

/**
 * @brief Hash feed block.
 * @internal
 * @param block Parameter block.
 * @return Operation result or status value.
 */
static noxtls_return_t noxtls_hash_feed_block(const uint8_t block[64])
{
    uint32_t i;

    if(s_hash_hw_pending != 0u) {
        /* 17th word triggers compression of the previous 16-word block. */
        NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_BASE + NOXTLS_HASH_DIN_OFF) = noxtls_hash_load_le32(&block[0]);
        if(noxtls_hash_wait_sr(NOXTLS_HASH_SR_DINIS) == 0) {
            return NOXTLS_RETURN_TIMEOUT;
        }
        for(i = 1u; i < 16u; i += 1U) {
            NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_BASE + NOXTLS_HASH_DIN_OFF) =
                noxtls_hash_load_le32(&block[i * 4u]);
        }
    } else {
        for(i = 0u; i < 16u; i += 1U) {
            NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_BASE + NOXTLS_HASH_DIN_OFF) =
                noxtls_hash_load_le32(&block[i * 4u]);
        }
        s_hash_hw_pending = 1u;
    }
    s_stm32_hash_hw_blocks += 1u;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Hash abort hw.
 * @internal
 */
static void noxtls_hash_abort_hw(void)
{
    s_hash_owner = NULL;
    s_hash_hw_bytes = 0ULL;
    s_hash_hw_pending = 0u;
    NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_BASE + NOXTLS_HASH_CR_OFF) =
        NOXTLS_HASH_CR_ALGO_SHA256 | NOXTLS_HASH_CR_DATATYPE_8B | NOXTLS_HASH_CR_INIT;
}

/**
 * @brief Stm32 hash core sha256 update.
 * @param ctx Parameter ctx.
 * @param data Parameter data.
 * @param len Parameter len.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_stm32_hash_core_sha256_update(noxtls_sha_ctx_t *ctx,
                                                      const uint8_t *data,
                                                      uint32_t len)
{
    uint32_t offset = 0u;
    uint32_t in_left = len;
    noxtls_return_t rc;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if((ctx->algo != NOXTLS_HASH_SHA_256) && (ctx->algo != NOXTLS_HASH_SHA_224)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if((data == NULL) || (len == 0u)) {
        return (s_hash_owner == ctx) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if(noxtls_stm32_hash_ip_present() == 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    if(s_hash_owner == NULL) {
        if(noxtls_hash_is_fresh_ctx(ctx) == 0) {
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
        /* Defer hardware claim until at least one full 64-byte block arrives;
         * short (<64B) messages run one-shot in finish() with zero lock hold. */
        if(((uint32_t)ctx->u.md32.data_len + len) < 64u) {
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
        NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_BASE + NOXTLS_HASH_CR_OFF) =
            noxtls_hash_algo_bits(ctx->algo) | NOXTLS_HASH_CR_DATATYPE_8B | NOXTLS_HASH_CR_INIT;
        s_hash_owner = ctx;
        s_hash_hw_bytes = 0ULL;
        s_hash_hw_pending = 0u;
        s_hash_algo = ctx->algo;
    } else if((s_hash_owner != ctx) || (s_hash_hw_bytes != ctx->u.md32.length) || (s_hash_algo != ctx->algo)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    } else {
        /* Active owner continuing stream. */
    }

    if(ctx->u.md32.data_len > 0u) {
        uint32_t take = 64u - (uint32_t)ctx->u.md32.data_len;
        if(take > in_left) {
            take = in_left;
        }
        noxtls_copy_u8(&ctx->u.md32.data[ctx->u.md32.data_len],
                       sizeof(ctx->u.md32.data) - (size_t)ctx->u.md32.data_len,
                       data, (size_t)take);
        ctx->u.md32.data_len = (uint8_t)(ctx->u.md32.data_len + take);
        offset += take;
        in_left -= take;
        if(ctx->u.md32.data_len == 64u) {
            rc = noxtls_hash_feed_block(ctx->u.md32.data);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                noxtls_hash_abort_hw();
                return rc;
            }
            ctx->u.md32.length += 64ULL;
            s_hash_hw_bytes += 64ULL;
            ctx->u.md32.data_len = 0u;
        }
    }

    while(in_left >= 64u) {
        rc = noxtls_hash_feed_block(&data[offset]);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_hash_abort_hw();
            return rc;
        }
        ctx->u.md32.length += 64ULL;
        s_hash_hw_bytes += 64ULL;
        offset += 64u;
        in_left -= 64u;
    }

    if(in_left > 0u) {
        noxtls_copy_u8(ctx->u.md32.data, sizeof(ctx->u.md32.data), &data[offset], (size_t)in_left);
        ctx->u.md32.data_len = (uint8_t)in_left;
    }

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Stm32 hash core sha256 finish.
 * @param ctx Parameter ctx.
 * @param hash Parameter hash.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_stm32_hash_core_sha256_finish(noxtls_sha_ctx_t *ctx,
                                                      uint8_t *hash)
{
    uint32_t used;
    uint32_t rem_bits = 0u;
    uint32_t nout;
    uint32_t i;

    if((ctx == NULL) || (hash == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((ctx->algo != NOXTLS_HASH_SHA_256) && (ctx->algo != NOXTLS_HASH_SHA_224)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if(noxtls_stm32_hash_ip_present() == 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    used = (uint32_t)ctx->u.md32.data_len;
    if(used >= 64u) {
        if(s_hash_owner == ctx) {
            noxtls_hash_abort_hw();
        }
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    if(s_hash_owner == ctx) {
        if((s_hash_hw_bytes != ctx->u.md32.length) || (s_hash_algo != ctx->algo)) {
            noxtls_hash_abort_hw();
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
    } else if((s_hash_owner == NULL) && (noxtls_hash_is_fresh_ctx(ctx) != 0)) {
        /* One-shot short message (<64 bytes, including empty message). */
        NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_BASE + NOXTLS_HASH_CR_OFF) =
            noxtls_hash_algo_bits(ctx->algo) | NOXTLS_HASH_CR_DATATYPE_8B | NOXTLS_HASH_CR_INIT;
        s_hash_owner = ctx;
        s_hash_hw_bytes = 0ULL;
        s_hash_hw_pending = 0u;
        s_hash_algo = ctx->algo;
    } else {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    if(used > 0u) {
        uint8_t padded[64];
        uint32_t nwords = (used + 3u) / 4u;

        noxtls_secure_zero(padded, sizeof(padded));
        noxtls_copy_u8(padded, sizeof(padded), ctx->u.md32.data, (size_t)used);

        if(s_hash_hw_pending != 0u) {
            NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_BASE + NOXTLS_HASH_DIN_OFF) = noxtls_hash_load_le32(&padded[0]);
            if(noxtls_hash_wait_sr(NOXTLS_HASH_SR_DINIS) == 0) {
                noxtls_secure_zero(padded, sizeof(padded));
                noxtls_hash_abort_hw();
                return NOXTLS_RETURN_TIMEOUT;
            }
            for(i = 1u; i < nwords; i += 1U) {
                NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_BASE + NOXTLS_HASH_DIN_OFF) =
                    noxtls_hash_load_le32(&padded[i * 4u]);
            }
        } else {
            for(i = 0u; i < nwords; i += 1U) {
                NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_BASE + NOXTLS_HASH_DIN_OFF) =
                    noxtls_hash_load_le32(&padded[i * 4u]);
            }
        }
        noxtls_secure_zero(padded, sizeof(padded));
        rem_bits = (used & 3u) * 8u;
    }

    /* RM0090 §24.5.3: program NBLW first, then assert DCAL in a second write. */
    NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_BASE + NOXTLS_HASH_STR_OFF) = rem_bits;
    NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_BASE + NOXTLS_HASH_STR_OFF) |= NOXTLS_HASH_STR_DCAL;

    if(noxtls_hash_wait_sr(NOXTLS_HASH_SR_DCIS) == 0) {
        noxtls_hash_abort_hw();
        return NOXTLS_RETURN_TIMEOUT;
    }

    nout = (ctx->algo == NOXTLS_HASH_SHA_224) ? 7u : 8u;
    for(i = 0u; i < nout; i += 1U) {
        uint32_t w = NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_BASE + NOXTLS_HASH_HR_OFF + (i * 4u));
        ctx->u.md32.h[i] = w;
        noxtls_hash_store_be32(&hash[i * 4u], w);
    }

    noxtls_secure_zero(ctx->u.md32.data, sizeof(ctx->u.md32.data));
    ctx->u.md32.data_len = 0u;
    s_hash_owner = NULL;
    s_hash_hw_bytes = 0ULL;
    s_hash_hw_pending = 0u;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Hash wait sr val.
 * @internal
 * @param mask Parameter mask.
 * @param value Parameter value.
 * @return Operation result or status value.
 */
static int noxtls_hash_wait_sr_val(uint32_t mask, uint32_t value)
{
    uint32_t i;
    for(i = 0u; i < NOXTLS_HASH_POLL_LIMIT; i += 1U) {
        if((NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_BASE + NOXTLS_HASH_SR_OFF) & mask) == value) {
            return 1;
        }
    }
    return 0;
}

/**
 * @brief Hash feed stream and dcal.
 * @internal
 * @param buf Parameter buf.
 * @param len Parameter len.
 * @return Operation result or status value.
 */
static noxtls_return_t noxtls_hash_feed_stream_and_dcal(const uint8_t *buf, uint32_t len)
{
    uint32_t off = 0u;
    uint32_t pending = 0u;
    uint32_t i;

    while((off + 64u) <= len) {
        if(pending != 0u) {
            NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_BASE + NOXTLS_HASH_DIN_OFF) = noxtls_hash_load_le32(&buf[off]);
            if(noxtls_hash_wait_sr(NOXTLS_HASH_SR_DINIS) == 0) {
                return NOXTLS_RETURN_TIMEOUT;
            }
            for(i = 1u; i < 16u; i += 1U) {
                NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_BASE + NOXTLS_HASH_DIN_OFF) =
                    noxtls_hash_load_le32(&buf[off + (i * 4u)]);
            }
        } else {
            for(i = 0u; i < 16u; i += 1U) {
                NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_BASE + NOXTLS_HASH_DIN_OFF) =
                    noxtls_hash_load_le32(&buf[off + (i * 4u)]);
            }
            pending = 1u;
        }
        off += 64u;
    }

    if(off < len) {
        uint32_t rem = len - off;
        uint32_t nwords = (rem + 3u) / 4u;
        uint8_t padded[64];

        noxtls_secure_zero(padded, sizeof(padded));
        noxtls_copy_u8(padded, sizeof(padded), &buf[off], (size_t)rem);

        if(pending != 0u) {
            NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_BASE + NOXTLS_HASH_DIN_OFF) = noxtls_hash_load_le32(&padded[0]);
            if(noxtls_hash_wait_sr(NOXTLS_HASH_SR_DINIS) == 0) {
                noxtls_secure_zero(padded, sizeof(padded));
                return NOXTLS_RETURN_TIMEOUT;
            }
            for(i = 1u; i < nwords; i += 1U) {
                NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_BASE + NOXTLS_HASH_DIN_OFF) =
                    noxtls_hash_load_le32(&padded[i * 4u]);
            }
        } else {
            for(i = 0u; i < nwords; i += 1U) {
                NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_BASE + NOXTLS_HASH_DIN_OFF) =
                    noxtls_hash_load_le32(&padded[i * 4u]);
            }
        }
        noxtls_secure_zero(padded, sizeof(padded));
    }

    NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_BASE + NOXTLS_HASH_STR_OFF) = (len & 3u) * 8u;
    NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_BASE + NOXTLS_HASH_STR_OFF) |= NOXTLS_HASH_STR_DCAL;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Stm32 hash core hmac sha256.
 * @param algo Parameter algo.
 * @param key Parameter key.
 * @param key_len Parameter key_len.
 * @param data Parameter data.
 * @param data_len Parameter data_len.
 * @param mac Parameter mac.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_stm32_hash_core_hmac_sha256(noxtls_hash_algos_t algo,
                                                    const uint8_t *key,
                                                    uint32_t key_len,
                                                    const uint8_t *data,
                                                    uint32_t data_len,
                                                    uint8_t *mac)
{
    uint32_t cr;
    uint32_t nout;
    uint32_t i;
    noxtls_return_t rc;

    if((key == NULL) || (mac == NULL) || ((data_len > 0u) && (data == NULL))) {
        return NOXTLS_RETURN_NULL;
    }
    if((algo != NOXTLS_HASH_SHA_256) && (algo != NOXTLS_HASH_SHA_224)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if((s_hash_owner != NULL) || (noxtls_stm32_hash_ip_present() == 0)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    /* Native RM0090 §24.3.4 hardware HMAC mode (inner key -> msg -> outer key). */
    cr = noxtls_hash_algo_bits(algo) | NOXTLS_HASH_CR_DATATYPE_8B | NOXTLS_HASH_CR_MODE_HMAC;
    if(key_len > 64u) {
        cr |= NOXTLS_HASH_CR_LKEY;
    }
    NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_BASE + NOXTLS_HASH_CR_OFF) = cr | NOXTLS_HASH_CR_INIT;

    rc = noxtls_hash_feed_stream_and_dcal(key, key_len);
    if((rc != NOXTLS_RETURN_SUCCESS) ||
       (noxtls_hash_wait_sr_val(NOXTLS_HASH_SR_DINIS | NOXTLS_HASH_SR_BUSY, NOXTLS_HASH_SR_DINIS) == 0)) {
        noxtls_hash_abort_hw();
        return NOXTLS_RETURN_TIMEOUT;
    }

    rc = noxtls_hash_feed_stream_and_dcal((data_len > 0u) ? data : key, data_len);
    if((rc != NOXTLS_RETURN_SUCCESS) ||
       (noxtls_hash_wait_sr_val(NOXTLS_HASH_SR_DINIS | NOXTLS_HASH_SR_BUSY, NOXTLS_HASH_SR_DINIS) == 0)) {
        noxtls_hash_abort_hw();
        return NOXTLS_RETURN_TIMEOUT;
    }

    rc = noxtls_hash_feed_stream_and_dcal(key, key_len);
    if((rc != NOXTLS_RETURN_SUCCESS) || (noxtls_hash_wait_sr(NOXTLS_HASH_SR_DCIS) == 0)) {
        noxtls_hash_abort_hw();
        return NOXTLS_RETURN_TIMEOUT;
    }

    nout = (algo == NOXTLS_HASH_SHA_224) ? 7u : 8u;
    for(i = 0u; i < nout; i += 1U) {
        noxtls_hash_store_be32(&mac[i * 4u],
                               NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_BASE + NOXTLS_HASH_HR_OFF + (i * 4u)));
    }

    /* Reset HASH core so key material does not remain in internal HMAC registers. */
    NOXTLS_HASH_REG32(NOXTLS_STM32_HASH_BASE + NOXTLS_HASH_CR_OFF) =
        NOXTLS_HASH_CR_ALGO_SHA256 | NOXTLS_HASH_CR_DATATYPE_8B | NOXTLS_HASH_CR_INIT;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Stm32 hash core sha256 release.
 * @param ctx Parameter ctx.
 */
void noxtls_stm32_hash_core_sha256_release(const void *ctx)
{
    if((ctx != NULL) && ((const void *)s_hash_owner == ctx)) {
        noxtls_hash_abort_hw();
    }
}

#else /* !NOXTLS_STM32_HW_HASH_AVAILABLE */

/**
 * @brief Stm32 hash core sha256 update.
 * @param ctx Parameter ctx.
 * @param data Parameter data.
 * @param len Parameter len.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_stm32_hash_core_sha256_update(noxtls_sha_ctx_t *ctx,
                                                      const uint8_t *data,
                                                      uint32_t len)
{
    /* cppcheck-suppress selfAssignment ; MISRA 8.13: marks the non-const parameter as used */
    if (ctx != NULL) {
        ctx->algo = ctx->algo;
    }
    (void)data;
    (void)len;
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

/**
 * @brief Stm32 hash core sha256 finish.
 * @param ctx Parameter ctx.
 * @param hash Parameter hash.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_stm32_hash_core_sha256_finish(noxtls_sha_ctx_t *ctx,
                                                      uint8_t *hash)
{
    /* cppcheck-suppress selfAssignment ; MISRA 8.13: marks the non-const parameter as used */
    if (ctx != NULL) {
        ctx->algo = ctx->algo;
    }
    (void)hash;
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

/**
 * @brief Stm32 hash core sha256 release.
 * @param ctx Parameter ctx.
 */
void noxtls_stm32_hash_core_sha256_release(const void *ctx)
{
    (void)ctx;
}

/**
 * @brief Stm32 hash core hmac sha256.
 * @param algo Parameter algo.
 * @param key Parameter key.
 * @param key_len Parameter key_len.
 * @param data Parameter data.
 * @param data_len Parameter data_len.
 * @param mac Parameter mac.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_stm32_hash_core_hmac_sha256(noxtls_hash_algos_t algo,
                                                    const uint8_t *key,
                                                    uint32_t key_len,
                                                    const uint8_t *data,
                                                    uint32_t data_len,
                                                    uint8_t *mac)
{
    (void)algo;
    (void)key;
    (void)key_len;
    (void)data;
    (void)data_len;
    (void)mac;
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

#endif /* NOXTLS_STM32_HW_HASH_AVAILABLE */

/* Per-block hooks return NOT_SUPPORTED so fallback contexts use NoxTLS's fast Thumb-2 ASM. */
/**
 * @brief Stm32 hash core sha256 round.
 * @param ctx Parameter ctx.
 * @param input Parameter input.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_stm32_hash_core_sha256_round(noxtls_sha_ctx_t *ctx,
                                                     const uint8_t *input)
{
    /* cppcheck-suppress selfAssignment ; MISRA 8.13: marks the non-const parameter as used */
    if (ctx != NULL) {
        ctx->algo = ctx->algo;
    }
    (void)input;
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

/**
 * @brief Stm32 hash core sha256 blocks.
 * @param ctx Parameter ctx.
 * @param input Parameter input.
 * @param block_count Parameter block_count.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_stm32_hash_core_sha256_blocks(noxtls_sha_ctx_t *ctx,
                                                      const uint8_t *input,
                                                      uint32_t block_count)
{
    /* cppcheck-suppress selfAssignment ; MISRA 8.13: marks the non-const parameter as used */
    if (ctx != NULL) {
        ctx->algo = ctx->algo;
    }
    (void)input;
    (void)block_count;
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

#endif /* NOXTLS_STM32_FAMILY_U5 */

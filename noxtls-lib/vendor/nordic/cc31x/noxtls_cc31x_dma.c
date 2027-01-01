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
* File:    noxtls_cc31x_dma.c
* Summary: Clean-room Nordic CryptoCell-310 / 312 bulk DMA AES & SHA-256 driver
*
*****************************************************************************/

/**
 * @file noxtls_cc31x_dma.c
 * @brief Clean-room register-level DMA driver for ARM TrustZone CryptoCell-310
 *        (nRF52840) and CryptoCell-312 (nRF5340) AES and SHA-224/256 engines.
 *
 * Uses only published ARM CryptoCell-310/312 and Nordic SoC register contracts.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "noxtls_cc31x_dma.h"
#include "noxtls_cc31x_regs.h"
#include "noxtls_common.h"
#include "noxtls_ct.h"

/** @brief Aligned stack SRAM bounce buffer size (multiple of 64 bytes for SHA-256 & AES). */
#define CC31X_BOUNCE_BYTES      512U
#define CC31X_BOUNCE_WORDS      (CC31X_BOUNCE_BYTES / 4U)
#define CC31X_AES_BLOCK_WORDS   (NOXTLS_CC31X_AES_BLOCK_BYTES / 4U)
#define CC31X_MAX_KEY_WORDS     8U

/* Shared peripheral ownership lock (also used by CC31x PKA). */
static volatile uint32_t s_cc31x_lock;
static uint32_t s_cc31x_aes_ops;
static uint32_t s_cc31x_sha256_blocks;

/**
 * @brief Nordic crypto try acquire.
 * @return Operation result or status value.
 */
int noxtls_nordic_crypto_try_acquire(void)
{
    int acquired = 0;

#if defined(__GNUC__) || defined(__clang__)
    if (__atomic_exchange_n(&s_cc31x_lock, 1U, __ATOMIC_ACQUIRE) == 0U) {
        acquired = 1;
    }
#else
    if (s_cc31x_lock == 0U) {
        s_cc31x_lock = 1U;
        acquired = 1;
    }
#endif
    return acquired;
}

/**
 * @brief Nordic crypto release.
 */
void noxtls_nordic_crypto_release(void)
{
#if defined(__GNUC__) || defined(__clang__)
    __atomic_store_n(&s_cc31x_lock, 0U, __ATOMIC_RELEASE);
#else
    s_cc31x_lock = 0U;
#endif
}

/**
 * @brief Cc31x dma aes op count.
 * @return Operation result or status value.
 */
uint32_t noxtls_cc31x_dma_aes_op_count(void)
{
    return s_cc31x_aes_ops;
}

/**
 * @brief Cc31x dma sha256 block count.
 * @return Operation result or status value.
 */
uint32_t noxtls_cc31x_dma_sha256_block_count(void)
{
    return s_cc31x_sha256_blocks;
}

/**
 * @brief Cc31x dma reset stats.
 */
void noxtls_cc31x_dma_reset_stats(void)
{
    s_cc31x_aes_ops = 0U;
    s_cc31x_sha256_blocks = 0U;
}

/* =========================================================================
 * MMIO helpers (real hardware vs host mock)
 * ========================================================================= */
#if defined(NOXTLS_CC31X_HOST_MOCK) && NOXTLS_CC31X_HOST_MOCK
/**
 * @brief Cc31x reg read.
 * @internal
 * @param offset Parameter offset.
 * @return Operation result or status value.
 */
static uint32_t cc31x_reg_read(uint32_t offset)
{
    return noxtls_cc31x_dma_mock_read(offset);
}

/**
 * @brief Cc31x reg write.
 * @internal
 * @param offset Parameter offset.
 * @param val Parameter val.
 */
static void cc31x_reg_write(uint32_t offset, uint32_t val)
{
    noxtls_cc31x_dma_mock_write(offset, val);
}

/**
 * @brief Cc31x wrapper enable.
 * @internal
 * @param val Parameter val.
 */
static void cc31x_wrapper_enable(uint32_t val)
{
    noxtls_cc31x_dma_mock_wrapper_write(val);
}

/**
 * @brief Cc31x is sram range.
 * @internal
 * @param ptr Parameter ptr.
 * @param len Parameter len.
 * @return Operation result or status value.
 */
static uint8_t cc31x_is_sram_range(const void *ptr, uint32_t len)
{
    return noxtls_cc31x_dma_mock_is_sram(ptr, len);
}

/**
 * @brief Cc31x dmb.
 * @internal
 */
static void cc31x_dmb(void)
{
    /* No-op under host mock. */
}
#else
/**
 * @brief Cc31x reg read.
 * @internal
 * @param offset Parameter offset.
 * @return Operation result or status value.
 */
static inline uint32_t cc31x_reg_read(uint32_t offset)
{
    return *(volatile uint32_t *)(NOXTLS_CC31X_ENGINE_BASE + (uintptr_t)offset);
}

/**
 * @brief Cc31x reg write.
 * @internal
 * @param offset Parameter offset.
 * @param val Parameter val.
 */
static inline void cc31x_reg_write(uint32_t offset, uint32_t val)
{
    *(volatile uint32_t *)(NOXTLS_CC31X_ENGINE_BASE + (uintptr_t)offset) = val;
}

/**
 * @brief Cc31x wrapper enable.
 * @internal
 * @param val Parameter val.
 */
static inline void cc31x_wrapper_enable(uint32_t val)
{
    *(volatile uint32_t *)(NOXTLS_CC31X_WRAPPER_BASE + (uintptr_t)NOXTLS_CC31X_WRAPPER_ENABLE_OFF) = val;
}

/**
 * @brief Cc31x is sram range.
 * @internal
 * @param ptr Parameter ptr.
 * @param len Parameter len.
 * @return Operation result or status value.
 */
static inline uint8_t cc31x_is_sram_range(const void *ptr, uint32_t len)
{
    uintptr_t addr = (uintptr_t)ptr;
    uint8_t ok = 0U;

    if ((addr >= NOXTLS_CC31X_SRAM_ADDR_MIN) && (addr < NOXTLS_CC31X_SRAM_ADDR_MAX)) {
        if ((uintptr_t)len <= (NOXTLS_CC31X_SRAM_ADDR_MAX - addr)) {
            ok = 1U;
        }
    }
    return ok;
}

/**
 * @brief Cc31x dmb.
 * @internal
 */
static inline void cc31x_dmb(void)
{
#if defined(__GNUC__) || defined(__clang__)
    __asm__ volatile("dmb" ::: "memory");
#endif
}
#endif

/**
 * @brief Cc31x load le32.
 * @internal
 * @param p Parameter p.
 * @return Operation result or status value.
 */
static uint32_t cc31x_load_le32(const uint8_t *p)
{
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8U) |
           ((uint32_t)p[2] << 16U) |
           ((uint32_t)p[3] << 24U);
}

/**
 * @brief Cc31x store le32.
 * @internal
 * @param p Parameter p.
 * @param v Parameter v.
 */
static void cc31x_store_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
    p[2] = (uint8_t)((v >> 16U) & 0xFFU);
    p[3] = (uint8_t)((v >> 24U) & 0xFFU);
}

/**
 * @brief Cc31x wait clear.
 * @internal
 * @param offset Parameter offset.
 * @return Operation result or status value.
 */
static uint8_t cc31x_wait_clear(uint32_t offset)
{
    uint32_t spin = 0U;
    uint8_t idle = 0U;

    for (spin = 0U; spin < NOXTLS_CC31X_DMA_TIMEOUT_SPINS; spin += 1U) {
        if (cc31x_reg_read(offset) == 0U) {
            idle = 1U;
            break;
        }
    }
    return idle;
}

/**
 * @brief Return 1 if [dst, dst+len) partially overlaps [src, src+len) with dst != src.
 */
static uint8_t cc31x_has_partial_overlap(const uint8_t *src, const uint8_t *dst, uint32_t len)
{
    uintptr_t s = (uintptr_t)src;
    uintptr_t d = (uintptr_t)dst;
    uint8_t overlap = 0U;

    if ((len > 0U) && (s != d)) {
        if ((d > s) && ((d - s) < (uintptr_t)len)) {
            overlap = 1U;
        } else if ((s > d) && ((s - d) < (uintptr_t)len)) {
            overlap = 1U;
        } else {
            /* Disjoint ranges. */
        }
    }
    return overlap;
}

/**
 * @brief Map AES key length (bytes) to CC31x NK_KEY0 encoding, or 0xFF if unsupported.
 */
static uint32_t cc31x_aes_nk(uint32_t key_len)
{
    uint32_t nk = 0xFFU;

    if (key_len == 16U) {
        nk = NOXTLS_CC31X_AES_NK_128;
    }
#if NOXTLS_CC31X_HAS_AES_192_256
    else if (key_len == 24U) {
        nk = NOXTLS_CC31X_AES_NK_192;
    } else if (key_len == 32U) {
        nk = NOXTLS_CC31X_AES_NK_256;
    }
#endif
    else {
        /* Unsupported key length on this CryptoCell variant. */
    }
    return nk;
}

/**
 * @brief Cc31x aes write key.
 * @internal
 * @param key Parameter key.
 * @param key_len Parameter key_len.
 */
static void cc31x_aes_write_key(const uint8_t *key, uint32_t key_len)
{
    uint32_t words = key_len / 4U;
    uint32_t i = 0U;

    /* Must be written in strictly ascending register order starting at AES_KEY_0[0]. */
    for (i = 0U; i < words; i += 1U) {
        cc31x_reg_write(NOXTLS_CC31X_AES_KEY_0_BASE_OFF + (i * 4U),
                        cc31x_load_le32(&key[i * 4U]));
    }
}

/**
 * @brief Cc31x aes write iv.
 * @internal
 * @param iv Parameter iv.
 */
static void cc31x_aes_write_iv(const uint8_t *iv)
{
    uint32_t i = 0U;

    for (i = 0U; i < CC31X_AES_BLOCK_WORDS; i += 1U) {
        uint32_t w = (iv != NULL) ? cc31x_load_le32(&iv[i * 4U]) : 0U;
        cc31x_reg_write(NOXTLS_CC31X_AES_IV_0_BASE_OFF + (i * 4U), w);
    }
}

/**
 * @brief Cc31x aes read iv.
 * @internal
 * @param out Parameter out.
 */
static void cc31x_aes_read_iv(uint8_t out[NOXTLS_CC31X_AES_BLOCK_BYTES])
{
    uint32_t i = 0U;

    for (i = 0U; i < CC31X_AES_BLOCK_WORDS; i += 1U) {
        uint32_t w = cc31x_reg_read(NOXTLS_CC31X_AES_IV_0_BASE_OFF + (i * 4U));
        cc31x_store_le32(&out[i * 4U], w);
    }
}

/**
 * @brief Cc31x aes write ctr.
 * @internal
 * @param ctr Parameter ctr.
 */
static void cc31x_aes_write_ctr(const uint8_t *ctr)
{
    uint32_t i = 0U;

    for (i = 0U; i < CC31X_AES_BLOCK_WORDS; i += 1U) {
        cc31x_reg_write(NOXTLS_CC31X_AES_CTR_BASE_OFF + (i * 4U),
                        cc31x_load_le32(&ctr[i * 4U]));
    }
}

/**
 * @brief Cc31x aes cleanup hw.
 * @internal
 */
static void cc31x_aes_cleanup_hw(void)
{
    uint32_t i = 0U;
#if NOXTLS_CC31X_HAS_AES_192_256
    const uint32_t key_words = CC31X_MAX_KEY_WORDS;
#else
    const uint32_t key_words = 4U;
#endif

    for (i = 0U; i < key_words; i += 1U) {
        cc31x_reg_write(NOXTLS_CC31X_AES_KEY_0_BASE_OFF + (i * 4U), 0U);
    }
    for (i = 0U; i < CC31X_AES_BLOCK_WORDS; i += 1U) {
        cc31x_reg_write(NOXTLS_CC31X_AES_IV_0_BASE_OFF + (i * 4U), 0U);
        cc31x_reg_write(NOXTLS_CC31X_AES_CTR_BASE_OFF + (i * 4U), 0U);
    }
    cc31x_reg_write(NOXTLS_CC31X_AES_REMAINING_OFF, 0U);
    cc31x_reg_write(NOXTLS_CC31X_AES_CONTROL_OFF, 0U);
    cc31x_reg_write(NOXTLS_CC31X_CRYPTO_CTL_OFF, NOXTLS_CC31X_CTL_MODE_BYPASS);
    cc31x_reg_write(NOXTLS_CC31X_AES_CLK_ENABLE_OFF, 0U);
    cc31x_reg_write(NOXTLS_CC31X_DMA_CLK_ENABLE_OFF, 0U);
}

/**
 * @brief Cc31x hash cleanup hw.
 * @internal
 */
static void cc31x_hash_cleanup_hw(void)
{
    uint32_t i = 0U;

    for (i = NOXTLS_CC31X_SHA256_STATE_WORDS; i > 0U; i -= 1U) {
        cc31x_reg_write(NOXTLS_CC31X_HASH_H_BASE_OFF + ((i - 1U) * 4U), 0U);
    }
    cc31x_reg_write(NOXTLS_CC31X_HASH_CUR_LEN_0_OFF, 0U);
    cc31x_reg_write(NOXTLS_CC31X_HASH_CUR_LEN_1_OFF, 0U);
    cc31x_reg_write(NOXTLS_CC31X_HASH_PAD_AUTO_OFF, 0U);
    cc31x_reg_write(NOXTLS_CC31X_HASH_PAD_EN_OFF, 0U);
    cc31x_reg_write(NOXTLS_CC31X_HASH_CONTROL_OFF, 0U);
    cc31x_reg_write(NOXTLS_CC31X_CRYPTO_CTL_OFF, NOXTLS_CC31X_CTL_MODE_BYPASS);
    cc31x_reg_write(NOXTLS_CC31X_HASH_CLK_ENABLE_OFF, 0U);
    cc31x_reg_write(NOXTLS_CC31X_DMA_CLK_ENABLE_OFF, 0U);
}

/**
 * @brief Run one DIN + DOUT DMA transfer on already-verified SRAM pointers (<= 65520 B).
 */
/* cppcheck-suppress constParameterPointer ; DMA engine writes ciphertext/plaintext to sram_out */
/**
 * @brief Cc31x dma xfer in out.
 * @internal
 * @param sram_in Parameter sram_in.
 * @param sram_out Parameter sram_out.
 * @param len Parameter len.
 * @return Operation result or status value.
 */
static uint8_t cc31x_dma_xfer_in_out(const uint8_t *sram_in, uint8_t *sram_out, uint32_t len)
{
    uint8_t ok = 0U;

    cc31x_dmb();
#if defined(NOXTLS_CC31X_HOST_MOCK) && NOXTLS_CC31X_HOST_MOCK
    noxtls_cc31x_dma_mock_set_dst_ptr(sram_out);
    noxtls_cc31x_dma_mock_set_src_ptr(sram_in);
#endif
    cc31x_reg_write(NOXTLS_CC31X_DST_MEM_ADDR_OFF, (uint32_t)(uintptr_t)sram_out);
    cc31x_reg_write(NOXTLS_CC31X_DST_MEM_SIZE_OFF, len);
    cc31x_reg_write(NOXTLS_CC31X_SRC_MEM_ADDR_OFF, (uint32_t)(uintptr_t)sram_in);
    cc31x_reg_write(NOXTLS_CC31X_SRC_MEM_SIZE_OFF, len);

    if ((cc31x_wait_clear(NOXTLS_CC31X_DIN_MEM_DMA_BUSY_OFF) != 0U) &&
        (cc31x_wait_clear(NOXTLS_CC31X_DOUT_MEM_DMA_BUSY_OFF) != 0U) &&
        (cc31x_wait_clear(NOXTLS_CC31X_CRYPTO_BUSY_OFF) != 0U) &&
        (cc31x_wait_clear(NOXTLS_CC31X_AES_BUSY_OFF) != 0U)) {
        cc31x_dmb();
        ok = 1U;
    }
    return ok;
}

/**
 * @brief Run one DIN-only DMA transfer on an already-verified SRAM pointer.
 */
static uint8_t cc31x_dma_xfer_in_only(const uint8_t *sram_in, uint32_t len, uint32_t busy_off)
{
    uint8_t ok = 0U;

    cc31x_dmb();
#if defined(NOXTLS_CC31X_HOST_MOCK) && NOXTLS_CC31X_HOST_MOCK
    noxtls_cc31x_dma_mock_set_src_ptr(sram_in);
#endif
    cc31x_reg_write(NOXTLS_CC31X_SRC_MEM_ADDR_OFF, (uint32_t)(uintptr_t)sram_in);
    cc31x_reg_write(NOXTLS_CC31X_SRC_MEM_SIZE_OFF, len);

    if ((cc31x_wait_clear(NOXTLS_CC31X_DIN_MEM_DMA_BUSY_OFF) != 0U) &&
        (cc31x_wait_clear(busy_off) != 0U)) {
        cc31x_dmb();
        ok = 1U;
    }
    return ok;
}

/**
 * @brief Stream @p len bytes (multiple of 16) through AES DIN+DOUT DMA.
 *        Automatically chunks > 65520 B and bounces non-SRAM (Flash) inputs via SRAM.
 */
static uint8_t cc31x_aes_stream_in_out(const uint8_t *input, uint8_t *output, uint32_t len)
{
    uint32_t bounce_words[CC31X_BOUNCE_WORDS];
    uint8_t *const bounce = (uint8_t *)(void *)bounce_words;
    uint32_t offset = 0U;
    uint8_t src_in_sram = cc31x_is_sram_range(input, len);
    uint8_t ok = 1U;

    while ((ok != 0U) && (offset < len)) {
        uint32_t remain = len - offset;
        if (src_in_sram != 0U) {
            uint32_t chunk = (remain > NOXTLS_CC31X_DMA_MAX_AES_CHUNK) ? NOXTLS_CC31X_DMA_MAX_AES_CHUNK : remain;
            ok = cc31x_dma_xfer_in_out(&input[offset], &output[offset], chunk);
            offset += chunk;
        } else {
            uint32_t chunk = (remain > CC31X_BOUNCE_BYTES) ? CC31X_BOUNCE_BYTES : remain;
            (void)memcpy(bounce, &input[offset], (size_t)chunk);
            ok = cc31x_dma_xfer_in_out(bounce, &output[offset], chunk);
            offset += chunk;
        }
    }
    if (src_in_sram == 0U) {
        noxtls_secure_zero(bounce_words, sizeof(bounce_words));
    }
    return ok;
}

/**
 * @brief Stream arbitrary-length @p input through AES DIN-only DMA (CBC-MAC / CMAC).
 */
static uint8_t cc31x_aes_stream_in_only(const uint8_t *input, uint32_t len)
{
    uint32_t bounce_words[CC31X_BOUNCE_WORDS];
    uint8_t *const bounce = (uint8_t *)(void *)bounce_words;
    uint32_t offset = 0U;
    uint8_t src_in_sram = cc31x_is_sram_range(input, len);
    uint8_t ok = 1U;

    while ((ok != 0U) && (offset < len)) {
        uint32_t remain = len - offset;
        if (src_in_sram != 0U) {
            uint32_t chunk = (remain > NOXTLS_CC31X_DMA_MAX_AES_CHUNK) ? NOXTLS_CC31X_DMA_MAX_AES_CHUNK : remain;
            ok = cc31x_dma_xfer_in_only(&input[offset], chunk, NOXTLS_CC31X_AES_BUSY_OFF);
            offset += chunk;
        } else {
            uint32_t chunk = (remain > CC31X_BOUNCE_BYTES) ? CC31X_BOUNCE_BYTES : remain;
            (void)memcpy(bounce, &input[offset], (size_t)chunk);
            ok = cc31x_dma_xfer_in_only(bounce, chunk, NOXTLS_CC31X_AES_BUSY_OFF);
            offset += chunk;
        }
    }
    if (src_in_sram == 0U) {
        noxtls_secure_zero(bounce_words, sizeof(bounce_words));
    }
    return ok;
}

/**
 * @brief Cc31x aes start engine.
 * @internal
 * @param ctrl Parameter ctrl.
 * @return Operation result or status value.
 */
static uint8_t cc31x_aes_start_engine(uint32_t ctrl)
{
    uint8_t ok = 0U;

    cc31x_wrapper_enable(1U);
    cc31x_reg_write(NOXTLS_CC31X_AES_CLK_ENABLE_OFF, 1U);
    cc31x_reg_write(NOXTLS_CC31X_DMA_CLK_ENABLE_OFF, 1U);
    cc31x_reg_write(NOXTLS_CC31X_HOST_ICR_OFF, 0xFFFFFFFFU);

    if ((cc31x_wait_clear(NOXTLS_CC31X_CRYPTO_BUSY_OFF) != 0U) &&
        (cc31x_wait_clear(NOXTLS_CC31X_AES_BUSY_OFF) != 0U)) {
        cc31x_reg_write(NOXTLS_CC31X_CRYPTO_CTL_OFF, NOXTLS_CC31X_CTL_MODE_AES_ONLY);
        cc31x_reg_write(NOXTLS_CC31X_AES_CONTROL_OFF, ctrl);
        ok = 1U;
    }
    return ok;
}

/* =========================================================================
 * Public API: AES ECB / CBC / CTR Bulk DMA
 * ========================================================================= */
/**
 * @brief Cc31x aes crypt dma.
 * @param op Parameter op.
 * @param decrypt Parameter decrypt.
 * @param key Parameter key.
 * @param key_len Parameter key_len.
 * @param iv Parameter iv.
 * @param input Parameter input.
 * @param output Parameter output.
 * @param len Parameter len.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_cc31x_aes_crypt_dma(noxtls_cc31x_aes_op_t op,
                                           uint8_t decrypt,
                                           const uint8_t *key,
                                           uint32_t key_len,
                                           const uint8_t *iv,
                                           const uint8_t *input,
                                           uint8_t *output,
                                           uint32_t len)
{
    uint32_t nk = cc31x_aes_nk(key_len);
    uint32_t mode_val = NOXTLS_CC31X_AES_MODE_ECB;
    uint32_t dec_bit = 0U;
    uint32_t out_span = len;
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if ((key == NULL) || (input == NULL) || (output == NULL) || (nk == 0xFFU) || (len == 0U)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    if (op == NOXTLS_CC31X_AES_OP_ECB) {
        if ((len % NOXTLS_CC31X_AES_BLOCK_BYTES) != 0U) {
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
        mode_val = NOXTLS_CC31X_AES_MODE_ECB;
        dec_bit = (decrypt != 0U) ? 1U : 0U;
    } else if (op == NOXTLS_CC31X_AES_OP_CBC) {
        if ((decrypt != 0U) && ((len % NOXTLS_CC31X_AES_BLOCK_BYTES) != 0U)) {
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
        if ((decrypt == 0U) && (len > (UINT32_MAX - (NOXTLS_CC31X_AES_BLOCK_BYTES - 1U)))) {
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
        mode_val = NOXTLS_CC31X_AES_MODE_CBC;
        dec_bit = (decrypt != 0U) ? 1U : 0U;
        if ((decrypt == 0U) && ((len % NOXTLS_CC31X_AES_BLOCK_BYTES) != 0U)) {
            out_span = ((len / NOXTLS_CC31X_AES_BLOCK_BYTES) + 1U) * NOXTLS_CC31X_AES_BLOCK_BYTES;
        }
    } else if (op == NOXTLS_CC31X_AES_OP_CTR) {
        if (iv == NULL) {
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
        mode_val = NOXTLS_CC31X_AES_MODE_CTR;
        dec_bit = 0U;
    } else {
        /* Defensive fallback for invalid AES DMA operation mode values. */
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    if ((cc31x_is_sram_range(output, out_span) == 0U) ||
        (cc31x_has_partial_overlap(input, output, out_span) != 0U)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    if (noxtls_nordic_crypto_try_acquire() == 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    {
        uint32_t ctrl = (dec_bit << NOXTLS_CC31X_AES_CTRL_DEC_SHIFT) |
                        (mode_val << NOXTLS_CC31X_AES_CTRL_MODE_SHIFT) |
                        (nk << NOXTLS_CC31X_AES_CTRL_NK_SHIFT);
        uint8_t ok = cc31x_aes_start_engine(ctrl);

        if (ok != 0U) {
            cc31x_aes_write_key(key, key_len);
            if (op == NOXTLS_CC31X_AES_OP_CBC) {
                cc31x_aes_write_iv(iv);
            } else if (op == NOXTLS_CC31X_AES_OP_CTR) {
                cc31x_aes_write_ctr(iv);
            } else {
                /* ECB needs no IV/CTR. */
            }
            ok = cc31x_wait_clear(NOXTLS_CC31X_AES_BUSY_OFF);
        }

        uint32_t tail_len = len % NOXTLS_CC31X_AES_BLOCK_BYTES;
        uint32_t full_len = len - tail_len;

        if ((ok != 0U) && (full_len > 0U)) {
            ok = cc31x_aes_stream_in_out(input, output, full_len);
        }

        if ((ok != 0U) && (tail_len > 0U)) {
            uint32_t tail_in_w[CC31X_AES_BLOCK_WORDS] = { 0U };
            uint32_t tail_out_w[CC31X_AES_BLOCK_WORDS] = { 0U };
            uint8_t *const tail_in = (uint8_t *)(void *)tail_in_w;
            uint8_t *const tail_out = (uint8_t *)(void *)tail_out_w;

            (void)memcpy(tail_in, &input[full_len], (size_t)tail_len);
            ok = cc31x_dma_xfer_in_out(tail_in, tail_out, NOXTLS_CC31X_AES_BLOCK_BYTES);
            if (ok != 0U) {
                uint32_t copy_len = (op == NOXTLS_CC31X_AES_OP_CBC) ? NOXTLS_CC31X_AES_BLOCK_BYTES : tail_len;
                (void)memcpy(&output[full_len], tail_out, (size_t)copy_len);
            }
            noxtls_secure_zero(tail_in_w, sizeof(tail_in_w));
            noxtls_secure_zero(tail_out_w, sizeof(tail_out_w));
        }

        cc31x_aes_cleanup_hw();
        noxtls_nordic_crypto_release();

        if (ok != 0U) {
            s_cc31x_aes_ops += 1U;
            rc = NOXTLS_RETURN_SUCCESS;
        } else {
            noxtls_secure_zero(output, (size_t)out_span);
            rc = NOXTLS_RETURN_FAILED;
        }
    }

    return rc;
}

/* =========================================================================
 * Public API: AES-CMAC Bulk DMA
 * ========================================================================= */
/**
 * @brief Cc31x aes cmac dma.
 * @param key Parameter key.
 * @param key_len Parameter key_len.
 * @param msg Parameter msg.
 * @param msg_len Parameter msg_len.
 * @param mac Parameter mac.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_cc31x_aes_cmac_dma(const uint8_t *key,
                                          uint32_t key_len,
                                          const uint8_t *msg,
                                          uint32_t msg_len,
                                          uint8_t mac[NOXTLS_CC31X_AES_BLOCK_BYTES])
{
    uint32_t nk = cc31x_aes_nk(key_len);
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if ((key == NULL) || (mac == NULL) || ((msg_len > 0U) && (msg == NULL)) || (nk == 0xFFU)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    if (noxtls_nordic_crypto_try_acquire() == 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    {
        uint32_t ctrl = (NOXTLS_CC31X_AES_MODE_CMAC << NOXTLS_CC31X_AES_CTRL_MODE_SHIFT) |
                        (nk << NOXTLS_CC31X_AES_CTRL_NK_SHIFT);
        uint8_t ok = cc31x_aes_start_engine(ctrl);

        if (ok != 0U) {
            cc31x_aes_write_key(key, key_len);
            cc31x_aes_write_iv(NULL);
            ok = cc31x_wait_clear(NOXTLS_CC31X_AES_BUSY_OFF);
        }
        if (ok != 0U) {
            cc31x_reg_write(NOXTLS_CC31X_AES_CMAC_INIT_OFF, 1U);
            ok = cc31x_wait_clear(NOXTLS_CC31X_AES_BUSY_OFF);
        }
        if (ok != 0U) {
            cc31x_reg_write(NOXTLS_CC31X_AES_REMAINING_OFF, msg_len);
            if (msg_len == 0U) {
                cc31x_reg_write(NOXTLS_CC31X_AES_CMAC_SIZE0_OFF, 1U);
                ok = cc31x_wait_clear(NOXTLS_CC31X_AES_BUSY_OFF);
            } else {
                ok = cc31x_aes_stream_in_only(msg, msg_len);
                if (ok != 0U) {
                    ok = cc31x_wait_clear(NOXTLS_CC31X_CRYPTO_BUSY_OFF);
                }
            }
        }
        if (ok != 0U) {
            cc31x_aes_read_iv(mac);
        }

        cc31x_aes_cleanup_hw();
        noxtls_nordic_crypto_release();

        if (ok != 0U) {
            s_cc31x_aes_ops += 1U;
            rc = NOXTLS_RETURN_SUCCESS;
        } else {
            noxtls_secure_zero(mac, NOXTLS_CC31X_AES_BLOCK_BYTES);
            rc = NOXTLS_RETURN_FAILED;
        }
    }

    return rc;
}

/* =========================================================================
 * Public API: AES-CCM Bulk DMA (HW CBC-MAC + HW CTR)
 * ========================================================================= */
/**
 * @brief Cc31x ccm build b0.
 * @internal
 * @param b0 Parameter b0.
 * @param nonce Parameter nonce.
 * @param nonce_len Parameter nonce_len.
 * @param aad_len Parameter aad_len.
 * @param payload_len Parameter payload_len.
 * @param tag_len Parameter tag_len.
 */
static void cc31x_ccm_build_b0(uint8_t b0[NOXTLS_CC31X_AES_BLOCK_BYTES],
                               const uint8_t *nonce, uint32_t nonce_len,
                               uint32_t aad_len, uint32_t payload_len, uint32_t tag_len)
{
    uint32_t l_val = 15U - nonce_len;
    uint32_t i = 0U;

    (void)memset(b0, 0, NOXTLS_CC31X_AES_BLOCK_BYTES);
    b0[0] = (uint8_t)(((aad_len > 0U) ? 0x40U : 0U) |
                      (((tag_len - 2U) >> 1U) << 3U) |
                      (l_val - 1U));
    (void)memcpy(&b0[1], nonce, (size_t)nonce_len);

    for (i = 0U; i < l_val; i += 1U) {
        uint32_t pos = l_val - 1U - i;
        uint8_t byte_val = 0U;
        if (pos < 4U) {
            byte_val = (uint8_t)(payload_len >> (pos * 8U));
        }
        b0[nonce_len + 1U + i] = byte_val;
    }
}

/**
 * @brief Run HW AES-CBC-MAC over CCM B0 || formatted AAD || zero-padded payload.
 *        Caller holds lock and has enabled AES/DMA clocks.
 */
static uint8_t cc31x_ccm_cbcmac_hw(const uint8_t *key, uint32_t key_len, uint32_t nk,
                                   const uint8_t b0[NOXTLS_CC31X_AES_BLOCK_BYTES],
                                   const uint8_t *aad, uint32_t aad_len,
                                   const uint8_t *payload, uint32_t payload_len,
                                   uint8_t mac_out[NOXTLS_CC31X_AES_BLOCK_BYTES])
{
    uint32_t blk_w[CC31X_AES_BLOCK_WORDS] = { 0U };
    uint8_t *const blk = (uint8_t *)(void *)blk_w;
    uint32_t ctrl = (NOXTLS_CC31X_AES_MODE_CBC_MAC << NOXTLS_CC31X_AES_CTRL_MODE_SHIFT) |
                    (nk << NOXTLS_CC31X_AES_CTRL_NK_SHIFT);
    uint8_t ok = 0U;

    if ((cc31x_wait_clear(NOXTLS_CC31X_CRYPTO_BUSY_OFF) != 0U) &&
        (cc31x_wait_clear(NOXTLS_CC31X_AES_BUSY_OFF) != 0U)) {
        cc31x_reg_write(NOXTLS_CC31X_CRYPTO_CTL_OFF, NOXTLS_CC31X_CTL_MODE_AES_ONLY);
        cc31x_reg_write(NOXTLS_CC31X_AES_CONTROL_OFF, ctrl);
        cc31x_aes_write_key(key, key_len);
        cc31x_aes_write_iv(NULL);
        ok = cc31x_wait_clear(NOXTLS_CC31X_AES_BUSY_OFF);
    }

    /* 1. Feed B0 (16 bytes). */
    if (ok != 0U) {
        (void)memcpy(blk, b0, NOXTLS_CC31X_AES_BLOCK_BYTES);
        ok = cc31x_dma_xfer_in_only(blk, NOXTLS_CC31X_AES_BLOCK_BYTES, NOXTLS_CC31X_AES_BUSY_OFF);
    }

    /* 2. Feed length-prefixed, zero-padded AAD if present. */
    if ((ok != 0U) && (aad_len > 0U)) {
        uint32_t hdr_len = 0U;
        uint32_t first_take = 0U;
        uint32_t aad_off = 0U;

        (void)memset(blk, 0, NOXTLS_CC31X_AES_BLOCK_BYTES);
        if (aad_len < 0xFF00U) {
            blk[0] = (uint8_t)(aad_len >> 8U);
            blk[1] = (uint8_t)(aad_len & 0xFFU);
            hdr_len = 2U;
        } else {
            blk[0] = 0xFFU;
            blk[1] = 0xFEU;
            blk[2] = (uint8_t)(aad_len >> 24U);
            blk[3] = (uint8_t)(aad_len >> 16U);
            blk[4] = (uint8_t)(aad_len >> 8U);
            blk[5] = (uint8_t)(aad_len & 0xFFU);
            hdr_len = 6U;
        }
        first_take = NOXTLS_CC31X_AES_BLOCK_BYTES - hdr_len;
        if (first_take > aad_len) {
            first_take = aad_len;
        }
        (void)memcpy(&blk[hdr_len], aad, (size_t)first_take);
        ok = cc31x_dma_xfer_in_only(blk, NOXTLS_CC31X_AES_BLOCK_BYTES, NOXTLS_CC31X_AES_BUSY_OFF);
        aad_off = first_take;

        if ((ok != 0U) && (aad_off < aad_len)) {
            uint32_t rem_aad = aad_len - aad_off;
            uint32_t tail_aad = rem_aad % NOXTLS_CC31X_AES_BLOCK_BYTES;
            uint32_t full_aad = rem_aad - tail_aad;

            if (full_aad > 0U) {
                ok = cc31x_aes_stream_in_only(&aad[aad_off], full_aad);
            }
            if ((ok != 0U) && (tail_aad > 0U)) {
                (void)memset(blk, 0, NOXTLS_CC31X_AES_BLOCK_BYTES);
                (void)memcpy(blk, &aad[aad_off + full_aad], (size_t)tail_aad);
                ok = cc31x_dma_xfer_in_only(blk, NOXTLS_CC31X_AES_BLOCK_BYTES, NOXTLS_CC31X_AES_BUSY_OFF);
            }
        }
    }

    /* 3. Feed full payload blocks + optional zero-padded final payload block. */
    if ((ok != 0U) && (payload_len > 0U)) {
        uint32_t tail_len = payload_len % NOXTLS_CC31X_AES_BLOCK_BYTES;
        uint32_t full_len = payload_len - tail_len;

        if (full_len > 0U) {
            ok = cc31x_aes_stream_in_only(payload, full_len);
        }
        if ((ok != 0U) && (tail_len > 0U)) {
            (void)memset(blk, 0, NOXTLS_CC31X_AES_BLOCK_BYTES);
            (void)memcpy(blk, &payload[full_len], (size_t)tail_len);
            ok = cc31x_dma_xfer_in_only(blk, NOXTLS_CC31X_AES_BLOCK_BYTES, NOXTLS_CC31X_AES_BUSY_OFF);
        }
    }

    if ((ok != 0U) && (cc31x_wait_clear(NOXTLS_CC31X_CRYPTO_BUSY_OFF) != 0U)) {
        cc31x_aes_read_iv(mac_out);
    } else {
        ok = 0U;
    }

    noxtls_secure_zero(blk_w, sizeof(blk_w));
    return ok;
}

/**
 * @brief Run HW AES-CTR for CCM: produces S0 = E_K(A0) and crypts payload with A1..An.
 *        Caller holds lock and has enabled AES/DMA clocks.
 */
static uint8_t cc31x_ccm_ctr_hw(const uint8_t *key, uint32_t key_len, uint32_t nk,
                                const uint8_t *nonce, uint32_t nonce_len,
                                const uint8_t *input, uint8_t *output, uint32_t payload_len,
                                uint8_t s0_out[NOXTLS_CC31X_AES_BLOCK_BYTES])
{
    uint32_t a0_w[CC31X_AES_BLOCK_WORDS] = { 0U };
    uint32_t zero_w[CC31X_AES_BLOCK_WORDS] = { 0U };
    uint32_t s0_w[CC31X_AES_BLOCK_WORDS] = { 0U };
    uint8_t *const a0 = (uint8_t *)(void *)a0_w;
    uint8_t *const s0 = (uint8_t *)(void *)s0_w;
    uint32_t ctrl = (NOXTLS_CC31X_AES_MODE_CTR << NOXTLS_CC31X_AES_CTRL_MODE_SHIFT) |
                    (nk << NOXTLS_CC31X_AES_CTRL_NK_SHIFT);
    uint8_t ok = 0U;

    a0[0] = (uint8_t)((15U - nonce_len) - 1U);
    (void)memcpy(&a0[1], nonce, (size_t)nonce_len);

    if ((cc31x_wait_clear(NOXTLS_CC31X_CRYPTO_BUSY_OFF) != 0U) &&
        (cc31x_wait_clear(NOXTLS_CC31X_AES_BUSY_OFF) != 0U)) {
        cc31x_reg_write(NOXTLS_CC31X_CRYPTO_CTL_OFF, NOXTLS_CC31X_CTL_MODE_AES_ONLY);
        cc31x_reg_write(NOXTLS_CC31X_AES_CONTROL_OFF, ctrl);
        cc31x_aes_write_key(key, key_len);
        cc31x_aes_write_ctr(a0);
        ok = cc31x_wait_clear(NOXTLS_CC31X_AES_BUSY_OFF);
    }

    /* Block 0: encrypt 0^128 with A0 -> S0, leaving hardware AES_CTR incremented to A1. */
    if (ok != 0U) {
        ok = cc31x_dma_xfer_in_out((const uint8_t *)(const void *)zero_w, s0, NOXTLS_CC31X_AES_BLOCK_BYTES);
    }
    if (ok != 0U) {
        (void)memcpy(s0_out, s0, NOXTLS_CC31X_AES_BLOCK_BYTES);
    }

    if ((ok != 0U) && (payload_len > 0U)) {
        uint32_t tail_len = payload_len % NOXTLS_CC31X_AES_BLOCK_BYTES;
        uint32_t full_len = payload_len - tail_len;

        if (full_len > 0U) {
            ok = cc31x_aes_stream_in_out(input, output, full_len);
        }
        if ((ok != 0U) && (tail_len > 0U)) {
            uint32_t tail_in_w[CC31X_AES_BLOCK_WORDS] = { 0U };
            uint32_t tail_out_w[CC31X_AES_BLOCK_WORDS] = { 0U };
            uint8_t *const tail_in = (uint8_t *)(void *)tail_in_w;
            uint8_t *const tail_out = (uint8_t *)(void *)tail_out_w;

            (void)memcpy(tail_in, &input[full_len], (size_t)tail_len);
            ok = cc31x_dma_xfer_in_out(tail_in, tail_out, NOXTLS_CC31X_AES_BLOCK_BYTES);
            if (ok != 0U) {
                (void)memcpy(&output[full_len], tail_out, (size_t)tail_len);
            }
            noxtls_secure_zero(tail_in_w, sizeof(tail_in_w));
            noxtls_secure_zero(tail_out_w, sizeof(tail_out_w));
        }
    }

    noxtls_secure_zero(a0_w, sizeof(a0_w));
    noxtls_secure_zero(s0_w, sizeof(s0_w));
    return ok;
}

noxtls_return_t noxtls_cc31x_aes_ccm_dma(uint8_t decrypt,
                                         const uint8_t *key,
                                         uint32_t key_len,
                                         const uint8_t *nonce,
                                         uint32_t nonce_len,
                                         const uint8_t *aad,
                                         uint32_t aad_len,
                                         const uint8_t *input,
                                         uint8_t *output,
                                         uint32_t payload_len,
                                         uint8_t *tag,
                                         uint32_t tag_len)
{
    uint32_t nk = cc31x_aes_nk(key_len);
    uint8_t b0[NOXTLS_CC31X_AES_BLOCK_BYTES];
    uint8_t mac[NOXTLS_CC31X_AES_BLOCK_BYTES];
    uint8_t s0[NOXTLS_CC31X_AES_BLOCK_BYTES];
    uint8_t expected[NOXTLS_CC31X_AES_BLOCK_BYTES] = { 0U };
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if ((key == NULL) || (nonce == NULL) || (input == NULL) || (output == NULL) || (tag == NULL) ||
        ((aad_len > 0U) && (aad == NULL)) || (nk == 0xFFU) ||
        (nonce_len < 7U) || (nonce_len > 13U) ||
        (tag_len < 4U) || (tag_len > 16U) || ((tag_len & 1U) != 0U)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    if ((payload_len > 0U) &&
        ((cc31x_is_sram_range(output, payload_len) == 0U) ||
         (cc31x_has_partial_overlap(input, output, payload_len) != 0U))) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    if (noxtls_nordic_crypto_try_acquire() == 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    cc31x_ccm_build_b0(b0, nonce, nonce_len, aad_len, payload_len, tag_len);
    cc31x_wrapper_enable(1U);
    cc31x_reg_write(NOXTLS_CC31X_AES_CLK_ENABLE_OFF, 1U);
    cc31x_reg_write(NOXTLS_CC31X_DMA_CLK_ENABLE_OFF, 1U);
    cc31x_reg_write(NOXTLS_CC31X_HOST_ICR_OFF, 0xFFFFFFFFU);

    {
        uint8_t ok = 0U;

        if (decrypt == 0U) {
            /* Encrypt: CBC-MAC over plaintext first (safe when output == input), then CTR. */
            ok = cc31x_ccm_cbcmac_hw(key, key_len, nk, b0, aad, aad_len, input, payload_len, mac);
            if (ok != 0U) {
                ok = cc31x_ccm_ctr_hw(key, key_len, nk, nonce, nonce_len, input, output, payload_len, s0);
            }
            if (ok != 0U) {
                uint32_t i;
                for (i = 0U; i < tag_len; i += 1U) {
                    tag[i] = (uint8_t)(mac[i] ^ s0[i]);
                }
                s_cc31x_aes_ops += 1U;
                rc = NOXTLS_RETURN_SUCCESS;
            } else {
                noxtls_secure_zero(output, (size_t)payload_len);
                noxtls_secure_zero(tag, (size_t)tag_len);
                rc = NOXTLS_RETURN_FAILED;
            }
        } else {
            /* Decrypt: CTR first into output, then CBC-MAC over decrypted plaintext, then verify tag. */
            ok = cc31x_ccm_ctr_hw(key, key_len, nk, nonce, nonce_len, input, output, payload_len, s0);
            if (ok != 0U) {
                ok = cc31x_ccm_cbcmac_hw(key, key_len, nk, b0, aad, aad_len, output, payload_len, mac);
            }
            if (ok != 0U) {
                uint32_t i;
                for (i = 0U; i < tag_len; i += 1U) {
                    expected[i] = (uint8_t)(mac[i] ^ s0[i]);
                }
                if (noxtls_secret_memcmp(expected, tag, (size_t)tag_len) == 0) {
                    s_cc31x_aes_ops += 1U;
                    rc = NOXTLS_RETURN_SUCCESS;
                } else {
                    noxtls_secure_zero(output, (size_t)payload_len);
                    rc = NOXTLS_RETURN_BAD_DATA;
                }
            } else {
                noxtls_secure_zero(output, (size_t)payload_len);
                rc = NOXTLS_RETURN_FAILED;
            }
        }
    }

    cc31x_aes_cleanup_hw();
    noxtls_nordic_crypto_release();

    noxtls_secure_zero(b0, sizeof(b0));
    noxtls_secure_zero(mac, sizeof(mac));
    noxtls_secure_zero(s0, sizeof(s0));
    noxtls_secure_zero(expected, sizeof(expected));
    return rc;
}

/* =========================================================================
 * Public API: AES-GCM helper (HW ECB for H/S0 + HW CTR for payload)
 * ========================================================================= */
/**
 * @brief Cc31x aes gcm ctr dma.
 * @param key Parameter key.
 * @param key_len Parameter key_len.
 * @param j0 Parameter j0.
 * @param h_out Parameter h_out.
 * @param s0_out Parameter s0_out.
 * @param input Parameter input.
 * @param output Parameter output.
 * @param payload_len Parameter payload_len.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_cc31x_aes_gcm_ctr_dma(const uint8_t *key,
                                             uint32_t key_len,
                                             const uint8_t j0[NOXTLS_CC31X_AES_BLOCK_BYTES],
                                             uint8_t *h_out,
                                             uint8_t *s0_out,
                                             const uint8_t *input,
                                             uint8_t *output,
                                             uint32_t payload_len)
{
    uint32_t nk = cc31x_aes_nk(key_len);
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if ((key == NULL) || (j0 == NULL) || (nk == 0xFFU)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if (payload_len > 0U) {
        if ((input == NULL) || (output == NULL) ||
            (cc31x_is_sram_range(output, payload_len) == 0U) ||
            (cc31x_has_partial_overlap(input, output, payload_len) != 0U)) {
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
    }

    if (noxtls_nordic_crypto_try_acquire() == 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    cc31x_wrapper_enable(1U);
    cc31x_reg_write(NOXTLS_CC31X_AES_CLK_ENABLE_OFF, 1U);
    cc31x_reg_write(NOXTLS_CC31X_DMA_CLK_ENABLE_OFF, 1U);
    cc31x_reg_write(NOXTLS_CC31X_HOST_ICR_OFF, 0xFFFFFFFFU);

    {
        uint8_t ok = 1U;

        /* Optional H = E_K(0^128) and S0 = E_K(J0) in a single 2-block ECB DMA transfer. */
        if ((h_out != NULL) || (s0_out != NULL)) {
            uint32_t in2_w[2U * CC31X_AES_BLOCK_WORDS] = { 0U };
            uint32_t out2_w[2U * CC31X_AES_BLOCK_WORDS] = { 0U };
            uint8_t *const in2 = (uint8_t *)(void *)in2_w;
            uint8_t *const out2 = (uint8_t *)(void *)out2_w;
            uint32_t ecb_ctrl = (NOXTLS_CC31X_AES_MODE_ECB << NOXTLS_CC31X_AES_CTRL_MODE_SHIFT) |
                                (nk << NOXTLS_CC31X_AES_CTRL_NK_SHIFT);

            (void)memcpy(&in2[NOXTLS_CC31X_AES_BLOCK_BYTES], j0, NOXTLS_CC31X_AES_BLOCK_BYTES);
            if ((cc31x_wait_clear(NOXTLS_CC31X_CRYPTO_BUSY_OFF) != 0U) &&
                (cc31x_wait_clear(NOXTLS_CC31X_AES_BUSY_OFF) != 0U)) {
                cc31x_reg_write(NOXTLS_CC31X_CRYPTO_CTL_OFF, NOXTLS_CC31X_CTL_MODE_AES_ONLY);
                cc31x_reg_write(NOXTLS_CC31X_AES_CONTROL_OFF, ecb_ctrl);
                cc31x_aes_write_key(key, key_len);
                ok = cc31x_wait_clear(NOXTLS_CC31X_AES_BUSY_OFF);
            } else {
                ok = 0U;
            }
            if (ok != 0U) {
                ok = cc31x_dma_xfer_in_out(in2, out2, 2U * NOXTLS_CC31X_AES_BLOCK_BYTES);
            }
            if (ok != 0U) {
                if (h_out != NULL) {
                    (void)memcpy(h_out, &out2[0], NOXTLS_CC31X_AES_BLOCK_BYTES);
                }
                if (s0_out != NULL) {
                    (void)memcpy(s0_out, &out2[NOXTLS_CC31X_AES_BLOCK_BYTES], NOXTLS_CC31X_AES_BLOCK_BYTES);
                }
            }
            noxtls_secure_zero(in2_w, sizeof(in2_w));
            noxtls_secure_zero(out2_w, sizeof(out2_w));
        }

        /* Optional CTR payload starting at inc32(J0). */
        if ((ok != 0U) && (payload_len > 0U)) {
            uint8_t ctr[NOXTLS_CC31X_AES_BLOCK_BYTES];
            uint32_t ctr32 = 0U;
            uint32_t ctr_ctrl = (NOXTLS_CC31X_AES_MODE_CTR << NOXTLS_CC31X_AES_CTRL_MODE_SHIFT) |
                                (nk << NOXTLS_CC31X_AES_CTRL_NK_SHIFT);
            uint32_t tail_len = payload_len % NOXTLS_CC31X_AES_BLOCK_BYTES;
            uint32_t full_len = payload_len - tail_len;

            (void)memcpy(ctr, j0, sizeof(ctr));
            ctr32 = ((uint32_t)ctr[12] << 24U) | ((uint32_t)ctr[13] << 16U) |
                    ((uint32_t)ctr[14] << 8U) | ((uint32_t)ctr[15]);
            ctr32 += 1U;
            ctr[12] = (uint8_t)(ctr32 >> 24U);
            ctr[13] = (uint8_t)(ctr32 >> 16U);
            ctr[14] = (uint8_t)(ctr32 >> 8U);
            ctr[15] = (uint8_t)ctr32;

            if ((cc31x_wait_clear(NOXTLS_CC31X_CRYPTO_BUSY_OFF) != 0U) &&
                (cc31x_wait_clear(NOXTLS_CC31X_AES_BUSY_OFF) != 0U)) {
                cc31x_reg_write(NOXTLS_CC31X_CRYPTO_CTL_OFF, NOXTLS_CC31X_CTL_MODE_AES_ONLY);
                cc31x_reg_write(NOXTLS_CC31X_AES_CONTROL_OFF, ctr_ctrl);
                cc31x_aes_write_key(key, key_len);
                cc31x_aes_write_ctr(ctr);
                ok = cc31x_wait_clear(NOXTLS_CC31X_AES_BUSY_OFF);
            } else {
                ok = 0U;
            }

            if ((ok != 0U) && (full_len > 0U)) {
                ok = cc31x_aes_stream_in_out(input, output, full_len);
            }
            if ((ok != 0U) && (tail_len > 0U)) {
                uint32_t tail_in_w[CC31X_AES_BLOCK_WORDS] = { 0U };
                uint32_t tail_out_w[CC31X_AES_BLOCK_WORDS] = { 0U };
                uint8_t *const tail_in = (uint8_t *)(void *)tail_in_w;
                uint8_t *const tail_out = (uint8_t *)(void *)tail_out_w;

                (void)memcpy(tail_in, &input[full_len], (size_t)tail_len);
                ok = cc31x_dma_xfer_in_out(tail_in, tail_out, NOXTLS_CC31X_AES_BLOCK_BYTES);
                if (ok != 0U) {
                    (void)memcpy(&output[full_len], tail_out, (size_t)tail_len);
                }
                noxtls_secure_zero(tail_in_w, sizeof(tail_in_w));
                noxtls_secure_zero(tail_out_w, sizeof(tail_out_w));
            }
            noxtls_secure_zero(ctr, sizeof(ctr));
        }

        cc31x_aes_cleanup_hw();
        noxtls_nordic_crypto_release();

        if (ok != 0U) {
            s_cc31x_aes_ops += 1U;
            rc = NOXTLS_RETURN_SUCCESS;
        } else {
            if (payload_len > 0U) {
                noxtls_secure_zero(output, (size_t)payload_len);
            }
            rc = NOXTLS_RETURN_FAILED;
        }
    }

    return rc;
}

/* =========================================================================
 * Public API: SHA-224 / SHA-256 Bulk DMA
 * ========================================================================= */
/**
 * @brief Cc31x sha256 blocks dma.
 * @param state Parameter state.
 * @param input Parameter input.
 * @param block_count Parameter block_count.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_cc31x_sha256_blocks_dma(uint32_t state[NOXTLS_CC31X_SHA256_STATE_WORDS],
                                               const uint8_t *input,
                                               uint32_t block_count)
{
    uint32_t bounce_words[CC31X_BOUNCE_WORDS];
    uint8_t *const bounce = (uint8_t *)(void *)bounce_words;
    uint32_t total_bytes = 0U;
    uint8_t src_in_sram = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if ((state == NULL) || (input == NULL) || (block_count == 0U)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if (block_count > (UINT32_MAX / NOXTLS_CC31X_SHA256_BLOCK_BYTES)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    total_bytes = block_count * NOXTLS_CC31X_SHA256_BLOCK_BYTES;
    src_in_sram = cc31x_is_sram_range(input, total_bytes);

    if (noxtls_nordic_crypto_try_acquire() == 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    cc31x_wrapper_enable(1U);
    cc31x_reg_write(NOXTLS_CC31X_HASH_CLK_ENABLE_OFF, 1U);
    cc31x_reg_write(NOXTLS_CC31X_DMA_CLK_ENABLE_OFF, 1U);
    cc31x_reg_write(NOXTLS_CC31X_HOST_ICR_OFF, 0xFFFFFFFFU);

    if (cc31x_wait_clear(NOXTLS_CC31X_HASH_BUSY_OFF) != 0U) {
        uint32_t offset = 0U;
        uint32_t i;
        uint8_t ok = 1U;

        cc31x_reg_write(NOXTLS_CC31X_CRYPTO_CTL_OFF, NOXTLS_CC31X_CTL_MODE_HASH_ONLY);
        cc31x_reg_write(NOXTLS_CC31X_HASH_CONTROL_OFF, NOXTLS_CC31X_HASH_MODE_SHA256);
        cc31x_reg_write(NOXTLS_CC31X_HASH_PAD_EN_OFF, 0U);
        cc31x_reg_write(NOXTLS_CC31X_HASH_PAD_AUTO_OFF, 0U);
        cc31x_reg_write(NOXTLS_CC31X_HASH_PAD_CFG_OFF, 0U);
        cc31x_reg_write(NOXTLS_CC31X_HASH_CUR_LEN_0_OFF, 0U);
        cc31x_reg_write(NOXTLS_CC31X_HASH_CUR_LEN_1_OFF, 0U);

        /* Load SHA-256 chaining words in descending order: HASH_H[7] down to HASH_H[0]. */
        for (i = NOXTLS_CC31X_SHA256_STATE_WORDS; i > 0U; i -= 1U) {
            cc31x_reg_write(NOXTLS_CC31X_HASH_H_BASE_OFF + ((i - 1U) * 4U), state[i - 1U]);
        }

        while ((ok != 0U) && (offset < total_bytes)) {
            uint32_t remain = total_bytes - offset;
            if (src_in_sram != 0U) {
                uint32_t chunk = (remain > NOXTLS_CC31X_DMA_MAX_HASH_CHUNK) ? NOXTLS_CC31X_DMA_MAX_HASH_CHUNK : remain;
                ok = cc31x_dma_xfer_in_only(&input[offset], chunk, NOXTLS_CC31X_HASH_BUSY_OFF);
                offset += chunk;
            } else {
                uint32_t chunk = (remain > CC31X_BOUNCE_BYTES) ? CC31X_BOUNCE_BYTES : remain;
                (void)memcpy(bounce, &input[offset], (size_t)chunk);
                ok = cc31x_dma_xfer_in_only(bounce, chunk, NOXTLS_CC31X_HASH_BUSY_OFF);
                offset += chunk;
            }
        }

        if (ok != 0U) {
            for (i = 0U; i < NOXTLS_CC31X_SHA256_STATE_WORDS; i += 1U) {
                state[i] = cc31x_reg_read(NOXTLS_CC31X_HASH_H_BASE_OFF + (i * 4U));
            }
            s_cc31x_sha256_blocks += block_count;
            rc = NOXTLS_RETURN_SUCCESS;
        }
    }

    cc31x_hash_cleanup_hw();
    noxtls_nordic_crypto_release();

    if (src_in_sram == 0U) {
        noxtls_secure_zero(bounce_words, sizeof(bounce_words));
    }
    return rc;
}

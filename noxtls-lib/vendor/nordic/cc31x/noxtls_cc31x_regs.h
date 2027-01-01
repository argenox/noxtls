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
* File:    noxtls_cc31x_regs.h
* Summary: Clean-room ARM TrustZone CryptoCell-310 / 312 register map
*
*****************************************************************************/

/**
 * @file noxtls_cc31x_regs.h
 * @brief Published ARM CryptoCell-310 (nRF52840) and CryptoCell-312 (nRF5340)
 *        register offsets, bitfields, and MMIO accessors.
 *
 * Derived solely from published ARM TrustZone CryptoCell-310 / 312 and Nordic
 * nRF52840 / nRF5340 Product Specification register definitions. Does not link,
 * embed, or derive code from proprietary CryptoCell binary libraries.
 */

#ifndef NOXTLS_CC31X_REGS_H
#define NOXTLS_CC31X_REGS_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Target SoC selection: CC310 on nRF52840 vs CC312 on nRF5340. */
#if defined(NOXTLS_NRF52840_CC310_ECC) && NOXTLS_NRF52840_CC310_ECC
#define NOXTLS_CC31X_WRAPPER_BASE           ((uintptr_t)0x5002A000UL)
#define NOXTLS_CC31X_ENGINE_BASE            ((uintptr_t)0x5002B000UL)
/** @brief CC310 on nRF52840 supports 128-bit AES keys in hardware only. */
#define NOXTLS_CC31X_HAS_AES_192_256        0U
#else
#define NOXTLS_CC31X_WRAPPER_BASE           ((uintptr_t)0x50844000UL)
#define NOXTLS_CC31X_ENGINE_BASE            ((uintptr_t)0x50845000UL)
/** @brief CC312 on nRF5340 supports 128-, 192-, and 256-bit AES keys in hardware. */
#define NOXTLS_CC31X_HAS_AES_192_256        1U
#endif

/** @brief Nordic CRYPTOCELL wrapper ENABLE register offset. */
#define NOXTLS_CC31X_WRAPPER_ENABLE_OFF     0x500U

/* =========================================================================
 * CC_AES engine registers (0x400..0x524)
 * ========================================================================= */
#define NOXTLS_CC31X_AES_KEY_0_BASE_OFF     0x400U
#define NOXTLS_CC31X_AES_IV_0_BASE_OFF      0x440U
#define NOXTLS_CC31X_AES_CTR_BASE_OFF       0x460U
#define NOXTLS_CC31X_AES_BUSY_OFF           0x470U
#define NOXTLS_CC31X_AES_SK_OFF             0x478U
#define NOXTLS_CC31X_AES_CMAC_INIT_OFF      0x47CU
#define NOXTLS_CC31X_AES_REMAINING_OFF      0x4BCU
#define NOXTLS_CC31X_AES_CONTROL_OFF        0x4C0U
#define NOXTLS_CC31X_AES_HW_FLAGS_OFF       0x4C8U
#define NOXTLS_CC31X_AES_CTR_NO_INC_OFF     0x4D8U
#define NOXTLS_CC31X_AES_CMAC_SIZE0_OFF     0x524U

/* AES_CONTROL bitfields */
#define NOXTLS_CC31X_AES_CTRL_DEC_SHIFT     0U
#define NOXTLS_CC31X_AES_CTRL_MODE_SHIFT    2U
#define NOXTLS_CC31X_AES_CTRL_NK_SHIFT      12U

/* AES_CONTROL MODE_KEY0 encodings */
#define NOXTLS_CC31X_AES_MODE_ECB           0x0U
#define NOXTLS_CC31X_AES_MODE_CBC           0x1U
#define NOXTLS_CC31X_AES_MODE_CTR           0x2U
#define NOXTLS_CC31X_AES_MODE_CBC_MAC       0x3U
#define NOXTLS_CC31X_AES_MODE_CMAC          0x7U

/* AES_CONTROL NK_KEY0 encodings */
#define NOXTLS_CC31X_AES_NK_128             0x0U
#define NOXTLS_CC31X_AES_NK_192             0x1U
#define NOXTLS_CC31X_AES_NK_256             0x2U

/* =========================================================================
 * CC_HASH engine registers (0x640..0x7E8)
 * ========================================================================= */
#define NOXTLS_CC31X_HASH_H_BASE_OFF        0x640U
#define NOXTLS_CC31X_HASH_PAD_AUTO_OFF      0x684U
#define NOXTLS_CC31X_HASH_CONTROL_OFF       0x7C0U
#define NOXTLS_CC31X_HASH_PAD_EN_OFF        0x7C4U
#define NOXTLS_CC31X_HASH_PAD_CFG_OFF       0x7C8U
#define NOXTLS_CC31X_HASH_CUR_LEN_0_OFF     0x7CCU
#define NOXTLS_CC31X_HASH_CUR_LEN_1_OFF     0x7D0U
#define NOXTLS_CC31X_HASH_SW_RESET_OFF      0x7E4U
#define NOXTLS_CC31X_HASH_ENDIANNESS_OFF    0x7E8U

/* HASH_CONTROL MODE encodings */
#define NOXTLS_CC31X_HASH_MODE_MD5          0x0U
#define NOXTLS_CC31X_HASH_MODE_SHA1         0x1U
#define NOXTLS_CC31X_HASH_MODE_SHA256       0x2U

/* =========================================================================
 * CC_MISC clock gating registers (0x810..0x820)
 * ========================================================================= */
#define NOXTLS_CC31X_AES_CLK_ENABLE_OFF     0x810U
#define NOXTLS_CC31X_HASH_CLK_ENABLE_OFF    0x818U
#define NOXTLS_CC31X_PKA_CLK_ENABLE_OFF     0x81CU
#define NOXTLS_CC31X_DMA_CLK_ENABLE_OFF     0x820U

/* =========================================================================
 * CC_CTL flow control & busy status (0x900..0x91C)
 * ========================================================================= */
#define NOXTLS_CC31X_CRYPTO_CTL_OFF         0x900U
#define NOXTLS_CC31X_CRYPTO_BUSY_OFF        0x910U
#define NOXTLS_CC31X_HASH_BUSY_OFF          0x91CU

#define NOXTLS_CC31X_CTL_MODE_BYPASS        0x0U
#define NOXTLS_CC31X_CTL_MODE_AES_ONLY      0x1U
#define NOXTLS_CC31X_CTL_MODE_HASH_ONLY     0x7U

/* =========================================================================
 * CC_HOST_RGF interrupt control (0xA00..0xA24)
 * ========================================================================= */
#define NOXTLS_CC31X_HOST_IRR_OFF           0xA00U
#define NOXTLS_CC31X_HOST_IMR_OFF           0xA04U
#define NOXTLS_CC31X_HOST_ICR_OFF           0xA08U
#define NOXTLS_CC31X_HOST_SIGNATURE_OFF     0xA24U

/* =========================================================================
 * CC_DIN / CC_DOUT DMA engines (0xC00..0xD2C)
 * ========================================================================= */
#define NOXTLS_CC31X_DIN_BUFFER_OFF         0xC00U
#define NOXTLS_CC31X_DIN_MEM_DMA_BUSY_OFF   0xC20U
#define NOXTLS_CC31X_SRC_MEM_ADDR_OFF       0xC28U
#define NOXTLS_CC31X_SRC_MEM_SIZE_OFF       0xC2CU

#define NOXTLS_CC31X_DOUT_BUFFER_OFF        0xD00U
#define NOXTLS_CC31X_DOUT_MEM_DMA_BUSY_OFF  0xD20U
#define NOXTLS_CC31X_DST_MEM_ADDR_OFF       0xD28U
#define NOXTLS_CC31X_DST_MEM_SIZE_OFF       0xD2CU

/** @brief Maximum single DMA transfer length on CC310/CC312 (< 64 KiB, block-aligned). */
#define NOXTLS_CC31X_DMA_MAX_AES_CHUNK      65520U
#define NOXTLS_CC31X_DMA_MAX_HASH_CHUNK     65472U

/** @brief Cortex-M SRAM address window reachable by CC310/CC312 AHB master DMA. */
#define NOXTLS_CC31X_SRAM_ADDR_MIN          ((uintptr_t)0x20000000UL)
#define NOXTLS_CC31X_SRAM_ADDR_MAX          ((uintptr_t)0x30000000UL)

/** @brief Poll spin limit for DMA / engine completion. */
#define NOXTLS_CC31X_DMA_TIMEOUT_SPINS      3000000U

#if defined(NOXTLS_CC31X_HOST_MOCK) && NOXTLS_CC31X_HOST_MOCK
uint32_t noxtls_cc31x_dma_mock_read(uint32_t offset);
void noxtls_cc31x_dma_mock_write(uint32_t offset, uint32_t val);
uint32_t noxtls_cc31x_dma_mock_wrapper_read(void);
void noxtls_cc31x_dma_mock_wrapper_write(uint32_t val);
uint8_t noxtls_cc31x_dma_mock_is_sram(const void *ptr, uint32_t len);
void noxtls_cc31x_dma_mock_set_src_ptr(const void *ptr);
void noxtls_cc31x_dma_mock_set_dst_ptr(void *ptr);
#endif

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_CC31X_REGS_H */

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
* File:    noxtls_accel_port.h
* Summary: Which optional accelerator port hooks the selected platform provides
*
*****************************************************************************/

/**
 * @file noxtls_accel_port.h
 * @brief Compile-time switches of the optional accelerator port hooks.
 * @ingroup noxtls_common
 *
 * The algorithm sources call an optional hook only when the platform port
 * selected by the build implements it, so ports that do not provide a hook
 * need no stub. A build may set a switch explicitly (-D); otherwise it follows
 * the platform feature that implements the hook. Every hook returns
 * NOXTLS_RETURN_NOT_SUPPORTED when the request must be served in software.
 *
 * | Switch                       | Hook(s)                                                     |
 * |------------------------------|-------------------------------------------------------------|
 * | NOXTLS_PORT_AES_MODE_ACCEL   | noxtls_aes_mode_accel_port(), noxtls_aes_ccm_*_accel_port() |
 * | NOXTLS_PORT_SHA256_ACCEL     | noxtls_sha256_round_accel_port(), noxtls_sha256_blocks_accel_port() |
 * | NOXTLS_PORT_SHA512_ACCEL     | noxtls_sha512_blocks_accel_port()                           |
 * | NOXTLS_PORT_ED25519_ACCEL    | noxtls_ed25519_verify_accel_port()                          |
 * | NOXTLS_PORT_ENTROPY_ACCEL    | noxtls_drbg_entropy_accel_port() (nRF54 TRNG or ATECC608 RNG) |
 */

#ifndef NOXTLS_ACCEL_PORT_H
#define NOXTLS_ACCEL_PORT_H

#include "noxtls_common.h"

#ifndef NOXTLS_FEATURE_NRF54_HW_ACCEL
#define NOXTLS_FEATURE_NRF54_HW_ACCEL 0
#endif
#ifndef NOXTLS_FEATURE_STM32WB_HW_ACCEL
#define NOXTLS_FEATURE_STM32WB_HW_ACCEL 0
#endif

#ifndef NOXTLS_FEATURE_EFR32XG2X_HW_ACCEL
#define NOXTLS_FEATURE_EFR32XG2X_HW_ACCEL 0
#endif

#ifndef NOXTLS_FEATURE_ESP32S31_HW_ACCEL
#define NOXTLS_FEATURE_ESP32S31_HW_ACCEL 0
#endif

#ifndef NOXTLS_FEATURE_STM32_HW_ACCEL
#define NOXTLS_FEATURE_STM32_HW_ACCEL 0
#endif

#ifndef NOXTLS_FEATURE_CC31X_DMA_ACCEL
#define NOXTLS_FEATURE_CC31X_DMA_ACCEL 0
#endif

/** @brief AES ECB / CBC / CTR and CCM mode hooks are provided. */
#ifndef NOXTLS_PORT_AES_MODE_ACCEL
#define NOXTLS_PORT_AES_MODE_ACCEL   (NOXTLS_FEATURE_NRF54_HW_ACCEL || NOXTLS_FEATURE_EFR32XG2X_HW_ACCEL || NOXTLS_FEATURE_STM32WB_HW_ACCEL || NOXTLS_FEATURE_STM32_HW_ACCEL || NOXTLS_FEATURE_ESP32S31_HW_ACCEL || NOXTLS_FEATURE_CC13XX_HW_ACCEL || NOXTLS_FEATURE_CC13XX_AES_ACCEL || NOXTLS_FEATURE_CC31X_DMA_ACCEL)
#endif

/** @brief CCM-only hook, independent of ECB/CBC/CTR mode hooks. */
#ifndef NOXTLS_PORT_AES_CCM_ACCEL
#define NOXTLS_PORT_AES_CCM_ACCEL (NOXTLS_PORT_AES_MODE_ACCEL || NOXTLS_FEATURE_NOXV_CCM_ACCEL)
#endif

/** @brief AES-CMAC one-shot hardware acceleration hook. */
#ifndef NOXTLS_PORT_AES_CMAC_ACCEL
#define NOXTLS_PORT_AES_CMAC_ACCEL (NOXTLS_FEATURE_NRF54_HW_ACCEL || NOXTLS_FEATURE_CC31X_DMA_ACCEL || NOXTLS_FEATURE_STM32_HW_ACCEL)
#endif

/** @brief ChaCha20-Poly1305 AEAD hardware acceleration hook. */
#ifndef NOXTLS_PORT_CHACHA20_POLY1305_ACCEL
#define NOXTLS_PORT_CHACHA20_POLY1305_ACCEL NOXTLS_FEATURE_NRF54_HW_ACCEL
#endif

/**
 * @brief SHA-224/256 block hooks are provided by a port other than the STM32
 *        HASH backend (which keeps its own NOXTLS_FEATURE_HASH_ACCEL_STM32 switch).
 */
#ifndef NOXTLS_PORT_SHA256_ACCEL
#define NOXTLS_PORT_SHA256_ACCEL     (NOXTLS_FEATURE_NRF54_HW_ACCEL || NOXTLS_FEATURE_EFR32XG2X_HW_ACCEL || NOXTLS_FEATURE_ESP32S31_HW_ACCEL || NOXTLS_FEATURE_CC13XX_HW_ACCEL || NOXTLS_FEATURE_CC13XX_AES_ACCEL || NOXTLS_FEATURE_CC31X_DMA_ACCEL)
#endif

/** @brief SHA-384/512 block hook is provided. */
#ifndef NOXTLS_PORT_SHA512_ACCEL
#define NOXTLS_PORT_SHA512_ACCEL     (NOXTLS_FEATURE_NRF54_HW_ACCEL || NOXTLS_FEATURE_EFR32XG2X_HW_ACCEL || NOXTLS_FEATURE_ESP32S31_HW_ACCEL || NOXTLS_FEATURE_CC13XX_HW_ACCEL || NOXTLS_FEATURE_CC13XX_AES_ACCEL)
#endif

/** @brief SHA-2 single-job hardware-padded finalization hook is provided. */
#ifndef NOXTLS_PORT_SHA2_FINISH_ACCEL
#define NOXTLS_PORT_SHA2_FINISH_ACCEL NOXTLS_FEATURE_NRF54_HW_ACCEL
#endif

/** @brief SHA-3 (Keccak) hardware acceleration hooks are provided. */
#ifndef NOXTLS_PORT_SHA3_ACCEL
#define NOXTLS_PORT_SHA3_ACCEL       NOXTLS_FEATURE_NRF54_HW_ACCEL
#endif

/** @brief One-shot HMAC hardware acceleration hook is provided. */
#ifndef NOXTLS_PORT_HMAC_ACCEL
#define NOXTLS_PORT_HMAC_ACCEL       NOXTLS_FEATURE_NRF54_HW_ACCEL
#endif

/** @brief Ed25519 verification and base-point multiply hooks are provided. */
#ifndef NOXTLS_PORT_ED25519_ACCEL
#define NOXTLS_PORT_ED25519_ACCEL    NOXTLS_FEATURE_NRF54_HW_ACCEL
#endif

/** @brief X25519 Montgomery scalar multiply hook is provided. */
#ifndef NOXTLS_PORT_X25519_ACCEL
#define NOXTLS_PORT_X25519_ACCEL     NOXTLS_FEATURE_NRF54_HW_ACCEL
#endif

/** @brief Big-integer modular exponentiation hardware hook is provided. */
#ifndef NOXTLS_PORT_BN_MOD_EXP_ACCEL
#define NOXTLS_PORT_BN_MOD_EXP_ACCEL NOXTLS_FEATURE_NRF54_HW_ACCEL
#endif

/** @brief Hardware entropy hook (used by NOXTLS_ENTROPY_SOURCE_AUTO before the OS sources). */
#ifndef NOXTLS_FEATURE_ATECC608_ENTROPY
#define NOXTLS_FEATURE_ATECC608_ENTROPY 0
#endif

#ifndef NOXTLS_PORT_ENTROPY_ACCEL
#define NOXTLS_PORT_ENTROPY_ACCEL    (NOXTLS_FEATURE_NRF54_HW_ACCEL || NOXTLS_FEATURE_EFR32XG2X_HW_ACCEL || NOXTLS_FEATURE_STM32WB_HW_ACCEL || NOXTLS_FEATURE_ATECC608_ENTROPY)
#endif

#endif /* NOXTLS_ACCEL_PORT_H */

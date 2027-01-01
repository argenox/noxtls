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
* File:    noxtls_selftest.h
* Summary: Unified known-answer self-test API
*
*****************************************************************************/

/**
 * @defgroup noxtls_selftest Self-test
 * @brief Known-answer tests for every algorithm compiled into the library.
 *
 * Requires NOXTLS_FEATURE_SELFTEST. noxtls_selftest_run() executes the tests
 * selected by a bit mask; a failing test puts the module in a sticky error
 * state (noxtls_selftest_state.h). The functions are not reentrant: run them
 * before other threads use the library, or serialize the calls.
 *
 * This is a building block for a validated module boundary; it does not make
 * the library FIPS 140-3 validated.
 */
/** @{ */

#ifndef NOXTLS_SELFTEST_H_
#define NOXTLS_SELFTEST_H_

#include <stdint.h>
#include "noxtls_common.h"
#include "noxtls_selftest_state.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef uint64_t noxtls_selftest_mask_t;

#define NOXTLS_SELFTEST_BIT(n) ((noxtls_selftest_mask_t)((uint64_t)1U << (n)))

#define NOXTLS_SELFTEST_AES_ECB           NOXTLS_SELFTEST_BIT(0U)
#define NOXTLS_SELFTEST_AES_CBC           NOXTLS_SELFTEST_BIT(1U)
#define NOXTLS_SELFTEST_AES_CTR           NOXTLS_SELFTEST_BIT(2U)
#define NOXTLS_SELFTEST_AES_CFB           NOXTLS_SELFTEST_BIT(3U)
#define NOXTLS_SELFTEST_AES_OFB           NOXTLS_SELFTEST_BIT(4U)
#define NOXTLS_SELFTEST_AES_GCM           NOXTLS_SELFTEST_BIT(5U)
#define NOXTLS_SELFTEST_AES_CCM           NOXTLS_SELFTEST_BIT(6U)
#define NOXTLS_SELFTEST_AES_XTS           NOXTLS_SELFTEST_BIT(7U)
#define NOXTLS_SELFTEST_AES_CMAC          NOXTLS_SELFTEST_BIT(8U)
#define NOXTLS_SELFTEST_AES_KEYWRAP       NOXTLS_SELFTEST_BIT(9U)
#define NOXTLS_SELFTEST_CHACHA20          NOXTLS_SELFTEST_BIT(10U)
#define NOXTLS_SELFTEST_CHACHA20_POLY1305 NOXTLS_SELFTEST_BIT(11U)
#define NOXTLS_SELFTEST_ARIA              NOXTLS_SELFTEST_BIT(12U)
#define NOXTLS_SELFTEST_CAMELLIA          NOXTLS_SELFTEST_BIT(13U)
#define NOXTLS_SELFTEST_DES               NOXTLS_SELFTEST_BIT(14U)
#define NOXTLS_SELFTEST_RC4               NOXTLS_SELFTEST_BIT(15U)
#define NOXTLS_SELFTEST_SHA1              NOXTLS_SELFTEST_BIT(16U)
#define NOXTLS_SELFTEST_SHA2_256          NOXTLS_SELFTEST_BIT(17U) /**< SHA-224 and SHA-256 */
#define NOXTLS_SELFTEST_SHA2_512          NOXTLS_SELFTEST_BIT(18U) /**< SHA-384 and SHA-512 */
#define NOXTLS_SELFTEST_SHA3              NOXTLS_SELFTEST_BIT(19U)
#define NOXTLS_SELFTEST_SHAKE             NOXTLS_SELFTEST_BIT(20U)
#define NOXTLS_SELFTEST_HMAC              NOXTLS_SELFTEST_BIT(21U)
#define NOXTLS_SELFTEST_HKDF              NOXTLS_SELFTEST_BIT(22U)
#define NOXTLS_SELFTEST_PBKDF2            NOXTLS_SELFTEST_BIT(23U)
#define NOXTLS_SELFTEST_CTR_DRBG          NOXTLS_SELFTEST_BIT(24U)
#define NOXTLS_SELFTEST_RSA_SIGN          NOXTLS_SELFTEST_BIT(25U) /**< PKCS#1 v1.5 sign/verify, PSS verify */
#define NOXTLS_SELFTEST_RSA_DECRYPT       NOXTLS_SELFTEST_BIT(26U)
#define NOXTLS_SELFTEST_ECDSA             NOXTLS_SELFTEST_BIT(27U) /**< every enabled curve */
#define NOXTLS_SELFTEST_ECDH              NOXTLS_SELFTEST_BIT(28U) /**< every enabled curve */
#define NOXTLS_SELFTEST_ED25519           NOXTLS_SELFTEST_BIT(29U)
#define NOXTLS_SELFTEST_ED448             NOXTLS_SELFTEST_BIT(30U)
#define NOXTLS_SELFTEST_X25519            NOXTLS_SELFTEST_BIT(31U)
#define NOXTLS_SELFTEST_X448              NOXTLS_SELFTEST_BIT(32U)
#define NOXTLS_SELFTEST_DH                NOXTLS_SELFTEST_BIT(33U)
#define NOXTLS_SELFTEST_ML_KEM            NOXTLS_SELFTEST_BIT(34U)
#define NOXTLS_SELFTEST_ML_DSA            NOXTLS_SELFTEST_BIT(35U)
#define NOXTLS_SELFTEST_SLH_DSA           NOXTLS_SELFTEST_BIT(36U)
#define NOXTLS_SELFTEST_FALCON            NOXTLS_SELFTEST_BIT(37U) /**< verify */
#define NOXTLS_SELFTEST_LMS               NOXTLS_SELFTEST_BIT(38U) /**< verify */
#define NOXTLS_SELFTEST_XMSS              NOXTLS_SELFTEST_BIT(39U) /**< verify */
#define NOXTLS_SELFTEST_HQC               NOXTLS_SELFTEST_BIT(40U)
#define NOXTLS_SELFTEST_OTHER_HASH        NOXTLS_SELFTEST_BIT(41U) /**< MD4, MD5, RIPEMD-160, BLAKE2 */
#define NOXTLS_SELFTEST_HW_BACKEND        NOXTLS_SELFTEST_BIT(42U) /**< hardware driver KATs (EFR32xG2x) */
#define NOXTLS_SELFTEST_HMAC_DRBG         NOXTLS_SELFTEST_BIT(43U)
#define NOXTLS_SELFTEST_HASH_DRBG         NOXTLS_SELFTEST_BIT(44U)
#define NOXTLS_SELFTEST_SP800_108         NOXTLS_SELFTEST_BIT(45U)
#define NOXTLS_SELFTEST_SP800_56C         NOXTLS_SELFTEST_BIT(46U)
#define NOXTLS_SELFTEST_X963_KDF          NOXTLS_SELFTEST_BIT(47U)
#define NOXTLS_SELFTEST_SP800_185         NOXTLS_SELFTEST_BIT(48U)
#define NOXTLS_SELFTEST_SIPHASH           NOXTLS_SELFTEST_BIT(49U)
#define NOXTLS_SELFTEST_ASCON             NOXTLS_SELFTEST_BIT(50U)
#define NOXTLS_SELFTEST_SCRYPT            NOXTLS_SELFTEST_BIT(51U)
#define NOXTLS_SELFTEST_ARGON2ID          NOXTLS_SELFTEST_BIT(52U)
#define NOXTLS_SELFTEST_HPKE              NOXTLS_SELFTEST_BIT(53U)
#define NOXTLS_SELFTEST_SM3               NOXTLS_SELFTEST_BIT(54U)
#define NOXTLS_SELFTEST_BLAKE3            NOXTLS_SELFTEST_BIT(55U)
#define NOXTLS_SELFTEST_RSA_OAEP          NOXTLS_SELFTEST_BIT(56U)
#define NOXTLS_SELFTEST_AEAD_STREAMING    NOXTLS_SELFTEST_BIT(57U) /**< AES-GCM, incremental API */
#define NOXTLS_SELFTEST_AES_SIV           NOXTLS_SELFTEST_BIT(58U)
#define NOXTLS_SELFTEST_AES_OCB           NOXTLS_SELFTEST_BIT(59U)
#define NOXTLS_SELFTEST_XCHACHA20_POLY1305 NOXTLS_SELFTEST_BIT(60U)
/* EXTENSION POINT: bits 61..63 are free for new algorithms. Add the bit here and
 * one row to the table in noxtls_selftest.c. */

#define NOXTLS_SELFTEST_ALL ((noxtls_selftest_mask_t)UINT64_MAX)

typedef struct
{
    noxtls_selftest_mask_t requested;   /**< Mask passed to the run. */
    noxtls_selftest_mask_t passed;      /**< Tests that ran and passed. */
    noxtls_selftest_mask_t failed;      /**< Tests that ran and failed. */
    noxtls_selftest_mask_t unavailable; /**< Requested bits with no test compiled in. */
    uint32_t tests_run;
    uint32_t tests_failed;
} noxtls_selftest_report_t;

/** @return the mask of tests compiled into this build. */
noxtls_selftest_mask_t noxtls_selftest_available(void);

/** @return a short name for a single-bit mask, or NULL when no such test is compiled in. */
const char *noxtls_selftest_name(noxtls_selftest_mask_t test);

/**
 * @brief Run the known-answer tests selected by @p mask.
 *
 * Every selected test that is compiled in runs, also after a failure.
 *
 * @param mask Tests to run (NOXTLS_SELFTEST_* bits or NOXTLS_SELFTEST_ALL).
 * @param report Result detail; may be NULL.
 * @return NOXTLS_RETURN_SUCCESS when every test that ran passed and the module
 *         is not in the error state; NOXTLS_RETURN_FAILED on a test failure or
 *         in the error state; NOXTLS_RETURN_NOT_SUPPORTED when the mask selects
 *         no compiled-in test.
 */
noxtls_return_t noxtls_selftest_run(noxtls_selftest_mask_t mask, noxtls_selftest_report_t *report);

/**
 * @brief Power-on self-test hook: run all compiled-in tests once.
 *
 * Returns immediately with success after a previous passing run. Call it from
 * system start-up code before the library is used.
 */
noxtls_return_t noxtls_selftest_power_on(void);

#if defined(NOXTLS_SELFTEST_FAULT_INJECTION) && (NOXTLS_SELFTEST_FAULT_INJECTION != 0)
/** @brief Test builds only: make the selected tests report failure (0 disables). */
void noxtls_selftest_inject_fault(noxtls_selftest_mask_t mask);
#endif

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_SELFTEST_H_ */

/** @} */

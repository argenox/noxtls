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
* File:    noxtls_pct.h
* Summary: Pairwise consistency tests for newly generated key pairs
*
*****************************************************************************/

/** @addtogroup noxtls_selftest */
/** @{ */

#ifndef NOXTLS_PCT_H_
#define NOXTLS_PCT_H_

#include <stdint.h>
#include "noxtls_common.h"

#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_RSA
#include "pkc/rsa/noxtls_rsa.h"
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ECC
#include "pkc/ecc/noxtls_ecc.h"
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ML_KEM
#include "pkc/mlkem/noxtls_mlkem.h"
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ML_DSA
#include "pkc/mldsa/noxtls_mldsa.h"
#endif

#ifdef __cplusplus
extern "C" {
#endif

/*
 * With NOXTLS_FEATURE_KEYGEN_PCT the key generation functions call these after
 * producing a key pair, and fail when the test fails. Each function returns
 * NOXTLS_RETURN_SUCCESS for a consistent pair, NOXTLS_RETURN_FAILED for a
 * mismatch, and otherwise the error of the step that could not run (for example
 * NOXTLS_RETURN_INVALID_PARAM or NOXTLS_RETURN_NOT_ENOUGH_MEMORY).
 *
 * Only a mismatch that repeats enters the sticky module error state: a freshly
 * made signature that does not verify, or shared secrets (public keys) that
 * differ. Argument errors, resource exhaustion, a failing random number or
 * entropy source and other primitive errors never do. In the error state every
 * test fails.
 */
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_RSA
noxtls_return_t noxtls_pct_rsa(const rsa_key_t *key);
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ECC
noxtls_return_t noxtls_pct_ecc(const ecc_key_t *key);
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ED25519
noxtls_return_t noxtls_pct_ed25519(const uint8_t *private_key, const uint8_t *public_key);
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ED448
noxtls_return_t noxtls_pct_ed448(const uint8_t *private_key, const uint8_t *public_key);
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ML_KEM
noxtls_return_t noxtls_pct_mlkem(noxtls_mlkem_param_t param, const uint8_t *public_key,
                                 const uint8_t *secret_key);
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ML_DSA
noxtls_return_t noxtls_pct_mldsa(noxtls_mldsa_param_t param, const uint8_t *public_key,
                                 const uint8_t *secret_key, void *ws, uint32_t ws_len);
#endif

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_PCT_H_ */

/** @} */

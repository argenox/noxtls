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
* File:    noxtls_psa_internal.h
* Summary: PSA frontend internals: key store and shared helpers
*
*****************************************************************************/

#ifndef NOXTLS_PSA_INTERNAL_H_
#define NOXTLS_PSA_INTERNAL_H_

#include <stddef.h>
#include <stdint.h>

#include "psa/crypto.h"
#include "noxtls_psa.h"
#include "common/noxtls_ct.h"
#include "common/noxtls_memory.h"
#ifdef __cplusplus
extern "C" {
#endif

#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_RSA
#include "pkc/rsa/noxtls_rsa.h"
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ECC
#include "pkc/ecc/noxtls_ecc.h"
#endif

/* Longest key material a slot holds: an RSAPrivateKey of NOXTLS_RSA_MAX_KEY_SIZE. */
#define PSA_I_MAX_KEY_DATA PSA_EXPORT_KEY_PAIR_MAX_SIZE

typedef struct
{
    psa_key_attributes_t attr;
    uint8_t *data;       /* PSA export format; NULL: slot free */
    size_t data_length;
} psa_i_slot_t;

/* noxtls_psa_core.c */

/** PSA_SUCCESS when psa_crypto_init() ran and the module is not in the error state. */
psa_status_t psa_i_ready(void);
/** PSA_SUCCESS, or PSA_ERROR_SERVICE_FAILURE in the module error state; for open operations. */
psa_status_t psa_i_state(void);
psa_status_t psa_i_status(noxtls_return_t rc);
psa_status_t psa_i_random(uint8_t *output, size_t length);

/**
 * Look up a key (loading it from storage if needed) and enforce its policy:
 * @p usage must all be granted and, when @p alg is not PSA_ALG_NONE, permitted.
 * The slot pointer is valid until the next call that creates or destroys keys.
 */
psa_status_t psa_i_get_key(psa_key_id_t id, psa_key_usage_t usage, psa_algorithm_t alg,
                           const psa_i_slot_t **slot);

/** Non-zero when the key policy allows the operation algorithm @p alg. */
int psa_i_policy_permits(psa_algorithm_t policy, psa_key_type_t type, psa_algorithm_t alg);

/**
 * For two "at least this length" MAC or AEAD policies of the same algorithm, the one with the
 * larger minimum; PSA_ALG_NONE for any other pair.
 */
psa_algorithm_t psa_i_stricter_minimum(psa_algorithm_t a, psa_algorithm_t b, psa_key_type_t type);

/** Store validated key material under the given attributes (copies @p data). */
psa_status_t psa_i_store(const psa_key_attributes_t *attributes, const uint8_t *data,
                         size_t data_length, psa_key_id_t *key);

/* noxtls_psa_keys.c */

/** Validate key material against @p attributes and set attributes->bits. */
psa_status_t psa_i_check_key(psa_key_attributes_t *attributes, const uint8_t *data,
                             size_t data_length);

/* noxtls_psa_hash_mac.c */

/** Map a PSA hash to the NoxTLS identifier; 0 when unsupported. */
int psa_i_hash(psa_algorithm_t alg, noxtls_hash_algos_t *algo, size_t *length);

#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_RSA
/** Build an rsa_key_t from stored RSA material; free with noxtls_rsa_key_free(). */
psa_status_t psa_i_rsa_load(psa_key_type_t type, const uint8_t *data, size_t data_length,
                            rsa_key_t *key);
/** DER RSAPublicKey of @p key. */
psa_status_t psa_i_rsa_write_public(const rsa_key_t *key, uint8_t *data, size_t data_size,
                                    size_t *data_length);
/** DER RSAPrivateKey of @p key. */
psa_status_t psa_i_rsa_write_private(const rsa_key_t *key, uint8_t *data, size_t data_size,
                                     size_t *data_length);
#endif

#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ECC
/** Curve of a short Weierstrass family and size; 0 when unsupported. */
int psa_i_curve(psa_ecc_family_t family, size_t bits, ecc_curve_t *curve, size_t *coord);
/** Load a key pair (type ECC key pair) or a public key into @p key. */
psa_status_t psa_i_ecc_load(const psa_i_slot_t *slot, ecc_key_t *key);
#endif

/* noxtls_psa_keys.c: peer public key of ECDH / X25519 / X448, result in output. */
psa_status_t psa_i_agree(const psa_i_slot_t *slot, const uint8_t *peer_key, size_t peer_key_length,
                         uint8_t *output, size_t output_size, size_t *output_length);


#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_PSA_INTERNAL_H_ */

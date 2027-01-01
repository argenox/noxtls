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
* File:    noxtls_psa.h
* Summary: NoxTLS extensions to the PSA API: persistent storage and shutdown
*
*****************************************************************************/

/** @addtogroup noxtls_psa */
/** @{ */

#ifndef NOXTLS_PSA_H_
#define NOXTLS_PSA_H_

#include "psa/crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Largest record the library passes to the storage callbacks. */
#define NOXTLS_PSA_STORAGE_RECORD_MAX_SIZE (PSA_EXPORT_KEY_PAIR_MAX_SIZE + 32U)

/**
 * Application storage for persistent keys. A record holds the key material in
 * clear together with its policy: the application is responsible for the
 * confidentiality, integrity and rollback protection of the store.
 */
typedef struct
{
    /** Read the record of @p id; return PSA_ERROR_DOES_NOT_EXIST when there is none. */
    psa_status_t (*read)(void *user, psa_key_id_t id, uint8_t *data, size_t data_size,
                         size_t *data_length);
    /** Create or replace the record of @p id, atomically. */
    psa_status_t (*write)(void *user, psa_key_id_t id, const uint8_t *data, size_t data_length);
    /** Delete the record of @p id. */
    psa_status_t (*remove)(void *user, psa_key_id_t id);
    void *user;
} noxtls_psa_storage_t;

/**
 * @brief Install the persistent key storage (NULL removes it).
 *
 * Without storage, persistent lifetimes are refused with PSA_ERROR_NOT_SUPPORTED.
 * The structure is copied.
 */
psa_status_t noxtls_psa_set_storage(const noxtls_psa_storage_t *storage);

/** @brief Wipe every key slot and the random generator; psa_crypto_init() is needed again. */
void noxtls_psa_crypto_deinit(void);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_PSA_H_ */

/** @} */

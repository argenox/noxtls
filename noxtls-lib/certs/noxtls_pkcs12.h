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
* File:    noxtls_pkcs12.h
* Summary: PKCS#12 (RFC 7292) import and export
*
*****************************************************************************/

/** @addtogroup noxtls_certs */
/** @{ */

#ifndef NOXTLS_PKCS12_H_
#define NOXTLS_PKCS12_H_

#include <stdint.h>
#include "noxtls_config.h"
#include "noxtls_common.h"
#include "noxtls_x509.h"
#include "noxtls_cert_kdf.h"

#ifdef __cplusplus
extern "C" {
#endif

#if NOXTLS_FEATURE_PKCS12

/** Most certificates one file may hold, on import and export. */
#define NOXTLS_PKCS12_MAX_CERTS 8U
/** Largest PFX noxtls_pkcs12_parse() accepts. */
#define NOXTLS_PKCS12_MAX_SIZE 65536U
/** Longest password in characters. */
#define NOXTLS_PKCS12_MAX_PASSWORD 128U
/** Work budget of one import in hash blocks, summed over the MAC and every encrypted part (see
 *  NOXTLS_CERT_KDF_MAX_WORK, the default). noxtls_pkcs12_create() accepts iteration counts up to a
 *  quarter of it. */
#ifndef NOXTLS_PKCS12_MAX_ITERATIONS
#define NOXTLS_PKCS12_MAX_ITERATIONS NOXTLS_CERT_KDF_MAX_WORK
#endif
/** Iteration count noxtls_pkcs12_create() uses when none is given. */
#ifndef NOXTLS_PKCS12_DEFAULT_ITERATIONS
#define NOXTLS_PKCS12_DEFAULT_ITERATIONS 10000U
#endif
/** Smallest iteration count noxtls_pkcs12_create() accepts. */
#define NOXTLS_PKCS12_MIN_ITERATIONS 1000U

/** Result of noxtls_pkcs12_parse(); every pointer refers into the caller's output buffer. */
typedef struct
{
    const uint8_t *key;                             /**< PKCS#8 PrivateKeyInfo DER, or NULL. */
    uint32_t key_len;
    const uint8_t *cert[NOXTLS_PKCS12_MAX_CERTS];   /**< Certificate DER, in file order. */
    uint32_t cert_len[NOXTLS_PKCS12_MAX_CERTS];
    uint32_t cert_count;
    int32_t key_cert;                               /**< Index of the key's certificate
                                                         (localKeyId), or -1. */
} noxtls_pkcs12_contents_t;

/**
 * @brief Import a DER PKCS#12 file in password integrity and privacy mode.
 *
 * The MAC is verified before anything is decrypted; a file without MacData is refused. Accepted
 * protection: PBES2 (PBKDF2-HMAC-SHA1/SHA2 with AES-CBC) and, when NOXTLS_FEATURE_DES and
 * NOXTLS_FEATURE_SHA1 are 1, the legacy pbeWithSHAAnd3-KeyTripleDES-CBC. RC2 is not supported.
 * BER indefinite lengths are not accepted. One private key is allowed.
 *
 * @param[in] pfx Pfx.
 * @param[in] pfx_len Pfx length.
 * @param[in] password UTF-8 (Basic Multilingual Plane).
 * @param[in] password_len Password length.
 * @param[out] out Receives the key and certificates; pfx_len octets are always enough. It holds private key material: wipe it after use.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[in,out] contents Contents.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_AUTH_FAILED (wrong password or modified file), NOXTLS_RETURN_BAD_DATA, NOXTLS_RETURN_NOT_SUPPORTED, NOXTLS_RETURN_BUFFER_TOO_SMALL or another error.
 */
noxtls_return_t noxtls_pkcs12_parse(const uint8_t *pfx, uint32_t pfx_len,
                                    const uint8_t *password, uint32_t password_len,
                                    uint8_t *out, uint32_t out_max, noxtls_pkcs12_contents_t *contents);

/** Inputs of noxtls_pkcs12_create(). */
typedef struct
{
    const uint8_t *key;                         /**< PKCS#8 PrivateKeyInfo DER. */
    uint32_t key_len;
    const x509_certificate_t *const *certs;     /**< certs[0] is the certificate of the key. */
    uint32_t cert_count;                        /**< 1 to NOXTLS_PKCS12_MAX_CERTS. */
    const uint8_t *password;                    /**< UTF-8. */
    uint32_t password_len;
    uint32_t iterations;                        /**< 0: NOXTLS_PKCS12_DEFAULT_ITERATIONS. */
} noxtls_pkcs12_create_params_t;

/**
 * @brief Export a key and its certificate chain: PBES2 with PBKDF2-HMAC-SHA256 and AES-256-CBC for the key and the certificates, HMAC-SHA256 integrity.
 *
 * @p out needs about the key and certificate sizes plus 600 octets.
 *
 * @param[in] params Params.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_pkcs12_create(const noxtls_pkcs12_create_params_t *params,
                                     uint8_t *out, uint32_t out_max, uint32_t *out_len);

#endif /* NOXTLS_FEATURE_PKCS12 */

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_PKCS12_H_ */

/** @} */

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
* File:    noxtls_ocsp.h
* Summary: Online Certificate Status Protocol (RFC 6960)
*
*****************************************************************************/

/** @addtogroup noxtls_certs */
/** @{ */

#ifndef NOXTLS_OCSP_H_
#define NOXTLS_OCSP_H_

#include <stdint.h>
#include "noxtls_config.h"
#include "noxtls_common.h"
#include "noxtls_x509.h"
#include "mdigest/noxtls_hash.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Longest OCSP nonce (RFC 8954). */
#define NOXTLS_OCSP_NONCE_MAX 128U

/** Certificate status reported by a verified OCSP response. */
typedef uint32_t noxtls_ocsp_status_t;
#define NOXTLS_OCSP_STATUS_NONE    ((noxtls_ocsp_status_t)0U) /**< No authenticated status for the certificate. */
#define NOXTLS_OCSP_STATUS_GOOD    ((noxtls_ocsp_status_t)1U)
#define NOXTLS_OCSP_STATUS_REVOKED ((noxtls_ocsp_status_t)2U)
#define NOXTLS_OCSP_STATUS_UNKNOWN ((noxtls_ocsp_status_t)3U)

/** Optional verification settings. A zeroed structure selects the defaults. */
typedef struct
{
    /** Nonce sent in the request; the response must carry the same one. NULL: not checked.
     *  Needs NOXTLS_FEATURE_OCSP. */
    const uint8_t *nonce;
    uint32_t nonce_len;
    /** 1: check freshness at @ref verify_time instead of the system clock. */
    uint8_t use_verify_time;
    /** Seconds since the Unix epoch. */
    int64_t verify_time;
} noxtls_ocsp_verify_params_t;

/** Details of the matched SingleResponse. Times are seconds since the Unix epoch. */
typedef struct
{
    noxtls_ocsp_status_t status;
    int32_t revocation_reason;      /**< CRLReason, or -1 when not given. */
    int64_t revocation_time;        /**< 0 when not revoked or not parsable. */
    int64_t this_update;
    int64_t next_update;
    uint8_t has_next_update;
    /** 1: no verify_time and no clock (see noxtls_time_source_configured()), so neither the
     *  response freshness nor a delegated responder's validity was judged. */
    uint8_t time_not_checked;
} noxtls_ocsp_result_t;

/**
 * @brief Verify a DER OCSPResponse (RFC 6960) for one certificate.
 *
 * Checks that @p issuer issued @p cert, that the response is successful and of type
 * id-pkix-ocsp-basic, that it is signed by @p issuer or by a responder certificate issued by
 * @p issuer with id-kp-OCSPSigning, that one SingleResponse matches the CertID of @p cert, that
 * it is fresh (5 minutes of clock skew; 7 days maximum age without nextUpdate) and that the
 * status is good. Freshness is not checked when NOXTLS_HAVE_TIME is 0 and no verify_time is
 * given. Path validation of @p cert and @p issuer is the caller's job.
 *
 * @param[in] ocsp_der DER OCSPResponse.
 * @param[in] ocsp_len Length of @p ocsp_der.
 * @param[in] cert Parsed certificate whose status is asked.
 * @param[in] issuer Parsed certificate of its issuer.
 * @param[in] params Optional settings, or NULL.
 * @param[out] result Optional details, or NULL. status is set only from an authenticated response.
 * @return NOXTLS_RETURN_SUCCESS only for a verified good status, NOXTLS_RETURN_CERT_REVOKED for a verified revoked status, otherwise an error.
 */
noxtls_return_t noxtls_ocsp_verify_response(const uint8_t *ocsp_der, uint32_t ocsp_len,
                                            const x509_certificate_t *cert, const x509_certificate_t *issuer,
                                            const noxtls_ocsp_verify_params_t *params,
                                            noxtls_ocsp_result_t *result);

/**
 * @brief Same checks, with the issuer optionally unknown (used by TLS stapling).
 *
 * When @p issuer_hint is NULL the issuer is a certificate from the response that signed
 * @p cert, or @p cert itself when it is self-signed. A non-NULL @p issuer_hint is used as
 * given, so it must come from a validated path.
 *
 * @param[in] ocsp_der OCSP DER.
 * @param[in] ocsp_len OCSP length.
 * @param[in] cert X.509 certificate structure.
 * @param[in] issuer_hint Issuer hint.
 * @param[in] params Params.
 * @param[out] result Result.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ocsp_verify_response_find_issuer(const uint8_t *ocsp_der, uint32_t ocsp_len,
                                                        const x509_certificate_t *cert,
                                                        const x509_certificate_t *issuer_hint,
                                                        const noxtls_ocsp_verify_params_t *params,
                                                        noxtls_ocsp_result_t *result);

#if NOXTLS_FEATURE_OCSP
/**
 * @brief Build a DER OCSPRequest for one certificate.
 *
 * @param[in] cert Parsed certificate.
 * @param[in] issuer Parsed certificate of its issuer.
 * @param[in] hash_algo CertID hash: NOXTLS_HASH_SHA1 (the form every responder supports), SHA-256, SHA-384 or SHA-512.
 * @param[in] nonce Optional nonce (random bytes from a DRBG), or NULL.
 * @param[in] nonce_len 0, or 1 to NOXTLS_OCSP_NONCE_MAX.
 * @param[out] out Output buffer.
 * @param[in] out_max Capacity of @p out.
 * @param[out] out_len Length written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ocsp_build_request(const x509_certificate_t *cert, const x509_certificate_t *issuer,
                                          noxtls_hash_algos_t hash_algo,
                                          const uint8_t *nonce, uint32_t nonce_len,
                                          uint8_t *out, uint32_t out_max, uint32_t *out_len);

/** Authority Information Access methods (RFC 5280 4.2.2.1). */
#define NOXTLS_X509_AIA_OCSP        1U
#define NOXTLS_X509_AIA_CA_ISSUERS  2U

/**
 * @brief The @p entry-th URI of an access method in the certificate's AIA extension.
 *
 * @param[in] cert Parsed certificate.
 * @param[in] method NOXTLS_X509_AIA_OCSP or NOXTLS_X509_AIA_CA_ISSUERS.
 * @param[in] entry 0-based.
 * @param[out] aia_uri Points into the certificate DER; not NUL terminated. The bytes come from the certificate and must be validated before use as a network address.
 * @param[out] aia_uri_len Length of @p aia_uri.
 * @return NOXTLS_RETURN_FAILED when there is no such entry.
 */
noxtls_return_t noxtls_x509_certificate_get_aia_uri(const x509_certificate_t *cert, uint32_t method,
                                                    uint32_t entry, const uint8_t **aia_uri, uint32_t *aia_uri_len);
#endif /* NOXTLS_FEATURE_OCSP */

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_OCSP_H_ */

/** @} */

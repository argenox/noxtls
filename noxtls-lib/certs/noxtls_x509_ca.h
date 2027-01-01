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
* File:    noxtls_x509_ca.h
* Summary: PKCS#10 request parsing and certificate issuance
*
*****************************************************************************/

/** @addtogroup noxtls_certs */
/** @{ */

#ifndef NOXTLS_X509_CA_H_
#define NOXTLS_X509_CA_H_

#include <stdint.h>
#include "noxtls_config.h"
#include "noxtls_common.h"
#include "noxtls_x509.h"

#ifdef __cplusplus
extern "C" {
#endif

#if NOXTLS_FEATURE_X509_CA

/** subjectAltName entries a single issued certificate may copy from a request. */
#define NOXTLS_X509_CA_SAN_MAX 32U

/** Parsed PKCS#10 request. Every pointer refers into the DER given to the parser. */
typedef struct
{
    const uint8_t *der;                 /**< CertificationRequest TLV. */
    uint32_t der_len;
    const uint8_t *tbs;                 /**< CertificationRequestInfo TLV (signed bytes). */
    uint32_t tbs_len;
    const uint8_t *subject;             /**< Subject Name TLV. */
    uint32_t subject_len;
    const uint8_t *spki;                /**< SubjectPublicKeyInfo TLV. */
    uint32_t spki_len;
    const uint8_t *signature_oid;
    uint32_t signature_oid_len;
    const uint8_t *signature;
    uint32_t signature_len;
    const uint8_t *extensions;          /**< Requested Extensions SEQUENCE contents, or NULL. */
    uint32_t extensions_len;
    const uint8_t *challenge_password;  /**< Or NULL. */
    uint32_t challenge_password_len;
} noxtls_x509_csr_t;

/**
 * @brief Parse a DER PKCS#10 request without copying it. @p der must outlive @p csr.
 *
 * Parsing does not authenticate anything: call noxtls_x509_csr_verify_signature().
 *
 * @param[in,out] csr CSR.
 * @param[in] der Input data buffer.
 * @param[in] der_len Length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_csr_parse_der(noxtls_x509_csr_t *csr, const uint8_t *der, uint32_t der_len);

/**
 * @brief Decode a PEM request ("CERTIFICATE REQUEST" or "NEW CERTIFICATE REQUEST") into @p der and parse it there.
 *
 * @param[in,out] csr CSR.
 * @param[in] pem Input data buffer.
 * @param[in] pem_len Length of the input data in bytes.
 * @param[out] der Input data buffer.
 * @param[in] der_max DER max.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_csr_parse_pem(noxtls_x509_csr_t *csr, const uint8_t *pem, uint32_t pem_len,
                                          uint8_t *der, uint32_t der_max);

/**
 * @brief Verify the proof-of-possession signature with the request's own public key.
 *
 * @param[in] csr CSR.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_csr_verify_signature(const noxtls_x509_csr_t *csr);

/**
 * @brief Find a requested extension by OID.
 *
 * @param[in] csr CSR.
 * @param[in] oid OID.
 * @param[in] oid_len OID length.
 * @param[in,out] critical Critical.
 * @param[out] value Value.
 * @param[in,out] value_len Value length.
 * @return NOXTLS_RETURN_FAILED when it was not requested.
 */
noxtls_return_t noxtls_x509_csr_get_extension(const noxtls_x509_csr_t *csr, const uint8_t *oid, uint32_t oid_len,
                                              int *critical, const uint8_t **value, uint32_t *value_len);

/**
 * @brief The @p entry-th requested subjectAltName entry (NOXTLS_X509_SAN_*, raw contents).
 *
 * @param[in] csr CSR.
 * @param[in] entry Entry.
 * @param[in,out] san_type Subject Alternative Name type.
 * @param[out] san_value Subject Alternative Name value.
 * @param[in,out] san_value_len Subject Alternative Name value length.
 * @return NOXTLS_RETURN_FAILED when out of range.
 */
noxtls_return_t noxtls_x509_csr_get_san(const noxtls_x509_csr_t *csr, uint32_t entry, uint8_t *san_type,
                                        const uint8_t **san_value, uint32_t *san_value_len);

/** What noxtls_x509_issue_certificate() may take from the request. */
#define NOXTLS_X509_COPY_SAN            0x01U
#define NOXTLS_X509_COPY_KEY_USAGE      0x02U
#define NOXTLS_X509_COPY_EXT_KEY_USAGE  0x04U

/**
 * CA issuance policy. A zeroed policy copies nothing from the request and describes an end-entity
 * certificate with authority and subject key identifiers, which is refused for want of a
 * subjectAltName: copy the request's or set one in extensions.
 */
typedef struct
{
    uint32_t copy_flags;                /**< NOXTLS_X509_COPY_*. */
    uint16_t allowed_key_usage;         /**< Requested key usage bits that may be granted. */
    uint32_t allowed_ext_key_usage;     /**< Requested X509_EKU_* bits that may be granted. */
    /** Types (bit 1 << NOXTLS_X509_SAN_*) a request may carry when SAN is copied. 0 selects
     *  DNS, email, URI and IP. A request with any other type is refused. directoryName and
     *  otherName are never copied. */
    uint32_t allowed_san_types;
    /** Extensions chosen by the CA. basicConstraints comes only from here (end entity when
     *  omitted). A non-zero key_usage_bits or ext_key_usage_bits, or a non-empty SAN list,
     *  replaces what the request asked for, and so is the CA's default for requests whose own
     *  usages would not be granted. May be NULL. */
    const noxtls_x509_extensions_t *extensions;
    /** 1: refuse every dNSName holding a '*'. 0: a wildcard needs at least two labels after its
     *  own ("*.example.com"; "*.com" and "*" are always refused). No public suffix list is
     *  applied, so "*.co.uk" passes: the caller authorises the names. */
    uint8_t refuse_wildcard_names;
} noxtls_x509_issue_policy_t;

/** Inputs of noxtls_x509_issue_certificate(). */
typedef struct
{
    const x509_certificate_t *issuer;   /**< CA certificate. */
    const noxtls_x509_csr_t *csr;
    const uint8_t *serial;              /**< Unique per issuer, 1 to 20 octets (use a DRBG). */
    uint32_t serial_len;
    int64_t not_before;
    int64_t not_after;
    const noxtls_x509_issue_policy_t *policy; /**< NULL: the zeroed policy. */
} noxtls_x509_issue_params_t;

/**
 * @brief Issue a certificate for a request.
 *
 * Verifies the request signature, checks that the issuer is a CA allowed to sign certificates,
 * applies the policy, signs and verifies the result against the issuer. The caller remains
 * responsible for authorising the requested subject name and alternative names. @p out_max needs
 * 32 bytes of slack.
 *
 * With NOXTLS_X509_COPY_KEY_USAGE or NOXTLS_X509_COPY_EXT_KEY_USAGE set, a non-empty allowed set and
 * no CA value for that extension in the policy, at least one requested usage must be allowed.
 * NOXTLS_RETURN_INVALID_PARAM is returned when none is (also when the request asks for none),
 * because a certificate without the extension is valid for every purpose. An empty allowed set
 * grants nothing from the request and the extension is left out: set a CA value to restrict it.
 *
 * Names are checked on the finished certificate, NOXTLS_RETURN_INVALID_PARAM on failure:
 * - no dNSName with a wildcard the policy does not permit (see refuse_wildcard_names);
 * - an end-entity certificate needs a subjectAltName (the request's, copied with
 * NOXTLS_X509_COPY_SAN, or the CA's);
 * - when it can authenticate a TLS server (no extended key usage, serverAuth or anyExtendedKeyUsage)
 * and has no dNSName, its subject commonName must not read as a DNS name, because verifiers that
 * predate RFC 6125 6.4.4 would fall back to it.
 *
 * The issuer's own restrictions are applied to the result:
 * - notAfter is capped at the issuer's notAfter; NOXTLS_RETURN_CERT_EXPIRED when notBefore is
 * already past it.
 * - pathLenConstraint n: NOXTLS_RETURN_CERT_VERIFY_FAILED for a CA certificate when n is 0 or the
 * requested path length exceeds n - 1; an omitted path length is set to n - 1.
 * - nameConstraints: NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED when the certificate's names are not
 * permitted. Constraints of CAs above the issuer are not known here.
 *
 * @param[in] params Params.
 * @param[in] signer Cryptographic signer handle.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_issue_certificate(const noxtls_x509_issue_params_t *params,
                                              const noxtls_x509_signer_t *signer,
                                              uint8_t *out, uint32_t out_max, uint32_t *out_len);

#endif /* NOXTLS_FEATURE_X509_CA */

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_X509_CA_H_ */

/** @} */

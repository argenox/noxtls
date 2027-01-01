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
* File:    noxtls_x509.h
* Summary: X.509 Certificate Parsing and Validation
*
*****************************************************************************/

/**
 * @defgroup noxtls_certs Certificates and X.509
 * @brief ASN.1, certificate parsing (DER/PEM), and X.509 APIs.
 * @addtogroup noxtls
 */
/** @{ */

#ifndef NOXTLS_X509_H_
#define NOXTLS_X509_H_

#include <stdint.h>
#include "noxtls_common.h"
#include "pkc/ecc/noxtls_ecc.h"
#if NOXTLS_FEATURE_ML_DSA
#include "pkc/mldsa/noxtls_mldsa.h"
#endif
#if NOXTLS_FEATURE_ML_KEM
#include "pkc/mlkem/noxtls_mlkem.h"
#endif
#if NOXTLS_FEATURE_SLH_DSA
#include "pkc/slhdsa/noxtls_slhdsa.h"
#endif
#if NOXTLS_FEATURE_FALCON
#include "pkc/falcon/noxtls_falcon.h"
#endif
#include "common/noxtls_pq_param_typedefs.h"
#include "mdigest/noxtls_hash.h"
#include "noxtls_x509_signer.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Maximum certificate size */
#define X509_MAX_CERT_SIZE        NOXTLS_MAX_CERT_SIZE
/* CRLs can be larger than individual certificates (many revoked entries). */
#define X509_MAX_CRL_SIZE         (X509_MAX_CERT_SIZE * 16U)
#define X509_MAX_SUBJECT_SIZE     512U
#define X509_MAX_ISSUER_SIZE      512U
#define X509_MAX_SERIAL_SIZE      32U
#define X509_MAX_PUBLIC_KEY_SIZE  2048U
#if NOXTLS_FEATURE_ML_DSA || NOXTLS_FEATURE_SLH_DSA || NOXTLS_FEATURE_FALCON || \
    (defined(NOXTLS_RSA_MAX_KEY_SIZE) && (NOXTLS_RSA_MAX_KEY_SIZE > 4096U))
#define X509_MAX_PRIVATE_KEY_SIZE 8192U
#else
#define X509_MAX_PRIVATE_KEY_SIZE 4096U
#endif
/* RSA modulus n length in bytes for standard key sizes (1024/2048/3072/4096-bit). DER INTEGER may use this length or one more byte (leading zero). */
#define X509_RSA_MODULUS_BYTES_1024  128U
#define X509_RSA_MODULUS_BYTES_2048  256U
#define X509_RSA_MODULUS_BYTES_3072  384U
#define X509_RSA_MODULUS_BYTES_4096  512U
#define X509_RSA_MODULUS_BYTES_6144  768U    /* NOXTLS_RSA_MAX_KEY_SIZE >= 6144 */
#define X509_RSA_MODULUS_BYTES_8192  1024U   /* NOXTLS_RSA_MAX_KEY_SIZE == 8192 */
/* Legacy SAN table limits. The parser no longer stores SAN tables (entries are read from the DER
 * with noxtls_x509_san_iter_next() / noxtls_x509_certificate_get_san(), without a count or length
 * cap); these values are kept only for source compatibility. */
#define X509_SAN_DNS_MAX          8U
#define X509_SAN_DNS_LEN          256U
#define X509_SAN_EMAIL_MAX        4U
#define X509_SAN_EMAIL_LEN        256U
#define X509_SAN_URI_MAX          4U
#define X509_SAN_URI_LEN          256U
#define X509_SAN_IP_MAX           4U
#define X509_SAN_IP_BYTES         16   /* IPv4 or IPv6 */
#define X509_SAN_IP_IS_V6_BIT     0x80 /* flag in stored entry: high bit of first byte of length */
#define X509_HOSTNAME_WILDCARD_PREFIX_LEN 2U
/* Key Usage bits (RFC 5280): bit 0 = digitalSignature, 1 = nonRepudiation, 2 = keyEncipherment, 3 = dataEncipherment, 4 = keyAgreement, 5 = keyCertSign, 6 = cRLSign, 7 = encipherOnly, 8 = decipherOnly */
#define X509_KEY_USAGE_DIGITAL_SIGNATURE    ((uint32_t)1U << 0)
#define X509_KEY_USAGE_NON_REPUDIATION     ((uint32_t)1U << 1)
#define X509_KEY_USAGE_KEY_ENCIPHERMENT    ((uint32_t)1U << 2)
#define X509_KEY_USAGE_DATA_ENCIPHERMENT   ((uint32_t)1U << 3)
#define X509_KEY_USAGE_KEY_AGREEMENT       ((uint32_t)1U << 4)
#define X509_KEY_USAGE_KEY_CERT_SIGN       ((uint32_t)1U << 5)
#define X509_KEY_USAGE_CRL_SIGN            ((uint32_t)1U << 6)
#define X509_KEY_USAGE_ENCIPHER_ONLY       ((uint32_t)1U << 7)
#define X509_KEY_USAGE_DECIPHER_ONLY       ((uint32_t)1U << 8)
/* Extended Key Usage bits (RFC 5280 id-kp-*): serverAuth, clientAuth, codeSigning, emailProtection, timeStamping, OCSPSigning, anyExtendedKeyUsage */
#define X509_EKU_SERVER_AUTH       (1U << 0)
#define X509_EKU_CLIENT_AUTH       (1U << 1)
#define X509_EKU_CODE_SIGNING      (1U << 2)
#define X509_EKU_EMAIL_PROTECTION  (1U << 3)
#define X509_EKU_TIME_STAMPING     (1U << 4)
#define X509_EKU_OCSP_SIGNING      (1U << 5)
#define X509_EKU_ANY               (1U << 6)
/* Basic Constraints path length: use -1 or 0xFFFF when not present */
#define X509_BC_PATH_LEN_ABSENT   (-1)
/* Authority/Subject Key Identifier max stored length */
#define X509_KEY_ID_MAX_LEN        32U

/** Maximum revoked serial entries stored when parsing a CRL (larger CRLs fail parse). */
#define NOXTLS_X509_CRL_MAX_REVOKED 2048U

/**
 * @brief Bitmask for optional X.509 verification details (mbedTLS-style flags).
 * @details Set by noxtls_x509_verify_*_ex when \p flags_out is non-NULL. Bits are ORed on failure paths
 *          and may be set on success (e.g. CRL matched and checked).
 */
typedef uint32_t noxtls_x509_verify_flags_t;
/** Certificate serial matched a revoked entry on an applicable CRL. */
#define NOXTLS_X509_VERIFY_FLAG_CERT_REVOKED       (1U << 0)
/** CRL nextUpdate is present and current time is past nextUpdate (strict stale policy). */
#define NOXTLS_X509_VERIFY_FLAG_CRL_EXPIRED        (1U << 1)
/** CRL signature verification against the issuer failed. */
#define NOXTLS_X509_VERIFY_FLAG_CRL_BAD_SIGNATURE  (1U << 2)
/** A CRL was supplied but no CRL in the list matched any issuer in the validated chain (informational). */
#define NOXTLS_X509_VERIFY_FLAG_CRL_NO_MATCH       (1U << 3)
/** At least one supplied CRL matched an issuer DN and was evaluated (signature/time/revocation). */
#define NOXTLS_X509_VERIFY_FLAG_CRL_USED           (1U << 4)
/** A CRL list was supplied but at least one chain level had no applicable CRL (status unknown at that level).
 *  Set per level, unlike NOXTLS_X509_VERIFY_FLAG_CRL_NO_MATCH; fatal only when CRL coverage is required. */
#define NOXTLS_X509_VERIFY_FLAG_CRL_LEVEL_UNCOVERED (1U << 5)
/** The current-clock mode found no clock (NOXTLS_HAVE_TIME 0 and nothing installed with
 *  noxtls_platform_set_time()): certificate validity periods and CRL freshness were not
 *  judged. Set whether or not the verification succeeded. */
#define NOXTLS_X509_VERIFY_FLAG_TIME_NOT_CHECKED   (1U << 6)

/**
 * Upper bound on the number of peer-presented certificates (intermediates, leaf excluded) that path
 * validation will consider. A larger presented chain is rejected before any signature is verified.
 */
#ifndef NOXTLS_X509_MAX_PRESENTED_CERTS
#define NOXTLS_X509_MAX_PRESENTED_CERTS 16U
#endif

/**
 * Upper bound on the number of signature verifications performed while building and validating one
 * certification path (issuer candidates from the trust anchors and the presented chain). Bounds the
 * work a peer can cause with many same-name issuer candidates.
 */
#ifndef NOXTLS_X509_MAX_PATH_SIGNATURE_CHECKS
#define NOXTLS_X509_MAX_PATH_SIGNATURE_CHECKS 24U
#endif

/**
 * Default for noxtls_x509_set_crl_require_coverage(): when 1 and a CRL list is supplied, every chain
 * level must be covered by an applicable CRL from its issuer, otherwise verification fails with
 * NOXTLS_RETURN_CRL_VERIFY_FAILED. 0 (default) keeps the soft-fail behavior: an uncovered level is
 * treated as not revoked and only reported through NOXTLS_X509_VERIFY_FLAG_CRL_LEVEL_UNCOVERED.
 */
#ifndef NOXTLS_X509_CRL_REQUIRE_COVERAGE
#define NOXTLS_X509_CRL_REQUIRE_COVERAGE 0
#endif

/**
 * Name Constraints work limits for one path validation (RFC 5280 6.1.3 (b)/(c)). Exceeding any of
 * them rejects the path with NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED, so a peer cannot make
 * validation cost grow with the product of its subjectAltName entries and subtrees.
 */
/** Total name-to-subtree comparison budget of one validation, over every candidate path. A
 *  comparison costs one unit plus one per 64 octets of the two names compared. */
#ifndef NOXTLS_X509_MAX_NC_COMPARISONS
#define NOXTLS_X509_MAX_NC_COMPARISONS 65536U
#endif
/** Most subtrees (permitted plus excluded) one nameConstraints extension may hold. */
#ifndef NOXTLS_X509_MAX_NC_SUBTREES
#define NOXTLS_X509_MAX_NC_SUBTREES 128U
#endif
/** Most subjectAltName entries a certificate under name constraints may carry. */
#ifndef NOXTLS_X509_MAX_NC_SAN_ENTRIES
#define NOXTLS_X509_MAX_NC_SAN_ENTRIES 256U
#endif

/** Bits of x509_certificate_t::ext_flags (extensions seen at parse, whatever their decoded value). */
#define X509_EXT_FLAG_KEY_USAGE          0x01U  /**< Key Usage extension present. */
#define X509_EXT_FLAG_EXT_KEY_USAGE      0x02U  /**< Extended Key Usage extension present. */
#define X509_EXT_FLAG_NAME_CONSTRAINTS   0x04U  /**< nameConstraints extension present (enforced in path validation). */
#define X509_EXT_FLAG_SUBJECT_ALT_NAME   0x08U  /**< subjectAltName present, of any name type (no CN host names). */

/** Bits of x509_certificate_t::validity_flags. */
#define X509_VALIDITY_NOT_BEFORE_PRESENT  0x01U  /**< notBefore was found (not_before_time is meaningful unless _BAD). */
#define X509_VALIDITY_NOT_AFTER_PRESENT   0x02U  /**< notAfter was found. */
#define X509_VALIDITY_NOT_BEFORE_BAD      0x04U  /**< notBefore is present but not a valid UTCTime/GeneralizedTime. */
#define X509_VALIDITY_NOT_AFTER_BAD       0x08U  /**< notAfter is present but not a valid UTCTime/GeneralizedTime. */

/**
 * X.509 certificate (zero-copy view).
 *
 * Every pointer member points into the certificate DER held in @ref raw_data; nothing else is
 * allocated. After noxtls_x509_certificate_parse_der() / _pem() / _load_file() the DER is a heap
 * copy owned by the structure (@ref raw_data_owned != NULL) and released by
 * noxtls_x509_certificate_free(). After noxtls_x509_certificate_parse_der_nocopy() the DER is
 * borrowed: the caller must keep it unchanged and alive until the certificate is freed (flash
 * resident CAs, TLS message buffers during verification).
 *
 * Lengths of the variable-size fields are given by the matching *_len member. The structure is
 * read-only for applications: prefer the noxtls_x509_certificate_get_*() accessors, which keep
 * working when the layout changes. Do not copy the structure by value and free both copies.
 *
 * Layout change (memory reduction): the former fixed arrays (serial, OIDs, issuer/subject DER,
 * issuer_dn/subject_dn text, public_key[2048], Ed25519/Ed448/PQ key copies, SAN name tables) are
 * now pointers into @ref raw_data; issuer_dn/subject_dn text is rendered on demand with
 * noxtls_x509_certificate_get_issuer_dn() / _get_subject_dn(); notBefore/notAfter are parsed
 * once into seconds since the Unix epoch (not_before_time / not_after_time, raw strings via
 * noxtls_x509_certificate_get_validity_raw()); SAN entries are read with the noxtls_x509_san_iter_*()
 * iterator or noxtls_x509_certificate_get_san().
 */
NOXTLS_MSVC_WARNING_PUSH
NOXTLS_MSVC_DISABLE_PADDING
typedef struct
{
    /* Validity, seconds since the Unix epoch (see validity_flags). First for alignment. */
    int64_t not_before_time;
    int64_t not_after_time;

    /* Raw certificate data (complete Certificate SEQUENCE TLV). */
    const uint8_t *raw_data;
    uint32_t raw_data_len;
    /** Heap buffer owned by this structure (== raw_data), or NULL when raw_data is borrowed. */
    uint8_t *raw_data_owned;

    /* TBSCertificate TLV (the signed bytes). */
    const uint8_t *tbs_certificate;
    uint32_t tbs_certificate_len;

    /* Serial number INTEGER contents (serial_number_len octets, at most X509_MAX_SERIAL_SIZE). */
    const uint8_t *serial_number;
    /* Outer signatureAlgorithm OID contents. */
    const uint8_t *signature_algorithm_oid;
    /* Issuer / subject Name: SEQUENCE contents (RDNSequence without the outer tag/length). */
    const uint8_t *issuer;
    const uint8_t *subject;

    /* Subject Public Key Info */
    const uint8_t *public_key_algorithm_oid;  /* AlgorithmIdentifier OID contents */
    const uint8_t *ecc_curve_oid;             /* id-ecPublicKey namedCurve OID contents, or NULL */
    const uint8_t *public_key;                /* subjectPublicKey BIT STRING contents after the unused-bits octet */
    uint32_t public_key_len;

    /* RSA public key (if RSA): INTEGER contents (may carry a leading 0x00). */
    const uint8_t *rsa_modulus;
    uint32_t rsa_modulus_len;
    const uint8_t *rsa_exponent;
    uint32_t rsa_exponent_len;

    /* ECC public key (if id-ecPublicKey): uncompressed point 0x04 || X || Y, validated at parse. */
    const uint8_t *ecc_public_key;
    uint32_t ecc_public_key_len;

    /* Ed25519 (32 bytes, OID 1.3.101.112) / Ed448 (57 bytes, OID 1.3.101.113) raw public key. */
    const uint8_t *ed25519_public_key;
    const uint8_t *ed448_public_key;

#if NOXTLS_FEATURE_ML_DSA
    /* ML-DSA public key (public_key_len bytes; private-use parser support for PQ cert experiments). */
    const uint8_t *mldsa_public_key;
    noxtls_mldsa_param_t mldsa_param;
#endif
#if NOXTLS_FEATURE_ML_KEM
    /* ML-KEM public key in RFC 9935 SubjectPublicKeyInfo (raw key octets, no ASN.1 wrapping). */
    const uint8_t *mlkem_public_key;
    noxtls_mlkem_param_t mlkem_param;
#endif
#if NOXTLS_FEATURE_SLH_DSA
    /* SLH-DSA public key (public_key_len bytes). */
    const uint8_t *slhdsa_public_key;
    noxtls_slhdsa_param_t slhdsa_param;
#endif
#if NOXTLS_FEATURE_FALCON
    /* FALCON public key (public_key_len bytes). */
    const uint8_t *falcon_public_key;
    noxtls_falcon_param_t falcon_param;
#endif

    /* Extensions (v3): Extensions SEQUENCE TLV inside the [3] wrapper, or NULL. */
    const uint8_t *extensions;
    uint32_t extensions_len;
    /* Parsed: Authority / Subject Key Identifier octets (at most X509_KEY_ID_MAX_LEN), or NULL. */
    const uint8_t *authority_key_id;
    const uint8_t *subject_key_id;

    /* Signature value (BIT STRING contents after the unused-bits octet). */
    const uint8_t *signature;
    uint32_t signature_len;

    /* Parsed: Extended Key Usage (X509_EKU_*). Presence is X509_EXT_FLAG_EXT_KEY_USAGE in ext_flags:
     * a present EKU listing only unrecognized purposes has bits 0. */
    uint32_t ext_key_usage_bits;
    /* Parsed: Basic Constraints pathLenConstraint (values above 32767 are stored as 32767, which
     * exceeds any verifiable depth) or X509_BC_PATH_LEN_ABSENT */
    int16_t basic_constraints_path_len;

    uint16_t issuer_len;
    uint16_t subject_len;
    /* Parsed: Key Usage (bitmask, X509_KEY_USAGE_*). Presence is X509_EXT_FLAG_KEY_USAGE in ext_flags. */
    uint16_t key_usage_bits;
    uint8_t serial_number_len;
    uint8_t signature_algorithm_oid_len;
    uint8_t public_key_algorithm_oid_len;
    uint8_t ecc_curve_oid_len;
    uint8_t authority_key_id_len;       /* 0 = absent */
    uint8_t subject_key_id_len;         /* 0 = absent */

    /* Certificate version: 0 = v1, 1 = v2, 2 = v3 */
    uint8_t version;
    /* Parsed: Basic Constraints cA: 0 = not CA, 1 = CA, -1 = extension absent */
    int8_t basic_constraints_ca;
    /* Number of non-empty SAN dNSName entries (saturates at 255). A dNSName containing a NUL
     * octet counts as present but never matches a hostname. */
    uint8_t san_dns_count;
    /* X509_VALIDITY_* bits */
    uint8_t validity_flags;
    /* X509_EXT_FLAG_* bits */
    uint8_t ext_flags;
    uint8_t has_ed25519;  /* 1 if subject public key is Ed25519 */
    uint8_t has_ed448;    /* 1 if subject public key is Ed448 */
    uint8_t has_mldsa;
    uint8_t has_mlkem;
    uint8_t has_slhdsa;
    uint8_t has_falcon;

    /* Strict profile metadata, decoded from the original DER. */
    uint8_t signature_algorithm_params_present;
    uint8_t public_key_algorithm_params_present;
    uint8_t key_usage_critical;
    uint8_t basic_constraints_critical;

    /* Parsed flag */
    uint8_t parsed;
} x509_certificate_t;
NOXTLS_MSVC_WARNING_POP

/* X.509 Certificate Chain */
NOXTLS_MSVC_WARNING_PUSH
NOXTLS_MSVC_DISABLE_PADDING
typedef struct
{
    x509_certificate_t *certs;
    uint32_t count;
    uint32_t capacity;
} x509_certificate_chain_t;
NOXTLS_MSVC_WARNING_POP

/**
 * @brief Parsed X.509 CRL (CertificateList) with optional linked list via \p next (mbedTLS-style chain).
 */
#include "certs/noxtls_x509_crl_fwd.h"
NOXTLS_MSVC_WARNING_PUSH
NOXTLS_MSVC_DISABLE_PADDING
/** Bits of noxtls_x509_crl_t::time_flags. */
#define X509_CRL_THIS_UPDATE_BAD  0x01U  /**< thisUpdate is not a valid UTCTime/GeneralizedTime. */
#define X509_CRL_NEXT_UPDATE_BAD  0x02U  /**< nextUpdate is present but not valid. */
/** Bits of noxtls_x509_crl_t::scope_flags (RFC 5280 5.2.5 issuingDistributionPoint). */
#define X509_CRL_SCOPE_ONLY_USER_CERTS  0x01U  /**< onlyContainsUserCerts: applies to end-entity certificates only. */
#define X509_CRL_SCOPE_ONLY_CA_CERTS    0x02U  /**< onlyContainsCACerts: applies to CA certificates only. */
#define X509_CRL_SCOPE_DIST_POINT       0x04U  /**< distributionPoint fullName present (idp_dist_point). */

/*
 * Zero-copy CRL: every pointer refers into raw_data (owned copy after
 * noxtls_x509_crl_parse_der(), borrowed after noxtls_x509_crl_parse_der_nocopy()).
 * The revoked serial numbers are not copied into a table: revokedCertificates is
 * validated at parse time and scanned in place by noxtls_x509_crl_serial_is_revoked()
 * / noxtls_x509_crl_get_revoked_serial(). Removed members: issuer_dn (render with
 * noxtls_x509_parse_distinguished_name(issuer, issuer_len, ...)), this_update /
 * next_update strings (now this_update_time / next_update_time), revoked_serials /
 * revoked_serial_lens (use noxtls_x509_crl_get_revoked_serial()).
 */
struct noxtls_x509_crl
{
    int64_t this_update_time;               /**< thisUpdate, seconds since the Unix epoch */
    int64_t next_update_time;               /**< nextUpdate (valid when has_next_update) */
    const uint8_t *raw_data;                /**< Complete CertificateList DER */
    uint32_t raw_data_len;
    uint8_t *raw_data_owned;                /**< Heap copy owned by the CRL, or NULL when borrowed */
    const uint8_t *issuer;                  /**< Issuer Name SEQUENCE contents */
    uint32_t issuer_len;
    const uint8_t *signature_algorithm_oid; /**< TBSCertList signature OID contents */
    uint32_t signature_algorithm_oid_len;
    const uint8_t *signature;               /**< Signature BIT STRING contents after the unused-bits octet */
    uint32_t signature_len;
    const uint8_t *tbs_crl;                 /**< TBSCertList TLV (signed bytes) */
    uint32_t tbs_crl_len;
    const uint8_t *revoked_list;            /**< revokedCertificates SEQUENCE contents, or NULL */
    uint32_t revoked_list_len;
    uint32_t revoked_count;
    const uint8_t *idp_dist_point;          /**< issuingDistributionPoint distributionPoint fullName contents, or NULL */
    uint32_t idp_dist_point_len;
    const uint8_t *authority_key_id;        /**< authorityKeyIdentifier keyIdentifier octets, or NULL */
    uint8_t authority_key_id_len;           /**< Length of authority_key_id (0 = absent) */
    uint8_t has_next_update;
    uint8_t time_flags;                     /**< X509_CRL_*_BAD bits */
    uint8_t scope_flags;                    /**< X509_CRL_SCOPE_* bits (issuingDistributionPoint) */
    uint8_t version;                         /**< TBSCertList version (1 = v2); absent = v1 (0). */
    uint8_t signature_algorithm_params_present; /**< Parameters were present in the TBS signature AlgorithmIdentifier. */
    uint8_t signature_unused_bits;           /**< BIT STRING unused-bit count from signatureValue. */
    int parsed;
    struct noxtls_x509_crl *next;
};
NOXTLS_MSVC_WARNING_POP

/**
 * @brief Handle X.509 CRL Initialize.
 *
 * @param[in,out] crl X.509 Certificate Revocation List.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_crl_init(noxtls_x509_crl_t *crl);
/**
 * @brief Free this CRL and any linked CRLs in \p next.
 *
 * @param[in,out] crl X.509 Certificate Revocation List.
 */
void noxtls_x509_crl_free(noxtls_x509_crl_t *crl);
/**
 * @brief Parse a DER CRL (one heap copy of the DER, at most X509_MAX_CRL_SIZE bytes; no other allocation).
 *
 * @param[in,out] crl X.509 Certificate Revocation List.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_crl_parse_der(noxtls_x509_crl_t *crl, const uint8_t *data, uint32_t len);
/**
 * @brief Parse a DER CRL without copying it: @p data must outlive the CRL (no heap).
 *
 * @param[in,out] crl X.509 Certificate Revocation List.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_crl_parse_der_nocopy(noxtls_x509_crl_t *crl, const uint8_t *data, uint32_t len);
/**
 * @brief The @p index-th revoked serial number (INTEGER contents, in CRL order).
 *
 * @param[in] crl X.509 Certificate Revocation List.
 * @param[in] entry_index Entry index.
 * @param[out] serial Serial.
 * @param[in,out] serial_len Serial length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_crl_get_revoked_serial(const noxtls_x509_crl_t *crl, uint32_t entry_index,
                                                   const uint8_t **serial, uint32_t *serial_len);
/**
 * @brief Handle X.509 CRL parse PEM.
 *
 * @param[in,out] crl X.509 Certificate Revocation List.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_crl_parse_pem(noxtls_x509_crl_t *crl, const uint8_t *data, uint32_t len);
/**
 * @brief Handle X.509 CRL load file.
 *
 * @param[in,out] crl X.509 Certificate Revocation List.
 * @param[in] filename Filename.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_crl_load_file(noxtls_x509_crl_t *crl, const uint8_t *filename);

/**
 * @brief Returns 1 if \p cert serial appears on \p crl (requires parsed CRL).
 *
 * @param[in] crl X.509 Certificate Revocation List.
 * @param[in] cert X.509 certificate structure.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int noxtls_x509_crl_serial_is_revoked(const noxtls_x509_crl_t *crl, const x509_certificate_t *cert);

/**
 * @brief Verify a CRL signature against the issuer certificate.
 *
 * @param[in] crl Parsed CRL.
 * @param[in] issuer Parsed issuer certificate (Key Usage, if present, must allow cRLSign).
 * @param[in,out] flags_out Optional verification flags; ORed with NOXTLS_X509_VERIFY_FLAG_CRL_BAD_SIGNATURE on signature failure.
 * @return NOXTLS_RETURN_SUCCESS on valid signature, NOXTLS_RETURN_CRL_VERIFY_FAILED or an algorithm/parameter error otherwise.
 */
noxtls_return_t noxtls_x509_crl_verify_signature(const noxtls_x509_crl_t *crl, const x509_certificate_t *issuer,
                                                 noxtls_x509_verify_flags_t *flags_out);

/** Size of not_before/not_after strings in noxtls_cert_verify_failure_info_t (ASN.1 time, e.g. YYYYMMDDHHMMSSZ). */
#define NOXTLS_CERT_FAIL_TIME_MAX 16
/** Size of subject_dn and expected_hostname in noxtls_cert_verify_failure_info_t. */
#define NOXTLS_CERT_FAIL_DN_HOSTNAME_MAX 256

/**
 * Detailed certificate verification failure information.
 * Populated by X.509 APIs on certificate parse or verification failure; call noxtls_cert_verify_failure_get() after a failure to retrieve.
 * Fields are null-terminated where applicable; unused fields are zeroed.
 */
NOXTLS_MSVC_WARNING_PUSH
NOXTLS_MSVC_DISABLE_PADDING
typedef struct
{
    noxtls_return_t return_code;       /**< The return code that was/will be returned (e.g. NOXTLS_RETURN_CERT_EXPIRED). */
    uint8_t not_before[NOXTLS_CERT_FAIL_TIME_MAX];   /**< Certificate notBefore (ASN.1 time string). Set on time/validity failures. */
    uint8_t not_after[NOXTLS_CERT_FAIL_TIME_MAX];    /**< Certificate notAfter (ASN.1 time string). Set on time/validity failures. */
    uint8_t subject_dn[NOXTLS_CERT_FAIL_DN_HOSTNAME_MAX]; /**< Subject DN of the certificate that failed. */
    uint8_t expected_hostname[NOXTLS_CERT_FAIL_DN_HOSTNAME_MAX]; /**< Expected hostname (on hostname mismatch). */
    uint32_t cert_index;                /**< Index in chain (0-based) when chain verification fails; 0 for single-cert. */
    int populated;                      /**< 1 if this struct was filled by a failure; 0 otherwise. */
} noxtls_cert_verify_failure_info_t;
NOXTLS_MSVC_WARNING_POP

/**
 * @brief Clear the last certificate failure detail (e.g. before a new verification).
 */
void noxtls_cert_verify_failure_clear(void);
/**
 * @brief Get the last certificate verification/parse failure detail. Copy the stored failure info into \p out; sets out->populated to 1 if a failure was ever stored, 0 otherwise. Safe to call after any X.509 API that returns a CERT_* or verification failure.
 *
 * @param[out] out Output buffer.
 */
void noxtls_cert_verify_failure_get(noxtls_cert_verify_failure_info_t *out);

/**
 * @brief X.509 Certificate Functions
 *
 * @param[in,out] cert X.509 certificate structure.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_init(x509_certificate_t *cert);
/**
 * @brief Handle X.509 certificate Release.
 *
 * @param[in,out] cert X.509 certificate structure.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_free(x509_certificate_t *cert);
#if NOXTLS_FEATURE_TLS13_RAW_PUBLIC_KEY || NOXTLS_FEATURE_TLS12
/**
 * @brief Fill the public key view of an initialized certificate object from a bare SubjectPublicKeyInfo DER (RFC 7250 raw public keys). The fields borrow @p spki, which must outlive the object; there is no name, validity or extension.
 *
 * @param[in,out] cert X.509 certificate structure.
 * @param[in] spki SubjectPublicKeyInfo.
 * @param[in] spki_len SubjectPublicKeyInfo length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_parse_spki(x509_certificate_t *cert, const uint8_t *spki,
                                                   uint32_t spki_len);
#endif
/**
 * @brief Handle X.509 certificate parse DER.
 *
 * @param[in,out] cert X.509 certificate structure.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_parse_der(x509_certificate_t *cert, const uint8_t *data, uint32_t len);
/**
 * @brief Handle X.509 certificate parse PEM.
 *
 * @param[in,out] cert X.509 certificate structure.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_parse_pem(x509_certificate_t *cert, const uint8_t *data, uint32_t len);
/**
 * @brief Handle X.509 certificate load file.
 *
 * @param[in,out] cert X.509 certificate structure.
 * @param[in] filename Filename.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_load_file(x509_certificate_t *cert, const uint8_t *filename);
/**
 * @brief Handle X.509 certificate verify signature.
 *
 * @param[in] cert X.509 certificate structure.
 * @param[in] issuer Issuer X.509 certificate.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_verify_signature(const x509_certificate_t *cert, const x509_certificate_t *issuer);
/**
 * @brief Handle X.509 certificate check validity.
 *
 * @param[in] cert X.509 certificate structure.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_check_validity(const x509_certificate_t *cert);
/**
 * @brief Handle X.509 certificate get public key.
 *
 * @param[in] cert X.509 certificate structure.
 * @param[out] key Key.
 * @param[in,out] key_type Key type.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_get_public_key(const x509_certificate_t *cert, void **key, uint32_t *key_type);
/**
 * @brief Handle X.509 certificate get public key.
 *
 * @param[in] cert X.509 certificate structure.
 * @param[out] key Key.
 * @param[in,out] key_type Key type.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t x509_certificate_get_public_key(const x509_certificate_t *cert, void **key, uint32_t *key_type);

/**
 * @brief Parse a DER certificate without copying it (borrow mode). Same checks as noxtls_x509_certificate_parse_der(), but @p data is referenced instead of copied: it must stay valid and unchanged until noxtls_x509_certificate_free() (flash-resident CAs, TLS handshake buffers). No heap is used.
 *
 * @param[in,out] cert X.509 certificate structure.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_parse_der_nocopy(x509_certificate_t *cert, const uint8_t *data, uint32_t len);

/* ---- Accessors (zero-copy views into the certificate DER; valid while the certificate is) ---- */
/**
 * @brief Complete certificate DER.
 *
 * @param[in] cert X.509 certificate structure.
 * @param[out] der Input data buffer.
 * @param[in,out] der_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_get_der(const x509_certificate_t *cert, const uint8_t **der, uint32_t *der_len);
/**
 * @brief TBSCertificate TLV (the signed bytes).
 *
 * @param[in] cert X.509 certificate structure.
 * @param[out] tbs To-be-signed.
 * @param[in,out] tbs_len To-be-signed length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_get_tbs(const x509_certificate_t *cert, const uint8_t **tbs, uint32_t *tbs_len);
/**
 * @brief Serial number INTEGER contents.
 *
 * @param[in] cert X.509 certificate structure.
 * @param[out] serial Serial.
 * @param[in,out] serial_len Serial length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_get_serial(const x509_certificate_t *cert, const uint8_t **serial, uint32_t *serial_len);
/**
 * @brief Issuer Name as DER RDNSequence contents (no outer SEQUENCE header).
 *
 * @param[in] cert X.509 certificate structure.
 * @param[out] name Name.
 * @param[in,out] name_len Name length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_get_issuer_der(const x509_certificate_t *cert, const uint8_t **name, uint32_t *name_len);
/**
 * @brief Subject Name as DER RDNSequence contents (no outer SEQUENCE header).
 *
 * @param[in] cert X.509 certificate structure.
 * @param[out] name Name.
 * @param[in,out] name_len Name length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_get_subject_der(const x509_certificate_t *cert, const uint8_t **name, uint32_t *name_len);
/**
 * @brief Render the issuer / subject Name as text ("CN=..., O=...") into @p out (NUL-terminated, truncated to @p out_size). Formerly the issuer_dn / subject_dn members (256 bytes each).
 *
 * @param[in] cert X.509 certificate structure.
 * @param[out] out Output buffer.
 * @param[in] out_size Out size.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_get_issuer_dn(const x509_certificate_t *cert, uint8_t *out, uint32_t out_size);
/**
 * @brief Handle X.509 certificate get subject Distinguished Name.
 *
 * @param[in] cert X.509 certificate structure.
 * @param[out] out Output buffer.
 * @param[in] out_size Out size.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_get_subject_dn(const x509_certificate_t *cert, uint8_t *out, uint32_t out_size);
/**
 * @brief notBefore / notAfter in seconds since the Unix epoch. Returns NOXTLS_RETURN_BAD_DATA when a time is present but malformed, NOXTLS_RETURN_FAILED when the certificate has no validity.
 *
 * @param[in] cert X.509 certificate structure.
 * @param[in,out] not_before Not before.
 * @param[in,out] not_after Not after.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_get_validity(const x509_certificate_t *cert, int64_t *not_before, int64_t *not_after);
/**
 * @brief notBefore / notAfter raw ASN.1 time contents (UTCTime / GeneralizedTime, not NUL-terminated), for noxtls_x509_parse_time(). Outputs may be NULL; an absent time yields NULL / 0.
 *
 * @param[in] cert X.509 certificate structure.
 * @param[out] not_before Not before.
 * @param[in,out] not_before_len Not before length.
 * @param[out] not_after Not after.
 * @param[in,out] not_after_len Not after length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_get_validity_raw(const x509_certificate_t *cert,
                                                         const uint8_t **not_before, uint32_t *not_before_len,
                                                         const uint8_t **not_after, uint32_t *not_after_len);
/**
 * @brief Outer signatureAlgorithm OID contents.
 *
 * @param[in] cert X.509 certificate structure.
 * @param[out] oid OID.
 * @param[in,out] oid_len OID length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_get_signature_algorithm(const x509_certificate_t *cert, const uint8_t **oid, uint32_t *oid_len);
/**
 * @brief Signature value (BIT STRING contents after the unused-bits octet).
 *
 * @param[in] cert X.509 certificate structure.
 * @param[out] sig Signature.
 * @param[in,out] sig_len Signature length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_get_signature(const x509_certificate_t *cert, const uint8_t **sig, uint32_t *sig_len);
/**
 * @brief SubjectPublicKeyInfo: algorithm OID contents and subjectPublicKey bytes (after the unused-bits octet). Either output pair may be NULL.
 *
 * @param[in] cert X.509 certificate structure.
 * @param[out] alg_oid Algorithm OID.
 * @param[in,out] alg_oid_len Algorithm OID length.
 * @param[out] key Key.
 * @param[in,out] key_len Key length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_get_public_key_info(const x509_certificate_t *cert,
                                                            const uint8_t **alg_oid, uint32_t *alg_oid_len,
                                                            const uint8_t **key, uint32_t *key_len);
/**
 * @brief Authority / Subject Key Identifier octets; NOXTLS_RETURN_FAILED when absent.
 *
 * @param[in] cert X.509 certificate structure.
 * @param[out] kid Kid.
 * @param[in,out] kid_len Kid length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_get_authority_key_id(const x509_certificate_t *cert, const uint8_t **kid, uint32_t *kid_len);
/**
 * @brief Handle X.509 certificate get subject key id.
 *
 * @param[in] cert X.509 certificate structure.
 * @param[out] kid Kid.
 * @param[in,out] kid_len Kid length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_get_subject_key_id(const x509_certificate_t *cert, const uint8_t **kid, uint32_t *kid_len);

/**
 * @brief Read the SubjectPublicKeyInfo algorithm OID straight from certificate DER with a small ASN.1 walk (no parse, no heap, < 100 bytes of stack). @p oid points into @p der.
 *
 * @param[in] der Input data buffer.
 * @param[in] der_len Length in bytes.
 * @param[out] oid OID.
 * @param[in,out] oid_len OID length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_der_get_spki_algorithm(const uint8_t *der, uint32_t der_len,
                                                   const uint8_t **oid, uint32_t *oid_len);

/* ---- Subject Alternative Name iteration (GeneralName choice = context tag number) ---- */
#define NOXTLS_X509_SAN_OTHER_NAME   0U  /**< otherName [0] (value = constructed contents) */
#define NOXTLS_X509_SAN_EMAIL        1U  /**< rfc822Name [1] (IA5String bytes) */
#define NOXTLS_X509_SAN_DNS          2U  /**< dNSName [2] (IA5String bytes) */
#define NOXTLS_X509_SAN_DIRECTORY    4U  /**< directoryName [4] */
#define NOXTLS_X509_SAN_URI          6U  /**< uniformResourceIdentifier [6] */
#define NOXTLS_X509_SAN_IP           7U  /**< iPAddress [7] (4 or 16 octets) */
#define NOXTLS_X509_SAN_ANY          0xFFU /**< Filter value for noxtls_x509_certificate_san_count() / _get_san(): any type */

/** Iterator over every GeneralName of every subjectAltName extension; never owns memory. */
typedef struct
{
    const uint8_t *ext_next;   /**< Next unread Extension in the Extensions SEQUENCE. */
    const uint8_t *ext_end;    /**< End of the Extensions SEQUENCE contents. */
    const uint8_t *gn_next;    /**< Next unread GeneralName of the current SAN extension. */
    const uint8_t *gn_end;     /**< End of the current GeneralNames SEQUENCE. */
} noxtls_x509_san_iter_t;

/**
 * @brief Start iterating the SAN entries of a parsed certificate (empty when there is no SAN).
 *
 * @param[in,out] iter Iter.
 * @param[in] cert X.509 certificate structure.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_san_iter_init(noxtls_x509_san_iter_t *iter, const x509_certificate_t *cert);
/**
 * @brief Return the next GeneralName: @p type is the context tag number (NOXTLS_X509_SAN_*), @p value / @p value_len the raw contents (not NUL-terminated, may contain any octet). *has_entry is 0 at the end; a malformed entry ends the iteration.
 *
 * @param[in,out] iter Iter.
 * @param[in,out] type Type.
 * @param[out] value Value.
 * @param[in,out] value_len Value length.
 * @param[in,out] has_entry Has entry.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_san_iter_next(noxtls_x509_san_iter_t *iter, uint8_t *type,
                                          const uint8_t **value, uint32_t *value_len, int *has_entry);
/**
 * @brief Number of SAN entries of @p type (NOXTLS_X509_SAN_ANY counts all).
 *
 * @param[in] cert X.509 certificate structure.
 * @param[in] type Type.
 * @return Computed length or value, or 0 on error.
 */
uint32_t noxtls_x509_certificate_san_count(const x509_certificate_t *cert, uint8_t type);
/**
 * @brief The @p index-th (0-based) SAN entry of @p type; NOXTLS_RETURN_FAILED when out of range.
 *
 * @param[in] cert X.509 certificate structure.
 * @param[in] type Type.
 * @param[in] san_index Subject Alternative Name index.
 * @param[out] value Value.
 * @param[in,out] value_len Value length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_get_san(const x509_certificate_t *cert, uint8_t type, uint32_t san_index,
                                                const uint8_t **value, uint32_t *value_len);

/* X.509 Certificate Chain Functions */
/**
 * @brief Initialize an empty chain. Allocates nothing: slots are allocated by the first add.
 *
 * @param[in,out] chain X.509 certificate chain.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_chain_init(x509_certificate_chain_t *chain);
/**
 * @brief Handle X.509 certificate chain Release.
 *
 * @param[in,out] chain X.509 certificate chain.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_chain_free(x509_certificate_chain_t *chain);
/**
 * @brief Append a deep copy of @p cert (re-parsed from its DER into one owned DER copy). The slot array grows linearly by NOXTLS_X509_CHAIN_INITIAL_CAPACITY slots; a capacity-0 (just initialized) chain is valid.
 *
 * @param[in,out] chain X.509 certificate chain.
 * @param[in] cert X.509 certificate structure.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_chain_add(x509_certificate_chain_t *chain, const x509_certificate_t *cert);
/**
 * @brief Grow the slot array to at least @p capacity slots (exact size; use before adding a known count).
 *
 * @param[in,out] chain X.509 certificate chain.
 * @param[in] capacity Maximum capacity of the output buffer in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_chain_reserve(x509_certificate_chain_t *chain, uint32_t capacity);
/**
 * @brief Parse DER straight into a new chain slot (one owned DER copy, no temporary certificate).
 *
 * @param[in,out] chain X.509 certificate chain.
 * @param[in] der Input data buffer.
 * @param[in] der_len Length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_chain_add_der(x509_certificate_chain_t *chain, const uint8_t *der, uint32_t der_len);
/**
 * @brief Parse DER into a new chain slot in borrow mode (no copy): @p der must outlive the chain (TLS Certificate message during verification, flash-resident CAs).
 *
 * @param[in,out] chain X.509 certificate chain.
 * @param[in] der Input data buffer.
 * @param[in] der_len Length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_chain_add_der_nocopy(x509_certificate_chain_t *chain, const uint8_t *der, uint32_t der_len);
/**
 * @brief Append a peer-presented intermediate (leaf excluded) in borrow mode. Reject certificates beyond NOXTLS_X509_MAX_PRESENTED_CERTS before parsing. Heap builds reserve that many slots on the first append. Static builds keep their fixed chain capacity.
 *
 * @param[in,out] chain X.509 certificate chain.
 * @param[in] der Input data buffer.
 * @param[in] der_len Length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_chain_add_presented_der_nocopy(x509_certificate_chain_t *chain,
                                                                       const uint8_t *der, uint32_t der_len);
/**
 * @brief Check the internal consistency of an ordered chain [leaf, intermediate..., root]: name chaining, signatures, validity, BasicConstraints, KeyUsage and NameConstraints.
 *
 * @warning This does NOT establish trust. The last certificate is taken as the root without
 * consulting the trust store, so a chain an attacker builds and signs with their own
 * self-signed root passes. To decide whether a peer is trusted use
 * noxtls_x509_verify_server_cert_trust_ex(), noxtls_x509_verify_client_cert_trust_ex()
 * or noxtls_x509_verify_cert_with_policy() (the TLS stack uses these).
 *
 * @param[in] chain X.509 certificate chain.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_chain_verify(const x509_certificate_chain_t *chain);
/**
 * @brief Replace global trust store with a deep copy of provided trust anchors. Pass NULL or empty chain to clear. The caller keeps ownership of @p trust_anchors and may free it right after the call. The copy has exactly trust_anchors->count slots (one allocation of count * sizeof(x509_certificate_t)) plus one owned DER copy per anchor. To avoid the copy see noxtls_x509_trust_store_set_borrowed(), noxtls_x509_trust_store_set_move() and noxtls_x509_trust_store_set_der_nocopy(). @note Snapshot lifetime: the store owns exactly one copy of the anchors. Each call (and noxtls_x509_trust_store_clear()) frees the previous copy before installing the new one, so repeated calls do not grow the heap. Verification functions that use the global store read it only for the duration of the call (TLS contexts do not cache it); the library has no internal locking, so do not call set/clear while another thread is inside noxtls_x509_verify_server_cert_trust*() / noxtls_x509_verify_client_cert_trust*() or a TLS handshake that verifies against the global store. Per-call anchors can instead be passed through noxtls_x509_verify_cert_with_policy(), whose lifetime the caller controls. On allocation failure the store is left empty (fail closed).
 *
 * @param[in] trust_anchors Trust anchors.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_trust_store_set(const x509_certificate_chain_t *trust_anchors);
/**
 * @brief Use @p trust_anchors as the global trust store without copying it (0 bytes of heap). The chain must stay valid and unchanged until the store is cleared or replaced. NULL or empty clears.
 *
 * @param[in] trust_anchors Trust anchors.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_trust_store_set_borrowed(const x509_certificate_chain_t *trust_anchors);
/**
 * @brief Move @p trust_anchors into the global trust store (no copy, no allocation). On return the caller's chain is empty; the store frees the certificates on clear/replace.
 *
 * @param[in,out] trust_anchors Trust anchors.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_trust_store_set_move(x509_certificate_chain_t *trust_anchors);
/**
 * @brief Lightweight trust anchors over const DER (e.g. flash): parses @p count certificates in borrow mode into one allocation of count * sizeof(x509_certificate_t); the DER is not copied and must outlive the store.
 *
 * @param[in,out] ders Ders.
 * @param[in] lens Lens.
 * @param[in] count Count.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_trust_store_set_der_nocopy(const uint8_t *const *ders, const uint32_t *lens, uint32_t count);
/**
 * @brief Clear global trust store used by noxtls_x509_verify_server_cert_trust and free its snapshot (see noxtls_x509_trust_store_set()).
 */
void noxtls_x509_trust_store_clear(void);
/**
 * @brief Return 1 when the global trust store has at least one configured trust anchor, 0 otherwise.
 *
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int noxtls_x509_trust_store_has_anchors(void);
/**
 * @brief Verify a server certificate against the configured trust store. presented_chain contains intermediate issuers sent by peer (leaf not included); may be NULL.
 *
 * @param[in] leaf Leaf X.509 certificate.
 * @param[in] presented_chain Presented chain.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_verify_server_cert_trust(const x509_certificate_t *leaf,
                                                     const x509_certificate_chain_t *presented_chain);
/**
 * @brief Verify a server certificate against the configured trust store with optional CRL list. When \p crl is NULL, behavior matches noxtls_x509_verify_server_cert_trust(). When \p crl is non-NULL, each CRL may be chained via \p crl->next; issuer DN must match a chain issuer for revocation and CRL signature/time checks to apply.
 *
 * @param[in] leaf Leaf X.509 certificate.
 * @param[in] presented_chain Presented chain.
 * @param[in] crl X.509 Certificate Revocation List.
 * @param[out] flags_out optional; if non-NULL, cleared then ORed with NOXTLS_X509_VERIFY_FLAG_* bits.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_verify_server_cert_trust_ex(const x509_certificate_t *leaf,
                                                        const x509_certificate_chain_t *presented_chain,
                                                        const noxtls_x509_crl_t *crl,
                                                        noxtls_x509_verify_flags_t *flags_out);
/**
 * @brief Verify a client certificate (mTLS) against the configured trust store.
 *
 * @param[in] leaf Leaf X.509 certificate.
 * @param[in] presented_chain Presented chain.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_verify_client_cert_trust(const x509_certificate_t *leaf,
                                                     const x509_certificate_chain_t *presented_chain);
/**
 * @brief Client certificate trust verification with optional CRL list (see noxtls_x509_verify_server_cert_trust_ex).
 *
 * @param[in] leaf Leaf X.509 certificate.
 * @param[in] presented_chain Presented chain.
 * @param[in] crl X.509 Certificate Revocation List.
 * @param[out] flags_out Flags out.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_verify_client_cert_trust_ex(const x509_certificate_t *leaf,
                                                         const x509_certificate_chain_t *presented_chain,
                                                         const noxtls_x509_crl_t *crl,
                                                         noxtls_x509_verify_flags_t *flags_out);

/** Time source for validity checks in noxtls_x509_verify_cert_with_policy(). */
typedef enum
{
    /** Use the current clock: the function installed with noxtls_platform_set_time(), else
     *  libc time() when NOXTLS_HAVE_TIME is 1. With neither, time checks are skipped and
     *  NOXTLS_X509_VERIFY_FLAG_TIME_NOT_CHECKED is set. The other modes need no clock. */
    NOXTLS_X509_TIME_SYSTEM = 0,
    /** Check notBefore/notAfter and CRL freshness against noxtls_x509_verify_policy_t::verify_time. */
    NOXTLS_X509_TIME_EXPLICIT = 1,
    /** Explicit clockless bootstrap: parse validity bounds but defer their
     * comparison with UTC. All signature, path and purpose checks still apply.
     * The application must reverify after obtaining UTC. CRLs are refused in
     * this mode because their freshness cannot be established. Never default. */
    NOXTLS_X509_TIME_DEFERRED = 2
} noxtls_x509_time_mode_t;

/**
 * Explicit, per-call certificate verification policy.
 *
 * Unlike noxtls_x509_verify_client_cert_trust(), the trust anchors are supplied
 * by the caller instead of the global trust store, so several independent
 * trust domains (for example a commissioning CA and a web PKI) can coexist.
 * Chain building and issuer checks follow RFC 5280 Section 6.1 as implemented
 * for the global store.
 */
typedef struct noxtls_x509_verify_policy
{
    /** Required, non-empty list of trust anchors (non-owning). */
    const x509_certificate_chain_t *trust_anchors;
    /** Optional CRL list (see noxtls_x509_verify_server_cert_trust_ex), or NULL. */
    const noxtls_x509_crl_t *crl;
    /** X509_EKU_* purpose the leaf must allow when it carries Extended Key Usage; 0 = unset, no EKU check. */
    uint32_t required_eku;
    /** X509_KEY_USAGE_* bits that must all be set when the leaf carries Key Usage; 0 = purpose default (any-of). */
    uint16_t required_key_usage;
    /** 1 = reject a leaf without a Key Usage extension. */
    uint8_t require_key_usage_extension;
    /** Time source for certificate validity and CRL thisUpdate/nextUpdate freshness checks. */
    noxtls_x509_time_mode_t time_mode;
    /** Seconds since the Unix epoch used when time_mode is NOXTLS_X509_TIME_EXPLICIT. */
    int64_t verify_time;
    /** 1 = when \p crl is set, every chain level must be covered by an applicable CRL (fails with
     *  NOXTLS_RETURN_CRL_VERIFY_FAILED otherwise). 0 = the global noxtls_x509_set_crl_require_coverage() setting. */
    uint8_t require_crl_coverage;
} noxtls_x509_verify_policy_t;

/**
 * @brief Check certificate validity at an explicit time (seconds since the Unix epoch). The caller supplies the time, so this works with NOXTLS_HAVE_TIME 0 too.
 *
 * @param[in] cert X.509 certificate structure.
 * @param[in] now Now.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_check_validity_at(const x509_certificate_t *cert, int64_t now);

/**
 * @brief Verify a leaf (plus optional peer-presented intermediates, leaf excluded) against the trust anchors and leaf constraints in \p policy. Fails closed with NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED when the policy has no anchors.
 *
 * @param[in] leaf Leaf X.509 certificate.
 * @param[in] presented_chain Presented chain.
 * @param[in] policy X.509 certificate verification policy.
 * @param[out] flags_out optional; cleared then ORed with NOXTLS_X509_VERIFY_FLAG_* bits.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_verify_cert_with_policy(const x509_certificate_t *leaf,
                                                    const x509_certificate_chain_t *presented_chain,
                                                    const noxtls_x509_verify_policy_t *policy,
                                                    noxtls_x509_verify_flags_t *flags_out);

/** Issuer candidates requested per certificate from a CA lookup callback. */
#ifndef NOXTLS_X509_CA_LOOKUP_MAX_CANDIDATES
#define NOXTLS_X509_CA_LOOKUP_MAX_CANDIDATES 4U
#endif
/** Anchors collected from a CA lookup callback in one verification. */
#ifndef NOXTLS_X509_CA_LOOKUP_MAX_ANCHORS
#define NOXTLS_X509_CA_LOOKUP_MAX_ANCHORS 8U
#endif
/** Longest validated path: leaf, intermediates and trust anchor. */
#define NOXTLS_X509_PATH_MAX ((uint32_t)NOXTLS_MAX_CERT_CHAIN_DEPTH + 1U)

/**
 * Supply trust anchors on demand (for example from flash). Called during path building for the
 * leaf and for each presented certificate, with @p candidate 0, 1, ... until it returns something
 * other than NOXTLS_RETURN_SUCCESS.
 *
 * @param user_data Application context.
 * @param cert Certificate whose issuer is wanted (issuer name and authority key id select it).
 * @param candidate Candidate number for @p cert.
 * @param[out] ca_der DER of a CA certificate the application trusts. It is not copied and must
 *             stay valid and unchanged until the verification (in TLS: the handshake step) ends.
 * @param[out] ca_der_len Length of @p ca_der.
 * @return NOXTLS_RETURN_SUCCESS when a candidate was returned.
 */
typedef noxtls_return_t (*noxtls_x509_ca_lookup_callback_t)(void *user_data,
                                                            const x509_certificate_t *cert,
                                                            uint32_t candidate,
                                                            const uint8_t **ca_der,
                                                            uint32_t *ca_der_len);

/** On-demand trust anchors. */
typedef struct
{
    /** NULL disables the lookup. */
    noxtls_x509_ca_lookup_callback_t callback;
    void *user_data;
    /** 0: looked-up anchors are tried first, then the configured store. 1: only looked-up anchors. */
    uint8_t exclusive;
} noxtls_x509_ca_lookup_t;

/** Validated certification path returned by noxtls_x509_verify_cert_path(). */
typedef struct
{
    /** certs[0] is the leaf, certs[count - 1] the trust anchor. Borrowed from the inputs. */
    const x509_certificate_t *certs[NOXTLS_X509_PATH_MAX];
    uint32_t count;
    /** Anchors parsed from the CA lookup; released by noxtls_x509_path_free(). */
    x509_certificate_chain_t lookup_anchors;
} noxtls_x509_path_t;

/** Inputs of noxtls_x509_verify_cert_path(). */
typedef struct
{
    /** Explicit policy, or NULL for the global trust store and system time. */
    const noxtls_x509_verify_policy_t *policy;
    /** X509_EKU_* purpose when @ref policy is NULL (the policy carries its own); 0 = unset, no EKU check. */
    uint32_t required_eku;
    /** CRL list when @ref policy is NULL, or NULL. */
    const noxtls_x509_crl_t *crl;
    /** On-demand anchors, or NULL. */
    const noxtls_x509_ca_lookup_t *ca_lookup;
    /** 1: do not check certificate notBefore / notAfter. All other checks still apply. */
    uint8_t ignore_validity_period;
    /** Required: receives the validated path. Zero-initialize before the first use. */
    noxtls_x509_path_t *path;
} noxtls_x509_verify_params_t;

/**
 * @brief Path validation as noxtls_x509_verify_cert_with_policy() / *_trust_ex(), with on-demand trust anchors and the validated path returned to the caller.
 *
 * @param[in] leaf Parsed leaf certificate.
 * @param[in] presented_chain Peer-presented intermediates (leaf excluded), or NULL.
 * @param[in] params Inputs; params->path must be released with noxtls_x509_path_free().
 * @param[out] flags_out Optional NOXTLS_X509_VERIFY_FLAG_* bits.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, NOXTLS_RETURN_INVALID_PARAM or a CERT_* / CRL verification failure. A leaf that may not be used for the purpose (basic constraints, extended key usage or key usage) is NOXTLS_RETURN_CERT_VERIFY_PURPOSE, here and in the other chain verification functions. A required_eku of 0 (params->required_eku, or the policy's) is unset: no EKU check, and the leaf may carry any Extended Key Usage or none.
 */
noxtls_return_t noxtls_x509_verify_cert_path(const x509_certificate_t *leaf,
                                             const x509_certificate_chain_t *presented_chain,
                                             const noxtls_x509_verify_params_t *params,
                                             noxtls_x509_verify_flags_t *flags_out);

/**
 * @brief Validate the path as noxtls_x509_verify_cert_path() and return a copy of the certificate that issued @p leaf on it (the trust anchor itself for a directly issued leaf). The copy is taken before the global trust store is unlocked, so a concurrent store update cannot invalidate it.
 *
 * @param[in] leaf Parsed leaf certificate.
 * @param[in] presented_chain Peer-presented intermediates (leaf excluded), or NULL.
 * @param[in] params Inputs as for noxtls_x509_verify_cert_path().
 * @param[out] issuer_der Receives an allocated DER copy; release it with noxtls_free().
 * @param[out] issuer_len Receives its length.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, NOXTLS_RETURN_NOT_ENOUGH_MEMORY, or the path validation failure. NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED when the path has no issuer.
 */
noxtls_return_t noxtls_x509_verify_cert_path_issuer(const x509_certificate_t *leaf,
                                                    const x509_certificate_chain_t *presented_chain,
                                                    const noxtls_x509_verify_params_t *params,
                                                    uint8_t **issuer_der, uint32_t *issuer_len);

/**
 * @brief The checks that still apply when an application accepts a chain that did not validate (no trusted path), since path validation may have stopped before making them.
 *
 * @param[in] leaf Parsed leaf certificate.
 * @param[in] presented_chain Peer-presented intermediates (leaf excluded), or NULL.
 * @param[in] params Inputs as for noxtls_x509_verify_cert_path(); ca_lookup and path are not used. A required_eku of 0 is unset: no EKU check.
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_CERT_REVOKED when any of the certificates is listed by a configured CRL (params->crl or the policy's) of its issuer name; NOXTLS_RETURN_CERT_VERIFY_PURPOSE when the leaf may not be used for the purpose (basic constraints, extended key usage or key usage); NOXTLS_RETURN_NULL. When CRL coverage is required (the policy, or noxtls_x509_set_crl_require_coverage()), NOXTLS_RETURN_CRL_VERIFY_FAILED unless the leaf and each presented certificate other than a self-signed root is covered by an applicable CRL, checked with an issuer that is presented or among the trust anchors.
 */
noxtls_return_t noxtls_x509_check_untrusted_chain(const x509_certificate_t *leaf,
                                                  const x509_certificate_chain_t *presented_chain,
                                                  const noxtls_x509_verify_params_t *params);

/**
 * @brief Release the anchors held by @p path and clear it. NULL is ignored.
 *
 * @param[in,out] path Path.
 */
void noxtls_x509_path_free(noxtls_x509_path_t *path);

/**
 * @brief Verify a CNSA 2.0 TLS authentication peer certificate with the caller's explicit PKIX policy.
 *
 * This is a TLS-specific profile gate layered on the normal RFC 5280 path builder. The required
 * EKU must be exactly X509_EKU_SERVER_AUTH or X509_EKU_CLIENT_AUTH. It requires explicit time,
 * non-empty caller-supplied trust anchors and a CRL list with current, applicable coverage for
 * every non-anchor path certificate. The selected path and applicable CRL signatures must use
 * ML-DSA-87 and conform to the CNSA 2.0 / RFC 9881 algorithm identifier rules. Generic PKIX
 * verification remains unchanged and may process other supported subject public key algorithms.
 * The existing path builder selects a signature-valid issuer path before these strict checks;
 * if that selected path fails the profile or CRL gate, this API fails closed without exploring
 * alternate cross-signed paths.
 *
 * @param[in] leaf Leaf X.509 certificate.
 * @param[in] presented_chain Presented chain.
 * @param[in] policy X.509 certificate verification policy.
 * @param[out] flags_out Flags out.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_verify_cnsa2_tls_peer_cert_with_policy(const x509_certificate_t *leaf,
                                                                  const x509_certificate_chain_t *presented_chain,
                                                                  const noxtls_x509_verify_policy_t *policy,
                                                                  noxtls_x509_verify_flags_t *flags_out);

/**
 * @brief Check the CNSA 2.0 TLS authentication leaf profile for a local identity certificate. The profile needs a purpose: required_eku is X509_EKU_SERVER_AUTH or X509_EKU_CLIENT_AUTH, and 0 (unset elsewhere) is NOXTLS_RETURN_INVALID_PARAM.
 *
 * @param[in] cert X.509 certificate structure.
 * @param[in] required_eku Required Extended Key Usage.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_cnsa2_tls_auth_certificate_is_compliant(const x509_certificate_t *cert,
                                                                    uint32_t required_eku);
/**
 * @brief Validate a configured local TLS authentication chain (intermediates ordered leaf issuer first). required_eku as for noxtls_x509_cnsa2_tls_auth_certificate_is_compliant().
 *
 * @param[in] leaf Leaf X.509 certificate.
 * @param[in] presented_chain Presented chain.
 * @param[in] required_eku Required Extended Key Usage.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_cnsa2_tls_auth_chain_is_compliant(const x509_certificate_t *leaf,
                                                               const x509_certificate_chain_t *presented_chain,
                                                               uint32_t required_eku);

/* Private key types (unsigned for Rule 10.3). */
typedef uint32_t x509_private_key_type_t;
#define X509_PRIVATE_KEY_RSA     ((x509_private_key_type_t)0U)  /* RSA private key */
#define X509_PRIVATE_KEY_ECC     ((x509_private_key_type_t)1U)  /* ECC private key */
#define X509_PRIVATE_KEY_ED25519 ((x509_private_key_type_t)2U)  /* RFC 8410 id-Ed25519, 32-byte seed */
#define X509_PRIVATE_KEY_ED448   ((x509_private_key_type_t)3U)  /* RFC 8410 id-Ed448, 57-byte seed */
#define X509_PRIVATE_KEY_ML_DSA  ((x509_private_key_type_t)4U)  /* NIST FIPS 204 ML-DSA */
#define X509_PRIVATE_KEY_SLH_DSA ((x509_private_key_type_t)5U)  /* NIST FIPS 205 SLH-DSA */
#define X509_PRIVATE_KEY_FALCON  ((x509_private_key_type_t)6U)  /* FALCON-512/1024 */
#define X509_PRIVATE_KEY_X25519  ((x509_private_key_type_t)7U)  /* RFC 8410 id-X25519, raw key in eddsa_seed */
#define X509_PRIVATE_KEY_X448    ((x509_private_key_type_t)8U)  /* RFC 8410 id-X448, raw key in eddsa_seed */

/* Private key format (unsigned for Rule 10.3). */
typedef uint32_t x509_private_key_format_t;
#define X509_PRIVATE_KEY_FORMAT_PKCS1 ((x509_private_key_format_t)0U)  /* PKCS#1 (RSA only) */
#define X509_PRIVATE_KEY_FORMAT_PKCS8 ((x509_private_key_format_t)1U)  /* PKCS#8 (RSA or ECC) */
#define X509_PRIVATE_KEY_FORMAT_SEC1  ((x509_private_key_format_t)2U)  /* SEC1 (ECC only) */

/* X.509 Private Key Structure */
NOXTLS_MSVC_WARNING_PUSH
NOXTLS_MSVC_DISABLE_PADDING
typedef struct
{
    x509_private_key_type_t key_type;      /* RSA or ECC */
    x509_private_key_format_t format;       /* PKCS#1, PKCS#8, or SEC1 */

    /* RSA Private Key (if RSA) */
    uint8_t *rsa_modulus;                  /* n */
    uint32_t rsa_modulus_len;
    uint8_t *rsa_public_exponent;           /* e */
    uint32_t rsa_public_exponent_len;
    uint8_t *rsa_private_exponent;          /* d */
    uint32_t rsa_private_exponent_len;
    uint8_t *rsa_prime1;                    /* p */
    uint32_t rsa_prime1_len;
    uint8_t *rsa_prime2;                    /* q */
    uint32_t rsa_prime2_len;
    uint8_t *rsa_exponent1;                 /* d mod (p-1) */
    uint32_t rsa_exponent1_len;
    uint8_t *rsa_exponent2;                 /* d mod (q-1) */
    uint32_t rsa_exponent2_len;
    uint8_t *rsa_coefficient;               /* q^-1 mod p */
    uint32_t rsa_coefficient_len;

    /* ECC Private Key (if ECC) */
    uint8_t *ecc_private_key;               /* Private key scalar d */
    uint32_t ecc_private_key_len;
    uint8_t ecc_curve_oid[32];              /* Curve OID */
    uint32_t ecc_curve_oid_len;
    uint8_t *ecc_public_key;                /* Public key point (optional) */
    uint32_t ecc_public_key_len;

    /* Ed25519 / Ed448 RFC 8410 PKCS#8 seed (not used for RSA/ECC) */
    uint8_t *eddsa_seed;
    uint32_t eddsa_seed_len;

    /* Post-quantum (ML-DSA / SLH-DSA) raw secret key bytes (heap-allocated). */
    uint8_t *pqc_secret_key;
    uint32_t pqc_secret_key_len;
    /* Parameter set value (cast to noxtls_mldsa_param_t/noxtls_slhdsa_param_t/noxtls_falcon_param_t depending on key_type). */
    uint32_t pqc_param;

    /* Set for an id-RSASSA-PSS PKCS#8 key (RFC 4055 section 1.2): it may only make PSS
     * signatures, restricted to the parameters below when rsa_pss_params_present is 1. */
    uint8_t rsa_pss_restricted;
    uint8_t rsa_pss_params_present;
    noxtls_hash_algos_t rsa_pss_hash;
    noxtls_hash_algos_t rsa_pss_mgf_hash;
    uint32_t rsa_pss_salt_len;               /* Minimum salt length */

    /* Encryption info (if encrypted) */
    int encrypted;                           /* Whether key is encrypted */
    uint8_t encryption_algorithm_oid[32];   /* Encryption algorithm OID */
    uint32_t encryption_algorithm_oid_len;

    /* Raw private key data */
    uint8_t *raw_data;
    uint32_t raw_data_len;

    /* Parsed flag */
    int parsed;
} x509_private_key_t;
NOXTLS_MSVC_WARNING_POP

typedef struct {
    uint32_t salt_len;
    uint32_t iterations;
    uint32_t key_len;
} pbkdf2_sha1_params_t;

/**
 * @brief Private Key Functions
 *
 * @param[in,out] key Key.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_private_key_init(x509_private_key_t *key);
/**
 * @brief Handle X.509 private key Release.
 *
 * @param[in,out] key Key.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_private_key_free(x509_private_key_t *key);
/**
 * @brief Handle X.509 private key parse DER.
 *
 * @param[in,out] key Key.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_private_key_parse_der(x509_private_key_t *key, const uint8_t *data, uint32_t len);
/**
 * @brief Handle X.509 private key parse DER with password.
 *
 * @param[in,out] key Key.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @param[in] password Password.
 * @param[in] password_len Password length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_private_key_parse_der_with_password(x509_private_key_t *key, const uint8_t *data, uint32_t len,
                                                                  const uint8_t *password, uint32_t password_len);
/**
 * @brief Handle X.509 private key parse PEM.
 *
 * @param[in,out] key Key.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_private_key_parse_pem(x509_private_key_t *key, const uint8_t *data, uint32_t len);
/**
 * @brief Handle X.509 private key parse PEM with password.
 *
 * @param[in,out] key Key.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @param[in] password Password.
 * @param[in] password_len Password length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_private_key_parse_pem_with_password(x509_private_key_t *key, const uint8_t *data, uint32_t len,
                                                                  const uint8_t *password, uint32_t password_len);
/**
 * @brief Handle X.509 private key load file.
 *
 * @param[in,out] key Key.
 * @param[in] filename Filename.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_private_key_load_file(x509_private_key_t *key, const uint8_t *filename);
/**
 * @brief Handle X.509 private key to RSA key.
 *
 * @param[in] key Key.
 * @param[in,out] rsa_key RSA key.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_private_key_to_rsa_key(const x509_private_key_t *key, void *rsa_key);  /* Convert to rsa_key_t */
/**
 * @brief Handle X.509 private key to ECC key.
 *
 * @param[in] key Key.
 * @param[in,out] ecc_key ECC key.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_private_key_to_ecc_key(const x509_private_key_t *key, ecc_key_t *ecc_key);   /* Convert to ecc_key_t */
/**
 * @brief Handle X.509 private key to ECC key.
 *
 * @param[in] key Key.
 * @param[in,out] ecc_key ECC key.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t x509_private_key_to_ecc_key(const x509_private_key_t *key, void *ecc_key);

/**
 * @brief When key_type is Ed25519 or Ed448, returns the raw PKCS#8 seed (32 or 57 bytes); otherwise NULL and *out_len is set to 0.
 *
 * @param[in] key Key.
 * @param[out] out_len Receives the number of bytes written.
 * @return Pointer to the result on success, or NULL on failure.
 */
const uint8_t *noxtls_x509_private_key_get_eddsa_seed(const x509_private_key_t *key, uint32_t *out_len);

/**
 * @brief When key_type is ML-DSA or SLH-DSA, returns the raw PKCS#8 OCTET-STRING secret key bytes (full expanded form per FIPS 204 / FIPS 205) and writes the parameter set value into @p out_param. Returns NULL and sets both output lengths to 0 for non-PQC keys.
 *
 * @param[in] key Key.
 * @param[out] out_len Receives the number of bytes written.
 * @param[out] out_param Out param.
 * @return Pointer to the result on success, or NULL on failure.
 */
const uint8_t *noxtls_x509_private_key_get_pqc_secret(const x509_private_key_t *key, uint32_t *out_len, uint32_t *out_param);

/**
 * @brief High-level sign data with X.509 private key. Key may be DER or PEM. Supports ECC (ECDSA DER) and Ed25519/Ed448 (raw 64- or 114-byte signature). For Ed keys, hash_algo is ignored; the noxtls_message is signed with PureEdDSA (RFC 8032 / RFC 8410 certificates). Output is ECDSA signature in DER form (SEQUENCE of two INTEGERs r, s) for ECC, or raw R||S for Ed.
 *
 * @param[in] key Private key bytes (DER or PEM)
 * @param[in] key_len Length of key buffer
 * @param[in] data Data to sign (e.g. hash or noxtls_message)
 * @param[in] data_len Length of data
 * @param[in] hash_algo Hash used for ECDSA (e.g. NOXTLS_HASH_SHA_256)
 * @param[out] out_der Output buffer for DER signature
 * @param[in] out_max Size of out_der
 * @param[out] out_len On success, set to signature length in bytes
 * @return NOXTLS_RETURN_SUCCESS on success
 */
noxtls_return_t noxtls_x509_private_key_sign_data(const uint8_t *key, uint32_t key_len,
    const uint8_t *data, uint32_t data_len, noxtls_hash_algos_t hash_algo,
    uint8_t *out_der, uint32_t out_max, uint32_t *out_len);

/**
 * @brief Debug Functions
 *
 * @param[in,out] cert X.509 certificate structure.
 * @param[in] verbose Verbose.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_debug_print(x509_certificate_t *cert, uint8_t verbose);
/**
 * @brief Handle X.509 private key debug print.
 *
 * @param[in,out] key Key.
 * @param[in] verbose Verbose.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_private_key_debug_print(x509_private_key_t *key, uint8_t verbose);
/**
 * @brief Handle X.509 debug print hex.
 *
 * @param[in] label Label.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @param[in] verbose Verbose.
 */
void noxtls_x509_debug_print_hex(const uint8_t *label, const uint8_t *data, uint32_t len, uint8_t verbose);
/**
 * @brief Handle X.509 debug print OID.
 *
 * @param[in] label Label.
 * @param[in] oid_bytes OID bytes.
 * @param[in] oid_bytes_len OID bytes length.
 */
void noxtls_x509_debug_print_oid(const uint8_t *label, const uint8_t *oid_bytes, uint32_t oid_bytes_len);

/**
 * @brief Helper Functions
 *
 * @param[in] dn_data Distinguished Name data.
 * @param[in] dn_len Distinguished Name length.
 * @param[out] output Output buffer.
 * @param[in] output_size Maximum capacity of the output buffer in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_parse_distinguished_name(const uint8_t *dn_data, uint32_t dn_len, uint8_t *output, uint32_t output_size);
/**
 * @brief Format an ASN.1 UTCTime/GeneralizedTime as "YYYY-MM-DD HH:MM:SS" (unrecognised forms are copied raw). The output is NUL-terminated whenever output_size > 0. Returns NOXTLS_RETURN_INVALID_PARAM when output_size is smaller than 20 bytes for a recognised time form, NOXTLS_RETURN_BAD_DATA for an unrepresentable year; output is then the empty string.
 *
 * @param[in] time_data Time data.
 * @param[in] time_len Time length.
 * @param[out] output Output buffer.
 * @param[in] output_size Maximum capacity of the output buffer in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_parse_time(const uint8_t *time_data, uint32_t time_len, uint8_t *output, uint32_t output_size);
/**
 * @brief Parse certificate extensions (SAN, Key Usage, EKU, Basic Constraints, AKI, SKI, etc.) from cert->extensions.
 *
 * @param[in,out] cert X.509 certificate structure.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_parse_extensions(x509_certificate_t *cert);
/**
 * @brief Enable or disable wildcard hostname matching at runtime.
 *
 * @param[in] enabled 1 to allow "*.example.com" matching, 0 to require exact DNS names.
 */
void noxtls_x509_set_hostname_wildcard_matching(int enabled);
/**
 * @brief Get current runtime wildcard hostname matching state.
 *
 * @return 1 if wildcard DNS matching is enabled, 0 otherwise.
 */
int noxtls_x509_get_hostname_wildcard_matching(void);
/**
 * @brief Enable or disable host name matching against the subject commonName (process-wide).
 *
 * A commonName is only ever compared for a certificate without a subjectAltName extension
 * (RFC 6125 6.4.4). Disabling it leaves subjectAltName as the only source of names (RFC 9525).
 * The default is NOXTLS_X509_HOSTNAME_CN_FALLBACK (1).
 *
 * @param[in] enabled 1 for the RFC 6125 behaviour, 0 to never compare the commonName.
 */
void noxtls_x509_set_hostname_cn_fallback(int enabled);
/**
 * @brief Get the current commonName matching state.
 *
 * @return 1 when certificates without a subjectAltName are matched by commonName, 0 otherwise.
 */
int noxtls_x509_get_hostname_cn_fallback(void);
/**
 * @brief Require CRL coverage of every chain level when a CRL list is supplied (process-wide).
 *
 * Applies to every verification that receives a CRL list, including the TLS 1.2 / TLS 1.3 handshake
 * paths. With coverage required, a chain level whose issuer has no applicable CRL in the list fails
 * verification with NOXTLS_RETURN_CRL_VERIFY_FAILED instead of being treated as not revoked.
 * The default is NOXTLS_X509_CRL_REQUIRE_COVERAGE (0, soft-fail).
 *
 * @param[in] enabled 1 to require coverage, 0 for the soft-fail default.
 */
void noxtls_x509_set_crl_require_coverage(int enabled);
/**
 * @brief Get the process-wide CRL coverage requirement.
 *
 * @return 1 when every chain level must be covered by a CRL, 0 otherwise.
 */
int noxtls_x509_get_crl_require_coverage(void);
/**
 * @brief Check whether certificate is valid for hostname (SAN dNSName, or the subject CN when there is no subjectAltName extension and noxtls_x509_set_hostname_cn_fallback() allows it; case-insensitive). hostname_len may be 0 to use noxtls_u8_strlen(hostname).
 *
 * @param[in] cert X.509 certificate structure.
 * @param[in] hostname Hostname.
 * @param[in] hostname_len Hostname length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_matches_hostname(const x509_certificate_t *cert, const uint8_t *hostname, uint32_t hostname_len);

/**
 * @brief RFC 5929 tls-server-end-point: get hash algorithm for hashing the server certificate. MD5/SHA-1 to SHA-256; else cert's signature hash.
 *
 * @param[in] cert X.509 certificate structure.
 * @param[in,out] hash_algo Hash algorithm identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_get_channel_binding_hash_algo(const x509_certificate_t *cert, noxtls_hash_algos_t *hash_algo);
/**
 * @brief Same as noxtls_x509_get_channel_binding_hash_algo() but read from certificate DER (ASN.1 walk, no parse).
 *
 * @param[in] der Input data buffer.
 * @param[in] der_len Length in bytes.
 * @param[in,out] hash_algo Hash algorithm identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_der_get_channel_binding_hash_algo(const uint8_t *der, uint32_t der_len,
                                                              noxtls_hash_algos_t *hash_algo);

/**
 * Callback for unknown/custom certificate extension OIDs during parsing.
 * oid/oid_len: extension OID (DER); value/value_len: extension value (octet string contents); critical: 1 if critical.
 * Return NOXTLS_RETURN_SUCCESS to accept (ignore), NOXTLS_RETURN_FAILED or NOXTLS_RETURN_BAD_DATA to reject (parsing fails if extension is critical).
 */
typedef noxtls_return_t (*noxtls_x509_unknown_ext_cb_t)(const uint8_t *ext_oid_bytes, uint32_t ext_oid_bytes_len, const uint8_t *ext_value_bytes, uint32_t ext_value_bytes_len, int ext_is_critical, void *ext_cb_ctx);
/**
 * @brief Set global callback for unknown extension OIDs. Pass NULL to clear.
 *
 * @param[in] cb Callback.
 * @param[in,out] ext_user_ctx Extension user context.
 */
void noxtls_x509_set_unknown_extension_callback(noxtls_x509_unknown_ext_cb_t cb, void *ext_user_ctx);

#if NOXTLS_HAVE_CERT_WRITE
/**
 * @brief Certificate writing and generation (optional; enabled when NOXTLS_HAVE_CERT_WRITE is nonzero). The generators encode straight into the caller's buffer (no heap workspace); out_max must cover the result plus 32 bytes of encoding slack.
 *
 * @param[in] cert X.509 certificate structure.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_write_der(const x509_certificate_t *cert, uint8_t *out, uint32_t out_max, uint32_t *out_len);
/**
 * @brief Handle X.509 certificate write PEM.
 *
 * @param[in] cert X.509 certificate structure.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_write_pem(const x509_certificate_t *cert, uint8_t *out, uint32_t out_max, uint32_t *out_len);
/**
 * @brief Handle X.509 Distinguished Name from cn.
 *
 * @param[in] cn Cn.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_dn_from_cn(const uint8_t *cn, uint8_t *out, uint32_t out_max, uint32_t *out_len);
/**
 * @brief Handle X.509 certificate generate self signed.
 *
 * @param[in] serial Serial.
 * @param[in] serial_len Serial length.
 * @param[in] issuer_der Issuer DER.
 * @param[in] issuer_len Issuer length.
 * @param[in] subject_der Subject DER.
 * @param[in] subject_len Subject length.
 * @param[in] not_before_utc Not before utc.
 * @param[in] not_after_utc Not after utc.
 * @param[in] subject_pk_oid Subject pk OID.
 * @param[in] subject_pk_oid_len Subject pk OID length.
 * @param[in] subject_pk Subject pk.
 * @param[in] subject_pk_len Subject pk length.
 * @param[in] sig_oid Signature OID.
 * @param[in] sig_oid_len Signature OID length.
 * @param[in] sign_key Sign key.
 * @param[in] sign_key_len Sign key length.
 * @param[in] hash_algo Hash algorithm identifier.
 * @param[out] out_der Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_generate_self_signed(
    const uint8_t *serial, uint32_t serial_len,
    const uint8_t *issuer_der, uint32_t issuer_len,
    const uint8_t *subject_der, uint32_t subject_len,
    const uint8_t *not_before_utc, const uint8_t *not_after_utc,
    const uint8_t *subject_pk_oid, uint32_t subject_pk_oid_len,
    const uint8_t *subject_pk, uint32_t subject_pk_len,
    const uint8_t *sig_oid, uint32_t sig_oid_len,
    const uint8_t *sign_key, uint32_t sign_key_len,
    noxtls_hash_algos_t hash_algo,
    uint8_t *out_der, uint32_t out_max, uint32_t *out_len);

/**
 * @brief Extended self-signed certificate generator that accepts optional AlgorithmIdentifier parameters for the subjectPublicKeyInfo.
 *
 * For EC keys (id-ecPublicKey), pass the DER-encoded namedCurve OID
 * (e.g. `06 08 2A 86 48 CE 3D 03 01 07` for prime256v1) as
 * @p subject_pk_params. For algorithms whose AlgorithmIdentifier has no
 * parameters (Ed25519, Ed448, ML-DSA, SLH-DSA) or where NULL is the
 * required parameter (RSA / PKCS#1), pass `NULL, 0` and the implementation
 * will emit the correct value.
 *
 * @param[in] serial Serial.
 * @param[in] serial_len Serial length.
 * @param[in] issuer_der Issuer DER.
 * @param[in] issuer_len Issuer length.
 * @param[in] subject_der Subject DER.
 * @param[in] subject_len Subject length.
 * @param[in] not_before_utc Not before utc.
 * @param[in] not_after_utc Not after utc.
 * @param[in] subject_pk_oid Subject pk OID.
 * @param[in] subject_pk_oid_len Subject pk OID length.
 * @param[in] subject_pk_params Subject pk params.
 * @param[in] subject_pk_params_len Subject pk params length.
 * @param[in] subject_pk Subject pk.
 * @param[in] subject_pk_len Subject pk length.
 * @param[in] sig_oid Signature OID.
 * @param[in] sig_oid_len Signature OID length.
 * @param[in] sign_key Sign key.
 * @param[in] sign_key_len Sign key length.
 * @param[in] hash_algo Hash algorithm identifier.
 * @param[out] out_der Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_generate_self_signed_ex(
    const uint8_t *serial, uint32_t serial_len,
    const uint8_t *issuer_der, uint32_t issuer_len,
    const uint8_t *subject_der, uint32_t subject_len,
    const uint8_t *not_before_utc, const uint8_t *not_after_utc,
    const uint8_t *subject_pk_oid, uint32_t subject_pk_oid_len,
    const uint8_t *subject_pk_params, uint32_t subject_pk_params_len,
    const uint8_t *subject_pk, uint32_t subject_pk_len,
    const uint8_t *sig_oid, uint32_t sig_oid_len,
    const uint8_t *sign_key, uint32_t sign_key_len,
    noxtls_hash_algos_t hash_algo,
    uint8_t *out_der, uint32_t out_max, uint32_t *out_len);
/**
 * @brief Generate self-signed certificate with optional extensions (SAN dNSName, Key Usage). san_dns may be NULL if san_dns_count is 0. key_usage_bits uses X509_KEY_USAGE_*; 0 = omit extension.
 *
 * @param[in] serial Serial.
 * @param[in] serial_len Serial length.
 * @param[in] issuer_der Issuer DER.
 * @param[in] issuer_len Issuer length.
 * @param[in] subject_der Subject DER.
 * @param[in] subject_len Subject length.
 * @param[in] not_before_utc Not before utc.
 * @param[in] not_after_utc Not after utc.
 * @param[in] subject_pk_oid Subject pk OID.
 * @param[in] subject_pk_oid_len Subject pk OID length.
 * @param[in] subject_pk Subject pk.
 * @param[in] subject_pk_len Subject pk length.
 * @param[in] sig_oid Signature OID.
 * @param[in] sig_oid_len Signature OID length.
 * @param[in] sign_key Sign key.
 * @param[in] sign_key_len Sign key length.
 * @param[in] hash_algo Hash algorithm identifier.
 * @param[in,out] san_dns Subject Alternative Name dns.
 * @param[in] san_dns_count Subject Alternative Name dns count.
 * @param[in] key_usage_bits Key usage bits.
 * @param[out] out_der Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_generate_self_signed_with_extensions(
    const uint8_t *serial, uint32_t serial_len,
    const uint8_t *issuer_der, uint32_t issuer_len,
    const uint8_t *subject_der, uint32_t subject_len,
    const uint8_t *not_before_utc, const uint8_t *not_after_utc,
    const uint8_t *subject_pk_oid, uint32_t subject_pk_oid_len,
    const uint8_t *subject_pk, uint32_t subject_pk_len,
    const uint8_t *sig_oid, uint32_t sig_oid_len,
    const uint8_t *sign_key, uint32_t sign_key_len,
    noxtls_hash_algos_t hash_algo,
    const uint8_t * const *san_dns, uint32_t san_dns_count,
    uint16_t key_usage_bits,
    uint8_t *out_der, uint32_t out_max, uint32_t *out_len);

/** Single custom extension for certificate generation (OID + value + critical flag). */
typedef struct {
    const uint8_t *oid;
    uint32_t oid_len;
    const uint8_t *value;
    uint32_t value_len;
    int critical;
} noxtls_x509_custom_ext_t;

/**
 * @brief Generate self-signed certificate with full extensions (SAN, Key Usage, Basic Constraints, EKU, custom). basic_constraints_ca: 0 = not CA, 1 = CA, negative = omit. basic_constraints_path_len: pathLenConstraint or X509_BC_PATH_LEN_ABSENT to omit. ext_key_usage_bits: X509_EKU_* mask; 0 = omit. custom_exts may be NULL if custom_ext_count is 0.
 *
 * @param[in] serial Serial.
 * @param[in] serial_len Serial length.
 * @param[in] issuer_der Issuer DER.
 * @param[in] issuer_len Issuer length.
 * @param[in] subject_der Subject DER.
 * @param[in] subject_len Subject length.
 * @param[in] not_before_utc Not before utc.
 * @param[in] not_after_utc Not after utc.
 * @param[in] subject_pk_oid Subject pk OID.
 * @param[in] subject_pk_oid_len Subject pk OID length.
 * @param[in] subject_pk Subject pk.
 * @param[in] subject_pk_len Subject pk length.
 * @param[in] sig_oid Signature OID.
 * @param[in] sig_oid_len Signature OID length.
 * @param[in] sign_key Sign key.
 * @param[in] sign_key_len Sign key length.
 * @param[in] hash_algo Hash algorithm identifier.
 * @param[in,out] san_dns Subject Alternative Name dns.
 * @param[in] san_dns_count Subject Alternative Name dns count.
 * @param[in] key_usage_bits Key usage bits.
 * @param[in] basic_constraints_ca Basic constraints ca.
 * @param[in] basic_constraints_path_len Basic constraints path length.
 * @param[in] ext_key_usage_bits Extension key usage bits.
 * @param[in] custom_exts Custom extensions.
 * @param[in] custom_ext_count Custom extension count.
 * @param[out] out_der Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_generate_self_signed_with_extensions_ex(
    const uint8_t *serial, uint32_t serial_len,
    const uint8_t *issuer_der, uint32_t issuer_len,
    const uint8_t *subject_der, uint32_t subject_len,
    const uint8_t *not_before_utc, const uint8_t *not_after_utc,
    const uint8_t *subject_pk_oid, uint32_t subject_pk_oid_len,
    const uint8_t *subject_pk, uint32_t subject_pk_len,
    const uint8_t *sig_oid, uint32_t sig_oid_len,
    const uint8_t *sign_key, uint32_t sign_key_len,
    noxtls_hash_algos_t hash_algo,
    const uint8_t * const *san_dns, uint32_t san_dns_count,
    uint16_t key_usage_bits,
    int basic_constraints_ca, int basic_constraints_path_len,
    uint32_t ext_key_usage_bits,
    const noxtls_x509_custom_ext_t *custom_exts, uint32_t custom_ext_count,
    uint8_t *out_der, uint32_t out_max, uint32_t *out_len);
/**
 * @brief Create a PKCS#10 Certificate Signing Request (CSR) in DER form. subject_der: DER-encoded Name (e.g. from noxtls_x509_dn_from_cn). subject_pk_oid / subject_pk: SubjectPublicKeyInfo algorithm OID and raw public key (e.g. ECC point). sig_oid: signature algorithm OID (e.g. ecdsa-with-SHA256). sign_key: private key (DER or PEM) of any type noxtls_x509_private_key_sign_data() accepts (ECC, RSA, Ed25519, Ed448, ML-DSA, SLH-DSA). The request has no attributes; use noxtls_x509_write_csr() for requested extensions, challengePassword or a key held in a secure element.
 *
 * @param[in] subject_der Subject DER.
 * @param[in] subject_len Subject length.
 * @param[in] subject_pk_oid Subject pk OID.
 * @param[in] subject_pk_oid_len Subject pk OID length.
 * @param[in] subject_pk Subject pk.
 * @param[in] subject_pk_len Subject pk length.
 * @param[in] sig_oid Signature OID.
 * @param[in] sig_oid_len Signature OID length.
 * @param[in] sign_key Sign key.
 * @param[in] sign_key_len Sign key length.
 * @param[in] hash_algo Hash algorithm identifier.
 * @param[out] out_der Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_csr_create_der(
    const uint8_t *subject_der, uint32_t subject_len,
    const uint8_t *subject_pk_oid, uint32_t subject_pk_oid_len,
    const uint8_t *subject_pk, uint32_t subject_pk_len,
    const uint8_t *sig_oid, uint32_t sig_oid_len,
    const uint8_t *sign_key, uint32_t sign_key_len,
    noxtls_hash_algos_t hash_algo,
    uint8_t *out_der, uint32_t out_max, uint32_t *out_len);
/**
 * @brief Create a PKCS#10 CSR and encode as PEM.
 *
 * @param[in] subject_der Subject DER.
 * @param[in] subject_len Subject length.
 * @param[in] subject_pk_oid Subject pk OID.
 * @param[in] subject_pk_oid_len Subject pk OID length.
 * @param[in] subject_pk Subject pk.
 * @param[in] subject_pk_len Subject pk length.
 * @param[in] sig_oid Signature OID.
 * @param[in] sig_oid_len Signature OID length.
 * @param[in] sign_key Sign key.
 * @param[in] sign_key_len Sign key length.
 * @param[in] hash_algo Hash algorithm identifier.
 * @param[out] out_pem Out PEM.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_csr_create_pem(
    const uint8_t *subject_der, uint32_t subject_len,
    const uint8_t *subject_pk_oid, uint32_t subject_pk_oid_len,
    const uint8_t *subject_pk, uint32_t subject_pk_len,
    const uint8_t *sig_oid, uint32_t sig_oid_len,
    const uint8_t *sign_key, uint32_t sign_key_len,
    noxtls_hash_algos_t hash_algo,
    uint8_t *out_pem, uint32_t out_max, uint32_t *out_len);

/* ------------------------------------------------------------------------- */
/* Structured writers: DN, extensions, certificate, CSR, CRL                  */
/* ------------------------------------------------------------------------- */

/** Attribute types of noxtls_x509_dn_write(). */
#define NOXTLS_X509_DN_COUNTRY             1U  /**< C: two PrintableString characters. */
#define NOXTLS_X509_DN_STATE               2U  /**< ST */
#define NOXTLS_X509_DN_LOCALITY            3U  /**< L */
#define NOXTLS_X509_DN_ORGANIZATION        4U  /**< O */
#define NOXTLS_X509_DN_ORGANIZATIONAL_UNIT 5U  /**< OU */
#define NOXTLS_X509_DN_COMMON_NAME         6U  /**< CN */
#define NOXTLS_X509_DN_SERIAL_NUMBER       7U  /**< serialNumber (PrintableString) */
#define NOXTLS_X509_DN_EMAIL_ADDRESS       8U  /**< emailAddress (IA5String) */
#define NOXTLS_X509_DN_DOMAIN_COMPONENT    9U  /**< DC (IA5String) */

/** One attribute of a distinguished name. */
typedef struct
{
    uint8_t type;           /**< NOXTLS_X509_DN_*. */
    const uint8_t *value;   /**< UTF-8 text. */
    uint32_t value_len;     /**< Length in bytes. */
} noxtls_x509_dn_attr_t;

/**
 * @brief Encode a DER Name, one single-valued RDN per attribute, in the given order.
 *
 * PrintableString is used when the value allows it and UTF8String otherwise. countryName and
 * serialNumber must be printable; emailAddress and domainComponent are IA5String. Lengths are
 * limited to the RFC 5280 upper bounds and control characters are rejected.
 *
 * @param[in] attrs Attrs.
 * @param[in] count Count.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_dn_write(const noxtls_x509_dn_attr_t *attrs, uint32_t count,
                                     uint8_t *out, uint32_t out_max, uint32_t *out_len);

/**
 * @brief Encode a DER Name from "/C=US/O=Example/CN=device 1" text.
 *
 * Keys: C, ST, L, O, OU, CN, serialNumber, emailAddress, DC. A backslash escapes the next
 * character. At most 16 attributes.
 *
 * @param[in] text Text.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_dn_from_string(const uint8_t *text, uint8_t *out, uint32_t out_max, uint32_t *out_len);

/** One subjectAltName entry. */
typedef struct
{
    uint8_t type;           /**< NOXTLS_X509_SAN_EMAIL, _DNS, _URI, _IP or _DIRECTORY. */
    const uint8_t *value;   /**< Text bytes; 4 or 16 octets for IP; a Name TLV for DIRECTORY. */
    uint32_t value_len;
} noxtls_x509_general_name_t;

/** A certificate policy identifier (OID contents). */
typedef struct
{
    const uint8_t *oid;
    uint32_t oid_len;
} noxtls_x509_policy_t;

/** basicConstraints choice of noxtls_x509_extensions_t. */
#define NOXTLS_X509_BC_OMIT       0U
#define NOXTLS_X509_BC_END_ENTITY 1U
#define NOXTLS_X509_BC_CA         2U

/** Extensions of a certificate or certificate request. A zeroed structure emits none. */
typedef struct
{
    const noxtls_x509_general_name_t *san;
    uint32_t san_count;
    uint16_t key_usage_bits;                 /**< X509_KEY_USAGE_*; critical. */
    uint32_t ext_key_usage_bits;             /**< X509_EKU_*. */
    uint8_t basic_constraints;               /**< NOXTLS_X509_BC_*; critical for a CA. */
    uint8_t has_path_len;                    /**< 1: emit path_len (CA only). */
    uint16_t path_len;
    uint8_t add_subject_key_id;              /**< Computed from the subject public key. */
    uint8_t add_authority_key_id;            /**< Computed from the issuer key (certificates only). */
    const uint8_t *const *crl_uris;          /**< cRLDistributionPoints URIs (NUL terminated). */
    uint32_t crl_uri_count;
    const uint8_t *const *ocsp_uris;         /**< authorityInfoAccess id-ad-ocsp URIs. */
    uint32_t ocsp_uri_count;
    const uint8_t *const *ca_issuer_uris;    /**< authorityInfoAccess id-ad-caIssuers URIs. */
    uint32_t ca_issuer_uri_count;
    const noxtls_x509_policy_t *policies;    /**< certificatePolicies. */
    uint32_t policy_count;
    const noxtls_x509_custom_ext_t *custom_exts; /**< value is the DER inside extnValue. */
    uint32_t custom_ext_count;
} noxtls_x509_extensions_t;

/** Inputs of noxtls_x509_write_certificate(). */
typedef struct
{
    /** Unsigned big-endian, not zero, at most 20 octets as a DER INTEGER (19 and a set top bit). */
    const uint8_t *serial;
    uint32_t serial_len;
    const uint8_t *issuer_der;               /**< Issuer Name TLV. */
    uint32_t issuer_len;
    const uint8_t *subject_der;              /**< Subject Name TLV. */
    uint32_t subject_len;
    int64_t not_before;                      /**< Seconds since the Unix epoch. */
    int64_t not_after;
    const uint8_t *spki;                     /**< Subject SubjectPublicKeyInfo DER. */
    uint32_t spki_len;
    const uint8_t *issuer_spki;              /**< Issuer SPKI for AKI; NULL when self-signed. */
    uint32_t issuer_spki_len;
    const uint8_t *issuer_key_id;            /**< Overrides the computed AKI key identifier. */
    uint32_t issuer_key_id_len;
    const noxtls_x509_extensions_t *extensions; /**< May be NULL. */
} noxtls_x509_cert_params_t;

/** Inputs of noxtls_x509_write_csr(). */
typedef struct
{
    const uint8_t *subject_der;              /**< Subject Name TLV. */
    uint32_t subject_len;
    const uint8_t *spki;                     /**< SubjectPublicKeyInfo DER. */
    uint32_t spki_len;
    const noxtls_x509_extensions_t *extensions; /**< Requested (extensionRequest); may be NULL. */
    const uint8_t *challenge_password;       /**< Optional, UTF-8, at most 255 bytes. */
    uint32_t challenge_password_len;
} noxtls_x509_csr_params_t;

/**
 * @brief Encode a SubjectPublicKeyInfo.
 *
 * @p params is the DER AlgorithmIdentifier parameter (the namedCurve OID for EC keys), or NULL.
 * rsaEncryption gets the mandatory NULL.
 *
 * @param[in] alg_oid Algorithm OID.
 * @param[in] alg_oid_len Algorithm OID length.
 * @param[in] params Params.
 * @param[in] params_len Params length.
 * @param[in] public_key Public key.
 * @param[in] public_key_len Public key length.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_write_spki(const uint8_t *alg_oid, uint32_t alg_oid_len,
                                       const uint8_t *params, uint32_t params_len,
                                       const uint8_t *public_key, uint32_t public_key_len,
                                       uint8_t *out, uint32_t out_max, uint32_t *out_len);

/**
 * @brief Key identifier of a SubjectPublicKeyInfo: SHA-1 of the subjectPublicKey bits (RFC 5280 4.2.1.2), or the leftmost 160 bits of SHA-256 without SHA-1 (RFC 7093).
 *
 * @param[in] spki SubjectPublicKeyInfo.
 * @param[in] spki_len SubjectPublicKeyInfo length.
 * @param[out] key_id 20 octets.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_key_id(const uint8_t *spki, uint32_t spki_len, uint8_t key_id[20]);

/**
 * @brief Same identifier from the subjectPublicKey bits (as kept by a parsed certificate).
 *
 * @param[in] public_key Public key.
 * @param[in] public_key_len Public key length.
 * @param[out] key_id Key id.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_key_id_from_public_key(const uint8_t *public_key, uint32_t public_key_len,
                                                   uint8_t key_id[20]);

/**
 * @brief Write a signed v3 certificate. @p out_max needs 32 bytes of slack.
 *
 * For a CA-issued certificate, check the result against the issuer certificate with
 * noxtls_x509_certificate_verify_signature(); noxtls_x509_issue_certificate() does this.
 *
 * @param[in] params Params.
 * @param[in] signer Cryptographic signer handle.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_write_certificate(const noxtls_x509_cert_params_t *params,
                                              const noxtls_x509_signer_t *signer,
                                              uint8_t *out, uint32_t out_max, uint32_t *out_len);

/**
 * @brief Write a signed PKCS#10 request (DER). @p out_max needs 32 bytes of slack.
 *
 * @param[in] params Params.
 * @param[in] signer Cryptographic signer handle.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_write_csr(const noxtls_x509_csr_params_t *params,
                                      const noxtls_x509_signer_t *signer,
                                      uint8_t *out, uint32_t out_max, uint32_t *out_len);

/**
 * @brief Write a signed PKCS#10 request (PEM, NUL terminated).
 *
 * @param[in] params Params.
 * @param[in] signer Cryptographic signer handle.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_write_csr_pem(const noxtls_x509_csr_params_t *params,
                                          const noxtls_x509_signer_t *signer,
                                          uint8_t *out, uint32_t out_max, uint32_t *out_len);

#if NOXTLS_FEATURE_X509_CA
/** CRLReason values (RFC 5280 5.3.1). */
#define NOXTLS_X509_CRL_REASON_NONE                   (-1)
#define NOXTLS_X509_CRL_REASON_UNSPECIFIED            0
#define NOXTLS_X509_CRL_REASON_KEY_COMPROMISE         1
#define NOXTLS_X509_CRL_REASON_CA_COMPROMISE          2
#define NOXTLS_X509_CRL_REASON_AFFILIATION_CHANGED    3
#define NOXTLS_X509_CRL_REASON_SUPERSEDED             4
#define NOXTLS_X509_CRL_REASON_CESSATION_OF_OPERATION 5
#define NOXTLS_X509_CRL_REASON_CERTIFICATE_HOLD       6
#define NOXTLS_X509_CRL_REASON_REMOVE_FROM_CRL        8
#define NOXTLS_X509_CRL_REASON_PRIVILEGE_WITHDRAWN    9
#define NOXTLS_X509_CRL_REASON_AA_COMPROMISE          10

/** One revoked certificate. */
typedef struct
{
    const uint8_t *serial;      /**< Serial number octets (INTEGER contents). */
    uint32_t serial_len;
    int64_t revocation_time;    /**< Seconds since the Unix epoch. */
    int32_t reason;             /**< NOXTLS_X509_CRL_REASON_*; NONE and UNSPECIFIED are omitted. */
} noxtls_x509_revoked_t;

/** Inputs of noxtls_x509_write_crl(). */
typedef struct
{
    const x509_certificate_t *issuer;   /**< CA certificate (name and authority key id). */
    int64_t this_update;
    int64_t next_update;                /**< 0: omit (not recommended). */
    uint64_t crl_number;
    const noxtls_x509_revoked_t *revoked;
    uint32_t revoked_count;
} noxtls_x509_crl_params_t;

/**
 * @brief Write a signed v2 CRL with cRLNumber and authorityKeyIdentifier.
 *
 * Fails when the issuer is not a CA, its key usage forbids CRL signing, or the signature does
 * not verify with the issuer key. @p out_max needs 32 bytes of slack.
 *
 * @param[in] params Params.
 * @param[in] signer Cryptographic signer handle.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_write_crl(const noxtls_x509_crl_params_t *params,
                                      const noxtls_x509_signer_t *signer,
                                      uint8_t *out, uint32_t out_max, uint32_t *out_len);
#endif /* NOXTLS_FEATURE_X509_CA */
#endif /* NOXTLS_HAVE_CERT_WRITE */

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_X509_H_ */

/** @} */

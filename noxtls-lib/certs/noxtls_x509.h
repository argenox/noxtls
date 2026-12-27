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
#if NOXTLS_FEATURE_ML_DSA || NOXTLS_FEATURE_SLH_DSA || NOXTLS_FEATURE_FALCON
#define X509_MAX_PRIVATE_KEY_SIZE 8192U
#else
#define X509_MAX_PRIVATE_KEY_SIZE 4096U
#endif
/* RSA modulus n length in bytes for standard key sizes (1024/2048/3072/4096-bit). DER INTEGER may use this length or one more byte (leading zero). */
#define X509_RSA_MODULUS_BYTES_1024  128U
#define X509_RSA_MODULUS_BYTES_2048  256U
#define X509_RSA_MODULUS_BYTES_3072  384U
#define X509_RSA_MODULUS_BYTES_4096  512U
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

/** Bits of x509_certificate_t::ext_flags (extensions seen at parse, whatever their decoded value). */
#define X509_EXT_FLAG_KEY_USAGE          0x01U  /**< Key Usage extension present. */
#define X509_EXT_FLAG_EXT_KEY_USAGE      0x02U  /**< Extended Key Usage extension present. */
#define X509_EXT_FLAG_NAME_CONSTRAINTS   0x04U  /**< nameConstraints extension present (enforced in path validation). */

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
     * octet counts as present (disables the CN fallback in noxtls_x509_certificate_matches_hostname)
     * but never matches a hostname. */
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
/**
 * @brief Initialize a CRL object to the empty state.
 *
 * @details Call once before the first parse. Do not call on a CRL that already holds parsed data:
 *          that would lose its heap copy. Use noxtls_x509_crl_free() instead.
 *
 * @param[out] crl CRL object, caller-allocated. Zeroed by this call.
 * @return NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_NULL when crl is NULL.
 */
NOXTLS_MSVC_WARNING_POP

noxtls_return_t noxtls_x509_crl_init(noxtls_x509_crl_t *crl);
/**
 * @brief Release a CRL and every CRL linked through its next member.
 *
 * @details Safe to call on an initialized but unparsed CRL and safe to call twice.
 *
 * @param[in,out] crl Head of the CRL list, or NULL (no effect). Each node's owned DER copy
 *         is freed and the node is zeroed. The node structures themselves belong to the
 *         caller and are not freed.
 */
void noxtls_x509_crl_free(noxtls_x509_crl_t *crl);
/**
 * @brief Parse a DER CertificateList and keep one heap copy of it.
 *
 * @details The only allocation is the DER copy. Revoked serial numbers are validated at parse time
 *          and scanned in place later. The signature is not checked here: it is checked against the
 *          issuer during path validation. Release with noxtls_x509_crl_free().
 *
 * @param[in,out] crl Initialized CRL object that receives the parsed view. Any earlier
 *         content is released first.
 * @param[in] data CRL DER bytes. Copied; the caller may free or reuse the buffer after the
 *         call.
 * @param[in] len Length of data in bytes. At most X509_MAX_CRL_SIZE.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL or
 *         len is 0. NOXTLS_RETURN_CRL_PARSE_FAILED when the CRL is too large, malformed, or
 *         carries an unsupported critical extension, a delta CRL indicator or an
 *         unsupported issuingDistributionPoint. NOXTLS_RETURN_NOT_ENOUGH_MEMORY when the
 *         copy cannot be allocated.
 */
noxtls_return_t noxtls_x509_crl_parse_der(noxtls_x509_crl_t *crl, const uint8_t *data, uint32_t len);
/**
 * @brief Parse a DER CertificateList in place, without copying it.
 *
 * @details Uses no heap. Intended for CRLs stored in flash.
 *
 * @param[in,out] crl Initialized CRL object that receives the parsed view. Any earlier
 *         content is released first.
 * @param[in] data CRL DER bytes. Borrowed: the buffer must stay valid and unchanged until
 *         noxtls_x509_crl_free().
 * @param[in] len Length of data in bytes. At most X509_MAX_CRL_SIZE.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL or
 *         len is 0. NOXTLS_RETURN_CRL_PARSE_FAILED when the CRL is too large or malformed.
 */
noxtls_return_t noxtls_x509_crl_parse_der_nocopy(noxtls_x509_crl_t *crl, const uint8_t *data, uint32_t len);
/**
 * @brief Read one revoked serial number from a parsed CRL.
 *
 * @details Each call walks the list from the start, so reading all entries by index costs quadratic
 *          time. Use noxtls_x509_crl_serial_is_revoked() to test one certificate.
 *
 * @param[in] crl Parsed CRL.
 * @param[in] index Zero-based entry index in CRL order, less than crl->revoked_count.
 * @param[out] serial Receives a pointer to the serial INTEGER contents (big-endian, may
 *         carry a leading 0x00). The pointer refers into the CRL DER; do not free it.
 * @param[out] serial_len Receives the serial length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL.
 *         NOXTLS_RETURN_FAILED when the CRL is not parsed, has no entries or index is out
 *         of range.
 */
noxtls_return_t noxtls_x509_crl_get_revoked_serial(const noxtls_x509_crl_t *crl, uint32_t index,
                                                   const uint8_t **serial, uint32_t *serial_len);
/**
 * @brief Parse a PEM CRL (X509 CRL banners).
 *
 * @details Decodes into a temporary heap buffer of len bytes, then behaves like
 *          noxtls_x509_crl_parse_der(): the CRL keeps its own DER copy.
 *
 * @param[in,out] crl Initialized CRL object that receives the parsed view. Any earlier
 *         content is released first.
 * @param[in] data PEM text with -----BEGIN X509 CRL----- and -----END X509 CRL-----
 *         banners. Not retained.
 * @param[in] len Length of data in bytes. At most twice X509_MAX_CRL_SIZE.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL or
 *         len is 0. NOXTLS_RETURN_CRL_PARSE_FAILED when the text is too large, the banners
 *         or Base64 are invalid, or the DER is malformed. NOXTLS_RETURN_NOT_ENOUGH_MEMORY
 *         when a buffer cannot be allocated.
 */
noxtls_return_t noxtls_x509_crl_parse_pem(noxtls_x509_crl_t *crl, const uint8_t *data, uint32_t len);
/**
 * @brief Read a CRL file (PEM or DER) and parse it.
 *
 * @details Requires NOXTLS_HAVE_FILE_IO. The content is tried as DER first, then as PEM. The file
 *          is read into a temporary heap buffer; the CRL keeps its own DER copy.
 *
 * @param[in,out] crl Initialized CRL object that receives the parsed view. Any earlier
 *         content is released first.
 * @param[in] filename NUL-terminated path of the file.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL.
 *         NOXTLS_RETURN_FAILED when the file cannot be opened or read, is empty or too
 *         large, or when NOXTLS_HAVE_FILE_IO is 0. NOXTLS_RETURN_NOT_ENOUGH_MEMORY when the
 *         file buffer cannot be allocated. Otherwise the code of the PEM parser.
 */
noxtls_return_t noxtls_x509_crl_load_file(noxtls_x509_crl_t *crl, const uint8_t *filename);

/**
 * @brief Test whether a certificate serial number is listed on a CRL.
 *
 * @details Compares serial numbers only, ignoring leading zero bytes. It does not check that the
 *          CRL was issued by the certificate's issuer, that its signature is valid or that it is
 *          current. Path validation with a CRL list does all of that.
 *
 * @param[in] crl Parsed CRL. Only this node is searched, not the nodes linked through next.
 * @param[in] cert Parsed certificate whose serial number is looked up.
 * @return 1 when the serial is listed. 0 when it is not listed, or when a pointer is NULL,
 *         the CRL is not parsed or it has no entries.
 */
int noxtls_x509_crl_serial_is_revoked(const noxtls_x509_crl_t *crl, const x509_certificate_t *cert);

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
/**
 * @brief Clear the stored certificate failure detail.
 *
 * @details Call before a verification when you want to be sure that a later
 *          noxtls_cert_verify_failure_get() reports that verification and not an older one. The
 *          storage is process-wide and not thread-safe.
 */
NOXTLS_MSVC_WARNING_POP

/** Clear the last certificate failure detail (e.g. before a new verification). */
void noxtls_cert_verify_failure_clear(void);
/**
 * @brief Copy the detail of the last certificate parse or verification failure.
 *
 * @details X.509 functions that fail with a CERT or CRL code record the code, the chain index and,
 *          when NOXTLS_X509_FAIL_INFO is 1, the subject, validity times and expected host name.
 *          With NOXTLS_X509_FAIL_INFO set to 0 only return_code, cert_index and populated are
 *          filled and the text fields are zero. The record is process-wide: read it on the thread
 *          that ran the verification, before another verification runs.
 *
 * @param[out] out Receives a copy of the stored record. Caller-allocated. NULL is ignored.
 *         out->populated is 1 when a failure was recorded since the last clear, else 0.
 */
void noxtls_cert_verify_failure_get(noxtls_cert_verify_failure_info_t *out);

/* X.509 Certificate Functions */
/**
 * @brief Initialize a certificate object to the empty state.
 *
 * @details Call once before the first parse. Do not call on a certificate that already holds parsed
 *          data: that would lose its heap copy. Use noxtls_x509_certificate_free() instead.
 *
 * @param[out] cert Certificate object, caller-allocated. Zeroed by this call.
 * @return NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_NULL when cert is NULL.
 */
noxtls_return_t noxtls_x509_certificate_init(x509_certificate_t *cert);
/**
 * @brief Release a certificate object.
 *
 * @details Safe on an initialized but unparsed certificate and safe to call twice. Every pointer
 *          obtained from the accessors becomes invalid.
 *
 * @param[in,out] cert Certificate to release. Its owned DER copy, if any, is freed and the
 *         structure is zeroed. Borrowed DER (nocopy parse) is left untouched. The structure
 *         itself belongs to the caller.
 * @return NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_NULL when cert is NULL.
 */
noxtls_return_t noxtls_x509_certificate_free(x509_certificate_t *cert);
/**
 * @brief Parse a DER certificate and keep one heap copy of it.
 *
 * @details The only allocation is the DER copy: every field of the structure points into it.
 *          Parsing is strict. Trailing bytes, malformed or duplicate extensions, unknown critical
 *          extensions (unless accepted by the unknown-extension callback) and an invalid Validity
 *          are rejected. Parsing does not verify the signature, the validity period or trust.
 *          Release with noxtls_x509_certificate_free(). On failure the details are available from
 *          noxtls_cert_verify_failure_get().
 *
 * @param[in,out] cert Initialized certificate object that receives the parsed view. Any
 *         earlier content is released first.
 * @param[in] data Certificate DER (the complete Certificate SEQUENCE). Copied; the caller
 *         may free or reuse the buffer after the call.
 * @param[in] len Length of data in bytes. At most NOXTLS_MAX_CERT_SIZE.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL or
 *         len is 0. NOXTLS_RETURN_CERT_PARSE_FAILED when the input is larger than
 *         NOXTLS_MAX_CERT_SIZE or is not a well-formed certificate.
 *         NOXTLS_RETURN_NOT_ENOUGH_MEMORY when the copy cannot be allocated, or in
 *         static-memory builds when len exceeds NOXTLS_STATIC_CERT_DER_MAX. On any error
 *         cert is left empty.
 */
noxtls_return_t noxtls_x509_certificate_parse_der(x509_certificate_t *cert, const uint8_t *data, uint32_t len);
/**
 * @brief Parse one PEM certificate.
 *
 * @details Decodes into a temporary heap buffer of len bytes, then behaves like
 *          noxtls_x509_certificate_parse_der(): the certificate keeps its own DER copy. Only a
 *          single certificate is accepted. For a bundle, split the text and add each certificate to
 *          a chain.
 *
 * @param[in,out] cert Initialized certificate object that receives the parsed view. Any
 *         earlier content is released first.
 * @param[in] data PEM text that starts with -----BEGIN CERTIFICATE----- and ends with
 *         -----END CERTIFICATE----- (trailing white space allowed). Not retained.
 * @param[in] len Length of data in bytes. At most twice NOXTLS_MAX_CERT_SIZE.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL or
 *         len is 0. NOXTLS_RETURN_CERT_PARSE_FAILED when the text is too large or the DER
 *         is malformed. NOXTLS_RETURN_BAD_DATA when the banners or the Base64 body are
 *         invalid. NOXTLS_RETURN_NOT_ENOUGH_MEMORY when a buffer cannot be allocated.
 */
noxtls_return_t noxtls_x509_certificate_parse_pem(x509_certificate_t *cert, const uint8_t *data, uint32_t len);
/**
 * @brief Read a certificate file (PEM or DER) and parse it.
 *
 * @details Requires NOXTLS_HAVE_FILE_IO. The content is tried as DER first, then as PEM. The file
 *          is read into a temporary heap buffer; the certificate keeps its own DER copy.
 *
 * @param[in,out] cert Initialized certificate object that receives the parsed view. Any
 *         earlier content is released first.
 * @param[in] filename NUL-terminated path of the file.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL.
 *         NOXTLS_RETURN_FAILED when the file cannot be opened or read, is empty or too
 *         large, or when NOXTLS_HAVE_FILE_IO is 0. NOXTLS_RETURN_NOT_ENOUGH_MEMORY when the
 *         file buffer cannot be allocated. NOXTLS_RETURN_BAD_DATA when the content parses
 *         neither as DER nor as PEM.
 */
noxtls_return_t noxtls_x509_certificate_load_file(x509_certificate_t *cert, const uint8_t *filename);
/**
 * @brief Verify the signature of a certificate with an issuer's public key.
 *
 * @details Checks the cryptographic signature over the TBSCertificate only. It does not compare
 *          issuer and subject names, check validity dates, CA constraints or trust. Use the
 *          noxtls_x509_verify_*_cert_trust functions for a full path validation. Supported
 *          signature algorithms depend on the build: RSA PKCS#1 v1.5 and RSA-PSS, ECDSA, Ed25519,
 *          Ed448, ML-DSA, SLH-DSA and Falcon. ECDSA signatures must be the strict DER encoding of
 *          two minimal INTEGERs. On failure the details are available from
 *          noxtls_cert_verify_failure_get().
 *
 * @param[in] cert Parsed certificate whose signature is checked.
 * @param[in] issuer Parsed certificate that holds the issuer public key. Pass cert itself
 *         to check a self-signed certificate.
 * @return NOXTLS_RETURN_SUCCESS when the signature is valid. NOXTLS_RETURN_NULL when a
 *         pointer is NULL. NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED when either
 *         certificate is not parsed or the signature does not verify.
 *         NOXTLS_RETURN_INVALID_ALGORITHM or NOXTLS_RETURN_NOT_SUPPORTED when the signature
 *         algorithm is unknown or its feature is not compiled in. NOXTLS_RETURN_BAD_DATA or
 *         NOXTLS_RETURN_INVALID_PARAM when the issuer key or the signature encoding is
 *         malformed.
 */
noxtls_return_t noxtls_x509_certificate_verify_signature(const x509_certificate_t *cert, const x509_certificate_t *issuer);
/**
 * @brief Check that the current system time is inside the certificate validity period.
 *
 * @details Uses the library time source. When NOXTLS_HAVE_TIME is 0 the function performs no check
 *          and returns NOXTLS_RETURN_SUCCESS; use noxtls_x509_certificate_check_validity_at() on
 *          devices that get time from the application.
 *
 * @param[in] cert Parsed certificate.
 * @return NOXTLS_RETURN_SUCCESS when notBefore is not in the future and notAfter is not in
 *         the past. NOXTLS_RETURN_NULL when cert is NULL. NOXTLS_RETURN_CERT_NOT_YET_VALID
 *         or NOXTLS_RETURN_CERT_EXPIRED when outside the period. NOXTLS_RETURN_BAD_DATA
 *         when a bound is missing, malformed or notBefore is later than notAfter.
 *         NOXTLS_RETURN_FAILED when the certificate is not parsed or the clock cannot be
 *         read.
 */
noxtls_return_t noxtls_x509_certificate_check_validity(const x509_certificate_t *cert);
/**
 * @brief Extract the EC subject public key of a certificate as an ecc_key_t.
 *
 * @details Only id-ecPublicKey keys are converted. For RSA, Ed25519, Ed448 and post-quantum keys
 *          read the raw key with noxtls_x509_certificate_get_public_key_info() or the matching
 *          structure members.
 *
 * @param[in] cert Parsed certificate.
 * @param[out] key Receives a newly allocated ecc_key_t holding the public point, or NULL
 *         when the certificate has no EC key. The caller owns it: call
 *         noxtls_ecc_key_free() and then noxtls_free() on the pointer.
 * @param[out] key_type Receives 2 when an EC key was returned, 0 otherwise.
 * @return NOXTLS_RETURN_SUCCESS on success, including the case where the certificate has no
 *         EC key (key is then NULL and key_type 0). NOXTLS_RETURN_NULL when a pointer is
 *         NULL. NOXTLS_RETURN_FAILED when the certificate is not parsed or the curve is not
 *         supported. NOXTLS_RETURN_NOT_ENOUGH_MEMORY when the key cannot be allocated.
 *         NOXTLS_RETURN_INVALID_PARAM when the point is not an uncompressed point on the
 *         curve.
 */
noxtls_return_t noxtls_x509_certificate_get_public_key(const x509_certificate_t *cert, void **key, uint32_t *key_type);
/**
 * @brief Legacy name of noxtls_x509_certificate_get_public_key().
 *
 * @details Kept for source compatibility. New code should call
 *          noxtls_x509_certificate_get_public_key().
 *
 * @param[in] cert Parsed certificate.
 * @param[out] key Receives a newly allocated ecc_key_t holding the public point, or NULL
 *         when the certificate has no EC key. The caller owns it: call
 *         noxtls_ecc_key_free() and then noxtls_free() on the pointer.
 * @param[out] key_type Receives 2 when an EC key was returned, 0 otherwise.
 * @return Same codes as noxtls_x509_certificate_get_public_key().
 */
noxtls_return_t x509_certificate_get_public_key(const x509_certificate_t *cert, void **key, uint32_t *key_type);

/**
 * @brief Parse a DER certificate in place, without copying it.
 *
 * @details Same checks as noxtls_x509_certificate_parse_der() but no heap is used. Intended for CA
 *          certificates stored in flash and for certificates inside a TLS handshake buffer.
 *
 * @param[in,out] cert Initialized certificate object that receives the parsed view. Any
 *         earlier content is released first.
 * @param[in] data Certificate DER. Borrowed: the buffer must stay valid and unchanged until
 *         noxtls_x509_certificate_free().
 * @param[in] len Length of data in bytes. At most NOXTLS_MAX_CERT_SIZE.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL or
 *         len is 0. NOXTLS_RETURN_CERT_PARSE_FAILED when the input is larger than
 *         NOXTLS_MAX_CERT_SIZE or is not a well-formed certificate. On any error cert is
 *         left empty.
 */
noxtls_return_t noxtls_x509_certificate_parse_der_nocopy(x509_certificate_t *cert, const uint8_t *data, uint32_t len);

/* ---- Accessors (zero-copy views into the certificate DER; valid while the certificate is) ---- */
/**
 * @brief Get the complete certificate DER.
 *
 * @param[in] cert Parsed certificate.
 * @param[out] der Receives a pointer to the Certificate SEQUENCE. The pointer refers into
 *         the certificate DER: do not free it, and do not use it after
 *         noxtls_x509_certificate_free().
 * @param[out] der_len Receives the length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL.
 *         NOXTLS_RETURN_FAILED when the certificate is not parsed or the field is absent;
 *         the outputs are then NULL and 0.
 */
noxtls_return_t noxtls_x509_certificate_get_der(const x509_certificate_t *cert, const uint8_t **der, uint32_t *der_len);
/**
 * @brief Get the TBSCertificate, the bytes covered by the signature.
 *
 * @param[in] cert Parsed certificate.
 * @param[out] tbs Receives a pointer to the TBSCertificate TLV (tag, length and contents).
 *         The pointer refers into the certificate DER: do not free it, and do not use it
 *         after noxtls_x509_certificate_free().
 * @param[out] tbs_len Receives the length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL.
 *         NOXTLS_RETURN_FAILED when the certificate is not parsed or the field is absent;
 *         the outputs are then NULL and 0.
 */
noxtls_return_t noxtls_x509_certificate_get_tbs(const x509_certificate_t *cert, const uint8_t **tbs, uint32_t *tbs_len);
/**
 * @brief Get the certificate serial number.
 *
 * @param[in] cert Parsed certificate.
 * @param[out] serial Receives a pointer to the serial INTEGER contents (big-endian, at most
 *         X509_MAX_SERIAL_SIZE bytes, may carry a leading 0x00). The pointer refers into
 *         the certificate DER: do not free it, and do not use it after
 *         noxtls_x509_certificate_free().
 * @param[out] serial_len Receives the length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL.
 *         NOXTLS_RETURN_FAILED when the certificate is not parsed or the field is absent;
 *         the outputs are then NULL and 0.
 */
noxtls_return_t noxtls_x509_certificate_get_serial(const x509_certificate_t *cert, const uint8_t **serial, uint32_t *serial_len);
/**
 * @brief Get the issuer Name in DER form.
 *
 * @param[in] cert Parsed certificate.
 * @param[out] name Receives a pointer to the RDNSequence contents, without the outer
 *         SEQUENCE tag and length. The pointer refers into the certificate DER: do not free
 *         it, and do not use it after noxtls_x509_certificate_free().
 * @param[out] name_len Receives the length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL.
 *         NOXTLS_RETURN_FAILED when the certificate is not parsed or the field is absent;
 *         the outputs are then NULL and 0.
 */
noxtls_return_t noxtls_x509_certificate_get_issuer_der(const x509_certificate_t *cert, const uint8_t **name, uint32_t *name_len);
/**
 * @brief Get the subject Name in DER form.
 *
 * @param[in] cert Parsed certificate.
 * @param[out] name Receives a pointer to the RDNSequence contents, without the outer
 *         SEQUENCE tag and length. The pointer refers into the certificate DER: do not free
 *         it, and do not use it after noxtls_x509_certificate_free().
 * @param[out] name_len Receives the length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL.
 *         NOXTLS_RETURN_FAILED when the certificate is not parsed or the field is absent;
 *         the outputs are then NULL and 0.
 */
noxtls_return_t noxtls_x509_certificate_get_subject_der(const x509_certificate_t *cert, const uint8_t **name, uint32_t *name_len);
/**
 * @brief Render the issuer Name as text, for example CN=Example CA, O=Example.
 *
 * @details The text is for display and logging. Do not compare names through it: use the DER form
 *          or the verification functions.
 *
 * @param[in] cert Parsed certificate.
 * @param[out] out Receives the NUL-terminated text. Caller-allocated. The text is truncated
 *         to fit; 256 bytes hold typical names.
 * @param[in] out_size Capacity of out in bytes, including the NUL terminator. Must be 1 or
 *         more.
 * @return NOXTLS_RETURN_SUCCESS on success (an empty Name gives an empty string).
 *         NOXTLS_RETURN_NULL when a pointer is NULL or out_size is 0. NOXTLS_RETURN_FAILED
 *         when the certificate is not parsed.
 */
noxtls_return_t noxtls_x509_certificate_get_issuer_dn(const x509_certificate_t *cert, uint8_t *out, uint32_t out_size);
/**
 * @brief Render the subject Name as text, for example CN=device.example.com, O=Example.
 *
 * @details The text is for display and logging. Do not use it for host name checks: call
 *          noxtls_x509_certificate_matches_hostname().
 *
 * @param[in] cert Parsed certificate.
 * @param[out] out Receives the NUL-terminated text. Caller-allocated. The text is truncated
 *         to fit; 256 bytes hold typical names.
 * @param[in] out_size Capacity of out in bytes, including the NUL terminator. Must be 1 or
 *         more.
 * @return NOXTLS_RETURN_SUCCESS on success (an empty Name gives an empty string).
 *         NOXTLS_RETURN_NULL when a pointer is NULL or out_size is 0. NOXTLS_RETURN_FAILED
 *         when the certificate is not parsed.
 */
noxtls_return_t noxtls_x509_certificate_get_subject_dn(const x509_certificate_t *cert, uint8_t *out, uint32_t out_size);
/**
 * @brief Get notBefore and notAfter as Unix time.
 *
 * @param[in] cert Parsed certificate.
 * @param[out] not_before Receives notBefore in seconds since the Unix epoch (UTC).
 * @param[out] not_after Receives notAfter in seconds since the Unix epoch (UTC).
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL.
 *         NOXTLS_RETURN_FAILED when the certificate is not parsed or has no validity.
 *         NOXTLS_RETURN_BAD_DATA when a time is present but malformed. On error both
 *         outputs are 0.
 */
noxtls_return_t noxtls_x509_certificate_get_validity(const x509_certificate_t *cert, int64_t *not_before, int64_t *not_after);
/**
 * @brief Get the raw ASN.1 notBefore and notAfter time strings.
 *
 * @details Pass the result to noxtls_x509_parse_time() to format it for display.
 *
 * @param[in] cert Parsed certificate.
 * @param[out] not_before Receives a pointer to the notBefore contents (UTCTime or
 *         GeneralizedTime text, not NUL-terminated), or NULL when absent. May be NULL
 *         together with not_before_len to skip. The pointer refers into the certificate
 *         DER: do not free it, and do not use it after noxtls_x509_certificate_free().
 * @param[out] not_before_len Receives the notBefore length in bytes, or 0 when absent.
 * @param[out] not_after Receives a pointer to the notAfter contents, or NULL when absent.
 *         May be NULL together with not_after_len to skip.
 * @param[out] not_after_len Receives the notAfter length in bytes, or 0 when absent.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when cert is NULL.
 *         NOXTLS_RETURN_FAILED when the certificate is not parsed or the Validity cannot be
 *         located.
 */
noxtls_return_t noxtls_x509_certificate_get_validity_raw(const x509_certificate_t *cert,
                                                         const uint8_t **not_before, uint32_t *not_before_len,
                                                         const uint8_t **not_after, uint32_t *not_after_len);
/**
 * @brief Get the outer signatureAlgorithm OID.
 *
 * @param[in] cert Parsed certificate.
 * @param[out] oid Receives a pointer to the OID content octets (no tag or length). The
 *         pointer refers into the certificate DER: do not free it, and do not use it after
 *         noxtls_x509_certificate_free().
 * @param[out] oid_len Receives the length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL.
 *         NOXTLS_RETURN_FAILED when the certificate is not parsed or the field is absent;
 *         the outputs are then NULL and 0.
 */
noxtls_return_t noxtls_x509_certificate_get_signature_algorithm(const x509_certificate_t *cert, const uint8_t **oid, uint32_t *oid_len);
/**
 * @brief Get the signature value.
 *
 * @param[in] cert Parsed certificate.
 * @param[out] sig Receives a pointer to the signature BIT STRING contents after the
 *         unused-bits octet. The pointer refers into the certificate DER: do not free it,
 *         and do not use it after noxtls_x509_certificate_free().
 * @param[out] sig_len Receives the length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL.
 *         NOXTLS_RETURN_FAILED when the certificate is not parsed or the field is absent;
 *         the outputs are then NULL and 0.
 */
noxtls_return_t noxtls_x509_certificate_get_signature(const x509_certificate_t *cert, const uint8_t **sig, uint32_t *sig_len);
/**
 * @brief Get the SubjectPublicKeyInfo algorithm OID and raw key bytes.
 *
 * @param[in] cert Parsed certificate.
 * @param[out] alg_oid Receives a pointer to the algorithm OID content octets. May be NULL
 *         together with alg_oid_len to skip. The pointer refers into the certificate DER:
 *         do not free it, and do not use it after noxtls_x509_certificate_free().
 * @param[out] alg_oid_len Receives the OID length in bytes.
 * @param[out] key Receives a pointer to the subjectPublicKey BIT STRING contents after the
 *         unused-bits octet: an uncompressed point for EC, an RSAPublicKey SEQUENCE for
 *         RSA, the raw key for Ed25519, Ed448 and post-quantum algorithms. May be NULL
 *         together with key_len to skip.
 * @param[out] key_len Receives the key length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when cert is NULL.
 *         NOXTLS_RETURN_FAILED when the certificate is not parsed.
 */
noxtls_return_t noxtls_x509_certificate_get_public_key_info(const x509_certificate_t *cert,
                                                            const uint8_t **alg_oid, uint32_t *alg_oid_len,
                                                            const uint8_t **key, uint32_t *key_len);
/**
 * @brief Get the Authority Key Identifier.
 *
 * @param[in] cert Parsed certificate.
 * @param[out] kid Receives a pointer to the keyIdentifier octets (at most
 *         X509_KEY_ID_MAX_LEN bytes). The pointer refers into the certificate DER: do not
 *         free it, and do not use it after noxtls_x509_certificate_free().
 * @param[out] kid_len Receives the length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL.
 *         NOXTLS_RETURN_FAILED when the certificate is not parsed or the field is absent;
 *         the outputs are then NULL and 0.
 */
noxtls_return_t noxtls_x509_certificate_get_authority_key_id(const x509_certificate_t *cert, const uint8_t **kid, uint32_t *kid_len);
/**
 * @brief Get the Subject Key Identifier.
 *
 * @param[in] cert Parsed certificate.
 * @param[out] kid Receives a pointer to the keyIdentifier octets (at most
 *         X509_KEY_ID_MAX_LEN bytes). The pointer refers into the certificate DER: do not
 *         free it, and do not use it after noxtls_x509_certificate_free().
 * @param[out] kid_len Receives the length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL.
 *         NOXTLS_RETURN_FAILED when the certificate is not parsed or the field is absent;
 *         the outputs are then NULL and 0.
 */
noxtls_return_t noxtls_x509_certificate_get_subject_key_id(const x509_certificate_t *cert, const uint8_t **kid, uint32_t *kid_len);

/**
 * @brief Read the public key algorithm OID straight from certificate DER.
 *
 * @details A small ASN.1 walk with no certificate object, no heap and under 100 bytes of stack. Use
 *          it to choose a key type before committing memory to a full parse. The certificate is not
 *          validated.
 *
 * @param[in] der Certificate DER. Not retained beyond the returned pointer.
 * @param[in] der_len Length of der in bytes.
 * @param[out] oid Receives a pointer to the algorithm OID content octets inside der. Valid
 *         while der is.
 * @param[out] oid_len Receives the OID length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL.
 *         NOXTLS_RETURN_CERT_PARSE_FAILED when the DER structure cannot be walked; the
 *         outputs are then NULL and 0.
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
 * @brief Start iterating the Subject Alternative Name entries of a certificate.
 *
 * @details The iterator is valid while the certificate is. No cleanup call is needed.
 *
 * @param[out] iter Iterator state, caller-allocated. Holds pointers into the certificate
 *         DER and owns no memory.
 * @param[in] cert Parsed certificate.
 * @return NOXTLS_RETURN_SUCCESS on success, including a certificate with no SAN (the
 *         iterator is then empty). NOXTLS_RETURN_NULL when a pointer is NULL.
 *         NOXTLS_RETURN_FAILED when the certificate is not parsed.
 */
noxtls_return_t noxtls_x509_san_iter_init(noxtls_x509_san_iter_t *iter, const x509_certificate_t *cert);
/**
 * @brief Return the next Subject Alternative Name entry.
 *
 * @details A malformed entry ends the iteration (has_entry is 0). Loop until has_entry is 0.
 *
 * @param[in,out] iter Iterator from noxtls_x509_san_iter_init().
 * @param[out] type Receives the GeneralName tag number: one of the NOXTLS_X509_SAN_*
 *         values.
 * @param[out] value Receives a pointer to the raw entry contents: ASCII text for DNS, email
 *         and URI names, 4 or 16 address bytes for IP. Not NUL-terminated and may contain
 *         any byte value, including NUL. Points into the certificate DER.
 * @param[out] value_len Receives the entry length in bytes.
 * @param[out] has_entry Receives 1 when an entry was returned, 0 at the end of the list.
 * @return NOXTLS_RETURN_SUCCESS, also at the end of the list. NOXTLS_RETURN_NULL when a
 *         pointer is NULL.
 */
noxtls_return_t noxtls_x509_san_iter_next(noxtls_x509_san_iter_t *iter, uint8_t *type,
                                          const uint8_t **value, uint32_t *value_len, int *has_entry);
/**
 * @brief Count the Subject Alternative Name entries of one type.
 *
 * @param[in] cert Parsed certificate.
 * @param[in] type NOXTLS_X509_SAN_* value to count, or NOXTLS_X509_SAN_ANY for all entries.
 * @return Number of matching entries. 0 when there are none, cert is NULL or the
 *         certificate is not parsed.
 */
uint32_t noxtls_x509_certificate_san_count(const x509_certificate_t *cert, uint8_t type);
/**
 * @brief Get one Subject Alternative Name entry by type and index.
 *
 * @details Each call walks the extension from the start. Use the iterator to visit every entry.
 *
 * @param[in] cert Parsed certificate.
 * @param[in] type NOXTLS_X509_SAN_* value to select, or NOXTLS_X509_SAN_ANY.
 * @param[in] index Zero-based index among the entries of that type.
 * @param[out] value Receives a pointer to the raw entry contents (not NUL-terminated).
 *         Points into the certificate DER; do not free it.
 * @param[out] value_len Receives the entry length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL.
 *         NOXTLS_RETURN_FAILED when the certificate is not parsed or index is out of range;
 *         the outputs are then NULL and 0.
 */
noxtls_return_t noxtls_x509_certificate_get_san(const x509_certificate_t *cert, uint8_t type, uint32_t index,
                                                const uint8_t **value, uint32_t *value_len);

/* X.509 Certificate Chain Functions */
/**
 * @brief Initialize an empty certificate chain.
 *
 * @details Allocates nothing: the slot array is allocated by the first add or by
 *          noxtls_x509_certificate_chain_reserve(). Do not call on a chain that already holds
 *          certificates; use noxtls_x509_certificate_chain_free().
 *
 * @param[out] chain Chain object, caller-allocated. Zeroed by this call.
 * @return NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_NULL when chain is NULL.
 */
noxtls_return_t noxtls_x509_certificate_chain_init(x509_certificate_chain_t *chain);
/**
 * @brief Release every certificate of a chain and its slot array.
 *
 * @details DER that was added in borrow mode is not freed. Safe to call twice.
 *
 * @param[in,out] chain Chain to release. Each slot is released as by
 *         noxtls_x509_certificate_free(), the slot array is freed and the structure is
 *         zeroed, so it can be reused without another init.
 * @return NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_NULL when chain is NULL.
 */
noxtls_return_t noxtls_x509_certificate_chain_free(x509_certificate_chain_t *chain);
/**
 * @brief Append a deep copy of a parsed certificate to a chain.
 *
 * @details The certificate is parsed again from its DER into the new slot, which gets its own heap
 *          copy of the DER. When the slot array is full it grows by
 *          NOXTLS_X509_CHAIN_INITIAL_CAPACITY slots, which may move the array: do not keep pointers
 *          to chain->certs entries across an add. For a known number of certificates call
 *          noxtls_x509_certificate_chain_reserve() first.
 *
 * @param[in,out] chain Initialized chain.
 * @param[in] cert Parsed certificate to copy. The caller keeps ownership and may free it
 *         after the call.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL or
 *         the length is 0. NOXTLS_RETURN_FAILED when the slot array cannot grow. Otherwise
 *         the code of the certificate parser. On error the chain is unchanged.
 */
noxtls_return_t noxtls_x509_certificate_chain_add(x509_certificate_chain_t *chain, const x509_certificate_t *cert);
/**
 * @brief Grow the slot array of a chain to a given capacity.
 *
 * @details Allocates exactly capacity slots of sizeof(x509_certificate_t) bytes in one block, so
 *          later adds up to that count allocate only the DER copies. The count of stored
 *          certificates does not change. The array may move.
 *
 * @param[in,out] chain Initialized chain.
 * @param[in] capacity Wanted total number of slots. A value not larger than the current
 *         capacity is a no-op.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when chain is NULL.
 *         NOXTLS_RETURN_FAILED when the size overflows. NOXTLS_RETURN_NOT_ENOUGH_MEMORY
 *         when the array cannot be allocated, or in static-memory builds when capacity
 *         exceeds NOXTLS_STATIC_CHAIN_CAPACITY.
 */
noxtls_return_t noxtls_x509_certificate_chain_reserve(x509_certificate_chain_t *chain, uint32_t capacity);
/**
 * @brief Parse a DER certificate directly into a new chain slot.
 *
 * @details Cheaper than parsing into a temporary certificate and calling
 *          noxtls_x509_certificate_chain_add(): one DER copy, one parse.
 *
 * @param[in,out] chain Initialized chain.
 * @param[in] der Certificate DER. Copied into the slot; the caller may free the buffer
 *         after the call.
 * @param[in] der_len Length of der in bytes. At most NOXTLS_MAX_CERT_SIZE.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL or
 *         the length is 0. NOXTLS_RETURN_FAILED when the slot array cannot grow. Otherwise
 *         the code of the certificate parser. On error the chain is unchanged.
 */
noxtls_return_t noxtls_x509_certificate_chain_add_der(x509_certificate_chain_t *chain, const uint8_t *der, uint32_t der_len);
/**
 * @brief Parse a DER certificate into a new chain slot without copying it.
 *
 * @details Only the slot array uses heap. Intended for CA certificates in flash and for
 *          certificates inside a received TLS Certificate message.
 *
 * @param[in,out] chain Initialized chain.
 * @param[in] der Certificate DER. Borrowed: it must stay valid and unchanged until the
 *         chain is freed.
 * @param[in] der_len Length of der in bytes. At most NOXTLS_MAX_CERT_SIZE.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL or
 *         the length is 0. NOXTLS_RETURN_FAILED when the slot array cannot grow. Otherwise
 *         the code of the certificate parser. On error the chain is unchanged.
 */
noxtls_return_t noxtls_x509_certificate_chain_add_der_nocopy(x509_certificate_chain_t *chain, const uint8_t *der, uint32_t der_len);
/**
 * @brief Append a peer-presented intermediate certificate in borrow mode, with a count limit.
 *
 * @details Used by the TLS handshake for the certificates that follow the leaf. The limit is
 *          checked before the certificate is parsed, so an oversized peer chain costs no parsing
 *          work. Heap builds reserve NOXTLS_X509_MAX_PRESENTED_CERTS slots on the first call;
 *          static-memory builds keep their fixed capacity.
 *
 * @param[in,out] chain Initialized chain.
 * @param[in] der Certificate DER. Borrowed: it must stay valid and unchanged until the
 *         chain is freed.
 * @param[in] der_len Length of der in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL or
 *         der_len is 0. NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED when the chain already holds
 *         NOXTLS_X509_MAX_PRESENTED_CERTS certificates. NOXTLS_RETURN_FAILED when the slot
 *         array cannot be allocated. Otherwise the code of the certificate parser.
 */
noxtls_return_t noxtls_x509_certificate_chain_add_presented_der_nocopy(x509_certificate_chain_t *chain,
                                                                       const uint8_t *der, uint32_t der_len);
/**
 * @brief Check that a chain is internally consistent, from leaf to a self-signed root.
 *
 * @details For each link the function checks the issuer name, the signature, the validity period,
 *          the issuer's CA constraints and path length, and name constraints. A single-certificate
 *          chain must be self-signed. On failure the details are available from
 *          noxtls_cert_verify_failure_get().
 *
 * @param[in] chain Chain ordered leaf first: certs[0] is the end entity, each certificate
 *         is issued by the next one, and the last one is self-signed.
 * @return NOXTLS_RETURN_SUCCESS when every link verifies. NOXTLS_RETURN_NULL when chain is
 *         NULL. NOXTLS_RETURN_FAILED when the chain is empty.
 *         NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED when a name, signature, CA constraint or
 *         name constraint check fails. NOXTLS_RETURN_CERT_EXPIRED,
 *         NOXTLS_RETURN_CERT_NOT_YET_VALID or NOXTLS_RETURN_BAD_DATA from the validity
 *         check.
 * @warning This function does not consult the trust store: a chain that ends in any
 *         self-signed certificate passes. It does not establish trust. Use
 *         noxtls_x509_verify_server_cert_trust(), noxtls_x509_verify_client_cert_trust() or
 *         noxtls_x509_verify_cert_with_policy() to authenticate a peer.
 */
noxtls_return_t noxtls_x509_certificate_chain_verify(const x509_certificate_chain_t *chain);
/**
 * @brief Replace the global trust store with a deep copy of a chain of trust anchors.
 *
 * @details The copy uses one allocation of count slots plus one DER copy per anchor. The previous
 *          store content is freed first, so repeated calls do not grow the heap. To avoid the copy
 *          use noxtls_x509_trust_store_set_borrowed(), noxtls_x509_trust_store_set_move() or
 *          noxtls_x509_trust_store_set_der_nocopy(). The store is process-wide and is used by the
 *          noxtls_x509_verify_*_cert_trust functions and by TLS handshakes that verify against the
 *          global store.
 *
 * @param[in] trust_anchors Trust anchors to install. NULL or an empty chain clears the
 *         store. The caller keeps ownership and may free the chain right after the call.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_FAILED when the copy cannot be
 *         allocated or an anchor does not parse. NOXTLS_RETURN_INVALID_PARAM when
 *         trust_anchors is the store itself. NOXTLS_RETURN_NOT_ENOUGH_MEMORY in
 *         static-memory builds when the count exceeds NOXTLS_STATIC_TRUST_ANCHORS_MAX. On
 *         any error the store is left empty (fail closed).
 * @note The library has no internal locking. Verification reads the store only for the
 *         duration of the call, but set and clear free the copy that a concurrent
 *         verification may be reading. Configure the store at start-up or serialize updates
 *         with your own lock. Per-call anchors can instead be passed through
 *         noxtls_x509_verify_cert_with_policy().
 */
noxtls_return_t noxtls_x509_trust_store_set(const x509_certificate_chain_t *trust_anchors);
/**
 * @brief Use an application chain as the global trust store without copying it.
 *
 * @details Uses no heap. The previous store content is released first. Clearing or replacing the
 *          store later does not free the borrowed chain; the application frees it.
 *
 * @param[in] trust_anchors Trust anchors. Borrowed: the chain and its certificates must
 *         stay valid and unchanged until the store is cleared or replaced. NULL or an empty
 *         chain clears the store.
 * @return NOXTLS_RETURN_SUCCESS always.
 */
noxtls_return_t noxtls_x509_trust_store_set_borrowed(const x509_certificate_chain_t *trust_anchors);
/**
 * @brief Move a chain of trust anchors into the global trust store.
 *
 * @details No copy and no allocation. The store frees the certificates when it is cleared or
 *          replaced. Certificates that were added to the chain in borrow mode stay borrowed: their
 *          DER must outlive the store.
 *
 * @param[in,out] trust_anchors Chain to hand over. On return it is empty (as after init)
 *         and the store owns the certificates and the slot array. NULL or an empty chain
 *         clears the store.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_PARAM when trust_anchors
 *         is the store itself. NOXTLS_RETURN_NOT_ENOUGH_MEMORY in static-memory builds when
 *         the count exceeds NOXTLS_STATIC_TRUST_ANCHORS_MAX; the chain is then freed and
 *         the store left empty.
 */
noxtls_return_t noxtls_x509_trust_store_set_move(x509_certificate_chain_t *trust_anchors);
/**
 * @brief Build the global trust store from an array of DER certificates without copying them.
 *
 * @details Each certificate is parsed in borrow mode into one allocation of count slots. This is
 *          the lowest-memory way to install CA certificates that live in flash.
 *
 * @param[in] ders Array of count pointers to certificate DER. Each DER is borrowed and must
 *         stay valid and unchanged until the store is cleared or replaced. The pointer
 *         array itself is not retained.
 * @param[in] lens Array of count DER lengths in bytes. Not retained.
 * @param[in] count Number of certificates. 0 clears the store.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when ders or lens is NULL
 *         and count is not 0. NOXTLS_RETURN_NOT_ENOUGH_MEMORY when the slot array cannot be
 *         allocated or count exceeds NOXTLS_STATIC_TRUST_ANCHORS_MAX in static-memory
 *         builds. Otherwise the code of the certificate parser. On any error the store is
 *         left empty.
 */
noxtls_return_t noxtls_x509_trust_store_set_der_nocopy(const uint8_t *const *ders, const uint32_t *lens, uint32_t count);
/**
 * @brief Empty the global trust store.
 *
 * @details Frees the anchors the store owns. A chain installed with
 *          noxtls_x509_trust_store_set_borrowed() is detached but not freed. After the call every
 *          verification against the global store fails closed. Not safe to call while another
 *          thread verifies against the store.
 */
void noxtls_x509_trust_store_clear(void);
/**
 * @brief Report whether the global trust store holds at least one trust anchor.
 * @return 1 when at least one anchor is configured, 0 otherwise.
 */
int noxtls_x509_trust_store_has_anchors(void);
/**
 * @brief Verify a server certificate against the global trust store.
 *
 * @details Builds a path from the leaf through the presented intermediates to an anchor in the
 *          global trust store and validates it per RFC 5280: signatures, validity periods (when
 *          NOXTLS_HAVE_TIME is 1), basicConstraints and path length, Key Usage, name constraints
 *          and the leaf Extended Key Usage for server authentication (X509_EKU_SERVER_AUTH). A leaf
 *          that is byte-identical to an anchor (a pinned certificate) is accepted. At most
 *          NOXTLS_X509_MAX_PATH_SIGNATURE_CHECKS signatures are verified. The host name is not
 *          checked: call noxtls_x509_certificate_matches_hostname() as well. On failure the details
 *          are available from noxtls_cert_verify_failure_get().
 *
 * @param[in] leaf Parsed end-entity certificate to verify. Borrowed for the call.
 * @param[in] presented_chain Intermediate certificates sent by the peer, leaf excluded, in
 *         any order. May be NULL or empty. At most NOXTLS_X509_MAX_PRESENTED_CERTS entries.
 *         Borrowed for the call.
 * @return NOXTLS_RETURN_SUCCESS when a path to a trust anchor validates. NOXTLS_RETURN_NULL
 *         when leaf is NULL. NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED when no anchor is
 *         configured, no valid path exists, a path limit is exceeded or the leaf does not
 *         allow the purpose. NOXTLS_RETURN_CERT_EXPIRED or NOXTLS_RETURN_CERT_NOT_YET_VALID
 *         when a certificate on the path is outside its validity period.
 */
noxtls_return_t noxtls_x509_verify_server_cert_trust(const x509_certificate_t *leaf,
                                                     const x509_certificate_chain_t *presented_chain);
/**
 * @brief Verify a server certificate against the global trust store, with optional CRL checks.
 *
 * @details With crl NULL this is noxtls_x509_verify_server_cert_trust(). With a CRL list, every CRL
 *          whose issuer matches a certificate on the path is checked for signature and freshness
 *          and its revoked list is searched. A path level with no applicable CRL is treated as not
 *          revoked unless CRL coverage is required with noxtls_x509_set_crl_require_coverage().
 *
 * @param[in] leaf Parsed end-entity certificate to verify. Borrowed for the call.
 * @param[in] presented_chain Intermediate certificates sent by the peer, leaf excluded, in
 *         any order. May be NULL or empty. At most NOXTLS_X509_MAX_PRESENTED_CERTS entries.
 *         Borrowed for the call.
 * @param[in] crl Optional head of a CRL list linked through next, or NULL for no revocation
 *         check. Borrowed for the call.
 * @param[out] flags_out Optional, may be NULL. Cleared first, then ORed with
 *         NOXTLS_X509_VERIFY_FLAG_* bits on failure and on success.
 * @return NOXTLS_RETURN_SUCCESS when a path to a trust anchor validates. NOXTLS_RETURN_NULL
 *         when leaf is NULL. NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED when no anchor is
 *         configured, no valid path exists, a path limit is exceeded or the leaf does not
 *         allow the purpose. NOXTLS_RETURN_CERT_EXPIRED or NOXTLS_RETURN_CERT_NOT_YET_VALID
 *         when a certificate on the path is outside its validity period. With a CRL list:
 *         NOXTLS_RETURN_CERT_REVOKED, NOXTLS_RETURN_CRL_EXPIRED or
 *         NOXTLS_RETURN_CRL_VERIFY_FAILED.
 */
noxtls_return_t noxtls_x509_verify_server_cert_trust_ex(const x509_certificate_t *leaf,
                                                        const x509_certificate_chain_t *presented_chain,
                                                        const noxtls_x509_crl_t *crl,
                                                        noxtls_x509_verify_flags_t *flags_out);
/**
 * @brief Verify a client certificate (mutual TLS) against the global trust store.
 *
 * @details Builds a path from the leaf through the presented intermediates to an anchor in the
 *          global trust store and validates it per RFC 5280: signatures, validity periods (when
 *          NOXTLS_HAVE_TIME is 1), basicConstraints and path length, Key Usage, name constraints
 *          and the leaf Extended Key Usage for client authentication (X509_EKU_CLIENT_AUTH). A leaf
 *          that is byte-identical to an anchor (a pinned certificate) is accepted. At most
 *          NOXTLS_X509_MAX_PATH_SIGNATURE_CHECKS signatures are verified. The host name is not
 *          checked: call noxtls_x509_certificate_matches_hostname() as well. On failure the details
 *          are available from noxtls_cert_verify_failure_get().
 *
 * @param[in] leaf Parsed end-entity certificate to verify. Borrowed for the call.
 * @param[in] presented_chain Intermediate certificates sent by the peer, leaf excluded, in
 *         any order. May be NULL or empty. At most NOXTLS_X509_MAX_PRESENTED_CERTS entries.
 *         Borrowed for the call.
 * @return NOXTLS_RETURN_SUCCESS when a path to a trust anchor validates. NOXTLS_RETURN_NULL
 *         when leaf is NULL. NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED when no anchor is
 *         configured, no valid path exists, a path limit is exceeded or the leaf does not
 *         allow the purpose. NOXTLS_RETURN_CERT_EXPIRED or NOXTLS_RETURN_CERT_NOT_YET_VALID
 *         when a certificate on the path is outside its validity period.
 */
noxtls_return_t noxtls_x509_verify_client_cert_trust(const x509_certificate_t *leaf,
                                                     const x509_certificate_chain_t *presented_chain);
/**
 * @brief Verify a client certificate against the global trust store, with optional CRL checks.
 *
 * @details Client-authentication counterpart of noxtls_x509_verify_server_cert_trust_ex().
 *
 * @param[in] leaf Parsed end-entity certificate to verify. Borrowed for the call.
 * @param[in] presented_chain Intermediate certificates sent by the peer, leaf excluded, in
 *         any order. May be NULL or empty. At most NOXTLS_X509_MAX_PRESENTED_CERTS entries.
 *         Borrowed for the call.
 * @param[in] crl Optional head of a CRL list linked through next, or NULL for no revocation
 *         check. Borrowed for the call.
 * @param[out] flags_out Optional, may be NULL. Cleared first, then ORed with
 *         NOXTLS_X509_VERIFY_FLAG_* bits on failure and on success.
 * @return NOXTLS_RETURN_SUCCESS when a path to a trust anchor validates. NOXTLS_RETURN_NULL
 *         when leaf is NULL. NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED when no anchor is
 *         configured, no valid path exists, a path limit is exceeded or the leaf does not
 *         allow the purpose. NOXTLS_RETURN_CERT_EXPIRED or NOXTLS_RETURN_CERT_NOT_YET_VALID
 *         when a certificate on the path is outside its validity period. With a CRL list:
 *         NOXTLS_RETURN_CERT_REVOKED, NOXTLS_RETURN_CRL_EXPIRED or
 *         NOXTLS_RETURN_CRL_VERIFY_FAILED.
 */
noxtls_return_t noxtls_x509_verify_client_cert_trust_ex(const x509_certificate_t *leaf,
                                                         const x509_certificate_chain_t *presented_chain,
                                                         const noxtls_x509_crl_t *crl,
                                                         noxtls_x509_verify_flags_t *flags_out);

/** Time source for validity checks in noxtls_x509_verify_cert_with_policy(). */
typedef enum
{
    /** Use time(NULL) when NOXTLS_HAVE_TIME is 1; skip time checks when it is 0 (legacy behavior). */
    NOXTLS_X509_TIME_SYSTEM = 0,
    /** Check notBefore/notAfter against noxtls_x509_verify_policy_t::verify_time (needs NOXTLS_HAVE_TIME). */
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
    /** X509_EKU_* purpose the leaf must allow when it carries Extended Key Usage; 0 = no EKU constraint. */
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
 * @brief Check the certificate validity period against an explicit time.
 *
 * @param[in] cert Parsed certificate.
 * @param[in] now Reference time in seconds since the Unix epoch (UTC). Must not be
 *         negative.
 * @return NOXTLS_RETURN_SUCCESS when now is inside the period. NOXTLS_RETURN_NULL when cert
 *         is NULL. NOXTLS_RETURN_FAILED when the certificate is not parsed.
 *         NOXTLS_RETURN_INVALID_PARAM when now is negative.
 *         NOXTLS_RETURN_CERT_NOT_YET_VALID or NOXTLS_RETURN_CERT_EXPIRED when outside the
 *         period. NOXTLS_RETURN_BAD_DATA when a bound is missing or malformed.
 *         NOXTLS_RETURN_NOT_SUPPORTED when NOXTLS_HAVE_TIME is 0.
 */
noxtls_return_t noxtls_x509_certificate_check_validity_at(const x509_certificate_t *cert, int64_t now);

/**
 * @brief Verify a certificate against caller-supplied trust anchors and leaf constraints.
 *
 * @details Same path building as the global-store functions, but the anchors come from
 *          policy->trust_anchors, so several trust domains can coexist and no global state is read.
 *          Fails closed with NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED when the policy has no anchors.
 *          With NOXTLS_X509_TIME_EXPLICIT, certificate and CRL times are compared with
 *          policy->verify_time. The host name is not checked.
 *
 * @param[in] leaf Parsed end-entity certificate to verify. Borrowed for the call.
 * @param[in] presented_chain Intermediate certificates sent by the peer, leaf excluded, in
 *         any order. May be NULL or empty. At most NOXTLS_X509_MAX_PRESENTED_CERTS entries.
 *         Borrowed for the call.
 * @param[in] policy Verification policy: trust anchors (required, not empty), optional CRL
 *         list, required Extended Key Usage and Key Usage, time mode and time. Borrowed for
 *         the call; everything it points to must stay valid during the call.
 * @param[out] flags_out Optional, may be NULL. Cleared first, then ORed with
 *         NOXTLS_X509_VERIFY_FLAG_* bits on failure and on success.
 * @return NOXTLS_RETURN_SUCCESS when a path to a trust anchor validates. NOXTLS_RETURN_NULL
 *         when leaf is NULL. NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED when no anchor is
 *         configured, no valid path exists, a path limit is exceeded or the leaf does not
 *         allow the purpose. NOXTLS_RETURN_CERT_EXPIRED or NOXTLS_RETURN_CERT_NOT_YET_VALID
 *         when a certificate on the path is outside its validity period. With a CRL list:
 *         NOXTLS_RETURN_CERT_REVOKED, NOXTLS_RETURN_CRL_EXPIRED or
 *         NOXTLS_RETURN_CRL_VERIFY_FAILED. NOXTLS_RETURN_NULL also when policy is NULL.
 *         NOXTLS_RETURN_INVALID_PARAM when time_mode is not a valid value or a CRL list is
 *         combined with NOXTLS_X509_TIME_DEFERRED.
 */
noxtls_return_t noxtls_x509_verify_cert_with_policy(const x509_certificate_t *leaf,
                                                    const x509_certificate_chain_t *presented_chain,
                                                    const noxtls_x509_verify_policy_t *policy,
                                                    noxtls_x509_verify_flags_t *flags_out);

/**
 * @brief Verify a TLS peer certificate under the CNSA 2.0 profile.
 *
 * @details A TLS-specific gate on top of the normal RFC 5280 path builder. It requires non-empty
 *          caller-supplied anchors, a Key Usage extension with digitalSignature on the leaf, and a
 *          current, applicable CRL for every non-anchor certificate. The selected path and the CRL
 *          signatures must use ML-DSA-87 with the CNSA 2.0 and RFC 9881 algorithm identifier rules.
 *          The path builder selects a signature-valid path first; if that path fails the profile or
 *          the CRL gate the call fails closed without trying alternate cross-signed paths.
 *
 * @param[in] leaf Parsed end-entity certificate to verify. Borrowed for the call.
 * @param[in] presented_chain Intermediate certificates sent by the peer, leaf excluded, in
 *         any order. May be NULL or empty. At most NOXTLS_X509_MAX_PRESENTED_CERTS entries.
 *         Borrowed for the call.
 * @param[in] policy Verification policy. required_eku must be exactly X509_EKU_SERVER_AUTH
 *         or X509_EKU_CLIENT_AUTH, time_mode must be NOXTLS_X509_TIME_EXPLICIT and crl must
 *         not be NULL. Borrowed for the call.
 * @param[out] flags_out Optional, may be NULL. Cleared first, then ORed with
 *         NOXTLS_X509_VERIFY_FLAG_* bits on failure and on success.
 * @return NOXTLS_RETURN_SUCCESS when the path validates and meets the profile.
 *         NOXTLS_RETURN_NULL when leaf or policy is NULL. NOXTLS_RETURN_INVALID_PARAM when
 *         the policy does not meet the requirements above. NOXTLS_RETURN_NOT_SUPPORTED when
 *         ML-DSA is not compiled in. NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED,
 *         NOXTLS_RETURN_CRL_VERIFY_FAILED and the other path validation codes otherwise.
 */
noxtls_return_t noxtls_x509_verify_cnsa2_tls_peer_cert_with_policy(const x509_certificate_t *leaf,
                                                                  const x509_certificate_chain_t *presented_chain,
                                                                  const noxtls_x509_verify_policy_t *policy,
                                                                  noxtls_x509_verify_flags_t *flags_out);

/**
 * @brief Check a local TLS identity certificate against the CNSA 2.0 leaf profile.
 *
 * @details A configuration-time check for the certificate a device presents. It does not build a
 *          path or consult any trust anchors.
 *
 * @param[in] cert Parsed certificate that the application intends to present.
 * @param[in] required_eku X509_EKU_SERVER_AUTH or X509_EKU_CLIENT_AUTH.
 * @return NOXTLS_RETURN_SUCCESS when compliant. NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED when
 *         the certificate has no CRL distribution point or fails the profile.
 *         NOXTLS_RETURN_INVALID_PARAM for an invalid required_eku.
 *         NOXTLS_RETURN_NOT_SUPPORTED when ML-DSA is not compiled in.
 */
noxtls_return_t noxtls_x509_cnsa2_tls_auth_certificate_is_compliant(const x509_certificate_t *cert,
                                                                    uint32_t required_eku);
/**
 * @brief Check a local TLS identity chain against the CNSA 2.0 profile.
 *
 * @details Checks the leaf as noxtls_x509_cnsa2_tls_auth_certificate_is_compliant() does, then each
 *          CA certificate and the signature links between them. Use it when you configure a server
 *          or client identity, before any handshake.
 *
 * @param[in] leaf Parsed end-entity certificate.
 * @param[in] presented_chain Intermediates that will be sent with the leaf, ordered with
 *         the leaf's issuer first. May be NULL or empty. At most
 *         NOXTLS_X509_MAX_PRESENTED_CERTS entries.
 * @param[in] required_eku X509_EKU_SERVER_AUTH or X509_EKU_CLIENT_AUTH.
 * @return NOXTLS_RETURN_SUCCESS when compliant. NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED when
 *         a certificate fails the profile, a signature link fails or the chain is too long.
 *         NOXTLS_RETURN_INVALID_PARAM when the chain structure is inconsistent.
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

/* Private Key Functions */
/**
 * @brief Initialize a private key object to the empty state.
 *
 * @details Call once before the first parse. Do not call on an object that already holds a key: use
 *          noxtls_x509_private_key_free(), which wipes the secret material.
 *
 * @param[out] key Private key object, caller-allocated. Zeroed by this call.
 * @return NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_NULL when key is NULL.
 */
noxtls_return_t noxtls_x509_private_key_init(x509_private_key_t *key);
/**
 * @brief Wipe and release a private key object.
 *
 * @details Safe on an initialized but unparsed key and safe to call twice. Pointers returned by
 *          noxtls_x509_private_key_get_eddsa_seed() and noxtls_x509_private_key_get_pqc_secret()
 *          become invalid.
 *
 * @param[in,out] key Key to release. Every component buffer is zeroed and freed and the
 *         structure is zeroed. The structure itself belongs to the caller.
 * @return NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_NULL when key is NULL.
 */
noxtls_return_t noxtls_x509_private_key_free(x509_private_key_t *key);
/**
 * @brief Parse an unencrypted DER private key.
 *
 * @details The format is detected from the content. On success key->key_type and key->format
 *          describe what was found. Key material is copied into heap buffers owned by the object.
 *          Call noxtls_x509_private_key_free() in every case, including after a failed parse, to
 *          wipe and release it.
 *
 * @param[in,out] key Initialized private key object that receives the parsed key.
 * @param[in] data Key DER: PKCS#1 RSAPrivateKey, SEC1 ECPrivateKey, or PKCS#8
 *         PrivateKeyInfo (RSA, EC, Ed25519, Ed448 and, when compiled in, ML-DSA, SLH-DSA
 *         and Falcon). Copied; the caller should wipe its buffer after the call.
 * @param[in] len Length of data in bytes. At most X509_MAX_PRIVATE_KEY_SIZE.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL or
 *         len is 0. NOXTLS_RETURN_FAILED when the input is too large, is not a supported
 *         key format, or is an encrypted PKCS#8 key (key->encrypted is then 1).
 *         NOXTLS_RETURN_NOT_ENOUGH_MEMORY when a buffer cannot be allocated.
 */
noxtls_return_t noxtls_x509_private_key_parse_der(x509_private_key_t *key, const uint8_t *data, uint32_t len);
/**
 * @brief Parse a DER private key that may be an encrypted PKCS#8 key.
 *
 * @details Encrypted keys must use PBES2 with PBKDF2 (HMAC-SHA-1) and AES-128-CBC or AES-256-CBC,
 *          and need NOXTLS_FEATURE_AES_CBC. An unencrypted key is parsed as by
 *          noxtls_x509_private_key_parse_der() and the password is ignored. Key material is copied
 *          into heap buffers owned by the object. Call noxtls_x509_private_key_free() in every
 *          case, including after a failed parse, to wipe and release it.
 *
 * @param[in,out] key Initialized private key object that receives the parsed key.
 * @param[in] data Key DER, plain or PKCS#8 EncryptedPrivateKeyInfo. Copied.
 * @param[in] len Length of data in bytes. At most X509_MAX_PRIVATE_KEY_SIZE.
 * @param[in] password Password bytes, or NULL when the key is not encrypted. Not retained.
 * @param[in] password_len Length of password in bytes, without any NUL terminator.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when key or data is NULL or
 *         len is 0. NOXTLS_RETURN_FAILED when the input is too large, the format is not
 *         supported, the password is wrong or missing, or the encryption scheme is not
 *         supported. NOXTLS_RETURN_NOT_ENOUGH_MEMORY when a buffer cannot be allocated.
 */
noxtls_return_t noxtls_x509_private_key_parse_der_with_password(x509_private_key_t *key, const uint8_t *data, uint32_t len,
                                                                  const uint8_t *password, uint32_t password_len);
/**
 * @brief Parse an unencrypted PEM private key.
 *
 * @details The Base64 body is decoded into a temporary heap buffer that is wiped before it is
 *          freed, then parsed as by noxtls_x509_private_key_parse_der(). For ENCRYPTED PRIVATE KEY
 *          use noxtls_x509_private_key_parse_pem_with_password(). Key material is copied into heap
 *          buffers owned by the object. Call noxtls_x509_private_key_free() in every case,
 *          including after a failed parse, to wipe and release it.
 *
 * @param[in,out] key Initialized private key object that receives the parsed key.
 * @param[in] data PEM text with RSA PRIVATE KEY, EC PRIVATE KEY or PRIVATE KEY banners.
 *         Text before the begin banner is ignored. Not retained.
 * @param[in] len Length of data in bytes. At most twice X509_MAX_PRIVATE_KEY_SIZE.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL or
 *         len is 0. NOXTLS_RETURN_FAILED when no supported banner is found, the Base64 body
 *         is invalid, the key is encrypted or the DER is not a supported key.
 *         NOXTLS_RETURN_NOT_ENOUGH_MEMORY when a buffer cannot be allocated.
 */
noxtls_return_t noxtls_x509_private_key_parse_pem(x509_private_key_t *key, const uint8_t *data, uint32_t len);
/**
 * @brief Parse a PEM private key that may be encrypted.
 *
 * @details See noxtls_x509_private_key_parse_der_with_password() for the supported encryption
 *          schemes. Key material is copied into heap buffers owned by the object. Call
 *          noxtls_x509_private_key_free() in every case, including after a failed parse, to wipe
 *          and release it.
 *
 * @param[in,out] key Initialized private key object that receives the parsed key.
 * @param[in] data PEM text with ENCRYPTED PRIVATE KEY, RSA PRIVATE KEY, EC PRIVATE KEY or
 *         PRIVATE KEY banners. Not retained.
 * @param[in] len Length of data in bytes. At most twice X509_MAX_PRIVATE_KEY_SIZE.
 * @param[in] password Password bytes, or NULL when the key is not encrypted. Not retained.
 * @param[in] password_len Length of password in bytes, without any NUL terminator.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when key or data is NULL or
 *         len is 0. NOXTLS_RETURN_FAILED when no supported banner is found, the Base64 body
 *         is invalid, the password is wrong or missing, or the key format or encryption
 *         scheme is not supported. NOXTLS_RETURN_NOT_ENOUGH_MEMORY when a buffer cannot be
 *         allocated.
 */
noxtls_return_t noxtls_x509_private_key_parse_pem_with_password(x509_private_key_t *key, const uint8_t *data, uint32_t len,
                                                                  const uint8_t *password, uint32_t password_len);
/**
 * @brief Read an unencrypted private key file (PEM or DER) and parse it.
 *
 * @details Requires NOXTLS_HAVE_FILE_IO. The file content is held in a temporary heap buffer that
 *          is wiped before it is freed. Encrypted keys are not supported by this function: read the
 *          file yourself and call noxtls_x509_private_key_parse_pem_with_password(). Key material
 *          is copied into heap buffers owned by the object. Call noxtls_x509_private_key_free() in
 *          every case, including after a failed parse, to wipe and release it.
 *
 * @param[in,out] key Initialized private key object that receives the parsed key.
 * @param[in] filename NUL-terminated path of the file.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL.
 *         NOXTLS_RETURN_FAILED when the file cannot be opened or read, is empty or too
 *         large, or when NOXTLS_HAVE_FILE_IO is 0. NOXTLS_RETURN_NOT_ENOUGH_MEMORY when the
 *         file buffer cannot be allocated. NOXTLS_RETURN_BAD_DATA when the content parses
 *         neither as DER nor as PEM.
 */
noxtls_return_t noxtls_x509_private_key_load_file(x509_private_key_t *key, const uint8_t *filename);
/**
 * @brief Convert a parsed RSA private key to an rsa_key_t for the RSA functions.
 *
 * @details The key components are checked for consistency (n equals p times q, CRT exponents and
 *          coefficient) before success is returned. The rsa_key_t holds its own copy: the
 *          x509_private_key_t may be freed afterwards.
 *
 * @param[in] key Parsed private key of type X509_PRIVATE_KEY_RSA.
 * @param[out] rsa_key Pointer to a caller-allocated rsa_key_t (declared void pointer so the
 *         header does not depend on the RSA header). The function initializes it for the
 *         key size and copies n, e, d and the CRT components. Release with
 *         noxtls_rsa_key_free().
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL.
 *         NOXTLS_RETURN_FAILED when the key is not a parsed RSA key, a component is
 *         missing, or the RSA key cannot be initialized. NOXTLS_RETURN_BAD_DATA when the
 *         modulus size is not 1024, 2048, 3072 or 4096 bits or the components are
 *         inconsistent. NOXTLS_RETURN_NOT_SUPPORTED when RSA is not compiled in.
 */
noxtls_return_t noxtls_x509_private_key_to_rsa_key(const x509_private_key_t *key, void *rsa_key);  /* Convert to rsa_key_t */
/**
 * @brief Convert a parsed EC private key to an ecc_key_t for ECDSA and ECDH.
 *
 * @details The curve is taken from the key's curve OID. A key without a curve OID is rejected: the
 *          function never assumes P-256. The ecc_key_t holds its own copy: the x509_private_key_t
 *          may be freed afterwards.
 *
 * @param[in] key Parsed private key of type X509_PRIVATE_KEY_ECC with a named curve.
 * @param[out] ecc_key Caller-allocated ecc_key_t. The function initializes it for the curve
 *         and copies the private scalar and, when available, the public point. Release with
 *         noxtls_ecc_key_free().
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL.
 *         NOXTLS_RETURN_FAILED when the key is not a parsed EC key or has no private
 *         scalar. NOXTLS_RETURN_BAD_DATA when the key carries no curve identifier or the
 *         scalar does not fit the curve. Otherwise the code of the curve lookup or key
 *         initialization.
 */
noxtls_return_t noxtls_x509_private_key_to_ecc_key(const x509_private_key_t *key, ecc_key_t *ecc_key);   /* Convert to ecc_key_t */
/**
 * @brief Legacy name of noxtls_x509_private_key_to_ecc_key() with an untyped output pointer.
 *
 * @details Kept for source compatibility. New code should call
 *          noxtls_x509_private_key_to_ecc_key().
 *
 * @param[in] key Parsed private key of type X509_PRIVATE_KEY_ECC.
 * @param[out] ecc_key Pointer to a caller-allocated ecc_key_t.
 * @return Same codes as noxtls_x509_private_key_to_ecc_key().
 */
noxtls_return_t x509_private_key_to_ecc_key(const x509_private_key_t *key, void *ecc_key);

/**
 * @brief Get the raw seed of a parsed Ed25519 or Ed448 private key.
 *
 * @details The seed is the private key in the RFC 8032 sense and can be passed to
 *          noxtls_ed25519_sign() or noxtls_ed448_sign().
 *
 * @param[in] key Parsed private key.
 * @param[out] out_len Receives the seed length in bytes: 32 for Ed25519, 57 for Ed448, 0
 *         when no seed is returned.
 * @return Pointer to the seed inside the key object, or NULL when key or out_len is NULL,
 *         the key is not an EdDSA key, or the algorithm is not compiled in. The pointer is
 *         valid until noxtls_x509_private_key_free(); do not free it.
 */
const uint8_t *noxtls_x509_private_key_get_eddsa_seed(const x509_private_key_t *key, uint32_t *out_len);

/**
 * @brief Get the raw secret key of a parsed ML-DSA, SLH-DSA or Falcon private key.
 *
 * @param[in] key Parsed private key.
 * @param[out] out_len Receives the secret key length in bytes, 0 when no key is returned.
 * @param[out] out_param Receives the parameter set value. Cast it to noxtls_mldsa_param_t,
 *         noxtls_slhdsa_param_t or noxtls_falcon_param_t according to key->key_type.
 * @return Pointer to the secret key bytes inside the key object (the expanded form defined
 *         by FIPS 204 or FIPS 205), or NULL when a pointer is NULL or the key is not a
 *         post-quantum key. The pointer is valid until noxtls_x509_private_key_free(); do
 *         not free it.
 */
const uint8_t *noxtls_x509_private_key_get_pqc_secret(const x509_private_key_t *key, uint32_t *out_len, uint32_t *out_param);

/**
 * @brief Sign data with a private key supplied as DER or PEM.
 *
 * @details The signature format follows X.509 usage: ECDSA gives a DER SEQUENCE of two INTEGERs,
 *          RSA gives a PKCS#1 v1.5 signature of modulus size, Ed25519 and Ed448 give the raw
 *          PureEdDSA signature, and post-quantum algorithms give their raw signature. This is the
 *          signer used by the certificate and CSR generators. ECDSA signing draws its nonce from
 *          the library DRBG, which must be seeded.
 *
 * @param[in] key Private key bytes, DER or PEM, unencrypted. Parsed for this call only and
 *         wiped afterwards. Not retained.
 * @param[in] key_len Length of key in bytes.
 * @param[in] data Message to sign. The function hashes it itself where the algorithm needs
 *         a hash: pass the message, not a digest.
 * @param[in] data_len Length of data in bytes.
 * @param[in] hash_algo Hash for ECDSA and RSA signatures, for example NOXTLS_HASH_SHA_256.
 *         Ignored for Ed25519, Ed448, ML-DSA, SLH-DSA and Falcon.
 * @param[out] out_der Receives the signature. Caller-allocated, out_max bytes.
 * @param[in] out_max Capacity of out_der in bytes. Needs the full signature size: up to 2
 *         times the curve size plus 9 for ECDSA, the modulus size for RSA, 64 for Ed25519,
 *         114 for Ed448, and the parameter-set signature size for post-quantum keys.
 * @param[out] out_len Receives the signature length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL.
 *         NOXTLS_RETURN_FAILED when out_max is too small or the key cannot be parsed or
 *         used. NOXTLS_RETURN_NOT_SUPPORTED when the key algorithm is not compiled in.
 *         Otherwise the code of the signing primitive.
 */
noxtls_return_t noxtls_x509_private_key_sign_data(const uint8_t *key, uint32_t key_len,
    const uint8_t *data, uint32_t data_len, noxtls_hash_algos_t hash_algo,
    uint8_t *out_der, uint32_t out_max, uint32_t *out_len);

/* Debug Functions */
/**
 * @brief Print the fields of a parsed certificate through the library debug output.
 *
 * @details Output goes through noxtls_debug_printf() and is empty in builds where debug printing is
 *          compiled out. Uses about 256 bytes of stack for name rendering.
 *
 * @param[in] cert Parsed certificate. Not modified.
 * @param[in] verbose 0 for a summary, non-zero to also dump key, extension and signature
 *         bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when cert is NULL.
 *         NOXTLS_RETURN_FAILED when the certificate is not parsed.
 */
noxtls_return_t noxtls_x509_certificate_debug_print(x509_certificate_t *cert, uint8_t verbose);
/**
 * @brief Print the type and sizes of a parsed private key through the library debug output.
 *
 * @param[in] key Parsed private key. Not modified.
 * @param[in] verbose 0 for a summary, non-zero to also dump key component bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when key is NULL.
 *         NOXTLS_RETURN_FAILED when the key is not parsed.
 * @warning With verbose set, secret key material is written to the debug output. Use only
 *         on a development bench.
 */
noxtls_return_t noxtls_x509_private_key_debug_print(x509_private_key_t *key, uint8_t verbose);
/**
 * @brief Print a labelled hex dump through the library debug output.
 *
 * @param[in] label NUL-terminated label printed before the bytes, or NULL.
 * @param[in] data Bytes to print. NULL prints nothing.
 * @param[in] len Length of data in bytes.
 * @param[in] verbose Non-zero prints all bytes, 16 per line. 0 prints at most the first 32
 *         bytes.
 */
void noxtls_x509_debug_print_hex(const uint8_t *label, const uint8_t *data, uint32_t len, uint8_t verbose);
/**
 * @brief Print a labelled OID in dotted-decimal form through the library debug output.
 *
 * @param[in] label NUL-terminated label printed before the OID, or NULL.
 * @param[in] oid_bytes OID content octets (no tag or length). NULL prints nothing.
 * @param[in] oid_bytes_len Length of oid_bytes in bytes.
 */
void noxtls_x509_debug_print_oid(const uint8_t *label, const uint8_t *oid_bytes, uint32_t oid_bytes_len);

/* Helper Functions */
/**
 * @brief Render a DER Name as text, for example CN=device, O=Example.
 *
 * @details Attributes are written in certificate order as short name, equals sign and value,
 *          separated by a comma and a space. Malformed input ends the rendering early without an
 *          error. The text is for display only.
 *
 * @param[in] dn_data RDNSequence contents (the Name without its outer SEQUENCE tag and
 *         length), as returned by noxtls_x509_certificate_get_subject_der().
 * @param[in] dn_len Length of dn_data in bytes.
 * @param[out] output Receives the NUL-terminated text. Caller-allocated. Text that does not
 *         fit is truncated.
 * @param[in] output_size Capacity of output in bytes, including the NUL terminator.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL or a
 *         length is 0; output is then the empty string when it can be written.
 */
noxtls_return_t noxtls_x509_parse_distinguished_name(const uint8_t *dn_data, uint32_t dn_len, uint8_t *output, uint32_t output_size);
/**
 * @brief Format an ASN.1 time value as YYYY-MM-DD HH:MM:SS.
 *
 * @details UTCTime years 00 to 49 map to 2000 to 2049 and 50 to 99 to 1950 to 1999. Input in any
 *          other form is copied as printable text, truncated to fit. The function formats only: it
 *          does not validate the calendar date.
 *
 * @param[in] time_data UTCTime (13 characters, YYMMDDHHMMSSZ) or GeneralizedTime (15
 *         characters, YYYYMMDDHHMMSSZ) contents, not NUL-terminated, as returned by
 *         noxtls_x509_certificate_get_validity_raw().
 * @param[in] time_len Length of time_data in bytes.
 * @param[out] output Receives the NUL-terminated text. Caller-allocated; 20 bytes hold the
 *         formatted time.
 * @param[in] output_size Capacity of output in bytes, including the NUL terminator.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL or a
 *         length is 0. NOXTLS_RETURN_INVALID_PARAM when output_size is below 20 for a
 *         recognized time form. NOXTLS_RETURN_BAD_DATA for a year that cannot be
 *         represented. On error output is the empty string.
 */
noxtls_return_t noxtls_x509_parse_time(const uint8_t *time_data, uint32_t time_len, uint8_t *output, uint32_t output_size);
/**
 * @brief Decode the standard extensions of a certificate from its raw Extensions DER.
 *
 * @details The certificate parsers call this function themselves. Applications do not need to call
 *          it after noxtls_x509_certificate_parse_der() and should treat it as internal.
 *
 * @param[in,out] cert Certificate whose extensions member points to the Extensions
 *         SEQUENCE. The Key Usage, Extended Key Usage, basicConstraints, key identifier and
 *         SAN count members are filled in.
 * @return NOXTLS_RETURN_SUCCESS on success or when there are no extensions.
 *         NOXTLS_RETURN_BAD_DATA when the list is malformed, a standard extension is
 *         duplicated or undecodable, or a critical extension is unknown and not accepted by
 *         the unknown-extension callback.
 */
noxtls_return_t noxtls_x509_parse_extensions(x509_certificate_t *cert);
/**
 * @brief Enable or disable wildcard host name matching for the whole process.
 *
 * @details The start-up default is NOXTLS_X509_HOSTNAME_ALLOW_WILDCARD (1). The setting is a
 *          process-wide variable without locking: set it before any verification runs. It affects
 *          noxtls_x509_certificate_matches_hostname() and the TLS handshakes that use it.
 *
 * @param[in] enabled Non-zero allows a left-most wildcard label, so that a certificate name
 *         of the form *.example.com matches one label such as www.example.com. 0 requires
 *         exact DNS names.
 */
void noxtls_x509_set_hostname_wildcard_matching(int enabled);
/**
 * @brief Get the process-wide wildcard host name matching setting.
 * @return 1 when wildcard matching is enabled, 0 otherwise.
 */
int noxtls_x509_get_hostname_wildcard_matching(void);
/**
 * @brief Require a CRL for every certificate path level when a CRL list is supplied (process-wide).
 *
 * @details Applies to every verification that receives a CRL list, including the TLS 1.2 and TLS
 *          1.3 handshakes. With coverage required, a path level whose issuer has no applicable,
 *          current CRL in the list fails with NOXTLS_RETURN_CRL_VERIFY_FAILED. Without it such a
 *          level is treated as not revoked and reported only through
 *          NOXTLS_X509_VERIFY_FLAG_CRL_LEVEL_UNCOVERED. The start-up default is
 *          NOXTLS_X509_CRL_REQUIRE_COVERAGE (0). No locking: set it at start-up.
 *
 * @param[in] enabled Non-zero requires coverage. 0 selects the soft-fail behavior.
 */
void noxtls_x509_set_crl_require_coverage(int enabled);
/**
 * @brief Get the process-wide CRL coverage requirement.
 * @return 1 when every path level must be covered by a CRL, 0 otherwise.
 */
int noxtls_x509_get_crl_require_coverage(void);
/**
 * @brief Check that a certificate is valid for a host name or IP address.
 *
 * @details DNS names are compared without regard to case against the SAN dNSName entries. The
 *          subject commonName is used only when the certificate has no dNSName entry at all. An
 *          IPv4 or IPv6 literal (optionally in brackets) is compared in binary form with the SAN
 *          iPAddress entries only; it never matches a DNS name, a wildcard or the commonName. A
 *          dNSName that contains a NUL byte never matches. A single left-most wildcard label is
 *          honored when wildcard matching is enabled. This call does not establish trust: combine
 *          it with a path validation. On mismatch the expected host name is recorded for
 *          noxtls_cert_verify_failure_get().
 *
 * @param[in] cert Parsed certificate.
 * @param[in] hostname Expected DNS name or IP address literal as ASCII text. A NUL
 *         terminator is needed only when hostname_len is 0. Not retained.
 * @param[in] hostname_len Length of hostname in bytes, or 0 to use the NUL-terminated
 *         length (at most 255).
 * @return NOXTLS_RETURN_SUCCESS when a name matches.
 *         NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH when none matches or the host name is
 *         empty. NOXTLS_RETURN_NULL when a pointer is NULL.
 */
noxtls_return_t noxtls_x509_certificate_matches_hostname(const x509_certificate_t *cert, const uint8_t *hostname, uint32_t hostname_len);

/**
 * @brief Select the hash for the tls-server-end-point channel binding of a certificate (RFC 5929).
 *
 * @details The hash is the one in the certificate signature algorithm, except that MD5 and SHA-1
 *          are replaced by SHA-256, as RFC 5929 requires. Signature algorithms without a hash in
 *          their identifier also give SHA-256.
 *
 * @param[in] cert Parsed certificate.
 * @param[out] hash_algo Receives the hash algorithm to apply to the certificate DER.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL.
 */
noxtls_return_t noxtls_x509_get_channel_binding_hash_algo(const x509_certificate_t *cert, noxtls_hash_algos_t *hash_algo);
/**
 * @brief Select the tls-server-end-point channel binding hash straight from certificate DER.
 *
 * @details Same result as noxtls_x509_get_channel_binding_hash_algo() without a certificate object
 *          or heap.
 *
 * @param[in] der Certificate DER. Not retained.
 * @param[in] der_len Length of der in bytes.
 * @param[out] hash_algo Receives the hash algorithm to apply to the certificate DER.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL.
 *         NOXTLS_RETURN_CERT_PARSE_FAILED when the DER structure cannot be walked.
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
 * @brief Install a process-wide callback for certificate extensions the parser does not know.
 *
 * @details The callback runs during certificate parsing. For a critical unknown extension,
 *          returning NOXTLS_RETURN_SUCCESS accepts it and any other value makes the parse fail;
 *          with no callback installed every unknown critical extension fails the parse. For a
 *          non-critical extension the return value is ignored. The registration is a global
 *          variable without locking: install it before parsing starts on any thread. To read a
 *          private extension without a global callback use
 *          noxtls_x509_certificate_find_extension().
 *
 * @param[in] cb Callback, or NULL to remove it. It receives the extension OID content
 *         octets, the extnValue contents, the critical flag and ext_user_ctx. The pointers
 *         are valid only during the callback.
 * @param[in] ext_user_ctx Opaque pointer passed to every callback invocation. Not
 *         dereferenced by the library; it must stay valid while the callback is installed.
 */
void noxtls_x509_set_unknown_extension_callback(noxtls_x509_unknown_ext_cb_t cb, void *ext_user_ctx);

#if NOXTLS_HAVE_CERT_WRITE
/* Certificate writing and generation (optional; enabled when NOXTLS_HAVE_CERT_WRITE is nonzero).
 * The generators encode straight into the caller's buffer (no heap workspace); out_max must cover
 * the result plus 32 bytes of encoding slack. */
/**
 * @brief Copy the DER encoding of a parsed certificate to a buffer.
 *
 * @details The bytes are the ones that were parsed, so the output is identical to the input of the
 *          parser.
 *
 * @param[in] cert Parsed certificate.
 * @param[out] out Receives the certificate DER. Caller-allocated.
 * @param[in] out_max Capacity of out in bytes. Must be at least cert->raw_data_len.
 * @param[out] out_len Receives the DER length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL.
 *         NOXTLS_RETURN_FAILED when the certificate holds no DER or out_max is too small.
 */
noxtls_return_t noxtls_x509_certificate_write_der(const x509_certificate_t *cert, uint8_t *out, uint32_t out_max, uint32_t *out_len);
/**
 * @brief Encode a parsed certificate as PEM text.
 *
 * @param[in] cert Parsed certificate.
 * @param[out] out Receives the PEM text followed by a NUL terminator. Caller-allocated.
 * @param[in] out_max Capacity of out in bytes, including the NUL terminator. Use
 *         noxtls_certificate_pem_buffer_size(cert->raw_data_len).
 * @param[out] out_len Receives the PEM text length in bytes, not counting the NUL
 *         terminator.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL.
 *         NOXTLS_RETURN_FAILED when the certificate holds no DER or the PEM text plus NUL
 *         does not fit in out_max.
 */
noxtls_return_t noxtls_x509_certificate_write_pem(const x509_certificate_t *cert, uint8_t *out, uint32_t out_max, uint32_t *out_len);
/**
 * @brief Build a DER Name that contains a single commonName attribute.
 *
 * @details The result can be passed as issuer_der or subject_der to the certificate and CSR
 *          generators.
 *
 * @param[in] cn NUL-terminated common name. Encoded as a PrintableString without checking
 *         the character set.
 * @param[out] out Receives the complete DER Name (SEQUENCE included). Caller-allocated.
 * @param[in] out_max Capacity of out in bytes. The common name length plus 48 bytes is
 *         enough.
 * @param[out] out_len Receives the Name length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL or
 *         out_max is 0. NOXTLS_RETURN_FAILED when out_max is too small.
 */
noxtls_return_t noxtls_x509_dn_from_cn(const uint8_t *cn, uint8_t *out, uint32_t out_max, uint32_t *out_len);
/**
 * @brief Generate and sign an X.509 v3 certificate without extensions.
 *
 * @details Produces an X.509 v3 certificate with no heap workspace. The function signs with
 *          sign_key and does not check that it corresponds to subject_pk or that issuer and subject
 *          are equal: pass the same name twice and the subject's own key for a self-signed
 *          certificate, or a CA name and CA key to issue a certificate for another subject.
 *          Available when NOXTLS_HAVE_CERT_WRITE is 1. The SubjectPublicKeyInfo AlgorithmIdentifier
 *          is written without explicit parameters (PKCS#1 RSA identifiers get the required NULL).
 *          For an EC key use noxtls_x509_certificate_generate_self_signed_ex(), which takes the
 *          namedCurve parameter.
 *
 * @param[in] serial Serial number, unsigned big-endian. Must be positive and at most 20
 *         bytes once DER-encoded.
 * @param[in] serial_len Length of serial in bytes.
 * @param[in] issuer_der Issuer Name as a complete DER Name (SEQUENCE included), for example
 *         from noxtls_x509_dn_from_cn().
 * @param[in] issuer_len Length of issuer_der in bytes.
 * @param[in] subject_der Subject Name as a complete DER Name.
 * @param[in] subject_len Length of subject_der in bytes.
 * @param[in] not_before_utc notBefore as NUL-terminated UTCTime text, YYMMDDHHMMSSZ.
 * @param[in] not_after_utc notAfter as NUL-terminated UTCTime text, YYMMDDHHMMSSZ. UTCTime
 *         covers years 1950 to 2049.
 * @param[in] subject_pk_oid Subject public key algorithm OID content octets (no tag or
 *         length).
 * @param[in] subject_pk_oid_len Length of subject_pk_oid in bytes.
 * @param[in] subject_pk Raw subject public key that becomes the subjectPublicKey BIT STRING
 *         contents: uncompressed point for EC, RSAPublicKey DER for RSA, raw key for
 *         Ed25519, Ed448 and post-quantum keys.
 * @param[in] subject_pk_len Length of subject_pk in bytes.
 * @param[in] sig_oid Signature algorithm OID content octets, for example ecdsa-with-SHA256.
 *         Must agree with the type of sign_key and with hash_algo.
 * @param[in] sig_oid_len Length of sig_oid in bytes.
 * @param[in] sign_key Signing private key, DER or PEM, unencrypted. Parsed for this call
 *         only. Not retained.
 * @param[in] sign_key_len Length of sign_key in bytes.
 * @param[in] hash_algo Hash for ECDSA and RSA signatures. Ignored for Ed25519, Ed448 and
 *         post-quantum keys.
 * @param[out] out_der Receives the certificate DER. Caller-allocated. The certificate is
 *         built and signed in place in this buffer.
 * @param[in] out_max Capacity of out_der in bytes. Must cover the finished certificate plus
 *         32 bytes of encoding slack.
 * @param[out] out_len Receives the certificate length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a required pointer is
 *         NULL or a required length is 0. NOXTLS_RETURN_INVALID_PARAM when the serial
 *         number is zero or longer than 20 bytes. NOXTLS_RETURN_FAILED when out_max is too
 *         small or signing fails.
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
 * @brief Generate and sign an X.509 v3 certificate with explicit public key algorithm parameters.
 *
 * @details Produces an X.509 v3 certificate with no heap workspace. The function signs with
 *          sign_key and does not check that it corresponds to subject_pk or that issuer and subject
 *          are equal: pass the same name twice and the subject's own key for a self-signed
 *          certificate, or a CA name and CA key to issue a certificate for another subject.
 *          Available when NOXTLS_HAVE_CERT_WRITE is 1. No extensions are written.
 *
 * @param[in] serial Serial number, unsigned big-endian. Must be positive and at most 20
 *         bytes once DER-encoded.
 * @param[in] serial_len Length of serial in bytes.
 * @param[in] issuer_der Issuer Name as a complete DER Name (SEQUENCE included), for example
 *         from noxtls_x509_dn_from_cn().
 * @param[in] issuer_len Length of issuer_der in bytes.
 * @param[in] subject_der Subject Name as a complete DER Name.
 * @param[in] subject_len Length of subject_der in bytes.
 * @param[in] not_before_utc notBefore as NUL-terminated UTCTime text, YYMMDDHHMMSSZ.
 * @param[in] not_after_utc notAfter as NUL-terminated UTCTime text, YYMMDDHHMMSSZ. UTCTime
 *         covers years 1950 to 2049.
 * @param[in] subject_pk_oid Subject public key algorithm OID content octets (no tag or
 *         length).
 * @param[in] subject_pk_oid_len Length of subject_pk_oid in bytes.
 * @param[in] subject_pk_params DER-encoded AlgorithmIdentifier parameters for the subject
 *         key, or NULL. For EC keys pass the namedCurve OID TLV, for example 06 08 2A 86 48
 *         CE 3D 03 01 07 for prime256v1. Pass NULL for Ed25519, Ed448, ML-DSA, SLH-DSA and
 *         RSA.
 * @param[in] subject_pk_params_len Length of subject_pk_params in bytes, 0 with NULL.
 * @param[in] subject_pk Raw subject public key that becomes the subjectPublicKey BIT STRING
 *         contents: uncompressed point for EC, RSAPublicKey DER for RSA, raw key for
 *         Ed25519, Ed448 and post-quantum keys.
 * @param[in] subject_pk_len Length of subject_pk in bytes.
 * @param[in] sig_oid Signature algorithm OID content octets, for example ecdsa-with-SHA256.
 *         Must agree with the type of sign_key and with hash_algo.
 * @param[in] sig_oid_len Length of sig_oid in bytes.
 * @param[in] sign_key Signing private key, DER or PEM, unencrypted. Parsed for this call
 *         only. Not retained.
 * @param[in] sign_key_len Length of sign_key in bytes.
 * @param[in] hash_algo Hash for ECDSA and RSA signatures. Ignored for Ed25519, Ed448 and
 *         post-quantum keys.
 * @param[out] out_der Receives the certificate DER. Caller-allocated. The certificate is
 *         built and signed in place in this buffer.
 * @param[in] out_max Capacity of out_der in bytes. Must cover the finished certificate plus
 *         32 bytes of encoding slack.
 * @param[out] out_len Receives the certificate length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a required pointer is
 *         NULL or a required length is 0. NOXTLS_RETURN_INVALID_PARAM when the serial
 *         number is zero or longer than 20 bytes. NOXTLS_RETURN_FAILED when out_max is too
 *         small or signing fails.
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
 * @brief Generate and sign an X.509 v3 certificate with SAN and Key Usage extensions.
 *
 * @details Produces an X.509 v3 certificate with no heap workspace. The function signs with
 *          sign_key and does not check that it corresponds to subject_pk or that issuer and subject
 *          are equal: pass the same name twice and the subject's own key for a self-signed
 *          certificate, or a CA name and CA key to issue a certificate for another subject.
 *          Available when NOXTLS_HAVE_CERT_WRITE is 1. For an EC subject key the namedCurve
 *          parameter is taken from sign_key, so sign_key must then be an EC key on the same curve
 *          as the subject key. No basicConstraints or Extended Key Usage is written; use the _ex
 *          variant for those.
 *
 * @param[in] serial Serial number, unsigned big-endian. Must be positive and at most 20
 *         bytes once DER-encoded.
 * @param[in] serial_len Length of serial in bytes.
 * @param[in] issuer_der Issuer Name as a complete DER Name (SEQUENCE included), for example
 *         from noxtls_x509_dn_from_cn().
 * @param[in] issuer_len Length of issuer_der in bytes.
 * @param[in] subject_der Subject Name as a complete DER Name.
 * @param[in] subject_len Length of subject_der in bytes.
 * @param[in] not_before_utc notBefore as NUL-terminated UTCTime text, YYMMDDHHMMSSZ.
 * @param[in] not_after_utc notAfter as NUL-terminated UTCTime text, YYMMDDHHMMSSZ. UTCTime
 *         covers years 1950 to 2049.
 * @param[in] subject_pk_oid Subject public key algorithm OID content octets (no tag or
 *         length).
 * @param[in] subject_pk_oid_len Length of subject_pk_oid in bytes.
 * @param[in] subject_pk Raw subject public key that becomes the subjectPublicKey BIT STRING
 *         contents: uncompressed point for EC, RSAPublicKey DER for RSA, raw key for
 *         Ed25519, Ed448 and post-quantum keys.
 * @param[in] subject_pk_len Length of subject_pk in bytes.
 * @param[in] sig_oid Signature algorithm OID content octets, for example ecdsa-with-SHA256.
 *         Must agree with the type of sign_key and with hash_algo.
 * @param[in] sig_oid_len Length of sig_oid in bytes.
 * @param[in] sign_key Signing private key, DER or PEM, unencrypted. Parsed for this call
 *         only. Not retained.
 * @param[in] sign_key_len Length of sign_key in bytes.
 * @param[in] hash_algo Hash for ECDSA and RSA signatures. Ignored for Ed25519, Ed448 and
 *         post-quantum keys.
 * @param[in] san_dns Array of san_dns_count NUL-terminated DNS names for the subjectAltName
 *         extension. May be NULL when san_dns_count is 0.
 * @param[in] san_dns_count Number of DNS names, at most X509_SAN_DNS_MAX (8). 0 omits the
 *         extension.
 * @param[in] key_usage_bits X509_KEY_USAGE_* mask for the Key Usage extension. 0 omits the
 *         extension.
 * @param[out] out_der Receives the certificate DER. Caller-allocated. The certificate is
 *         built and signed in place in this buffer.
 * @param[in] out_max Capacity of out_der in bytes. Must cover the finished certificate plus
 *         32 bytes of encoding slack.
 * @param[out] out_len Receives the certificate length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a required pointer is
 *         NULL or a required length is 0. NOXTLS_RETURN_INVALID_PARAM when the serial
 *         number is zero or longer than 20 bytes. NOXTLS_RETURN_FAILED when out_max is too
 *         small or signing fails. NOXTLS_RETURN_INVALID_PARAM also when san_dns_count
 *         exceeds X509_SAN_DNS_MAX or san_dns is NULL with a non-zero count, or the curve
 *         of an EC subject key cannot be determined from sign_key.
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
 * @brief Generate and sign an X.509 v3 certificate with SAN, Key Usage, basicConstraints, Extended
 *        Key Usage and custom extensions.
 *
 * @details Produces an X.509 v3 certificate with no heap workspace. The function signs with
 *          sign_key and does not check that it corresponds to subject_pk or that issuer and subject
 *          are equal: pass the same name twice and the subject's own key for a self-signed
 *          certificate, or a CA name and CA key to issue a certificate for another subject.
 *          Available when NOXTLS_HAVE_CERT_WRITE is 1. For an EC subject key the namedCurve
 *          parameter is taken from sign_key, so sign_key must then be an EC key on the same curve
 *          as the subject key.
 *
 * @param[in] serial Serial number, unsigned big-endian. Must be positive and at most 20
 *         bytes once DER-encoded.
 * @param[in] serial_len Length of serial in bytes.
 * @param[in] issuer_der Issuer Name as a complete DER Name (SEQUENCE included), for example
 *         from noxtls_x509_dn_from_cn().
 * @param[in] issuer_len Length of issuer_der in bytes.
 * @param[in] subject_der Subject Name as a complete DER Name.
 * @param[in] subject_len Length of subject_der in bytes.
 * @param[in] not_before_utc notBefore as NUL-terminated UTCTime text, YYMMDDHHMMSSZ.
 * @param[in] not_after_utc notAfter as NUL-terminated UTCTime text, YYMMDDHHMMSSZ. UTCTime
 *         covers years 1950 to 2049.
 * @param[in] subject_pk_oid Subject public key algorithm OID content octets (no tag or
 *         length).
 * @param[in] subject_pk_oid_len Length of subject_pk_oid in bytes.
 * @param[in] subject_pk Raw subject public key that becomes the subjectPublicKey BIT STRING
 *         contents: uncompressed point for EC, RSAPublicKey DER for RSA, raw key for
 *         Ed25519, Ed448 and post-quantum keys.
 * @param[in] subject_pk_len Length of subject_pk in bytes.
 * @param[in] sig_oid Signature algorithm OID content octets, for example ecdsa-with-SHA256.
 *         Must agree with the type of sign_key and with hash_algo.
 * @param[in] sig_oid_len Length of sig_oid in bytes.
 * @param[in] sign_key Signing private key, DER or PEM, unencrypted. Parsed for this call
 *         only. Not retained.
 * @param[in] sign_key_len Length of sign_key in bytes.
 * @param[in] hash_algo Hash for ECDSA and RSA signatures. Ignored for Ed25519, Ed448 and
 *         post-quantum keys.
 * @param[in] san_dns Array of san_dns_count NUL-terminated DNS names for the subjectAltName
 *         extension. May be NULL when san_dns_count is 0.
 * @param[in] san_dns_count Number of DNS names, at most X509_SAN_DNS_MAX (8). 0 omits the
 *         extension.
 * @param[in] key_usage_bits X509_KEY_USAGE_* mask for the Key Usage extension. 0 omits the
 *         extension.
 * @param[in] basic_constraints_ca 1 writes basicConstraints with cA TRUE, 0 writes cA
 *         FALSE, a negative value omits the extension.
 * @param[in] basic_constraints_path_len pathLenConstraint value, or X509_BC_PATH_LEN_ABSENT
 *         to omit it. Used only with cA TRUE.
 * @param[in] ext_key_usage_bits X509_EKU_* mask for the Extended Key Usage extension. 0
 *         omits the extension.
 * @param[in] custom_exts Array of custom_ext_count extensions, each with OID content
 *         octets, the DER value that goes inside the extnValue OCTET STRING, and a critical
 *         flag. May be NULL when custom_ext_count is 0. Borrowed for the call.
 * @param[in] custom_ext_count Number of custom extensions.
 * @param[out] out_der Receives the certificate DER. Caller-allocated. The certificate is
 *         built and signed in place in this buffer.
 * @param[in] out_max Capacity of out_der in bytes. Must cover the finished certificate plus
 *         32 bytes of encoding slack.
 * @param[out] out_len Receives the certificate length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a required pointer is
 *         NULL or a required length is 0. NOXTLS_RETURN_INVALID_PARAM when the serial
 *         number is zero or longer than 20 bytes. NOXTLS_RETURN_FAILED when out_max is too
 *         small or signing fails. NOXTLS_RETURN_INVALID_PARAM also when san_dns_count
 *         exceeds X509_SAN_DNS_MAX or san_dns is NULL with a non-zero count, custom_exts is
 *         NULL with a non-zero count, or the curve of an EC subject key cannot be
 *         determined from sign_key.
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
 * @brief Create a PKCS#10 certificate signing request in DER form.
 *
 * @details The request has version 0 and an empty attribute set (no extension request). It is
 *          signed with the subject key as proof of possession. Available when
 *          NOXTLS_HAVE_CERT_WRITE is 1.
 *
 * @param[in] subject_der Subject Name as a complete DER Name, for example from
 *         noxtls_x509_dn_from_cn().
 * @param[in] subject_len Length of subject_der in bytes.
 * @param[in] subject_pk_oid Subject public key algorithm OID content octets.
 * @param[in] subject_pk_oid_len Length of subject_pk_oid in bytes.
 * @param[in] subject_pk Raw subject public key (uncompressed point for EC).
 * @param[in] subject_pk_len Length of subject_pk in bytes.
 * @param[in] sig_oid Signature algorithm OID content octets, for example ecdsa-with-SHA256.
 * @param[in] sig_oid_len Length of sig_oid in bytes.
 * @param[in] sign_key The subject's private key, DER or PEM, unencrypted. For an EC subject
 *         key it must be an EC key with a named curve, which supplies the curve parameter.
 *         Not retained.
 * @param[in] sign_key_len Length of sign_key in bytes.
 * @param[in] hash_algo Hash for ECDSA and RSA signatures. Ignored for EdDSA and
 *         post-quantum keys.
 * @param[out] out_der Receives the request DER. Caller-allocated. Built and signed in
 *         place.
 * @param[in] out_max Capacity of out_der in bytes. Must cover the finished request plus 32
 *         bytes of encoding slack.
 * @param[out] out_len Receives the request length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL or a
 *         length is 0. NOXTLS_RETURN_FAILED when the EC curve cannot be read from sign_key,
 *         out_max is too small or signing fails.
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
 * @brief Create a PKCS#10 certificate signing request as PEM text.
 *
 * @details The DER request is built in out_pem, moved to the end of the buffer and encoded forward
 *          in place, so no second buffer is needed.
 *
 * @param[in] subject_der Subject Name as a complete DER Name, for example from
 *         noxtls_x509_dn_from_cn().
 * @param[in] subject_len Length of subject_der in bytes.
 * @param[in] subject_pk_oid Subject public key algorithm OID content octets.
 * @param[in] subject_pk_oid_len Length of subject_pk_oid in bytes.
 * @param[in] subject_pk Raw subject public key (uncompressed point for EC).
 * @param[in] subject_pk_len Length of subject_pk in bytes.
 * @param[in] sig_oid Signature algorithm OID content octets, for example ecdsa-with-SHA256.
 * @param[in] sig_oid_len Length of sig_oid in bytes.
 * @param[in] sign_key The subject's private key, DER or PEM, unencrypted. For an EC subject
 *         key it must be an EC key with a named curve, which supplies the curve parameter.
 *         Not retained.
 * @param[in] sign_key_len Length of sign_key in bytes.
 * @param[in] hash_algo Hash for ECDSA and RSA signatures. Ignored for EdDSA and
 *         post-quantum keys.
 * @param[out] out_pem Receives the PEM text (CERTIFICATE REQUEST banners) followed by a NUL
 *         terminator. Caller-allocated. Also used as the DER workspace.
 * @param[in] out_max Capacity of out_pem in bytes. Must cover the PEM text plus NUL and at
 *         least the DER request plus 32 bytes.
 * @param[out] out_len Receives the PEM text length in bytes, not counting the NUL
 *         terminator.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when out_pem or out_len is
 *         NULL. NOXTLS_RETURN_FAILED when the DER request cannot be created or the PEM text
 *         does not fit.
 */
noxtls_return_t noxtls_x509_csr_create_pem(
    const uint8_t *subject_der, uint32_t subject_len,
    const uint8_t *subject_pk_oid, uint32_t subject_pk_oid_len,
    const uint8_t *subject_pk, uint32_t subject_pk_len,
    const uint8_t *sig_oid, uint32_t sig_oid_len,
    const uint8_t *sign_key, uint32_t sign_key_len,
    noxtls_hash_algos_t hash_algo,
    uint8_t *out_pem, uint32_t out_max, uint32_t *out_len);
#endif /* NOXTLS_HAVE_CERT_WRITE */

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_X509_H_ */


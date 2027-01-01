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
* File:    noxtls_tls13_sigverify.c
* Summary: TLS 1.3 CertificateVerify shared RSA-PSS verification helpers
*
*****************************************************************************/
/**
 * @file noxtls_tls13_sigverify.c
 * @brief TLS 1.3 CertificateVerify helpers shared by client and server.
 */
#include "noxtls_tls13_sigverify.h"

#if NOXTLS_FEATURE_TLS13
#include "common/noxtls_ct.h"
#if NOXTLS_FEATURE_RSA
#include "pkc/rsa/noxtls_rsa.h"
#endif

/* rsa_pss_rsae_sha256 / 384 / 512 and rsa_pss_pss_sha256 / 384 / 512 (RFC 8446 4.2.3). */
#define SIGVERIFY_RSAE_SHA256 0x0804U
#define SIGVERIFY_RSAE_SHA384 0x0805U
#define SIGVERIFY_RSAE_SHA512 0x0806U
#define SIGVERIFY_PSS_SHA256  0x0809U
#define SIGVERIFY_PSS_SHA384  0x080AU
#define SIGVERIFY_PSS_SHA512  0x080BU

static const uint8_t s_oid_rsassa_pss[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x0AU };

/**
 * @brief 1 when @p scheme is one of the rsa_pss_rsae_* or rsa_pss_pss_* schemes.
 *
 * @param[in] scheme TLS signature scheme identifier.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int tls13_sig_scheme_is_rsa_pss(uint16_t scheme)
{
    return (((scheme >= SIGVERIFY_RSAE_SHA256) && (scheme <= SIGVERIFY_RSAE_SHA512)) ||
            ((scheme >= SIGVERIFY_PSS_SHA256) && (scheme <= SIGVERIFY_PSS_SHA512))) ? 1 : 0;
}

/**
 * @brief Handle sigverify OID is RSA-PSS.
 * @internal
 *
 * @param[in] oid OID.
 * @param[in] oid_len OID length.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int sigverify_oid_is_pss(const uint8_t *oid, uint32_t oid_len)
{
    int matched = ((oid != NULL) &&
                   (oid_len == (uint32_t)sizeof(s_oid_rsassa_pss))) ? 1 : 0;
    if(matched != 0) {
        matched = (noxtls_ct_equal(oid, s_oid_rsassa_pss, sizeof(s_oid_rsassa_pss)) != 0) ? 1 : 0;
    }
    return matched;
}

/**
 * @brief 1 when the certificate key is id-RSASSA-PSS.
 *
 * @param[in] cert X.509 certificate structure.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int tls13_cert_key_is_rsassa_pss(const x509_certificate_t *cert)
{
    return (cert == NULL) ? 0 :
           sigverify_oid_is_pss(cert->public_key_algorithm_oid, (uint32_t)cert->public_key_algorithm_oid_len);
}

/**
 * @brief 1 when the DER certificate (or its parsed form) holds an id-RSASSA-PSS key.
 *
 * @param[in] der Input data buffer.
 * @param[in] der_len Length in bytes.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int tls13_der_key_is_rsassa_pss(const uint8_t *der, uint32_t der_len)
{
    const uint8_t *oid = NULL;
    uint32_t oid_len = 0U;

    if(der == NULL) {
        return 0;
    }
    if(noxtls_x509_der_get_spki_algorithm(der, der_len, &oid, &oid_len) != NOXTLS_RETURN_SUCCESS) {
        return 0;
    }
    return sigverify_oid_is_pss(oid, oid_len);
}

/**
 * @brief Verify an RSA-PSS CertificateVerify signature with the certificate's key.
 *
 * RFC 8446 Section 4.2.3: rsa_pss_rsae_* schemes are only for rsaEncryption keys and
 * rsa_pss_pss_* schemes only for id-RSASSA-PSS keys.
 *
 * @param[in] cert X.509 certificate structure.
 * @param[in] scheme TLS signature scheme identifier.
 * @param[in] data Input data buffer.
 * @param[in] data_len Length of the input data in bytes.
 * @param[in] signature Signature.
 * @param[in] signature_len Signature length.
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER when the scheme does not match the key type; NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED for a bad signature; NOXTLS_RETURN_FAILED when the certificate holds no usable RSA key.
 */
noxtls_return_t tls13_verify_rsa_pss_signature(const x509_certificate_t *cert, uint16_t scheme,
                                               const uint8_t *data, uint32_t data_len,
                                               const uint8_t *signature, uint32_t signature_len)
{
#if NOXTLS_FEATURE_RSA
    const uint8_t *mod;
    const uint8_t *exp;
    uint32_t mod_len;
    uint32_t exp_len;
    rsa_key_t key;
    noxtls_hash_algos_t hash = NOXTLS_HASH_SHA_256;
    const int pss_key = tls13_cert_key_is_rsassa_pss(cert);
    const int pss_scheme = ((scheme >= SIGVERIFY_PSS_SHA256) && (scheme <= SIGVERIFY_PSS_SHA512)) ? 1 : 0;
    noxtls_return_t rc;

    if((cert == NULL) || (data == NULL) || (signature == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((tls13_sig_scheme_is_rsa_pss(scheme) == 0) || (pss_key != pss_scheme)) {
        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }
    if((cert->rsa_modulus == NULL) || (cert->rsa_exponent == NULL)) {
        return NOXTLS_RETURN_FAILED;
    }
    /* DER INTEGER may include a leading 0x00 when the high bit is set. */
    mod = cert->rsa_modulus;
    mod_len = cert->rsa_modulus_len;
    exp = cert->rsa_exponent;
    exp_len = cert->rsa_exponent_len;
    if((mod_len > 0U) && (mod[0] == 0x00U)) {
        mod = &mod[1];
        mod_len -= 1U;
    }
    if((exp_len > 0U) && (exp[0] == 0x00U)) {
        exp = &exp[1];
        exp_len -= 1U;
    }
    /* 1024, 2048, 3072, 4096 bits and, when configured, 6144 and 8192. */
    if(((mod_len != 128U) && (mod_len != 256U) && (mod_len != 384U) && (mod_len != 512U) &&
        (mod_len != 768U) && (mod_len != 1024U)) || ((mod_len * 8U) > (uint32_t)RSA_MAX_KEY_SIZE)) {
        return NOXTLS_RETURN_FAILED;
    }
    if((scheme == SIGVERIFY_RSAE_SHA384) || (scheme == SIGVERIFY_PSS_SHA384)) {
        hash = NOXTLS_HASH_SHA_384;
    } else if((scheme == SIGVERIFY_RSAE_SHA512) || (scheme == SIGVERIFY_PSS_SHA512)) {
        hash = NOXTLS_HASH_SHA_512;
    } else {
        /* MISRA 15.7: SHA-256 */
    }
    /* Public key only: n and e at their significant length (no d/CRT buffers). */
    rc = noxtls_rsa_key_init_public(&key, (rsa_key_size_t)(mod_len * 8U), mod, mod_len, exp, exp_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = noxtls_rsa_verify_pss(&key, data, data_len, signature, signature_len, hash);
    (void)noxtls_rsa_key_free(&key);
    return (rc == NOXTLS_RETURN_SUCCESS) ? rc : NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
#else
    (void)cert;
    (void)scheme;
    (void)data;
    (void)data_len;
    (void)signature;
    (void)signature_len;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}
#else
/* ISO C requires a translation unit to hold at least one declaration. */
typedef int noxtls_tls13_sigverify_unused_t;
#endif /* NOXTLS_FEATURE_TLS13 */

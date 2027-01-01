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
* File:    noxtls_x509_verify_data.c
* Summary: Signature verification over arbitrary data with X.509 public keys
*
*****************************************************************************/

#include <stddef.h>
#include <stdint.h>

#include "noxtls_config.h"
#include "noxtls_common.h"
#include "common/noxtls_memory.h"
#include "noxtls_x509_verify_data.h"
#include "noxtls_der_read.h"

#define X509VD_OID(oid) (oid), (uint32_t)sizeof(oid)

/**
 * @brief Fill a verification-only key view from a DER SubjectPublicKeyInfo.
 *
 * Supports RSA, EC, Ed25519, Ed448, ML-DSA and SLH-DSA (as enabled). The view borrows
 * @p spki, owns no memory and must not be passed to noxtls_x509_certificate_free().
 *
 * @param[in] spki DER SubjectPublicKeyInfo SEQUENCE.
 * @param[in] spki_len Length of @p spki.
 * @param[out] view Zeroed and filled with the public key fields.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_BAD_DATA or NOXTLS_RETURN_NOT_SUPPORTED.
 */
noxtls_return_t noxtls_x509_public_key_view(const uint8_t *spki, uint32_t spki_len, x509_certificate_t *view)
{
    static const uint8_t oid_rsa[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x01U };
    static const uint8_t oid_rsa_pss[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x0AU };
    static const uint8_t oid_ec[] = { 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x02U, 0x01U };
    static const uint8_t oid_ed25519[] = { 0x2BU, 0x65U, 0x70U };
    static const uint8_t oid_ed448[] = { 0x2BU, 0x65U, 0x71U };
    static const uint8_t oid_nist_sig[] = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x03U };
    const uint8_t *p = spki;
    const uint8_t *end = NULL;
    const uint8_t *body = NULL;
    const uint8_t *alg = NULL;
    const uint8_t *oid = NULL;
    const uint8_t *bits = NULL;
    const uint8_t *q = NULL;
    uint32_t body_len = 0U;
    uint32_t alg_len = 0U;
    uint32_t oid_len = 0U;
    uint32_t bits_len = 0U;

    if((spki == NULL) || (view == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    (void)noxtls_secure_zero(view, sizeof(*view));
    end = &spki[spki_len];
    if((noxtls_der_expect(&p, end, 0x30U, &body, &body_len) == 0) || (p != end)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    p = body;
    end = &body[body_len];
    if(noxtls_der_expect(&p, end, 0x30U, &alg, &alg_len) == 0) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(noxtls_der_expect(&p, end, 0x03U, &bits, &bits_len) == 0) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(p != end) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(bits_len < 2U) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(bits[0] != 0x00U) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    q = alg;
    if((noxtls_der_expect(&q, &alg[alg_len], 0x06U, &oid, &oid_len) == 0) || (oid_len == 0U) || (oid_len > 255U)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    view->public_key_algorithm_oid = oid;
    view->public_key_algorithm_oid_len = (uint8_t)oid_len;
    view->public_key = &bits[1];
    view->public_key_len = bits_len - 1U;

    int is_rsa = (noxtls_der_equal(oid, oid_len, X509VD_OID(oid_rsa)) != 0) ? 1 : 0;
    if(is_rsa == 0) {
        is_rsa = (noxtls_der_equal(oid, oid_len, X509VD_OID(oid_rsa_pss)) != 0) ? 1 : 0;
    }
    int is_nist_sig = (oid_len == ((uint32_t)sizeof(oid_nist_sig) + 1U)) ? 1 : 0;
    if(is_nist_sig != 0) {
        is_nist_sig = noxtls_der_equal(oid, (uint32_t)sizeof(oid_nist_sig), X509VD_OID(oid_nist_sig));
    }
    if(is_rsa != 0) {
        /* An id-RSASSA-PSS key keeps its OID, so PKCS#1 v1.5 verification still refuses it and
         * PSS verification applies its parameters. */
        const uint8_t *r = &bits[1];
        view->public_key_algorithm_params_present = (q < &alg[alg_len]) ? 1U : 0U;
        const uint8_t *rsa = NULL;
        uint32_t rsa_len = 0U;
        if(noxtls_der_expect(&r, &bits[bits_len], 0x30U, &rsa, &rsa_len) == 0) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        r = rsa;
        if(noxtls_der_expect(&r, &rsa[rsa_len], 0x02U, &view->rsa_modulus, &view->rsa_modulus_len) == 0) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        if(noxtls_der_expect(&r, &rsa[rsa_len], 0x02U, &view->rsa_exponent, &view->rsa_exponent_len) == 0) {
            return NOXTLS_RETURN_BAD_DATA;
        }
    } else if(noxtls_der_equal(oid, oid_len, X509VD_OID(oid_ec)) != 0) {
        const uint8_t *curve = NULL;
        uint32_t curve_len = 0U;
        if((noxtls_der_expect(&q, &alg[alg_len], 0x06U, &curve, &curve_len) == 0) || (curve_len > 255U)) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        view->ecc_curve_oid = curve;
        view->ecc_curve_oid_len = (uint8_t)curve_len;
        view->ecc_public_key = view->public_key;
        view->ecc_public_key_len = view->public_key_len;
    } else if(noxtls_der_equal(oid, oid_len, X509VD_OID(oid_ed25519)) != 0) {
        if(view->public_key_len != 32U) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        view->ed25519_public_key = view->public_key;
        view->has_ed25519 = 1U;
    } else if(noxtls_der_equal(oid, oid_len, X509VD_OID(oid_ed448)) != 0) {
        if(view->public_key_len != 57U) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        view->ed448_public_key = view->public_key;
        view->has_ed448 = 1U;
    } else if(is_nist_sig != 0) {
        uint8_t arc = oid[sizeof(oid_nist_sig)];
        int matched = 0;
#if NOXTLS_FEATURE_ML_DSA
        if((arc >= 0x11U) && (arc <= 0x13U)) {
            static const noxtls_mldsa_param_t params[3] = { NOXTLS_MLDSA_44, NOXTLS_MLDSA_65, NOXTLS_MLDSA_87 };
            view->mldsa_param = params[arc - 0x11U];
            if(view->public_key_len != noxtls_mldsa_public_key_len(view->mldsa_param)) {
                return NOXTLS_RETURN_BAD_DATA;
            }
            view->mldsa_public_key = view->public_key;
            view->has_mldsa = 1U;
            matched = 1;
        }
#endif
#if NOXTLS_FEATURE_SLH_DSA
        if((arc >= 0x14U) && (arc <= 0x1FU)) {
            uint32_t set = (uint32_t)arc;
            set -= 0x14U;
            set += (uint32_t)NOXTLS_SLHDSA_SHA2_128S;
            view->slhdsa_param = (noxtls_slhdsa_param_t)set;
            if(view->public_key_len != noxtls_slhdsa_public_key_len(view->slhdsa_param)) {
                return NOXTLS_RETURN_BAD_DATA;
            }
            view->slhdsa_public_key = view->public_key;
            view->has_slhdsa = 1U;
            matched = 1;
        }
#endif
        (void)arc;
        if(matched == 0) {
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
    } else {
        /* MISRA 15.7: final else path */
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    view->parsed = 1U;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Verify a signature over @p data with the public key of @p signer.
 *
 * The signature algorithm is given by its OID and is interpreted as in certificate
 * verification: ECDSA signatures are DER, RSA PKCS#1 v1.5 and EdDSA/PQ signatures are raw.
 * This checks the signature only. The caller decides whether @p signer is trusted.
 *
 * @param[in] signer Parsed certificate or a view from noxtls_x509_public_key_view().
 * @param[in] alg_oid Signature algorithm OID contents.
 * @param[in] alg_oid_len Length of @p alg_oid (at most 255).
 * @param[in] data Signed bytes.
 * @param[in] data_len Length of @p data.
 * @param[in] sig Signature value.
 * @param[in] sig_len Length of @p sig.
 * @return NOXTLS_RETURN_SUCCESS only when the signature is valid.
 */
noxtls_return_t noxtls_x509_verify_data(const x509_certificate_t *signer,
                                        const uint8_t *alg_oid, uint32_t alg_oid_len,
                                        const uint8_t *data, uint32_t data_len,
                                        const uint8_t *sig, uint32_t sig_len)
{
    x509_certificate_t view;

    if((signer == NULL) || (alg_oid == NULL) || (data == NULL) || (sig == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((alg_oid_len == 0U) || (alg_oid_len > 255U) || (data_len == 0U) || (sig_len == 0U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    (void)noxtls_secure_zero(&view, sizeof(view));
    view.parsed = 1U;
    view.tbs_certificate = data;
    view.tbs_certificate_len = data_len;
    view.signature_algorithm_oid = alg_oid;
    view.signature_algorithm_oid_len = (uint8_t)alg_oid_len;
    view.signature = sig;
    view.signature_len = sig_len;
    return noxtls_x509_certificate_verify_signature(&view, signer);
}

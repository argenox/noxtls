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
* File:    noxtls_x509_ca.c
* Summary: PKCS#10 request parsing and certificate issuance
*
*****************************************************************************/

#include "noxtls_config.h"

#if NOXTLS_FEATURE_X509_CA

#include <stddef.h>
#include <stdint.h>

#include "noxtls_common.h"
#include "common/noxtls_memory.h"
#include "noxtls_x509.h"
#include "noxtls_x509_ca.h"
#include "noxtls_x509_verify_data.h"
#include "noxtls_x509_internal.h"
#include "noxtls_der_read.h"
#include "base64.h"

#define CA_OID(oid) (oid), (uint32_t)sizeof(oid)

static const uint8_t oid_ku[] = { 0x55U, 0x1DU, 0x0FU };
static const uint8_t oid_san[] = { 0x55U, 0x1DU, 0x11U };
static const uint8_t oid_eku[] = { 0x55U, 0x1DU, 0x25U };
#if NOXTLS_FEATURE_RSA && NOXTLS_FEATURE_X509_RSASSA_PSS
static const uint8_t oid_pss[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x0AU };
#endif

/**
 * @brief Read one Extension; 0 when malformed.
 * @internal
 *
 * @param[in,out] p P.
 * @param[in] end Pointer one past the end of the input buffer.
 * @param[out] oid OID.
 * @param[in,out] oid_len OID length.
 * @param[in,out] critical Critical.
 * @param[out] value Value.
 * @param[in,out] value_len Value length.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int ca_next_extension(const uint8_t **p, const uint8_t *end, const uint8_t **oid, uint32_t *oid_len,
                             int *critical, const uint8_t **value, uint32_t *value_len)
{
    const uint8_t *ext = NULL;
    const uint8_t *q = NULL;
    const uint8_t *v = NULL;
    uint32_t ext_len = 0U;
    uint32_t v_len = 0U;
    uint8_t tag = 0U;

    *critical = 0;
    if(noxtls_der_expect(p, end, 0x30U, &ext, &ext_len) == 0) {
        return 0;
    }
    q = ext;
    if(noxtls_der_expect(&q, &ext[ext_len], 0x06U, oid, oid_len) == 0) {
        return 0;
    }
    if(*oid_len == 0U) {
        return 0;
    }
    if(noxtls_der_next(&q, &ext[ext_len], &tag, &v, &v_len, NULL, NULL) == 0) {
        return 0;
    }
    if(tag == 0x01U) {
        if(v_len != 1U) {
            return 0;
        }
        *critical = (v[0] != 0U) ? 1 : 0;
        if(noxtls_der_next(&q, &ext[ext_len], &tag, &v, &v_len, NULL, NULL) == 0) {
            return 0;
        }
    }
    if((tag != 0x04U) || (q != &ext[ext_len])) {
        return 0;
    }
    *value = v;
    *value_len = v_len;
    return 1;
}

/**
 * @brief Every requested extension is well formed and appears once.
 * @internal
 *
 * @param[in] list List.
 * @param[in] len Length of the input data in bytes.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int ca_check_extensions(const uint8_t *list, uint32_t len)
{
    const uint8_t *p = list;
    const uint8_t *end = &list[len];

    while(p < end) {
        const uint8_t *oid = NULL;
        const uint8_t *val = NULL;
        const uint8_t *r = NULL;
        uint32_t oid_len = 0U;
        uint32_t val_len = 0U;
        int critical = 0;

        if(ca_next_extension(&p, end, &oid, &oid_len, &critical, &val, &val_len) == 0) {
            return 0;
        }
        r = p;
        while(r < end) {
            const uint8_t *o2 = NULL;
            const uint8_t *v2 = NULL;
            uint32_t o2_len = 0U;
            uint32_t v2_len = 0U;
            int reject = (ca_next_extension(&r, end, &o2, &o2_len, &critical, &v2, &v2_len) == 0) ? 1 : 0;
            if(reject == 0) {
                reject = (noxtls_der_equal(oid, oid_len, o2, o2_len) != 0) ? 1 : 0;
            }
            if(reject != 0) {
                return 0;
            }
        }
    }
    return 1;
}

/**
 * @brief Attributes of CertificationRequestInfo: challengePassword and extensionRequest.
 * @internal
 *
 * @param[in,out] csr CSR.
 * @param[in] p P.
 * @param[in] end Pointer one past the end of the input buffer.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int ca_parse_attributes(noxtls_x509_csr_t *csr, const uint8_t *p, const uint8_t *end)
{
    static const uint8_t oid_challenge[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x09U, 0x07U };
    static const uint8_t oid_ext_req[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x09U, 0x0EU };

    while(p < end) {
        const uint8_t *attr = NULL;
        const uint8_t *q = NULL;
        const uint8_t *oid = NULL;
        const uint8_t *set = NULL;
        const uint8_t *val = NULL;
        uint32_t attr_len = 0U;
        uint32_t oid_len = 0U;
        uint32_t set_len = 0U;
        uint32_t val_len = 0U;
        uint8_t tag = 0U;

        if(noxtls_der_expect(&p, end, 0x30U, &attr, &attr_len) == 0) {
            return 0;
        }
        q = attr;
        if(noxtls_der_expect(&q, &attr[attr_len], 0x06U, &oid, &oid_len) == 0) {
            return 0;
        }
        if(noxtls_der_expect(&q, &attr[attr_len], 0x31U, &set, &set_len) == 0) {
            return 0;
        }
        if(q != &attr[attr_len]) {
            return 0;
        }
        q = set;
        if(noxtls_der_next(&q, &set[set_len], &tag, &val, &val_len, NULL, NULL) == 0) {
            return 0;
        }
        if(noxtls_der_equal(oid, oid_len, CA_OID(oid_ext_req)) != 0) {
            if(tag != 0x30U) {
                return 0;
            }
            if(q != &set[set_len]) {
                return 0;
            }
            if(csr->extensions != NULL) {
                return 0;
            }
            if(ca_check_extensions(val, val_len) == 0) {
                return 0;
            }
            csr->extensions = val;
            csr->extensions_len = val_len;
        } else if(noxtls_der_equal(oid, oid_len, CA_OID(oid_challenge)) != 0) {
            csr->challenge_password = val;
            csr->challenge_password_len = val_len;
        } else {
            /* other attributes are ignored */
        }
    }
    return 1;
}

/**
 * @brief Handle ca parse CSR.
 * @internal
 *
 * @param[in,out] csr CSR.
 * @param[in] der Input data buffer.
 * @param[in] der_len Length in bytes.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int ca_parse_csr(noxtls_x509_csr_t *csr, const uint8_t *der, uint32_t der_len)
{
    const uint8_t *p = der;
    const uint8_t *end = &der[der_len];
    const uint8_t *body = NULL;
    const uint8_t *info = NULL;
    const uint8_t *alg = NULL;
    const uint8_t *val = NULL;
    const uint8_t *attrs = NULL;
    const uint8_t *q = NULL;
    uint32_t body_len = 0U;
    uint32_t info_len = 0U;
    uint32_t alg_len = 0U;
    uint32_t val_len = 0U;
    uint32_t attrs_len = 0U;
    uint8_t tag = 0U;

    if((noxtls_der_expect(&p, end, 0x30U, &body, &body_len) == 0) || (p != end)) {
        return 0;
    }
    p = body;
    if(noxtls_der_next(&p, end, &tag, &info, &info_len, &csr->tbs, &csr->tbs_len) == 0) {
        return 0;
    }
    if(tag != 0x30U) {
        return 0;
    }
    if(noxtls_der_expect(&p, end, 0x30U, &alg, &alg_len) == 0) {
        return 0;
    }
    if(noxtls_der_expect(&p, end, 0x03U, &val, &val_len) == 0) {
        return 0;
    }
    if(p != end) {
        return 0;
    }
    if(val_len < 2U) {
        return 0;
    }
    if(val[0] != 0x00U) {
        return 0;
    }
    csr->signature = &val[1];
    csr->signature_len = val_len - 1U;
    q = alg;
    if((noxtls_der_expect(&q, &alg[alg_len], 0x06U, &csr->signature_oid, &csr->signature_oid_len) == 0) ||
       (csr->signature_oid_len == 0U) || (csr->signature_oid_len > 255U)) {
        return 0;
    }
    p = info;
    end = &info[info_len];
    if((noxtls_der_expect(&p, end, 0x02U, &val, &val_len) == 0) || (val_len != 1U) || (val[0] != 0x00U)) {
        return 0;
    }
    if(noxtls_der_next(&p, end, &tag, NULL, NULL, &csr->subject, &csr->subject_len) == 0) {
        return 0;
    }
    if(tag != 0x30U) {
        return 0;
    }
    if(noxtls_der_next(&p, end, &tag, NULL, NULL, &csr->spki, &csr->spki_len) == 0) {
        return 0;
    }
    if(tag != 0x30U) {
        return 0;
    }
    if(noxtls_der_expect(&p, end, 0xA0U, &attrs, &attrs_len) == 0) {
        return 0;
    }
    if(p != end) {
        return 0;
    }
    return ca_parse_attributes(csr, attrs, &attrs[attrs_len]);
}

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
noxtls_return_t noxtls_x509_csr_parse_der(noxtls_x509_csr_t *csr, const uint8_t *der, uint32_t der_len)
{
    int ok = 0;

    if((csr == NULL) || (der == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    (void)noxtls_secure_zero(csr, sizeof(*csr));
    ok = ((der_len != 0U) && (der_len <= X509_MAX_CERT_SIZE)) ? 1 : 0;
    if(ok != 0) {
        ok = ca_parse_csr(csr, der, der_len);
    }
    if(ok == 0) {
        (void)noxtls_secure_zero(csr, sizeof(*csr));
        return NOXTLS_RETURN_BAD_DATA;
    }
    csr->der = der;
    csr->der_len = der_len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Offset of @p needle in @p s at or after @p from, or UINT32_MAX.
 * @internal
 *
 * @param[in] s S.
 * @param[in] len Length of the input data in bytes.
 * @param[in] from From.
 * @param[in] needle Needle.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t ca_find(const uint8_t *s, uint32_t len, uint32_t from, const char *needle)
{
    uint32_t n = 0U;
    uint32_t i = 0U;

    while(needle[n] != '\0') {
        n += 1U;
    }
    for(i = from; (n <= len) && (i <= (len - n)); i += 1U) {
        uint32_t k = 0U;
        while((k < n) && (s[i + k] == (uint8_t)needle[k])) {
            k += 1U;
        }
        if(k == n) {
            return i;
        }
    }
    return UINT32_MAX;
}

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
                                          uint8_t *der, uint32_t der_max)
{
    const char *begin = "-----BEGIN CERTIFICATE REQUEST-----";
    const char *end = "-----END CERTIFICATE REQUEST-----";
    uint32_t a = 0U;
    uint32_t b = 0U;
    uint32_t skip = 35U;
    int32_t n = 0;

    if((csr == NULL) || (pem == NULL) || (der == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    (void)noxtls_secure_zero(csr, sizeof(*csr));
    a = ca_find(pem, pem_len, 0U, begin);
    if(a == UINT32_MAX) {
        begin = "-----BEGIN NEW CERTIFICATE REQUEST-----";
        end = "-----END NEW CERTIFICATE REQUEST-----";
        skip = 39U;
        a = ca_find(pem, pem_len, 0U, begin);
    }
    if(a == UINT32_MAX) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    a += skip;
    b = ca_find(pem, pem_len, a, end);
    if(b == UINT32_MAX) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    n = noxtls_base64_decode_ex(&pem[a], b - a, der, der_max);
    if(n <= 0) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    return noxtls_x509_csr_parse_der(csr, der, (uint32_t)n);
}

/**
 * @brief Verify the proof-of-possession signature with the request's own public key.
 *
 * @param[in] csr CSR.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_csr_verify_signature(const noxtls_x509_csr_t *csr)
{
    x509_certificate_t key;
    noxtls_return_t rc;

    if((csr == NULL) || (csr->tbs == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    rc = noxtls_x509_public_key_view(csr->spki, csr->spki_len, &key);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
#if NOXTLS_FEATURE_RSA && NOXTLS_FEATURE_X509_RSASSA_PSS
    if(noxtls_der_equal(csr->signature_oid, csr->signature_oid_len, CA_OID(oid_pss)) != 0) {
        return noxtls_x509_internal_verify_pss(csr->der, csr->der_len, &key, csr->tbs, csr->tbs_len,
                                               csr->signature, csr->signature_len);
    }
#endif
    return noxtls_x509_verify_data(&key, csr->signature_oid, csr->signature_oid_len, csr->tbs, csr->tbs_len,
                                   csr->signature, csr->signature_len);
}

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
                                              int *critical, const uint8_t **value, uint32_t *value_len)
{
    const uint8_t *p = NULL;

    if((csr == NULL) || (oid == NULL) || (critical == NULL) || (value == NULL) || (value_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    p = csr->extensions;
    while((p != NULL) && (p < &csr->extensions[csr->extensions_len])) {
        const uint8_t *o = NULL;
        uint32_t o_len = 0U;
        if(ca_next_extension(&p, &csr->extensions[csr->extensions_len], &o, &o_len, critical,
                             value, value_len) == 0) {
            break;
        }
        if(noxtls_der_equal(o, o_len, oid, oid_len) != 0) {
            return NOXTLS_RETURN_SUCCESS;
        }
    }
    *value = NULL;
    *value_len = 0U;
    *critical = 0;
    return NOXTLS_RETURN_FAILED;
}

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
                                        const uint8_t **san_value, uint32_t *san_value_len)
{
    const uint8_t *ext = NULL;
    const uint8_t *p = NULL;
    const uint8_t *names = NULL;
    uint32_t ext_len = 0U;
    uint32_t names_len = 0U;
    uint32_t i = 0U;
    int critical = 0;
    noxtls_return_t rc;

    if((san_type == NULL) || (san_value == NULL) || (san_value_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    rc = noxtls_x509_csr_get_extension(csr, CA_OID(oid_san), &critical, &ext, &ext_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    p = ext;
    if((noxtls_der_expect(&p, &ext[ext_len], 0x30U, &names, &names_len) == 0) || (p != &ext[ext_len])) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    p = names;
    while(p < &names[names_len]) {
        uint8_t tag = 0U;
        if((noxtls_der_next(&p, &names[names_len], &tag, san_value, san_value_len, NULL, NULL) == 0) ||
           ((tag & 0xC0U) != 0x80U)) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        if(i == entry) {
            *san_type = (uint8_t)(tag & 0x1FU);
            return NOXTLS_RETURN_SUCCESS;
        }
        i += 1U;
    }
    return NOXTLS_RETURN_FAILED;
}

/**
 * @brief Requested KeyUsage bits (0 when not requested).
 * @internal
 *
 * @param[in] csr CSR.
 * @param[in,out] bits Bits.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t ca_requested_key_usage(const noxtls_x509_csr_t *csr, uint16_t *bits)
{
    const uint8_t *ext = NULL;
    const uint8_t *p = NULL;
    const uint8_t *bs = NULL;
    uint32_t ext_len = 0U;
    uint32_t bs_len = 0U;
    uint32_t i = 0U;
    int critical = 0;

    *bits = 0U;
    if(noxtls_x509_csr_get_extension(csr, CA_OID(oid_ku), &critical, &ext, &ext_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_SUCCESS;
    }
    p = ext;
    if((noxtls_der_expect(&p, &ext[ext_len], 0x03U, &bs, &bs_len) == 0) || (p != &ext[ext_len]) ||
       (bs_len < 1U) || (bs_len > 3U) || (bs[0] > 7U)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    for(i = 0U; (i < 9U) && ((1U + (i / 8U)) < bs_len); i += 1U) {
        if((bs[1U + (i / 8U)] & (uint8_t)(0x80U >> (i % 8U))) != 0U) {
            uint32_t set = (uint32_t)*bits | ((uint32_t)1U << i);
            *bits = (uint16_t)set;
        }
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Requested ExtendedKeyUsage as X509_EKU_* bits; unrecognised purposes are dropped.
 * @internal
 *
 * @param[in] csr CSR.
 * @param[in,out] bits Bits.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t ca_requested_eku(const noxtls_x509_csr_t *csr, uint32_t *bits)
{
    static const uint8_t oid_kp[] = { 0x2BU, 0x06U, 0x01U, 0x05U, 0x05U, 0x07U, 0x03U };
    static const uint8_t oid_any[] = { 0x55U, 0x1DU, 0x25U, 0x00U };
    const uint8_t *ext = NULL;
    const uint8_t *p = NULL;
    const uint8_t *list = NULL;
    uint32_t ext_len = 0U;
    uint32_t list_len = 0U;
    int critical = 0;

    *bits = 0U;
    if(noxtls_x509_csr_get_extension(csr, CA_OID(oid_eku), &critical, &ext, &ext_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_SUCCESS;
    }
    p = ext;
    if((noxtls_der_expect(&p, &ext[ext_len], 0x30U, &list, &list_len) == 0) || (p != &ext[ext_len])) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    p = list;
    while(p < &list[list_len]) {
        const uint8_t *oid = NULL;
        uint32_t oid_len = 0U;
        if(noxtls_der_expect(&p, &list[list_len], 0x06U, &oid, &oid_len) == 0) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        int is_kp = (oid_len == ((uint32_t)sizeof(oid_kp) + 1U)) ? 1 : 0;
        if(is_kp != 0) {
            is_kp = noxtls_der_equal(oid, (uint32_t)sizeof(oid_kp), CA_OID(oid_kp));
        }
        if(noxtls_der_equal(oid, oid_len, CA_OID(oid_any)) != 0) {
            *bits |= X509_EKU_ANY;
        } else if(is_kp != 0) {
            uint8_t arc = oid[sizeof(oid_kp)];
            if(arc == 1U) {
                *bits |= X509_EKU_SERVER_AUTH;
            } else if(arc == 2U) {
                *bits |= X509_EKU_CLIENT_AUTH;
            } else if(arc == 3U) {
                *bits |= X509_EKU_CODE_SIGNING;
            } else if(arc == 4U) {
                *bits |= X509_EKU_EMAIL_PROTECTION;
            } else if(arc == 8U) {
                *bits |= X509_EKU_TIME_STAMPING;
            } else if(arc == 9U) {
                *bits |= X509_EKU_OCSP_SIGNING;
            } else {
                /* unrecognised purpose */
            }
        } else {
            /* unrecognised purpose */
        }
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Copy the requested names into @p san, refusing types the policy does not allow.
 * @internal
 *
 * @param[in] csr CSR.
 * @param[in] allowed Allowed.
 * @param[in,out] san Subject Alternative Name.
 * @param[in,out] count Count.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t ca_copy_san(const noxtls_x509_csr_t *csr, uint32_t allowed,
                                   noxtls_x509_general_name_t *san, uint32_t *count)
{
    uint32_t types = allowed;
    uint32_t i = 0U;

    if(types == 0U) {
        types = (1UL << NOXTLS_X509_SAN_DNS) | (1UL << NOXTLS_X509_SAN_EMAIL) |
                (1UL << NOXTLS_X509_SAN_URI) | (1UL << NOXTLS_X509_SAN_IP);
    }
    *count = 0U;
    for(i = 0U; i <= NOXTLS_X509_CA_SAN_MAX; i += 1U) {
        uint8_t type = 0U;
        const uint8_t *value = NULL;
        uint32_t value_len = 0U;
        noxtls_return_t rc = noxtls_x509_csr_get_san(csr, i, &type, &value, &value_len);
        if(rc == NOXTLS_RETURN_FAILED) {
            return NOXTLS_RETURN_SUCCESS;
        }
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        if((i >= NOXTLS_X509_CA_SAN_MAX) || ((types & (1UL << type)) == 0U) ||
           ((type != NOXTLS_X509_SAN_DNS) && (type != NOXTLS_X509_SAN_EMAIL) &&
            (type != NOXTLS_X509_SAN_URI) && (type != NOXTLS_X509_SAN_IP))) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        san[i].type = type;
        san[i].value = value;
        san[i].value_len = value_len;
        *count = i + 1U;
    }
    return NOXTLS_RETURN_INVALID_PARAM;
}

/**
 * @brief 1 when a dNSName may be certified: a wildcard only when the policy permits it and at least two labels follow the label holding it, which keeps "*.com" and "*" out.
 * @internal
 *
 * @param[in] name Name.
 * @param[in] len Length of the input data in bytes.
 * @param[in] refuse_wildcards Refuse wildcards.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int ca_dns_name_allowed(const uint8_t *name, uint32_t len, uint8_t refuse_wildcards)
{
    uint32_t end = len;
    uint32_t star = 0U;
    uint32_t labels = 0U;
    uint32_t i = 0U;
    int wildcard = 0;
    int after_dot = 0;
    int in_label = 0;

    for(i = 0U; i < len; i += 1U) {
        if(name[i] == (uint8_t)'*') {
            wildcard = 1;
            star = i;
        }
    }
    if(wildcard == 0) {
        return 1;
    }
    if(refuse_wildcards != 0U) {
        return 0;
    }
    if(name[end - 1U] == (uint8_t)'.') {
        end -= 1U;                          /* absolute form */
    }
    for(i = star + 1U; i < end; i += 1U) {
        if(name[i] == (uint8_t)'.') {
            after_dot = 1;
            in_label = 0;
        } else if((after_dot != 0) && (in_label == 0)) {
            in_label = 1;
            labels += 1U;
        } else {
            /* MISRA 15.7: inside a label */
        }
    }
    return (labels >= 2U) ? 1 : 0;
}

/**
 * @brief 1 when a commonName of the subject reads as a DNS name: path validation matches host names against it when the certificate has no dNSName.
 * @internal
 *
 * @param[in] subject Subject.
 * @param[in] subject_len Subject length.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int ca_subject_names_host(const uint8_t *subject, uint32_t subject_len)
{
    static const uint8_t oid_cn[] = { 0x55U, 0x04U, 0x03U };
    const uint8_t *p = subject;
    const uint8_t *rdns = NULL;
    uint32_t rdns_len = 0U;

    if(noxtls_der_expect(&p, &subject[subject_len], 0x30U, &rdns, &rdns_len) == 0) {
        return 1;                           /* fail closed */
    }
    p = rdns;
    while(p < &rdns[rdns_len]) {
        const uint8_t *set = NULL;
        const uint8_t *q = NULL;
        uint32_t set_len = 0U;

        if(noxtls_der_expect(&p, &rdns[rdns_len], 0x31U, &set, &set_len) == 0) {
            return 1;
        }
        q = set;
        while(q < &set[set_len]) {
            const uint8_t *atv = NULL;
            const uint8_t *r = NULL;
            const uint8_t *oid = NULL;
            const uint8_t *val = NULL;
            uint32_t atv_len = 0U;
            uint32_t oid_len = 0U;
            uint32_t val_len = 0U;
            uint32_t i = 0U;
            uint32_t dots = 0U;
            uint32_t letters = 0U;
            uint32_t spaces = 0U;
            uint8_t tag = 0U;

            if(noxtls_der_expect(&q, &set[set_len], 0x30U, &atv, &atv_len) == 0) {
                return 1;
            }
            r = atv;
            if((noxtls_der_expect(&r, &atv[atv_len], 0x06U, &oid, &oid_len) == 0) ||
               (noxtls_der_next(&r, &atv[atv_len], &tag, &val, &val_len, NULL, NULL) == 0)) {
                return 1;
            }
            if(noxtls_der_equal(oid, oid_len, CA_OID(oid_cn)) == 0) {
                continue;
            }
            while((val_len != 0U) && (val[0] == (uint8_t)' ')) {
                val = &val[1];
                val_len -= 1U;
            }
            while((val_len != 0U) && (val[val_len - 1U] == (uint8_t)' ')) {
                val_len -= 1U;
            }
            for(i = 0U; i < val_len; i += 1U) {
                if(val[i] == (uint8_t)'.') {
                    dots += 1U;
                } else if(val[i] == (uint8_t)' ') {
                    spaces += 1U;
                } else if((val[i] < (uint8_t)'0') || (val[i] > (uint8_t)'9')) {
                    letters += 1U;
                } else {
                    /* digit */
                }
            }
            /* "J. Smith" is not a host name, and an address literal only matches an iPAddress. */
            if((dots != 0U) && (letters != 0U) && (spaces == 0U)) {
                return 1;
            }
        }
    }
    return 0;
}

/**
 * @brief Names of the finished certificate, whatever their source: no broad wildcard, and an end entity is identified by its subjectAltName, never by a commonName that reads as a host name.
 * @internal
 *
 * @param[in] issued Issued.
 * @param[in] csr CSR.
 * @param[in] refuse_wildcards Refuse wildcards.
 * @param[in] end_entity End entity.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t ca_check_names(const x509_certificate_t *issued, const noxtls_x509_csr_t *csr,
                                      uint8_t refuse_wildcards, int end_entity)
{
    noxtls_x509_san_iter_t iter;
    uint32_t names = 0U;
    uint32_t dns_names = 0U;
    int has_entry = 1;
    noxtls_return_t rc = noxtls_x509_san_iter_init(&iter, issued);

    while((rc == NOXTLS_RETURN_SUCCESS) && (has_entry != 0)) {
        uint8_t type = 0U;
        const uint8_t *value = NULL;
        uint32_t value_len = 0U;

        rc = noxtls_x509_san_iter_next(&iter, &type, &value, &value_len, &has_entry);
        if((rc == NOXTLS_RETURN_SUCCESS) && (has_entry != 0)) {
            names += 1U;
            if(type == NOXTLS_X509_SAN_DNS) {
                dns_names += 1U;
                if((value_len == 0U) || (ca_dns_name_allowed(value, value_len, refuse_wildcards) == 0)) {
                    rc = NOXTLS_RETURN_INVALID_PARAM;
                }
            }
        }
    }
    if((rc == NOXTLS_RETURN_SUCCESS) && (end_entity != 0)) {
        uint32_t eku = (uint32_t)issued->ext_key_usage_bits;
        int server = ((eku == 0U) || ((eku & (X509_EKU_SERVER_AUTH | X509_EKU_ANY)) != 0U)) ? 1 : 0;

        if((names == 0U) || ((dns_names == 0U) && (server != 0) &&
                             (ca_subject_names_host(csr->subject, csr->subject_len) != 0))) {
            rc = NOXTLS_RETURN_INVALID_PARAM;
        }
    }
    return rc;
}

/**
 * @brief The complete Name TLV around the certificate's subject contents.
 * @internal
 *
 * @param[in] cert X.509 certificate structure.
 * @param[in,out] len Length of the buffer in bytes.
 * @return Pointer to the result on success, or NULL on failure.
 */
static const uint8_t *ca_subject_tlv(const x509_certificate_t *cert, uint32_t *len)
{
    uint32_t hdr = 2U;

    if(cert->subject_len >= 256U) {
        hdr = 4U;
    } else if(cert->subject_len >= 128U) {
        hdr = 3U;
    } else {
        /* short form */
    }
    /* The parser accepted strict DER, so the header precedes the contents in the certificate. */
    if((cert->raw_data == NULL) || (cert->subject < &cert->raw_data[hdr]) || (cert->subject[-(int32_t)hdr] != 0x30U)) {
        return NULL;
    }
    *len = hdr + cert->subject_len;
    return &cert->subject[-(int32_t)hdr];
}

/**
 * @brief Extensions of the new certificate: the CA's choice plus what the policy copies.
 * @internal
 *
 * @param[in] params Params.
 * @param[in,out] x X.
 * @param[in,out] san Subject Alternative Name.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t ca_apply_policy(const noxtls_x509_issue_params_t *params, noxtls_x509_extensions_t *x,
                                       noxtls_x509_general_name_t *san)
{
    const noxtls_x509_issue_policy_t *pol = params->policy;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    (void)noxtls_secure_zero(x, sizeof(*x));
    if((pol != NULL) && (pol->extensions != NULL)) {
        *x = *pol->extensions;
    }
    if(x->basic_constraints == NOXTLS_X509_BC_OMIT) {
        x->basic_constraints = NOXTLS_X509_BC_END_ENTITY;
    }
    x->add_authority_key_id = 1U;
    x->add_subject_key_id = 1U;
    if(pol == NULL) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if(((pol->copy_flags & NOXTLS_X509_COPY_KEY_USAGE) != 0U) && (x->key_usage_bits == 0U)) {
        uint16_t requested = 0U;
        rc = ca_requested_key_usage(params->csr, &requested);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        requested = (uint16_t)(requested & pol->allowed_key_usage);
        if(x->basic_constraints != NOXTLS_X509_BC_CA) {
            requested = (uint16_t)(requested &
                        (uint16_t)~(uint16_t)(X509_KEY_USAGE_KEY_CERT_SIGN | X509_KEY_USAGE_CRL_SIGN));
        }
        /* An omitted extension allows every usage: when the policy meant to grant some, refuse
         * instead of issuing without it. */
        if((requested == 0U) && (pol->allowed_key_usage != 0U)) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        x->key_usage_bits = requested;
    }
    if(((pol->copy_flags & NOXTLS_X509_COPY_EXT_KEY_USAGE) != 0U) && (x->ext_key_usage_bits == 0U)) {
        uint32_t requested = 0U;
        rc = ca_requested_eku(params->csr, &requested);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        requested &= pol->allowed_ext_key_usage;
        if((requested == 0U) && (pol->allowed_ext_key_usage != 0U)) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        x->ext_key_usage_bits = requested;
    }
    if(((pol->copy_flags & NOXTLS_X509_COPY_SAN) != 0U) && (x->san_count == 0U)) {
        uint32_t count = 0U;
        rc = ca_copy_san(params->csr, pol->allowed_san_types, san, &count);
        x->san = san;
        x->san_count = count;
    }
    return rc;
}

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
                                              uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    noxtls_x509_general_name_t san[NOXTLS_X509_CA_SAN_MAX];
    noxtls_x509_extensions_t ext;
    noxtls_x509_cert_params_t cp;
    x509_certificate_t issued;
    const x509_certificate_t *ca = NULL;
    uint8_t kid[20];
    int64_t not_after = 0;
    noxtls_return_t rc;

    if((params == NULL) || (signer == NULL) || (out == NULL) || (out_len == NULL) ||
       (params->issuer == NULL) || (params->csr == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *out_len = 0U;
    ca = params->issuer;
    if((ca->parsed == 0U) || (ca->basic_constraints_ca != 1) ||
       (((ca->ext_flags & X509_EXT_FLAG_KEY_USAGE) != 0U) &&
        (((uint32_t)ca->key_usage_bits & X509_KEY_USAGE_KEY_CERT_SIGN) == 0U))) {
        return NOXTLS_RETURN_CERT_VERIFY_FAILED;
    }
    rc = noxtls_x509_csr_verify_signature(params->csr);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = ca_apply_policy(params, &ext, san);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    /* The issuer's pathLenConstraint bounds what it may issue: with 0 no CA certificate at all,
     * with n a CA certificate may carry at most n - 1 (filled in when the policy leaves it out). */
    if((ext.basic_constraints == NOXTLS_X509_BC_CA) && (ca->basic_constraints_path_len >= 0)) {
        uint32_t limit = 0U;
        if(ca->basic_constraints_path_len == 0) {
            return NOXTLS_RETURN_CERT_VERIFY_FAILED;
        }
        limit = (uint32_t)ca->basic_constraints_path_len - 1U;
        if(ext.has_path_len == 0U) {
            ext.has_path_len = 1U;
            ext.path_len = (uint16_t)limit;
        } else if((uint32_t)ext.path_len > limit) {
            return NOXTLS_RETURN_CERT_VERIFY_FAILED;
        } else {
            /* MISRA 15.7: within the issuer's limit */
        }
    }
    /* A certificate must not outlive its issuer. */
    not_after = params->not_after;
    if(((ca->validity_flags & X509_VALIDITY_NOT_AFTER_PRESENT) != 0U) &&
       ((ca->validity_flags & X509_VALIDITY_NOT_AFTER_BAD) == 0U) && (not_after > ca->not_after_time)) {
        if(params->not_before > ca->not_after_time) {
            return NOXTLS_RETURN_CERT_EXPIRED;
        }
        not_after = ca->not_after_time;
    }

    (void)noxtls_secure_zero(&cp, sizeof(cp));
    cp.serial = params->serial;
    cp.serial_len = params->serial_len;
    cp.issuer_der = ca_subject_tlv(ca, &cp.issuer_len);
    cp.subject_der = params->csr->subject;
    cp.subject_len = params->csr->subject_len;
    cp.not_before = params->not_before;
    cp.not_after = not_after;
    cp.spki = params->csr->spki;
    cp.spki_len = params->csr->spki_len;
    cp.extensions = &ext;
    if(cp.issuer_der == NULL) {
        return NOXTLS_RETURN_CERT_VERIFY_FAILED;
    }
    if(ca->subject_key_id_len != 0U) {
        cp.issuer_key_id = ca->subject_key_id;
        cp.issuer_key_id_len = ca->subject_key_id_len;
    } else {
        rc = noxtls_x509_key_id_from_public_key(ca->public_key, ca->public_key_len, kid);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        cp.issuer_key_id = kid;
        cp.issuer_key_id_len = (uint32_t)sizeof(kid);
    }
    rc = noxtls_x509_write_certificate(&cp, signer, out, out_max, out_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    /* Fail closed when the signer's key is not the issuer's. */
    (void)noxtls_x509_certificate_init(&issued);
    rc = noxtls_x509_certificate_parse_der_nocopy(&issued, out, *out_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_x509_certificate_verify_signature(&issued, ca);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = ca_check_names(&issued, params->csr,
                            (params->policy != NULL) ? params->policy->refuse_wildcard_names : 0U,
                            (ext.basic_constraints != NOXTLS_X509_BC_CA) ? 1 : 0);
    }
    /* Never hand out a certificate that path validation would reject under the issuer's own
     * name constraints. */
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_x509_internal_check_name_constraints(ca, &issued,
                                                         (ext.basic_constraints != NOXTLS_X509_BC_CA) ? 1 : 0);
    }
    (void)noxtls_x509_certificate_free(&issued);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_secure_zero(out, out_max);
        *out_len = 0U;
    }
    return rc;
}

#else
typedef int noxtls_x509_ca_disabled_t; /* translation unit must not be empty */
#endif /* NOXTLS_FEATURE_X509_CA */

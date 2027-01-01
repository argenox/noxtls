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
* File:    noxtls_x509_pin.c
* Summary: SubjectPublicKeyInfo (SPKI) SHA-256 pinning
*
*****************************************************************************/

#include <stddef.h>

#include "noxtls_x509_pin.h"
#include "common/noxtls_ct.h"
#include "mdigest/sha256/noxtls_sha256.h"

/**
 * @brief Read one DER TLV at @p *pos and advance past it.
 * @internal
 *
 * @param[in] der Buffer.
 * @param[in] end Offset one past the last readable byte of the enclosing element.
 * @param[in,out] pos Offset of the tag; on success offset of the next element.
 * @param[out] tag Tag octet.
 * @param[out] value Offset of the contents.
 * @return 1 on success, 0 on malformed input.
 */
static int x509_pin_read_tlv(const uint8_t *der, uint32_t end, uint32_t *pos, uint8_t *tag, uint32_t *value)
{
    uint32_t p = *pos;
    uint32_t len = 0U;
    uint32_t octets = 0U;
    uint32_t i = 0U;

    if((p >= end) || ((end - p) < 2U)) {
        return 0;
    }
    *tag = der[p];
    p += 1U;
    len = der[p];
    p += 1U;
    if(len >= 0x80U) {
        octets = len & 0x7FU;
        if((octets == 0U) || (octets > 3U) || (octets > (end - p))) {
            return 0;
        }
        len = 0U;
        for(i = 0U; i < octets; i += 1U) {
            len = (len << 8U) | (uint32_t)der[p];
            p += 1U;
        }
    }
    if(len > (end - p)) {
        return 0;
    }
    *value = p;
    *pos = p + len;
    return 1;
}

/**
 * @brief Locate the SubjectPublicKeyInfo TLV inside certificate DER, without parsing the certificate.
 *
 * @param[in] cert_der Certificate DER.
 * @param[in] cert_der_len Length of @p cert_der.
 * @param[out] spki First octet of the SubjectPublicKeyInfo SEQUENCE (points into @p cert_der).
 * @param[out] spki_len Length of the whole TLV.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL or NOXTLS_RETURN_CERT_PARSE_FAILED.
 */
noxtls_return_t noxtls_x509_der_get_spki(const uint8_t *cert_der, uint32_t cert_der_len,
                                         const uint8_t **spki, uint32_t *spki_len)
{
    uint32_t pos = 0U;
    uint32_t value = 0U;
    uint32_t end = 0U;
    uint32_t start = 0U;
    uint32_t field = 0U;
    uint8_t tag = 0U;

    if((cert_der == NULL) || (spki == NULL) || (spki_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *spki = NULL;
    *spki_len = 0U;

    /* Certificate, then TBSCertificate. */
    if((x509_pin_read_tlv(cert_der, cert_der_len, &pos, &tag, &value) == 0) || (tag != 0x30U)) {
        return NOXTLS_RETURN_CERT_PARSE_FAILED;
    }
    end = pos;
    pos = value;
    if((x509_pin_read_tlv(cert_der, end, &pos, &tag, &value) == 0) || (tag != 0x30U)) {
        return NOXTLS_RETURN_CERT_PARSE_FAILED;
    }
    end = pos;
    pos = value;

    /* [0] version is optional; then serialNumber, signature, issuer, validity, subject. */
    if((pos < end) && (cert_der[pos] == 0xA0U)) {
        if(x509_pin_read_tlv(cert_der, end, &pos, &tag, &value) == 0) {
            return NOXTLS_RETURN_CERT_PARSE_FAILED;
        }
    }
    for(field = 0U; field < 5U; field += 1U) {
        if(x509_pin_read_tlv(cert_der, end, &pos, &tag, &value) == 0) {
            return NOXTLS_RETURN_CERT_PARSE_FAILED;
        }
    }
    start = pos;
    if((x509_pin_read_tlv(cert_der, end, &pos, &tag, &value) == 0) || (tag != 0x30U)) {
        return NOXTLS_RETURN_CERT_PARSE_FAILED;
    }
    *spki = &cert_der[start];
    *spki_len = pos - start;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief SHA-256 of the SubjectPublicKeyInfo of a DER certificate.
 *
 * @param[in] cert_der Certificate DER.
 * @param[in] cert_der_len Length of @p cert_der.
 * @param[out] digest NOXTLS_X509_SPKI_PIN_LEN bytes.
 * @return NOXTLS_RETURN_SUCCESS or an error.
 */
noxtls_return_t noxtls_x509_spki_sha256(const uint8_t *cert_der, uint32_t cert_der_len, uint8_t *digest)
{
    noxtls_sha_ctx_t sha_ctx;
    const uint8_t *spki = NULL;
    uint32_t spki_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_NULL;

    if(digest == NULL) {
        return rc;
    }
    rc = noxtls_x509_der_get_spki(cert_der, cert_der_len, &spki, &spki_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sha256_init(&sha_ctx, NOXTLS_HASH_SHA_256);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sha256_update(&sha_ctx, spki, spki_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sha256_finish(&sha_ctx, digest);
    }
    return rc;
}

/**
 * @brief Check one certificate against a pin set.
 *
 * @param[in] cert_der Certificate DER.
 * @param[in] cert_der_len Length of @p cert_der.
 * @param[in] set Pins; an empty set matches nothing.
 * @return NOXTLS_RETURN_SUCCESS on a match, NOXTLS_RETURN_CERT_VERIFY_FAILED on a mismatch, or NULL / parse errors.
 */
noxtls_return_t noxtls_x509_spki_pin_check(const uint8_t *cert_der, uint32_t cert_der_len,
                                           const noxtls_x509_spki_pin_set_t *set)
{
    uint8_t digest[NOXTLS_X509_SPKI_PIN_LEN];
    uint32_t i = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_NULL;

    if((set == NULL) || ((set->pins == NULL) && (set->count != 0U))) {
        return rc;
    }
    rc = noxtls_x509_spki_sha256(cert_der, cert_der_len, digest);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    for(i = 0U; i < set->count; i += 1U) {
        if(noxtls_ct_memcmp(digest, set->pins[i], (size_t)NOXTLS_X509_SPKI_PIN_LEN) == 0) {
            return NOXTLS_RETURN_SUCCESS;
        }
    }
    return NOXTLS_RETURN_CERT_VERIFY_FAILED;
}

/**
 * @brief Check a certification path against a pin set. Pass only certificates that were validated (for example noxtls_x509_path_t::certs): matching a certificate the peer merely sent along proves nothing.
 *
 * @param[in] certs certs[0] is the leaf.
 * @param[in] count Number of certificates.
 * @param[in] set Pins; with leaf_only set only certs[0] is considered.
 * @return NOXTLS_RETURN_SUCCESS on a match, NOXTLS_RETURN_CERT_VERIFY_FAILED otherwise.
 */
noxtls_return_t noxtls_x509_spki_pin_check_path(const x509_certificate_t *const *certs, uint32_t count,
                                                const noxtls_x509_spki_pin_set_t *set)
{
    uint32_t i = 0U;
    uint32_t limit = 0U;

    if((certs == NULL) || (set == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    limit = ((set->leaf_only != 0U) && (count > 1U)) ? 1U : count;
    for(i = 0U; i < limit; i += 1U) {
        if(certs[i] != NULL) {
            noxtls_return_t rc = noxtls_x509_spki_pin_check(certs[i]->raw_data, certs[i]->raw_data_len, set);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                return NOXTLS_RETURN_SUCCESS;
            }
        }
    }
    return NOXTLS_RETURN_CERT_VERIFY_FAILED;
}

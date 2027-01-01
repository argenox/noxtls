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
* File:    noxtls_ocsp.c
* Summary: OCSP response verification, request builder and AIA accessor (RFC 6960)
*
*****************************************************************************/

#include <stddef.h>
#include <stdint.h>

#include "noxtls_config.h"
#include "noxtls_common.h"
#include "common/noxtls_memory.h"
#include "common/noxtls_time.h"
#include "common/noxtls_ct.h"
#include "noxtls_ocsp.h"
#include "noxtls_der_read.h"
#include "noxtls_x509_verify_data.h"
#include "noxtls_x509_internal.h"
#include "asn1.h"
#include "mdigest/sha1/noxtls_sha1.h"
#include "mdigest/sha256/noxtls_sha256.h"
#include "mdigest/sha512/noxtls_sha512.h"

#define OCSP_OID(oid) (oid), (uint32_t)sizeof(oid)
#define OCSP_MAX_RESPONDER_CERTS 4U
#define OCSP_MAX_SKEW            300       /* 5 minutes clock skew allowance */
#define OCSP_MAX_AGE_NO_NEXT     604800    /* 7 days if nextUpdate is absent */

#if NOXTLS_FEATURE_SHA1 || NOXTLS_FEATURE_OCSP
static const uint8_t oid_sha1[] = { 0x2BU, 0x0EU, 0x03U, 0x02U, 0x1AU };
#endif
static const uint8_t oid_sha256[] = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x02U, 0x01U };
#if NOXTLS_FEATURE_SHA384 || NOXTLS_FEATURE_OCSP
static const uint8_t oid_sha384[] = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x02U, 0x02U };
#endif
#if NOXTLS_FEATURE_SHA512 || NOXTLS_FEATURE_OCSP
static const uint8_t oid_sha512[] = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x02U, 0x03U };
#endif

/** Parsed parts of a BasicOCSPResponse (all pointers into the response). */
typedef struct
{
    const uint8_t *basic;           /* BasicOCSPResponse TLV */
    uint32_t basic_len;
    const uint8_t *tbs;             /* tbsResponseData TLV */
    uint32_t tbs_len;
    const uint8_t *tbs_val;
    uint32_t tbs_val_len;
    const uint8_t *sig_oid;
    uint32_t sig_oid_len;
    const uint8_t *sig;
    uint32_t sig_len;
    const uint8_t *certs;           /* SEQUENCE OF Certificate contents, or NULL */
    uint32_t certs_len;
    uint8_t responder_id_type;      /* 1 byName, 2 byKey */
    const uint8_t *responder_id;
    uint32_t responder_id_len;
    const uint8_t *responses;
    uint32_t responses_len;
    const uint8_t *extensions;      /* responseExtensions [1] contents, or NULL */
    uint32_t extensions_len;
} ocsp_basic_t;

/** Parsed SingleResponse. */
typedef struct
{
    const uint8_t *hash_oid;
    uint32_t hash_oid_len;
    const uint8_t *name_hash;
    uint32_t name_hash_len;
    const uint8_t *key_hash;
    uint32_t key_hash_len;
    const uint8_t *serial;
    uint32_t serial_len;
    uint8_t status_tag;
    const uint8_t *status;
    uint32_t status_len;
    int64_t this_update;
    int64_t next_update;
    int has_next_update;
} ocsp_single_t;

/**
 * @brief Value of two ASCII digits (already checked).
 * @internal
 *
 * @param[in] d D.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int32_t ocsp_two_digits(const uint8_t *d)
{
    uint32_t v = (((uint32_t)d[0] - 0x30U) * 10U) + ((uint32_t)d[1] - 0x30U);

    return (int32_t)v;
}

/* Parse strict DER GeneralizedTime (YYYYMMDDHHMMSSZ) into Unix seconds. */
/**
 * @brief Parse OCSP generalized time.
 * @internal
 *
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @param[out] unix_out Unix out.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int ocsp_parse_generalized_time(const uint8_t *data, uint32_t len, int64_t *unix_out)
{
    uint32_t i = 0U;
    int32_t year = 0;
    int32_t month = 0;
    int32_t day = 0;
    int32_t hour = 0;
    int32_t minute = 0;
    int32_t second = 0;
    int32_t max_day = 31;
    int64_t y = 0;
    int64_t m = 0;
    int64_t era = 0;
    int64_t yoe = 0;
    int64_t doy = 0;
    int64_t doe = 0;
    int64_t days = 0;

    if((data == NULL) || (unix_out == NULL) || (len != 15U) || (data[14] != (uint8_t)'Z')) {
        return 0;
    }
    for(i = 0U; i < 14U; i += 1U) {
        if((data[i] < (uint8_t)'0') || (data[i] > (uint8_t)'9')) {
            return 0;
        }
    }
    year = (ocsp_two_digits(&data[0]) * 100) + ocsp_two_digits(&data[2]);
    month = ocsp_two_digits(&data[4]);
    day = ocsp_two_digits(&data[6]);
    hour = ocsp_two_digits(&data[8]);
    minute = ocsp_two_digits(&data[10]);
    second = ocsp_two_digits(&data[12]);

    if((year < 1970) || (month < 1) || (month > 12) ||
       (hour < 0) || (hour > 23) || (minute < 0) || (minute > 59) || (second < 0) || (second > 59)) {
        return 0;
    }
    if((month == 4) || (month == 6) || (month == 9) || (month == 11)) {
        max_day = 30;
    } else if(month == 2) {
        int is_leap = (((year % 4) == 0) && (((year % 100) != 0) || ((year % 400) == 0))) ? 1 : 0;
        max_day = (is_leap != 0) ? 29 : 28;
    } else {
        max_day = 31;
    }
    if((day < 1) || (day > max_day)) {
        return 0;
    }

    y = (int64_t)year - ((month <= 2) ? 1 : 0);
    m = (int64_t)month;
    era = ((y >= 0) ? y : (y - 399)) / 400;
    yoe = y - (era * 400);
    doy = (((153 * (m + ((m > 2) ? -3 : 9))) + 2) / 5) + (int64_t)day - 1;
    doe = (yoe * 365) + (yoe / 4) - (yoe / 100) + doy;
    days = (era * 146097) + doe - 719468;
    *unix_out = (days * 86400) + ((int64_t)hour * 3600) + ((int64_t)minute * 60) + (int64_t)second;
    return 1;
}

/**
 * @brief Hash OCSP OID to algorithm.
 * @internal
 *
 * @param[in] oid OID.
 * @param[in] oid_len OID length.
 * @param[out] algo_out Algorithm out.
 * @param[out] digest_len_out Digest length out.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int ocsp_hash_oid_to_algo(const uint8_t *oid, uint32_t oid_len,
                                 noxtls_hash_algos_t *algo_out, uint32_t *digest_len_out)
{
#if NOXTLS_FEATURE_SHA1
    if(noxtls_der_equal(oid, oid_len, OCSP_OID(oid_sha1)) != 0) {
        *algo_out = NOXTLS_HASH_SHA1;
        *digest_len_out = 20U;
        return 1;
    }
#endif
    if(noxtls_der_equal(oid, oid_len, OCSP_OID(oid_sha256)) != 0) {
        *algo_out = NOXTLS_HASH_SHA_256;
        *digest_len_out = 32U;
        return 1;
    }
#if NOXTLS_FEATURE_SHA384
    if(noxtls_der_equal(oid, oid_len, OCSP_OID(oid_sha384)) != 0) {
        *algo_out = NOXTLS_HASH_SHA_384;
        *digest_len_out = 48U;
        return 1;
    }
#endif
#if NOXTLS_FEATURE_SHA512
    if(noxtls_der_equal(oid, oid_len, OCSP_OID(oid_sha512)) != 0) {
        *algo_out = NOXTLS_HASH_SHA_512;
        *digest_len_out = 64U;
        return 1;
    }
#endif
    return 0;
}

/**
 * @brief Hash OCSP two parts.
 * @internal
 *
 * @param[in] algo Algorithm.
 * @param[in] p1 P1.
 * @param[in] l1 L1.
 * @param[in] p2 P2.
 * @param[in] l2 L2.
 * @param[out] digest_out Digest out.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int ocsp_hash_two_parts(noxtls_hash_algos_t algo,
                               const uint8_t *p1, uint32_t l1,
                               const uint8_t *p2, uint32_t l2,
                               uint8_t *digest_out)
{
#if NOXTLS_FEATURE_SHA1
    if(algo == NOXTLS_HASH_SHA1) {
        noxtls_sha_ctx_t ctx;
        if(noxtls_sha1_init(&ctx, NOXTLS_HASH_SHA1) != NOXTLS_RETURN_SUCCESS) {
            return 0;
        }
        if((p1 != NULL) && (l1 > 0U)) {
            (void)noxtls_sha1_update(&ctx, p1, l1);
        }
        if((p2 != NULL) && (l2 > 0U)) {
            (void)noxtls_sha1_update(&ctx, p2, l2);
        }
        return (noxtls_sha1_finish(&ctx, digest_out) == NOXTLS_RETURN_SUCCESS) ? 1 : 0;
    }
#endif
    if(algo == NOXTLS_HASH_SHA_256) {
        noxtls_sha_ctx_t ctx;
        if(noxtls_sha256_init(&ctx, NOXTLS_HASH_SHA_256) != NOXTLS_RETURN_SUCCESS) {
            return 0;
        }
        if((p1 != NULL) && (l1 > 0U)) {
            (void)noxtls_sha256_update(&ctx, p1, l1);
        }
        if((p2 != NULL) && (l2 > 0U)) {
            (void)noxtls_sha256_update(&ctx, p2, l2);
        }
        return (noxtls_sha256_finish(&ctx, digest_out) == NOXTLS_RETURN_SUCCESS) ? 1 : 0;
    }
#if NOXTLS_FEATURE_SHA384 || NOXTLS_FEATURE_SHA512
    if((algo == NOXTLS_HASH_SHA_384) || (algo == NOXTLS_HASH_SHA_512)) {
        noxtls_sha512_ctx_t ctx;
        if(noxtls_sha512_init(&ctx, algo) != NOXTLS_RETURN_SUCCESS) {
            return 0;
        }
        if((p1 != NULL) && (l1 > 0U)) {
            (void)noxtls_sha512_update(&ctx, p1, l1);
        }
        if((p2 != NULL) && (l2 > 0U)) {
            (void)noxtls_sha512_update(&ctx, p2, l2);
        }
        return (noxtls_sha512_finish(&ctx, digest_out) == NOXTLS_RETURN_SUCCESS) ? 1 : 0;
    }
#endif
    return 0;
}

/**
 * @brief Hash of the DER Name whose SEQUENCE contents are @p name.
 * @internal
 *
 * @param[in] algo Algorithm.
 * @param[in] name Name.
 * @param[in] name_len Name length.
 * @param[out] digest_out Digest out.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int ocsp_hash_name(noxtls_hash_algos_t algo, const uint8_t *name, uint32_t name_len, uint8_t *digest_out)
{
    uint8_t hdr[4];
    uint32_t n = noxtls_asn1_put_length(&hdr[1], (uint32_t)sizeof(hdr) - 1U, name_len);

    if(n == 0U) {
        return 0;
    }
    hdr[0] = 0x30U;
    return ocsp_hash_two_parts(algo, hdr, n + 1U, name, name_len, digest_out);
}

/* Sign-preserving canonical ASN.1 INTEGER comparison for certificate serial numbers. */
/**
 * @brief Handle OCSP serial equal.
 * @internal
 *
 * @param[in] a A.
 * @param[in] a_len A length.
 * @param[in] b B.
 * @param[in] b_len B length.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int ocsp_serial_equal(const uint8_t *a, uint32_t a_len, const uint8_t *b, uint32_t b_len)
{
    if((a == NULL) || (b == NULL) || (a_len == 0U) || (b_len == 0U)) {
        return 0;
    }
    if((uint8_t)(a[0] & 0x80U) != (uint8_t)(b[0] & 0x80U)) {
        return 0;
    }
    if((a[0] & 0x80U) == 0U) {
        while((a_len > 1U) && (a[0] == 0x00U)) {
            a = &a[1];
            a_len -= 1U;
        }
        while((b_len > 1U) && (b[0] == 0x00U)) {
            b = &b[1];
            b_len -= 1U;
        }
    } else {
        while((a_len > 1U) && (a[0] == 0xFFU) && ((a[1] & 0x80U) != 0U)) {
            a = &a[1];
            a_len -= 1U;
        }
        while((b_len > 1U) && (b[0] == 0xFFU) && ((b[1] & 0x80U) != 0U)) {
            b = &b[1];
            b_len -= 1U;
        }
    }
    return noxtls_der_equal(a, a_len, b, b_len);
}

/**
 * @brief Handle OCSP responder id matches.
 * @internal
 *
 * @param[in] cert X.509 certificate structure.
 * @param[in] basic Basic.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int ocsp_responder_id_matches(const x509_certificate_t *cert, const ocsp_basic_t *basic)
{
    if((cert == NULL) || (cert->parsed == 0U)) {
        return 0;
    }
    if(basic->responder_id_type == 1U) {
        /* byName [1] EXPLICIT Name (SEQUENCE contents compared against cert->subject). */
        return noxtls_der_equal(cert->subject, cert->subject_len, basic->responder_id, basic->responder_id_len);
    }
#if NOXTLS_FEATURE_SHA1
    /* byKey [2] EXPLICIT KeyHash (OCTET STRING = SHA-1 of subjectPublicKey bits). */
    if((basic->responder_id_type == 2U) && (basic->responder_id_len == 20U) &&
       (cert->public_key != NULL) && (cert->public_key_len != 0U)) {
        uint8_t key_hash[20];
        if(ocsp_hash_two_parts(NOXTLS_HASH_SHA1, cert->public_key, cert->public_key_len,
                               NULL, 0U, key_hash) == 0) {
            return 0;
        }
        return noxtls_der_equal(key_hash, 20U, basic->responder_id, basic->responder_id_len);
    }
#endif
    return 0;
}

/**
 * @brief OCSPResponse down to the fields of BasicOCSPResponse.
 * @internal
 *
 * @param[in] der Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @param[out] basic_der Basic DER.
 * @param[in,out] basic_len Basic length.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int ocsp_parse_outer(const uint8_t *der, uint32_t len, const uint8_t **basic_der, uint32_t *basic_len)
{
    static const uint8_t oid_ocsp_basic[] = { 0x2BU, 0x06U, 0x01U, 0x05U, 0x05U, 0x07U, 0x30U, 0x01U, 0x01U };
    const uint8_t *p = der;
    const uint8_t *end = &der[len];
    const uint8_t *val = NULL;
    const uint8_t *rb = NULL;
    uint32_t vlen = 0U;
    uint32_t rb_len = 0U;

    /* OCSPResponse ::= SEQUENCE { responseStatus ENUMERATED, responseBytes [0] OPTIONAL } */
    if((noxtls_der_expect(&p, end, 0x30U, &val, &vlen) == 0) || (p != end)) {
        return 0;
    }
    p = val;
    end = &val[vlen];
    /* responseStatus MUST be 0 (successful); responseBytes is then required. */
    if((noxtls_der_expect(&p, end, 0x0AU, &val, &vlen) == 0) || (vlen != 1U) || (val[0] != 0x00U)) {
        return 0;
    }
    if((noxtls_der_expect(&p, end, 0xA0U, &rb, &rb_len) == 0) || (p != end)) {
        return 0;
    }
    p = rb;
    end = &rb[rb_len];
    if((noxtls_der_expect(&p, end, 0x30U, &val, &vlen) == 0) || (p != end)) {
        return 0;
    }
    p = val;
    end = &val[vlen];
    int reject = (noxtls_der_expect(&p, end, 0x06U, &val, &vlen) == 0) ? 1 : 0;
    if(reject == 0) {
        reject = (noxtls_der_equal(val, vlen, OCSP_OID(oid_ocsp_basic)) == 0) ? 1 : 0;
    }
    if(reject != 0) {
        return 0;
    }
    return ((noxtls_der_expect(&p, end, 0x04U, basic_der, basic_len) != 0) && (p == end) &&
            (*basic_len != 0U)) ? 1 : 0;
}

/**
 * @brief tbsResponseData ::= SEQUENCE { version, responderID, producedAt, responses, extensions }
 * @internal
 *
 * @param[in,out] b B.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int ocsp_parse_response_data(ocsp_basic_t *b)
{
    const uint8_t *tp = b->tbs_val;
    const uint8_t *tend = &b->tbs_val[b->tbs_val_len];
    const uint8_t *val = NULL;
    const uint8_t *ip = NULL;
    uint32_t vlen = 0U;
    uint8_t tag = 0U;
    int64_t produced_at = 0;

    if(tp >= tend) {
        return 0;
    }
    /* Optional version [0] EXPLICIT INTEGER DEFAULT v1(0). */
    if(*tp == 0xA0U) {
        const uint8_t *ver = NULL;
        uint32_t ver_len = 0U;
        if(noxtls_der_next(&tp, tend, &tag, &val, &vlen, NULL, NULL) == 0) {
            return 0;
        }
        ip = val;
        if((noxtls_der_expect(&ip, &val[vlen], 0x02U, &ver, &ver_len) == 0) ||
           (ver_len != 1U) || (ver[0] != 0x00U) || (ip != &val[vlen])) {
            return 0;
        }
    }
    /* responderID: [1] EXPLICIT Name (0xA1) OR [2] EXPLICIT KeyHash (0xA2). */
    if(noxtls_der_next(&tp, tend, &tag, &val, &vlen, NULL, NULL) == 0) {
        return 0;
    }
    ip = val;
    if(tag == 0xA1U) {
        if((noxtls_der_expect(&ip, &val[vlen], 0x30U, &b->responder_id, &b->responder_id_len) == 0) ||
           (ip != &val[vlen])) {
            return 0;
        }
        b->responder_id_type = 1U;
    } else if(tag == 0xA2U) {
        if((noxtls_der_expect(&ip, &val[vlen], 0x04U, &b->responder_id, &b->responder_id_len) == 0) ||
           (ip != &val[vlen]) || (b->responder_id_len == 0U)) {
            return 0;
        }
        b->responder_id_type = 2U;
    } else {
        /* MISRA 15.7: final else path */
        return 0;
    }
    if(noxtls_der_expect(&tp, tend, 0x18U, &val, &vlen) == 0) {
        return 0;
    }
    if(ocsp_parse_generalized_time(val, vlen, &produced_at) == 0) {
        return 0;
    }
    if((noxtls_der_expect(&tp, tend, 0x30U, &b->responses, &b->responses_len) == 0) ||
       (b->responses_len == 0U)) {
        return 0;
    }
    /* Optional responseExtensions [1] EXPLICIT SEQUENCE */
    if(tp < tend) {
        if((noxtls_der_expect(&tp, tend, 0xA1U, &b->extensions, &b->extensions_len) == 0) || (tp != tend)) {
            return 0;
        }
    }
    return 1;
}

/**
 * @brief BasicOCSPResponse ::= SEQUENCE { tbsResponseData, signatureAlgorithm, signature, certs [0] OPTIONAL }
 * @internal
 *
 * @param[in] der Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @param[in,out] b B.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int ocsp_parse_basic(const uint8_t *der, uint32_t len, ocsp_basic_t *b)
{
    const uint8_t *p = der;
    const uint8_t *end = &der[len];
    const uint8_t *val = NULL;
    const uint8_t *alg = NULL;
    const uint8_t *ap = NULL;
    uint32_t vlen = 0U;
    uint32_t alg_len = 0U;
    uint8_t tag = 0U;

    if((noxtls_der_expect(&p, end, 0x30U, &val, &vlen) == 0) || (p != end)) {
        return 0;
    }
    b->basic = der;
    b->basic_len = len;
    p = val;
    end = &val[vlen];
    /* tbsResponseData: keep the full TLV for the signature check. */
    if((noxtls_der_next(&p, end, &tag, &b->tbs_val, &b->tbs_val_len, &b->tbs, &b->tbs_len) == 0) ||
       (tag != 0x30U)) {
        return 0;
    }
    if(noxtls_der_expect(&p, end, 0x30U, &alg, &alg_len) == 0) {
        return 0;
    }
    ap = alg;
    if((noxtls_der_expect(&ap, &alg[alg_len], 0x06U, &b->sig_oid, &b->sig_oid_len) == 0) ||
       (b->sig_oid_len == 0U) || (b->sig_oid_len > 255U)) {
        return 0;
    }
    /* signature BIT STRING (unused bits MUST be 0). */
    if((noxtls_der_expect(&p, end, 0x03U, &val, &vlen) == 0) || (vlen < 2U) || (val[0] != 0x00U)) {
        return 0;
    }
    b->sig = &val[1];
    b->sig_len = vlen - 1U;
    /* Optional certs [0] EXPLICIT SEQUENCE OF Certificate */
    if(p < end) {
        const uint8_t *cp = NULL;
        if((noxtls_der_expect(&p, end, 0xA0U, &val, &vlen) == 0) || (p != end)) {
            return 0;
        }
        cp = val;
        if((noxtls_der_expect(&cp, &val[vlen], 0x30U, &b->certs, &b->certs_len) == 0) || (cp != &val[vlen])) {
            return 0;
        }
    }
    return ocsp_parse_response_data(b);
}

/**
 * @brief Parse up to OCSP_MAX_RESPONDER_CERTS certificates from the response (borrowed DER).
 * @internal
 *
 * @param[in] b B.
 * @param[in,out] certs Certificates.
 * @param[in,out] count Count.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int ocsp_load_certs(const ocsp_basic_t *b, x509_certificate_t *certs, uint32_t *count)
{
    const uint8_t *p = b->certs;
    const uint8_t *end = NULL;

    *count = 0U;
    if(p == NULL) {
        return 1;
    }
    end = &p[b->certs_len];
    while(p < end) {
        const uint8_t *tlv = NULL;
        uint32_t tlv_len = 0U;
        uint8_t tag = 0U;
        if((noxtls_der_next(&p, end, &tag, NULL, NULL, &tlv, &tlv_len) == 0) || (tag != 0x30U)) {
            return 0;
        }
        if(*count < OCSP_MAX_RESPONDER_CERTS) {
            (void)noxtls_x509_certificate_init(&certs[*count]);
            if(noxtls_x509_certificate_parse_der_nocopy(&certs[*count], tlv, tlv_len) == NOXTLS_RETURN_SUCCESS) {
                *count += 1U;
            } else {
                (void)noxtls_x509_certificate_free(&certs[*count]);
            }
        }
    }
    return 1;
}

/**
 * @brief Current time for freshness checks; 0 when no clock is available.
 * @internal
 *
 * @param[in] params Params.
 * @param[in,out] now Now.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int ocsp_now(const noxtls_ocsp_verify_params_t *params, int64_t *now)
{
    if((params != NULL) && (params->use_verify_time != 0U)) {
        *now = params->verify_time;
        return 1;
    }
    if(noxtls_time_source_configured() == 0) {
        *now = 0;
        return 0;
    }
    *now = (int64_t)noxtls_time_unix_seconds();
    return 1;
}

/**
 * @brief Issuer of @p cert among the response certificates, or @p cert itself when self-signed.
 * @internal
 *
 * @param[in] cert X.509 certificate structure.
 * @param[in] certs Certificates.
 * @param[in] count Count.
 * @return Pointer to the result on success, or NULL on failure.
 */
static const x509_certificate_t *ocsp_find_issuer(const x509_certificate_t *cert,
                                                  const x509_certificate_t *certs, uint32_t count)
{
    uint32_t i = 0U;

    for(i = 0U; i < count; i += 1U) {
        int matched = (noxtls_der_equal(certs[i].subject, certs[i].subject_len, cert->issuer, cert->issuer_len) != 0) ? 1 : 0;
        if(matched != 0) {
            matched = (noxtls_x509_certificate_verify_signature(cert, &certs[i]) == NOXTLS_RETURN_SUCCESS) ? 1 : 0;
        }
        if(matched != 0) {
            return &certs[i];
        }
    }
    int matched2 = (noxtls_der_equal(cert->subject, cert->subject_len, cert->issuer, cert->issuer_len) != 0) ? 1 : 0;
    if(matched2 != 0) {
        matched2 = (noxtls_x509_certificate_verify_signature(cert, cert) == NOXTLS_RETURN_SUCCESS) ? 1 : 0;
    }
    if(matched2 != 0) {
        return cert;
    }
    return NULL;
}

/**
 * @brief RFC 6960 4.2.2.2 delegated responder: issued by the CA, id-kp-OCSPSigning, in validity.
 * @internal
 *
 * @param[in] rcert Rcert.
 * @param[in] issuer Issuer X.509 certificate.
 * @param[in] params Params.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int ocsp_delegate_allowed(const x509_certificate_t *rcert, const x509_certificate_t *issuer,
                                 const noxtls_ocsp_verify_params_t *params)
{
    if(((rcert->ext_flags & X509_EXT_FLAG_EXT_KEY_USAGE) == 0U) ||
       ((rcert->ext_key_usage_bits & X509_EKU_OCSP_SIGNING) == 0U)) {
        return 0;
    }
    if(noxtls_der_equal(rcert->issuer, rcert->issuer_len, issuer->subject, issuer->subject_len) == 0) {
        return 0;
    }
    if(noxtls_x509_certificate_verify_signature(rcert, issuer) != NOXTLS_RETURN_SUCCESS) {
        return 0;
    }
    if((params != NULL) && (params->use_verify_time != 0U)) {
        return (noxtls_x509_certificate_check_validity_at(rcert, params->verify_time) ==
                NOXTLS_RETURN_SUCCESS) ? 1 : 0;
    }
    /* Judged by the current clock; skipped only when there is none. */
    return (noxtls_x509_certificate_check_validity(rcert) == NOXTLS_RETURN_SUCCESS) ? 1 : 0;
}

/**
 * @brief Verify the signature over tbsResponseData with the public key of @p signer.
 * @internal
 *
 * @param[in] b B.
 * @param[in] signer Cryptographic signer handle.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t ocsp_verify_with(const ocsp_basic_t *b, const x509_certificate_t *signer)
{
#if NOXTLS_FEATURE_RSA && NOXTLS_FEATURE_X509_RSASSA_PSS
    static const uint8_t oid_pss[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x0AU };

    if(noxtls_der_equal(b->sig_oid, b->sig_oid_len, oid_pss, (uint32_t)sizeof(oid_pss)) != 0) {
        /* BasicOCSPResponse carries the PSS parameters in its signatureAlgorithm. */
        return noxtls_x509_internal_verify_pss(b->basic, b->basic_len, signer, b->tbs, b->tbs_len,
                                               b->sig, b->sig_len);
    }
#endif
    return noxtls_x509_verify_data(signer, b->sig_oid, b->sig_oid_len, b->tbs, b->tbs_len, b->sig, b->sig_len);
}

/**
 * @brief Verify the response signature against the issuer or a delegated responder.
 * @internal
 *
 * @param[in] b B.
 * @param[in] issuer Issuer X.509 certificate.
 * @param[in] certs Certificates.
 * @param[in] count Count.
 * @param[in] params Params.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int ocsp_verify_signature(const ocsp_basic_t *b, const x509_certificate_t *issuer,
                                 const x509_certificate_t *certs, uint32_t count,
                                 const noxtls_ocsp_verify_params_t *params)
{
    uint32_t i = 0U;

    int matched = (ocsp_responder_id_matches(issuer, b) != 0) ? 1 : 0;
    if(matched != 0) {
        matched = (ocsp_verify_with(b, issuer) == NOXTLS_RETURN_SUCCESS) ? 1 : 0;
    }
    if(matched != 0) {
        return 1;
    }
    for(i = 0U; i < count; i += 1U) {
        int matched2 = (&certs[i] != issuer) ? 1 : 0;
        if(matched2 != 0) {
            matched2 = (ocsp_responder_id_matches(&certs[i], b) != 0) ? 1 : 0;
        }
        if(matched2 != 0) {
            matched2 = (ocsp_delegate_allowed(&certs[i], issuer, params) != 0) ? 1 : 0;
        }
        if(matched2 != 0) {
            matched2 = (ocsp_verify_with(b, &certs[i]) == NOXTLS_RETURN_SUCCESS) ? 1 : 0;
        }
        if(matched2 != 0) {
            return 1;
        }
    }
    return 0;
}

/**
 * @brief Parse OCSP single.
 * @internal
 *
 * @param[in,out] sp Sp.
 * @param[in] send Send.
 * @param[in,out] s S.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int ocsp_parse_single(const uint8_t **sp, const uint8_t *send, ocsp_single_t *s)
{
    const uint8_t *val = NULL;
    const uint8_t *p = NULL;
    const uint8_t *end = NULL;
    const uint8_t *cid = NULL;
    const uint8_t *halg = NULL;
    const uint8_t *q = NULL;
    uint32_t vlen = 0U;
    uint32_t len = 0U;
    uint32_t cid_len = 0U;
    uint32_t halg_len = 0U;

    (void)noxtls_secure_zero(s, sizeof(*s));
    if(noxtls_der_expect(sp, send, 0x30U, &p, &len) == 0) {
        return 0;
    }
    end = &p[len];

    /* CertID SEQUENCE { hashAlgorithm, issuerNameHash, issuerKeyHash, serialNumber } */
    if(noxtls_der_expect(&p, end, 0x30U, &cid, &cid_len) == 0) {
        return 0;
    }
    q = cid;
    if(noxtls_der_expect(&q, &cid[cid_len], 0x30U, &halg, &halg_len) == 0) {
        return 0;
    }
    val = halg;
    if(noxtls_der_expect(&val, &halg[halg_len], 0x06U, &s->hash_oid, &s->hash_oid_len) == 0) {
        return 0;
    }
    if(noxtls_der_expect(&q, &cid[cid_len], 0x04U, &s->name_hash, &s->name_hash_len) == 0) {
        return 0;
    }
    if(noxtls_der_expect(&q, &cid[cid_len], 0x04U, &s->key_hash, &s->key_hash_len) == 0) {
        return 0;
    }
    if(noxtls_der_expect(&q, &cid[cid_len], 0x02U, &s->serial, &s->serial_len) == 0) {
        return 0;
    }
    if(q != &cid[cid_len]) {
        return 0;
    }
    /* certStatus: [0] good (0x80), [1] revoked (0xA1), [2] unknown (0x82) */
    if(noxtls_der_next(&p, end, &s->status_tag, &s->status, &s->status_len, NULL, NULL) == 0) {
        return 0;
    }
    if(noxtls_der_expect(&p, end, 0x18U, &val, &vlen) == 0) {
        return 0;
    }
    if(ocsp_parse_generalized_time(val, vlen, &s->this_update) == 0) {
        return 0;
    }
    /* Optional nextUpdate [0] EXPLICIT GeneralizedTime */
    if((p < end) && (*p == 0xA0U)) {
        const uint8_t *nu = NULL;
        uint32_t nu_len = 0U;
        if(noxtls_der_expect(&p, end, 0xA0U, &val, &vlen) == 0) {
            return 0;
        }
        q = val;
        if(noxtls_der_expect(&q, &val[vlen], 0x18U, &nu, &nu_len) == 0) {
            return 0;
        }
        if(q != &val[vlen]) {
            return 0;
        }
        if(ocsp_parse_generalized_time(nu, nu_len, &s->next_update) == 0) {
            return 0;
        }
        s->has_next_update = 1;
    }
    /* Optional singleExtensions [1] EXPLICIT SEQUENCE */
    if(p < end) {
        if((noxtls_der_expect(&p, end, 0xA1U, &val, &vlen) == 0) || (p != end)) {
            return 0;
        }
    }
    return 1;
}

/**
 * @brief Handle OCSP certid matches.
 * @internal
 *
 * @param[in] s S.
 * @param[in] cert X.509 certificate structure.
 * @param[in] issuer Issuer X.509 certificate.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int ocsp_certid_matches(const ocsp_single_t *s, const x509_certificate_t *cert,
                               const x509_certificate_t *issuer)
{
    noxtls_hash_algos_t algo = NOXTLS_HASH_SHA_256;
    uint32_t h_len = 0U;
    uint8_t exp_name[64];
    uint8_t exp_key[64];

    if(ocsp_hash_oid_to_algo(s->hash_oid, s->hash_oid_len, &algo, &h_len) == 0) {
        return 0;
    }
    if(s->name_hash_len != h_len) {
        return 0;
    }
    if(s->key_hash_len != h_len) {
        return 0;
    }
    if(ocsp_serial_equal(s->serial, s->serial_len, cert->serial_number, cert->serial_number_len) == 0) {
        return 0;
    }
    if(ocsp_hash_name(algo, issuer->subject, issuer->subject_len, exp_name) == 0) {
        return 0;
    }
    if(ocsp_hash_two_parts(algo, issuer->public_key, issuer->public_key_len, NULL, 0U, exp_key) == 0) {
        return 0;
    }
    int matched = (noxtls_ct_memcmp(exp_name, s->name_hash, (size_t)h_len) == 0) ? 1 : 0;
    if(matched != 0) {
        matched = (noxtls_ct_memcmp(exp_key, s->key_hash, (size_t)h_len) == 0) ? 1 : 0;
    }
    return matched;
}

/**
 * @brief RevokedInfo ::= SEQUENCE { revocationTime, revocationReason [0] EXPLICIT OPTIONAL }
 * @internal
 *
 * @param[in] s S.
 * @param[out] result Result.
 */
static void ocsp_fill_revoked(const ocsp_single_t *s, noxtls_ocsp_result_t *result)
{
    const uint8_t *p = s->status;
    const uint8_t *end = &s->status[s->status_len];
    const uint8_t *val = NULL;
    uint32_t vlen = 0U;
    int64_t when = 0;

    if(noxtls_der_expect(&p, end, 0x18U, &val, &vlen) == 0) {
        return;
    }
    if(ocsp_parse_generalized_time(val, vlen, &when) == 0) {
        return;
    }
    result->revocation_time = when;
    if(p < end) {
        const uint8_t *r = NULL;
        const uint8_t *reason = NULL;
        uint32_t reason_len = 0U;
        if(noxtls_der_expect(&p, end, 0xA0U, &val, &vlen) == 0) {
            return;
        }
        r = val;
        if(noxtls_der_expect(&r, &val[vlen], 0x0AU, &reason, &reason_len) == 0) {
            return;
        }
        if(reason_len == 1U) {
            result->revocation_reason = (int32_t)reason[0];
        }
    }
}

/**
 * @brief Check whether OCSP fresh.
 * @internal
 *
 * @param[in] s S.
 * @param[in] params Params.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int ocsp_is_fresh(const ocsp_single_t *s, const noxtls_ocsp_verify_params_t *params)
{
    int64_t now = 0;

    if((s->has_next_update != 0) && (s->next_update < s->this_update)) {
        return 0;
    }
    if(ocsp_now(params, &now) == 0) {
        return 1;
    }
    if((now < 0) || (s->this_update > (now + OCSP_MAX_SKEW))) {
        return 0;
    }
    if(s->has_next_update != 0) {
        return (now > (s->next_update + OCSP_MAX_SKEW)) ? 0 : 1;
    }
    return ((now - s->this_update) > OCSP_MAX_AGE_NO_NEXT) ? 0 : 1;
}

/**
 * @brief Find the SingleResponse for @p cert and judge it.
 * @internal
 *
 * @param[in] b B.
 * @param[in] cert X.509 certificate structure.
 * @param[in] issuer Issuer X.509 certificate.
 * @param[in] params Params.
 * @param[out] result Result.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t ocsp_check_status(const ocsp_basic_t *b, const x509_certificate_t *cert,
                                         const x509_certificate_t *issuer,
                                         const noxtls_ocsp_verify_params_t *params,
                                         noxtls_ocsp_result_t *result)
{
    const uint8_t *sp = b->responses;
    const uint8_t *send = &b->responses[b->responses_len];

    if((issuer->subject == NULL) || (issuer->public_key == NULL) || (issuer->public_key_len == 0U) ||
       (cert->serial_number == NULL) || (cert->serial_number_len == 0U)) {
        return NOXTLS_RETURN_CERT_VERIFY_FAILED;
    }
    while(sp < send) {
        ocsp_single_t s;
        if(ocsp_parse_single(&sp, send, &s) == 0) {
            break;
        }
        if(ocsp_certid_matches(&s, cert, issuer) == 0) {
            continue;
        }
        result->this_update = s.this_update;
        result->next_update = s.next_update;
        result->has_next_update = (s.has_next_update != 0) ? 1U : 0U;
        {
            int64_t now = 0;
            result->time_not_checked = (ocsp_now(params, &now) == 0) ? 1U : 0U;
        }
        if(s.status_tag == 0xA1U) {
            /* A revocation is final: reported even when the response is stale. */
            result->status = NOXTLS_OCSP_STATUS_REVOKED;
            ocsp_fill_revoked(&s, result);
            return NOXTLS_RETURN_CERT_REVOKED;
        }
        if((s.status_tag != 0x80U) || (s.status_len != 0U)) {
            result->status = NOXTLS_OCSP_STATUS_UNKNOWN;
            return NOXTLS_RETURN_CERT_VERIFY_FAILED;
        }
        if(ocsp_is_fresh(&s, params) == 0) {
            return NOXTLS_RETURN_CERT_VERIFY_FAILED;
        }
        result->status = NOXTLS_OCSP_STATUS_GOOD;
        return NOXTLS_RETURN_SUCCESS;
    }
    return NOXTLS_RETURN_CERT_VERIFY_FAILED;
}

#if NOXTLS_FEATURE_OCSP
static const uint8_t oid_ocsp_nonce[] = { 0x2BU, 0x06U, 0x01U, 0x05U, 0x05U, 0x07U, 0x30U, 0x01U, 0x02U };

/**
 * @brief 1 when responseExtensions carries exactly the expected nonce.
 * @internal
 *
 * @param[in] b B.
 * @param[in] nonce Nonce.
 * @param[in] nonce_len Nonce length.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int ocsp_nonce_matches(const ocsp_basic_t *b, const uint8_t *nonce, uint32_t nonce_len)
{
    const uint8_t *p = b->extensions;
    const uint8_t *end = NULL;
    const uint8_t *list = NULL;
    uint32_t list_len = 0U;

    if(p == NULL) {
        return 0;
    }
    if(noxtls_der_expect(&p, &p[b->extensions_len], 0x30U, &list, &list_len) == 0) {
        return 0;
    }
    p = list;
    end = &list[list_len];
    while(p < end) {
        const uint8_t *ext = NULL;
        const uint8_t *q = NULL;
        const uint8_t *oid = NULL;
        const uint8_t *val = NULL;
        const uint8_t *inner = NULL;
        uint32_t ext_len = 0U;
        uint32_t oid_len = 0U;
        uint32_t val_len = 0U;
        uint32_t inner_len = 0U;
        uint8_t tag = 0U;

        if(noxtls_der_expect(&p, end, 0x30U, &ext, &ext_len) == 0) {
            return 0;
        }
        q = ext;
        if(noxtls_der_expect(&q, &ext[ext_len], 0x06U, &oid, &oid_len) == 0) {
            return 0;
        }
        if(noxtls_der_next(&q, &ext[ext_len], &tag, &val, &val_len, NULL, NULL) == 0) {
            return 0;
        }
        if(tag == 0x01U) {
            if(noxtls_der_next(&q, &ext[ext_len], &tag, &val, &val_len, NULL, NULL) == 0) {
                return 0;
            }
        }
        if(noxtls_der_equal(oid, oid_len, OCSP_OID(oid_ocsp_nonce)) != 0) {
            q = val;
            if(tag != 0x04U) {
                return 0;
            }
            if(noxtls_der_expect(&q, &val[val_len], 0x04U, &inner, &inner_len) == 0) {
                return 0;
            }
            return noxtls_der_equal(inner, inner_len, nonce, nonce_len);
        }
    }
    return 0;
}
#endif /* NOXTLS_FEATURE_OCSP */

/**
 * @brief Parse, authenticate and judge; the caller frees @p certs.
 * @internal
 *
 * @param[in] ocsp_der OCSP DER.
 * @param[in] ocsp_len OCSP length.
 * @param[in] cert X.509 certificate structure.
 * @param[in] issuer_hint Issuer hint.
 * @param[in] params Params.
 * @param[in,out] basic Basic.
 * @param[in,out] certs Certificates.
 * @param[in,out] count Count.
 * @param[in,out] res Res.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t ocsp_verify_parsed(const uint8_t *ocsp_der, uint32_t ocsp_len,
                                          const x509_certificate_t *cert, const x509_certificate_t *issuer_hint,
                                          const noxtls_ocsp_verify_params_t *params, ocsp_basic_t *basic,
                                          x509_certificate_t *certs, uint32_t *count, noxtls_ocsp_result_t *res)
{
    const x509_certificate_t *issuer = issuer_hint;
    const uint8_t *basic_der = NULL;
    uint32_t basic_len = 0U;
    int ok = 0;

    ok = ocsp_parse_outer(ocsp_der, ocsp_len, &basic_der, &basic_len);
    if(ok != 0) {
        ok = ocsp_parse_basic(basic_der, basic_len, basic);
    }
    if(ok != 0) {
        ok = ocsp_load_certs(basic, certs, count);
    }
    if(ok == 0) {
        return NOXTLS_RETURN_CERT_VERIFY_FAILED;
    }
    if(issuer == NULL) {
        issuer = ocsp_find_issuer(cert, certs, *count);
    }
    if(issuer == NULL) {
        return NOXTLS_RETURN_CERT_VERIFY_FAILED;
    }
    if(ocsp_verify_signature(basic, issuer, certs, *count, params) == 0) {
        return NOXTLS_RETURN_CERT_VERIFY_FAILED;
    }
#if NOXTLS_FEATURE_OCSP
    if((params != NULL) && (params->nonce != NULL)) {
        ok = ocsp_nonce_matches(basic, params->nonce, params->nonce_len);
        if(ok == 0) {
            return NOXTLS_RETURN_CERT_VERIFY_FAILED;
        }
    }
#endif
    return ocsp_check_status(basic, cert, issuer, params, res);
}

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
                                                        noxtls_ocsp_result_t *result)
{
    ocsp_basic_t basic;
    noxtls_ocsp_result_t local;
    noxtls_ocsp_result_t *res = (result != NULL) ? result : &local;
    x509_certificate_t certs[OCSP_MAX_RESPONDER_CERTS];
    uint32_t count = 0U;
    uint32_t i = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_CERT_VERIFY_FAILED;

    (void)noxtls_secure_zero(res, sizeof(*res));
    res->revocation_reason = -1;
    if((ocsp_der == NULL) || (ocsp_len == 0U)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if((cert == NULL) || (cert->parsed == 0U)) {
        return NOXTLS_RETURN_CERT_VERIFY_FAILED;
    }
#if !NOXTLS_FEATURE_OCSP
    if((params != NULL) && (params->nonce != NULL)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
#endif
    (void)noxtls_secure_zero(&basic, sizeof(basic));
    (void)noxtls_secure_zero(certs, sizeof(certs));

    rc = ocsp_verify_parsed(ocsp_der, ocsp_len, cert, issuer_hint, params, &basic, certs, &count, res);

    for(i = 0U; i < count; i += 1U) {
        (void)noxtls_x509_certificate_free(&certs[i]);
    }
    return rc;
}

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
                                            noxtls_ocsp_result_t *result)
{
    if(result != NULL) {
        (void)noxtls_secure_zero(result, sizeof(*result));
        result->revocation_reason = -1;
    }
    if((ocsp_der == NULL) || (cert == NULL) || (issuer == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(cert->parsed == 0U) {
        return NOXTLS_RETURN_CERT_VERIFY_FAILED;
    }
    if(issuer->parsed == 0U) {
        return NOXTLS_RETURN_CERT_VERIFY_FAILED;
    }
    if(noxtls_der_equal(cert->issuer, cert->issuer_len, issuer->subject, issuer->subject_len) == 0) {
        return NOXTLS_RETURN_CERT_VERIFY_FAILED;
    }
    if(noxtls_x509_certificate_verify_signature(cert, issuer) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_CERT_VERIFY_FAILED;
    }
    return noxtls_ocsp_verify_response_find_issuer(ocsp_der, ocsp_len, cert, issuer, params, result);
}

#if NOXTLS_FEATURE_OCSP

/**
 * @brief Append @p tag, length and @p body to @p dst. Returns bytes written or 0.
 * @internal
 *
 * @param[out] dst Output buffer.
 * @param[in] cap Maximum capacity of the output buffer in bytes.
 * @param[in] tag Tag.
 * @param[in] body Body.
 * @param[in] body_len Body length.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t ocsp_wrap(uint8_t *dst, uint32_t cap, uint8_t tag, const uint8_t *body, uint32_t body_len)
{
    uint32_t n = 0U;

    if(cap < 2U) {
        return 0U;
    }
    n = noxtls_asn1_put_length(&dst[1], cap - 1U, body_len);
    if((n == 0U) || (body_len > (cap - 1U - n))) {
        return 0U;
    }
    dst[0] = tag;
    noxtls_copy_u8(&dst[1U + n], (size_t)(cap - 1U - n), body, (size_t)body_len);
    return 1U + n + body_len;
}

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
                                          uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    const uint8_t *oid = NULL;
    uint32_t oid_len = 0U;
    uint32_t h_len = 0U;
    uint8_t name_hash[64];
    uint8_t key_hash[64];
    uint8_t a[256];
    uint8_t b[512];
    uint8_t c[512];
    uint32_t n = 0U;
    uint32_t m = 0U;
    uint32_t off = 0U;

    if((cert == NULL) || (issuer == NULL) || (out == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *out_len = 0U;
    int reject = ((cert->parsed == 0U) ||
                  (issuer->parsed == 0U) ||
                  (cert->serial_number == NULL) ||
                  (cert->serial_number_len == 0U) ||
                  (cert->serial_number_len > X509_MAX_SERIAL_SIZE) ||
                  (issuer->public_key == NULL) ||
                  (nonce_len > NOXTLS_OCSP_NONCE_MAX) ||
                  ((nonce == NULL) && (nonce_len != 0U)) ||
                  ((nonce != NULL) && (nonce_len == 0U))) ? 1 : 0;
    if(reject == 0) {
        reject = (noxtls_der_equal(cert->issuer, cert->issuer_len, issuer->subject, issuer->subject_len) == 0) ? 1 : 0;
    }
    if(reject != 0) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(hash_algo == NOXTLS_HASH_SHA1) {
        oid = oid_sha1;
        oid_len = (uint32_t)sizeof(oid_sha1);
        h_len = 20U;
    } else if(hash_algo == NOXTLS_HASH_SHA_256) {
        oid = oid_sha256;
        oid_len = (uint32_t)sizeof(oid_sha256);
        h_len = 32U;
    } else if(hash_algo == NOXTLS_HASH_SHA_384) {
        oid = oid_sha384;
        oid_len = (uint32_t)sizeof(oid_sha384);
        h_len = 48U;
    } else if(hash_algo == NOXTLS_HASH_SHA_512) {
        oid = oid_sha512;
        oid_len = (uint32_t)sizeof(oid_sha512);
        h_len = 64U;
    } else {
        /* MISRA 15.7: final else path */
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    if(ocsp_hash_name(hash_algo, issuer->subject, issuer->subject_len, name_hash) == 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if(ocsp_hash_two_parts(hash_algo, issuer->public_key, issuer->public_key_len, NULL, 0U, key_hash) == 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    /* CertID; every part is bounded, so the fixed buffers cannot overflow. */
    n = ocsp_wrap(a, (uint32_t)sizeof(a), 0x06U, oid, oid_len);
    a[n] = 0x05U;
    a[n + 1U] = 0x00U;
    off = ocsp_wrap(b, (uint32_t)sizeof(b), 0x30U, a, n + 2U);
    off += ocsp_wrap(&b[off], (uint32_t)sizeof(b) - off, 0x04U, name_hash, h_len);
    off += ocsp_wrap(&b[off], (uint32_t)sizeof(b) - off, 0x04U, key_hash, h_len);
    off += ocsp_wrap(&b[off], (uint32_t)sizeof(b) - off, 0x02U, cert->serial_number, cert->serial_number_len);
    n = ocsp_wrap(a, (uint32_t)sizeof(a), 0x30U, b, off);          /* CertID */
    m = ocsp_wrap(b, (uint32_t)sizeof(b), 0x30U, a, n);            /* Request */
    off = ocsp_wrap(c, (uint32_t)sizeof(c), 0x30U, b, m);          /* requestList */
    if(off == 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    if(nonce != NULL) {
        uint32_t k = 0U;
        n = ocsp_wrap(a, (uint32_t)sizeof(a), 0x04U, nonce, nonce_len);
        k = ocsp_wrap(b, (uint32_t)sizeof(b), 0x06U, OCSP_OID(oid_ocsp_nonce));
        k += ocsp_wrap(&b[k], (uint32_t)sizeof(b) - k, 0x04U, a, n);
        n = ocsp_wrap(a, (uint32_t)sizeof(a), 0x30U, b, k);        /* Extension */
        k = ocsp_wrap(b, (uint32_t)sizeof(b), 0x30U, a, n);        /* Extensions */
        off += ocsp_wrap(&c[off], (uint32_t)sizeof(c) - off, 0xA2U, b, k);
    }
    n = ocsp_wrap(b, (uint32_t)sizeof(b), 0x30U, c, off);          /* TBSRequest */
    m = (n != 0U) ? ocsp_wrap(out, out_max, 0x30U, b, n) : 0U;     /* OCSPRequest */
    if(m == 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    *out_len = m;
    return NOXTLS_RETURN_SUCCESS;
}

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
                                                    uint32_t entry, const uint8_t **aia_uri, uint32_t *aia_uri_len)
{
    static const uint8_t oid_aia[] = { 0x2BU, 0x06U, 0x01U, 0x05U, 0x05U, 0x07U, 0x01U, 0x01U };
    /* id-ad-ocsp and id-ad-caIssuers differ only in the last arc. */
    static const uint8_t oid_ad[] = { 0x2BU, 0x06U, 0x01U, 0x05U, 0x05U, 0x07U, 0x30U };
    const uint8_t *p = NULL;
    const uint8_t *end = NULL;
    const uint8_t *list = NULL;
    uint32_t list_len = 0U;
    uint32_t seen = 0U;

    if((cert == NULL) || (aia_uri == NULL) || (aia_uri_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *aia_uri = NULL;
    *aia_uri_len = 0U;
    if((method != NOXTLS_X509_AIA_OCSP) && (method != NOXTLS_X509_AIA_CA_ISSUERS)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    p = cert->extensions;
    if(cert->parsed == 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    if(p == NULL) {
        return NOXTLS_RETURN_FAILED;
    }
    if(noxtls_der_expect(&p, &p[cert->extensions_len], 0x30U, &list, &list_len) == 0) {
        return NOXTLS_RETURN_FAILED;
    }
    p = list;
    end = &list[list_len];
    while(p < end) {
        const uint8_t *ext = NULL;
        const uint8_t *q = NULL;
        const uint8_t *oid = NULL;
        const uint8_t *val = NULL;
        const uint8_t *ads = NULL;
        uint32_t ext_len = 0U;
        uint32_t oid_len = 0U;
        uint32_t val_len = 0U;
        uint32_t ads_len = 0U;
        uint8_t tag = 0U;

        if(noxtls_der_expect(&p, end, 0x30U, &ext, &ext_len) == 0) {
            break;
        }
        q = ext;
        if(noxtls_der_expect(&q, &ext[ext_len], 0x06U, &oid, &oid_len) == 0) {
            continue;
        }
        if(noxtls_der_equal(oid, oid_len, OCSP_OID(oid_aia)) == 0) {
            continue;
        }
        if(noxtls_der_next(&q, &ext[ext_len], &tag, &val, &val_len, NULL, NULL) == 0) {
            continue;
        }
        if(tag == 0x01U) {
            if(noxtls_der_next(&q, &ext[ext_len], &tag, &val, &val_len, NULL, NULL) == 0) {
                continue;
            }
        }
        q = val;
        if(tag != 0x04U) {
            break;
        }
        if(noxtls_der_expect(&q, &val[val_len], 0x30U, &ads, &ads_len) == 0) {
            break;
        }
        q = ads;
        while(q < &ads[ads_len]) {
            const uint8_t *ad = NULL;
            const uint8_t *r = NULL;
            const uint8_t *m_oid = NULL;
            const uint8_t *loc = NULL;
            uint32_t ad_len = 0U;
            uint32_t m_len = 0U;
            uint32_t loc_len = 0U;

            if(noxtls_der_expect(&q, &ads[ads_len], 0x30U, &ad, &ad_len) == 0) {
                return NOXTLS_RETURN_FAILED;
            }
            r = ad;
            if(noxtls_der_expect(&r, &ad[ad_len], 0x06U, &m_oid, &m_len) == 0) {
                return NOXTLS_RETURN_FAILED;
            }
            if(noxtls_der_next(&r, &ad[ad_len], &tag, &loc, &loc_len, NULL, NULL) == 0) {
                return NOXTLS_RETURN_FAILED;
            }
            int matched = ((tag == 0x86U) &&
                           (m_len == ((uint32_t)sizeof(oid_ad) + 1U))) ? 1 : 0;
            if(matched != 0) {
                matched = ((noxtls_der_equal(m_oid, (uint32_t)sizeof(oid_ad), OCSP_OID(oid_ad)) != 0) &&
                           ((uint32_t)m_oid[sizeof(oid_ad)] == method)) ? 1 : 0;
            }
            if(matched != 0) {
                if(seen == entry) {
                    *aia_uri = loc;
                    *aia_uri_len = loc_len;
                    return NOXTLS_RETURN_SUCCESS;
                }
                seen += 1U;
            }
        }
        break;
    }
    return NOXTLS_RETURN_FAILED;
}

#endif /* NOXTLS_FEATURE_OCSP */

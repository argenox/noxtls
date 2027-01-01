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
* File:    noxtls_cms.c
* Summary: Cryptographic Message Syntax SignedData and EnvelopedData (RFC 5652)
*
*****************************************************************************/

#include "noxtls_config.h"

#if NOXTLS_FEATURE_CMS

#include <stddef.h>
#include <stdint.h>

#include "noxtls_common.h"
#include "common/noxtls_memory.h"
#include "noxtls_cms.h"
#include "noxtls_der_read.h"
#include "noxtls_x509_verify_data.h"
#include "asn1.h"
#include "pkc/noxtls_pkc_rng.h"
#include "encryption/aes/noxtls_aes.h"
#if NOXTLS_FEATURE_AES_GCM
#include "encryption/aes/noxtls_aes_gcm.h"
#endif
#if NOXTLS_FEATURE_AES_ECB
#include "encryption/aes/noxtls_aes_keywrap.h"
#endif
#if NOXTLS_FEATURE_RSA
#include "pkc/rsa/noxtls_rsa.h"
#endif
#if NOXTLS_FEATURE_ECC && NOXTLS_FEATURE_ECDH
#include "pkc/ecc/noxtls_ecc.h"
#include "pkc/ecdh/noxtls_ecdh.h"
#endif
#if NOXTLS_FEATURE_SHA1
#include "mdigest/sha1/noxtls_sha1.h"
#endif
#include "mdigest/sha256/noxtls_sha256.h"
#include "mdigest/sha512/noxtls_sha512.h"

#define CMS_OID(oid) (oid), (uint32_t)sizeof(oid)
#define CMS_HDR_MAX   5U
#define CMS_ATTRS_MAX 192U

static const uint8_t oid_data[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x07U, 0x01U };
static const uint8_t oid_signed_data[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x07U, 0x02U };
static const uint8_t oid_content_type[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x09U, 0x03U };
static const uint8_t oid_message_digest[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x09U, 0x04U };
static const uint8_t oid_signing_time[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x09U, 0x05U };
static const uint8_t oid_sha256[] = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x02U, 0x01U };
static const uint8_t oid_sha384[] = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x02U, 0x02U };
static const uint8_t oid_sha512[] = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x02U, 0x03U };

/* ---- Output ------------------------------------------------------------- */

/** In-place DER writer: reserve a header on open, shrink it on close. */
typedef struct
{
    uint8_t *buf;
    uint32_t cap;
    uint32_t len;
    uint8_t err;
} cmsw_t;

/**
 * @brief Handle cmsw raw.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] data Input data buffer.
 * @param[in] n N.
 */
static void cmsw_raw(cmsw_t *w, const uint8_t *data, uint32_t n)
{
    if((w->err != 0U) || (data == NULL) || (n > (w->cap - w->len))) {
        w->err = 1U;
        return;
    }
    noxtls_copy_u8(&w->buf[w->len], (size_t)(w->cap - w->len), data, (size_t)n);
    w->len += n;
}

/**
 * @brief Handle cmsw tlv.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] tag Tag.
 * @param[in] value Value.
 * @param[in] n N.
 */
static void cmsw_tlv(cmsw_t *w, uint8_t tag, const uint8_t *value, uint32_t n)
{
    uint8_t hdr[CMS_HDR_MAX];
    uint32_t hl = noxtls_asn1_put_length(&hdr[1], CMS_HDR_MAX - 1U, n);

    if(hl == 0U) {
        w->err = 1U;
        return;
    }
    hdr[0] = tag;
    cmsw_raw(w, hdr, hl + 1U);
    cmsw_raw(w, value, n);
}

/**
 * @brief Handle cmsw open.
 * @internal
 *
 * @param[in,out] w W.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t cmsw_open(cmsw_t *w)
{
    uint32_t mark = w->len;

    if((w->err != 0U) || ((w->cap - w->len) < CMS_HDR_MAX)) {
        w->err = 1U;
        return mark;
    }
    w->len += CMS_HDR_MAX;
    return mark;
}

/**
 * @brief Handle cmsw close.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] mark Mark.
 * @param[in] tag Tag.
 */
static void cmsw_close(cmsw_t *w, uint32_t mark, uint8_t tag)
{
    uint8_t hdr[CMS_HDR_MAX];
    uint32_t hl = 0U;
    uint32_t content = 0U;

    if(w->err != 0U) {
        return;
    }
    content = w->len - mark - CMS_HDR_MAX;
    hdr[0] = tag;
    hl = noxtls_asn1_put_length(&hdr[1], CMS_HDR_MAX - 1U, content);
    if(hl == 0U) {
        w->err = 1U;
        return;
    }
    hl += 1U;
    if(hl < CMS_HDR_MAX) {
        noxtls_move_u8(&w->buf[mark + hl], (size_t)(w->cap - (mark + hl)), &w->buf[mark + CMS_HDR_MAX],
                       (size_t)content);
    }
    noxtls_copy_u8(&w->buf[mark], (size_t)(w->cap - mark), hdr, (size_t)hl);
    w->len = mark + hl + content;
}

/* ---- Digests ------------------------------------------------------------- */

typedef struct
{
    const uint8_t *oid;
    uint32_t oid_len;
    noxtls_hash_algos_t algo;
    uint32_t len;
} cms_digest_t;

static const cms_digest_t cms_digests[] = {
    { oid_sha256, (uint32_t)sizeof(oid_sha256), NOXTLS_HASH_SHA_256, 32U },
#if NOXTLS_FEATURE_SHA384
    { oid_sha384, (uint32_t)sizeof(oid_sha384), NOXTLS_HASH_SHA_384, 48U },
#endif
#if NOXTLS_FEATURE_SHA512
    { oid_sha512, (uint32_t)sizeof(oid_sha512), NOXTLS_HASH_SHA_512, 64U },
#endif
};
#define CMS_DIGEST_COUNT ((uint32_t)(sizeof(cms_digests) / sizeof(cms_digests[0])))

/**
 * @brief Hash CMS state.
 * @internal
 *
 * @param[in] md Md.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @param[out] out Output buffer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t cms_hash(const cms_digest_t *md, const uint8_t *data, uint32_t len, uint8_t *out)
{
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if(md->algo == NOXTLS_HASH_SHA_256) {
        noxtls_sha_ctx_t ctx;
        rc = noxtls_sha256_init(&ctx, NOXTLS_HASH_SHA_256);
        if((rc == NOXTLS_RETURN_SUCCESS) && (len != 0U)) {
            rc = noxtls_sha256_update(&ctx, data, len);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_sha256_finish(&ctx, out);
        }
#if NOXTLS_FEATURE_SHA384 || NOXTLS_FEATURE_SHA512
    } else {
        noxtls_sha512_ctx_t ctx;
        rc = noxtls_sha512_init(&ctx, md->algo);
        if((rc == NOXTLS_RETURN_SUCCESS) && (len != 0U)) {
            rc = noxtls_sha512_update(&ctx, data, len);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_sha512_finish(&ctx, out);
        }
#endif
    }
    return rc;
}

/* ---- Signing ------------------------------------------------------------- */

/**
 * @brief Attribute ::= SEQUENCE { attrType, SET { one value of @p tag } }
 * @internal
 *
 * @param[out] out Output buffer.
 * @param[in] cap Maximum capacity of the output buffer in bytes.
 * @param[in] oid OID.
 * @param[in] oid_len OID length.
 * @param[in] tag Tag.
 * @param[in] value Value.
 * @param[in] value_len Value length.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t cms_attribute(uint8_t *out, uint32_t cap, const uint8_t *oid, uint32_t oid_len,
                              uint8_t tag, const uint8_t *value, uint32_t value_len)
{
    cmsw_t w = { out, cap, 0U, 0U };
    uint32_t seq = cmsw_open(&w);
    uint32_t set = 0U;

    cmsw_tlv(&w, 0x06U, oid, oid_len);
    set = cmsw_open(&w);
    cmsw_tlv(&w, tag, value, value_len);
    cmsw_close(&w, set, 0x31U);
    cmsw_close(&w, seq, 0x30U);
    return (w.err != 0U) ? 0U : w.len;
}

/**
 * @brief DER SET OF SignedAttributes (tag 0x31), members in DER order. Returns the length or 0.
 * @internal
 *
 * @param[out] out Output buffer.
 * @param[in] cap Maximum capacity of the output buffer in bytes.
 * @param[in] digest Digest.
 * @param[in] digest_len Digest length.
 * @param[in] signing_time Signing time.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t cms_signed_attributes(uint8_t *out, uint32_t cap, const uint8_t *digest, uint32_t digest_len,
                                      const uint8_t *signing_time)
{
    uint8_t attr[3][96];
    uint32_t len[3] = { 0U, 0U, 0U };
    uint32_t n = 0U;
    uint32_t i = 0U;
    uint32_t order[3] = { 0U, 1U, 2U };
    cmsw_t w = { out, cap, 0U, 0U };
    uint32_t set = 0U;

    len[n] = cms_attribute(attr[n], 96U, CMS_OID(oid_content_type), 0x06U, CMS_OID(oid_data));
    n += 1U;
    len[n] = cms_attribute(attr[n], 96U, CMS_OID(oid_message_digest), 0x04U, digest, digest_len);
    n += 1U;
    if(signing_time != NULL) {
        len[n] = cms_attribute(attr[n], 96U, CMS_OID(oid_signing_time), 0x17U, signing_time, 13U);
        n += 1U;
    }
    for(i = 1U; i < n; i += 1U) {
        uint32_t j = i;
        while(j > 0U) {
            const uint8_t *a = attr[order[j - 1U]];
            const uint8_t *b = attr[order[j]];
            uint32_t min = (len[order[j - 1U]] < len[order[j]]) ? len[order[j - 1U]] : len[order[j]];
            uint32_t k = 0U;
            uint32_t t = 0U;
            while((k < min) && (a[k] == b[k])) {
                k += 1U;
            }
            if((k == min) || (a[k] < b[k])) {
                break;
            }
            t = order[j];
            order[j] = order[j - 1U];
            order[j - 1U] = t;
            j -= 1U;
        }
    }
    set = cmsw_open(&w);
    for(i = 0U; i < n; i += 1U) {
        if(len[order[i]] == 0U) {
            return 0U;
        }
        cmsw_raw(&w, attr[order[i]], len[order[i]]);
    }
    cmsw_close(&w, set, 0x31U);
    return (w.err != 0U) ? 0U : w.len;
}

/**
 * @brief Name TLV around the certificate's issuer contents.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] cert X.509 certificate structure.
 */
static void cms_put_issuer_and_serial(cmsw_t *w, const x509_certificate_t *cert)
{
    uint32_t seq = cmsw_open(w);
    cmsw_tlv(w, 0x30U, cert->issuer, cert->issuer_len);
    cmsw_tlv(w, 0x02U, cert->serial_number, cert->serial_number_len);
    cmsw_close(w, seq, 0x30U);
}

/**
 * @brief Encode and write CMS digest algorithm.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] md Md.
 */
static void cms_put_digest_algorithm(cmsw_t *w, const cms_digest_t *md)
{
    uint32_t seq = cmsw_open(w);
    cmsw_tlv(w, 0x06U, md->oid, md->oid_len);
    cmsw_close(w, seq, 0x30U);
}

/**
 * @brief Digest paired with the signer's algorithm, or NULL when CMS does not support it.
 * @internal
 *
 * @param[in] signer Cryptographic signer handle.
 * @return Pointer to the result on success, or NULL on failure.
 */
static const cms_digest_t *cms_digest_for_signer(const noxtls_x509_signer_t *signer)
{
    noxtls_hash_algos_t algo = signer->hash_algo;
    uint32_t a = (uint32_t)signer->alg;
    uint32_t i = 0U;

    if((signer->alg == NOXTLS_X509_SIG_ED25519) ||
       ((a >= (uint32_t)NOXTLS_X509_SIG_ML_DSA_44) && (a <= (uint32_t)NOXTLS_X509_SIG_ML_DSA_87))) {
        algo = NOXTLS_HASH_SHA_512;
    } else if(a > (uint32_t)NOXTLS_X509_SIG_ECDSA_SHA512) {
        return NULL;
    } else {
        /* RSA and ECDSA use the signature hash */
    }
    for(i = 0U; i < CMS_DIGEST_COUNT; i += 1U) {
        if(cms_digests[i].algo == algo) {
            return &cms_digests[i];
        }
    }
    return NULL;
}

/**
 * @brief OID inside the signer's DER AlgorithmIdentifier.
 * @internal
 *
 * @param[in] signer Cryptographic signer handle.
 * @param[out] oid OID.
 * @param[in,out] oid_len OID length.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int cms_signer_oid(const noxtls_x509_signer_t *signer, const uint8_t **oid, uint32_t *oid_len)
{
    const uint8_t *p = signer->alg_id;
    const uint8_t *alg = NULL;
    uint32_t alg_len = 0U;

    if(noxtls_der_expect(&p, &signer->alg_id[signer->alg_id_len], 0x30U, &alg, &alg_len) == 0) {
        return 0;
    }
    p = alg;
    return noxtls_der_expect(&p, &alg[alg_len], 0x06U, oid, oid_len);
}

/**
 * @brief Write a DER ContentInfo holding a SignedData with one signer (RFC 5652).
 *
 * The signer info identifies the certificate by issuer and serial number and carries the
 * content-type and message-digest signed attributes. The digest is the signature hash for RSA
 * and ECDSA and SHA-512 for Ed25519 (RFC 8419) and ML-DSA (RFC 9882). Ed448 and SLH-DSA are
 * not supported. The signature is checked against @p params->signer_cert before returning.
 *
 * @param[in] params Params.
 * @param[in] signer Cryptographic signer handle.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_cms_sign(const noxtls_cms_sign_params_t *params, const noxtls_x509_signer_t *signer,
                                uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    static const uint8_t version_1[] = { 0x02U, 0x01U, 0x01U };
    const cms_digest_t *md = NULL;
    const x509_certificate_t *cert = NULL;
    const uint8_t *sig_oid = NULL;
    uint8_t digest[64];
    uint8_t attrs[CMS_ATTRS_MAX];
    cmsw_t w;
    uint32_t sig_oid_len = 0U;
    uint32_t attrs_len = 0U;
    uint32_t sig_len = 0U;
    uint32_t ci = 0U;
    uint32_t ci_content = 0U;
    uint32_t sd = 0U;
    uint32_t mark = 0U;
    uint32_t mark2 = 0U;
    uint32_t si = 0U;
    uint32_t sig_mark = 0U;
    uint32_t i = 0U;
    noxtls_return_t rc;

    if((params == NULL) || (signer == NULL) || (out == NULL) || (out_len == NULL) ||
       ((params->content == NULL) && (params->content_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    *out_len = 0U;
    cert = params->signer_cert;
    if((cert == NULL) || (cert->parsed == 0U) || (params->extra_cert_count > NOXTLS_CMS_MAX_CERTS) ||
       ((params->extra_cert_count != 0U) && (params->extra_certs == NULL))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    md = cms_digest_for_signer(signer);
    if(md == NULL) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if(cms_signer_oid(signer, &sig_oid, &sig_oid_len) == 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    rc = cms_hash(md, params->content, params->content_len, digest);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    attrs_len = cms_signed_attributes(attrs, CMS_ATTRS_MAX, digest, md->len, params->signing_time);
    if(attrs_len < 2U) {
        return NOXTLS_RETURN_FAILED;
    }

    w.buf = out;
    w.cap = out_max;
    w.len = 0U;
    w.err = 0U;
    ci = cmsw_open(&w);
    cmsw_tlv(&w, 0x06U, CMS_OID(oid_signed_data));
    ci_content = cmsw_open(&w);
    sd = cmsw_open(&w);
    cmsw_raw(&w, version_1, (uint32_t)sizeof(version_1));
    mark = cmsw_open(&w);
    cms_put_digest_algorithm(&w, md);
    cmsw_close(&w, mark, 0x31U);
    mark = cmsw_open(&w);                       /* encapContentInfo */
    cmsw_tlv(&w, 0x06U, CMS_OID(oid_data));
    if(params->detached == 0U) {
        mark2 = cmsw_open(&w);
        if(params->content_len != 0U) {
            cmsw_tlv(&w, 0x04U, params->content, params->content_len);
        } else {
            static const uint8_t empty_octets[] = { 0x04U, 0x00U };
            cmsw_raw(&w, empty_octets, (uint32_t)sizeof(empty_octets));
        }
        cmsw_close(&w, mark2, 0xA0U);
    }
    cmsw_close(&w, mark, 0x30U);
    if(params->omit_certificates == 0U) {
        mark = cmsw_open(&w);
        cmsw_raw(&w, cert->raw_data, cert->raw_data_len);
        for(i = 0U; i < params->extra_cert_count; i += 1U) {
            if((params->extra_certs[i] == NULL) || (params->extra_certs[i]->raw_data == NULL)) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            cmsw_raw(&w, params->extra_certs[i]->raw_data, params->extra_certs[i]->raw_data_len);
        }
        cmsw_close(&w, mark, 0xA0U);
    }
    mark = cmsw_open(&w);                       /* signerInfos */
    si = cmsw_open(&w);
    cmsw_raw(&w, version_1, (uint32_t)sizeof(version_1));
    cms_put_issuer_and_serial(&w, cert);
    cms_put_digest_algorithm(&w, md);
    mark2 = w.len;
    cmsw_raw(&w, attrs, attrs_len);
    if(w.err == 0U) {
        w.buf[mark2] = 0xA0U;                   /* signedAttrs [0] IMPLICIT */
    }
    cmsw_raw(&w, signer->alg_id, signer->alg_id_len);
    sig_mark = cmsw_open(&w);
    if(w.err != 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    rc = noxtls_x509_signer_sign(signer, attrs, attrs_len, &w.buf[w.len], w.cap - w.len, &sig_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    /* Fail closed when the key does not belong to signer_cert. */
    rc = noxtls_x509_verify_data(cert, sig_oid, sig_oid_len, attrs, attrs_len, &w.buf[w.len], sig_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    w.len += sig_len;
    cmsw_close(&w, sig_mark, 0x04U);
    cmsw_close(&w, si, 0x30U);
    cmsw_close(&w, mark, 0x31U);
    cmsw_close(&w, sd, 0x30U);
    cmsw_close(&w, ci_content, 0xA0U);
    cmsw_close(&w, ci, 0x30U);
    if(w.err != 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    *out_len = w.len;
    return NOXTLS_RETURN_SUCCESS;
}

/* ---- Verification -------------------------------------------------------- */

typedef struct
{
    const uint8_t *content_type;
    uint32_t content_type_len;
    const uint8_t *content;         /* NULL when detached */
    uint32_t content_len;
    const uint8_t *certs;           /* certificates [0] contents, or NULL */
    uint32_t certs_len;
    const uint8_t *crls;            /* crls [1] contents, or NULL */
    uint32_t crls_len;
    const uint8_t *digest_algs;     /* digestAlgorithms SET contents */
    uint32_t digest_algs_len;
    uint32_t version;
    const uint8_t *signer_infos;
    uint32_t signer_infos_len;
} cms_signed_data_t;

typedef struct
{
    uint32_t version;
    const uint8_t *md_oid;          /* digestAlgorithm OID contents */
    uint32_t md_oid_len;
    const uint8_t *issuer;          /* Name contents, or NULL when identified by key id */
    uint32_t issuer_len;
    const uint8_t *serial;
    uint32_t serial_len;
    const uint8_t *key_id;
    uint32_t key_id_len;
    const cms_digest_t *md;         /* NULL: unsupported digest */
    const uint8_t *attrs;           /* signedAttrs TLV ([0]), or NULL */
    uint32_t attrs_len;
    const uint8_t *attrs_val;
    uint32_t attrs_val_len;
    const uint8_t *sig_oid;
    uint32_t sig_oid_len;
    const uint8_t *sig;
    uint32_t sig_len;
} cms_signer_info_t;

/**
 * @brief Value of a one-octet version INTEGER, or 0 when it is anything else.
 * @internal
 *
 * @param[in,out] p P.
 * @param[in] end Pointer one past the end of the input buffer.
 * @param[in,out] version Version.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int cms_version(const uint8_t **p, const uint8_t *end, uint32_t *version)
{
    const uint8_t *val = NULL;
    uint32_t len = 0U;

    if((noxtls_der_expect(p, end, 0x02U, &val, &len) == 0) || (len != 1U)) {
        return 0;
    }
    *version = (uint32_t)val[0];
    return 1;
}

/**
 * @brief Parse CMS signed data.
 * @internal
 *
 * @param[in] cms CMS.
 * @param[in] cms_len CMS length.
 * @param[in,out] sd Sd.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int cms_parse_signed_data(const uint8_t *cms, uint32_t cms_len, cms_signed_data_t *sd)
{
    const uint8_t *p = cms;
    const uint8_t *end = &cms[cms_len];
    const uint8_t *val = NULL;
    const uint8_t *q = NULL;
    const uint8_t *encap = NULL;
    uint32_t len = 0U;
    uint32_t encap_len = 0U;

    (void)noxtls_secure_zero(sd, sizeof(*sd));
    if((noxtls_der_expect(&p, end, 0x30U, &val, &len) == 0) || (p != end)) {
        return 0;
    }
    p = val;
    end = &val[len];
    if(noxtls_der_expect(&p, end, 0x06U, &val, &len) == 0) {
        return 0;
    }
    if(noxtls_der_equal(val, len, CMS_OID(oid_signed_data)) == 0) {
        return 0;
    }
    if(noxtls_der_expect(&p, end, 0xA0U, &val, &len) == 0) {
        return 0;
    }
    if(p != end) {
        return 0;
    }
    p = val;
    end = &val[len];
    if((noxtls_der_expect(&p, end, 0x30U, &val, &len) == 0) || (p != end)) {
        return 0;
    }
    p = val;
    end = &val[len];
    if(cms_version(&p, end, &sd->version) == 0) {
        return 0;
    }
    if(noxtls_der_expect(&p, end, 0x31U, &sd->digest_algs, &sd->digest_algs_len) == 0) {
        return 0;
    }
    if(noxtls_der_expect(&p, end, 0x30U, &encap, &encap_len) == 0) {
        return 0;
    }
    q = encap;
    if(noxtls_der_expect(&q, &encap[encap_len], 0x06U, &sd->content_type, &sd->content_type_len) == 0) {
        return 0;
    }
    if(q < &encap[encap_len]) {
        if((noxtls_der_expect(&q, &encap[encap_len], 0xA0U, &val, &len) == 0) || (q != &encap[encap_len])) {
            return 0;
        }
        q = val;
        if((noxtls_der_expect(&q, &val[len], 0x04U, &sd->content, &sd->content_len) == 0) || (q != &val[len])) {
            return 0;
        }
    }
    if((p < end) && (*p == 0xA0U)) {
        if(noxtls_der_expect(&p, end, 0xA0U, &sd->certs, &sd->certs_len) == 0) {
            return 0;
        }
    }
    if((p < end) && (*p == 0xA1U)) {             /* crls: not used */
        if(noxtls_der_expect(&p, end, 0xA1U, &sd->crls, &sd->crls_len) == 0) {
            return 0;
        }
    }
    return ((noxtls_der_expect(&p, end, 0x31U, &sd->signer_infos, &sd->signer_infos_len) != 0) &&
            (p == end)) ? 1 : 0;
}

/**
 * @brief Parse CMS signer info.
 * @internal
 *
 * @param[in,out] sp Sp.
 * @param[in] send Send.
 * @param[in,out] si Si.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int cms_parse_signer_info(const uint8_t **sp, const uint8_t *send, cms_signer_info_t *si)
{
    const uint8_t *p = NULL;
    const uint8_t *end = NULL;
    const uint8_t *val = NULL;
    const uint8_t *q = NULL;
    const uint8_t *oid = NULL;
    uint32_t len = 0U;
    uint32_t oid_len = 0U;
    uint32_t i = 0U;
    uint8_t tag = 0U;

    (void)noxtls_secure_zero(si, sizeof(*si));
    if(noxtls_der_expect(sp, send, 0x30U, &p, &len) == 0) {
        return 0;
    }
    end = &p[len];
    if(cms_version(&p, end, &si->version) == 0) {
        return 0;
    }
    if(noxtls_der_next(&p, end, &tag, &val, &len, NULL, NULL) == 0) {
        return 0;
    }
    /* RFC 5652 5.3: the version follows the choice of signer identifier. */
    if(si->version != ((tag == 0x80U) ? 3U : 1U)) {
        return 0;
    }
    if(tag == 0x30U) {                           /* IssuerAndSerialNumber */
        q = val;
        if(noxtls_der_expect(&q, &val[len], 0x30U, &si->issuer, &si->issuer_len) == 0) {
            return 0;
        }
        if(noxtls_der_expect(&q, &val[len], 0x02U, &si->serial, &si->serial_len) == 0) {
            return 0;
        }
    } else if(tag == 0x80U) {                    /* [0] subjectKeyIdentifier */
        si->key_id = val;
        si->key_id_len = len;
    } else {
        /* MISRA 15.7: final else path */
        return 0;
    }
    if(noxtls_der_expect(&p, end, 0x30U, &val, &len) == 0) {
        return 0;
    }
    q = val;
    if(noxtls_der_expect(&q, &val[len], 0x06U, &oid, &oid_len) == 0) {
        return 0;
    }
    si->md_oid = oid;
    si->md_oid_len = oid_len;
    for(i = 0U; i < CMS_DIGEST_COUNT; i += 1U) {
        if(noxtls_der_equal(oid, oid_len, cms_digests[i].oid, cms_digests[i].oid_len) != 0) {
            si->md = &cms_digests[i];
        }
    }
    if((p < end) && (*p == 0xA0U)) {
        if(noxtls_der_next(&p, end, &tag, &si->attrs_val, &si->attrs_val_len, &si->attrs, &si->attrs_len) == 0) {
            return 0;
        }
    }
    if(noxtls_der_expect(&p, end, 0x30U, &val, &len) == 0) {
        return 0;
    }
    q = val;
    if(noxtls_der_expect(&q, &val[len], 0x06U, &si->sig_oid, &si->sig_oid_len) == 0) {
        return 0;
    }
    if(noxtls_der_expect(&p, end, 0x04U, &si->sig, &si->sig_len) == 0) {
        return 0;
    }
    if((p < end) && (*p == 0xA1U)) {             /* unsignedAttrs: not used */
        if(noxtls_der_expect(&p, end, 0xA1U, &val, &len) == 0) {
            return 0;
        }
    }
    return (p == end) ? 1 : 0;
}

/**
 * @brief 1 when digestAlgorithms is well formed (@p oid NULL) or also lists @p oid.
 * @internal
 *
 * @param[in] sd Sd.
 * @param[in] oid OID.
 * @param[in] oid_len OID length.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int cms_digest_listed(const cms_signed_data_t *sd, const uint8_t *oid, uint32_t oid_len)
{
    const uint8_t *p = sd->digest_algs;
    const uint8_t *end = &sd->digest_algs[sd->digest_algs_len];
    int found = (oid == NULL) ? 1 : 0;

    while(p < end) {
        const uint8_t *alg = NULL;
        const uint8_t *q = NULL;
        const uint8_t *id = NULL;
        uint32_t alg_len = 0U;
        uint32_t id_len = 0U;

        if(noxtls_der_expect(&p, end, 0x30U, &alg, &alg_len) == 0) {
            return 0;
        }
        q = alg;
        if(noxtls_der_expect(&q, &alg[alg_len], 0x06U, &id, &id_len) == 0) {
            return 0;
        }
        if((oid != NULL) && (noxtls_der_equal(id, id_len, oid, oid_len) != 0)) {
            found = 1;
        }
    }
    return found;
}

/**
 * @brief Consistency of the whole SignedData, checked before any signature: the versions of RFC 5652 5.1 and 5.3, each signer's digest listed in digestAlgorithms, and SHA-512 with Ed25519 (RFC 8419).
 * @internal
 *
 * @param[in] sd Sd.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int cms_check_structure(const cms_signed_data_t *sd)
{
    static const uint8_t ed25519[] = { 0x2BU, 0x65U, 0x70U };
    const uint8_t *p = sd->signer_infos;
    const uint8_t *end = &sd->signer_infos[sd->signer_infos_len];
    uint32_t version = 1U;
    uint8_t tag = 0U;

    if(noxtls_der_equal(sd->content_type, sd->content_type_len, CMS_OID(oid_data)) == 0) {
        version = 3U;
    }
    if(cms_digest_listed(sd, NULL, 0U) == 0) {
        return 0;
    }
    while(p < end) {
        cms_signer_info_t si;
        if(cms_parse_signer_info(&p, end, &si) == 0) {
            return 0;
        }
        if(cms_digest_listed(sd, si.md_oid, si.md_oid_len) == 0) {
            return 0;
        }
        if((noxtls_der_equal(si.sig_oid, si.sig_oid_len, CMS_OID(ed25519)) != 0) &&
           ((si.md == NULL) || (si.md->algo != NOXTLS_HASH_SHA_512))) {
            return 0;
        }
        if((si.version == 3U) && (version < 3U)) {
            version = 3U;
        }
    }
    /* Attribute certificates [1] and [2] and other formats [3] raise the version. */
    p = sd->certs;
    end = (p != NULL) ? &p[sd->certs_len] : NULL;
    while((p != NULL) && (p < end)) {
        uint32_t needed = 0U;
        if(noxtls_der_next(&p, end, &tag, NULL, NULL, NULL, NULL) == 0) {
            return 0;
        }
        needed = (tag == 0xA3U) ? 5U : ((tag == 0xA2U) ? 4U : ((tag == 0xA1U) ? 3U : 1U));
        version = (needed > version) ? needed : version;
    }
    p = sd->crls;
    end = (p != NULL) ? &p[sd->crls_len] : NULL;
    while((p != NULL) && (p < end)) {
        if(noxtls_der_next(&p, end, &tag, NULL, NULL, NULL, NULL) == 0) {
            return 0;
        }
        version = (tag == 0xA1U) ? 5U : version;
    }
    return (sd->version == version) ? 1 : 0;
}

/**
 * @brief Signature OID to verify with. Only the algorithms documented for CMS are accepted; rsaEncryption takes its hash from the digestAlgorithm.
 * @internal
 *
 * @param[in] si Si.
 * @param[in,out] rsa_oid RSA OID.
 * @param[out] oid OID.
 * @param[in,out] oid_len OID length.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int cms_signature_oid(const cms_signer_info_t *si, uint8_t rsa_oid[9], const uint8_t **oid,
                             uint32_t *oid_len)
{
    static const uint8_t pkcs1[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U };
    static const uint8_t ecdsa[] = { 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x04U, 0x03U };
    static const uint8_t nist[] = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x03U };
    static const uint8_t ed25519[] = { 0x2BU, 0x65U, 0x70U };
    const uint8_t *s = si->sig_oid;
    uint32_t n = si->sig_oid_len;
    uint8_t last = 0U;

    *oid = s;
    *oid_len = n;
    if(n == 0U) {
        return 0;
    }
    last = s[n - 1U];
    int matched = (n == 9U) ? 1 : 0;
    if(matched != 0) {
        matched = (noxtls_der_equal(s, 8U, CMS_OID(pkcs1)) != 0) ? 1 : 0;
    }
    if(matched != 0) {
        if((last >= 0x0BU) && (last <= 0x0DU)) {
            return 1;
        }
        if(last != 0x01U) {
            return 0;
        }
        noxtls_copy_u8(rsa_oid, 9U, pkcs1, sizeof(pkcs1));
        rsa_oid[8] = (si->md->algo == NOXTLS_HASH_SHA_256) ? 0x0BU :
                     ((si->md->algo == NOXTLS_HASH_SHA_384) ? 0x0CU : 0x0DU);
        *oid = rsa_oid;
        return 1;
    }
    int matched2 = (n == 8U) ? 1 : 0;
    if(matched2 != 0) {
        matched2 = (noxtls_der_equal(s, 7U, CMS_OID(ecdsa)) != 0) ? 1 : 0;
    }
    if(matched2 != 0) {
        return ((last >= 0x02U) && (last <= 0x04U)) ? 1 : 0;
    }
    int matched3 = (n == 9U) ? 1 : 0;
    if(matched3 != 0) {
        matched3 = (noxtls_der_equal(s, 8U, CMS_OID(nist)) != 0) ? 1 : 0;
    }
    if(matched3 != 0) {
        return ((last >= 0x11U) && (last <= 0x13U)) ? 1 : 0;
    }
    return noxtls_der_equal(s, n, CMS_OID(ed25519));
}

/**
 * @brief Check content-type and message-digest and pick up signingTime.
 * @internal
 *
 * @param[in] sd Sd.
 * @param[in] si Si.
 * @param[in] digest Digest.
 * @param[in,out] res Res.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int cms_check_attributes(const cms_signed_data_t *sd, const cms_signer_info_t *si,
                                const uint8_t *digest, noxtls_cms_result_t *res)
{
    const uint8_t *p = si->attrs_val;
    const uint8_t *end = &si->attrs_val[si->attrs_val_len];
    uint32_t type_seen = 0U;
    uint32_t digest_seen = 0U;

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
        q = set;
        if(noxtls_der_next(&q, &set[set_len], &tag, &val, &val_len, NULL, NULL) == 0) {
            return 0;
        }
        if(noxtls_der_equal(oid, oid_len, CMS_OID(oid_content_type)) != 0) {
            int reject = ((q != &set[set_len]) ||
                          (tag != 0x06U)) ? 1 : 0;
            if(reject == 0) {
                reject = (noxtls_der_equal(val, val_len, sd->content_type, sd->content_type_len) == 0) ? 1 : 0;
            }
            if(reject != 0) {
                return 0;
            }
            type_seen += 1U;
        } else if(noxtls_der_equal(oid, oid_len, CMS_OID(oid_message_digest)) != 0) {
            int reject2 = ((q != &set[set_len]) ||
                           (tag != 0x04U)) ? 1 : 0;
            if(reject2 == 0) {
                reject2 = (noxtls_der_equal(val, val_len, digest, si->md->len) == 0) ? 1 : 0;
            }
            if(reject2 != 0) {
                return 0;
            }
            digest_seen += 1U;
        } else if(noxtls_der_equal(oid, oid_len, CMS_OID(oid_signing_time)) != 0) {
            res->signing_time = val;
            res->signing_time_len = val_len;
        } else {
            /* other attributes are covered by the signature but not interpreted */
        }
    }
    return ((type_seen == 1U) && (digest_seen == 1U)) ? 1 : 0;
}

/**
 * @brief Handle CMS certificate matches.
 * @internal
 *
 * @param[in] cert X.509 certificate structure.
 * @param[in] si Si.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int cms_cert_matches(const x509_certificate_t *cert, const cms_signer_info_t *si)
{
    if(si->issuer != NULL) {
        int matched = (noxtls_der_equal(cert->issuer, cert->issuer_len, si->issuer, si->issuer_len) != 0) ? 1 : 0;
        if(matched != 0) {
            matched = (noxtls_der_equal(cert->serial_number, cert->serial_number_len,
                        si->serial, si->serial_len) != 0) ? 1 : 0;
        }
        return matched;
    }
    return noxtls_der_equal(cert->subject_key_id, cert->subject_key_id_len, si->key_id, si->key_id_len);
}

/**
 * @brief Verify one SignerInfo with the public key of @p cert.
 * @internal
 *
 * @param[in] sd Sd.
 * @param[in] si Si.
 * @param[in] cert X.509 certificate structure.
 * @param[in] content Content.
 * @param[in] content_len Content length.
 * @param[in] allow_no_attrs Allow no attrs.
 * @param[in,out] res Res.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t cms_verify_with(const cms_signed_data_t *sd, const cms_signer_info_t *si,
                                       const x509_certificate_t *cert, const uint8_t *content,
                                       uint32_t content_len, uint8_t allow_no_attrs, noxtls_cms_result_t *res)
{
    uint8_t rsa_oid[9];
    uint8_t digest[64];
    const uint8_t *oid = NULL;
    uint8_t *signed_set = NULL;
    uint32_t oid_len = 0U;
    noxtls_return_t rc;

    if(((cert->ext_flags & X509_EXT_FLAG_KEY_USAGE) != 0U) &&
       (((uint32_t)cert->key_usage_bits &
         (X509_KEY_USAGE_DIGITAL_SIGNATURE | X509_KEY_USAGE_NON_REPUDIATION)) == 0U)) {
        return NOXTLS_RETURN_CERT_VERIFY_FAILED;
    }
    if(si->md == NULL) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if(cms_signature_oid(si, rsa_oid, &oid, &oid_len) == 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if(si->attrs == NULL) {
        /* The signature then covers the bare content, which cannot be told apart from the
         * signed attributes of another message by the same key. */
        if(allow_no_attrs == 0U) {
            return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
        }
        /* Without signed attributes the content type must be id-data (RFC 5652 5.3). */
        if(noxtls_der_equal(sd->content_type, sd->content_type_len, CMS_OID(oid_data)) == 0) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        return noxtls_x509_verify_data(cert, oid, oid_len, content, content_len, si->sig, si->sig_len);
    }
    rc = cms_hash(si->md, content, content_len, digest);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    if(cms_check_attributes(sd, si, digest, res) == 0) {
        return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
    }
    /* The signature covers the attributes encoded as SET OF, not with the [0] tag. */
    signed_set = (uint8_t *)NOXTLS_MALLOC(si->attrs_len);
    if(signed_set == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    noxtls_copy_u8(signed_set, (size_t)si->attrs_len, si->attrs, (size_t)si->attrs_len);
    signed_set[0] = 0x31U;
    rc = noxtls_x509_verify_data(cert, oid, oid_len, signed_set, si->attrs_len, si->sig, si->sig_len);
    (void)noxtls_free(signed_set);
    return rc;
}

/**
 * @brief Path-validate the embedded signer certificate, using the other certificates as intermediates.
 * @internal
 *
 * @param[in] sd Sd.
 * @param[in] signer Cryptographic signer handle.
 * @param[in] policy X.509 certificate verification policy.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t cms_check_trust(const cms_signed_data_t *sd, const x509_certificate_t *signer,
                                       const noxtls_x509_verify_policy_t *policy)
{
    x509_certificate_chain_t chain;
    const uint8_t *p = sd->certs;
    const uint8_t *end = &sd->certs[sd->certs_len];
    uint32_t count = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    (void)noxtls_x509_certificate_chain_init(&chain);
    while((p < end) && (rc == NOXTLS_RETURN_SUCCESS)) {
        const uint8_t *tlv = NULL;
        uint32_t tlv_len = 0U;
        uint8_t tag = 0U;
        if(noxtls_der_next(&p, end, &tag, NULL, NULL, &tlv, &tlv_len) == 0) {
            rc = NOXTLS_RETURN_BAD_DATA;
        } else if((tag == 0x30U) && (tlv != signer->raw_data)) {
            count += 1U;
            rc = (count > NOXTLS_CMS_MAX_CERTS) ? NOXTLS_RETURN_BAD_DATA :
                 noxtls_x509_certificate_chain_add_der_nocopy(&chain, tlv, tlv_len);
        } else {
            /* the signer itself, or another certificate format */
        }
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_x509_verify_cert_with_policy(signer, &chain, policy, NULL);
    }
    (void)noxtls_x509_certificate_chain_free(&chain);
    return rc;
}

/**
 * @brief Try every embedded certificate that the SignerInfo names.
 * @internal
 *
 * @param[in] sd Sd.
 * @param[in] si Si.
 * @param[in] params Params.
 * @param[in] content Content.
 * @param[in] content_len Content length.
 * @param[in,out] res Res.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t cms_verify_embedded(const cms_signed_data_t *sd, const cms_signer_info_t *si,
                                           const noxtls_cms_verify_params_t *params, const uint8_t *content,
                                           uint32_t content_len, noxtls_cms_result_t *res)
{
    const uint8_t *p = sd->certs;
    const uint8_t *end = (p != NULL) ? &p[sd->certs_len] : NULL;
    noxtls_return_t rc = NOXTLS_RETURN_CERT_VERIFY_FAILED;

    while((p != NULL) && (p < end)) {
        const uint8_t *tlv = NULL;
        uint32_t tlv_len = 0U;
        uint8_t tag = 0U;
        x509_certificate_t cert;

        if(noxtls_der_next(&p, end, &tag, NULL, NULL, &tlv, &tlv_len) == 0) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        (void)noxtls_x509_certificate_init(&cert);
        int usable = 0;
        if(tag == 0x30U) {
            if(noxtls_x509_certificate_parse_der_nocopy(&cert, tlv, tlv_len) == NOXTLS_RETURN_SUCCESS) {
                usable = cms_cert_matches(&cert, si);
            }
        }
        if(usable != 0) {
            rc = cms_verify_with(sd, si, &cert, content, content_len, params->allow_missing_signed_attrs, res);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                rc = cms_check_trust(sd, &cert, params->policy);
            }
            if(rc == NOXTLS_RETURN_SUCCESS) {
                res->signer_der = tlv;
                res->signer_der_len = tlv_len;
            }
        }
        (void)noxtls_x509_certificate_free(&cert);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            break;
        }
    }
    return rc;
}

/**
 * @brief Verify a DER SignedData. Succeeds when one SignerInfo verifies and is trusted.
 *
 * SHA-256, SHA-384 and SHA-512 digests with RSA PKCS#1 v1.5, ECDSA, Ed25519 and ML-DSA
 * signatures are accepted. BER indefinite lengths are not. Signed attributes are required unless
 * @p params->allow_missing_signed_attrs is set.
 *
 * NOXTLS_RETURN_BAD_DATA is returned for inconsistent fields: SignedData or SignerInfo version,
 * a signer digest missing from digestAlgorithms, Ed25519 without SHA-512 (RFC 8419), or data other
 * than unsignedAttrs after a signature. NOXTLS_RETURN_CERT_VERIFY_FAILED when the content type is
 * not the expected one. A signer certificate with a key
 * usage extension must allow digitalSignature or nonRepudiation. On failure @p result is zero.
 *
 * @param[in] cms CMS.
 * @param[in] cms_len CMS length.
 * @param[in] params Params.
 * @param[out] result Result.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_cms_verify(const uint8_t *cms, uint32_t cms_len,
                                  const noxtls_cms_verify_params_t *params, noxtls_cms_result_t *result)
{
    cms_signed_data_t sd;
    noxtls_cms_result_t res;
    const uint8_t *content = NULL;
    const uint8_t *p = NULL;
    const uint8_t *expected = NULL;
    uint32_t expected_len = 0U;
    uint32_t content_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_CERT_VERIFY_FAILED;

    if(result != NULL) {
        (void)noxtls_secure_zero(result, sizeof(*result));
    }
    if((cms == NULL) || (params == NULL) || ((params->signer_cert == NULL) && (params->policy == NULL))) {
        return NOXTLS_RETURN_NULL;
    }
    if(cms_len == 0U) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(cms_parse_signed_data(cms, cms_len, &sd) == 0) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(cms_check_structure(&sd) == 0) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    /* Content signed for one purpose must not be taken for another. */
    expected = params->expected_content_type;
    expected_len = params->expected_content_type_len;
    if(expected == NULL) {
        expected = oid_data;
        expected_len = (uint32_t)sizeof(oid_data);
    }
    if(noxtls_der_equal(sd.content_type, sd.content_type_len, expected, expected_len) == 0) {
        return NOXTLS_RETURN_CERT_VERIFY_FAILED;
    }
    /* Exactly one source of content, so a caller never verifies other bytes than it uses. */
    if((sd.content != NULL) == (params->detached_content != NULL)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    content = (sd.content != NULL) ? sd.content : params->detached_content;
    content_len = (sd.content != NULL) ? sd.content_len : params->detached_content_len;

    p = sd.signer_infos;
    while(p < &sd.signer_infos[sd.signer_infos_len]) {
        cms_signer_info_t si;
        if(cms_parse_signer_info(&p, &sd.signer_infos[sd.signer_infos_len], &si) == 0) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        (void)noxtls_secure_zero(&res, sizeof(res));
        if(params->signer_cert != NULL) {
            if(cms_cert_matches(params->signer_cert, &si) != 0) {
                rc = cms_verify_with(&sd, &si, params->signer_cert, content, content_len,
                                     params->allow_missing_signed_attrs, &res);
            }
        } else {
            rc = cms_verify_embedded(&sd, &si, params, content, content_len, &res);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            res.content = content;
            res.content_len = content_len;
            res.content_type = sd.content_type;
            res.content_type_len = sd.content_type_len;
            if(result != NULL) {
                *result = res;
            }
            break;
        }
    }
    return rc;
}

/* ---- EnvelopedData (RFC 5652 6, RFC 3560, RFC 5753) and AuthEnvelopedData ---
 * ---- (RFC 5083, RFC 5084) ------------------------------------------------- */

#if NOXTLS_FEATURE_AES_CBC || NOXTLS_FEATURE_AES_GCM

/** KeyTransRecipientInfo with RSAES-OAEP is available. */
#define CMS_HAVE_KTRI (NOXTLS_FEATURE_RSA && NOXTLS_FEATURE_RSA_OAEP)
/** KeyAgreeRecipientInfo with ephemeral-static ECDH is available (AES key wrap needs ECB). */
#if NOXTLS_FEATURE_ECC && NOXTLS_FEATURE_ECDH && NOXTLS_FEATURE_AES_ECB
#define CMS_HAVE_KARI 1
#else
#define CMS_HAVE_KARI 0
#endif

#define CMS_CEK_MAX      32U
#define CMS_UKM_MAX      128U
#define CMS_SHARED_MAX   192U
#define CMS_CBC_IV_LEN   16U
#define CMS_GCM_IV_LEN   12U
#define CMS_GCM_TAG_LEN  16U

static const uint8_t oid_enveloped_data[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x07U, 0x03U };
/* id-ct-authEnvelopedData 1.2.840.113549.1.9.16.1.23 */
static const uint8_t oid_auth_enveloped_data[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x09U,
                                                   0x10U, 0x01U, 0x17U };
/* aes 2.16.840.1.101.3.4.1.x: CBC 2 / 22 / 42, key wrap 5 / 25 / 45, GCM 6 / 26 / 46 */
static const uint8_t oid_aes_arc[] = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x01U };

/**
 * @brief AES key length of the CBC (@p base 0x02), wrap (0x05) or GCM (0x06) OID, or 0.
 * @internal
 *
 * @param[in] oid OID.
 * @param[in] oid_len OID length.
 * @param[in] base Base.
 * @param[in,out] type Type.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t cms_aes_oid_key_len(const uint8_t *oid, uint32_t oid_len, uint8_t base, noxtls_aes_type_t *type)
{
    uint32_t len = 0U;

    int matched = (oid_len == ((uint32_t)sizeof(oid_aes_arc) + 1U)) ? 1 : 0;
    if(matched != 0) {
        matched = (noxtls_der_equal(oid, (uint32_t)sizeof(oid_aes_arc), CMS_OID(oid_aes_arc)) != 0) ? 1 : 0;
    }
    if(matched != 0) {
        uint32_t arc = (uint32_t)oid[sizeof(oid_aes_arc)];
        if(arc == (uint32_t)base) {
            len = 16U;
            *type = NOXTLS_AES_128_BIT;
        } else if(arc == ((uint32_t)base + 20U)) {
            len = 24U;
            *type = NOXTLS_AES_192_BIT;
        } else if(arc == ((uint32_t)base + 40U)) {
            len = 32U;
            *type = NOXTLS_AES_256_BIT;
        } else {
            /* MISRA 15.7: another AES mode */
        }
    }
    return len;
}

/**
 * @brief AlgorithmIdentifier ::= SEQUENCE { aes-xxx, [OCTET STRING iv | GCMParameters] }
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] base Base.
 * @param[in] key_len Key length.
 * @param[in] iv Iv.
 */
static void cms_put_aes_algorithm(cmsw_t *w, uint8_t base, uint32_t key_len, const uint8_t *iv)
{
    uint8_t oid[sizeof(oid_aes_arc) + 1U];
    uint32_t arc = (uint32_t)base;
    uint32_t seq = cmsw_open(w);

    arc += (key_len == 24U) ? 20U : ((key_len == 32U) ? 40U : 0U);
    noxtls_copy_u8(oid, sizeof(oid), oid_aes_arc, sizeof(oid_aes_arc));
    oid[sizeof(oid_aes_arc)] = (uint8_t)arc;
    cmsw_tlv(w, 0x06U, oid, (uint32_t)sizeof(oid));
    if((iv != NULL) && (base == 0x06U)) {
        /* GCMParameters ::= SEQUENCE { aes-nonce OCTET STRING, aes-ICVlen INTEGER } */
        static const uint8_t icv_len[] = { 0x02U, 0x01U, (uint8_t)CMS_GCM_TAG_LEN };
        uint32_t gcm = cmsw_open(w);
        cmsw_tlv(w, 0x04U, iv, CMS_GCM_IV_LEN);
        cmsw_raw(w, icv_len, (uint32_t)sizeof(icv_len));
        cmsw_close(w, gcm, 0x30U);
    } else if(iv != NULL) {
        cmsw_tlv(w, 0x04U, iv, CMS_CBC_IV_LEN);
    } else {
        /* key wrap: no parameters */
    }
    cmsw_close(w, seq, 0x30U);
}

#if CMS_HAVE_KTRI
static const uint8_t oid_rsaes_oaep[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x07U };
static const uint8_t oid_mgf1[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x08U };

/**
 * @brief Public RSA key of a certificate.
 * @internal
 *
 * @param[in] cert X.509 certificate structure.
 * @param[in,out] key Key.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t cms_rsa_public(const x509_certificate_t *cert, rsa_key_t *key)
{
    const uint8_t *mod = cert->rsa_modulus;
    uint32_t mod_len = cert->rsa_modulus_len;
    uint32_t bits = 0U;

    if((mod == NULL) || (cert->rsa_exponent == NULL)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    while((mod_len > 0U) && (mod[0] == 0U)) {
        mod = &mod[1];
        mod_len -= 1U;
    }
    bits = mod_len * 8U;
    if((bits < 2048U) || (bits > RSA_MAX_KEY_SIZE)) {
        return NOXTLS_RETURN_INVALID_KEY_SIZE;
    }
    return noxtls_rsa_key_init_public(key, (rsa_key_size_t)bits, mod, mod_len,
                                      cert->rsa_exponent, cert->rsa_exponent_len);
}

/**
 * @brief Encode and write CMS key trans.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] cert X.509 certificate structure.
 * @param[in] cek Cek.
 * @param[in] cek_len Cek length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t cms_put_key_trans(cmsw_t *w, const x509_certificate_t *cert,
                                         const uint8_t *cek, uint32_t cek_len)
{
    static const uint8_t version_0[] = { 0x02U, 0x01U, 0x00U };
    rsa_key_t key;
    uint32_t ktri = 0U;
    uint32_t alg = 0U;
    uint32_t params = 0U;
    uint32_t field = 0U;
    uint32_t mgf = 0U;
    uint32_t hash = 0U;
    uint32_t enc = 0U;
    uint32_t enc_len = 0U;
    noxtls_return_t rc;

    ktri = cmsw_open(w);
    cmsw_raw(w, version_0, (uint32_t)sizeof(version_0));
    cms_put_issuer_and_serial(w, cert);
    alg = cmsw_open(w);
    cmsw_tlv(w, 0x06U, CMS_OID(oid_rsaes_oaep));
    params = cmsw_open(w);
    field = cmsw_open(w);                       /* [0] hashAlgorithm */
    hash = cmsw_open(w);
    cmsw_tlv(w, 0x06U, CMS_OID(oid_sha256));
    cmsw_close(w, hash, 0x30U);
    cmsw_close(w, field, 0xA0U);
    field = cmsw_open(w);                       /* [1] maskGenAlgorithm */
    mgf = cmsw_open(w);
    cmsw_tlv(w, 0x06U, CMS_OID(oid_mgf1));
    hash = cmsw_open(w);
    cmsw_tlv(w, 0x06U, CMS_OID(oid_sha256));
    cmsw_close(w, hash, 0x30U);
    cmsw_close(w, mgf, 0x30U);
    cmsw_close(w, field, 0xA1U);
    cmsw_close(w, params, 0x30U);
    cmsw_close(w, alg, 0x30U);

    rc = cms_rsa_public(cert, &key);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    enc = cmsw_open(w);
    if(w->err != 0U) {
        rc = NOXTLS_RETURN_BUFFER_TOO_SMALL;
    } else {
        enc_len = w->cap - w->len;
        rc = noxtls_rsa_oaep_encrypt(&key, NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_256, NULL, 0U, cek, cek_len,
                                     &w->buf[w->len], &enc_len);
    }
    (void)noxtls_rsa_key_free(&key);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        w->len += enc_len;
        cmsw_close(w, enc, 0x04U);
        cmsw_close(w, ktri, 0x30U);
    }
    return rc;
}

/**
 * @brief Hash of an AlgorithmIdentifier's contents used by RSAES-OAEP-params.
 * @internal
 *
 * @param[in] alg Algorithm.
 * @param[in] alg_len Algorithm length.
 * @param[in,out] hash Hash algorithm identifier.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int cms_oaep_hash(const uint8_t *alg, uint32_t alg_len, noxtls_hash_algos_t *hash)
{
    static const uint8_t oid_sha1[] = { 0x2BU, 0x0EU, 0x03U, 0x02U, 0x1AU };
    const uint8_t *p = alg;
    const uint8_t *oid = NULL;
    uint32_t oid_len = 0U;
    uint32_t i = 0U;

    if(noxtls_der_expect(&p, &alg[alg_len], 0x06U, &oid, &oid_len) == 0) {
        return 0;
    }
    if(noxtls_der_equal(oid, oid_len, CMS_OID(oid_sha1)) != 0) {
        *hash = NOXTLS_HASH_SHA1;
        return 1;
    }
    for(i = 0U; i < CMS_DIGEST_COUNT; i += 1U) {
        if(noxtls_der_equal(oid, oid_len, cms_digests[i].oid, cms_digests[i].oid_len) != 0) {
            *hash = cms_digests[i].algo;
            return 1;
        }
    }
    return 0;
}

/**
 * @brief RSAES-OAEP-params: hash and mask generation hash (both default to SHA-1), empty label only.
 * @internal
 *
 * @param[in] p P.
 * @param[in] end Pointer one past the end of the input buffer.
 * @param[in,out] hash Hash algorithm identifier.
 * @param[in,out] mgf_hash Mgf hash.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int cms_oaep_params(const uint8_t *p, const uint8_t *end, noxtls_hash_algos_t *hash,
                           noxtls_hash_algos_t *mgf_hash)
{
    const uint8_t *seq = NULL;
    const uint8_t *se = NULL;
    const uint8_t *field = NULL;
    const uint8_t *val = NULL;
    const uint8_t *q = NULL;
    uint32_t seq_len = 0U;
    uint32_t field_len = 0U;
    uint32_t val_len = 0U;

    *hash = NOXTLS_HASH_SHA1;
    *mgf_hash = NOXTLS_HASH_SHA1;
    if((noxtls_der_expect(&p, end, 0x30U, &seq, &seq_len) == 0) || (p != end)) {
        return 0;
    }
    p = seq;
    se = &seq[seq_len];
    if((p < se) && (*p == 0xA0U)) {
        if(noxtls_der_expect(&p, se, 0xA0U, &field, &field_len) == 0) {
            return 0;
        }
        q = field;
        if(noxtls_der_expect(&q, &field[field_len], 0x30U, &val, &val_len) == 0) {
            return 0;
        }
        if(cms_oaep_hash(val, val_len, hash) == 0) {
            return 0;
        }
    }
    if((p < se) && (*p == 0xA1U)) {
        const uint8_t *oid = NULL;
        const uint8_t *inner = NULL;
        uint32_t oid_len = 0U;
        uint32_t inner_len = 0U;
        if(noxtls_der_expect(&p, se, 0xA1U, &field, &field_len) == 0) {
            return 0;
        }
        q = field;
        if(noxtls_der_expect(&q, &field[field_len], 0x30U, &val, &val_len) == 0) {
            return 0;
        }
        q = val;
        if(noxtls_der_expect(&q, &val[val_len], 0x06U, &oid, &oid_len) == 0) {
            return 0;
        }
        if(noxtls_der_equal(oid, oid_len, CMS_OID(oid_mgf1)) == 0) {
            return 0;
        }
        if(noxtls_der_expect(&q, &val[val_len], 0x30U, &inner, &inner_len) == 0) {
            return 0;
        }
        if(cms_oaep_hash(inner, inner_len, mgf_hash) == 0) {
            return 0;
        }
    }
    return (p == se) ? 1 : 0;                   /* pSourceAlgorithm (a label) is not supported */
}
#endif /* CMS_HAVE_KTRI */

#if CMS_HAVE_KARI
static const uint8_t oid_ec_public_key[] = { 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x02U, 0x01U };
/* dhSinglePass-stdDH-shaNkdf-scheme (RFC 5753 7.1.4) */
static const uint8_t oid_kdf_sha1[] = { 0x2BU, 0x81U, 0x05U, 0x10U, 0x86U, 0x48U, 0x3FU, 0x00U, 0x02U };
static const uint8_t oid_kdf_sha2[] = { 0x2BU, 0x81U, 0x04U, 0x01U, 0x0BU };   /* + 0..3 */

/**
 * @brief KDF hash of a key agreement scheme OID; 0 when unsupported.
 * @internal
 *
 * @param[in] oid OID.
 * @param[in] oid_len OID length.
 * @param[in,out] hash Hash algorithm identifier.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int cms_kdf_of_scheme(const uint8_t *oid, uint32_t oid_len, noxtls_hash_algos_t *hash)
{
    int ok = 0;

#if NOXTLS_FEATURE_SHA1
    if(noxtls_der_equal(oid, oid_len, CMS_OID(oid_kdf_sha1)) != 0) {
        *hash = NOXTLS_HASH_SHA1;
        ok = 1;
    }
#endif
    int matched = (oid_len == ((uint32_t)sizeof(oid_kdf_sha2) + 1U)) ? 1 : 0;
    if(matched != 0) {
        matched = (noxtls_der_equal(oid, (uint32_t)sizeof(oid_kdf_sha2), CMS_OID(oid_kdf_sha2)) != 0) ? 1 : 0;
    }
    if(matched != 0) {
        uint8_t arc = oid[sizeof(oid_kdf_sha2)];
        if(arc == 1U) {
            *hash = NOXTLS_HASH_SHA_256;
            ok = 1;
#if NOXTLS_FEATURE_SHA384
        } else if(arc == 2U) {
            *hash = NOXTLS_HASH_SHA_384;
            ok = 1;
#endif
#if NOXTLS_FEATURE_SHA512
        } else if(arc == 3U) {
            *hash = NOXTLS_HASH_SHA_512;
            ok = 1;
#endif
        } else {
            /* MISRA 15.7: SHA-224 and unknown schemes are not offered */
        }
    }
    return ok;
}

/**
 * @brief ANSI X9.63 KDF over ECC-CMS-SharedInfo (RFC 5753 7.2): derive @p kek_len octets from the shared secret @p z.
 * @internal
 *
 * @param[in] hash Hash algorithm identifier.
 * @param[in] z Z.
 * @param[in] z_len Z length.
 * @param[in] wrap_alg Wrap algorithm.
 * @param[in] wrap_alg_len Wrap algorithm length.
 * @param[in] ukm Ukm.
 * @param[in] ukm_len Ukm length.
 * @param[in,out] kek Kek.
 * @param[in] kek_len Kek length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t cms_kek(noxtls_hash_algos_t hash, const uint8_t *z, uint32_t z_len,
                               const uint8_t *wrap_alg, uint32_t wrap_alg_len,
                               const uint8_t *ukm, uint32_t ukm_len, uint8_t *kek, uint32_t kek_len)
{
    uint8_t input[ECC_MAX_KEY_SIZE + 4U + CMS_SHARED_MAX];
    uint8_t shared[CMS_SHARED_MAX];
    uint8_t digest[64];
    uint8_t bits[4];
    cmsw_t w = { shared, CMS_SHARED_MAX, 0U, 0U };
    uint32_t seq = 0U;
    uint32_t field = 0U;
    uint32_t done = 0U;
    uint32_t counter = 1U;
    uint32_t key_bits = kek_len * 8U;
    uint32_t h_len = 20U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if((ukm_len > CMS_UKM_MAX) || (z_len > ECC_MAX_KEY_SIZE)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    bits[0] = (uint8_t)(key_bits >> 24U);
    bits[1] = (uint8_t)(key_bits >> 16U);
    bits[2] = (uint8_t)(key_bits >> 8U);
    bits[3] = (uint8_t)key_bits;
    seq = cmsw_open(&w);
    cmsw_raw(&w, wrap_alg, wrap_alg_len);
    if(ukm != NULL) {
        field = cmsw_open(&w);
        cmsw_tlv(&w, 0x04U, ukm, ukm_len);
        cmsw_close(&w, field, 0xA0U);
    }
    field = cmsw_open(&w);
    cmsw_tlv(&w, 0x04U, bits, 4U);
    cmsw_close(&w, field, 0xA2U);
    cmsw_close(&w, seq, 0x30U);
    if(w.err != 0U) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if(hash == NOXTLS_HASH_SHA_256) {
        h_len = 32U;
    } else if(hash == NOXTLS_HASH_SHA_384) {
        h_len = 48U;
    } else if(hash == NOXTLS_HASH_SHA_512) {
        h_len = 64U;
    } else {
        /* SHA-1 */
    }
    noxtls_copy_u8(input, sizeof(input), z, (size_t)z_len);
    noxtls_copy_u8(&input[z_len + 4U], sizeof(input) - (size_t)z_len - 4U, shared, (size_t)w.len);
    while((done < kek_len) && (rc == NOXTLS_RETURN_SUCCESS)) {
        uint32_t take = ((kek_len - done) < h_len) ? (kek_len - done) : h_len;
        uint32_t total = z_len + 4U + w.len;
        input[z_len] = 0U;
        input[z_len + 1U] = 0U;
        input[z_len + 2U] = 0U;
        input[z_len + 3U] = (uint8_t)counter;
        if(hash == NOXTLS_HASH_SHA1) {
#if NOXTLS_FEATURE_SHA1
            noxtls_sha_ctx_t ctx;
            rc = noxtls_sha1_init(&ctx, NOXTLS_HASH_SHA1);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                rc = noxtls_sha1_update(&ctx, input, total);
            }
            if(rc == NOXTLS_RETURN_SUCCESS) {
                rc = noxtls_sha1_finish(&ctx, digest);
            }
            (void)noxtls_secure_zero(&ctx, sizeof(ctx));
#else
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
#endif
        } else {
            cms_digest_t md = { NULL, 0U, hash, h_len };
            rc = cms_hash(&md, input, total, digest);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            noxtls_copy_u8(&kek[done], (size_t)(kek_len - done), digest, (size_t)take);
            done += take;
            counter += 1U;
        }
    }
    (void)noxtls_secure_zero(input, sizeof(input));
    (void)noxtls_secure_zero(digest, sizeof(digest));
    return rc;
}

/**
 * @brief The recipient's point as an ECC key; release with cms_ecc_release().
 * @internal
 *
 * @param[in] cert X.509 certificate structure.
 * @param[out] key Key.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t cms_ecc_public(const x509_certificate_t *cert, ecc_key_t **key)
{
    void *raw = NULL;
    uint32_t type = 0U;
    noxtls_return_t rc = noxtls_x509_certificate_get_public_key(cert, &raw, &type);

    *key = NULL;
    if((rc == NOXTLS_RETURN_SUCCESS) && ((raw == NULL) || (type != 2U))) {
        rc = NOXTLS_RETURN_INVALID_PARAM;
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        *key = (ecc_key_t *)raw;
    }
    return rc;
}

/**
 * @brief Handle CMS ECC release.
 * @internal
 *
 * @param[in,out] key Key.
 */
static void cms_ecc_release(ecc_key_t *key)
{
    if(key != NULL) {
        (void)noxtls_ecc_key_free(key);
        (void)noxtls_free(key);
    }
}

/**
 * @brief Encode and write CMS key agree.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] cert X.509 certificate structure.
 * @param[in] cek Cek.
 * @param[in] cek_len Cek length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t cms_put_key_agree(cmsw_t *w, const x509_certificate_t *cert,
                                         const uint8_t *cek, uint32_t cek_len)
{
    static const uint8_t version_3[] = { 0x02U, 0x01U, 0x03U };
    ecc_key_t *peer = NULL;
    ecc_key_t eph;
    uint8_t z[ECC_MAX_KEY_SIZE];
    uint8_t point[(2U * ECC_MAX_KEY_SIZE) + 2U];
    uint8_t kek[CMS_CEK_MAX];
    uint8_t wrapped[CMS_CEK_MAX + NOXTLS_AES_KW_SEMIBLOCK];
    uint8_t wrap_alg[24];
    uint8_t scheme[sizeof(oid_kdf_sha2) + 1U];
    cmsw_t wa = { wrap_alg, (uint32_t)sizeof(wrap_alg), 0U, 0U };
    noxtls_hash_algos_t hash = NOXTLS_HASH_SHA_256;
    uint32_t z_len = (uint32_t)sizeof(z);
    uint32_t size = 0U;
    uint32_t kari = 0U;
    uint32_t mark = 0U;
    uint32_t mark2 = 0U;
    uint32_t alg = 0U;
    uint8_t arc = 1U;
    noxtls_aes_type_t type = NOXTLS_AES_256_BIT;
    noxtls_return_t rc;

    (void)noxtls_secure_zero(&eph, sizeof(eph));
    rc = cms_ecc_public(cert, &peer);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    size = peer->curve->size;
    rc = noxtls_ecc_key_generate(&eph, peer->curve_kind);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_ecdh_compute_shared_secret(&eph, &peer->Q, z, &z_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        if(size > 48U) {
            hash = NOXTLS_HASH_SHA_512;
            arc = 3U;
        } else if(size > 32U) {
            hash = NOXTLS_HASH_SHA_384;
            arc = 2U;
        } else {
            /* SHA-256 */
        }
        /* The wrap key is as strong as the content key. */
        if(cek_len == 16U) {
            type = NOXTLS_AES_128_BIT;
        } else if(cek_len == 24U) {
            type = NOXTLS_AES_192_BIT;
        } else {
            /* AES-256 */
        }
        cms_put_aes_algorithm(&wa, 0x05U, cek_len, NULL);
        rc = cms_kek(hash, z, z_len, wrap_alg, wa.len, NULL, 0U, kek, cek_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_aes_key_wrap(kek, type, cek, cek_len, wrapped);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        point[0] = 0x00U;                       /* BIT STRING unused bits */
        point[1] = 0x04U;
        noxtls_copy_u8(&point[2], sizeof(point) - 2U, eph.Q.x, (size_t)size);
        noxtls_copy_u8(&point[2U + size], sizeof(point) - 2U - (size_t)size, eph.Q.y, (size_t)size);
        noxtls_copy_u8(scheme, sizeof(scheme), oid_kdf_sha2, sizeof(oid_kdf_sha2));
        scheme[sizeof(oid_kdf_sha2)] = arc;

        kari = cmsw_open(w);
        cmsw_raw(w, version_3, (uint32_t)sizeof(version_3));
        mark = cmsw_open(w);                    /* originator [0] EXPLICIT */
        mark2 = cmsw_open(w);                   /* originatorKey [1] */
        alg = cmsw_open(w);
        cmsw_tlv(w, 0x06U, CMS_OID(oid_ec_public_key));
        cmsw_close(w, alg, 0x30U);
        cmsw_tlv(w, 0x03U, point, (2U * size) + 2U);
        cmsw_close(w, mark2, 0xA1U);
        cmsw_close(w, mark, 0xA0U);
        alg = cmsw_open(w);                     /* keyEncryptionAlgorithm */
        cmsw_tlv(w, 0x06U, scheme, (uint32_t)sizeof(scheme));
        cmsw_raw(w, wrap_alg, wa.len);
        cmsw_close(w, alg, 0x30U);
        mark = cmsw_open(w);                    /* recipientEncryptedKeys */
        mark2 = cmsw_open(w);
        cms_put_issuer_and_serial(w, cert);
        cmsw_tlv(w, 0x04U, wrapped, cek_len + NOXTLS_AES_KW_SEMIBLOCK);
        cmsw_close(w, mark2, 0x30U);
        cmsw_close(w, mark, 0x30U);
        cmsw_close(w, kari, 0xA1U);
    }
    (void)noxtls_secure_zero(z, sizeof(z));
    (void)noxtls_secure_zero(kek, sizeof(kek));
    (void)noxtls_ecc_key_free(&eph);
    cms_ecc_release(peer);
    return rc;
}
#endif /* CMS_HAVE_KARI */

#if NOXTLS_FEATURE_AES_CBC
/**
 * @brief AES-CBC with PKCS #7 padding; @p out receives content_len rounded up to the next block.
 * @internal
 *
 * @param[in] cek Cek.
 * @param[in] type Type.
 * @param[in] iv Iv.
 * @param[in] content Content.
 * @param[in] content_len Content length.
 * @param[out] out Output buffer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t cms_encrypt_cbc(const uint8_t *cek, noxtls_aes_type_t type, const uint8_t *iv,
                                       const uint8_t *content, uint32_t content_len, uint8_t *out)
{
    uint8_t tail[16];
    uint32_t full = content_len - (content_len % 16U);
    uint32_t pad = 16U - (content_len % 16U);
    uint32_t i = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if(full != 0U) {
        rc = noxtls_aes_encrypt_cbc(cek, content, full, iv, out, type);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        /* Last block: the remaining octets and PKCS #7 padding. */
        for(i = 0U; i < 16U; i += 1U) {
            tail[i] = (i < (16U - pad)) ? content[full + i] : (uint8_t)pad;
        }
        rc = noxtls_aes_encrypt_cbc(cek, tail, 16U, (full != 0U) ? &out[full - 16U] : iv, &out[full], type);
    }
    (void)noxtls_secure_zero(tail, sizeof(tail));
    return rc;
}

/**
 * @brief CBC decryption and PKCS #7 unpadding. Every failure, including @p cek_bad, does the same work and returns NOXTLS_RETURN_FAILED with @p out wiped, so that the causes cannot be told apart.
 * @internal
 *
 * @param[in] cek Cek.
 * @param[in] type Type.
 * @param[in] iv Iv.
 * @param[in] enc Encode.
 * @param[in] enc_len Encode length.
 * @param[in] cek_bad Cek bad.
 * @param[out] out Output buffer.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t cms_decrypt_cbc(const uint8_t *cek, noxtls_aes_type_t type, const uint8_t *iv,
                                       const uint8_t *enc, uint32_t enc_len, uint32_t cek_bad,
                                       uint8_t *out, uint32_t *out_len)
{
    noxtls_return_t rc = noxtls_aes_decrypt_cbc(cek, enc, enc_len, iv, out, type);
    uint32_t pad = (uint32_t)out[enc_len - 1U];
    uint32_t bad = cek_bad;
    uint32_t keep_len = 0U;
    uint32_t good = 0U;
    uint32_t i = 0U;

    bad |= (rc != NOXTLS_RETURN_SUCCESS) ? 1U : 0U;
    bad |= ((pad == 0U) || (pad > 16U)) ? 1U : 0U;
    for(i = 0U; i < 16U; i += 1U) {
        uint32_t in_pad = (i < pad) ? 1U : 0U;
        bad |= in_pad & (((uint32_t)out[(enc_len - 1U) - i] != pad) ? 1U : 0U);
    }
    good = bad ^ 1U;
    keep_len = enc_len - pad;                   /* meaningless, and unused, when bad */
    for(i = 0U; i < enc_len; i += 1U) {
        uint32_t keep = ((i < keep_len) ? 1U : 0U) & good;
        out[i] &= (uint8_t)(0U - keep);
    }
    *out_len = keep_len & (0U - good);
    return (bad == 0U) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_FAILED;
}
#endif /* NOXTLS_FEATURE_AES_CBC */

#if NOXTLS_FEATURE_AES_GCM
/**
 * @brief GCM decryption of an AuthEnvelopedData; @p attrs is the authAttrs TLV ([1]) or NULL.
 * @internal
 *
 * @param[in] cek Cek.
 * @param[in] type Type.
 * @param[in] nonce Nonce.
 * @param[in] attrs Attrs.
 * @param[in] attrs_len Attrs length.
 * @param[in] enc Encode.
 * @param[in] enc_len Encode length.
 * @param[in] mac Mac.
 * @param[in] cek_bad Cek bad.
 * @param[out] out Output buffer.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t cms_decrypt_gcm(const uint8_t *cek, noxtls_aes_type_t type, const uint8_t *nonce,
                                       const uint8_t *attrs, uint32_t attrs_len,
                                       const uint8_t *enc, uint32_t enc_len, const uint8_t *mac,
                                       uint32_t cek_bad, uint8_t *out, uint32_t *out_len)
{
    uint8_t *aad = NULL;
    noxtls_return_t rc;

    if(attrs != NULL) {
        /* The AAD is the attributes encoded as SET OF, not with the [1] tag (RFC 5083 2.2). */
        aad = (uint8_t *)NOXTLS_MALLOC(attrs_len);
        if(aad == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        noxtls_copy_u8(aad, (size_t)attrs_len, attrs, (size_t)attrs_len);
        aad[0] = 0x31U;
    }
    rc = noxtls_aes_gcm_decrypt(cek, type, nonce, aad, (aad != NULL) ? attrs_len : 0U, enc, enc_len, mac, out);
    if(aad != NULL) {
        (void)noxtls_free(aad);
    }
    if((rc != NOXTLS_RETURN_SUCCESS) || (cek_bad != 0U)) {
        (void)noxtls_secure_zero(out, enc_len);
        return NOXTLS_RETURN_FAILED;
    }
    *out_len = enc_len;
    return NOXTLS_RETURN_SUCCESS;
}
#endif /* NOXTLS_FEATURE_AES_GCM */

/**
 * @brief Build an AuthEnvelopedData (@p gcm 1) or an AES-CBC EnvelopedData (@p gcm 0).
 * @internal
 *
 * @param[in] params Params.
 * @param[in] gcm AES-GCM.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t cms_encrypt_common(const noxtls_cms_encrypt_params_t *params, int gcm,
                                          uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    static const uint8_t version_0[] = { 0x02U, 0x01U, 0x00U };
    static const uint8_t version_2[] = { 0x02U, 0x01U, 0x02U };
    uint8_t cek[CMS_CEK_MAX];
    uint8_t iv[CMS_CBC_IV_LEN];
    uint8_t tag[CMS_GCM_TAG_LEN];
    cmsw_t w;
    uint32_t cek_len = 0U;
    uint32_t ci = 0U;
    uint32_t ci_content = 0U;
    uint32_t ed = 0U;
    uint32_t set = 0U;
    uint32_t eci = 0U;
    uint32_t content = 0U;
    uint32_t enc_len = 0U;
    uint32_t i = 0U;
    int agree = 0;
    noxtls_aes_type_t type = NOXTLS_AES_256_BIT;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if((params == NULL) || (out == NULL) || (out_len == NULL) || (params->recipients == NULL) ||
       ((params->content == NULL) && (params->content_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    *out_len = 0U;
    if((params->recipient_count == 0U) || (params->recipient_count > NOXTLS_CMS_MAX_RECIPIENTS) ||
       (params->content_len > (0xFFFFFFFFU - 32U))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((params->content_key_bits == 0U) || (params->content_key_bits == 256U)) {
        cek_len = 32U;
    } else if(params->content_key_bits == 192U) {
        cek_len = 24U;
        type = NOXTLS_AES_192_BIT;
    } else if(params->content_key_bits == 128U) {
        cek_len = 16U;
        type = NOXTLS_AES_128_BIT;
    } else {
        /* MISRA 15.7: any other value is refused */
        return NOXTLS_RETURN_INVALID_PARAM;
    }
#if !NOXTLS_FEATURE_AES_GCM
    if(gcm != 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
#endif
#if !NOXTLS_FEATURE_AES_CBC
    if(gcm == 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
#endif
    for(i = 0U; i < params->recipient_count; i += 1U) {
        const x509_certificate_t *cert = params->recipients[i];
        uint32_t need = X509_KEY_USAGE_KEY_ENCIPHERMENT;
        if((cert == NULL) || (cert->parsed == 0U)) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        if(cert->ecc_public_key != NULL) {
            need = X509_KEY_USAGE_KEY_AGREEMENT;
            agree = 1;
        }
        if(((cert->ext_flags & X509_EXT_FLAG_KEY_USAGE) != 0U) &&
           (((uint32_t)cert->key_usage_bits & need) == 0U)) {
            return NOXTLS_RETURN_CERT_VERIFY_FAILED;
        }
    }
    int reject = (noxtls_pkc_rng_generate(NOXTLS_PKC_RNG_SLOT_RSA, cek, cek_len * 8U) != NOXTLS_RETURN_SUCCESS) ? 1 : 0;
    if(reject == 0) {
        reject = (noxtls_pkc_rng_generate(NOXTLS_PKC_RNG_SLOT_RSA, iv, (uint32_t)sizeof(iv) * 8U) !=
                  NOXTLS_RETURN_SUCCESS) ? 1 : 0;
    }
    if(reject != 0) {
        (void)noxtls_secure_zero(cek, sizeof(cek));
        return NOXTLS_RETURN_NOT_ENOUGH_ENTROPY;
    }

    w.buf = out;
    w.cap = out_max;
    w.len = 0U;
    w.err = 0U;
    ci = cmsw_open(&w);
    if(gcm != 0) {
        cmsw_tlv(&w, 0x06U, CMS_OID(oid_auth_enveloped_data));
    } else {
        cmsw_tlv(&w, 0x06U, CMS_OID(oid_enveloped_data));
    }
    ci_content = cmsw_open(&w);
    ed = cmsw_open(&w);
    /* RFC 5652 6.1: version 2 when any RecipientInfo is not version 0. RFC 5083 2.1: always 0. */
    cmsw_raw(&w, ((agree != 0) && (gcm == 0)) ? version_2 : version_0, 3U);
    set = cmsw_open(&w);
    for(i = 0U; (i < params->recipient_count) && (rc == NOXTLS_RETURN_SUCCESS); i += 1U) {
        const x509_certificate_t *cert = params->recipients[i];
        if(cert->ecc_public_key != NULL) {
#if CMS_HAVE_KARI
            rc = cms_put_key_agree(&w, cert, cek, cek_len);
#else
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
#endif
        } else {
#if CMS_HAVE_KTRI
            rc = cms_put_key_trans(&w, cert, cek, cek_len);
#else
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
#endif
        }
    }
    cmsw_close(&w, set, 0x31U);
    eci = cmsw_open(&w);
    cmsw_tlv(&w, 0x06U, CMS_OID(oid_data));
    cms_put_aes_algorithm(&w, (gcm != 0) ? 0x06U : 0x02U, cek_len, iv);
    content = cmsw_open(&w);
    enc_len = (gcm != 0) ? params->content_len : ((params->content_len - (params->content_len % 16U)) + 16U);
    if((rc == NOXTLS_RETURN_SUCCESS) && ((w.err != 0U) || ((w.cap - w.len) < enc_len))) {
        rc = NOXTLS_RETURN_BUFFER_TOO_SMALL;
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        if(gcm != 0) {
#if NOXTLS_FEATURE_AES_GCM
            static const uint8_t no_content = 0U;
            rc = noxtls_aes_gcm_encrypt(cek, type, iv, NULL, 0U,
                                        (params->content != NULL) ? params->content : &no_content,
                                        params->content_len, &w.buf[w.len], tag);
#endif
        } else {
#if NOXTLS_FEATURE_AES_CBC
            rc = cms_encrypt_cbc(cek, type, iv, params->content, params->content_len, &w.buf[w.len]);
#endif
        }
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        w.len += enc_len;
        cmsw_close(&w, content, 0x80U);
        cmsw_close(&w, eci, 0x30U);
        if(gcm != 0) {
            cmsw_tlv(&w, 0x04U, tag, CMS_GCM_TAG_LEN);
        }
        cmsw_close(&w, ed, 0x30U);
        cmsw_close(&w, ci_content, 0xA0U);
        cmsw_close(&w, ci, 0x30U);
        if(w.err != 0U) {
            rc = NOXTLS_RETURN_BUFFER_TOO_SMALL;
        }
    }
    (void)noxtls_secure_zero(cek, sizeof(cek));
    if(rc == NOXTLS_RETURN_SUCCESS) {
        *out_len = w.len;
    }
    return rc;
}

/**
 * @brief Build a DER CMS AuthEnvelopedData (RFC 5083) with AES-GCM content encryption (RFC 5084, 96-bit nonce, 128-bit tag).
 *
 * The receiver detects changes of the content, but not who sent it: anyone can encrypt to a
 * certificate. Sign the content (noxtls_cms_sign()) when the origin matters. Needs
 * NOXTLS_FEATURE_AES_GCM. @p out needs about content_len plus 700 octets per recipient.
 *
 * @param[in] params Params.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_CERT_VERIFY_FAILED when a certificate's Key Usage does not allow the operation, NOXTLS_RETURN_BUFFER_TOO_SMALL or another error.
 */
noxtls_return_t noxtls_cms_encrypt(const noxtls_cms_encrypt_params_t *params,
                                   uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    return cms_encrypt_common(params, 1, out, out_max, out_len);
}

/**
 * @brief Build a DER CMS EnvelopedData (RFC 5652 section 6) with AES-CBC content encryption.
 *
 * The content is not authenticated: use it only for receivers that cannot read AuthEnvelopedData.
 * Needs NOXTLS_FEATURE_AES_CBC. Parameters and return values as noxtls_cms_encrypt().
 *
 * @param[in] params Params.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_cms_encrypt_cbc(const noxtls_cms_encrypt_params_t *params,
                                       uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    return cms_encrypt_common(params, 0, out, out_max, out_len);
}

/**
 * @brief 1 when @p set holds a SET SIZE (1..MAX) OF Attribute ::= SEQUENCE { type, SET OF value }.
 * @internal
 *
 * @param[in] set Set.
 * @param[in] set_len Set length.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int cms_attributes_ok(const uint8_t *set, uint32_t set_len)
{
    const uint8_t *p = set;
    const uint8_t *end = &set[set_len];

    if(set_len == 0U) {
        return 0;
    }
    while(p < end) {
        const uint8_t *attr = NULL;
        const uint8_t *q = NULL;
        const uint8_t *val = NULL;
        uint32_t attr_len = 0U;
        uint32_t len = 0U;

        if(noxtls_der_expect(&p, end, 0x30U, &attr, &attr_len) == 0) {
            return 0;
        }
        q = attr;
        if(noxtls_der_expect(&q, &attr[attr_len], 0x06U, &val, &len) == 0) {
            return 0;
        }
        if(noxtls_der_expect(&q, &attr[attr_len], 0x31U, &val, &len) == 0) {
            return 0;
        }
        if(q != &attr[attr_len]) {
            return 0;
        }
    }
    return 1;
}

/**
 * @brief Skip an optional attribute field with implicit tag @p tag; 0 when it is present and malformed.
 * @internal
 *
 * @param[in,out] p P.
 * @param[in] end Pointer one past the end of the input buffer.
 * @param[in] tag Tag.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int cms_optional_attributes(const uint8_t **p, const uint8_t *end, uint8_t tag)
{
    const uint8_t *set = NULL;
    uint32_t set_len = 0U;

    if((*p >= end) || (**p != tag)) {
        return 1;
    }
    if(noxtls_der_expect(p, end, tag, &set, &set_len) == 0) {
        return 0;
    }
    return cms_attributes_ok(set, set_len);
}

/**
 * @brief 1 when the rid element (IssuerAndSerialNumber or [0] key identifier) names @p cert.
 * @internal
 *
 * @param[in] cert X.509 certificate structure.
 * @param[in] tag Tag.
 * @param[in] val Val.
 * @param[in] len Length of the input data in bytes.
 * @param[in] agree Agree.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int cms_rid_matches(const x509_certificate_t *cert, uint8_t tag, const uint8_t *val, uint32_t len,
                           int agree)
{
    cms_signer_info_t id;
    const uint8_t *q = val;

    (void)noxtls_secure_zero(&id, sizeof(id));
    if(tag == 0x30U) {
        int reject = (noxtls_der_expect(&q, &val[len], 0x30U, &id.issuer, &id.issuer_len) == 0) ? 1 : 0;
        if(reject == 0) {
            reject = (noxtls_der_expect(&q, &val[len], 0x02U, &id.serial, &id.serial_len) == 0) ? 1 : 0;
        }
        if(reject != 0) {
            return 0;
        }
    } else if((tag == 0x80U) && (agree == 0)) {
        id.key_id = val;                        /* [0] subjectKeyIdentifier */
        id.key_id_len = len;
    } else if((tag == 0xA0U) && (agree != 0)) {
        if(noxtls_der_expect(&q, &val[len], 0x04U, &id.key_id, &id.key_id_len) == 0) {
            return 0;                           /* RecipientKeyIdentifier */
        }
    } else {
        /* MISRA 15.7: any other value is refused */
        return 0;
    }
    if((id.issuer == NULL) && ((id.key_id_len == 0U) || (cert->subject_key_id_len == 0U))) {
        return 0;
    }
    return cms_cert_matches(cert, &id);
}

#if CMS_HAVE_KTRI
/**
 * @brief NOXTLS_RETURN_NOT_INITIALIZED when the KeyTransRecipientInfo names another recipient.
 * @internal
 *
 * @param[in] p P.
 * @param[in] end Pointer one past the end of the input buffer.
 * @param[in] cert X.509 certificate structure.
 * @param[in] pk Pk.
 * @param[in,out] cek Cek.
 * @param[in] cek_len Cek length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t cms_open_key_trans(const uint8_t *p, const uint8_t *end, const x509_certificate_t *cert,
                                          const x509_private_key_t *pk, uint8_t *cek, uint32_t cek_len)
{
    const uint8_t *val = NULL;
    const uint8_t *alg = NULL;
    const uint8_t *oid = NULL;
    const uint8_t *q = NULL;
    const uint8_t *enc = NULL;
    rsa_key_t key;
    uint8_t *plain = NULL;
    uint32_t len = 0U;
    uint32_t alg_len = 0U;
    uint32_t oid_len = 0U;
    uint32_t enc_len = 0U;
    uint32_t plain_len = 0U;
    uint8_t tag = 0U;
    noxtls_hash_algos_t hash = NOXTLS_HASH_SHA1;
    noxtls_hash_algos_t mgf = NOXTLS_HASH_SHA1;
    noxtls_return_t rc;

    int reject = (noxtls_der_expect(&p, end, 0x02U, &val, &len) == 0) ? 1 : 0;
    if(reject == 0) {
        reject = (noxtls_der_next(&p, end, &tag, &val, &len, NULL, NULL) == 0) ? 1 : 0;
    }
    if(reject != 0) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(cms_rid_matches(cert, tag, val, len, 0) == 0) {
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }
    int reject2 = (noxtls_der_expect(&p, end, 0x30U, &alg, &alg_len) == 0) ? 1 : 0;
    if(reject2 == 0) {
        reject2 = ((noxtls_der_expect(&p, end, 0x04U, &enc, &enc_len) == 0) ||
                   (p != end)) ? 1 : 0;
    }
    if(reject2 != 0) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    q = alg;
    if(noxtls_der_expect(&q, &alg[alg_len], 0x06U, &oid, &oid_len) == 0) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    /* PKCS #1 v1.5 key transport is deliberately not accepted. */
    if(noxtls_der_equal(oid, oid_len, CMS_OID(oid_rsaes_oaep)) == 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if(cms_oaep_params(q, &alg[alg_len], &hash, &mgf) == 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if(pk->key_type != X509_PRIVATE_KEY_RSA) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    rc = noxtls_x509_private_key_to_rsa_key(pk, &key);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    plain_len = key.key_bytes;
    plain = (uint8_t *)NOXTLS_MALLOC(plain_len);
    if(plain == NULL) {
        rc = NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    } else {
        rc = noxtls_rsa_oaep_decrypt(&key, hash, mgf, NULL, 0U, enc, enc_len, plain, &plain_len);
        if((rc != NOXTLS_RETURN_SUCCESS) || (plain_len != cek_len)) {
            rc = NOXTLS_RETURN_FAILED;
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            noxtls_copy_u8(cek, CMS_CEK_MAX, plain, (size_t)cek_len);
        }
        (void)noxtls_secure_zero(plain, key.key_bytes);
        (void)noxtls_free(plain);
    }
    (void)noxtls_rsa_key_free(&key);
    return rc;
}
#endif /* CMS_HAVE_KTRI */

#if CMS_HAVE_KARI
/**
 * @brief NOXTLS_RETURN_NOT_INITIALIZED when the KeyAgreeRecipientInfo names other recipients.
 * @internal
 *
 * @param[in] p P.
 * @param[in] end Pointer one past the end of the input buffer.
 * @param[in] cert X.509 certificate structure.
 * @param[in] pk Pk.
 * @param[in,out] cek Cek.
 * @param[in] cek_len Cek length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t cms_open_key_agree(const uint8_t *p, const uint8_t *end, const x509_certificate_t *cert,
                                          const x509_private_key_t *pk, uint8_t *cek, uint32_t cek_len)
{
    const uint8_t *val = NULL;
    const uint8_t *q = NULL;
    const uint8_t *orig = NULL;
    const uint8_t *bits = NULL;
    const uint8_t *ukm = NULL;
    const uint8_t *alg = NULL;
    const uint8_t *oid = NULL;
    const uint8_t *wrap_tlv = NULL;
    const uint8_t *wrap_val = NULL;
    const uint8_t *wrap_oid = NULL;
    const uint8_t *keys = NULL;
    const uint8_t *wrapped = NULL;
    ecc_key_t priv;
    ecc_point_t peer;
    uint8_t z[ECC_MAX_KEY_SIZE];
    uint8_t kek[CMS_CEK_MAX];
    uint32_t len = 0U;
    uint32_t orig_len = 0U;
    uint32_t bits_len = 0U;
    uint32_t ukm_len = 0U;
    uint32_t alg_len = 0U;
    uint32_t oid_len = 0U;
    uint32_t wrap_tlv_len = 0U;
    uint32_t wrap_val_len = 0U;
    uint32_t wrap_oid_len = 0U;
    uint32_t keys_len = 0U;
    uint32_t wrapped_len = 0U;
    uint32_t kek_len = 0U;
    uint32_t z_len = (uint32_t)sizeof(z);
    uint32_t size = 0U;
    uint8_t tag = 0U;
    noxtls_hash_algos_t hash = NOXTLS_HASH_SHA_256;
    noxtls_aes_type_t type = NOXTLS_AES_256_BIT;
    noxtls_return_t rc;

    int reject = (noxtls_der_expect(&p, end, 0x02U, &val, &len) == 0) ? 1 : 0;
    if(reject == 0) {
        reject = (noxtls_der_expect(&p, end, 0xA0U, &orig, &orig_len) == 0) ? 1 : 0;
    }
    if(reject != 0) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if((p < end) && (*p == 0xA1U)) {
        if(noxtls_der_expect(&p, end, 0xA1U, &val, &len) == 0) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        q = val;
        if((noxtls_der_expect(&q, &val[len], 0x04U, &ukm, &ukm_len) == 0) || (q != &val[len])) {
            return NOXTLS_RETURN_BAD_DATA;
        }
    }
    int reject2 = (noxtls_der_expect(&p, end, 0x30U, &alg, &alg_len) == 0) ? 1 : 0;
    if(reject2 == 0) {
        reject2 = ((noxtls_der_expect(&p, end, 0x30U, &keys, &keys_len) == 0) ||
                   (p != end)) ? 1 : 0;
    }
    if(reject2 != 0) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    /* Find our RecipientEncryptedKey before judging the algorithms. */
    q = keys;
    while((q < &keys[keys_len]) && (wrapped == NULL)) {
        const uint8_t *rek = NULL;
        const uint8_t *r = NULL;
        uint32_t rek_len = 0U;
        if(noxtls_der_expect(&q, &keys[keys_len], 0x30U, &rek, &rek_len) == 0) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        r = rek;
        if(noxtls_der_next(&r, &rek[rek_len], &tag, &val, &len, NULL, NULL) == 0) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        if(cms_rid_matches(cert, tag, val, len, 1) != 0) {
            if(noxtls_der_expect(&r, &rek[rek_len], 0x04U, &wrapped, &wrapped_len) == 0) {
                return NOXTLS_RETURN_BAD_DATA;
            }
        }
    }
    if(wrapped == NULL) {
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }
    q = alg;
    int reject3 = (noxtls_der_expect(&q, &alg[alg_len], 0x06U, &oid, &oid_len) == 0) ? 1 : 0;
    if(reject3 == 0) {
        reject3 = ((noxtls_der_next(&q, &alg[alg_len], &tag, &wrap_val, &wrap_val_len, &wrap_tlv, &wrap_tlv_len) == 0) ||
                   (tag != 0x30U) ||
                   (q != &alg[alg_len])) ? 1 : 0;
    }
    if(reject3 != 0) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    q = wrap_val;
    if(noxtls_der_expect(&q, &wrap_val[wrap_val_len], 0x06U, &wrap_oid, &wrap_oid_len) == 0) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    kek_len = cms_aes_oid_key_len(wrap_oid, wrap_oid_len, 0x05U, &type);
    if((kek_len == 0U) || (wrapped_len != (cek_len + NOXTLS_AES_KW_SEMIBLOCK))) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if(cms_kdf_of_scheme(oid, oid_len, &hash) == 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    /* originator [0] { originatorKey [1] { AlgorithmIdentifier, BIT STRING } } */
    q = orig;
    if((noxtls_der_expect(&q, &orig[orig_len], 0xA1U, &val, &len) == 0) || (q != &orig[orig_len])) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    q = val;
    {
        const uint8_t *oalg = NULL;
        uint32_t oalg_len = 0U;
        int reject4 = (noxtls_der_expect(&q, &val[len], 0x30U, &oalg, &oalg_len) == 0) ? 1 : 0;
        if(reject4 == 0) {
            reject4 = ((noxtls_der_expect(&q, &val[len], 0x03U, &bits, &bits_len) == 0) ||
                       (q != &val[len])) ? 1 : 0;
        }
        if(reject4 != 0) {
            return NOXTLS_RETURN_BAD_DATA;
        }
    }
    if(pk->key_type != X509_PRIVATE_KEY_ECC) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    (void)noxtls_secure_zero(&priv, sizeof(priv));
    rc = noxtls_x509_private_key_to_ecc_key(pk, &priv);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    size = priv.curve->size;
    if((bits_len != ((2U * size) + 2U)) || (bits[0] != 0U) || (bits[1] != 0x04U)) {
        rc = NOXTLS_RETURN_BAD_DATA;
    } else {
        (void)noxtls_secure_zero(&peer, sizeof(peer));
        noxtls_copy_u8(peer.x, sizeof(peer.x), &bits[2], (size_t)size);
        noxtls_copy_u8(peer.y, sizeof(peer.y), &bits[2U + size], (size_t)size);
        peer.size = size;
        rc = noxtls_ecc_point_validate_public(&peer, priv.curve);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_ecdh_compute_shared_secret(&priv, &peer, z, &z_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = cms_kek(hash, z, z_len, wrap_tlv, wrap_tlv_len, ukm, ukm_len, kek, kek_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = (noxtls_aes_key_unwrap(kek, type, wrapped, wrapped_len, cek) == NOXTLS_RETURN_SUCCESS) ?
             NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_FAILED;
    }
    (void)noxtls_secure_zero(z, sizeof(z));
    (void)noxtls_secure_zero(kek, sizeof(kek));
    (void)noxtls_ecc_key_free(&priv);
    return rc;
}
#endif /* CMS_HAVE_KARI */

/**
 * @brief Open an AuthEnvelopedData (@p want_gcm 1) or an AES-CBC EnvelopedData (@p want_gcm 0).
 * @internal
 *
 * @param[in] cms CMS.
 * @param[in] cms_len CMS length.
 * @param[in] recipient Recipient.
 * @param[in] key Key.
 * @param[in] key_len Key length.
 * @param[in] want_gcm Want AES-GCM.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t cms_decrypt_common(const uint8_t *cms, uint32_t cms_len, const x509_certificate_t *recipient,
                                          const uint8_t *key, uint32_t key_len, int want_gcm,
                                          uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    const uint8_t *p = cms;
    const uint8_t *end = NULL;
    const uint8_t *val = NULL;
    const uint8_t *ris = NULL;
    const uint8_t *eci = NULL;
    const uint8_t *alg = NULL;
    const uint8_t *oid = NULL;
    const uint8_t *iv = NULL;
    const uint8_t *enc = NULL;
    const uint8_t *q = NULL;
    const uint8_t *attrs = NULL;
    const uint8_t *mac = NULL;
    x509_private_key_t pk;
    uint8_t cek[CMS_CEK_MAX] = { 0U };
    uint32_t len = 0U;
    uint32_t ris_len = 0U;
    uint32_t eci_len = 0U;
    uint32_t alg_len = 0U;
    uint32_t oid_len = 0U;
    uint32_t iv_len = 0U;
    uint32_t enc_len = 0U;
    uint32_t cek_len = 0U;
    uint32_t attrs_len = 0U;
    uint32_t mac_len = 0U;
    uint32_t cek_bad = 0U;
    int gcm = 0;
    noxtls_aes_type_t type = NOXTLS_AES_256_BIT;
    noxtls_return_t rc = NOXTLS_RETURN_NOT_INITIALIZED;

    if((cms == NULL) || (recipient == NULL) || (key == NULL) || (out == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *out_len = 0U;
    if((recipient->parsed == 0U) || (key_len == 0U) || (cms_len == 0U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    end = &cms[cms_len];
    if((noxtls_der_expect(&p, end, 0x30U, &val, &len) == 0) || (p != end)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    p = val;
    end = &val[len];
    int reject = (noxtls_der_expect(&p, end, 0x06U, &oid, &oid_len) == 0) ? 1 : 0;
    if(reject == 0) {
        gcm = noxtls_der_equal(oid, oid_len, CMS_OID(oid_auth_enveloped_data));
        reject = ((gcm == 0) && (noxtls_der_equal(oid, oid_len, CMS_OID(oid_enveloped_data)) == 0)) ? 1 : 0;
    }
    if(reject == 0) {
        reject = ((noxtls_der_expect(&p, end, 0xA0U, &val, &len) == 0) ||
                  (p != end)) ? 1 : 0;
    }
    if(reject != 0) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    /* Each entry point takes one type: unauthenticated content only when asked for by name. */
    if((gcm != want_gcm) || ((gcm == 0) && (NOXTLS_FEATURE_AES_CBC == 0)) ||
       ((gcm != 0) && (NOXTLS_FEATURE_AES_GCM == 0))) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    p = val;
    end = &val[len];
    if((noxtls_der_expect(&p, end, 0x30U, &val, &len) == 0) || (p != end)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    p = val;
    end = &val[len];
    /* RFC 5083 2.1: an AuthEnvelopedData is version 0. */
    if((noxtls_der_expect(&p, end, 0x02U, &val, &len) == 0) ||
       ((gcm != 0) && ((len != 1U) || (val[0] != 0U)))) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if((p < end) && (*p == 0xA0U)) {            /* originatorInfo: ignored */
        if(noxtls_der_expect(&p, end, 0xA0U, &val, &len) == 0) {
            return NOXTLS_RETURN_BAD_DATA;
        }
    }
    int reject2 = (noxtls_der_expect(&p, end, 0x31U, &ris, &ris_len) == 0) ? 1 : 0;
    if(reject2 == 0) {
        reject2 = (noxtls_der_expect(&p, end, 0x30U, &eci, &eci_len) == 0) ? 1 : 0;
    }
    if(reject2 != 0) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(gcm != 0) {
        /* authAttrs [1] OPTIONAL, mac, unauthAttrs [2] OPTIONAL */
        if((p < end) && (*p == 0xA1U)) {
            const uint8_t *set = NULL;
            uint32_t set_len = 0U;
            if(noxtls_der_next(&p, end, NULL, &set, &set_len, &attrs, &attrs_len) == 0) {
                return NOXTLS_RETURN_BAD_DATA;
            }
            if(cms_attributes_ok(set, set_len) == 0) {
                return NOXTLS_RETURN_BAD_DATA;
            }
        }
        if((noxtls_der_expect(&p, end, 0x04U, &mac, &mac_len) == 0) || (mac_len != CMS_GCM_TAG_LEN)) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        if(cms_optional_attributes(&p, end, 0xA2U) == 0) {
            return NOXTLS_RETURN_BAD_DATA;
        }
    } else if(cms_optional_attributes(&p, end, 0xA1U) == 0) {       /* unprotectedAttrs [1] */
        return NOXTLS_RETURN_BAD_DATA;
    } else {
        /* MISRA 15.7: no or well-formed unprotectedAttrs */
    }
    /* The attributes are not interpreted; nothing may follow them. */
    if(p != end) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    q = eci;
    int reject3 = (noxtls_der_expect(&q, &eci[eci_len], 0x06U, &oid, &oid_len) == 0) ? 1 : 0;
    if(reject3 == 0) {
        reject3 = (noxtls_der_expect(&q, &eci[eci_len], 0x30U, &alg, &alg_len) == 0) ? 1 : 0;
    }
    if(reject3 == 0) {
        reject3 = ((noxtls_der_expect(&q, &eci[eci_len], 0x80U, &enc, &enc_len) == 0) ||
                   (q != &eci[eci_len])) ? 1 : 0;
    }
    /* The content type is not authenticated and not reported: only id-data is accepted. */
    if(reject3 == 0) {
        reject3 = (noxtls_der_equal(oid, oid_len, CMS_OID(oid_data)) == 0) ? 1 : 0;
    }
    if(reject3 != 0) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    q = alg;
    int reject4 = (noxtls_der_expect(&q, &alg[alg_len], 0x06U, &oid, &oid_len) == 0) ? 1 : 0;
    if(reject4 != 0) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    cek_len = cms_aes_oid_key_len(oid, oid_len, (gcm != 0) ? 0x06U : 0x02U, &type);
    if(cek_len == 0U) {
        return NOXTLS_RETURN_NOT_SUPPORTED;     /* AES-GCM, or AES-CBC for EnvelopedData */
    }
    if(gcm != 0) {
        const uint8_t *gp = NULL;
        const uint8_t *icv = NULL;
        uint32_t gp_len = 0U;
        uint32_t icv_len = 0U;
        if((noxtls_der_expect(&q, &alg[alg_len], 0x30U, &gp, &gp_len) == 0) || (q != &alg[alg_len])) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        q = gp;
        if(noxtls_der_expect(&q, &gp[gp_len], 0x04U, &iv, &iv_len) == 0) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        /* A 96-bit nonce and a 128-bit tag; an absent aes-ICVlen means 12. */
        if((noxtls_der_expect(&q, &gp[gp_len], 0x02U, &icv, &icv_len) == 0) || (q != &gp[gp_len]) ||
           (icv_len != 1U) || ((uint32_t)icv[0] != CMS_GCM_TAG_LEN) || (iv_len != CMS_GCM_IV_LEN)) {
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
    } else {
        if((noxtls_der_expect(&q, &alg[alg_len], 0x04U, &iv, &iv_len) == 0) || (q != &alg[alg_len]) ||
           (iv_len != CMS_CBC_IV_LEN) || (enc_len == 0U) || ((enc_len % 16U) != 0U)) {
            return NOXTLS_RETURN_BAD_DATA;
        }
    }
    if(out_max < enc_len) {
        return NOXTLS_RETURN_BUFFER_TOO_SMALL;
    }

    (void)noxtls_x509_private_key_init(&pk);
    if(noxtls_x509_private_key_parse_der(&pk, key, key_len) != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_x509_private_key_free(&pk);
        (void)noxtls_x509_private_key_init(&pk);
        if(noxtls_x509_private_key_parse_pem(&pk, key, key_len) != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_x509_private_key_free(&pk);
            return NOXTLS_RETURN_INVALID_PARAM;
        }
    }

    p = ris;
    while((p < &ris[ris_len]) && (rc == NOXTLS_RETURN_NOT_INITIALIZED)) {
        uint8_t tag = 0U;
        if(noxtls_der_next(&p, &ris[ris_len], &tag, &val, &len, NULL, NULL) == 0) {
            rc = NOXTLS_RETURN_BAD_DATA;
        } else if(tag == 0x30U) {
#if CMS_HAVE_KTRI
            rc = cms_open_key_trans(val, &val[len], recipient, &pk, cek, cek_len);
#endif
        } else if(tag == 0xA1U) {
#if CMS_HAVE_KARI
            rc = cms_open_key_agree(val, &val[len], recipient, &pk, cek, cek_len);
#endif
        } else {
            /* kekri, pwri and ori recipients are not supported */
        }
    }
    (void)noxtls_x509_private_key_free(&pk);
    if(rc == NOXTLS_RETURN_NOT_INITIALIZED) {
        rc = NOXTLS_RETURN_CERT_VERIFY_FAILED;  /* no RecipientInfo for this certificate */
    }
    if(rc == NOXTLS_RETURN_FAILED) {
        /* The content key could not be recovered: go on with a wrong key and fail like any other
         * decryption failure. */
        cek_bad = 1U;
        rc = NOXTLS_RETURN_SUCCESS;
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        if(gcm != 0) {
#if NOXTLS_FEATURE_AES_GCM
            rc = cms_decrypt_gcm(cek, type, iv, attrs, attrs_len, enc, enc_len, mac, cek_bad, out, out_len);
#endif
        } else {
#if NOXTLS_FEATURE_AES_CBC
            rc = cms_decrypt_cbc(cek, type, iv, enc, enc_len, cek_bad, out, out_len);
#endif
        }
    }
    (void)noxtls_secure_zero(cek, sizeof(cek));
    return rc;
}

/**
 * @brief Decrypt a DER CMS AuthEnvelopedData (AES-GCM) addressed to @p recipient.
 *
 * Accepts RSAES-OAEP key transport (PKCS#1 v1.5 is refused) and ECDH key agreement with the
 * X9.63 KDF. GCM needs a 96-bit nonce and a 128-bit tag; authAttrs are authenticated with the
 * content. A successful return does not authenticate the sender. EnvelopedData is refused. The
 * inner content type must be id-data. unauthAttrs (unprotectedAttrs for CBC) must be a well-formed
 * SET OF Attribute; it is not authenticated or interpreted, and nothing may follow it.
 *
 * @param[in] cms CMS.
 * @param[in] cms_len CMS length.
 * @param[in] recipient Recipient.
 * @param[in] key DER or PEM private key of @p recipient.
 * @param[in] key_len Key length.
 * @param[out] out Content; needs room for the whole ciphertext. Must not overlap @p cms.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_FAILED for every failure to recover the content key or to decrypt or authenticate the content; NOXTLS_RETURN_NOT_SUPPORTED for EnvelopedData or an unsupported algorithm; NOXTLS_RETURN_CERT_VERIFY_FAILED when no RecipientInfo names @p recipient; NOXTLS_RETURN_BAD_DATA or another error.
 */
noxtls_return_t noxtls_cms_decrypt(const uint8_t *cms, uint32_t cms_len, const x509_certificate_t *recipient,
                                   const uint8_t *key, uint32_t key_len,
                                   uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    return cms_decrypt_common(cms, cms_len, recipient, key, key_len, 1, out, out_max, out_len);
}

/**
 * @brief Decrypt a DER CMS EnvelopedData with AES-CBC content encryption.
 *
 * The content is not authenticated and this is unsafe against an active attacker, who can change
 * the plaintext and, from any observable difference in how the application treats the result,
 * recover it (padding oracle). Use it only for stored data or messages from a trusted channel.
 * Every padding, content key or decryption failure returns NOXTLS_RETURN_FAILED after the same
 * work; callers must not reveal to a peer why, or whether, decryption failed. Otherwise as
 * noxtls_cms_decrypt(), which this function does not replace: AuthEnvelopedData is refused.
 *
 * @param[in] cms CMS.
 * @param[in] cms_len CMS length.
 * @param[in] recipient Recipient.
 * @param[in] key Key.
 * @param[in] key_len Key length.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_cms_decrypt_unauthenticated_cbc(const uint8_t *cms, uint32_t cms_len,
                                                       const x509_certificate_t *recipient,
                                                       const uint8_t *key, uint32_t key_len,
                                                       uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    return cms_decrypt_common(cms, cms_len, recipient, key, key_len, 0, out, out_max, out_len);
}

#else /* !NOXTLS_FEATURE_AES_CBC && !NOXTLS_FEATURE_AES_GCM */

/**
 * @brief Build a DER CMS AuthEnvelopedData (RFC 5083) with AES-GCM content encryption (RFC 5084, 96-bit nonce, 128-bit tag).
 *
 * The receiver detects changes of the content, but not who sent it: anyone can encrypt to a
 * certificate. Sign the content (noxtls_cms_sign()) when the origin matters. Needs
 * NOXTLS_FEATURE_AES_GCM. @p out needs about content_len plus 700 octets per recipient.
 *
 * @param[in] params Params.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_CERT_VERIFY_FAILED when a certificate's Key Usage does not allow the operation, NOXTLS_RETURN_BUFFER_TOO_SMALL or another error.
 */
noxtls_return_t noxtls_cms_encrypt(const noxtls_cms_encrypt_params_t *params,
                                   uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    (void)params;
    (void)out;
    (void)out_max;
    (void)out_len;
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

/**
 * @brief Decrypt a DER CMS AuthEnvelopedData (AES-GCM) addressed to @p recipient.
 *
 * Accepts RSAES-OAEP key transport (PKCS#1 v1.5 is refused) and ECDH key agreement with the
 * X9.63 KDF. GCM needs a 96-bit nonce and a 128-bit tag; authAttrs are authenticated with the
 * content. A successful return does not authenticate the sender. EnvelopedData is refused. The
 * inner content type must be id-data. unauthAttrs (unprotectedAttrs for CBC) must be a well-formed
 * SET OF Attribute; it is not authenticated or interpreted, and nothing may follow it.
 *
 * @param[in] cms CMS.
 * @param[in] cms_len CMS length.
 * @param[in] recipient Recipient.
 * @param[in] key DER or PEM private key of @p recipient.
 * @param[in] key_len Key length.
 * @param[out] out Content; needs room for the whole ciphertext. Must not overlap @p cms.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_FAILED for every failure to recover the content key or to decrypt or authenticate the content; NOXTLS_RETURN_NOT_SUPPORTED for EnvelopedData or an unsupported algorithm; NOXTLS_RETURN_CERT_VERIFY_FAILED when no RecipientInfo names @p recipient; NOXTLS_RETURN_BAD_DATA or another error.
 */
noxtls_return_t noxtls_cms_decrypt(const uint8_t *cms, uint32_t cms_len, const x509_certificate_t *recipient,
                                   const uint8_t *key, uint32_t key_len,
                                   uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    (void)cms;
    (void)cms_len;
    (void)recipient;
    (void)key;
    (void)key_len;
    (void)out;
    (void)out_max;
    (void)out_len;
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

/**
 * @brief Build a DER CMS EnvelopedData (RFC 5652 section 6) with AES-CBC content encryption.
 *
 * The content is not authenticated: use it only for receivers that cannot read AuthEnvelopedData.
 * Needs NOXTLS_FEATURE_AES_CBC. Parameters and return values as noxtls_cms_encrypt().
 *
 * @param[in] params Params.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_cms_encrypt_cbc(const noxtls_cms_encrypt_params_t *params,
                                       uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    return noxtls_cms_encrypt(params, out, out_max, out_len);
}

/**
 * @brief Decrypt a DER CMS EnvelopedData with AES-CBC content encryption.
 *
 * The content is not authenticated and this is unsafe against an active attacker, who can change
 * the plaintext and, from any observable difference in how the application treats the result,
 * recover it (padding oracle). Use it only for stored data or messages from a trusted channel.
 * Every padding, content key or decryption failure returns NOXTLS_RETURN_FAILED after the same
 * work; callers must not reveal to a peer why, or whether, decryption failed. Otherwise as
 * noxtls_cms_decrypt(), which this function does not replace: AuthEnvelopedData is refused.
 *
 * @param[in] cms CMS.
 * @param[in] cms_len CMS length.
 * @param[in] recipient Recipient.
 * @param[in] key Key.
 * @param[in] key_len Key length.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_cms_decrypt_unauthenticated_cbc(const uint8_t *cms, uint32_t cms_len,
                                                       const x509_certificate_t *recipient,
                                                       const uint8_t *key, uint32_t key_len,
                                                       uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    return noxtls_cms_decrypt(cms, cms_len, recipient, key, key_len, out, out_max, out_len);
}
#endif /* NOXTLS_FEATURE_AES_CBC || NOXTLS_FEATURE_AES_GCM */

#else
typedef int noxtls_cms_disabled_t; /* translation unit must not be empty */
#endif /* NOXTLS_FEATURE_CMS */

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
* File:    noxtls_cose.c
* Summary: COSE_Sign1 (RFC 9052) with a minimal CBOR codec
*
*****************************************************************************/

#include "noxtls_config.h"

#if NOXTLS_FEATURE_COSE

#include <stddef.h>
#include <stdint.h>

#include "noxtls_common.h"
#include "common/noxtls_memory.h"
#include "noxtls_cose.h"
#include "noxtls_der_read.h"
#include "noxtls_x509_verify_data.h"
#include "asn1.h"

/* ---- Minimal CBOR (RFC 8949): definite lengths, 32-bit arguments ---------- */

#define CBOR_UINT   0U
#define CBOR_NINT   1U
#define CBOR_BSTR   2U
#define CBOR_TSTR   3U
#define CBOR_ARRAY  4U
#define CBOR_MAP    5U
#define CBOR_TAG    6U
#define CBOR_SIMPLE 7U
#define CBOR_NIL    0xF6U
#define COSE_SIGN1_TAG 18U
#define COSE_HDR_ALG   1U
#define COSE_HDR_CRIT  2U
#define COSE_HDR_KID   4U
/** Longest ECDSA coordinate (P-521). */
#define COSE_EC_MAX    66U

typedef struct
{
    uint8_t *buf;
    uint32_t cap;
    uint32_t len;
    uint8_t err;
} cborw_t;

/**
 * @brief Handle cborw raw.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] data Input data buffer.
 * @param[in] n N.
 */
static void cborw_raw(cborw_t *w, const uint8_t *data, uint32_t n)
{
    if((w->err != 0U) || (n > (w->cap - w->len)) || ((data == NULL) && (n != 0U))) {
        w->err = 1U;
        return;
    }
    if(n != 0U) {
        noxtls_copy_u8(&w->buf[w->len], (size_t)(w->cap - w->len), data, (size_t)n);
        w->len += n;
    }
}

/**
 * @brief Initial byte and argument in the shortest form.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] major Major.
 * @param[in] arg Arg.
 */
static void cborw_head(cborw_t *w, uint32_t major, uint32_t arg)
{
    uint8_t h[5];
    uint32_t extra = 0U;
    uint32_t i = 0U;

    if(arg < 24U) {
        h[0] = (uint8_t)((major << 5U) | arg);
    } else {
        uint32_t info = 26U;
        extra = 4U;
        if(arg <= 0xFFU) {
            info = 24U;
            extra = 1U;
        } else if(arg <= 0xFFFFU) {
            info = 25U;
            extra = 2U;
        } else {
            /* four-octet argument */
        }
        h[0] = (uint8_t)((major << 5U) | info);
        for(i = 0U; i < extra; i += 1U) {
            h[1U + i] = (uint8_t)(arg >> (8U * (extra - 1U - i)));
        }
    }
    cborw_raw(w, h, extra + 1U);
}

/**
 * @brief Handle cborw string.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] major Major.
 * @param[in] data Input data buffer.
 * @param[in] n N.
 */
static void cborw_string(cborw_t *w, uint32_t major, const uint8_t *data, uint32_t n)
{
    cborw_head(w, major, n);
    cborw_raw(w, data, n);
}

typedef struct
{
    const uint8_t *p;
    const uint8_t *end;
} cborr_t;

/**
 * @brief Unread octets.
 * @internal
 *
 * @param[in] r R.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t cborr_left(const cborr_t *r)
{
    ptrdiff_t n = r->end - r->p;

    return (uint32_t)n;
}

/**
 * @brief Read one head; 0 on truncation, indefinite length or an argument above 32 bits.
 * @internal
 *
 * @param[in,out] r R.
 * @param[in,out] major Major.
 * @param[in,out] arg Arg.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int cborr_head(cborr_t *r, uint32_t *major, uint32_t *arg)
{
    uint8_t b = 0U;
    uint32_t info = 0U;
    uint32_t extra = 0U;
    uint32_t v = 0U;
    uint32_t i = 0U;

    if(r->p >= r->end) {
        return 0;
    }
    b = *r->p;
    r->p = &r->p[1];
    *major = (uint32_t)b >> 5U;
    info = (uint32_t)b & 0x1FU;
    if(info < 24U) {
        *arg = info;
        return 1;
    }
    if(info > 26U) {
        return 0;
    }
    extra = (uint32_t)1U << (info - 24U);
    if(cborr_left(r) < extra) {
        return 0;
    }
    for(i = 0U; i < extra; i += 1U) {
        v = (v << 8U) | (uint32_t)r->p[i];
    }
    r->p = &r->p[extra];
    *arg = v;
    return 1;
}

/**
 * @brief Handle cborr string.
 * @internal
 *
 * @param[in,out] r R.
 * @param[in] want Want.
 * @param[in,out] data Input data buffer.
 * @param[in,out] len Length of the buffer in bytes.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int cborr_string(cborr_t *r, uint32_t want, const uint8_t **data, uint32_t *len)
{
    uint32_t major = 0U;
    uint32_t arg = 0U;

    if((cborr_head(r, &major, &arg) == 0) || (major != want) || (cborr_left(r) < arg)) {
        return 0;
    }
    *data = r->p;
    *len = arg;
    r->p = &r->p[arg];
    return 1;
}

/**
 * @brief Skip one data item of any depth without recursion.
 * @internal
 *
 * @param[in,out] r R.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int cborr_skip(cborr_t *r)
{
    uint32_t pending = 1U;

    while(pending != 0U) {
        uint32_t major = 0U;
        uint32_t arg = 0U;
        uint32_t left = 0U;

        if(cborr_head(r, &major, &arg) == 0) {
            return 0;
        }
        pending -= 1U;
        left = cborr_left(r);
        if((major == CBOR_BSTR) || (major == CBOR_TSTR)) {
            if(arg > left) {
                return 0;
            }
            r->p = &r->p[arg];
        } else if((major == CBOR_ARRAY) || (major == CBOR_MAP)) {
            uint32_t items = (major == CBOR_MAP) ? 2U : 1U;
            /* Each item takes at least one byte: larger counts cannot be satisfied. */
            if(arg > (left / items)) {
                return 0;
            }
            pending += arg * items;
        } else if(major == CBOR_TAG) {
            pending += 1U;
        } else {
            /* integers and simple values are complete */
        }
        if(pending > cborr_left(r)) {
            return 0;
        }
    }
    return 1;
}

/* ---- COSE ----------------------------------------------------------------- */

/** Parsed COSE_Sign1. */
typedef struct
{
    const uint8_t *protected_hdr;
    uint32_t protected_len;
    int32_t alg;                    /* 0: none in the protected header */
    const uint8_t *kid;
    uint32_t kid_len;
    const uint8_t *payload;         /* NULL: nil */
    uint32_t payload_len;
    const uint8_t *sig;
    uint32_t sig_len;
} cose_msg_t;

/**
 * @brief Header map: protected (alg) or unprotected (kid). Critical headers are refused.
 * @internal
 *
 * @param[in,out] r R.
 * @param[in] is_protected Is protected.
 * @param[in,out] m M.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int cose_parse_header(cborr_t *r, int is_protected, cose_msg_t *m)
{
    uint32_t major = 0U;
    uint32_t count = 0U;
    uint32_t i = 0U;
    uint32_t seen = 0U;

    if((cborr_head(r, &major, &count) == 0) || (major != CBOR_MAP) || (count > cborr_left(r))) {
        return 0;
    }
    for(i = 0U; i < count; i += 1U) {
        cborr_t label = *r;
        uint32_t label_major = 0U;
        uint32_t label_arg = 0U;

        if(cborr_head(&label, &label_major, &label_arg) == 0) {
            return 0;
        }
        if((label_major != CBOR_UINT) && (label_major != CBOR_NINT) && (label_major != CBOR_TSTR)) {
            return 0;
        }
        if(cborr_skip(r) == 0) {
            return 0;
        }
        if((label_major == CBOR_UINT) && (label_arg == COSE_HDR_CRIT)) {
            return 0;
        }
        if((label_major == CBOR_UINT) && (label_arg == COSE_HDR_ALG)) {
            uint32_t v_major = 0U;
            uint32_t v = 0U;
            if(is_protected == 0) {
                return 0;
            }
            if(m->alg != 0) {
                return 0;
            }
            if(cborr_head(r, &v_major, &v) == 0) {
                return 0;
            }
            if((v_major != CBOR_UINT) && (v_major != CBOR_NINT)) {
                return 0;
            }
            if(v >= 0x7FFFFFFFU) {
                return 0;
            }
            m->alg = (v_major == CBOR_UINT) ? (int32_t)v : (-1 - (int32_t)v);
            if(m->alg == 0) {
                return 0;
            }
        } else if((label_major == CBOR_UINT) && (label_arg == COSE_HDR_KID)) {
            if(seen != 0U) {
                return 0;
            }
            if(cborr_string(r, CBOR_BSTR, &m->kid, &m->kid_len) == 0) {
                return 0;
            }
            seen = 1U;
        } else if(cborr_skip(r) == 0) {
            return 0;
        } else {
            /* other header parameter */
        }
    }
    return 1;
}

/**
 * @brief Parse COSE state.
 * @internal
 *
 * @param[in] msg Input data buffer.
 * @param[in] msg_len Length of the input data in bytes.
 * @param[in,out] m M.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int cose_parse(const uint8_t *msg, uint32_t msg_len, cose_msg_t *m)
{
    cborr_t r;
    cborr_t prot;
    uint32_t major = 0U;
    uint32_t arg = 0U;

    (void)noxtls_secure_zero(m, sizeof(*m));
    r.p = msg;
    r.end = &msg[msg_len];
    if(cborr_head(&r, &major, &arg) == 0) {
        return 0;
    }
    if(major == CBOR_TAG) {
        if(arg != COSE_SIGN1_TAG) {
            return 0;
        }
        if(cborr_head(&r, &major, &arg) == 0) {
            return 0;
        }
    }
    if(major != CBOR_ARRAY) {
        return 0;
    }
    if(arg != 4U) {
        return 0;
    }
    if(cborr_string(&r, CBOR_BSTR, &m->protected_hdr, &m->protected_len) == 0) {
        return 0;
    }
    if(m->protected_len != 0U) {
        prot.p = m->protected_hdr;
        prot.end = &m->protected_hdr[m->protected_len];
        if((cose_parse_header(&prot, 1, m) == 0) || (prot.p != prot.end)) {
            return 0;
        }
    }
    if(cose_parse_header(&r, 0, m) == 0) {
        return 0;
    }
    if((r.p < r.end) && (*r.p == CBOR_NIL)) {
        r.p = &r.p[1];
    } else if(cborr_string(&r, CBOR_BSTR, &m->payload, &m->payload_len) == 0) {
        return 0;
    } else {
        /* attached payload */
    }
    return ((cborr_string(&r, CBOR_BSTR, &m->sig, &m->sig_len) != 0) && (r.p == r.end)) ? 1 : 0;
}

/**
 * @brief Sig_structure = [ "Signature1", body_protected, external_aad, payload ] in a new buffer.
 * @internal
 *
 * @param[in] prot Prot.
 * @param[in] prot_len Prot length.
 * @param[in] aad Aad.
 * @param[in] aad_len Aad length.
 * @param[in] payload Payload.
 * @param[in] payload_len Payload length.
 * @param[in,out] len Length of the buffer in bytes.
 * @return Pointer to the result on success, or NULL on failure.
 */
static uint8_t *cose_sig_structure(const uint8_t *prot, uint32_t prot_len, const uint8_t *aad, uint32_t aad_len,
                                   const uint8_t *payload, uint32_t payload_len, uint32_t *len)
{
    /* "Signature1" */
    static const uint8_t context[] = { 0x53U, 0x69U, 0x67U, 0x6EU, 0x61U, 0x74U, 0x75U, 0x72U, 0x65U, 0x31U };
    /* array head, context, and three string heads of at most 5 bytes */
    uint64_t need = (uint64_t)1U + 1U + sizeof(context) + 15U + (uint64_t)prot_len + (uint64_t)aad_len +
                    (uint64_t)payload_len;
    cborw_t w;

    if(need > (uint64_t)0x7FFFFFFFU) {
        return NULL;
    }
    w.cap = (uint32_t)need;
    w.len = 0U;
    w.err = 0U;
    w.buf = (uint8_t *)NOXTLS_MALLOC(w.cap);
    if(w.buf == NULL) {
        return NULL;
    }
    cborw_head(&w, CBOR_ARRAY, 4U);
    cborw_string(&w, CBOR_TSTR, context, (uint32_t)sizeof(context));
    cborw_string(&w, CBOR_BSTR, prot, prot_len);
    cborw_string(&w, CBOR_BSTR, aad, aad_len);
    cborw_string(&w, CBOR_BSTR, payload, payload_len);
    if(w.err != 0U) {
        (void)noxtls_free(w.buf);
        return NULL;
    }
    *len = w.len;
    return w.buf;
}

/**
 * @brief Coordinate size of the ECDSA algorithms, or 0.
 * @internal
 *
 * @param[in] alg Algorithm.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t cose_ec_size(int32_t alg)
{
    if(alg == NOXTLS_COSE_ALG_ES256) {
        return 32U;
    }
    if(alg == NOXTLS_COSE_ALG_ES384) {
        return 48U;
    }
    return (alg == NOXTLS_COSE_ALG_ES512) ? 66U : 0U;
}

/**
 * @brief 1 when @p signer produces signatures of COSE algorithm @p alg.
 * @internal
 *
 * @param[in] alg Algorithm.
 * @param[in] sig Signature.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int cose_signer_matches(int32_t alg, noxtls_x509_sig_alg_t sig)
{
    int ok = 0;

    if(alg == NOXTLS_COSE_ALG_ES256) {
        ok = (sig == NOXTLS_X509_SIG_ECDSA_SHA256) ? 1 : 0;
    } else if(alg == NOXTLS_COSE_ALG_ES384) {
        ok = (sig == NOXTLS_X509_SIG_ECDSA_SHA384) ? 1 : 0;
    } else if(alg == NOXTLS_COSE_ALG_ES512) {
        ok = (sig == NOXTLS_X509_SIG_ECDSA_SHA512) ? 1 : 0;
    } else if(alg == NOXTLS_COSE_ALG_EDDSA) {
        ok = ((sig == NOXTLS_X509_SIG_ED25519) || (sig == NOXTLS_X509_SIG_ED448)) ? 1 : 0;
    } else if(alg == NOXTLS_COSE_ALG_ML_DSA_44) {
        ok = (sig == NOXTLS_X509_SIG_ML_DSA_44) ? 1 : 0;
    } else if(alg == NOXTLS_COSE_ALG_ML_DSA_65) {
        ok = (sig == NOXTLS_X509_SIG_ML_DSA_65) ? 1 : 0;
    } else if(alg == NOXTLS_COSE_ALG_ML_DSA_87) {
        ok = (sig == NOXTLS_X509_SIG_ML_DSA_87) ? 1 : 0;
    } else {
        /* unknown algorithm */
    }
    return ok;
}

/**
 * @brief DER ECDSA-Sig-Value to fixed width r || s of @p n octets each, in place.
 * @internal
 *
 * @param[in,out] sig Signature.
 * @param[in] sig_len Signature length.
 * @param[in] n N.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int cose_ec_der_to_raw(uint8_t *sig, uint32_t sig_len, uint32_t n)
{
    uint8_t raw[2U * COSE_EC_MAX];
    const uint8_t *p = sig;
    const uint8_t *seq = NULL;
    const uint8_t *v = NULL;
    uint32_t seq_len = 0U;
    uint32_t v_len = 0U;
    uint32_t i = 0U;

    if((noxtls_der_expect(&p, &sig[sig_len], 0x30U, &seq, &seq_len) == 0) || (p != &sig[sig_len])) {
        return 0;
    }
    (void)noxtls_secure_zero(raw, sizeof(raw));
    p = seq;
    for(i = 0U; i < 2U; i += 1U) {
        if((noxtls_der_expect(&p, &seq[seq_len], 0x02U, &v, &v_len) == 0) || (v_len == 0U)) {
            return 0;
        }
        while((v_len > 0U) && (v[0] == 0U)) {
            v = &v[1];
            v_len -= 1U;
        }
        if(v_len > n) {
            return 0;
        }
        noxtls_copy_u8(&raw[((i + 1U) * n) - v_len], (size_t)v_len, v, (size_t)v_len);
    }
    noxtls_copy_u8(sig, (size_t)(2U * n), raw, (size_t)(2U * n));
    return 1;
}

/**
 * @brief Write a COSE_Sign1 message (RFC 9052). The algorithm is in the protected header.
 *
 * ES256, ES384 and ES512 expect a P-256, P-384 or P-521 sized key.
 *
 * @param[in] params Params.
 * @param[in] signer Cryptographic signer handle.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_cose_sign1_sign(const noxtls_cose_sign1_params_t *params,
                                       const noxtls_x509_signer_t *signer,
                                       uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    uint8_t prot[8];
    cborw_t p = { prot, (uint32_t)sizeof(prot), 0U, 0U };
    cborw_t w;
    uint8_t *tbs = NULL;
    uint8_t *sig = NULL;
    uint32_t tbs_len = 0U;
    uint32_t sig_max = 0U;
    uint32_t sig_len = 0U;
    uint32_t ec = 0U;
    int32_t encoded_alg = 0;
    noxtls_return_t rc;

    if((params == NULL) || (signer == NULL) || (out == NULL) || (out_len == NULL) ||
       ((params->payload == NULL) && (params->payload_len != 0U)) ||
       ((params->external_aad == NULL) && (params->external_aad_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    *out_len = 0U;
    if(cose_signer_matches(params->alg, signer->alg) == 0) {
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    cborw_head(&p, CBOR_MAP, 1U);
    cborw_head(&p, CBOR_UINT, COSE_HDR_ALG);
    encoded_alg = -1 - params->alg;
    cborw_head(&p, CBOR_NINT, (uint32_t)encoded_alg);

    w.buf = out;
    w.cap = out_max;
    w.len = 0U;
    w.err = 0U;
    if(params->untagged == 0U) {
        cborw_head(&w, CBOR_TAG, COSE_SIGN1_TAG);
    }
    cborw_head(&w, CBOR_ARRAY, 4U);
    cborw_string(&w, CBOR_BSTR, prot, p.len);
    cborw_head(&w, CBOR_MAP, (params->kid != NULL) ? 1U : 0U);
    if(params->kid != NULL) {
        cborw_head(&w, CBOR_UINT, COSE_HDR_KID);
        cborw_string(&w, CBOR_BSTR, params->kid, params->kid_len);
    }
    if(params->detached != 0U) {
        const uint8_t nil = CBOR_NIL;
        cborw_raw(&w, &nil, 1U);
    } else {
        cborw_string(&w, CBOR_BSTR, params->payload, params->payload_len);
    }
    if(w.err != 0U) {
        return NOXTLS_RETURN_FAILED;
    }

    /* Sign into the unused tail of @p out, then move the signature behind its CBOR head. */
    if((w.cap - w.len) <= 8U) {
        return NOXTLS_RETURN_FAILED;
    }
    sig = &out[w.len + 5U];
    sig_max = w.cap - w.len - 5U;
    tbs = cose_sig_structure(prot, p.len, params->external_aad, params->external_aad_len,
                             params->payload, params->payload_len, &tbs_len);
    if(tbs == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    rc = noxtls_x509_signer_sign(signer, tbs, tbs_len, sig, sig_max, &sig_len);
    (void)noxtls_free(tbs);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    ec = cose_ec_size(params->alg);
    if(ec != 0U) {
        /* The DER form is always longer than the two fixed-width integers. */
        if(sig_max < (2U * ec)) {
            return NOXTLS_RETURN_FAILED;
        }
        if(cose_ec_der_to_raw(sig, sig_len, ec) == 0) {
            return NOXTLS_RETURN_FAILED;
        }
        sig_len = 2U * ec;
    }
    cborw_head(&w, CBOR_BSTR, sig_len);
    if((w.err != 0U) || (sig_len > (w.cap - w.len))) {
        return NOXTLS_RETURN_FAILED;
    }
    noxtls_move_u8(&out[w.len], (size_t)(w.cap - w.len), sig, (size_t)sig_len);
    *out_len = w.len + sig_len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Signature algorithm OID that fits @p alg and the key, or 0 when they do not fit.
 * @internal
 *
 * @param[in] alg Algorithm.
 * @param[in] key Key.
 * @param[in,out] oid OID.
 * @param[in,out] oid_len OID length.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int cose_verify_oid(int32_t alg, const x509_certificate_t *key, uint8_t oid[9], uint32_t *oid_len)
{
    static const uint8_t ecdsa[] = { 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x04U, 0x03U, 0x02U };
    static const uint8_t ed[] = { 0x2BU, 0x65U, 0x70U };
    static const uint8_t mldsa[] = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x03U, 0x11U };
    uint32_t ec = cose_ec_size(alg);

    if(ec != 0U) {
        if((key->ecc_public_key == NULL) || (key->ecc_public_key_len != (1U + (2U * ec)))) {
            return 0;
        }
        noxtls_copy_u8(oid, 9U, ecdsa, sizeof(ecdsa));
        oid[7] = (uint8_t)((alg == NOXTLS_COSE_ALG_ES256) ? 0x02U :
                           ((alg == NOXTLS_COSE_ALG_ES384) ? 0x03U : 0x04U));
        *oid_len = (uint32_t)sizeof(ecdsa);
        return 1;
    }
    if(alg == NOXTLS_COSE_ALG_EDDSA) {
        if((key->has_ed25519 == 0U) && (key->has_ed448 == 0U)) {
            return 0;
        }
        noxtls_copy_u8(oid, 9U, ed, sizeof(ed));
        if(key->has_ed448 != 0U) {
            oid[2] = 0x71U;
        }
        *oid_len = (uint32_t)sizeof(ed);
        return 1;
    }
#if NOXTLS_FEATURE_ML_DSA
    if((alg <= NOXTLS_COSE_ALG_ML_DSA_44) && (alg >= NOXTLS_COSE_ALG_ML_DSA_87) && (key->has_mldsa != 0U)) {
        /* The verifier rejects a parameter set that does not match the key. */
        noxtls_copy_u8(oid, 9U, mldsa, sizeof(mldsa));
        int32_t offset = NOXTLS_COSE_ALG_ML_DSA_44 - alg;
        oid[8] = (uint8_t)(0x11U + (uint32_t)offset);
        *oid_len = (uint32_t)sizeof(mldsa);
        return 1;
    }
#else
    (void)mldsa;
#endif
    return 0;
}

/**
 * @brief Verify a COSE_Sign1 message.
 *
 * Messages with critical headers, indefinite-length items or trailing bytes are refused.
 * On failure @p result is zero.
 *
 * @param[in] msg Input data buffer.
 * @param[in] msg_len Length of the input data in bytes.
 * @param[in] params Params.
 * @param[out] result Result.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_cose_sign1_verify(const uint8_t *msg, uint32_t msg_len,
                                         const noxtls_cose_verify_params_t *params,
                                         noxtls_cose_result_t *result)
{
    uint8_t der[(2U * COSE_EC_MAX) + 12U];
    uint8_t oid[9];
    cose_msg_t m;
    const uint8_t *payload = NULL;
    const uint8_t *sig = NULL;
    uint8_t *tbs = NULL;
    uint32_t payload_len = 0U;
    uint32_t oid_len = 0U;
    uint32_t tbs_len = 0U;
    uint32_t sig_len = 0U;
    uint32_t ec = 0U;
    noxtls_return_t rc;

    if(result != NULL) {
        (void)noxtls_secure_zero(result, sizeof(*result));
    }
    if((msg == NULL) || (params == NULL) || (params->key == NULL) || (params->key->parsed == 0U) ||
       ((params->external_aad == NULL) && (params->external_aad_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    if(msg_len == 0U) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(cose_parse(msg, msg_len, &m) == 0) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(m.alg == 0) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(m.sig_len == 0U) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if((params->require_alg != 0) && (m.alg != params->require_alg)) {
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    if(cose_verify_oid(m.alg, params->key, oid, &oid_len) == 0) {
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    /* Exactly one source of payload. */
    if((m.payload != NULL) == (params->detached_payload != NULL)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    payload = (m.payload != NULL) ? m.payload : params->detached_payload;
    payload_len = (m.payload != NULL) ? m.payload_len : params->detached_payload_len;

    sig = m.sig;
    sig_len = m.sig_len;
    ec = cose_ec_size(m.alg);
    if(ec != 0U) {
        uint8_t body[(2U * COSE_EC_MAX) + 8U];
        uint32_t n = 0U;
        uint32_t k = 0U;
        if(m.sig_len != (2U * ec)) {
            return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
        }
        n = noxtls_asn1_put_integer(body, (uint32_t)sizeof(body), m.sig, ec);
        k = (n != 0U) ? noxtls_asn1_put_integer(&body[n], (uint32_t)sizeof(body) - n, &m.sig[ec], ec) : 0U;
        sig_len = (k != 0U) ? noxtls_asn1_put_sequence(der, (uint32_t)sizeof(der), body, n + k) : 0U;
        if(sig_len == 0U) {
            return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
        }
        sig = der;
    }
    tbs = cose_sig_structure(m.protected_hdr, m.protected_len, params->external_aad, params->external_aad_len,
                             payload, payload_len, &tbs_len);
    if(tbs == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    rc = noxtls_x509_verify_data(params->key, oid, oid_len, tbs, tbs_len, sig, sig_len);
    (void)noxtls_free(tbs);
    if((rc == NOXTLS_RETURN_SUCCESS) && (result != NULL)) {
        result->payload = payload;
        result->payload_len = payload_len;
        result->alg = m.alg;
        result->kid = m.kid;
        result->kid_len = m.kid_len;
    }
    return rc;
}

/**
 * @brief Read the unprotected kid so the caller can select a key before verifying.
 *
 * @param[in] msg Input data buffer.
 * @param[in] msg_len Length of the input data in bytes.
 * @param[out] kid Kid.
 * @param[in,out] kid_len Kid length.
 * @return NOXTLS_RETURN_FAILED when the message has no kid.
 */
noxtls_return_t noxtls_cose_sign1_get_kid(const uint8_t *msg, uint32_t msg_len,
                                          const uint8_t **kid, uint32_t *kid_len)
{
    cose_msg_t m;

    if((msg == NULL) || (kid == NULL) || (kid_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *kid = NULL;
    *kid_len = 0U;
    if(msg_len == 0U) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(cose_parse(msg, msg_len, &m) == 0) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(m.kid == NULL) {
        return NOXTLS_RETURN_FAILED;
    }
    *kid = m.kid;
    *kid_len = m.kid_len;
    return NOXTLS_RETURN_SUCCESS;
}

#else
typedef int noxtls_cose_disabled_t; /* translation unit must not be empty */
#endif /* NOXTLS_FEATURE_COSE */

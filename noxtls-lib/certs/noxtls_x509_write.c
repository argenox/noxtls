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
* File:    noxtls_x509_write.c
* Summary: X.509 certificate writing and generation (optional module).
*          Enabled when NOXTLS_HAVE_CERT_WRITE is nonzero.
*
*****************************************************************************/

#include "noxtls_config.h"

#if NOXTLS_HAVE_CERT_WRITE

#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include "noxtls_common.h"
#include "common/noxtls_memory.h"
#include "noxtls_x509.h"
#include "certificates.h"
#include "asn1.h"
#include "noxtls_ct.h"
#include "noxtls_x509_signer.h"
#include "noxtls_x509_internal.h"
#include "noxtls_x509_verify_data.h"
#include "noxtls_der_read.h"
#include "mdigest/sha1/noxtls_sha1.h"
#include "mdigest/sha256/noxtls_sha256.h"

/*
 * In-place DER writer.
 *
 * Certificates and CSRs are encoded straight into the caller's output buffer: a
 * constructed element reserves X509W_HDR_MAX header bytes when it is opened, its
 * contents are appended after them, and closing it writes the minimal DER header and
 * moves the contents down over the unused reserve. The TBSCertificate is signed where
 * it lies and the signature is written right after it, so no staging copy of the
 * certificate, the TBS or any sub-structure is needed (no heap workspace).
 *
 * While encoding, the buffer must hold the final DER plus the not-yet-reclaimed
 * header reserve of the elements that are open at the same time (at most
 * X509W_HEADROOM bytes).
 */
#define X509W_HDR_MAX   5U   /* tag + 0x83 + 3 length octets (noxtls_asn1_put_length limit) */
#define X509W_HEADROOM  32U  /* documented worst-case slack for 8 nested open elements */

typedef struct {
    uint8_t *buf;
    uint32_t cap;
    uint32_t len;
    uint8_t err;
} x509w_t;

/**
 * @brief Handle x509w Initialize.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in,out] buf Output buffer.
 * @param[in] cap Maximum capacity of the output buffer in bytes.
 */
static void x509w_init(x509w_t *w, uint8_t *buf, uint32_t cap)
{
    w->buf = buf;
    w->cap = cap;
    w->len = 0U;
    w->err = (buf == NULL) ? 1U : 0U;
}

/**
 * @brief Remaining room after the current end (0 once an error was recorded).
 * @internal
 *
 * @param[in] w W.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t x509w_room(const x509w_t *w)
{
    return (w->err != 0U) ? 0U : (w->cap - w->len);
}

/**
 * @brief Account for @p n bytes written at the current end by an asn1_put_* helper (0 = failure).
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] n N.
 */
static void x509w_commit(x509w_t *w, uint32_t n)
{
    if((w->err != 0U) || (n == 0U) || (n > (w->cap - w->len))) {
        w->err = 1U;
        return;
    }
    w->len += n;
}

/**
 * @brief Handle x509w raw.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] data Input data buffer.
 * @param[in] n N.
 */
static void x509w_raw(x509w_t *w, const uint8_t *data, uint32_t n)
{
    if((w->err != 0U) || ((data == NULL) && (n != 0U)) || (n > (w->cap - w->len))) {
        w->err = 1U;
        return;
    }
    if(n > 0U) {
        noxtls_copy_u8(&w->buf[w->len], (size_t)(w->cap - w->len), data, (size_t)n);
        w->len += n;
    }
}

/**
 * @brief Handle x509w byte.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] b B.
 */
static void x509w_byte(x509w_t *w, uint8_t b)
{
    x509w_raw(w, &b, 1U);
}

/**
 * @brief 1 when @p serial (unsigned, big-endian) may be written as a serialNumber.
 * @internal
 *
 * RFC 5280 4.1.2.2: a positive INTEGER of at most 20 content octets, the 0x00 sign octet that a
 * set top bit needs included.
 *
 * @param[in] serial Serial.
 * @param[in] serial_len Serial length.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509w_serial_ok(const uint8_t *serial, uint32_t serial_len)
{
    uint32_t off = 0U;
    uint32_t encoded;

    while((off < serial_len) && (serial[off] == 0x00U)) {
        off += 1U;
    }
    if(off == serial_len) {
        return 0;
    }
    encoded = serial_len - off;
    if((serial[off] & 0x80U) != 0U) {
        encoded += 1U;
    }
    return (encoded <= 20U) ? 1 : 0;
}

/**
 * @brief Open a constructed element: reserve its header, return the mark for x509w_close().
 * @internal
 *
 * @param[in,out] w W.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t x509w_open(x509w_t *w)
{
    uint32_t mark = w->len;
    if((w->err != 0U) || ((w->cap - w->len) < X509W_HDR_MAX)) {
        w->err = 1U;
        return mark;
    }
    w->len += X509W_HDR_MAX;
    return mark;
}

/**
 * @brief Close the element opened at @p mark with @p tag: write the minimal header, pull contents down.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] mark Mark.
 * @param[in] tag Tag.
 */
static void x509w_close(x509w_t *w, uint32_t mark, uint8_t tag)
{
    uint8_t hdr[X509W_HDR_MAX];
    uint32_t hl = 0U;
    uint32_t content_len = 0U;

    if(w->err != 0U) {
        return;
    }
    content_len = w->len - mark - X509W_HDR_MAX;
    hdr[0] = tag;
    hl = noxtls_asn1_put_length(&hdr[1], X509W_HDR_MAX - 1U, content_len);
    if(hl == 0U) {
        w->err = 1U;
        return;
    }
    hl += 1U;
    if(hl < X509W_HDR_MAX) {
        noxtls_move_u8(&w->buf[mark + hl], (size_t)(w->cap - (mark + hl)), &w->buf[mark + X509W_HDR_MAX],
                       (size_t)content_len);
    }
    noxtls_copy_u8(&w->buf[mark], (size_t)(w->cap - mark), hdr, (size_t)hl);
    w->len = mark + hl + content_len;
}

/**
 * @brief Content length of the element opened at @p mark (still open).
 * @internal
 *
 * @param[in] w W.
 * @param[in] mark Mark.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t x509w_open_len(const x509w_t *w, uint32_t mark)
{
    return w->len - mark - X509W_HDR_MAX;
}

/**
 * @brief Handle x509w OID.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] oid OID.
 * @param[in] oid_len OID length.
 */
static void x509w_oid(x509w_t *w, const uint8_t *oid, uint32_t oid_len)
{
    x509w_commit(w, noxtls_asn1_put_oid_raw(&w->buf[w->len], x509w_room(w), oid, oid_len));
}

/**
 * @brief Detect whether @p oid lies under the PKCS#1 arc (1.2.840.113549.1.1.x).
 * @internal
 *
 * The PKCS#1 family covers rsaEncryption (1.2.840.113549.1.1.1),
 * sha256WithRSAEncryption (..11), sha384WithRSAEncryption (..12),
 * sha512WithRSAEncryption (..13), and other RSA signature OIDs. RFC 3279 §2.3.1
 * and RFC 8017 require that AlgorithmIdentifier instances for these OIDs carry
 * explicit ASN.1 NULL parameters. Returning 1 means we should append `05 00`.
 *
 * @param[in] pkcs_oid Pkcs OID.
 * @param[in] pkcs_oid_len Pkcs OID length.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int oid_is_pkcs1_family(const uint8_t *pkcs_oid, uint32_t pkcs_oid_len)
{
    /* DER-encoded prefix for 1.2.840.113549.1.1 (rsaEncryption arc minus terminal arc).
     * Exclude parameterized PKCS#1 OIDs (.7 RSAES-OAEP, .8 MGF1, .9 pSpecified, .10 RSASSA-PSS)
     * whose AlgorithmIdentifier parameters are structured ASN.1, never ASN.1 NULL. */
    static const uint8_t pkcs1_prefix[] = {
        0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U
    };
    uint8_t leaf_arc = 0U;

    if((pkcs_oid == NULL) || ((size_t)pkcs_oid_len != (sizeof(pkcs1_prefix) + 1U))) {
        return 0;
    }
    if(noxtls_ct_equal(pkcs_oid, pkcs1_prefix, sizeof(pkcs1_prefix)) == 0) {
        return 0;
    }
    leaf_arc = pkcs_oid[sizeof(pkcs1_prefix)];
    if((leaf_arc == 0x07U) || (leaf_arc == 0x08U) || (leaf_arc == 0x09U) || (leaf_arc == 0x0AU)) {
        return 0;
    }
    return 1;
}

/**
 * @brief Append an AlgorithmIdentifier SEQUENCE { OID [, params] }.
 * @internal
 *
 * - If @p params is non-NULL it is appended verbatim (caller-supplied DER —
 * typically an OBJECT IDENTIFIER for EC namedCurve).
 * - Otherwise, when @p oid is part of the PKCS#1 family, an explicit ASN.1
 * NULL is appended (RFC 3279 / RFC 8017).
 * - For other algorithm families (ECDSA-with-SHA*, id-Ed25519, id-Ed448,
 * id-ml-dsa-*, id-slh-dsa-*, ...), no parameters are emitted.
 *
 * @param[in,out] w W.
 * @param[in] alg_oid Algorithm OID.
 * @param[in] alg_oid_len Algorithm OID length.
 * @param[in] params Params.
 * @param[in] params_len Params length.
 */
static void x509w_algorithm_identifier(x509w_t *w, const uint8_t *alg_oid, uint32_t alg_oid_len,
                                       const uint8_t *params, uint32_t params_len)
{
    static const uint8_t asn1_null[] = { 0x05U, 0x00U };
    uint32_t m = x509w_open(w);

    if((alg_oid == NULL) || (alg_oid_len == 0U)) {
        w->err = 1U;
        return;
    }
    x509w_oid(w, alg_oid, alg_oid_len);
    if((params != NULL) && (params_len > 0U)) {
        x509w_raw(w, params, params_len);
    } else if(oid_is_pkcs1_family(alg_oid, alg_oid_len) != 0) {
        x509w_raw(w, asn1_null, (uint32_t)sizeof(asn1_null));
    } else {
        /* MISRA 15.7: no parameters */
    }
    x509w_close(w, m, 0x30U);
}

/**
 * @brief 1 when @p oid is id-RSASSA-PSS.
 * @internal
 *
 * @param[in] oid OID.
 * @param[in] oid_len OID length.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509w_oid_is_pss(const uint8_t *oid, uint32_t oid_len)
{
    static const uint8_t id_pss[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x0AU };

    int matched = ((oid != NULL) &&
                   (oid_len == (uint32_t)sizeof(id_pss))) ? 1 : 0;
    if(matched != 0) {
        matched = (noxtls_ct_equal(oid, id_pss, sizeof(id_pss)) != 0) ? 1 : 0;
    }
    return matched;
}

/**
 * @brief signatureAlgorithm of the certificate and CSR writers that take a signature OID.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] sig_oid Signature OID.
 * @param[in] sig_oid_len Signature OID length.
 * @param[in] hash_algo Hash algorithm identifier.
 */
static void x509w_signature_algorithm(x509w_t *w, const uint8_t *sig_oid, uint32_t sig_oid_len,
                                      noxtls_hash_algos_t hash_algo)
{
    if(x509w_oid_is_pss(sig_oid, sig_oid_len) == 0) {
        x509w_algorithm_identifier(w, sig_oid, sig_oid_len, NULL, 0U);
    } else {
#if NOXTLS_FEATURE_RSA && NOXTLS_FEATURE_X509_RSASSA_PSS
        /* RFC 4055 3.1: the parameters are mandatory in a signature. */
        uint32_t n = noxtls_x509_internal_pss_algorithm(hash_algo, &w->buf[w->len], x509w_room(w));
        if(n == 0U) {
            w->err = 1U;
        } else {
            x509w_commit(w, n);
        }
#else
        (void)hash_algo;
        w->err = 1U;
#endif
    }
}

/**
 * @brief Sign with @p sign_key; an id-RSASSA-PSS @p sig_oid selects RSASSA-PSS.
 * @internal
 *
 * @param[in] sig_oid Signature OID.
 * @param[in] sig_oid_len Signature OID length.
 * @param[in] sign_key Sign key.
 * @param[in] sign_key_len Sign key length.
 * @param[in] data Input data buffer.
 * @param[in] data_len Length of the input data in bytes.
 * @param[in] hash_algo Hash algorithm identifier.
 * @param[in,out] sig Signature.
 * @param[in] sig_max Signature max.
 * @param[in,out] sig_len Signature length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509w_sign_data(const uint8_t *sig_oid, uint32_t sig_oid_len,
                                       const uint8_t *sign_key, uint32_t sign_key_len,
                                       const uint8_t *data, uint32_t data_len, noxtls_hash_algos_t hash_algo,
                                       uint8_t *sig, uint32_t sig_max, uint32_t *sig_len)
{
    if(x509w_oid_is_pss(sig_oid, sig_oid_len) != 0) {
#if NOXTLS_FEATURE_RSA && NOXTLS_FEATURE_X509_RSASSA_PSS
        return noxtls_x509_internal_sign_pss(sign_key, sign_key_len, data, data_len, hash_algo,
                                             sig, sig_max, sig_len);
#else
        return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    }
    return noxtls_x509_private_key_sign_data(sign_key, sign_key_len, data, data_len, hash_algo,
                                             sig, sig_max, sig_len);
}

/**
 * @brief Append SubjectPublicKeyInfo SEQUENCE { AlgorithmIdentifier, subjectPublicKey BIT STRING }.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] pk_oid Pk OID.
 * @param[in] pk_oid_len Pk OID length.
 * @param[in] pk_params Pk params.
 * @param[in] pk_params_len Pk params length.
 * @param[in] pk Pk.
 * @param[in] pk_len Pk length.
 */
static void x509w_spki(x509w_t *w, const uint8_t *pk_oid, uint32_t pk_oid_len,
                       const uint8_t *pk_params, uint32_t pk_params_len,
                       const uint8_t *pk, uint32_t pk_len)
{
    uint32_t m = x509w_open(w);
    x509w_algorithm_identifier(w, pk_oid, pk_oid_len, pk_params, pk_params_len);
    x509w_commit(w, noxtls_asn1_put_bit_string(&w->buf[w->len], x509w_room(w), pk, pk_len));
    x509w_close(w, m, 0x30U);
}

/**
 * @brief Builds a DER Name from a common name (CN) straight into @p out.
 * @internal
 *
 * @param[in] cn The common name to encode (PrintableString).
 * @param[out] out Output buffer.
 * @param[in] out_max Capacity of @p out (the Name length plus a few header bytes).
 * @param[out] out_len Length of the Name.
 * @return NOXTLS_RETURN_SUCCESS on success, or an appropriate error code from @see noxtls_return_t.
 */
static noxtls_return_t dn_from_cn(const uint8_t *cn, uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    /* CN OID local to this function (Rule 8.9). */
    static const uint8_t x509w_oid_cn_der[] = { 0x55U, 0x04U, 0x03U };
    x509w_t w;
    uint32_t name = 0U;
    uint32_t rdn = 0U;
    uint32_t atv = 0U;

    if((cn == NULL) || (out == NULL) || (out_len == NULL) || (out_max == 0U)) {
        return NOXTLS_RETURN_NULL;
    }
    x509w_init(&w, out, out_max);
    name = x509w_open(&w);
    rdn = x509w_open(&w);
    atv = x509w_open(&w);
    x509w_oid(&w, x509w_oid_cn_der, (uint32_t)sizeof(x509w_oid_cn_der));
    x509w_commit(&w, noxtls_asn1_put_printable_string(&w.buf[w.len], x509w_room(&w), cn));
    x509w_close(&w, atv, 0x30U);
    x509w_close(&w, rdn, 0x31U);
    x509w_close(&w, name, 0x30U);
    if(w.err != 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    *out_len = w.len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Builds a DER Name from a common name (CN).
 *
 * This function constructs a DER Name from a common name (CN) by creating a
 * sequence of SET, SEQUENCE, and OID elements.
 *
 * @param[in] cn The common name to encode.
 * @param[out] out Pointer to the buffer to receive the DER-encoded output.
 * @param[in] out_max Maximum length of the output buffer.
 * @param[out] out_len Pointer to a uint32_t that will receive the length of the output (not including null terminator).
 * @return NOXTLS_RETURN_SUCCESS on success, or an appropriate error code from @see noxtls_return_t.
 */
noxtls_return_t noxtls_x509_dn_from_cn(const uint8_t *cn, uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    return dn_from_cn(cn, out, out_max, out_len);
}

/**
 * @brief Writes a certificate to DER format.
 *
 * This function writes a certificate to DER format by copying the raw data from
 * the certificate structure.
 *
 * @param[in] cert Pointer to the certificate structure to write.
 * @param[out] out Pointer to the buffer to receive the DER-encoded output.
 * @param[in] out_max Maximum length of the output buffer.
 * @param[out] out_len Pointer to a uint32_t that will receive the length of the output (not including null terminator).
 * @return NOXTLS_RETURN_SUCCESS on success, or an appropriate error code from @see noxtls_return_t.
 */
noxtls_return_t noxtls_x509_certificate_write_der(const x509_certificate_t *cert, uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    if((cert == NULL) || (out == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((cert->raw_data == NULL) || (cert->raw_data_len == 0U)) {
        return NOXTLS_RETURN_FAILED;
    }
    if(cert->raw_data_len > out_max) {
        return NOXTLS_RETURN_FAILED;
    }
    noxtls_copy_u8(out, (size_t)out_max, cert->raw_data, (size_t)cert->raw_data_len);
    *out_len = cert->raw_data_len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Writes a certificate to PEM format.
 *
 * This function writes a certificate to PEM format by converting the DER data
 * to PEM using base64 encoding and wrapping with appropriate PEM delimiters.
 *
 * @param[in] cert Pointer to the certificate structure to write.
 * @param[out] out Pointer to the buffer to receive the PEM-encoded output (null-terminated).
 * @param[in] out_max Maximum length of the output buffer.
 * @param[out] out_len Pointer to a uint32_t that will receive the length of the output (not including null terminator).
 * @return NOXTLS_RETURN_SUCCESS on success, or an appropriate error code from @see noxtls_return_t.
 */
noxtls_return_t noxtls_x509_certificate_write_pem(const x509_certificate_t *cert, uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    if((cert == NULL) || (out == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((cert->raw_data == NULL) || (cert->raw_data_len == 0U)) {
        return NOXTLS_RETURN_FAILED;
    }

    /* Encode straight from the parsed DER (no X509_MAX_CERT_SIZE heap copy); the bounded
     * encoder rejects an @p out_max that cannot hold the PEM text plus its NUL. */
    return noxtls_certificate_der_to_pem_ex(cert->raw_data, cert->raw_data_len, out, out_max, out_len);
}

/* ------------------------------------------------------------------------- */
/* Extensions                                                                */
/* ------------------------------------------------------------------------- */

/** Extension request of the *_with_extensions* generators. */
typedef struct {
    const uint8_t * const *san_dns;
    uint32_t san_dns_count;
    uint16_t key_usage_bits;
    int basic_constraints_ca;
    int basic_constraints_path_len;
    uint32_t ext_key_usage_bits;
    const noxtls_x509_custom_ext_t *custom_exts;
    uint32_t custom_ext_count;
} x509w_ext_req_t;

/**
 * @brief Append one Extension SEQUENCE { extnID, [critical TRUE], extnValue OCTET STRING { ... } } whose extnValue contents are written by the caller between the returned marks.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] oid OID.
 * @param[in] oid_len OID length.
 * @param[in] critical Critical.
 * @param[in,out] ext_mark Extension mark.
 * @param[in,out] oct_mark Oct mark.
 */
static void x509w_ext_begin(x509w_t *w, const uint8_t *oid, uint32_t oid_len, int critical,
                            uint32_t *ext_mark, uint32_t *oct_mark)
{
    static const uint8_t crit_true[] = { 0x01U, 0x01U, 0xFFU };
    *ext_mark = x509w_open(w);
    x509w_oid(w, oid, oid_len);
    if(critical != 0) {
        x509w_raw(w, crit_true, (uint32_t)sizeof(crit_true));
    }
    *oct_mark = x509w_open(w);
}

/**
 * @brief Handle x509w extension end.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] ext_mark Extension mark.
 * @param[in] oct_mark Oct mark.
 */
static void x509w_ext_end(x509w_t *w, uint32_t ext_mark, uint32_t oct_mark)
{
    x509w_close(w, oct_mark, 0x04U);
    x509w_close(w, ext_mark, 0x30U);
}

/**
 * @brief Append the requested extensions (Extension SEQUENCEs, no outer wrapper).
 * @internal
 *
 * Encodings are byte-compatible with the previous staged implementation (KeyUsage keeps its
 * two-octet BIT STRING, a non-CA basicConstraints keeps an explicit cA FALSE).
 *
 * @param[in,out] w W.
 * @param[in] req Req.
 * @return NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_INVALID_PARAM when a requested extension cannot be encoded (unknown EKU bits, empty SAN list). Output overflow is reported through w->err.
 */
static noxtls_return_t x509w_extensions(x509w_t *w, const x509w_ext_req_t *req)
{
    /* Extension OIDs local to this function (Rule 8.9). */
    static const uint8_t x509w_oid_key_usage[] = { 0x55U, 0x1DU, 0x0FU };
    static const uint8_t x509w_oid_subject_alt_name[] = { 0x55U, 0x1DU, 0x11U };
    static const uint8_t x509w_oid_basic_constraints[] = { 0x55U, 0x1DU, 0x13U };
    static const uint8_t x509w_oid_ext_key_usage[] = { 0x55U, 0x1DU, 0x25U };
    static const uint8_t x509w_oid_kp_server_auth[] = { 0x2BU, 0x06U, 0x01U, 0x05U, 0x05U, 0x07U, 0x03U, 0x01U };
    static const uint8_t x509w_oid_kp_client_auth[] = { 0x2BU, 0x06U, 0x01U, 0x05U, 0x05U, 0x07U, 0x03U, 0x02U };
    static const uint8_t x509w_oid_kp_code_signing[] = { 0x2BU, 0x06U, 0x01U, 0x05U, 0x05U, 0x07U, 0x03U, 0x03U };
    static const uint8_t x509w_oid_kp_email_protection[] = { 0x2BU, 0x06U, 0x01U, 0x05U, 0x05U, 0x07U, 0x03U, 0x04U };
    static const uint8_t x509w_oid_kp_time_stamping[] = { 0x2BU, 0x06U, 0x01U, 0x05U, 0x05U, 0x07U, 0x03U, 0x08U };
    static const uint8_t x509w_oid_kp_ocsp_signing[] = { 0x2BU, 0x06U, 0x01U, 0x05U, 0x05U, 0x07U, 0x03U, 0x09U };
    static const uint8_t x509w_oid_any_eku[] = { 0x55U, 0x1DU, 0x25U, 0x00U };
    uint32_t ext_mark = 0U;
    uint32_t oct_mark = 0U;

    if(req->key_usage_bits != 0U) {
        /* X.690 Section 11.2.2 (DER NamedBitList): omit trailing zero bits from KeyUsage BIT STRING. */
        uint8_t ku_bitstr[5];
        uint32_t ku_len = 0U;
        uint32_t i = 0U;
        uint8_t first_byte = 0U;
        uint8_t second_byte = 0U;

        if((req->key_usage_bits & (uint16_t)(~0x01FFU)) != 0U) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        for(i = 0U; i < 8U; i += 1U) {
            if((req->key_usage_bits & (uint32_t)(1UL << i)) != 0U) {
                first_byte = (uint8_t)(first_byte | (uint8_t)(1U << (7U - i)));
            }
        }
        second_byte = ((req->key_usage_bits & 0x0100U) != 0U) ? 0x80U : 0x00U;
        ku_bitstr[0] = 0x03U; /* BIT STRING */
        if(second_byte != 0U) {
            ku_bitstr[1] = 0x03U; /* length: unused-bits + 2 data bytes */
            ku_bitstr[2] = 0x07U; /* 7 unused bits in final byte (bit 8 only) */
            ku_bitstr[3] = first_byte;
            ku_bitstr[4] = second_byte;
            ku_len = 5U;
        } else {
            uint8_t unused = 0U;
            while((unused < 7U) && ((first_byte & (uint8_t)(1U << unused)) == 0U)) {
                unused += 1U;
            }
            ku_bitstr[1] = 0x02U; /* length: unused-bits + 1 data byte */
            ku_bitstr[2] = unused;
            ku_bitstr[3] = first_byte;
            ku_len = 4U;
        }
        x509w_ext_begin(w, x509w_oid_key_usage, (uint32_t)sizeof(x509w_oid_key_usage), 0, &ext_mark, &oct_mark);
        x509w_raw(w, ku_bitstr, ku_len);
        x509w_ext_end(w, ext_mark, oct_mark);
    }

    if((req->san_dns_count > 0U) && (req->san_dns != NULL)) {
        uint32_t i = 0U;
        uint32_t names = 0U;
        for(i = 0U; i < req->san_dns_count; i += 1U) {
            if((req->san_dns[i] == NULL) || (req->san_dns[i][0] == 0U)) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        }
        x509w_ext_begin(w, x509w_oid_subject_alt_name, (uint32_t)sizeof(x509w_oid_subject_alt_name), 0,
                        &ext_mark, &oct_mark);
        names = x509w_open(w);
        for(i = 0U; (i < req->san_dns_count) && (w->err == 0U); i += 1U) {
            /* dNSName [2] IMPLICIT IA5String: encode as IA5 then retag to context-specific 0x82. */
            uint32_t at = w->len;
            uint32_t n = noxtls_asn1_put_ia5_string(&w->buf[w->len], x509w_room(w), req->san_dns[i]);
            if(n < 3U) {
                w->err = 1U;
            } else {
                w->buf[at] = 0x82U;
                x509w_commit(w, n);
            }
        }
        if((w->err == 0U) && (x509w_open_len(w, names) == 0U)) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        x509w_close(w, names, 0x30U);
        x509w_ext_end(w, ext_mark, oct_mark);
    }

    if(req->basic_constraints_ca >= 0) {
        static const uint8_t ca_true[] = { 0x01U, 0x01U, 0xFFU };
        uint32_t bc = 0U;
        int bc_critical = (req->basic_constraints_ca != 0) ? 1 : 0;

        /* RFC 5280 Section 4.2.1.9: pathLenConstraint is forbidden on non-CA certificates. */
        if((req->basic_constraints_ca == 0) && (req->basic_constraints_path_len >= 0)) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        /* RFC 5280 Section 4.2.1.9: CA basicConstraints MUST be marked critical.
         * X.690 Section 11.5: DEFAULT FALSE cA MUST be omitted in DER. */
        x509w_ext_begin(w, x509w_oid_basic_constraints, (uint32_t)sizeof(x509w_oid_basic_constraints), bc_critical,
                        &ext_mark, &oct_mark);
        bc = x509w_open(w);
        if(req->basic_constraints_ca != 0) {
            x509w_raw(w, ca_true, 3U);
            if(req->basic_constraints_path_len >= 0) {
                /* pathLenConstraint INTEGER (0..MAX): put_integer strips leading zero bytes and adds
                 * the sign octet when needed. */
                uint8_t path_be[4];
                uint32_t path_u = (uint32_t)req->basic_constraints_path_len;
                path_be[0] = (uint8_t)(path_u >> 24U);
                path_be[1] = (uint8_t)(path_u >> 16U);
                path_be[2] = (uint8_t)(path_u >> 8U);
                path_be[3] = (uint8_t)path_u;
                x509w_commit(w, noxtls_asn1_put_integer(&w->buf[w->len], x509w_room(w), path_be, (uint32_t)sizeof(path_be)));
            }
        }
        x509w_close(w, bc, 0x30U);
        x509w_ext_end(w, ext_mark, oct_mark);
    }

    if(req->ext_key_usage_bits != 0U) {
        static const struct {
            uint32_t bit;
            const uint8_t *oid;
            uint32_t oid_len;
        } eku_map[] = {
            { X509_EKU_SERVER_AUTH, x509w_oid_kp_server_auth, (uint32_t)sizeof(x509w_oid_kp_server_auth) },
            { X509_EKU_CLIENT_AUTH, x509w_oid_kp_client_auth, (uint32_t)sizeof(x509w_oid_kp_client_auth) },
            { X509_EKU_CODE_SIGNING, x509w_oid_kp_code_signing, (uint32_t)sizeof(x509w_oid_kp_code_signing) },
            { X509_EKU_EMAIL_PROTECTION, x509w_oid_kp_email_protection, (uint32_t)sizeof(x509w_oid_kp_email_protection) },
            { X509_EKU_TIME_STAMPING, x509w_oid_kp_time_stamping, (uint32_t)sizeof(x509w_oid_kp_time_stamping) },
            { X509_EKU_OCSP_SIGNING, x509w_oid_kp_ocsp_signing, (uint32_t)sizeof(x509w_oid_kp_ocsp_signing) },
            { X509_EKU_ANY, x509w_oid_any_eku, (uint32_t)sizeof(x509w_oid_any_eku) },
        };
        const uint32_t eku_known = X509_EKU_SERVER_AUTH | X509_EKU_CLIENT_AUTH | X509_EKU_CODE_SIGNING |
                                   X509_EKU_EMAIL_PROTECTION | X509_EKU_TIME_STAMPING | X509_EKU_OCSP_SIGNING |
                                   X509_EKU_ANY;
        uint32_t i = 0U;
        uint32_t seq = 0U;

        if((req->ext_key_usage_bits & ~eku_known) != 0U) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        x509w_ext_begin(w, x509w_oid_ext_key_usage, (uint32_t)sizeof(x509w_oid_ext_key_usage), 0,
                        &ext_mark, &oct_mark);
        seq = x509w_open(w);
        for(i = 0U; i < (uint32_t)(sizeof(eku_map) / sizeof(eku_map[0])); i += 1U) {
            if((req->ext_key_usage_bits & eku_map[i].bit) != 0U) {
                x509w_oid(w, eku_map[i].oid, eku_map[i].oid_len);
            }
        }
        x509w_close(w, seq, 0x30U);
        x509w_ext_end(w, ext_mark, oct_mark);
    }

    if((req->custom_exts != NULL) && (req->custom_ext_count > 0U)) {
        uint32_t c = 0U;
        for(c = 0U; c < req->custom_ext_count; c += 1U) {
            const noxtls_x509_custom_ext_t *ce = &req->custom_exts[c];
            if((ce->oid == NULL) || (ce->oid_len == 0U) || (ce->value == NULL)) {
                continue;
            }
            x509w_ext_begin(w, ce->oid, ce->oid_len, ce->critical, &ext_mark, &oct_mark);
            x509w_raw(w, ce->value, ce->value_len);
            x509w_ext_end(w, ext_mark, oct_mark);
        }
    }
    return NOXTLS_RETURN_SUCCESS;
}

/* ------------------------------------------------------------------------- */
/* Certificate generation                                                    */
/* ------------------------------------------------------------------------- */

/**
 * @brief Append a Time given as "YYMMDDHHMMSSZ" or "YYYYMMDDHHMMSSZ".
 * @internal
 *
 * RFC 5280 4.1.2.5: dates through 2049 are UTCTime, 2050 and later GeneralizedTime. A four-digit
 * year before 2050 is therefore rewritten as UTCTime.
 *
 * @param[in,out] w W.
 * @param[in] str Str.
 */
static void x509w_time_string(x509w_t *w, const uint8_t *str)
{
    uint32_t year = 0U;
    uint32_t i = 0U;

    /* Read no further than the 13 octets of the UTCTime form, or the first non-digit. */
    while((i < 14U) && (str[i] >= (uint8_t)'0') && (str[i] <= (uint8_t)'9')) {
        i += 1U;
    }
    if((i != 14U) || (str[14] != (uint8_t)'Z')) {
        x509w_commit(w, noxtls_asn1_put_utc_time(&w->buf[w->len], x509w_room(w), str));
        return;
    }
    for(i = 0U; i < 4U; i += 1U) {
        year = (year * 10U) + ((uint32_t)str[i] - (uint32_t)'0');
    }
    if((year >= 1950U) && (year < 2050U)) {
        x509w_commit(w, noxtls_asn1_put_utc_time(&w->buf[w->len], x509w_room(w), &str[2]));
    } else {
        x509w_byte(w, 0x18U);
        x509w_byte(w, 15U);
        x509w_raw(w, str, 15U);
    }
}

/** Inputs of the shared certificate generator. */
typedef struct {
    const uint8_t *serial;
    uint32_t serial_len;
    const uint8_t *issuer_der;
    uint32_t issuer_len;
    const uint8_t *subject_der;
    uint32_t subject_len;
    const uint8_t *not_before_utc;
    const uint8_t *not_after_utc;
    const uint8_t *subject_pk_oid;
    uint32_t subject_pk_oid_len;
    const uint8_t *subject_pk_params;
    uint32_t subject_pk_params_len;
    const uint8_t *subject_pk;
    uint32_t subject_pk_len;
    const uint8_t *sig_oid;
    uint32_t sig_oid_len;
    const uint8_t *sign_key;
    uint32_t sign_key_len;
    noxtls_hash_algos_t hash_algo;
    const x509w_ext_req_t *ext;      /**< NULL: no extensions */
} x509w_cert_req_t;

/**
 * @brief Encode, sign and emit a v3 certificate directly into @p out_der.
 * @internal
 *
 * @param[in] r R.
 * @param[out] out_der Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @param[out] sign_rc Result of the signing step (NOXTLS_RETURN_SUCCESS when not reached).
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_INVALID_PARAM (extension request), or NOXTLS_RETURN_FAILED (encoding / output capacity / signing).
 */
static noxtls_return_t x509w_generate_cert(const x509w_cert_req_t *r, uint8_t *out_der, uint32_t out_max,
                                           uint32_t *out_len, noxtls_return_t *sign_rc)
{
    static const uint8_t version_v3[] = { 0xA0U, 0x03U, 0x02U, 0x01U, 0x02U }; /* [0] EXPLICIT INTEGER 2 */
    x509w_t w;
    uint32_t cert = 0U;
    uint32_t tbs = 0U;
    uint32_t tbs_len = 0U;
    uint32_t bits = 0U;
    uint32_t sig_len = 0U;

    *sign_rc = NOXTLS_RETURN_SUCCESS;

    if(x509w_serial_ok(r->serial, r->serial_len) == 0) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    x509w_init(&w, out_der, out_max);
    cert = x509w_open(&w);
    tbs = x509w_open(&w);
    x509w_raw(&w, version_v3, (uint32_t)sizeof(version_v3));
    x509w_commit(&w, noxtls_asn1_put_integer(&w.buf[w.len], x509w_room(&w), r->serial, r->serial_len));
    /* signature AlgorithmIdentifier: signature OIDs have no parameters; PKCS#1 ones get NULL. */
    x509w_signature_algorithm(&w, r->sig_oid, r->sig_oid_len, r->hash_algo);
    x509w_raw(&w, r->issuer_der, r->issuer_len);
    {
        uint32_t validity = x509w_open(&w);
        x509w_time_string(&w, r->not_before_utc);
        x509w_time_string(&w, r->not_after_utc);
        x509w_close(&w, validity, 0x30U);
    }
    x509w_raw(&w, r->subject_der, r->subject_len);
    x509w_spki(&w, r->subject_pk_oid, r->subject_pk_oid_len, r->subject_pk_params, r->subject_pk_params_len,
               r->subject_pk, r->subject_pk_len);
    if(r->ext != NULL) {
        uint32_t wrap = x509w_open(&w);
        uint32_t list = x509w_open(&w);
        noxtls_return_t ext_rc = x509w_extensions(&w, r->ext);
        if(ext_rc != NOXTLS_RETURN_SUCCESS) {
            return ext_rc;
        }
        if((w.err == 0U) && (x509w_open_len(&w, list) == 0U)) {
            w.len = wrap;  /* nothing requested: no [3] extensions field */
        } else {
            x509w_close(&w, list, 0x30U);
            x509w_close(&w, wrap, 0xA3U);
        }
    }
    x509w_close(&w, tbs, 0x30U);
    if(w.err != 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    tbs_len = w.len - tbs;

    /* signatureAlgorithm, then the signature computed over the TBSCertificate in place. */
    x509w_signature_algorithm(&w, r->sig_oid, r->sig_oid_len, r->hash_algo);
    bits = x509w_open(&w);
    x509w_byte(&w, 0x00U); /* unused bits */
    if(w.err != 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    *sign_rc = x509w_sign_data(r->sig_oid, r->sig_oid_len, r->sign_key, r->sign_key_len, &w.buf[tbs], tbs_len,
                               r->hash_algo, &w.buf[w.len], x509w_room(&w), &sig_len);
    if(*sign_rc != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    x509w_commit(&w, sig_len);
    x509w_close(&w, bits, 0x03U);
    x509w_close(&w, cert, 0x30U);
    if(w.err != 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    *out_len = w.len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Generates a self-signed X.509 certificate (v3) and writes it to DER format.
 *
 * The certificate is encoded and signed directly in @p out_der (no heap workspace).
 * @p out_max must cover the certificate plus X509W_HEADROOM (32) bytes of encoding slack.
 *
 * @param[in] serial The serial number of the certificate.
 * @param[in] serial_len Length of the serial number.
 * @param[in] issuer_der Pointer to the DER-encoded issuer name.
 * @param[in] issuer_len Length of the issuer name.
 * @param[in] subject_der Pointer to the DER-encoded subject name.
 * @param[in] subject_len Length of the subject name.
 * @param[in] not_before_utc The UTC time string for the not before date.
 * @param[in] not_after_utc The UTC time string for the not after date.
 * @param[in] subject_pk_oid Pointer to the OID of the subject public key algorithm.
 * @param[in] subject_pk_oid_len Length of the subject public key algorithm OID.
 * @param[in] subject_pk_params Optional DER AlgorithmIdentifier parameters (EC namedCurve), or NULL.
 * @param[in] subject_pk_params_len Length of @p subject_pk_params.
 * @param[in] subject_pk Pointer to the raw subject public key.
 * @param[in] subject_pk_len Length of the subject public key.
 * @param[in] sig_oid Pointer to the OID of the signature algorithm.
 * @param[in] sig_oid_len Length of the signature algorithm OID.
 * @param[in] sign_key Pointer to the issuer private key.
 * @param[in] sign_key_len Length of the issuer private key.
 * @param[in] hash_algo The hash algorithm to use for signing.
 * @param[out] out_der Pointer to the buffer to receive the DER-encoded output.
 * @param[in] out_max Maximum length of the output buffer.
 * @param[out] out_len Pointer to a uint32_t that will receive the length of the output (not including null terminator).
 * @return NOXTLS_RETURN_SUCCESS on success, or an appropriate error code from @see noxtls_return_t.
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
    uint8_t *out_der, uint32_t out_max, uint32_t *out_len)
{
    x509w_cert_req_t r;
    noxtls_return_t sign_rc = NOXTLS_RETURN_SUCCESS;
    noxtls_return_t rc;

    if((serial == NULL) || (serial_len == 0U) || (issuer_der == NULL) || (issuer_len == 0U) ||
        (subject_der == NULL) || (subject_len == 0U) || (not_before_utc == NULL) || (not_after_utc == NULL) ||
        (subject_pk_oid == NULL) || (subject_pk_oid_len == 0U) || (subject_pk == NULL) || (subject_pk_len == 0U) ||
        (sig_oid == NULL) || (sig_oid_len == 0U) || (sign_key == NULL) || (sign_key_len == 0U) ||
        (out_der == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    r.serial = serial;
    r.serial_len = serial_len;
    r.issuer_der = issuer_der;
    r.issuer_len = issuer_len;
    r.subject_der = subject_der;
    r.subject_len = subject_len;
    r.not_before_utc = not_before_utc;
    r.not_after_utc = not_after_utc;
    r.subject_pk_oid = subject_pk_oid;
    r.subject_pk_oid_len = subject_pk_oid_len;
    r.subject_pk_params = subject_pk_params;
    r.subject_pk_params_len = subject_pk_params_len;
    r.subject_pk = subject_pk;
    r.subject_pk_len = subject_pk_len;
    r.sig_oid = sig_oid;
    r.sig_oid_len = sig_oid_len;
    r.sign_key = sign_key;
    r.sign_key_len = sign_key_len;
    r.hash_algo = hash_algo;
    r.ext = NULL;
    rc = x509w_generate_cert(&r, out_der, out_max, out_len, &sign_rc);
    /* As before, a signing failure reports the signer's error code. */
    return (sign_rc != NOXTLS_RETURN_SUCCESS) ? sign_rc : rc;
}

/* Backward-compatible thin wrapper: callers that pre-date subject_pk_params
 * (RSA, EdDSA, ML-DSA, SLH-DSA — all algorithms whose AlgorithmIdentifier
 * has either NULL or absent parameters). For ECC the *_ex variant must be
 * used with the namedCurve OID DER as @p subject_pk_params. */

/**
 * @brief Generate a self-signed certificate
 *
 * @param[in] serial The serial number.
 * @param[in] serial_len The length of the serial number.
 * @param[in] issuer_der The issuer DER.
 * @param[in] issuer_len The length of the issuer DER.
 * @param[in] subject_der The subject DER.
 * @param[in] subject_len The length of the subject DER.
 * @param[in] not_before_utc The not before UTC.
 * @param[in] not_after_utc The not after UTC.
 * @param[in] subject_pk_oid The subject public key OID.
 * @param[in] subject_pk_oid_len The length of the subject public key OID.
 * @param[in] subject_pk The subject public key.
 * @param[in] subject_pk_len The length of the subject public key.
 * @param[in] sig_oid The signature OID.
 * @param[in] sig_oid_len The length of the signature OID.
 * @param[in] sign_key The sign key.
 * @param[in] sign_key_len The length of the sign key.
 * @param[in] hash_algo The hash algorithm.
 * @param[out] out_der The output DER.
 * @param[in] out_max The maximum length of the output DER.
 * @param[out] out_len The length of the output DER.
 * @return The return value.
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
    uint8_t *out_der, uint32_t out_max, uint32_t *out_len)
{
    return noxtls_x509_certificate_generate_self_signed_ex(
        serial, serial_len,
        issuer_der, issuer_len,
        subject_der, subject_len,
        not_before_utc, not_after_utc,
        subject_pk_oid, subject_pk_oid_len,
        NULL, 0,
        subject_pk, subject_pk_len,
        sig_oid, sig_oid_len,
        sign_key, sign_key_len,
        hash_algo,
        out_der, out_max, out_len);
}

/**
 * @brief namedCurve parameters for an id-ecPublicKey subject key given without parameters.
 * @internal
 *
 * RFC 5480 requires the namedCurve. The *_with_extensions* generators have no parameters
 * argument, so the curve is taken from the signing key when its point size matches the
 * subject key (always true for a self-signed certificate), otherwise from the NIST curve of
 * that point size.
 *
 * @param[in] sign_key Signing key (DER or PEM).
 * @param[in] sign_key_len Length of @p sign_key.
 * @param[in] point_len Length of the subject public key (uncompressed point).
 * @param[out] curve_der namedCurve OBJECT IDENTIFIER TLV.
 * @param[in] curve_der_max Capacity of @p curve_der.
 * @return Length of @p curve_der, or 0 when no curve fits.
 */
static uint32_t x509w_ec_named_curve(const uint8_t *sign_key, uint32_t sign_key_len, uint32_t point_len,
                                     uint8_t *curve_der, uint32_t curve_der_max)
{
    static const uint8_t oid_p192[] = { 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x03U, 0x01U, 0x01U };
    static const uint8_t oid_p224[] = { 0x2BU, 0x81U, 0x04U, 0x00U, 0x21U };
    static const uint8_t oid_p256[] = { 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x03U, 0x01U, 0x07U };
    static const uint8_t oid_p384[] = { 0x2BU, 0x81U, 0x04U, 0x00U, 0x22U };
    static const uint8_t oid_p521[] = { 0x2BU, 0x81U, 0x04U, 0x00U, 0x23U };
    static const uint8_t oid_k256[] = { 0x2BU, 0x81U, 0x04U, 0x00U, 0x0AU };
    static const uint8_t oid_bp256[] = { 0x2BU, 0x24U, 0x03U, 0x03U, 0x02U, 0x08U, 0x01U, 0x01U, 0x07U };
    static const uint8_t oid_bp384[] = { 0x2BU, 0x24U, 0x03U, 0x03U, 0x02U, 0x08U, 0x01U, 0x01U, 0x0BU };
    static const uint8_t oid_bp512[] = { 0x2BU, 0x24U, 0x03U, 0x03U, 0x02U, 0x08U, 0x01U, 0x01U, 0x0DU };
    static const struct {
        const uint8_t *oid;
        uint32_t oid_len;
        uint32_t point_len;
        uint8_t nist_default;
    } curves[] = {
        { oid_p192, (uint32_t)sizeof(oid_p192), 49U, 1U },
        { oid_p224, (uint32_t)sizeof(oid_p224), 57U, 1U },
        { oid_p256, (uint32_t)sizeof(oid_p256), 65U, 1U },
        { oid_p384, (uint32_t)sizeof(oid_p384), 97U, 1U },
        { oid_p521, (uint32_t)sizeof(oid_p521), 133U, 1U },
        { oid_k256, (uint32_t)sizeof(oid_k256), 65U, 0U },
        { oid_bp256, (uint32_t)sizeof(oid_bp256), 65U, 0U },
        { oid_bp384, (uint32_t)sizeof(oid_bp384), 97U, 0U },
        { oid_bp512, (uint32_t)sizeof(oid_bp512), 129U, 1U },
    };
    x509_private_key_t key;
    noxtls_return_t key_rc;
    uint32_t i = 0U;
    uint32_t found = 0xFFFFFFFFU;

    (void)noxtls_x509_private_key_init(&key);
    key_rc = noxtls_x509_private_key_parse_der(&key, sign_key, sign_key_len);
    if(key_rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_x509_private_key_free(&key);
        (void)noxtls_x509_private_key_init(&key);
        key_rc = noxtls_x509_private_key_parse_pem(&key, sign_key, sign_key_len);
    }
    if((key_rc == NOXTLS_RETURN_SUCCESS) && (key.key_type == X509_PRIVATE_KEY_ECC)) {
        for(i = 0U; i < (uint32_t)(sizeof(curves) / sizeof(curves[0])); i += 1U) {
            if((curves[i].point_len == point_len) && (key.ecc_curve_oid_len == curves[i].oid_len)) {
                if(noxtls_ct_equal(key.ecc_curve_oid, curves[i].oid, curves[i].oid_len) != 0) {
                    found = i;
                }
            }
        }
    }
    (void)noxtls_x509_private_key_free(&key);
    for(i = 0U; (i < (uint32_t)(sizeof(curves) / sizeof(curves[0]))) && (found == 0xFFFFFFFFU); i += 1U) {
        if((curves[i].point_len == point_len) && (curves[i].nist_default != 0U)) {
            found = i;
        }
    }
    if(found == 0xFFFFFFFFU) {
        return 0U;
    }
    return noxtls_asn1_put_oid_raw(curve_der, curve_der_max, curves[found].oid, curves[found].oid_len);
}

/**
 * @brief Generates a self-signed X.509 certificate (v3) with extensions and writes it to DER format.
 *
 * @param[in] serial The serial number of the certificate.
 * @param[in] serial_len Length of the serial number.
 * @param[in] issuer_der Pointer to the DER-encoded issuer name.
 * @param[in] issuer_len Length of the issuer name.
 * @param[in] subject_der Pointer to the DER-encoded subject name.
 * @param[in] subject_len Length of the subject name.
 * @param[in] not_before_utc The UTC time string for the not before date.
 * @param[in] not_after_utc The UTC time string for the not after date.
 * @param[in] subject_pk_oid Pointer to the OID of the subject public key algorithm.
 * @param[in] subject_pk_oid_len Length of the subject public key algorithm OID.
 * @param[in] subject_pk Pointer to the raw subject public key.
 * @param[in] subject_pk_len Length of the subject public key.
 * @param[in] sig_oid Pointer to the OID of the signature algorithm.
 * @param[in] sig_oid_len Length of the signature algorithm OID.
 * @param[in] sign_key Pointer to the issuer private key.
 * @param[in] sign_key_len Length of the issuer private key.
 * @param[in] hash_algo The hash algorithm to use for signing.
 * @param[in] san_dns Pointer to the array of DNS names.
 * @param[in] san_dns_count Number of DNS names.
 * @param[in] key_usage_bits Bit mask of key usage bits.
 * @param[out] out_der Pointer to the buffer to receive the DER-encoded output.
 * @param[in] out_max Maximum length of the output buffer.
 * @param[out] out_len Pointer to a uint32_t that will receive the length of the output (not including null terminator).
 * @return NOXTLS_RETURN_SUCCESS on success, or an appropriate error code from @see noxtls_return_t.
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
    uint8_t *out_der, uint32_t out_max, uint32_t *out_len)
{
    return noxtls_x509_certificate_generate_self_signed_with_extensions_ex(
        serial, serial_len,
        issuer_der, issuer_len,
        subject_der, subject_len,
        not_before_utc, not_after_utc,
        subject_pk_oid, subject_pk_oid_len,
        subject_pk, subject_pk_len,
        sig_oid, sig_oid_len,
        sign_key, sign_key_len,
        hash_algo,
        san_dns, san_dns_count,
        key_usage_bits,
        -1, X509_BC_PATH_LEN_ABSENT,
        0,
        NULL, 0,
        out_der, out_max, out_len);
}

/**
 * @brief Generates a self-signed X.509 certificate (v3) with extensions and writes it to DER format.
 *
 * Encoded and signed directly in @p out_der (no heap workspace; @p out_max must cover the
 * certificate plus 32 bytes of encoding slack). For an id-ecPublicKey subject key the RFC 5480
 * namedCurve parameter is emitted (taken from the signing key when its curve matches the
 * subject point size, otherwise the NIST curve of that size).
 *
 * @param[in] serial The serial number of the certificate.
 * @param[in] serial_len Length of the serial number.
 * @param[in] issuer_der Pointer to the DER-encoded issuer name.
 * @param[in] issuer_len Length of the issuer name.
 * @param[in] subject_der Pointer to the DER-encoded subject name.
 * @param[in] subject_len Length of the subject name.
 * @param[in] not_before_utc The UTC time string for the not before date.
 * @param[in] not_after_utc The UTC time string for the not after date.
 * @param[in] subject_pk_oid Pointer to the OID of the subject public key algorithm.
 * @param[in] subject_pk_oid_len Length of the subject public key algorithm OID.
 * @param[in] subject_pk Pointer to the raw subject public key.
 * @param[in] subject_pk_len Length of the subject public key.
 * @param[in] sig_oid Pointer to the OID of the signature algorithm.
 * @param[in] sig_oid_len Length of the signature algorithm OID.
 * @param[in] sign_key Pointer to the issuer private key.
 * @param[in] sign_key_len Length of the issuer private key.
 * @param[in] hash_algo The hash algorithm to use for signing.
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
 * @return NOXTLS_RETURN_SUCCESS on success, or an appropriate error code from @see noxtls_return_t.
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
    uint8_t *out_der, uint32_t out_max, uint32_t *out_len)
{
    static const uint8_t ec_public_key_oid[] = { 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x02U, 0x01U };
    x509w_cert_req_t r;
    x509w_ext_req_t ext;
    uint8_t curve_der[16];
    uint32_t curve_der_len = 0U;
    noxtls_return_t sign_rc = NOXTLS_RETURN_SUCCESS;

    if((serial == NULL) || (serial_len == 0U) || (issuer_der == NULL) || (issuer_len == 0U) ||
        (subject_der == NULL) || (subject_len == 0U) || (not_before_utc == NULL) || (not_after_utc == NULL) ||
        (subject_pk_oid == NULL) || (subject_pk_oid_len == 0U) || (subject_pk == NULL) || (subject_pk_len == 0U) ||
        (sig_oid == NULL) || (sig_oid_len == 0U) || (sign_key == NULL) || (sign_key_len == 0U) ||
        (out_der == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(((san_dns_count > 0U) && (san_dns == NULL)) || (san_dns_count > X509_SAN_DNS_MAX)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((custom_ext_count > 0U) && (custom_exts == NULL)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(subject_pk_oid_len == (uint32_t)sizeof(ec_public_key_oid)) {
        if(noxtls_ct_equal(subject_pk_oid, ec_public_key_oid, sizeof(ec_public_key_oid)) != 0) {
            curve_der_len = x509w_ec_named_curve(sign_key, sign_key_len, subject_pk_len, curve_der,
                                                 (uint32_t)sizeof(curve_der));
            if(curve_der_len == 0U) {
                return NOXTLS_RETURN_INVALID_PARAM;  /* no RFC 5480 namedCurve for this point size */
            }
        }
    }

    ext.san_dns = san_dns;
    ext.san_dns_count = san_dns_count;
    ext.key_usage_bits = key_usage_bits;
    ext.basic_constraints_ca = basic_constraints_ca;
    ext.basic_constraints_path_len = basic_constraints_path_len;
    ext.ext_key_usage_bits = ext_key_usage_bits;
    ext.custom_exts = custom_exts;
    ext.custom_ext_count = custom_ext_count;

    r.serial = serial;
    r.serial_len = serial_len;
    r.issuer_der = issuer_der;
    r.issuer_len = issuer_len;
    r.subject_der = subject_der;
    r.subject_len = subject_len;
    r.not_before_utc = not_before_utc;
    r.not_after_utc = not_after_utc;
    r.subject_pk_oid = subject_pk_oid;
    r.subject_pk_oid_len = subject_pk_oid_len;
    r.subject_pk_params = (curve_der_len != 0U) ? curve_der : NULL;
    r.subject_pk_params_len = curve_der_len;
    r.subject_pk = subject_pk;
    r.subject_pk_len = subject_pk_len;
    r.sig_oid = sig_oid;
    r.sig_oid_len = sig_oid_len;
    r.sign_key = sign_key;
    r.sign_key_len = sign_key_len;
    r.hash_algo = hash_algo;
    r.ext = &ext;
    return x509w_generate_cert(&r, out_der, out_max, out_len, &sign_rc);
}

/**
 * @brief Generates a PKCS#10 Certificate Signing Request (RFC 2986) in DER format.
 *
 * CertificationRequestInfo is version 0, subject, subjectPKInfo and an empty attributes
 * field. Encoded and signed directly in @p out_der (no heap workspace; @p out_max must cover
 * the request plus 32 bytes of encoding slack).
 *
 * @param[in] subject_der Pointer to the DER-encoded subject name.
 * @param[in] subject_len Length of the subject name.
 * @param[in] subject_pk_oid Pointer to the OID of the subject public key algorithm.
 * @param[in] subject_pk_oid_len Length of the subject public key algorithm OID.
 * @param[in] subject_pk Pointer to the raw subject public key.
 * @param[in] subject_pk_len Length of the subject public key.
 * @param[in] sig_oid Pointer to the OID of the signature algorithm.
 * @param[in] sig_oid_len Length of the signature algorithm OID.
 * @param[in] sign_key Pointer to the issuer private key.
 * @param[in] sign_key_len Length of the issuer private key.
 * @param[in] hash_algo The hash algorithm to use for signing.
 * @param[out] out_der Pointer to the buffer to receive the DER-encoded output.
 * @param[in] out_max Maximum length of the output buffer.
 * @param[out] out_len Pointer to a uint32_t that will receive the length of the output (not including null terminator).
 * @return NOXTLS_RETURN_SUCCESS on success, or an appropriate error code from @see noxtls_return_t.
 */
noxtls_return_t noxtls_x509_csr_create_der(
    const uint8_t *subject_der, uint32_t subject_len,
    const uint8_t *subject_pk_oid, uint32_t subject_pk_oid_len,
    const uint8_t *subject_pk, uint32_t subject_pk_len,
    const uint8_t *sig_oid, uint32_t sig_oid_len,
    const uint8_t *sign_key, uint32_t sign_key_len,
    noxtls_hash_algos_t hash_algo,
    uint8_t *out_der, uint32_t out_max, uint32_t *out_len)
{
    static const uint8_t version_v1[] = { 0x02U, 0x01U, 0x00U };  /* INTEGER 0 */
    static const uint8_t no_attributes[] = { 0xA0U, 0x00U };     /* [0] IMPLICIT SET OF Attribute */
    static const uint8_t ec_public_key_oid[] = { 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x02U, 0x01U };
    uint8_t curve_der[40] = {0};
    uint32_t curve_der_len = 0U;
    x509w_t w;
    uint32_t cr = 0U;
    uint32_t cri = 0U;
    uint32_t cri_len = 0U;
    uint32_t bits = 0U;
    uint32_t sig_len = 0U;

    if((subject_der == NULL) || (subject_len == 0U) ||
        (subject_pk_oid == NULL) || (subject_pk_oid_len == 0U) ||
        (subject_pk == NULL) || (subject_pk_len == 0U) ||
        (sig_oid == NULL) || (sig_oid_len == 0U) ||
        (sign_key == NULL) || (sign_key_len == 0U) ||
        (out_der == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    /* The CSR API has no separate parameters argument. For EC, obtain namedCurve from the
     * signing key rather than omit it from SPKI (the request is signed with the subject key). */
    if((subject_pk_oid_len == sizeof(ec_public_key_oid)) &&
        (memcmp(subject_pk_oid, ec_public_key_oid, sizeof(ec_public_key_oid)) == 0)) {
        x509_private_key_t key;
        noxtls_return_t key_rc;
        (void)noxtls_x509_private_key_init(&key);
        key_rc = noxtls_x509_private_key_parse_der(&key, sign_key, sign_key_len);
        if(key_rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_x509_private_key_free(&key);
            (void)noxtls_x509_private_key_init(&key);
            key_rc = noxtls_x509_private_key_parse_pem(&key, sign_key, sign_key_len);
        }
        if((key_rc == NOXTLS_RETURN_SUCCESS) && (key.key_type == X509_PRIVATE_KEY_ECC) &&
            (key.ecc_curve_oid_len > 0U) && (key.ecc_curve_oid_len <= sizeof(key.ecc_curve_oid))) {
            curve_der_len = noxtls_asn1_put_oid_raw(curve_der, sizeof(curve_der),
                key.ecc_curve_oid, key.ecc_curve_oid_len);
        }
        (void)noxtls_x509_private_key_free(&key);
        if(curve_der_len == 0U) {
            return NOXTLS_RETURN_FAILED;
        }
    }

    x509w_init(&w, out_der, out_max);
    cr = x509w_open(&w);
    cri = x509w_open(&w);
    x509w_raw(&w, version_v1, (uint32_t)sizeof(version_v1));
    x509w_raw(&w, subject_der, subject_len);
    x509w_spki(&w, subject_pk_oid, subject_pk_oid_len, (curve_der_len != 0U) ? curve_der : NULL, curve_der_len,
               subject_pk, subject_pk_len);
    x509w_raw(&w, no_attributes, (uint32_t)sizeof(no_attributes));
    x509w_close(&w, cri, 0x30U);
    if(w.err != 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    cri_len = w.len - cri;

    x509w_signature_algorithm(&w, sig_oid, sig_oid_len, hash_algo);
    bits = x509w_open(&w);
    x509w_byte(&w, 0x00U); /* unused bits */
    if(w.err != 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    if(x509w_sign_data(sig_oid, sig_oid_len, sign_key, sign_key_len, &w.buf[cri], cri_len, hash_algo,
                       &w.buf[w.len], x509w_room(&w), &sig_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    x509w_commit(&w, sig_len);
    x509w_close(&w, bits, 0x03U);
    x509w_close(&w, cr, 0x30U);
    if(w.err != 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    *out_len = w.len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Generates a PKCS#10 Certificate Signing Request (RFC 2986) in PEM format.
 *
 * The DER request is built in @p out_pem, moved to the end of the buffer and encoded forward
 * in place (the base64 writer stays behind the DER it reads), so no DER staging buffer is
 * allocated. On failure the contents of @p out_pem are unspecified.
 *
 * @param[in] subject_der Pointer to the DER-encoded subject name.
 * @param[in] subject_len Length of the subject name.
 * @param[in] subject_pk_oid Pointer to the OID of the subject public key algorithm.
 * @param[in] subject_pk_oid_len Length of the subject public key algorithm OID.
 * @param[in] subject_pk Pointer to the raw subject public key.
 * @param[in] subject_pk_len Length of the subject public key.
 * @param[in] sig_oid Pointer to the OID of the signature algorithm.
 * @param[in] sig_oid_len Length of the signature algorithm OID.
 * @param[in] sign_key Pointer to the issuer private key.
 * @param[in] sign_key_len Length of the issuer private key.
 * @param[in] hash_algo The hash algorithm to use for signing.
 * @param[out] out_pem Pointer to the buffer to receive the PEM-encoded output (null-terminated).
 * @param[in] out_max Maximum length of the output buffer.
 * @param[out] out_len Pointer to a uint32_t that will receive the length of the output (not including null terminator).
 * @return NOXTLS_RETURN_SUCCESS on success, or an appropriate error code from @see noxtls_return_t.
 */
noxtls_return_t noxtls_x509_csr_create_pem(
    const uint8_t *subject_der, uint32_t subject_len,
    const uint8_t *subject_pk_oid, uint32_t subject_pk_oid_len,
    const uint8_t *subject_pk, uint32_t subject_pk_len,
    const uint8_t *sig_oid, uint32_t sig_oid_len,
    const uint8_t *sign_key, uint32_t sign_key_len,
    noxtls_hash_algos_t hash_algo,
    uint8_t *out_pem, uint32_t out_max, uint32_t *out_len)
{
    uint32_t der_len = 0U;
    uint32_t der_off = 0U;

    if((out_pem == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    if(noxtls_x509_csr_create_der(subject_der, subject_len,
            subject_pk_oid, subject_pk_oid_len, subject_pk, subject_pk_len,
            sig_oid, sig_oid_len, sign_key, sign_key_len, hash_algo,
            out_pem, out_max, &der_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    /* Move the DER to the end of the buffer; the bounded encoder checks the PEM fits before
     * writing and then writes strictly behind the DER bytes it still has to read. */
    der_off = out_max - der_len;
    noxtls_move_u8(&out_pem[der_off], (size_t)der_len, out_pem, (size_t)der_len);
    return noxtls_csr_der_to_pem_ex(&out_pem[der_off], der_len, out_pem, out_max, out_len);
}

/* ------------------------------------------------------------------------- */
/* Distinguished names                                                       */
/* ------------------------------------------------------------------------- */

#define X509W_STR_UTF8      0x0CU
#define X509W_STR_PRINTABLE 0x13U
#define X509W_STR_IA5       0x16U
#define X509W_DN_MAX_ATTRS  16U

/** Per-attribute encoding rule, indexed by NOXTLS_X509_DN_* - 1. */
typedef struct
{
    const char *key;
    const uint8_t *oid;
    uint8_t oid_len;
    uint8_t tag;            /* required string type, or 0: PrintableString / UTF8String */
    uint16_t max_len;
} x509w_dn_rule_t;

static const uint8_t x509w_dn_oid_C[] = { 0x55U, 0x04U, 0x06U };
static const uint8_t x509w_dn_oid_ST[] = { 0x55U, 0x04U, 0x08U };
static const uint8_t x509w_dn_oid_L[] = { 0x55U, 0x04U, 0x07U };
static const uint8_t x509w_dn_oid_O[] = { 0x55U, 0x04U, 0x0AU };
static const uint8_t x509w_dn_oid_OU[] = { 0x55U, 0x04U, 0x0BU };
static const uint8_t x509w_dn_oid_CN[] = { 0x55U, 0x04U, 0x03U };
static const uint8_t x509w_dn_oid_serialNumber[] = { 0x55U, 0x04U, 0x05U };
static const uint8_t x509w_dn_oid_emailAddress[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x09U, 0x01U };
static const uint8_t x509w_dn_oid_DC[] = { 0x09U, 0x92U, 0x26U, 0x89U, 0x93U, 0xF2U, 0x2CU, 0x64U, 0x01U, 0x19U };

static const x509w_dn_rule_t x509w_dn_rules[] = {
    { "C", x509w_dn_oid_C, (uint8_t)sizeof(x509w_dn_oid_C), X509W_STR_PRINTABLE, 2U },
    { "ST", x509w_dn_oid_ST, (uint8_t)sizeof(x509w_dn_oid_ST), 0U, 128U },
    { "L", x509w_dn_oid_L, (uint8_t)sizeof(x509w_dn_oid_L), 0U, 128U },
    { "O", x509w_dn_oid_O, (uint8_t)sizeof(x509w_dn_oid_O), 0U, 64U },
    { "OU", x509w_dn_oid_OU, (uint8_t)sizeof(x509w_dn_oid_OU), 0U, 64U },
    { "CN", x509w_dn_oid_CN, (uint8_t)sizeof(x509w_dn_oid_CN), 0U, 64U },
    { "serialNumber", x509w_dn_oid_serialNumber, (uint8_t)sizeof(x509w_dn_oid_serialNumber), X509W_STR_PRINTABLE, 64U },
    { "emailAddress", x509w_dn_oid_emailAddress, (uint8_t)sizeof(x509w_dn_oid_emailAddress), X509W_STR_IA5, 255U },
    { "DC", x509w_dn_oid_DC, (uint8_t)sizeof(x509w_dn_oid_DC), X509W_STR_IA5,
      63U },
};
#define X509W_DN_RULES ((uint32_t)(sizeof(x509w_dn_rules) / sizeof(x509w_dn_rules[0])))

/**
 * @brief Handle x509w is printable.
 * @internal
 *
 * @param[in] s S.
 * @param[in] len Length of the input data in bytes.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509w_is_printable(const uint8_t *s, uint32_t len)
{
    uint32_t i = 0U;

    for(i = 0U; i < len; i += 1U) {
        uint8_t c = s[i];
        int ok = (((c >= (uint8_t)'a') && (c <= (uint8_t)'z')) || ((c >= (uint8_t)'A') && (c <= (uint8_t)'Z')) ||
                  ((c >= (uint8_t)'0') && (c <= (uint8_t)'9')) || (c == (uint8_t)' ') || (c == (uint8_t)'\'') ||
                  (c == (uint8_t)'(') || (c == (uint8_t)')') || (c == (uint8_t)'+') || (c == (uint8_t)',') ||
                  (c == (uint8_t)'-') || (c == (uint8_t)'.') || (c == (uint8_t)'/') || (c == (uint8_t)':') ||
                  (c == (uint8_t)'=') || (c == (uint8_t)'?')) ? 1 : 0;
        if(ok == 0) {
            return 0;
        }
    }
    return 1;
}

/**
 * @brief Well-formed UTF-8 (RFC 3629) without C0 controls or DEL.
 * @internal
 *
 * @param[in] s S.
 * @param[in] len Length of the input data in bytes.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509w_is_utf8(const uint8_t *s, uint32_t len)
{
    uint32_t i = 0U;

    while(i < len) {
        uint8_t c = s[i];
        uint32_t extra = 0U;
        uint32_t cp = 0U;
        uint32_t min = 0U;
        uint32_t k = 0U;

        if(c < 0x80U) {
            if((c < 0x20U) || (c == 0x7FU)) {
                return 0;
            }
            i += 1U;
            continue;
        }
        if((c & 0xE0U) == 0xC0U) {
            extra = 1U;
            cp = (uint32_t)c & 0x1FU;
            min = 0x80U;
        } else if((c & 0xF0U) == 0xE0U) {
            extra = 2U;
            cp = (uint32_t)c & 0x0FU;
            min = 0x800U;
        } else if((c & 0xF8U) == 0xF0U) {
            extra = 3U;
            cp = (uint32_t)c & 0x07U;
            min = 0x10000U;
        } else {
            /* MISRA 15.7: final else path */
            return 0;
        }
        if(extra >= (len - i)) {
            return 0;
        }
        for(k = 1U; k <= extra; k += 1U) {
            if((s[i + k] & 0xC0U) != 0x80U) {
                return 0;
            }
            cp = (cp << 6U) | ((uint32_t)s[i + k] & 0x3FU);
        }
        if((cp < min) || (cp > 0x10FFFFU) || ((cp >= 0xD800U) && (cp <= 0xDFFFU))) {
            return 0;
        }
        i += extra + 1U;
    }
    return 1;
}

/**
 * @brief Append a primitive element.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] tag Tag.
 * @param[in] value Value.
 * @param[in] len Length of the input data in bytes.
 */
static void x509w_tlv(x509w_t *w, uint8_t tag, const uint8_t *value, uint32_t len)
{
    uint8_t hdr[X509W_HDR_MAX];
    uint32_t n = noxtls_asn1_put_length(&hdr[1], X509W_HDR_MAX - 1U, len);

    if(n == 0U) {
        w->err = 1U;
        return;
    }
    hdr[0] = tag;
    x509w_raw(w, hdr, n + 1U);
    x509w_raw(w, value, len);
}

/**
 * @brief Append one RelativeDistinguishedName; 0 when the value is not acceptable for the type.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] type Type.
 * @param[in] value Value.
 * @param[in] len Length of the input data in bytes.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509w_rdn(x509w_t *w, uint8_t type, const uint8_t *value, uint32_t len)
{
    const x509w_dn_rule_t *rule = NULL;
    uint32_t rdn = 0U;
    uint32_t atv = 0U;
    uint8_t tag = 0U;

    if((type == 0U) || ((uint32_t)type > X509W_DN_RULES) || (value == NULL) || (len == 0U)) {
        return 0;
    }
    rule = &x509w_dn_rules[(uint32_t)type - 1U];
    if((len > (uint32_t)rule->max_len) || (x509w_is_utf8(value, len) == 0) ||
       ((type == NOXTLS_X509_DN_COUNTRY) && (len != 2U))) {
        return 0;
    }
    tag = rule->tag;
    if(tag == 0U) {
        tag = (x509w_is_printable(value, len) != 0) ? X509W_STR_PRINTABLE : X509W_STR_UTF8;
    } else if(tag == X509W_STR_PRINTABLE) {
        if(x509w_is_printable(value, len) == 0) {
            return 0;
        }
    } else {
        uint32_t i = 0U;
        for(i = 0U; i < len; i += 1U) {
            if(value[i] >= 0x80U) {
                return 0;
            }
        }
    }
    rdn = x509w_open(w);
    atv = x509w_open(w);
    x509w_oid(w, rule->oid, rule->oid_len);
    x509w_tlv(w, tag, value, len);
    x509w_close(w, atv, 0x30U);
    x509w_close(w, rdn, 0x31U);
    return 1;
}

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
                                     uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    x509w_t w;
    uint32_t name = 0U;
    uint32_t i = 0U;

    if((attrs == NULL) || (out == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *out_len = 0U;
    if((count == 0U) || (count > X509W_DN_MAX_ATTRS)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    x509w_init(&w, out, out_max);
    name = x509w_open(&w);
    for(i = 0U; i < count; i += 1U) {
        if(x509w_rdn(&w, attrs[i].type, attrs[i].value, attrs[i].value_len) == 0) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
    }
    x509w_close(&w, name, 0x30U);
    if(w.err != 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    *out_len = w.len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief NOXTLS_X509_DN_* of the @p len byte key, or 0.
 * @internal
 *
 * @param[in] key Key.
 * @param[in] len Length of the input data in bytes.
 * @return Computed value.
 */
static uint8_t x509w_dn_type(const uint8_t *key, uint32_t len)
{
    uint32_t r = 0U;

    for(r = 0U; r < X509W_DN_RULES; r += 1U) {
        const char *k = x509w_dn_rules[r].key;
        uint32_t i = 0U;
        while((i < len) && (k[i] != '\0') && ((uint8_t)k[i] == key[i])) {
            i += 1U;
        }
        if((i == len) && (k[i] == '\0')) {
            return (uint8_t)(r + 1U);
        }
    }
    return 0U;
}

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
noxtls_return_t noxtls_x509_dn_from_string(const uint8_t *text, uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    x509w_t w;
    uint8_t value[256];
    uint32_t name = 0U;
    uint32_t pos = 0U;
    uint32_t count = 0U;

    if((text == NULL) || (out == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *out_len = 0U;
    x509w_init(&w, out, out_max);
    name = x509w_open(&w);
    while(text[pos] != 0U) {
        uint32_t key_start = 0U;
        uint32_t key_len = 0U;
        uint32_t n = 0U;

        if((text[pos] != (uint8_t)'/') || (count >= X509W_DN_MAX_ATTRS)) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        pos += 1U;
        key_start = pos;
        while((text[pos] != 0U) && (text[pos] != (uint8_t)'=')) {
            pos += 1U;
        }
        if(text[pos] == 0U) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        key_len = pos - key_start;
        pos += 1U;
        while((text[pos] != 0U) && (text[pos] != (uint8_t)'/')) {
            if((text[pos] == (uint8_t)'\\') && (text[pos + 1U] != 0U)) {
                pos += 1U;
            }
            if(n >= (uint32_t)sizeof(value)) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            value[n] = text[pos];
            n += 1U;
            pos += 1U;
        }
        if(x509w_rdn(&w, x509w_dn_type(&text[key_start], key_len), value, n) == 0) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        count += 1U;
    }
    if(count == 0U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    x509w_close(&w, name, 0x30U);
    if(w.err != 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    *out_len = w.len;
    return NOXTLS_RETURN_SUCCESS;
}

/* ------------------------------------------------------------------------- */
/* Time, keys and extensions                                                 */
/* ------------------------------------------------------------------------- */

/**
 * @brief Handle x509w two digits.
 * @internal
 *
 * @param[out] out Output buffer.
 * @param[in] v V.
 */
static void x509w_two_digits(uint8_t *out, uint32_t v)
{
    out[0] = (uint8_t)((uint32_t)'0' + ((v / 10U) % 10U));
    out[1] = (uint8_t)((uint32_t)'0' + (v % 10U));
}

/**
 * @brief Append a Time for @p t seconds since the Unix epoch (years 1950 to 9999).
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] t T.
 */
static void x509w_time(x509w_t *w, int64_t t)
{
    /* 1950-01-01T00:00:00Z .. 9999-12-31T23:59:59Z */
    const int64_t t_min = -631152000;
    const int64_t t_max = 253402300799;
    int64_t days = 0;
    int64_t secs = 0;
    int64_t z = 0;
    int64_t era = 0;
    int64_t doe = 0;
    int64_t yoe = 0;
    int64_t doy = 0;
    int64_t mp = 0;
    int64_t part = 0;
    uint32_t year = 0U;
    uint32_t month = 0U;
    uint32_t day = 0U;
    uint8_t s[16];

    if((t < t_min) || (t > t_max)) {
        w->err = 1U;
        return;
    }
    days = t / 86400;
    secs = t % 86400;
    if(secs < 0) {
        secs += 86400;
        days -= 1;
    }
    /* Proleptic Gregorian date from the day count. */
    z = days + 719468;
    era = z / 146097;
    doe = z - (era * 146097);
    yoe = (doe - (doe / 1460) + (doe / 36524) - (doe / 146096)) / 365;
    doy = doe - ((365 * yoe) + (yoe / 4) - (yoe / 100));
    mp = ((5 * doy) + 2) / 153;
    part = doy - (((153 * mp) + 2) / 5) + 1;
    day = (uint32_t)part;
    part = (mp < 10) ? (mp + 3) : (mp - 9);
    month = (uint32_t)part;
    part = yoe + (era * 400) + ((month <= 2U) ? 1 : 0);
    year = (uint32_t)part;

    x509w_two_digits(&s[0], year / 100U);
    x509w_two_digits(&s[2], year % 100U);
    x509w_two_digits(&s[4], month);
    x509w_two_digits(&s[6], day);
    part = secs / 3600;
    x509w_two_digits(&s[8], (uint32_t)part);
    part = (secs / 60) % 60;
    x509w_two_digits(&s[10], (uint32_t)part);
    part = secs % 60;
    x509w_two_digits(&s[12], (uint32_t)part);
    s[14] = (uint8_t)'Z';
    if(year < 2050U) {
        x509w_tlv(w, 0x17U, &s[2], 13U);
    } else {
        x509w_tlv(w, 0x18U, s, 15U);
    }
}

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
                                       uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    x509w_t w;

    if((alg_oid == NULL) || (public_key == NULL) || (out == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *out_len = 0U;
    if((alg_oid_len == 0U) || (public_key_len == 0U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    x509w_init(&w, out, out_max);
    x509w_spki(&w, alg_oid, alg_oid_len, params, params_len, public_key, public_key_len);
    if(w.err != 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    *out_len = w.len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Same identifier from the subjectPublicKey bits (as kept by a parsed certificate).
 *
 * @param[in] public_key Public key.
 * @param[in] public_key_len Public key length.
 * @param[out] key_id Key id.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_key_id_from_public_key(const uint8_t *public_key, uint32_t public_key_len,
                                                   uint8_t key_id[20])
{
    noxtls_sha_ctx_t sha;

    if((public_key == NULL) || (public_key_len == 0U) || (key_id == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
#if NOXTLS_FEATURE_SHA1
    if(noxtls_sha1_init(&sha, NOXTLS_HASH_SHA1) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if(noxtls_sha1_update(&sha, public_key, public_key_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if(noxtls_sha1_finish(&sha, key_id) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
#else
    uint8_t digest[32];
    if(noxtls_sha256_init(&sha, NOXTLS_HASH_SHA_256) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if(noxtls_sha256_update(&sha, public_key, public_key_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if(noxtls_sha256_finish(&sha, digest) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    noxtls_copy_u8(key_id, 20U, digest, 20U);
#endif
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Key identifier of a SubjectPublicKeyInfo: SHA-1 of the subjectPublicKey bits (RFC 5280 4.2.1.2), or the leftmost 160 bits of SHA-256 without SHA-1 (RFC 7093).
 *
 * @param[in] spki SubjectPublicKeyInfo.
 * @param[in] spki_len SubjectPublicKeyInfo length.
 * @param[out] key_id 20 octets.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_key_id(const uint8_t *spki, uint32_t spki_len, uint8_t key_id[20])
{
    const uint8_t *p = spki;
    const uint8_t *val = NULL;
    const uint8_t *bits = NULL;
    const uint8_t *end = NULL;
    uint32_t len = 0U;
    uint32_t bits_len = 0U;

    if((spki == NULL) || (key_id == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((noxtls_der_expect(&p, &spki[spki_len], 0x30U, &val, &len) == 0) || (p != &spki[spki_len])) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    p = val;
    end = &val[len];
    if(noxtls_der_expect(&p, end, 0x30U, NULL, NULL) == 0) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(noxtls_der_expect(&p, end, 0x03U, &bits, &bits_len) == 0) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(bits_len < 2U) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    return noxtls_x509_key_id_from_public_key(&bits[1], bits_len - 1U, key_id);
}

/**
 * @brief 1 when the NUL terminated or counted text is a non-empty IA5 string without NUL.
 * @internal
 *
 * @param[in] s S.
 * @param[in] len Length of the input data in bytes.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509w_is_ia5(const uint8_t *s, uint32_t len)
{
    uint32_t i = 0U;

    if((s == NULL) || (len == 0U)) {
        return 0;
    }
    for(i = 0U; i < len; i += 1U) {
        if((s[i] == 0U) || (s[i] >= 0x80U)) {
            return 0;
        }
    }
    return 1;
}

/**
 * @brief Handle x509w cstr length.
 * @internal
 *
 * @param[in] s S.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t x509w_cstr_len(const uint8_t *s)
{
    uint32_t n = 0U;

    while((s != NULL) && (n < 2048U) && (s[n] != 0U)) {
        n += 1U;
    }
    return n;
}

/**
 * @brief Handle x509w general name.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] gn Gn.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509w_general_name(x509w_t *w, const noxtls_x509_general_name_t *gn)
{
    if((gn->type == NOXTLS_X509_SAN_DNS) || (gn->type == NOXTLS_X509_SAN_EMAIL) ||
       (gn->type == NOXTLS_X509_SAN_URI)) {
        if(x509w_is_ia5(gn->value, gn->value_len) == 0) {
            return 0;
        }
        x509w_tlv(w, (uint8_t)(0x80U | gn->type), gn->value, gn->value_len);
    } else if(gn->type == NOXTLS_X509_SAN_IP) {
        if((gn->value == NULL) || ((gn->value_len != 4U) && (gn->value_len != 16U))) {
            return 0;
        }
        x509w_tlv(w, 0x87U, gn->value, gn->value_len);
    } else if(gn->type == NOXTLS_X509_SAN_DIRECTORY) {
        if((gn->value == NULL) || (gn->value_len < 2U) || (gn->value[0] != 0x30U)) {
            return 0;
        }
        x509w_tlv(w, 0xA4U, gn->value, gn->value_len); /* Name is a CHOICE: explicit tag */
    } else {
        /* MISRA 15.7: final else path */
        return 0;
    }
    return 1;
}

/**
 * @brief authorityKeyIdentifier with keyIdentifier only.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] key_id Key id.
 * @param[in] key_id_len Key id length.
 */
static void x509w_ext_aki(x509w_t *w, const uint8_t *key_id, uint32_t key_id_len)
{
    static const uint8_t oid_aki[] = { 0x55U, 0x1DU, 0x23U };
    uint32_t ext = 0U;
    uint32_t oct = 0U;
    uint32_t seq = 0U;

    x509w_ext_begin(w, oid_aki, (uint32_t)sizeof(oid_aki), 0, &ext, &oct);
    seq = x509w_open(w);
    x509w_tlv(w, 0x80U, key_id, key_id_len);
    x509w_close(w, seq, 0x30U);
    x509w_ext_end(w, ext, oct);
}

/**
 * @brief KeyUsage as a minimal DER named bit list.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] bits Bits.
 */
static void x509w_ext_key_usage(x509w_t *w, uint16_t bits)
{
    static const uint8_t oid_ku[] = { 0x55U, 0x1DU, 0x0FU };
    uint8_t body[3] = { 0U, 0U, 0U };
    uint32_t i = 0U;
    uint32_t highest = 0U;
    uint32_t nbytes = 0U;
    uint32_t ext = 0U;
    uint32_t oct = 0U;

    for(i = 0U; i < 9U; i += 1U) {
        if((bits & (uint32_t)(1UL << i)) != 0U) {
            body[1U + (i / 8U)] = (uint8_t)(body[1U + (i / 8U)] | (uint8_t)(0x80U >> (i % 8U)));
            highest = i;
        }
    }
    nbytes = (highest / 8U) + 1U;
    body[0] = (uint8_t)(7U - (highest % 8U));
    x509w_ext_begin(w, oid_ku, (uint32_t)sizeof(oid_ku), 1, &ext, &oct);
    x509w_tlv(w, 0x03U, body, nbytes + 1U);
    x509w_ext_end(w, ext, oct);
}

/**
 * @brief Append the AccessDescriptions of one method; 0 on a bad URI.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] method Method.
 * @param[in,out] uris Uris.
 * @param[in] count Count.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509w_access_uris(x509w_t *w, uint8_t method, const uint8_t *const *uris, uint32_t count)
{
    uint8_t oid[8] = { 0x2BU, 0x06U, 0x01U, 0x05U, 0x05U, 0x07U, 0x30U, 0x00U };
    uint32_t i = 0U;

    oid[7] = method;
    for(i = 0U; i < count; i += 1U) {
        uint32_t ad = 0U;
        uint32_t len = 0U;
        if((uris == NULL) || (x509w_is_ia5(uris[i], x509w_cstr_len(uris[i])) == 0)) {
            return 0;
        }
        len = x509w_cstr_len(uris[i]);
        ad = x509w_open(w);
        x509w_oid(w, oid, (uint32_t)sizeof(oid));
        x509w_tlv(w, 0x86U, uris[i], len);
        x509w_close(w, ad, 0x30U);
    }
    return 1;
}

/**
 * @brief Append the Extension SEQUENCEs of @p x (no outer wrapper).
 * @internal
 *
 * @p spki is the subject public key (for subjectKeyIdentifier), @p aki the authority key
 * identifier or NULL, @p empty_subject makes subjectAltName critical (RFC 5280 4.2.1.6).
 *
 * @param[in,out] w W.
 * @param[in] x X.
 * @param[in] spki SubjectPublicKeyInfo.
 * @param[in] spki_len SubjectPublicKeyInfo length.
 * @param[in] aki Authority Key Identifier.
 * @param[in] aki_len Authority Key Identifier length.
 * @param[in] empty_subject Empty subject.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509w_extension_list(x509w_t *w, const noxtls_x509_extensions_t *x,
                                            const uint8_t *spki, uint32_t spki_len,
                                            const uint8_t *aki, uint32_t aki_len, int empty_subject)
{
    static const uint8_t oid_ski[] = { 0x55U, 0x1DU, 0x0EU };
    static const uint8_t oid_san[] = { 0x55U, 0x1DU, 0x11U };
    static const uint8_t oid_bc[] = { 0x55U, 0x1DU, 0x13U };
    static const uint8_t oid_crldp[] = { 0x55U, 0x1DU, 0x1FU };
    static const uint8_t oid_policies[] = { 0x55U, 0x1DU, 0x20U };
    static const uint8_t oid_aia[] = { 0x2BU, 0x06U, 0x01U, 0x05U, 0x05U, 0x07U, 0x01U, 0x01U };
    x509w_ext_req_t eku;
    uint32_t ext = 0U;
    uint32_t oct = 0U;
    uint32_t seq = 0U;
    uint32_t i = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if(((x->san_count != 0U) && (x->san == NULL)) || ((x->policy_count != 0U) && (x->policies == NULL)) ||
       ((x->custom_ext_count != 0U) && (x->custom_exts == NULL)) ||
       (x->basic_constraints > NOXTLS_X509_BC_CA) || ((x->key_usage_bits & 0xFE00U) != 0U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(x->basic_constraints != NOXTLS_X509_BC_OMIT) {
        int is_ca = (x->basic_constraints == NOXTLS_X509_BC_CA) ? 1 : 0;
        x509w_ext_begin(w, oid_bc, (uint32_t)sizeof(oid_bc), is_ca, &ext, &oct);
        seq = x509w_open(w);
        if(is_ca != 0) {
            static const uint8_t ca_true[] = { 0x01U, 0x01U, 0xFFU };
            x509w_raw(w, ca_true, (uint32_t)sizeof(ca_true));
            if(x->has_path_len != 0U) {
                uint8_t be[2];
                be[0] = (uint8_t)(x->path_len >> 8U);
                be[1] = (uint8_t)(x->path_len & 0xFFU);
                x509w_commit(w, noxtls_asn1_put_integer(&w->buf[w->len], x509w_room(w), be, 2U));
            }
        }
        x509w_close(w, seq, 0x30U);
        x509w_ext_end(w, ext, oct);
    }
    if(x->key_usage_bits != 0U) {
        x509w_ext_key_usage(w, x->key_usage_bits);
    }
    if(x->ext_key_usage_bits != 0U) {
        /* Same encoding as the self-signed generators. */
        (void)noxtls_secure_zero(&eku, sizeof(eku));
        eku.basic_constraints_ca = -1;
        eku.ext_key_usage_bits = x->ext_key_usage_bits;
        rc = x509w_extensions(w, &eku);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }
    if(x->san_count != 0U) {
        x509w_ext_begin(w, oid_san, (uint32_t)sizeof(oid_san), empty_subject, &ext, &oct);
        seq = x509w_open(w);
        for(i = 0U; i < x->san_count; i += 1U) {
            if(x509w_general_name(w, &x->san[i]) == 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        }
        x509w_close(w, seq, 0x30U);
        x509w_ext_end(w, ext, oct);
    }
    if(x->add_subject_key_id != 0U) {
        uint8_t kid[20];
        rc = noxtls_x509_key_id(spki, spki_len, kid);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        x509w_ext_begin(w, oid_ski, (uint32_t)sizeof(oid_ski), 0, &ext, &oct);
        x509w_tlv(w, 0x04U, kid, (uint32_t)sizeof(kid));
        x509w_ext_end(w, ext, oct);
    }
    if(aki != NULL) {
        x509w_ext_aki(w, aki, aki_len);
    }
    if(x->crl_uri_count != 0U) {
        x509w_ext_begin(w, oid_crldp, (uint32_t)sizeof(oid_crldp), 0, &ext, &oct);
        seq = x509w_open(w);
        for(i = 0U; i < x->crl_uri_count; i += 1U) {
            uint32_t len = 0U;
            uint32_t dp = 0U;
            uint32_t name = 0U;
            uint32_t full = 0U;
            if((x->crl_uris == NULL) || (x509w_is_ia5(x->crl_uris[i], x509w_cstr_len(x->crl_uris[i])) == 0)) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            len = x509w_cstr_len(x->crl_uris[i]);
            /* DistributionPoint { distributionPoint [0] { fullName [0] GeneralNames } } */
            dp = x509w_open(w);
            name = x509w_open(w);
            full = x509w_open(w);
            x509w_tlv(w, 0x86U, x->crl_uris[i], len);
            x509w_close(w, full, 0xA0U);
            x509w_close(w, name, 0xA0U);
            x509w_close(w, dp, 0x30U);
        }
        x509w_close(w, seq, 0x30U);
        x509w_ext_end(w, ext, oct);
    }
    if((x->ocsp_uri_count != 0U) || (x->ca_issuer_uri_count != 0U)) {
        x509w_ext_begin(w, oid_aia, (uint32_t)sizeof(oid_aia), 0, &ext, &oct);
        seq = x509w_open(w);
        if(x509w_access_uris(w, 1U, x->ocsp_uris, x->ocsp_uri_count) == 0) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        if(x509w_access_uris(w, 2U, x->ca_issuer_uris, x->ca_issuer_uri_count) == 0) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        x509w_close(w, seq, 0x30U);
        x509w_ext_end(w, ext, oct);
    }
    if(x->policy_count != 0U) {
        x509w_ext_begin(w, oid_policies, (uint32_t)sizeof(oid_policies), 0, &ext, &oct);
        seq = x509w_open(w);
        for(i = 0U; i < x->policy_count; i += 1U) {
            uint32_t pi = 0U;
            if((x->policies[i].oid == NULL) || (x->policies[i].oid_len == 0U)) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            pi = x509w_open(w);
            x509w_oid(w, x->policies[i].oid, x->policies[i].oid_len);
            x509w_close(w, pi, 0x30U);
        }
        x509w_close(w, seq, 0x30U);
        x509w_ext_end(w, ext, oct);
    }
    for(i = 0U; i < x->custom_ext_count; i += 1U) {
        const noxtls_x509_custom_ext_t *ce = &x->custom_exts[i];
        if((ce->oid == NULL) || (ce->oid_len == 0U) || (ce->value == NULL)) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        x509w_ext_begin(w, ce->oid, ce->oid_len, ce->critical, &ext, &oct);
        x509w_raw(w, ce->value, ce->value_len);
        x509w_ext_end(w, ext, oct);
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Close a signed structure: signatureAlgorithm, signature BIT STRING, outer SEQUENCE.
 * @internal
 *
 * The signature covers the element that starts at @p tbs and ends at the current position.
 *
 * @param[in,out] w W.
 * @param[in] outer Outer.
 * @param[in] tbs To-be-signed.
 * @param[in] signer Cryptographic signer handle.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509w_sign_and_close(x509w_t *w, uint32_t outer, uint32_t tbs,
                                            const noxtls_x509_signer_t *signer, uint32_t *out_len)
{
    uint32_t tbs_len = 0U;
    uint32_t bits = 0U;
    uint32_t sig_len = 0U;
    noxtls_return_t rc;

    if(w->err != 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    tbs_len = w->len - tbs;
    x509w_raw(w, signer->alg_id, signer->alg_id_len);
    bits = x509w_open(w);
    x509w_byte(w, 0x00U); /* unused bits */
    if(w->err != 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    rc = noxtls_x509_signer_sign(signer, &w->buf[tbs], tbs_len, &w->buf[w->len], x509w_room(w), &sig_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    x509w_commit(w, sig_len);
    x509w_close(w, bits, 0x03U);
    x509w_close(w, outer, 0x30U);
    if(w->err != 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    *out_len = w->len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief 1 when @p der is exactly one SEQUENCE element.
 * @internal
 *
 * @param[in] der Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509w_is_sequence(const uint8_t *der, uint32_t len)
{
    const uint8_t *p = der;

    if((der == NULL) || (len == 0U)) {
        return 0;
    }
    return ((noxtls_der_expect(&p, &der[len], 0x30U, NULL, NULL) != 0) && (p == &der[len])) ? 1 : 0;
}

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
                                              uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    static const uint8_t version_v3[] = { 0xA0U, 0x03U, 0x02U, 0x01U, 0x02U };
    x509w_t w;
    uint8_t kid[20];
    const uint8_t *aki = NULL;
    uint32_t aki_len = 0U;
    uint32_t cert = 0U;
    uint32_t tbs = 0U;
    uint32_t validity = 0U;
    int sequences = 0;
    noxtls_return_t rc;

    if((params == NULL) || (signer == NULL) || (out == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *out_len = 0U;
    sequences = x509w_is_sequence(params->issuer_der, params->issuer_len);
    sequences += x509w_is_sequence(params->subject_der, params->subject_len);
    sequences += x509w_is_sequence(params->spki, params->spki_len);
    if((params->serial == NULL) || (params->serial_len == 0U) || (params->serial_len > 20U) ||
       (sequences != 3) || (params->not_after < params->not_before)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(x509w_serial_ok(params->serial, params->serial_len) == 0) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((params->extensions != NULL) && (params->extensions->add_authority_key_id != 0U)) {
        if(params->issuer_key_id != NULL) {
            aki = params->issuer_key_id;
            aki_len = params->issuer_key_id_len;
        } else {
            rc = noxtls_x509_key_id((params->issuer_spki != NULL) ? params->issuer_spki : params->spki,
                                    (params->issuer_spki != NULL) ? params->issuer_spki_len : params->spki_len, kid);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                return rc;
            }
            aki = kid;
            aki_len = (uint32_t)sizeof(kid);
        }
    }

    x509w_init(&w, out, out_max);
    cert = x509w_open(&w);
    tbs = x509w_open(&w);
    x509w_raw(&w, version_v3, (uint32_t)sizeof(version_v3));
    x509w_commit(&w, noxtls_asn1_put_integer(&w.buf[w.len], x509w_room(&w), params->serial, params->serial_len));
    x509w_raw(&w, signer->alg_id, signer->alg_id_len);
    x509w_raw(&w, params->issuer_der, params->issuer_len);
    validity = x509w_open(&w);
    x509w_time(&w, params->not_before);
    x509w_time(&w, params->not_after);
    x509w_close(&w, validity, 0x30U);
    x509w_raw(&w, params->subject_der, params->subject_len);
    x509w_raw(&w, params->spki, params->spki_len);
    if(params->extensions != NULL) {
        uint32_t wrap = x509w_open(&w);
        uint32_t list = x509w_open(&w);
        rc = x509w_extension_list(&w, params->extensions, params->spki, params->spki_len, aki, aki_len,
                                  (params->subject_len == 2U) ? 1 : 0);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        if((w.err == 0U) && (x509w_open_len(&w, list) == 0U)) {
            w.len = wrap;
        } else {
            x509w_close(&w, list, 0x30U);
            x509w_close(&w, wrap, 0xA3U);
        }
    }
    x509w_close(&w, tbs, 0x30U);
    return x509w_sign_and_close(&w, cert, tbs, signer, out_len);
}

/**
 * @brief Reverse the bytes of @p b between @p first and @p last (exclusive).
 * @internal
 *
 * @param[in,out] b B.
 * @param[in] first First.
 * @param[in] last Last.
 */
static void x509w_reverse(uint8_t *b, uint32_t first, uint32_t last)
{
    uint32_t i = first;
    uint32_t j = last;

    while((i + 1U) < j) {
        uint8_t t = b[i];
        j -= 1U;
        b[i] = b[j];
        b[j] = t;
        i += 1U;
    }
}

/**
 * @brief DER SET OF order for two adjacent encodings [a, mid) and [mid, end): swap when needed.
 * @internal
 *
 * @param[in,out] b B.
 * @param[in] a A.
 * @param[in] mid Mid.
 * @param[in] end Pointer one past the end of the input buffer.
 */
static void x509w_sort_pair(uint8_t *b, uint32_t a, uint32_t mid, uint32_t end)
{
    uint32_t n = ((mid - a) < (end - mid)) ? (mid - a) : (end - mid);
    uint32_t i = 0U;
    int swap = 0;

    while((i < n) && (b[a + i] == b[mid + i])) {
        i += 1U;
    }
    if(i < n) {
        swap = (b[a + i] > b[mid + i]) ? 1 : 0;
    }
    if(swap != 0) {
        x509w_reverse(b, a, mid);
        x509w_reverse(b, mid, end);
        x509w_reverse(b, a, end);
    }
}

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
                                      uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    static const uint8_t version_v1[] = { 0x02U, 0x01U, 0x00U };
    static const uint8_t oid_challenge[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x09U, 0x07U };
    static const uint8_t oid_ext_req[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x09U, 0x0EU };
    x509w_t w;
    uint32_t cr = 0U;
    uint32_t cri = 0U;
    uint32_t attrs = 0U;
    uint32_t first = 0U;
    uint32_t second = 0U;
    int sequences = 0;
    noxtls_return_t rc;

    if((params == NULL) || (signer == NULL) || (out == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *out_len = 0U;
    sequences = x509w_is_sequence(params->subject_der, params->subject_len);
    sequences += x509w_is_sequence(params->spki, params->spki_len);
    if((sequences != 2) ||
       ((params->challenge_password != NULL) &&
        ((params->challenge_password_len == 0U) || (params->challenge_password_len > 255U) ||
         (x509w_is_utf8(params->challenge_password, params->challenge_password_len) == 0)))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    x509w_init(&w, out, out_max);
    cr = x509w_open(&w);
    cri = x509w_open(&w);
    x509w_raw(&w, version_v1, (uint32_t)sizeof(version_v1));
    x509w_raw(&w, params->subject_der, params->subject_len);
    x509w_raw(&w, params->spki, params->spki_len);
    attrs = x509w_open(&w);
    first = w.len;
    if(params->challenge_password != NULL) {
        uint32_t attr = x509w_open(&w);
        uint32_t set = 0U;
        x509w_oid(&w, oid_challenge, (uint32_t)sizeof(oid_challenge));
        set = x509w_open(&w);
        x509w_tlv(&w, (x509w_is_printable(params->challenge_password, params->challenge_password_len) != 0) ?
                  X509W_STR_PRINTABLE : X509W_STR_UTF8,
                  params->challenge_password, params->challenge_password_len);
        x509w_close(&w, set, 0x31U);
        x509w_close(&w, attr, 0x30U);
    }
    second = w.len;
    if(params->extensions != NULL) {
        uint32_t attr = x509w_open(&w);
        uint32_t set = 0U;
        uint32_t list = 0U;
        x509w_oid(&w, oid_ext_req, (uint32_t)sizeof(oid_ext_req));
        set = x509w_open(&w);
        list = x509w_open(&w);
        rc = x509w_extension_list(&w, params->extensions, params->spki, params->spki_len, NULL, 0U,
                                  (params->subject_len == 2U) ? 1 : 0);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        if((w.err == 0U) && (x509w_open_len(&w, list) == 0U)) {
            w.len = second; /* nothing requested: no attribute */
        } else {
            x509w_close(&w, list, 0x30U);
            x509w_close(&w, set, 0x31U);
            x509w_close(&w, attr, 0x30U);
        }
    }
    if((w.err == 0U) && (second > first) && (w.len > second)) {
        x509w_sort_pair(w.buf, first, second, w.len);
    }
    x509w_close(&w, attrs, 0xA0U);
    x509w_close(&w, cri, 0x30U);
    return x509w_sign_and_close(&w, cr, cri, signer, out_len);
}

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
                                          uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    uint32_t der_len = 0U;
    uint32_t der_off = 0U;
    noxtls_return_t rc;

    if((out == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    rc = noxtls_x509_write_csr(params, signer, out, out_max, &der_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    /* Same in-place conversion as noxtls_x509_csr_create_pem(). */
    der_off = out_max - der_len;
    noxtls_move_u8(&out[der_off], (size_t)der_len, out, (size_t)der_len);
    return noxtls_csr_der_to_pem_ex(&out[der_off], der_len, out, out_max, out_len);
}

#if NOXTLS_FEATURE_X509_CA
/**
 * @brief Append CRL entry for one revoked certificate; 0 on bad input.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] r R.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509w_revoked_entry(x509w_t *w, const noxtls_x509_revoked_t *r)
{
    static const uint8_t oid_reason[] = { 0x55U, 0x1DU, 0x15U };
    uint32_t entry = 0U;

    if((r->serial == NULL) || (r->serial_len == 0U) || (r->serial_len > X509_MAX_SERIAL_SIZE) ||
       (x509w_serial_ok(r->serial, r->serial_len) == 0) ||
       (r->reason < NOXTLS_X509_CRL_REASON_NONE) || (r->reason > NOXTLS_X509_CRL_REASON_AA_COMPROMISE) ||
       (r->reason == 7)) {
        return 0;
    }
    entry = x509w_open(w);
    x509w_commit(w, noxtls_asn1_put_integer(&w->buf[w->len], x509w_room(w), r->serial, r->serial_len));
    x509w_time(w, r->revocation_time);
    if(r->reason > NOXTLS_X509_CRL_REASON_UNSPECIFIED) {
        uint32_t list = x509w_open(w);
        uint32_t ext = 0U;
        uint32_t oct = 0U;
        uint8_t code = (uint8_t)r->reason;
        x509w_ext_begin(w, oid_reason, (uint32_t)sizeof(oid_reason), 0, &ext, &oct);
        x509w_tlv(w, 0x0AU, &code, 1U);
        x509w_ext_end(w, ext, oct);
        x509w_close(w, list, 0x30U);
    }
    x509w_close(w, entry, 0x30U);
    return 1;
}

/**
 * @brief Verify the CRL just written with the issuer's public key.
 * @internal
 *
 * @param[in] der Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @param[in] ca Ca.
 * @param[in] signer Cryptographic signer handle.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509w_check_crl(const uint8_t *der, uint32_t len, const x509_certificate_t *ca,
                                       const noxtls_x509_signer_t *signer)
{
    const uint8_t *p = der;
    const uint8_t *body = NULL;
    const uint8_t *tbs_tlv = NULL;
    const uint8_t *sig = NULL;
    const uint8_t *alg = NULL;
    const uint8_t *oid = NULL;
    uint32_t body_len = 0U;
    uint32_t tbs_len = 0U;
    uint32_t sig_len = 0U;
    uint32_t alg_len = 0U;
    uint32_t oid_len = 0U;

    if(noxtls_der_expect(&p, &der[len], 0x30U, &body, &body_len) == 0) {
        return NOXTLS_RETURN_FAILED;
    }
    p = body;
    if(noxtls_der_next(&p, &body[body_len], NULL, NULL, NULL, &tbs_tlv, &tbs_len) == 0) {
        return NOXTLS_RETURN_FAILED;
    }
    if(noxtls_der_expect(&p, &body[body_len], 0x30U, NULL, NULL) == 0) {
        return NOXTLS_RETURN_FAILED;
    }
    if(noxtls_der_expect(&p, &body[body_len], 0x03U, &sig, &sig_len) == 0) {
        return NOXTLS_RETURN_FAILED;
    }
    p = signer->alg_id;
    if(noxtls_der_expect(&p, &signer->alg_id[signer->alg_id_len], 0x30U, &alg, &alg_len) == 0) {
        return NOXTLS_RETURN_FAILED;
    }
    p = alg;
    if(noxtls_der_expect(&p, &alg[alg_len], 0x06U, &oid, &oid_len) == 0) {
        return NOXTLS_RETURN_FAILED;
    }
    if(sig_len <= 1U) {
        return NOXTLS_RETURN_FAILED;
    }
#if NOXTLS_FEATURE_RSA && NOXTLS_FEATURE_X509_RSASSA_PSS
    if(x509w_oid_is_pss(oid, oid_len) != 0) {
        return noxtls_x509_internal_verify_pss(der, len, ca, tbs_tlv, tbs_len, &sig[1], sig_len - 1U);
    }
#endif
    return noxtls_x509_verify_data(ca, oid, oid_len, tbs_tlv, tbs_len, &sig[1], sig_len - 1U);
}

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
                                      uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    static const uint8_t version_v2[] = { 0x02U, 0x01U, 0x01U };
    static const uint8_t oid_crl_number[] = { 0x55U, 0x1DU, 0x14U };
    const x509_certificate_t *ca = NULL;
    x509w_t w;
    uint8_t kid[20];
    uint8_t number[8];
    const uint8_t *aki = NULL;
    uint32_t aki_len = 0U;
    uint32_t crl = 0U;
    uint32_t tbs = 0U;
    uint32_t name = 0U;
    uint32_t wrap = 0U;
    uint32_t list = 0U;
    uint32_t ext = 0U;
    uint32_t oct = 0U;
    uint32_t i = 0U;
    noxtls_return_t rc;

    if((params == NULL) || (signer == NULL) || (out == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *out_len = 0U;
    ca = params->issuer;
    if((ca == NULL) || (ca->parsed == 0U) || (ca->subject == NULL) ||
       ((params->revoked_count != 0U) && (params->revoked == NULL)) ||
       ((params->next_update != 0) && (params->next_update < params->this_update))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((ca->basic_constraints_ca != 1) ||
       (((ca->ext_flags & X509_EXT_FLAG_KEY_USAGE) != 0U) &&
        (((uint32_t)ca->key_usage_bits & X509_KEY_USAGE_CRL_SIGN) == 0U))) {
        return NOXTLS_RETURN_CERT_VERIFY_FAILED;
    }
    if(ca->subject_key_id_len != 0U) {
        aki = ca->subject_key_id;
        aki_len = ca->subject_key_id_len;
    } else {
        rc = noxtls_x509_key_id_from_public_key(ca->public_key, ca->public_key_len, kid);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        aki = kid;
        aki_len = (uint32_t)sizeof(kid);
    }

    x509w_init(&w, out, out_max);
    crl = x509w_open(&w);
    tbs = x509w_open(&w);
    x509w_raw(&w, version_v2, (uint32_t)sizeof(version_v2));
    x509w_raw(&w, signer->alg_id, signer->alg_id_len);
    name = x509w_open(&w);
    x509w_raw(&w, ca->subject, ca->subject_len);
    x509w_close(&w, name, 0x30U);
    x509w_time(&w, params->this_update);
    if(params->next_update != 0) {
        x509w_time(&w, params->next_update);
    }
    if(params->revoked_count != 0U) {
        list = x509w_open(&w);
        for(i = 0U; (i < params->revoked_count) && (w.err == 0U); i += 1U) {
            if(x509w_revoked_entry(&w, &params->revoked[i]) == 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        }
        x509w_close(&w, list, 0x30U);
    }
    wrap = x509w_open(&w);
    list = x509w_open(&w);
    x509w_ext_aki(&w, aki, aki_len);
    for(i = 0U; i < 8U; i += 1U) {
        number[i] = (uint8_t)(params->crl_number >> (56U - (8U * i)));
    }
    x509w_ext_begin(&w, oid_crl_number, (uint32_t)sizeof(oid_crl_number), 0, &ext, &oct);
    x509w_commit(&w, noxtls_asn1_put_integer(&w.buf[w.len], x509w_room(&w), number, (uint32_t)sizeof(number)));
    x509w_ext_end(&w, ext, oct);
    x509w_close(&w, list, 0x30U);
    x509w_close(&w, wrap, 0xA0U);
    x509w_close(&w, tbs, 0x30U);
    rc = x509w_sign_and_close(&w, crl, tbs, signer, out_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    /* Fail closed when the signer's key is not the issuer's. */
    rc = x509w_check_crl(out, *out_len, ca, signer);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        *out_len = 0U;
    }
    return rc;
}
#endif /* NOXTLS_FEATURE_X509_CA */

#endif /* NOXTLS_HAVE_CERT_WRITE */

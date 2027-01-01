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
* File:    noxtls_x509.c
* Summary: X.509 Certificate Parsing and Validation Implementation
*
*****************************************************************************/

/** @addtogroup noxtls_certs */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <stddef.h>

static const uint8_t s_u8txt_noxtls_x509_3160[] = { (uint8_t)'C', (uint8_t)'N', 0 };
static const uint8_t s_u8txt_noxtls_x509_3165[] = { (uint8_t)'O', 0 };
static const uint8_t s_u8txt_noxtls_x509_3170[] = { (uint8_t)'O', (uint8_t)'U', 0 };
static const uint8_t s_u8txt_noxtls_x509_3175[] = { (uint8_t)'C', 0 };
static const uint8_t s_u8txt_noxtls_x509_3180[] = { (uint8_t)'S', (uint8_t)'T', 0 };
static const uint8_t s_u8txt_noxtls_x509_3185[] = { (uint8_t)'L', 0 };
static const uint8_t s_u8txt_noxtls_x509_3192[] = { (uint8_t)'E', 0 };
static const uint8_t s_u8txt_noxtls_x509_3290[] = { (uint8_t)'O', (uint8_t)'I', (uint8_t)'D', 0 };


#include "noxtls_config.h"
#include "common/noxtls_memory.h"
#include "common/noxtls_ct.h"
#include "common/noxtls_memory_compat.h"
#include "common/noxtls_debug_printf.h"
#include "noxtls_x509.h"
#include "noxtls_x509_internal.h"
#if NOXTLS_FEATURE_PBKDF2
#include "kdf/noxtls_pbkdf.h"
#endif
#include "certificates.h"
#include "asn1.h"
#include "certs/noxtls_keys.h"
#include "certs/noxtls_cert_kdf.h"
#if NOXTLS_FEATURE_PEM_LEGACY_ENCRYPTION
#include "mdigest/md5/noxtls_md5.h"
#endif

#include "utility/base64.h"
#include "utility/utility.h"
#include "pkc/rsa/noxtls_rsa.h"
#if NOXTLS_FEATURE_RSA
#include "pkc/rsa/noxtls_bignum.h"
#endif

/* Upper bounds on PEM text accepted before allocating DER scratch buffers. */
#define X509_MAX_CERT_PEM_SIZE        (X509_MAX_CERT_SIZE * 2U)
#define X509_MAX_CRL_PEM_SIZE         (X509_MAX_CRL_SIZE * 2U)
#define X509_MAX_PRIVATE_KEY_PEM_SIZE (X509_MAX_PRIVATE_KEY_SIZE * 2U)
#include "pkc/ecdsa/noxtls_ecdsa.h"
#include "pkc/ecc/noxtls_ecc.h"
#include "mdigest/sha256/noxtls_sha256.h"
#include "mdigest/sha512/noxtls_sha512.h"
#include "mdigest/noxtls_hash.h"

#if NOXTLS_FEATURE_ED25519
#include "pkc/ed25519/noxtls_ed25519.h"
#endif
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
#include "pkc/ed448/noxtls_ed448.h"
#endif
#if NOXTLS_FEATURE_ML_DSA
#include "pkc/mldsa/noxtls_mldsa.h"
#endif
#if NOXTLS_FEATURE_SLH_DSA
#include "pkc/slhdsa/noxtls_slhdsa.h"
#endif
#if NOXTLS_FEATURE_FALCON
#include "pkc/falcon/noxtls_falcon.h"
#endif
#if NOXTLS_FEATURE_AES_CBC
#include "mdigest/sha1/noxtls_sha1.h"
#include "encryption/aes/noxtls_aes.h"
#endif

#include "common/noxtls_time.h"
#include "common/noxtls_threading.h"

/**
 * @brief Bytes remaining between cursor and one-past-end (same object).
 * @internal
 *
 * @param[in] ptr Ptr.
 * @param[in] end Pointer one past the end of the input buffer.
 * @return Computed length or value, or 0 on error.
 */
static size_t x509_bytes_remaining(const uint8_t *ptr, const uint8_t *end)
{
    uintptr_t start_addr;
    uintptr_t end_addr;
    if((ptr == NULL) || (end == NULL)) {
        return 0U;
    }
    start_addr = (uintptr_t)ptr;
    end_addr = (uintptr_t)end;
    if(start_addr > end_addr) {
        return 0U;
    }
    return (size_t)(end_addr - start_addr);
}


static noxtls_x509_unknown_ext_cb_t noxtls_x509_unknown_ext_cb;
static void *noxtls_x509_unknown_ext_user_ctx;

#if NOXTLS_FEATURE_FALCON
static int x509_oid_is_falcon(const uint8_t *o, uint32_t l);
#endif
#if NOXTLS_FEATURE_ML_DSA
static int x509_oid_is_mldsa(const uint8_t *o, uint32_t l);
#endif
static int x509_cnsa2_tls_crl_is_compliant(const noxtls_x509_crl_t *crl);
#if NOXTLS_FEATURE_RSA
static noxtls_return_t x509_rsa_key_size(uint32_t mod_len, rsa_key_size_t *key_size);
static int x509_key_is_rsassa_pss(const x509_certificate_t *cert);
#endif

static noxtls_return_t noxtls_x509_validate_ecc_public_key_bytes(const uint8_t *pubkey,
                                                                 uint32_t pubkey_len,
                                                                 const uint8_t *curve_oid,
                                                                 uint32_t curve_oid_len);
static noxtls_return_t x509_asn1_time_to_epoch(const uint8_t *time_data, uint32_t time_len, int64_t *time_out);
static int x509_nc_cn_is_hostname(const uint8_t *v, uint32_t len);
static int x509_dn_equal(const uint8_t *lhs, uint32_t lhs_len, const uint8_t *rhs, uint32_t rhs_len);
static int x509_issuer_name_matches(const x509_certificate_t *subject_cert, const x509_certificate_t *candidate);
static noxtls_return_t x509_issuer_policy_check(const x509_certificate_t *issuer, uint32_t path_depth_below,
                                                uint32_t non_self_issued_below,
                                                int is_anchor, uint32_t required_eku);
static noxtls_return_t x509_leaf_policy_check(const x509_certificate_t *leaf, uint32_t required_eku);
static noxtls_return_t x509_nc_check_cert(const x509_certificate_t *ca, const x509_certificate_t *cert, int is_leaf,
                                          uint32_t *budget);
static int x509_nc_base_ok(uint8_t tag, const uint8_t *base, uint32_t base_len);
static noxtls_return_t x509_cert_find_validity(const x509_certificate_t *cert,
                                               const uint8_t **not_before, uint32_t *not_before_len,
                                               const uint8_t **not_after, uint32_t *not_after_len);

/**
 * @brief Return 1 when @p tag is a valid DER GeneralName CHOICE tag ([0]..[8], RFC 5280 4.2.1.6).
 * @internal
 *
 * @param[in] tag Tag.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509_san_general_name_tag_ok(uint8_t tag)
{
    uint8_t cls = (uint8_t)(tag & 0xE0U);
    uint8_t num = (uint8_t)(tag & 0x1FU);
    if(cls == 0x80U) {
        return ((num == 1U) || (num == 2U) || (num == 6U) || (num == 7U) || (num == 8U)) ? 1 : 0;
    }
    if(cls == 0xA0U) {
        return ((num == 0U) || (num == 3U) || (num == 4U) || (num == 5U)) ? 1 : 0;
    }
    return 0;
}

/**
 * @brief Trim leading and trailing ASCII spaces (' ') from a CN attribute value span.
 * @internal
 *
 * @param[out] val Val.
 * @param[in,out] len Length of the buffer in bytes.
 */
static void x509_trim_cn_spaces(const uint8_t **val, uint32_t *len)
{
    const uint8_t *p = *val;
    uint32_t n = *len;
    while((n > 0U) && (p[0] == (uint8_t)' ')) {
        p = &p[1];
        n -= 1U;
    }
    while((n > 0U) && (p[n - 1U] == (uint8_t)' ')) {
        n -= 1U;
    }
    *val = p;
    *len = n;
}
static int s_x509_hostname_wildcard_matching =
#if NOXTLS_X509_HOSTNAME_ALLOW_WILDCARD
    1
#else
    0
#endif
;
static int s_x509_crl_require_coverage = (NOXTLS_X509_CRL_REQUIRE_COVERAGE != 0) ? 1 : 0;
/** Default of noxtls_x509_set_hostname_cn_fallback(): 0 never compares a subject CN (RFC 9525). */
#ifndef NOXTLS_X509_HOSTNAME_CN_FALLBACK
#define NOXTLS_X509_HOSTNAME_CN_FALLBACK 1
#endif
static int s_x509_hostname_cn_fallback = (NOXTLS_X509_HOSTNAME_CN_FALLBACK != 0) ? 1 : 0;

#if NOXTLS_HAVE_FILE_IO
/**
 * @brief Load a bounded file through noxtls_load_file() (host builds with NOXTLS_HAVE_FILE_IO only).
 * @internal
 *
 * @param[in] filename Filename.
 * @param[in] max_len Maximum capacity of the output buffer in bytes.
 * @param[in] secure_erase_on_reject Secure erase on reject.
 * @param[in,out] data_out Data out.
 * @param[out] len_out Length out.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509_load_file_bounded(const uint8_t *filename, uint32_t max_len,
                                              int secure_erase_on_reject,
                                              uint8_t **data_out, uint32_t *len_out)
{
    uint8_t *data = NULL;
    int file_len = noxtls_load_file(filename, &data);

    if((file_len <= 0) || (data == NULL)) {
        if(data != NULL) {
            (void)noxtls_free(data);
        }
        return NOXTLS_RETURN_FAILED;
    }

    if((uint32_t)file_len > max_len) {
        if(secure_erase_on_reject != 0) {
            noxtls_secure_zero(data, (size_t)file_len);
        }
        (void)noxtls_free(data);
        return NOXTLS_RETURN_FAILED;
    }

    *data_out = data;
    *len_out = (uint32_t)file_len;
    return NOXTLS_RETURN_SUCCESS;
}
#endif

/* Certificate debug logging disabled (was CERT_DEBUG / CERT_DEBUG_PRINT). */
#define CERT_DEBUG_PRINT(...) ((void)0)

/* Last certificate verification failure detail (single global; not thread-safe). */
#if NOXTLS_X509_FAIL_INFO
static NOXTLS_THREAD_LOCAL noxtls_cert_verify_failure_info_t s_cert_fail_info;
#else
/* NOXTLS_X509_FAIL_INFO=0: only the code, index and populated flag are kept (12 bytes instead
 * of sizeof(noxtls_cert_verify_failure_info_t)); the text fields read back empty. */
typedef struct {
    noxtls_return_t return_code;
    uint32_t cert_index;
    int populated;
} x509_cert_fail_min_t;
static NOXTLS_THREAD_LOCAL x509_cert_fail_min_t s_cert_fail_info;
#endif
/*
 * Global trust anchors for TLS certificate verification.
 *
 * s_x509_trust_anchors is the published view. It points either at
 * s_x509_trust_store_owned (a copy made by noxtls_x509_trust_store_set(), a chain
 * moved in by noxtls_x509_trust_store_set_move(), or anchors parsed in borrow mode
 * by noxtls_x509_trust_store_set_der_nocopy()) or at an application chain
 * registered with noxtls_x509_trust_store_set_borrowed() (not owned).
 * Verification reads the pointer once per noxtls_x509_verify_*_cert_trust*() call
 * and never keeps it after returning; TLS contexts do not cache it. set/clear
 * release the previous owned anchors. With NOXTLS_FEATURE_THREADING a verification
 * holds one of NOXTLS_THREADING_TRUST_STORE_SLOTS mutexes and set/clear hold all of
 * them, so a change waits for running verifications and no anchor is released (or
 * borrowed chain still read) once it returns. Without the feature the application
 * serializes these calls.
 */
static const x509_certificate_chain_t *s_x509_trust_anchors;
static x509_certificate_chain_t s_x509_trust_store_owned;
#if NOXTLS_CONFIG_STATIC_MEMORY
/* Static memory pools reserve NOXTLS_STATIC_X509_CERT_STRUCT_BYTES per parsed certificate. */
NOXTLS_STATIC_ASSERT(sizeof(x509_certificate_t) <= NOXTLS_STATIC_X509_CERT_STRUCT_BYTES, x509_cert_struct_bytes);
#endif
static int s_x509_trust_anchors_initialized;

#if NOXTLS_FEATURE_THREADING
/** Reader slot choice; a shared counter only spreads verifications over the slots. */
static uint32_t s_x509_trust_next_slot;

/**
 * @brief Take one reader slot; returns its lock id.
 * @internal
 *
 * @return Computed length or value, or 0 on error.
 */
static uint32_t x509_trust_read_lock(void)
{
    uint32_t next;

#if defined(__GNUC__) || defined(__clang__)
    next = __atomic_fetch_add(&s_x509_trust_next_slot, 1U, __ATOMIC_RELAXED);
#else
    next = 0U;
#endif
    next = (uint32_t)NOXTLS_LOCK_TRUST_STORE + (next % (uint32_t)NOXTLS_THREADING_TRUST_STORE_SLOTS);
    NOXTLS_GLOBAL_LOCK(next);
    return next;
}

/**
 * @brief Exclude every reader and writer: take all slots in ascending order.
 * @internal
 */
static void x509_trust_write_lock(void)
{
    uint32_t i;

    for(i = 0U; i < (uint32_t)NOXTLS_THREADING_TRUST_STORE_SLOTS; i += 1U) {
        NOXTLS_GLOBAL_LOCK((uint32_t)NOXTLS_LOCK_TRUST_STORE + i);
    }
}

/**
 * @brief Handle X.509 trust write unlock.
 * @internal
 */
static void x509_trust_write_unlock(void)
{
    uint32_t i;

    for(i = (uint32_t)NOXTLS_THREADING_TRUST_STORE_SLOTS; i > 0U; i -= 1U) {
        NOXTLS_GLOBAL_UNLOCK((uint32_t)NOXTLS_LOCK_TRUST_STORE + (i - 1U));
    }
}
#else
#define x509_trust_read_lock()    ((uint32_t)0U)
#define x509_trust_write_lock()   ((void)0)
#define x509_trust_write_unlock() ((void)0)
#endif

/**
 * @brief Copy every anchor of @p trust_anchors into @p snapshot (exact capacity, owned DER).
 * @internal
 *
 * @param[out] snapshot Empty, initialized chain.
 * @param[in] trust_anchors Source anchors.
 * @return NOXTLS_RETURN_SUCCESS, or an error with @p snapshot freed.
 */
static noxtls_return_t x509_trust_store_clone(x509_certificate_chain_t *snapshot,
                                              const x509_certificate_chain_t *trust_anchors)
{
    uint32_t i = 0U;
    noxtls_return_t rc = noxtls_x509_certificate_chain_reserve(snapshot, trust_anchors->count);

    for(i = 0U; (i < trust_anchors->count) && (rc == NOXTLS_RETURN_SUCCESS); i += 1U) {
        rc = noxtls_x509_certificate_chain_add(snapshot, &trust_anchors->certs[i]);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_x509_certificate_chain_free(snapshot);
    }
    return rc;
}


/**
 * @brief Return 1 when @p len bytes at @p src contain a NUL octet, 0 otherwise.
 * @internal
 *
 * Names are stored and compared as C strings: a value with an embedded NUL would be
 * silently truncated to its prefix ("victim.example<NUL>.evil.example" -> "victim.example").
 *
 * @param[in] src Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509_bytes_have_nul(const uint8_t *src, uint32_t len)
{
    uint32_t i = 0U;
    for(i = 0U; i < len; i += 1U) {
        if(src[i] == 0U) {
            return 1;
        }
    }
    return 0;
}


/* NOLINTNEXTLINE(bugprone-easily-swappable-parameters): captures fixed failure payload fields (hostname length/index). */
#if NOXTLS_X509_FAIL_INFO
/**
 * @brief Sets the certificate verification failure information.
 * @internal
 *
 * This function sets the certificate verification failure information by clearing the
 * s_cert_fail_info structure and setting the return code, certificate index, and populated flag.
 *
 * @param[out] dst Output buffer.
 * @param[in] dst_max Maximum capacity of the output buffer in bytes.
 * @param[in] src Input data buffer.
 * @param[in] src_len Length of the input data in bytes.
 */
static void cert_fail_copy_cstr(uint8_t *dst, uint32_t dst_max, const uint8_t *src, uint32_t src_len)
{
    uint32_t n = 0U;

    if((dst == NULL) || (dst_max == 0U) || (src == NULL)) {
        return;
    }
    while((n < (dst_max - 1U)) && ((src_len == 0U) || (n < src_len)) && (src[n] != 0U)) {
        dst[n] = src[n];
        n += 1U;
    }
    dst[n] = 0U;
}
#endif

/**
 * @brief Handle certificate fail set.
 * @internal
 *
 * @param[in] return_code Return code.
 * @param[in] cert X.509 certificate structure.
 * @param[in] expected_hostname Expected hostname.
 * @param[in] expected_hostname_len Expected hostname length.
 * @param[in] cert_index Certificate index.
 */
static void cert_fail_set(noxtls_return_t return_code, const x509_certificate_t *cert, const uint8_t *expected_hostname, uint32_t expected_hostname_len, uint32_t cert_index)
{
    noxtls_secure_zero((&s_cert_fail_info), sizeof(s_cert_fail_info));
    s_cert_fail_info.return_code = return_code;
    s_cert_fail_info.cert_index = cert_index;
    s_cert_fail_info.populated = 1;

#if NOXTLS_X509_FAIL_INFO
    if((cert != NULL) && (cert->parsed != 0U)) {
        const uint8_t *nb = NULL;
        const uint8_t *na = NULL;
        uint32_t nb_len = 0U;
        uint32_t na_len = 0U;
        /* Raw ASN.1 times (at most 14 characters, as stored before) and the subject DN text are
         * rendered from the DER only when a failure is recorded. */
        if(x509_cert_find_validity(cert, &nb, &nb_len, &na, &na_len) == NOXTLS_RETURN_SUCCESS) {
            if(nb != NULL) {
                cert_fail_copy_cstr(s_cert_fail_info.not_before, (uint32_t)NOXTLS_CERT_FAIL_TIME_MAX - 1U, nb, nb_len);
            }
            if(na != NULL) {
                cert_fail_copy_cstr(s_cert_fail_info.not_after, (uint32_t)NOXTLS_CERT_FAIL_TIME_MAX - 1U, na, na_len);
            }
        }
        if((cert->subject != NULL) && (cert->subject_len > 0U)) {
            (void)noxtls_x509_parse_distinguished_name(cert->subject, cert->subject_len, s_cert_fail_info.subject_dn,
                                                       NOXTLS_CERT_FAIL_DN_HOSTNAME_MAX);
        }
    }

    if(expected_hostname != NULL) {
        cert_fail_copy_cstr(s_cert_fail_info.expected_hostname, NOXTLS_CERT_FAIL_DN_HOSTNAME_MAX,
                            expected_hostname, expected_hostname_len);
    }
#else
    (void)cert;
    (void)expected_hostname;
    (void)expected_hostname_len;
#endif
}

/**
 * @brief Clears the certificate verification failure information.
 *
 * This function clears the certificate verification failure information by setting the
 * s_cert_fail_info structure to zero.
 */
void noxtls_cert_verify_failure_clear(void)
{
    noxtls_secure_zero((&s_cert_fail_info), sizeof(s_cert_fail_info));
}

/**
 * @brief Gets the certificate verification failure information.
 *
 * This function gets the certificate verification failure information by copying the
 * s_cert_fail_info structure to the output parameter.
 *
 * @param[out] out The output parameter to receive the certificate verification failure information.
 */
void noxtls_cert_verify_failure_get(noxtls_cert_verify_failure_info_t *out)
{
    if(out != NULL) {
#if NOXTLS_X509_FAIL_INFO
        noxtls_copy_u8((uint8_t *)(void *)(out), sizeof(noxtls_cert_verify_failure_info_t), (const uint8_t *)(const void *)(&s_cert_fail_info), sizeof(noxtls_cert_verify_failure_info_t));
#else
        noxtls_secure_zero(out, sizeof(noxtls_cert_verify_failure_info_t));
        out->return_code = s_cert_fail_info.return_code;
        out->cert_index = s_cert_fail_info.cert_index;
        out->populated = s_cert_fail_info.populated;
#endif
    }
}

/* ASN.1 Helper Functions */

/**
 * @brief Gets the length of an ASN.1 encoded value.
 * @internal
 *
 * This function gets the length of an ASN.1 encoded value by parsing the length field.
 *
 * @param[in] data The pointer to the ASN.1 encoded value.
 * @param[in] end The pointer to the end of the ASN.1 encoded value.
 * @return The length of the ASN.1 encoded value.
 */
static uint32_t asn1_get_length(const uint8_t **data, const uint8_t *end)
{
    const uint8_t *ptr = *data;
    uint32_t length = 0U;

    if((ptr == NULL) || (end == NULL) || ((uintptr_t)ptr >= (uintptr_t)end)) {
        return 0U;
    }

    if((*ptr & 0x80U) != 0U) {
        /* Long form */
        uint8_t len_bytes = (uint8_t)(*ptr & 0x7FU);
        ptr = &ptr[1];

        if((len_bytes == 0U) || (len_bytes > 4U) || (x509_bytes_remaining(ptr, end) < (size_t)len_bytes)) {
            return 0U;
        }

        /* X.690 10.1 (DER): the long form is used only for lengths >= 128, in the fewest
         * octets (no leading zero octet). */
        if(*ptr == 0U) {
            return 0U;
        }
        uint32_t i = 0U;
        for(i = 0U; i < len_bytes; i += 1U) {
            length = (length << 8U) | (uint32_t)(*ptr);
            ptr = &ptr[1];
        }
        if(length < 0x80U) {
            return 0U;
        }
    } else {
        /* Short form */
        length = (uint32_t)(*ptr) & 0x7FU;
        ptr = &ptr[1];
    }

    *data = ptr;
    return length;
}

/**
 * @brief Reads a TLV header (tag already consumed) and checks the content fits before @p end.
 * @internal
 *
 * Unlike forming &ptr[len] and comparing it with @p end, this never creates a pointer outside
 * the buffer. On failure *data is left unchanged.
 *
 * @param[in,out] data Cursor positioned at the length octet(s); advanced to the content on success.
 * @param[in] end One past the last readable byte.
 * @param[out] out_len Content length.
 * @return NOXTLS_RETURN_SUCCESS when the whole content is inside the buffer, NOXTLS_RETURN_FAILED otherwise.
 */
static noxtls_return_t asn1_get_bounded_length(const uint8_t **data, const uint8_t *end, uint32_t *out_len)
{
    const uint8_t *cur = NULL;
    uint32_t len = 0U;

    if((data == NULL) || (*data == NULL) || (end == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_FAILED;
    }
    cur = *data;
    if(x509_bytes_remaining(cur, end) == 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    len = asn1_get_length(&cur, end);
    if((uintptr_t)cur == (uintptr_t)(*data)) {
        /* asn1_get_length() does not advance on an indefinite, oversize or truncated long form. */
        return NOXTLS_RETURN_FAILED;
    }
    if(x509_bytes_remaining(cur, end) < (size_t)len) {
        return NOXTLS_RETURN_FAILED;
    }
    *data = cur;
    *out_len = len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Gets the tag of an ASN.1 encoded value.
 * @internal
 *
 * This function gets the tag of an ASN.1 encoded value by parsing the tag field.
 *
 * @param[in] data The pointer to the ASN.1 encoded value.
 * @param[in] end The pointer to the end of the ASN.1 encoded value.
 * @param[in] expected_tag The expected tag of the ASN.1 encoded value.
 * @return The tag of the ASN.1 encoded value.
 */
static noxtls_return_t asn1_get_tag(const uint8_t **data, const uint8_t *end, uint8_t expected_tag)
{
    if((data == NULL) || (*data == NULL) || (end == NULL) || ((uintptr_t)(*data) >= (uintptr_t)end)) {
        return NOXTLS_RETURN_FAILED;
    }

    uint8_t tag = (uint8_t)(**data);
    (*data)++;

    if(tag != expected_tag) {
        return NOXTLS_RETURN_FAILED;
    }

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Gets the OID of an ASN.1 encoded value.
 * @internal
 *
 * This function gets the OID of an ASN.1 encoded value by parsing the OID field.
 *
 * @param[in] data The pointer to the ASN.1 encoded value.
 * @param[in] end The pointer to the end of the ASN.1 encoded value.
 * @param[out] oid_out The pointer to the buffer to receive the OID.
 * @param[out] oid_out_len The length of the OID.
 * @return The return code of the function.
 */
static noxtls_return_t asn1_get_oid(const uint8_t **data, const uint8_t *end, uint8_t *oid_out, uint32_t *oid_out_len)
{
    uint32_t len = 0U;

    if(asn1_get_tag(data, end, 0x06U) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }

    if((asn1_get_bounded_length(data, end, &len) != NOXTLS_RETURN_SUCCESS) || (len == 0U) || (len > 32U)) {
        return NOXTLS_RETURN_FAILED;
    }

    if((oid_out != NULL) && (oid_out_len != NULL)) {
        noxtls_copy_u8((uint8_t *)(void *)(oid_out), (size_t)len, (const uint8_t *)(const void *)(*data), (size_t)len);
        *oid_out_len = len;
    }
    *data = &(*data)[len];

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Gets the integer of an ASN.1 encoded value.
 * @internal
 *
 * This function gets the integer of an ASN.1 encoded value by parsing the integer field.
 *
 * @param[in] data The pointer to the ASN.1 encoded value.
 * @param[in] end The pointer to the end of the ASN.1 encoded value.
 * @param[out] integer The pointer to the buffer to receive the integer.
 * @param[out] integer_len The length of the integer.
 * @return The return code of the function.
 */
static noxtls_return_t asn1_get_integer(const uint8_t **data, const uint8_t *end, uint8_t *integer, uint32_t *integer_len)
{
    uint32_t len = 0U;

    if(asn1_get_tag(data, end, 0x02U) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }

    if((asn1_get_bounded_length(data, end, &len) != NOXTLS_RETURN_SUCCESS) || (len == 0U)) {
        return NOXTLS_RETURN_FAILED;
    }

    /* Check buffer size only if buffer is provided */
    if((integer != NULL) && (integer_len != NULL)) {
        if(len > *integer_len) {
            *integer_len = len;
            *data = &(*data)[len];  /* Skip the data */
            return NOXTLS_RETURN_FAILED;
        }
        noxtls_copy_u8((uint8_t *)(void *)(integer), (size_t)len, (const uint8_t *)(const void *)(*data), (size_t)len);
        *integer_len = len;
    } else if(integer_len != NULL) {
        *integer_len = len;
    } else {
         /* MISRA 15.7: no remaining alternative */
     }

    *data = &(*data)[len];

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Gets the sequence of an ASN.1 encoded value.
 * @internal
 *
 * This function gets the sequence of an ASN.1 encoded value by parsing the sequence field.
 *
 * @param[in] data The pointer to the ASN.1 encoded value.
 * @param[in] end The pointer to the end of the ASN.1 encoded value.
 * @param[out] seq_data The pointer to the buffer to receive the sequence.
 * @param[out] seq_len The length of the sequence.
 * @return The return code of the function.
 */
static noxtls_return_t asn1_get_sequence(const uint8_t **data, const uint8_t *end, const uint8_t **seq_data, uint32_t *seq_len)
{
    uint32_t len = 0U;

    if((seq_data == NULL) || (seq_len == NULL)) {
        return NOXTLS_RETURN_FAILED;
    }
    if(asn1_get_tag(data, end, 0x30U) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }

    if(asn1_get_bounded_length(data, end, &len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }

    *seq_len = len;
    *seq_data = *data;
    *data = &(*data)[len];

    return NOXTLS_RETURN_SUCCESS;
}

/* Get OCTET STRING (tag 0x04); *out_data points into original buffer, *out_len set. */


/**
 * @brief Gets the octet string of an ASN.1 encoded value.
 * @internal
 *
 * This function gets the octet string of an ASN.1 encoded value by parsing the octet string field.
 *
 * @param[in] data The pointer to the ASN.1 encoded value.
 * @param[in] end The pointer to the end of the ASN.1 encoded value.
 * @param[out] out_data The pointer to the buffer to receive the octet string.
 * @param[out] out_len The length of the octet string.
 * @return The return code of the function.
 */
static noxtls_return_t asn1_get_octet_string(const uint8_t **data, const uint8_t *end, const uint8_t **out_data, uint32_t *out_len)
{
    uint32_t len = 0U;

    if((out_data == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_FAILED;
    }
    if(asn1_get_tag(data, end, 0x04U) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }

    if(asn1_get_bounded_length(data, end, &len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }

    *out_len = len;
    *out_data = *data;
    *data = &(*data)[len];
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Gets the boolean of an ASN.1 encoded value.
 * @internal
 *
 * This function gets the boolean of an ASN.1 encoded value by parsing the boolean field.
 * DER (X.690 Section 11.1) requires a one-octet value that is 0x00 (FALSE) or 0xFF (TRUE);
 * any other length or value is rejected. On failure *data is left unchanged, so a caller
 * can never resume scanning from inside (or past the end of) a malformed element.
 *
 * @param[in] data The pointer to the ASN.1 encoded value.
 * @param[in] end The pointer to the end of the ASN.1 encoded value.
 * @param[out] out_value The pointer to the buffer to receive the boolean.
 * @return NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_BAD_DATA for a malformed BOOLEAN.
 */
static noxtls_return_t asn1_get_boolean(const uint8_t **data, const uint8_t *end, int *out_value)
{
    const uint8_t *cur = *data;
    uint32_t len = 0U;
    uint8_t value = 0U;

    if(asn1_get_tag(&cur, end, 0x01U) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if((asn1_get_bounded_length(&cur, end, &len) != NOXTLS_RETURN_SUCCESS) || (len != 1U)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    value = cur[0];
    if((value != 0x00U) && (value != 0xFFU)) {
        return NOXTLS_RETURN_BAD_DATA;
    }

    *out_value = (value != 0U) ? 1 : 0;
    *data = &cur[1];
    return NOXTLS_RETURN_SUCCESS;
}

#if NOXTLS_FEATURE_ECDSA
/**
 * @brief Checks that an INTEGER content is the minimal two's-complement encoding of a non-negative value.
 * @internal
 *
 * @param[in] v INTEGER content octets.
 * @param[in] len Content length.
 * @return 1 when the encoding is minimal and the value non-negative, 0 otherwise.
 */
static int x509_der_uint_is_minimal(const uint8_t *v, uint32_t len)
{
    int ok = 1;

    if((v == NULL) || (len == 0U)) {
        ok = 0;
    } else if((v[0] & 0x80U) != 0U) {
        ok = 0; /* negative */
    } else if((len > 1U) && (v[0] == 0x00U) && ((v[1] & 0x80U) == 0U)) {
        ok = 0; /* redundant leading zero octet */
    } else {
        /* MISRA 15.7: minimal non-negative encoding */
    }
    return ok;
}

/**
 * @brief Strictly decodes an ECDSA-Sig-Value (RFC 5480 / RFC 3279) DER encoding.
 * @internal
 *
 * Exactly one encoding of (r, s) is accepted: a single SEQUENCE that spans the whole buffer,
 * holding exactly two minimal, non-negative INTEGERs, with minimal lengths. Any other encoding
 * of the same values is rejected, so a third party cannot re-encode a valid signature.
 *
 * @param[in] sig Signature bytes.
 * @param[in] sig_len Signature length.
 * @param[out] r Buffer for r content octets.
 * @param[in,out] r_len In: capacity of @p r; out: length of r.
 * @param[out] s Buffer for s content octets.
 * @param[in,out] s_len In: capacity of @p s; out: length of s.
 * @return NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_BAD_DATA for any non-canonical encoding.
 */
static noxtls_return_t x509_ecdsa_sig_parse_strict(const uint8_t *sig, uint32_t sig_len,
                                                   uint8_t *r, uint32_t *r_len,
                                                   uint8_t *s, uint32_t *s_len)
{
    noxtls_return_t rc = NOXTLS_RETURN_BAD_DATA;
    const uint8_t *ptr = sig;
    const uint8_t *end = NULL;
    const uint8_t *seq_end = NULL;
    uint32_t seq_len = 0U;

    if((sig != NULL) && (sig_len > 0U) && (r != NULL) && (r_len != NULL) && (s != NULL) && (s_len != NULL)) {
        end = &sig[sig_len];
        noxtls_return_t parse_rc = asn1_get_tag(&ptr, end, 0x30U);
        if(parse_rc == NOXTLS_RETURN_SUCCESS) {
            parse_rc = asn1_get_bounded_length(&ptr, end, &seq_len);
        }
        if((parse_rc == NOXTLS_RETURN_SUCCESS) &&
           (seq_len > 0U) && (x509_bytes_remaining(ptr, end) == (size_t)seq_len)) {
            seq_end = &ptr[seq_len];
            parse_rc = asn1_get_integer(&ptr, seq_end, r, r_len);
            if(parse_rc == NOXTLS_RETURN_SUCCESS) {
                parse_rc = asn1_get_integer(&ptr, seq_end, s, s_len);
            }
            if((parse_rc == NOXTLS_RETURN_SUCCESS) &&
               ((uintptr_t)ptr == (uintptr_t)seq_end) &&
               (x509_der_uint_is_minimal(r, *r_len) != 0) &&
               (x509_der_uint_is_minimal(s, *s_len) != 0)) {
                rc = NOXTLS_RETURN_SUCCESS;
            }
        }
    }
    return rc;
}
#endif /* NOXTLS_FEATURE_ECDSA */

/**
 * @brief Check if two OIDs are equal
 * @internal
 *
 * @param[in] a The first OID.
 * @param[in] a_len The length of the first OID.
 * @param[in] b The second OID.
 * @param[in] b_len The length of the second OID.
 * @return 1 if the OIDs are equal, 0 otherwise.
 */
static int oid_equal(const uint8_t *a, uint32_t a_len, const uint8_t *b, uint32_t b_len)
{
    int equal = 0;
    if(a_len == b_len) {
        equal = (noxtls_ct_memcmp(a, b, (size_t)a_len) == 0) ? 1 : 0;
    }
    return equal;
}

#if NOXTLS_FEATURE_AES_CBC
/* OIDs for EncryptedPrivateKeyInfo (RFC 5208) and PBES2/PBKDF2 (RFC 8018). DER-encoded. */

#define SHA1_OUT_LEN 20U
#define NOXTLS_AES_BLOCK_LEN 16
#endif
#if NOXTLS_FEATURE_SLH_DSA
/**
 * @brief Map a FIPS 205 SLH-DSA OID to the public API parameter set.
 * @internal
 *
 * @param[in] oid DER-encoded object identifier bytes.
 * @param[in] oid_len OID length.
 * @param[out] param Output parameter set.
 * @return NOXTLS_RETURN_SUCCESS on success.
 */
static noxtls_return_t noxtls_x509_slhdsa_param_from_oid(const uint8_t *oid,
                                                         uint32_t oid_len,
                                                         noxtls_slhdsa_param_t *param)
{
    static const uint8_t oid_prefix[] = {0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x03U};
    uint8_t last = 0U;

    if((oid == NULL) || (param == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((size_t)(oid_len) != (sizeof(oid_prefix) + 1U)) {
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    if(noxtls_ct_memcmp(oid, oid_prefix, sizeof(oid_prefix)) != 0) {
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    last = oid[sizeof(oid_prefix)];
    if((last < 0x14U) || (last > 0x1FU)) {
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    *param = (noxtls_slhdsa_param_t)((uint32_t)NOXTLS_SLHDSA_SHA2_128S + ((uint32_t)last - 0x14U));
    return NOXTLS_RETURN_SUCCESS;
}
#endif

#if NOXTLS_FEATURE_AES_CBC
#if !NOXTLS_FEATURE_PBKDF2 && NOXTLS_FEATURE_SHA1
/* Builds without NOXTLS_FEATURE_PBKDF2 keep a private PBKDF2-HMAC-SHA1 (when SHA-1 is compiled in). */
/**
 * @brief Computes the HMAC-SHA1 of a message.
 * @internal
 *
 * This function computes the HMAC-SHA1 of a message using the SHA-1 hash algorithm.
 * key_len can be any size; block size 64.
 *
 * @param[in] key The key to use for the HMAC.
 * @param[in] key_len The length of the key.
 * @param[in] msg The message to compute the HMAC-SHA1 of.
 * @param[in] msg_len The length of the message.
 * @param[out] mac The buffer to receive the HMAC-SHA1.
 * @return The return code of the function.
 */
static noxtls_return_t hmac_sha1(const uint8_t *key, uint32_t key_len,
                                  const uint8_t *msg, uint32_t msg_len,
                                  uint8_t *mac)
{
    noxtls_sha_ctx_t ctx;
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t tmp[SHA1_OUT_LEN];
    uint32_t i = 0U;
    const uint8_t *key_ptr = key;
    uint32_t key_bytes = key_len;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if((key_ptr == NULL) || (msg == NULL) || (mac == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    {
        size_t fill_i = 0U;
        for(fill_i = 0U; fill_i < 64U; fill_i += 1U) {
            ipad[fill_i] = 0x36U;
            opad[fill_i] = 0x5CU;
        }
    }

    if(key_bytes > 64U) {
        noxtls_return_t hash_rc = noxtls_sha1_init(&ctx, NOXTLS_HASH_SHA1);
        if(hash_rc == NOXTLS_RETURN_SUCCESS) {
            hash_rc = noxtls_sha1_update(&ctx, key_ptr, key_bytes);
        }
        if(hash_rc == NOXTLS_RETURN_SUCCESS) {
            hash_rc = noxtls_sha1_finish(&ctx, tmp);
        }
        if(hash_rc != NOXTLS_RETURN_SUCCESS) {
            rc = NOXTLS_RETURN_FAILED;
        } else {
            key_ptr = tmp;
            key_bytes = SHA1_OUT_LEN;
        }
    }

    if(rc == NOXTLS_RETURN_SUCCESS) {
        for(i = 0U; i < key_bytes; i += 1U) {
            ipad[i] ^= key_ptr[i];
            opad[i] ^= key_ptr[i];
        }

        noxtls_return_t hmac_rc = noxtls_sha1_init(&ctx, NOXTLS_HASH_SHA1);
        if(hmac_rc == NOXTLS_RETURN_SUCCESS) {
            hmac_rc = noxtls_sha1_update(&ctx, ipad, 64);
        }
        if(hmac_rc == NOXTLS_RETURN_SUCCESS) {
            hmac_rc = noxtls_sha1_update(&ctx, msg, msg_len);
        }
        if(hmac_rc == NOXTLS_RETURN_SUCCESS) {
            hmac_rc = noxtls_sha1_finish(&ctx, mac);
        }
        if(hmac_rc == NOXTLS_RETURN_SUCCESS) {
            hmac_rc = noxtls_sha1_init(&ctx, NOXTLS_HASH_SHA1);
        }
        if(hmac_rc == NOXTLS_RETURN_SUCCESS) {
            hmac_rc = noxtls_sha1_update(&ctx, opad, 64);
        }
        if(hmac_rc == NOXTLS_RETURN_SUCCESS) {
            hmac_rc = noxtls_sha1_update(&ctx, mac, SHA1_OUT_LEN);
        }
        if(hmac_rc == NOXTLS_RETURN_SUCCESS) {
            hmac_rc = noxtls_sha1_finish(&ctx, mac);
        }
        if(hmac_rc != NOXTLS_RETURN_SUCCESS) {
            rc = NOXTLS_RETURN_FAILED;
        }
    }

    /* ipad/opad hold key XOR constant and tmp may hold the hashed key: wipe on every exit. */
    noxtls_secure_zero(ipad, sizeof(ipad));
    noxtls_secure_zero(opad, sizeof(opad));
    noxtls_secure_zero(tmp, sizeof(tmp));
    noxtls_secure_zero(&ctx, sizeof(ctx));
    return rc;
}



/**
 * @brief Derives the key using PBKDF2-HMAC-SHA1.
 * @internal
 *
 * This function derives the key using PBKDF2-HMAC-SHA1.
 * This function is used to derive the key using PBKDF2-HMAC-SHA1.
 *
 * @param[in] password The password to use for the derivation.
 * @param[in] password_len The length of the password.
 * @param[in] salt The salt to use for the derivation.
 * @param[in] params The parameters for the derivation.
 * @param[out] out The buffer to receive the derived key.
 * @return The return code of the function.
 */
static noxtls_return_t pbkdf2_hmac_sha1(const uint8_t *password, uint32_t password_len,
                                         const uint8_t *salt, const pbkdf2_sha1_params_t *params, uint8_t *out)
{
    uint8_t u[SHA1_OUT_LEN];
    uint8_t t[SHA1_OUT_LEN];
    uint8_t *block_input = NULL;
    uint32_t j = 0U;
    uint32_t k = 0U;
    uint32_t blocks = 0U;
    uint32_t block_index = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if((password == NULL) || (salt == NULL) || (params == NULL) || (out == NULL) || (params->iterations == 0U)) {
        return NOXTLS_RETURN_NULL;
    }

    if(params->salt_len > (0xFFFFU - 4U)) {
        return NOXTLS_RETURN_FAILED;
    }
    block_input = (uint8_t*)NOXTLS_MALLOC(params->salt_len + 4U);
    if(block_input == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    noxtls_copy_u8((uint8_t *)(void *)(block_input), (size_t)params->salt_len, (const uint8_t *)(const void *)(salt), (size_t)params->salt_len);
    blocks = (params->key_len + SHA1_OUT_LEN - 1U) / SHA1_OUT_LEN;

    for(block_index = 1U; block_index <= blocks; block_index += 1U) {
        block_input[params->salt_len + 0U] = (uint8_t)(block_index >> 24U);
        block_input[params->salt_len + 1U] = (uint8_t)(block_index >> 16U);
        block_input[params->salt_len + 2U] = (uint8_t)(block_index >> 8U);
        block_input[params->salt_len + 3U] = (uint8_t)block_index;

        if(hmac_sha1(password, password_len, block_input, params->salt_len + 4U, u) != NOXTLS_RETURN_SUCCESS) {
            rc = NOXTLS_RETURN_FAILED;
            break;
        }

        for(k = 0U; k < SHA1_OUT_LEN; k += 1U) {
            t[k] = u[k];
        }

        for(j = 1U; j < params->iterations; j += 1U) {
            if(hmac_sha1(password, password_len, u, SHA1_OUT_LEN, u) != NOXTLS_RETURN_SUCCESS) {
                rc = NOXTLS_RETURN_FAILED;
                break;
            }
            for(k = 0U; k < SHA1_OUT_LEN; k += 1U) {
                t[k] ^= u[k];
            }
        }
        if(rc != NOXTLS_RETURN_SUCCESS) {
            break;
        }

        {
            uint32_t copy_len = (uint32_t)(((block_index * SHA1_OUT_LEN) <= params->key_len)
                                    ? SHA1_OUT_LEN
                                    : (params->key_len - ((block_index - 1U) * SHA1_OUT_LEN)));
            noxtls_copy_u8((uint8_t *)(void *)(&out[((size_t)(block_index - 1U) * SHA1_OUT_LEN)]), (size_t)copy_len, (const uint8_t *)(const void *)(t), (size_t)copy_len);
        }
    }
    /* u and t hold password-derived PRF output: wipe on every exit. */
    noxtls_secure_zero(u, sizeof(u));
    noxtls_secure_zero(t, sizeof(t));
    (void)noxtls_free(block_input);
    return rc;
}
#endif /* !NOXTLS_FEATURE_PBKDF2 && NOXTLS_FEATURE_SHA1 */

/**
 * @brief PBES2 key derivation: PBKDF2 with the PRF selected by PBKDF2-params (RFC 8018 5.2, A.2).
 * @internal
 *
 * @param[in] prf_hash HMAC hash named by the prf AlgorithmIdentifier (default SHA-1).
 * @param[in] password Password bytes.
 * @param[in] password_len Password length.
 * @param[in] salt Salt bytes.
 * @param[in] salt_len Salt length.
 * @param[in] iterations Iteration count.
 * @param[out] out Derived key buffer of @p out_len bytes.
 * @param[in] out_len Derived key length.
 * @return NOXTLS_RETURN_SUCCESS, or an error when the PRF is unsupported or derivation fails.
 */
static noxtls_return_t x509_pbes2_kdf(noxtls_hash_algos_t prf_hash,
                                      const uint8_t *password, uint32_t password_len,
                                      const uint8_t *salt, uint32_t salt_len, uint32_t iterations,
                                      uint8_t *out, uint32_t out_len)
{
#if NOXTLS_FEATURE_PBKDF2
    return noxtls_pbkdf2_hmac(prf_hash, password, password_len, salt, salt_len, iterations, out, out_len);
#elif NOXTLS_FEATURE_SHA1
    pbkdf2_sha1_params_t params;

    if(prf_hash != NOXTLS_HASH_SHA1) {
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    params.salt_len = salt_len;
    params.iterations = iterations;
    params.key_len = out_len;
    return pbkdf2_hmac_sha1(password, password_len, salt, &params, out);
#else
    /* No PBKDF2 and no SHA-1 in this build: PBES2-encrypted keys cannot be decrypted. */
    (void)prf_hash;
    (void)password;
    (void)password_len;
    (void)salt;
    (void)salt_len;
    (void)iterations;
    (void)out;
    (void)out_len;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}
#endif

/**
 * @brief Sets the unknown extension callback.
 *
 * This function sets the unknown extension callback.
 *
 * @param[in] cb The callback to set.
 * @param[in,out] ext_user_ctx Extension user context.
 */
void noxtls_x509_set_unknown_extension_callback(noxtls_x509_unknown_ext_cb_t cb, void *ext_user_ctx)
{
    noxtls_x509_unknown_ext_cb = cb;
    noxtls_x509_unknown_ext_user_ctx = ext_user_ctx;
}

/**
 * @brief Enable or disable wildcard hostname matching at runtime.
 *
 * @param[in] enabled 1 to allow wildcard DNS matching, 0 to require exact DNS match.
 */
void noxtls_x509_set_hostname_wildcard_matching(int enabled)
{
    s_x509_hostname_wildcard_matching = (enabled != 0) ? 1 : 0;
}

/**
 * @brief Get current wildcard hostname matching runtime state.
 *
 * @return 1 when wildcard DNS matching is enabled, 0 otherwise.
 */
int noxtls_x509_get_hostname_wildcard_matching(void)
{
    return s_x509_hostname_wildcard_matching;
}

/**
 * @brief Allow or forbid host name matching against the subject commonName.
 *
 * A commonName is only ever compared for a certificate without a subjectAltName extension
 * (RFC 6125 6.4.4). Disabling it leaves subjectAltName as the only source of names (RFC 9525).
 * The default is NOXTLS_X509_HOSTNAME_CN_FALLBACK (1).
 *
 * @param[in] enabled 1 to match the CN of a certificate without subjectAltName, 0 to never match it.
 */
void noxtls_x509_set_hostname_cn_fallback(int enabled)
{
    s_x509_hostname_cn_fallback = (enabled != 0) ? 1 : 0;
}

/**
 * @brief Get the current commonName matching state.
 *
 * @return 1 when the CN fallback is enabled, 0 otherwise.
 */
int noxtls_x509_get_hostname_cn_fallback(void)
{
    return s_x509_hostname_cn_fallback;
}

/**
 * @brief Require (or stop requiring) CRL coverage of every chain level when a CRL list is supplied.
 *
 * Applies to every verification that receives a CRL list, including the TLS 1.2 / TLS 1.3 handshake
 * paths. With coverage required, a chain level whose issuer has no applicable CRL in the list fails
 * verification with NOXTLS_RETURN_CRL_VERIFY_FAILED instead of being treated as not revoked.
 * The default is NOXTLS_X509_CRL_REQUIRE_COVERAGE (0, soft-fail).
 *
 * @param[in] enabled 1 to fail verification for a chain level without an applicable CRL, 0 to soft-fail.
 */
void noxtls_x509_set_crl_require_coverage(int enabled)
{
    s_x509_crl_require_coverage = (enabled != 0) ? 1 : 0;
}

/**
 * @brief Get the process-wide CRL coverage requirement.
 *
 * @return 1 when coverage is required, 0 otherwise.
 */
int noxtls_x509_get_crl_require_coverage(void)
{
    return s_x509_crl_require_coverage;
}

/* -------------------------------------------------------------------------- */
/* Zero-copy ASN.1 span helpers (all spans point into the certificate DER)     */
/* -------------------------------------------------------------------------- */

/**
 * @brief Read one TLV with the expected single-octet tag and return its contents.
 * @internal
 *
 * The length must be a valid definite DER length whose contents fit before @p end.
 * On failure *data is left unchanged.
 *
 * @param[in,out] data Cursor at the tag; advanced past the TLV on success.
 * @param[in] end One past the last readable byte.
 * @param[in] expected_tag Required tag octet.
 * @param[out] content Contents of the TLV.
 * @param[out] content_len Length of @p content.
 * @return NOXTLS_RETURN_SUCCESS or NOXTLS_RETURN_FAILED.
 */
static noxtls_return_t asn1_get_tlv_span(const uint8_t **data, const uint8_t *end, uint8_t expected_tag,
                                         const uint8_t **content, uint32_t *content_len)
{
    const uint8_t *cur = *data;
    uint32_t len = 0U;

    if(asn1_get_tag(&cur, end, expected_tag) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if(asn1_get_bounded_length(&cur, end, &len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    *content = cur;
    *content_len = len;
    *data = &cur[len];
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Read any TLV (single-octet tag) and return its tag and contents.
 * @internal
 *
 * @param[in,out] data Cursor at the tag; advanced past the TLV on success (unchanged on failure).
 * @param[in] end One past the last readable byte.
 * @param[out] tag Tag octet.
 * @param[out] content Contents of the TLV.
 * @param[out] content_len Length of @p content.
 * @return NOXTLS_RETURN_SUCCESS or NOXTLS_RETURN_FAILED.
 */
static noxtls_return_t asn1_get_any_tlv(const uint8_t **data, const uint8_t *end, uint8_t *tag,
                                        const uint8_t **content, uint32_t *content_len)
{
    const uint8_t *cur = *data;

    if(x509_bytes_remaining(cur, end) < 2U) {
        return NOXTLS_RETURN_FAILED;
    }
    *tag = cur[0];
    return asn1_get_tlv_span(data, end, cur[0], content, content_len);
}

/**
 * @brief Read an OBJECT IDENTIFIER (1..32 content octets) as a span.
 * @internal
 *
 * @param[in,out] data Input data buffer.
 * @param[in] end Pointer one past the end of the input buffer.
 * @param[out] oid OID.
 * @param[in,out] oid_len OID length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t asn1_get_oid_span(const uint8_t **data, const uint8_t *end,
                                         const uint8_t **oid, uint32_t *oid_len)
{
    const uint8_t *cur = *data;
    const uint8_t *val = NULL;
    uint32_t len = 0U;

    if(asn1_get_tlv_span(&cur, end, 0x06U, &val, &len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if((len == 0U) || (len > 32U)) {
        return NOXTLS_RETURN_FAILED;
    }
    *oid = val;
    *oid_len = len;
    *data = cur;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Read a non-empty INTEGER as a span of its content octets.
 * @internal
 *
 * @param[in,out] data Input data buffer.
 * @param[in] end Pointer one past the end of the input buffer.
 * @param[out] value Value.
 * @param[in,out] value_len Value length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t asn1_get_integer_span(const uint8_t **data, const uint8_t *end,
                                             const uint8_t **value, uint32_t *value_len)
{
    const uint8_t *cur = *data;
    const uint8_t *val = NULL;
    uint32_t len = 0U;

    if(asn1_get_tlv_span(&cur, end, 0x02U, &val, &len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if(len == 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    *value = val;
    *value_len = len;
    *data = cur;
    return NOXTLS_RETURN_SUCCESS;
}

/** Result of x509_ext_list_next(). */
#define X509_EXT_STEP_END   0U  /**< End of list: stop. */
#define X509_EXT_STEP_SKIP  1U  /**< Non-critical extension with an empty extnValue: ignore it. */
#define X509_EXT_STEP_ITEM  2U  /**< Extension decoded into the outputs. */

/**
 * @brief Decode the next Extension of an Extensions SEQUENCE OF (walker shared by the extension parser and the SAN iterator).
 * @internal
 *
 * Extension ::= SEQUENCE { extnID OBJECT IDENTIFIER, critical BOOLEAN DEFAULT FALSE,
 * extnValue OCTET STRING } (RFC 5280 4.1). A list element that is not such a SEQUENCE, a
 * missing extnID or extnValue, trailing octets inside the Extension, or a critical extension
 * with an empty extnValue is a malformed certificate (RFC 5280 4.2): the walker reports it as
 * NOXTLS_RETURN_BAD_DATA instead of ending or skipping silently, so no later extension (critical
 * or restricting) can be hidden behind it.
 *
 * @param[in,out] list_ptr Cursor inside the SEQUENCE OF contents.
 * @param[in] list_end End of the SEQUENCE OF contents.
 * @param[out] oid extnID contents.
 * @param[out] oid_len Length of @p oid.
 * @param[out] critical 1 when the critical flag is TRUE.
 * @param[out] value extnValue OCTET STRING contents (NULL when absent).
 * @param[out] value_len Length of @p value.
 * @param[out] step X509_EXT_STEP_*.
 * @return NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_BAD_DATA for a malformed Extension.
 */
static noxtls_return_t x509_ext_list_next(const uint8_t **list_ptr, const uint8_t *list_end,
                                          const uint8_t **oid, uint32_t *oid_len, int *critical,
                                          const uint8_t **value, uint32_t *value_len, uint8_t *step)
{
    const uint8_t *ext_seq = NULL;
    uint32_t ext_seq_len = 0U;
    const uint8_t *eptr = NULL;
    const uint8_t *eend = NULL;

    *step = X509_EXT_STEP_END;
    *critical = 0;
    *value = NULL;
    *value_len = 0U;
    if((uintptr_t)(*list_ptr) >= (uintptr_t)list_end) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if(asn1_get_tlv_span(list_ptr, list_end, 0x30U, &ext_seq, &ext_seq_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    eptr = ext_seq;
    eend = &ext_seq[ext_seq_len];
    if(asn1_get_oid_span(&eptr, eend, oid, oid_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(((uintptr_t)eptr < (uintptr_t)eend) && (*eptr == 0x01U)) {
        /* critical BOOLEAN: DER requires length 1 and value 0x00/0xFF. */
        if(asn1_get_boolean(&eptr, eend, critical) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_BAD_DATA;
        }
    }
    if(asn1_get_tlv_span(&eptr, eend, 0x04U, value, value_len) != NOXTLS_RETURN_SUCCESS) {
        *value = NULL;
        *value_len = 0U;
        return NOXTLS_RETURN_BAD_DATA;
    }
    if((uintptr_t)eptr != (uintptr_t)eend) {
        return NOXTLS_RETURN_BAD_DATA;  /* trailing octets after extnValue */
    }
    if((*value_len == 0U) && (*critical != 0)) {
        return NOXTLS_RETURN_BAD_DATA;  /* a critical extension with no value cannot be processed */
    }
    *step = X509_EXT_STEP_ITEM;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Validate the DER structure of an RDNSequence body (RFC 5280 Name contents).
 * @internal
 *
 * @param[in] rdns Rdns.
 * @param[in] rdns_len Rdns length.
 * @return 1 when every RDN SET and AttributeTypeAndValue SEQUENCE is well-formed, 0 otherwise.
 */
static int x509_validate_dn_rdns(const uint8_t *rdns, uint32_t rdns_len)
{
    const uint8_t *p = rdns;
    const uint8_t *end = NULL;

    if(rdns == NULL) {
        return (rdns_len == 0U) ? 1 : 0;
    }
    end = &rdns[rdns_len];
    while((uintptr_t)p < (uintptr_t)end) {
        const uint8_t *set = NULL;
        uint32_t set_len = 0U;
        const uint8_t *sp = NULL;
        const uint8_t *se = NULL;
        if((asn1_get_tlv_span(&p, end, 0x31U, &set, &set_len) != NOXTLS_RETURN_SUCCESS) || (set_len == 0U)) {
            return 0;
        }
        sp = set;
        se = &set[set_len];
        while((uintptr_t)sp < (uintptr_t)se) {
            const uint8_t *atv = NULL;
            uint32_t atv_len = 0U;
            const uint8_t *ap = NULL;
            const uint8_t *ae = NULL;
            const uint8_t *oid = NULL;
            uint32_t oid_len = 0U;
            uint8_t vtag = 0U;
            const uint8_t *val = NULL;
            uint32_t val_len = 0U;
            if(asn1_get_tlv_span(&sp, se, 0x30U, &atv, &atv_len) != NOXTLS_RETURN_SUCCESS) {
                return 0;
            }
            ap = atv;
            ae = &atv[atv_len];
            if(asn1_get_oid_span(&ap, ae, &oid, &oid_len) != NOXTLS_RETURN_SUCCESS) {
                return 0;
            }
            if((asn1_get_any_tlv(&ap, ae, &vtag, &val, &val_len) != NOXTLS_RETURN_SUCCESS) ||
               ((uintptr_t)ap != (uintptr_t)ae)) {
                return 0;
            }
        }
    }
    return ((uintptr_t)p == (uintptr_t)end) ? 1 : 0;
}

/**
 * @brief Return 1 when extension OID @p oid already appeared earlier in [list_start, item_start).
 * @internal
 *
 * @param[in] list_start List start.
 * @param[in] item_start Item start.
 * @param[in] oid OID.
 * @param[in] oid_len OID length.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509_ext_oid_seen_before(const uint8_t *list_start, const uint8_t *item_start,
                                    const uint8_t *oid, uint32_t oid_len)
{
    const uint8_t *p = list_start;
    uint8_t step = X509_EXT_STEP_SKIP;

    while((uintptr_t)p < (uintptr_t)item_start) {
        const uint8_t *prev_oid = NULL;
        uint32_t prev_oid_len = 0U;
        int prev_crit = 0;
        const uint8_t *prev_val = NULL;
        uint32_t prev_val_len = 0U;
        if(x509_ext_list_next(&p, item_start, &prev_oid, &prev_oid_len, &prev_crit,
                              &prev_val, &prev_val_len, &step) != NOXTLS_RETURN_SUCCESS) {
            return 1;
        }
        if(step == X509_EXT_STEP_ITEM) {
            if(oid_equal(prev_oid, prev_oid_len, oid, oid_len) != 0) {
                return 1;
            }
        }
    }
    return 0;
}

/**
 * @brief Strictly parse an AuthorityKeyIdentifier extension value (RFC 5280 4.2.1.1 / 5.2.1).
 * @internal
 *
 * @param[in] val Val.
 * @param[in] val_len Val length.
 * @param[out] kid Kid.
 * @param[in,out] kid_len Kid length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509_parse_aki_value(const uint8_t *val, uint32_t val_len,
                                            const uint8_t **kid, uint8_t *kid_len)
{
    const uint8_t *p = val;
    const uint8_t *end = NULL;
    const uint8_t *seq = NULL;
    uint32_t seq_len = 0U;
    const uint8_t *r = NULL;
    const uint8_t *re = NULL;

    if((val == NULL) || (val_len == 0U) || (kid == NULL) || (kid_len == NULL)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    *kid = NULL;
    *kid_len = 0U;
    end = &val[val_len];
    if((asn1_get_sequence(&p, end, &seq, &seq_len) != NOXTLS_RETURN_SUCCESS) ||
       ((uintptr_t)p != (uintptr_t)end)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    r = seq;
    re = &seq[seq_len];
    if(((uintptr_t)r < (uintptr_t)re) && (*r == 0x80U)) {
        const uint8_t *k = NULL;
        uint32_t klen = 0U;
        if((asn1_get_tlv_span(&r, re, 0x80U, &k, &klen) != NOXTLS_RETURN_SUCCESS) ||
           (klen == 0U) || (klen > X509_KEY_ID_MAX_LEN)) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        *kid = k;
        *kid_len = (uint8_t)klen;
    }
    if(((uintptr_t)r < (uintptr_t)re) && (*r == 0xA1U)) {
        const uint8_t *issuer_gn = NULL;
        uint32_t issuer_gn_len = 0U;
        if((asn1_get_tlv_span(&r, re, 0xA1U, &issuer_gn, &issuer_gn_len) != NOXTLS_RETURN_SUCCESS) ||
           (issuer_gn_len == 0U)) {
            return NOXTLS_RETURN_BAD_DATA;
        }
    }
    if(((uintptr_t)r < (uintptr_t)re) && (*r == 0x82U)) {
        const uint8_t *sn = NULL;
        uint32_t sn_len = 0U;
        if((asn1_get_tlv_span(&r, re, 0x82U, &sn, &sn_len) != NOXTLS_RETURN_SUCCESS) ||
           (sn_len == 0U)) {
            return NOXTLS_RETURN_BAD_DATA;
        }
    }
    if((uintptr_t)r != (uintptr_t)re) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    return NOXTLS_RETURN_SUCCESS;
}

/* id-ce-subjectAltName = 2.5.29.17 */
static const uint8_t s_x509_oid_subject_alt_name[] = { 0x55U, 0x1DU, 0x11U };
/* id-ce-nameConstraints = 2.5.29.30 */
static const uint8_t s_x509_oid_name_constraints[] = { 0x55U, 0x1DU, 0x1EU };

/**
 * @brief Walk one GeneralSubtrees list ([0] permitted or [1] excluded contents).
 * @internal
 *
 * GeneralSubtree ::= SEQUENCE { base GeneralName, minimum [0] BaseDistance DEFAULT 0,
 * maximum [1] BaseDistance OPTIONAL }. RFC 5280 4.2.1.10 requires minimum to be zero and
 * maximum absent; in DER a present minimum is never zero, so any minimum or maximum field is
 * rejected (it cannot be processed).
 *
 * @param[in,out] p Cursor inside the GeneralSubtrees contents.
 * @param[in] end End of the GeneralSubtrees contents.
 * @param[out] base_tag GeneralName tag of the subtree base.
 * @param[out] base GeneralName contents.
 * @param[out] base_len Length of @p base.
 * @return NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_BAD_DATA for a malformed or unsupported subtree.
 */
static noxtls_return_t x509_nc_next_subtree(const uint8_t **p, const uint8_t *end,
                                            uint8_t *base_tag, const uint8_t **base, uint32_t *base_len)
{
    const uint8_t *st = NULL;
    uint32_t st_len = 0U;
    const uint8_t *q = NULL;

    if(asn1_get_tlv_span(p, end, 0x30U, &st, &st_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    q = st;
    if(asn1_get_any_tlv(&q, &st[st_len], base_tag, base, base_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if((uintptr_t)q != (uintptr_t)(&st[st_len])) {
        return NOXTLS_RETURN_BAD_DATA;  /* minimum / maximum present, or trailing octets */
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief 1 when @p s is a host name: non-empty labels of letters, digits, '-' and '_', without a leading or trailing dot.
 * @internal
 *
 * @param[in] s S.
 * @param[in] len Length of the input data in bytes.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509_nc_host_ok(const uint8_t *s, uint32_t len)
{
    uint32_t i = 0U;
    uint32_t label = 0U;
    int ok = 1;

    for(i = 0U; (i < len) && (ok != 0); i += 1U) {
        uint8_t c = s[i];
        if(c == (uint8_t)'.') {
            ok = (label != 0U) ? 1 : 0;
            label = 0U;
        } else if(((c >= (uint8_t)'a') && (c <= (uint8_t)'z')) || ((c >= (uint8_t)'A') && (c <= (uint8_t)'Z')) ||
                  ((c >= (uint8_t)'0') && (c <= (uint8_t)'9')) || (c == (uint8_t)'-') || (c == (uint8_t)'_')) {
            label += 1U;
        } else {
            ok = 0;
        }
    }
    return ((ok != 0) && (label != 0U)) ? 1 : 0;
}

/**
 * @brief 1 when @p base is a well-formed subtree base for GeneralName tag @p tag.
 * @internal
 *
 * dNSName: empty, a host name, or "." followed by a host name. rfc822Name: empty, a host, ".domain"
 * or a mailbox. iPAddress: 8 or 32 octets with a contiguous (CIDR) mask. Other forms are not
 * judged here.
 *
 * @param[in] tag Tag.
 * @param[in] base Base.
 * @param[in] base_len Base length.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509_nc_base_ok(uint8_t tag, const uint8_t *base, uint32_t base_len)
{
    int ok = 1;

    if(tag == 0x87U) {
        if((base_len != 8U) && (base_len != 32U)) {
            ok = 0;
        } else {
            uint32_t i = 0U;
            int ended = 0;
            for(i = base_len / 2U; i < base_len; i += 1U) {
                uint32_t mask = (uint32_t)base[i];
                uint32_t inv = (~mask) & 0xFFU;
                if((ended != 0) && (mask != 0U)) {
                    ok = 0;
                }
                if((inv & (inv + 1U)) != 0U) {
                    ok = 0;
                }
                if(mask != 0xFFU) {
                    ended = 1;
                }
            }
        }
    } else if(((tag == 0x81U) || (tag == 0x82U)) && (base_len != 0U)) {
        uint32_t at = base_len;
        uint32_t i = 0U;
        const uint8_t *host = base;
        uint32_t host_len = base_len;

        if(tag == 0x81U) {
            for(i = 0U; i < base_len; i += 1U) {
                if(base[i] == (uint8_t)'@') {
                    at = i;
                }
            }
        }
        if(at < base_len) {
            /* Mailbox: a non-empty local part of visible characters, then a host. */
            ok = (at != 0U) ? 1 : 0;
            for(i = 0U; i < at; i += 1U) {
                if((base[i] <= 0x20U) || (base[i] >= 0x7FU) || (base[i] == (uint8_t)'@')) {
                    ok = 0;
                }
            }
            host = &base[at + 1U];
            host_len = base_len - at - 1U;
        } else if(base[0] == (uint8_t)'.') {
            host = &base[1];
            host_len = base_len - 1U;
        } else {
            /* MISRA 15.7: a bare host */
        }
        if(x509_nc_host_ok(host, host_len) == 0) {
            ok = 0;
        }
    } else {
        /* MISRA 15.7: empty name base or another form */
    }
    return ok;
}

/**
 * @brief Split a NameConstraints extnValue into its permitted and excluded GeneralSubtrees.
 * @internal
 *
 * @param[in] val extnValue contents (DER NameConstraints).
 * @param[in] val_len Length of @p val.
 * @param[out] permitted Permitted subtrees contents, or NULL when absent.
 * @param[out] permitted_len Length of @p permitted.
 * @param[out] excluded Excluded subtrees contents, or NULL when absent.
 * @param[out] excluded_len Length of @p excluded.
 * @return NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_BAD_DATA when the structure is malformed or uses a subtree form that cannot be processed.
 */
static noxtls_return_t x509_nc_split(const uint8_t *val, uint32_t val_len,
                                     const uint8_t **permitted, uint32_t *permitted_len,
                                     const uint8_t **excluded, uint32_t *excluded_len)
{
    const uint8_t *p = val;
    const uint8_t *nc = NULL;
    uint32_t nc_len = 0U;
    const uint8_t *q = NULL;
    const uint8_t *qe = NULL;

    *permitted = NULL;
    *permitted_len = 0U;
    *excluded = NULL;
    *excluded_len = 0U;
    if((asn1_get_tlv_span(&p, &val[val_len], 0x30U, &nc, &nc_len) != NOXTLS_RETURN_SUCCESS) ||
       ((uintptr_t)p != (uintptr_t)(&val[val_len]))) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    q = nc;
    qe = &nc[nc_len];
    if(((uintptr_t)q < (uintptr_t)qe) && (*q == 0xA0U)) {
        if((asn1_get_tlv_span(&q, qe, 0xA0U, permitted, permitted_len) != NOXTLS_RETURN_SUCCESS) ||
           (*permitted_len == 0U)) {
            return NOXTLS_RETURN_BAD_DATA;
        }
    }
    if(((uintptr_t)q < (uintptr_t)qe) && (*q == 0xA1U)) {
        if((asn1_get_tlv_span(&q, qe, 0xA1U, excluded, excluded_len) != NOXTLS_RETURN_SUCCESS) ||
           (*excluded_len == 0U)) {
            return NOXTLS_RETURN_BAD_DATA;
        }
    }
    if(((uintptr_t)q != (uintptr_t)qe) || ((*permitted == NULL) && (*excluded == NULL))) {
        return NOXTLS_RETURN_BAD_DATA;  /* trailing octets, or neither field (RFC 5280 4.2.1.10) */
    }
    {
        /* Validate every subtree once at parse so enforcement never meets malformed input. */
        const uint8_t *lists[2];
        uint32_t lens[2];
        uint32_t li = 0U;
        lists[0] = *permitted;
        lens[0] = *permitted_len;
        lists[1] = *excluded;
        lens[1] = *excluded_len;
        for(li = 0U; li < 2U; li += 1U) {
            if(lists[li] != NULL) {
                const uint8_t *sp = lists[li];
                const uint8_t *se = &lists[li][lens[li]];
                while((uintptr_t)sp < (uintptr_t)se) {
                    uint8_t tag = 0U;
                    const uint8_t *base = NULL;
                    uint32_t base_len = 0U;
                    if(x509_nc_next_subtree(&sp, se, &tag, &base, &base_len) != NOXTLS_RETURN_SUCCESS) {
                        return NOXTLS_RETURN_BAD_DATA;
                    }
                    /* A base that cannot match what its author meant would silently lift an
                     * excluded subtree, so the CA certificate is rejected. */
                    if(x509_nc_base_ok(tag, base, base_len) == 0) {
                        return NOXTLS_RETURN_BAD_DATA;
                    }
                    if(tag == 0xA4U) {
                        const uint8_t *dp = base;
                        const uint8_t *rdns = NULL;
                        uint32_t rdns_len = 0U;
                        if((asn1_get_tlv_span(&dp, &base[base_len], 0x30U, &rdns, &rdns_len) != NOXTLS_RETURN_SUCCESS) ||
                           ((uintptr_t)dp != (uintptr_t)(&base[base_len]))) {
                            return NOXTLS_RETURN_BAD_DATA;
                        }
                        if(x509_validate_dn_rdns(rdns, rdns_len) == 0) {
                            return NOXTLS_RETURN_BAD_DATA;
                        }
                    }
                }
            }
        }
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Check for an extension that is recognized but whose policy semantics are not enforced.
 * @internal
 *
 * @param[in] oid extnID content octets.
 * @param[in] oid_len Length of @p oid.
 * @return 1 for certificatePolicies, cRLDistributionPoints, policyConstraints or inhibitAnyPolicy, 0 otherwise.
 */
static int x509_ext_oid_is_unenforced_policy(const uint8_t *oid, uint32_t oid_len)
{
    /* id-ce-certificatePolicies = 2.5.29.32 */
    static const uint8_t x509p_oid_certificate_policies[] = { 0x55U, 0x1DU, 0x20U };
    /* id-ce-cRLDistributionPoints = 2.5.29.31 */
    static const uint8_t x509p_oid_crl_distribution_points[] = { 0x55U, 0x1DU, 0x1FU };
    /* id-ce-policyConstraints = 2.5.29.36 */
    static const uint8_t x509p_oid_policy_constraints[] = { 0x55U, 0x1DU, 0x24U };
    /* id-ce-inhibitAnyPolicy = 2.5.29.54 */
    static const uint8_t x509p_oid_inhibit_any_policy[] = { 0x55U, 0x1DU, 0x36U };
    int match = 0;

    match = oid_equal(oid, oid_len, x509p_oid_certificate_policies, sizeof(x509p_oid_certificate_policies));
    if(match == 0) {
        match = oid_equal(oid, oid_len, x509p_oid_crl_distribution_points, sizeof(x509p_oid_crl_distribution_points));
    }
    if(match == 0) {
        match = oid_equal(oid, oid_len, x509p_oid_policy_constraints, sizeof(x509p_oid_policy_constraints));
    }
    if(match == 0) {
        match = oid_equal(oid, oid_len, x509p_oid_inhibit_any_policy, sizeof(x509p_oid_inhibit_any_policy));
    }
    return match;
}

/**
 * @brief Parse cert->extensions (SEQUENCE OF Extension) and fill Key Usage, EKU, Basic Constraints, AKI, SKI (spans into the DER) and the SAN dNSName count. Unknown critical extensions cause parse failure unless handled by noxtls_x509_set_unknown_extension_callback.
 *
 * @param[in] cert The certificate to parse the extensions from.
 * @return The return code of the function.
 */
noxtls_return_t noxtls_x509_parse_extensions(x509_certificate_t *cert)
{
    /* Extension OIDs local to this function (Rule 8.9). */
    /* RFC 5280 id-ce extension OIDs (DER) */
    /* id-ce-keyUsage = 2.5.29.15 */
    static const uint8_t x509p_oid_key_usage[] = { 0x55U, 0x1DU, 0x0FU };
    /* id-ce-basicConstraints = 2.5.29.19 */
    static const uint8_t x509p_oid_basic_constraints[] = { 0x55U, 0x1DU, 0x13U };
    /* id-ce-extKeyUsage = 2.5.29.37 */
    static const uint8_t x509p_oid_ext_key_usage[] = { 0x55U, 0x1DU, 0x25U };
    /* id-ce-authorityKeyIdentifier = 2.5.29.35 */
    static const uint8_t x509p_oid_authority_key_id[] = { 0x55U, 0x1DU, 0x23U };
    /* id-ce-subjectKeyIdentifier = 2.5.29.14 */
    static const uint8_t x509p_oid_subject_key_id[] = { 0x55U, 0x1DU, 0x0EU };
    /* id-kp OIDs (Extended Key Usage): 1.3.6.1.5.5.7.3.x */
    static const uint8_t x509p_oid_kp_server_auth[] = { 0x2BU, 0x06U, 0x01U, 0x05U, 0x05U, 0x07U, 0x03U, 0x01U };
    static const uint8_t x509p_oid_kp_client_auth[] = { 0x2BU, 0x06U, 0x01U, 0x05U, 0x05U, 0x07U, 0x03U, 0x02U };
    static const uint8_t x509p_oid_kp_code_signing[] = { 0x2BU, 0x06U, 0x01U, 0x05U, 0x05U, 0x07U, 0x03U, 0x03U };
    static const uint8_t x509p_oid_kp_email_protection[] = { 0x2BU, 0x06U, 0x01U, 0x05U, 0x05U, 0x07U, 0x03U, 0x04U };
    static const uint8_t x509p_oid_kp_time_stamping[] = { 0x2BU, 0x06U, 0x01U, 0x05U, 0x05U, 0x07U, 0x03U, 0x08U };
    static const uint8_t x509p_oid_kp_ocsp_signing[] = { 0x2BU, 0x06U, 0x01U, 0x05U, 0x05U, 0x07U, 0x03U, 0x09U };
    /* anyExtendedKeyUsage 2.5.29.37.0 */
    static const uint8_t x509p_oid_any_eku[] = { 0x55U, 0x1DU, 0x25U, 0x00U };

    const uint8_t *ext_ptr = NULL;
    const uint8_t *ext_end = NULL;
    const uint8_t *seq_data = NULL;
    uint32_t seq_len = 0U;

    if(cert == NULL) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if((cert->extensions == NULL) && (cert->extensions_len == 0U)) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if((cert->extensions == NULL) || (cert->extensions_len < 2U)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    cert->san_dns_count = 0U;
    cert->key_usage_bits = 0U;
    cert->ext_key_usage_bits = 0U;
    cert->ext_flags = 0U;
    cert->key_usage_critical = 0U;
    cert->basic_constraints_critical = 0U;
    cert->basic_constraints_ca = -1;
    cert->basic_constraints_path_len = X509_BC_PATH_LEN_ABSENT;
    cert->authority_key_id = NULL;
    cert->authority_key_id_len = 0U;
    cert->subject_key_id = NULL;
    cert->subject_key_id_len = 0U;
    ext_ptr = cert->extensions;
    ext_end = &cert->extensions[cert->extensions_len];

    /* Extensions ::= SEQUENCE SIZE (1..MAX) OF Extension, filling the whole [3] field. */
    if((asn1_get_sequence(&ext_ptr, ext_end, &seq_data, &seq_len) != NOXTLS_RETURN_SUCCESS) ||
       ((uintptr_t)ext_ptr != (uintptr_t)ext_end) || (seq_len == 0U)) {
        return NOXTLS_RETURN_BAD_DATA;
    }

    {
        const uint8_t *list_ptr = seq_data;
        const uint8_t *list_end = &seq_data[seq_len];
        uint8_t step = X509_EXT_STEP_SKIP;
        int seen_san = 0;

        while(step != X509_EXT_STEP_END) {
            const uint8_t *item_start = list_ptr;
            const uint8_t *ext_oid = NULL;
            uint32_t ext_oid_len = 0U;
            int ext_critical = 0;
            const uint8_t *val_data = NULL;
            uint32_t val_len = 0U;

            if(x509_ext_list_next(&list_ptr, list_end, &ext_oid, &ext_oid_len, &ext_critical,
                                  &val_data, &val_len, &step) != NOXTLS_RETURN_SUCCESS) {
                return NOXTLS_RETURN_BAD_DATA;
            }
            if(step != X509_EXT_STEP_ITEM) {
                continue;
            }
            /* RFC 5280 Section 4.2: a certificate MUST NOT include duplicate extensions. */
            if(x509_ext_oid_seen_before(seq_data, item_start, ext_oid, ext_oid_len) != 0) {
                return NOXTLS_RETURN_BAD_DATA;
            }

            if(oid_equal(ext_oid, ext_oid_len, s_x509_oid_subject_alt_name, sizeof(s_x509_oid_subject_alt_name)) != 0) {
                /* SubjectAltName: GeneralNames (RFC 5280 4.2.1.6). Duplicate or malformed SAN
                 * extensions must fail closed rather than silently dropping entries. */
                const uint8_t *san_ptr = val_data;
                const uint8_t *san_end = &val_data[val_len];
                const uint8_t *san_seq = NULL;
                uint32_t san_seq_len = 0U;
                const uint8_t *gn_ptr = NULL;
                const uint8_t *gn_end = NULL;
                if(seen_san != 0) {
                    return NOXTLS_RETURN_BAD_DATA;
                }
                if((asn1_get_sequence(&san_ptr, san_end, &san_seq, &san_seq_len) != NOXTLS_RETURN_SUCCESS) ||
                   ((uintptr_t)san_ptr != (uintptr_t)san_end) ||
                   (san_seq_len == 0U)) {
                    return NOXTLS_RETURN_BAD_DATA;
                }
                seen_san = 1;
                cert->ext_flags = (uint8_t)(cert->ext_flags | X509_EXT_FLAG_SUBJECT_ALT_NAME);
                gn_ptr = san_seq;
                gn_end = &san_seq[san_seq_len];
                while((uintptr_t)gn_ptr < (uintptr_t)gn_end) {
                    uint8_t gn_tag = 0U;
                    const uint8_t *gn_val = NULL;
                    uint32_t gn_len = 0U;
                    if((asn1_get_any_tlv(&gn_ptr, gn_end, &gn_tag, &gn_val, &gn_len) != NOXTLS_RETURN_SUCCESS) ||
                       (x509_san_general_name_tag_ok(gn_tag) == 0)) {
                        return NOXTLS_RETURN_BAD_DATA;
                    }
                    if((gn_tag == 0x82U) && (gn_len > 0U) && (cert->san_dns_count < 0xFFU)) {
                        cert->san_dns_count += 1U;
                    }
                }
            } else if(oid_equal(ext_oid, ext_oid_len, x509p_oid_key_usage, sizeof(x509p_oid_key_usage)) != 0) {
                const uint8_t *ku_ptr = val_data;
                const uint8_t *ku_end = &val_data[val_len];
                const uint8_t *bs = NULL;
                uint32_t bs_len = 0U;
                /* Presence is recorded whatever the value decodes to; an undecodable value or a
                 * duplicate extension rejects the certificate (RFC 5280 4.2). */
                if((cert->ext_flags & X509_EXT_FLAG_KEY_USAGE) != 0U) {
                    return NOXTLS_RETURN_BAD_DATA;
                }
                if((asn1_get_tlv_span(&ku_ptr, ku_end, 0x03U, &bs, &bs_len) != NOXTLS_RETURN_SUCCESS) ||
                   ((uintptr_t)ku_ptr != (uintptr_t)ku_end) || (bs_len < 1U) || (bs[0] > 7U) ||
                   ((bs_len == 1U) && (bs[0] != 0U))) {
                    return NOXTLS_RETURN_BAD_DATA;
                }
                cert->ext_flags = (uint8_t)(cert->ext_flags | X509_EXT_FLAG_KEY_USAGE);
                cert->key_usage_critical = (ext_critical != 0) ? 1U : 0U;
                {
                    uint32_t unused = (uint32_t)bs[0];
                    const uint8_t *bits_data = &bs[1];
                    uint32_t bits_bytes = (uint32_t)(bs_len - 1U);
                    uint32_t num_bits = (uint32_t)(bits_bytes * 8U) - unused;
                    uint16_t bits = 0U;
                    uint32_t i = 0U;
                    {
                        static const uint16_t ku_bit16[9] = {
                            0x0001U, 0x0002U, 0x0004U, 0x0008U, 0x0010U, 0x0020U, 0x0040U, 0x0080U, 0x0100U
                        };
                        static const uint8_t ku_msb8[8] = {
                            0x80U, 0x40U, 0x20U, 0x10U, 0x08U, 0x04U, 0x02U, 0x01U
                        };
                        for(i = 0U; (i < num_bits) && (i < 9U); i += 1U) {
                            uint32_t byte_off = (uint32_t)(i >> 3U);
                            uint32_t bit_off = (uint32_t)(i & 7U);
                            if((byte_off < bits_bytes) &&
                               ((bits_data[byte_off] & ku_msb8[bit_off]) != 0U)) {
                                bits = (uint16_t)(bits | ku_bit16[i]);
                            }
                        }
                    }
                    cert->key_usage_bits = bits;
                }
            } else if(oid_equal(ext_oid, ext_oid_len, x509p_oid_basic_constraints, sizeof(x509p_oid_basic_constraints)) != 0) {
                const uint8_t *bc_ptr = val_data;
                const uint8_t *bc_end = &val_data[val_len];
                const uint8_t *bc_seq = NULL;
                uint32_t bc_seq_len = 0U;
                /* BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER (0..MAX) OPTIONAL }.
                 * A duplicate or undecodable extension rejects the certificate. */
                if(cert->basic_constraints_ca != -1) {
                    return NOXTLS_RETURN_BAD_DATA;
                }
                if((asn1_get_tlv_span(&bc_ptr, bc_end, 0x30U, &bc_seq, &bc_seq_len) != NOXTLS_RETURN_SUCCESS) ||
                   ((uintptr_t)bc_ptr != (uintptr_t)bc_end)) {
                    return NOXTLS_RETURN_BAD_DATA;
                }
                cert->basic_constraints_critical = (ext_critical != 0) ? 1U : 0U;
                {
                    const uint8_t *p = bc_seq;
                    const uint8_t *pe = &bc_seq[bc_seq_len];
                    cert->basic_constraints_ca = 0;
                    if(((uintptr_t)p < (uintptr_t)pe) && (*p == 0x01U)) {
                        int ca_val = 0;
                        /* cA BOOLEAN: a malformed BOOLEAN rejects the certificate (DER: length 1, 0x00/0xFF). */
                        if(asn1_get_boolean(&p, pe, &ca_val) != NOXTLS_RETURN_SUCCESS) {
                            return NOXTLS_RETURN_BAD_DATA;
                        }
                        cert->basic_constraints_ca = (ca_val != 0) ? 1 : 0;
                    }
                    if(((uintptr_t)p < (uintptr_t)pe) && (*p == 0x02U)) {
                        const uint8_t *path_buf = NULL;
                        uint32_t path_buf_len = 0U;
                        uint32_t path_len = 0U;
                        uint32_t j = 0U;
                        /* RFC 5280 Section 4.2.1.9: pathLenConstraint is invalid when cA is FALSE. */
                        if(cert->basic_constraints_ca == 0) {
                            return NOXTLS_RETURN_BAD_DATA;
                        }
                        if((asn1_get_integer_span(&p, pe, &path_buf, &path_buf_len) != NOXTLS_RETURN_SUCCESS) ||
                           (path_buf_len > 4U) || ((path_buf[0] & 0x80U) != 0U)) {
                            /* pathLenConstraint is INTEGER (0..MAX) (RFC 5280 4.2.1.9): a negative
                             * value would otherwise read back as X509_BC_PATH_LEN_ABSENT (-1) or a
                             * huge depth and silently lift the constraint. */
                            return NOXTLS_RETURN_BAD_DATA;
                        }
                        for(j = 0U; j < path_buf_len; j += 1U) {
                            path_len = (path_len << 8U) | (uint32_t)(path_buf[j]);
                        }
                        /* Saturate: any value >= 32767 is far beyond NOXTLS_MAX_CERT_CHAIN_DEPTH. */
                        cert->basic_constraints_path_len = (path_len > 0x7FFFU) ? (int16_t)0x7FFF : (int16_t)path_len;
                    }
                    if((uintptr_t)p != (uintptr_t)pe) {
                        return NOXTLS_RETURN_BAD_DATA;  /* unknown or out-of-order element */
                    }
                }
            } else if(oid_equal(ext_oid, ext_oid_len, x509p_oid_ext_key_usage, sizeof(x509p_oid_ext_key_usage)) != 0) {
                const uint8_t *eku_ptr = val_data;
                const uint8_t *eku_end = &val_data[val_len];
                const uint8_t *eku_seq = NULL;
                uint32_t eku_seq_len = 0U;
                /* Presence is recorded even when no listed purpose is recognized: a present EKU then
                 * grants none of the X509_EKU_* purposes. Malformed or duplicate EKU rejects. */
                if((cert->ext_flags & X509_EXT_FLAG_EXT_KEY_USAGE) != 0U) {
                    return NOXTLS_RETURN_BAD_DATA;
                }
                if((asn1_get_tlv_span(&eku_ptr, eku_end, 0x30U, &eku_seq, &eku_seq_len) != NOXTLS_RETURN_SUCCESS) ||
                   ((uintptr_t)eku_ptr != (uintptr_t)eku_end)) {
                    return NOXTLS_RETURN_BAD_DATA;
                }
                cert->ext_flags = (uint8_t)(cert->ext_flags | X509_EXT_FLAG_EXT_KEY_USAGE);
                {
                    const uint8_t *q = eku_seq;
                    const uint8_t *qe = &eku_seq[eku_seq_len];
                    while((uintptr_t)q < (uintptr_t)qe) {
                        const uint8_t *ko = NULL;
                        uint32_t ko_len = 0U;
                        if(asn1_get_oid_span(&q, qe, &ko, &ko_len) != NOXTLS_RETURN_SUCCESS) {
                            return NOXTLS_RETURN_BAD_DATA;
                        }
                        if(oid_equal(ko, ko_len, x509p_oid_kp_server_auth, sizeof(x509p_oid_kp_server_auth)) != 0) {
                            cert->ext_key_usage_bits |= X509_EKU_SERVER_AUTH;
                        } else if(oid_equal(ko, ko_len, x509p_oid_kp_client_auth, sizeof(x509p_oid_kp_client_auth)) != 0) {
                            cert->ext_key_usage_bits |= X509_EKU_CLIENT_AUTH;
                        } else if(oid_equal(ko, ko_len, x509p_oid_kp_code_signing, sizeof(x509p_oid_kp_code_signing)) != 0) {
                            cert->ext_key_usage_bits |= X509_EKU_CODE_SIGNING;
                        } else if(oid_equal(ko, ko_len, x509p_oid_kp_email_protection, sizeof(x509p_oid_kp_email_protection)) != 0) {
                            cert->ext_key_usage_bits |= X509_EKU_EMAIL_PROTECTION;
                        } else if(oid_equal(ko, ko_len, x509p_oid_kp_time_stamping, sizeof(x509p_oid_kp_time_stamping)) != 0) {
                            cert->ext_key_usage_bits |= X509_EKU_TIME_STAMPING;
                        } else if(oid_equal(ko, ko_len, x509p_oid_kp_ocsp_signing, sizeof(x509p_oid_kp_ocsp_signing)) != 0) {
                            cert->ext_key_usage_bits |= X509_EKU_OCSP_SIGNING;
                        } else if(oid_equal(ko, ko_len, x509p_oid_any_eku, sizeof(x509p_oid_any_eku)) != 0) {
                            cert->ext_key_usage_bits |= X509_EKU_ANY;
                        } else {
                            /* MISRA 15.7: unrecognized purpose (grants nothing) */
                        }
                    }
                }
            } else if(oid_equal(ext_oid, ext_oid_len, x509p_oid_authority_key_id, sizeof(x509p_oid_authority_key_id)) != 0) {
                /* RFC 5280 Section 4.2.1.1: AKI MUST be non-critical and well-formed. */
                const uint8_t *kid = NULL;
                uint8_t kid_len = 0U;
                if(ext_critical != 0) {
                    return NOXTLS_RETURN_BAD_DATA;
                }
                if(x509_parse_aki_value(val_data, val_len, &kid, &kid_len) != NOXTLS_RETURN_SUCCESS) {
                    return NOXTLS_RETURN_BAD_DATA;
                }
                cert->authority_key_id = kid;
                cert->authority_key_id_len = kid_len;
            } else if(oid_equal(ext_oid, ext_oid_len, x509p_oid_subject_key_id, sizeof(x509p_oid_subject_key_id)) != 0) {
                /* RFC 5280 Section 4.2.1.2: SKI MUST be non-critical and hold one non-empty OCTET STRING. */
                const uint8_t *ski_ptr = val_data;
                const uint8_t *ski_end = &val_data[val_len];
                const uint8_t *ski_data = NULL;
                uint32_t ski_len = 0U;
                if((ext_critical != 0) || (val_len == 0U)) {
                    return NOXTLS_RETURN_BAD_DATA;
                }
                if((asn1_get_octet_string(&ski_ptr, ski_end, &ski_data, &ski_len) != NOXTLS_RETURN_SUCCESS) ||
                   ((uintptr_t)ski_ptr != (uintptr_t)ski_end) ||
                   (ski_len == 0U) || (ski_len > X509_KEY_ID_MAX_LEN)) {
                    return NOXTLS_RETURN_BAD_DATA;
                }
                cert->subject_key_id = ski_data;
                cert->subject_key_id_len = (uint8_t)ski_len;
            } else if(oid_equal(ext_oid, ext_oid_len, s_x509_oid_name_constraints, sizeof(s_x509_oid_name_constraints)) != 0) {
                /* nameConstraints (critical or not) is enforced during path validation for every
                 * certificate below this one (x509_nc_check_path()); its syntax is checked here. */
                const uint8_t *nc_perm = NULL;
                const uint8_t *nc_excl = NULL;
                uint32_t nc_perm_len = 0U;
                uint32_t nc_excl_len = 0U;
                if((cert->ext_flags & X509_EXT_FLAG_NAME_CONSTRAINTS) != 0U) {
                    return NOXTLS_RETURN_BAD_DATA;
                }
                if(x509_nc_split(val_data, val_len, &nc_perm, &nc_perm_len, &nc_excl, &nc_excl_len) != NOXTLS_RETURN_SUCCESS) {
                    return NOXTLS_RETURN_BAD_DATA;
                }
                cert->ext_flags = (uint8_t)(cert->ext_flags | X509_EXT_FLAG_NAME_CONSTRAINTS);
            } else if(x509_ext_oid_is_unenforced_policy(ext_oid, ext_oid_len) != 0) {
                /*
                 * These extensions are recognized, but their policy semantics are not
                 * enforced here. Critical instances must fail closed.
                 */
                if(ext_critical != 0) {
                    return NOXTLS_RETURN_BAD_DATA;
                }
            } else {
                /* Unknown or custom OID */
                if(ext_critical != 0) {
                    if(noxtls_x509_unknown_ext_cb != NULL) {
                        if(noxtls_x509_unknown_ext_cb(ext_oid, ext_oid_len, val_data, val_len, 1, noxtls_x509_unknown_ext_user_ctx) != NOXTLS_RETURN_SUCCESS) {
                            return NOXTLS_RETURN_BAD_DATA;
                        }
                    } else {
                        /* MISRA 15.7: final else path */
                        return NOXTLS_RETURN_BAD_DATA;
                    }
                } else {
                    if(noxtls_x509_unknown_ext_cb != NULL) {
                        (void)noxtls_x509_unknown_ext_cb(ext_oid, ext_oid_len, val_data, val_len, 0, noxtls_x509_unknown_ext_user_ctx);
                    }
                }
            }
        }
    }
    return NOXTLS_RETURN_SUCCESS;
}

/* -------------------------------------------------------------------------- */
/* Subject Alternative Name iteration (reads the DER on demand)               */
/* -------------------------------------------------------------------------- */

/**
 * @brief Start iterating the SAN entries of a parsed certificate (empty when there is no SAN).
 *
 * @param[in,out] iter Iter.
 * @param[in] cert X.509 certificate structure.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_san_iter_init(noxtls_x509_san_iter_t *iter, const x509_certificate_t *cert)
{
    const uint8_t *p = NULL;
    const uint8_t *seq = NULL;
    uint32_t seq_len = 0U;

    if((iter == NULL) || (cert == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    iter->ext_next = NULL;
    iter->ext_end = NULL;
    iter->gn_next = NULL;
    iter->gn_end = NULL;
    if(cert->parsed == 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    if((cert->extensions == NULL) || (cert->extensions_len < 2U)) {
        return NOXTLS_RETURN_SUCCESS;
    }
    p = cert->extensions;
    if(asn1_get_sequence(&p, &cert->extensions[cert->extensions_len], &seq, &seq_len) == NOXTLS_RETURN_SUCCESS) {
        iter->ext_next = seq;
        iter->ext_end = &seq[seq_len];
    }
    return NOXTLS_RETURN_SUCCESS;
}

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
                                          const uint8_t **value, uint32_t *value_len, int *has_entry)
{
    uint8_t done = 0U;

    if((iter == NULL) || (type == NULL) || (value == NULL) || (value_len == NULL) || (has_entry == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *has_entry = 0;
    *type = 0U;
    *value = NULL;
    *value_len = 0U;

    while(done == 0U) {
        if((iter->gn_next != NULL) && ((uintptr_t)iter->gn_next < (uintptr_t)iter->gn_end)) {
            uint8_t tag = 0U;
            const uint8_t *val = NULL;
            uint32_t len = 0U;
            if((asn1_get_any_tlv(&iter->gn_next, iter->gn_end, &tag, &val, &len) != NOXTLS_RETURN_SUCCESS) ||
               (x509_san_general_name_tag_ok(tag) == 0)) {
                /* A malformed GeneralName or invalid tag class ends iteration (fail closed). */
                iter->gn_next = NULL;
                iter->ext_next = NULL;
                done = 1U;
            } else {
                *type = (uint8_t)(tag & 0x1FU);
                *value = val;
                *value_len = len;
                *has_entry = 1;
                done = 1U;
            }
        } else if((iter->ext_next == NULL) || ((uintptr_t)iter->ext_next >= (uintptr_t)iter->ext_end)) {
            iter->gn_next = NULL;
            done = 1U;
        } else {
            const uint8_t *ext_oid = NULL;
            uint32_t ext_oid_len = 0U;
            int ext_critical = 0;
            const uint8_t *val_data = NULL;
            uint32_t val_len = 0U;
            uint8_t step = X509_EXT_STEP_END;

            iter->gn_next = NULL;
            if((x509_ext_list_next(&iter->ext_next, iter->ext_end, &ext_oid, &ext_oid_len, &ext_critical,
                                   &val_data, &val_len, &step) != NOXTLS_RETURN_SUCCESS) ||
               (step == X509_EXT_STEP_END)) {
                iter->ext_next = NULL;
            } else if(step == X509_EXT_STEP_ITEM) {
                if(oid_equal(ext_oid, ext_oid_len, s_x509_oid_subject_alt_name, sizeof(s_x509_oid_subject_alt_name)) != 0) {
                    const uint8_t *san_ptr = val_data;
                    const uint8_t *san_seq = NULL;
                    uint32_t san_seq_len = 0U;
                    if(asn1_get_sequence(&san_ptr, &val_data[val_len], &san_seq, &san_seq_len) == NOXTLS_RETURN_SUCCESS) {
                        iter->gn_next = san_seq;
                        iter->gn_end = &san_seq[san_seq_len];
                    }
                } else {
                    /* MISRA 15.7: not a subjectAltName extension */
                }
            } else {
                /* MISRA 15.7: skipped extension */
            }
        }
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Number of SAN entries of @p type (NOXTLS_X509_SAN_ANY counts all).
 *
 * @param[in] cert X.509 certificate structure.
 * @param[in] type Type.
 * @return Computed length or value, or 0 on error.
 */
uint32_t noxtls_x509_certificate_san_count(const x509_certificate_t *cert, uint8_t type)
{
    noxtls_x509_san_iter_t iter;
    uint32_t count = 0U;
    int has_entry = 1;

    if(noxtls_x509_san_iter_init(&iter, cert) != NOXTLS_RETURN_SUCCESS) {
        return 0U;
    }
    while(has_entry != 0) {
        uint8_t t = 0U;
        const uint8_t *v = NULL;
        uint32_t v_len = 0U;
        if(noxtls_x509_san_iter_next(&iter, &t, &v, &v_len, &has_entry) != NOXTLS_RETURN_SUCCESS) {
            has_entry = 0;
        } else if((has_entry != 0) && ((type == NOXTLS_X509_SAN_ANY) || (t == type))) {
            count += 1U;
        } else {
            /* MISRA 15.7: other entry type or end of list */
        }
    }
    return count;
}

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
                                                const uint8_t **value, uint32_t *value_len)
{
    noxtls_x509_san_iter_t iter;
    uint32_t seen = 0U;
    int has_entry = 1;
    noxtls_return_t rc;

    if((value == NULL) || (value_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *value = NULL;
    *value_len = 0U;
    rc = noxtls_x509_san_iter_init(&iter, cert);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    while(has_entry != 0) {
        uint8_t t = 0U;
        const uint8_t *v = NULL;
        uint32_t v_len = 0U;
        rc = noxtls_x509_san_iter_next(&iter, &t, &v, &v_len, &has_entry);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        if((has_entry != 0) && ((type == NOXTLS_X509_SAN_ANY) || (t == type))) {
            if(seen == san_index) {
                *value = v;
                *value_len = v_len;
                return NOXTLS_RETURN_SUCCESS;
            }
            seen += 1U;
        }
    }
    return NOXTLS_RETURN_FAILED;
}

/**
 * @brief Compare a hostname with one DNS name (ASCII, case-insensitive, optional left-most wildcard).
 * @internal
 *
 * @param[in] hostname The hostname to compare (need not be NUL-terminated).
 * @param[in] hostname_len The length of the hostname.
 * @param[in] dns_name The DNS name from the certificate (not NUL-terminated).
 * @param[in] dns_name_len Length of @p dns_name.
 * @return 1 when the names match, 0 otherwise. A DNS name containing a NUL octet never matches.
 */
static int noxtls_x509_dns_name_equal(const uint8_t *hostname, uint32_t hostname_len,
                                      const uint8_t *dns_name, uint32_t dns_name_len)
{
    uint32_t i = 0U;
    if((dns_name == NULL) || (dns_name_len == 0U) || (x509_bytes_have_nul(dns_name, dns_name_len) != 0)) {
        /* SECURITY: "victim.example<NUL>.evil.example" must never match "victim.example". */
        return 0;
    }

    if((s_x509_hostname_wildcard_matching != 0) &&
       (dns_name_len > X509_HOSTNAME_WILDCARD_PREFIX_LEN) &&
       (dns_name[0] == (uint8_t)0x2AU) &&
       (dns_name[1] == (uint8_t)0x2EU)) {
        uint32_t first_dot_index = 0U;
        uint32_t suffix_len = 0U;
        int has_first_dot = 0;
        uint32_t j = X509_HOSTNAME_WILDCARD_PREFIX_LEN;
        while(j < dns_name_len) {
            if(dns_name[j] == (uint8_t)'*') {
                return 0;  /* a second wildcard is never accepted */
            }
            j += 1U;
        }

        /* SECURITY (NX-18 / NX-A26): the wildcard must not span a whole registry-level domain.
         * Require at least two non-empty labels after "*." (e.g. "*.example.com"), rejecting
         * "*.com", "*.com." (trailing dot) and "*..com" (empty label). */
        {
            uint32_t label_count = 0U;
            uint32_t label_len = 0U;
            uint32_t k = 0U;
            for(k = X509_HOSTNAME_WILDCARD_PREFIX_LEN; k < dns_name_len; k += 1U) {
                if(dns_name[k] == (uint8_t)'.') {
                    if(label_len == 0U) {
                        return 0;  /* empty label (e.g. "*..com" or trailing dot before another) */
                    }
                    label_count += 1U;
                    label_len = 0U;
                } else {
                    label_len += 1U;
                }
            }
            if(label_len == 0U) {
                return 0;  /* trailing dot (e.g. "*.com.") or nothing after "*." */
            }
            label_count += 1U;
            if(label_count < 2U) {
                return 0;
            }
        }

        {
            uint8_t dot_scan_done = 0U;
            while((first_dot_index < hostname_len) && (dot_scan_done == 0U)) {
                if(hostname[first_dot_index] == (uint8_t)'.') {
                    has_first_dot = 1;
                    dot_scan_done = 1U;
                } else if(hostname[first_dot_index] == 0U) {
                    dot_scan_done = 1U;
                } else {
                    first_dot_index += 1U;
                }
            }
        }

        if((has_first_dot == 0) || (first_dot_index == 0U)) {
            return 0;
        }

        suffix_len = hostname_len - first_dot_index;
        if(suffix_len != (dns_name_len - 1U)) {
            return 0;
        }

        i = 0U;
        while(i < suffix_len) {
            unsigned char a = (uint8_t)hostname[first_dot_index + i];
            unsigned char b = (uint8_t)dns_name[1U + i];
            if((a >= (uint8_t)'A') && (a <= (uint8_t)'Z')) {
                a = (uint8_t)(a + 32U);
            }
            if((b >= (uint8_t)'A') && (b <= (uint8_t)'Z')) {
                b = (uint8_t)(b + 32U);
            }
            if(a != b) {
                return 0;
            }
            i += 1U;
        }
        return 1;
    }

    if(dns_name_len != hostname_len) {
        return 0;
    }
    for(i = 0U; i < hostname_len; i += 1U) {
        unsigned char a = (uint8_t)hostname[i];
        unsigned char b = (uint8_t)dns_name[i];
        if(a == 0U) {
            return 0;
        }
        if((a >= (uint8_t)'A') && (a <= (uint8_t)'Z')) {
            a = (uint8_t)(a + 32U);
        }
        if((b >= (uint8_t)'A') && (b <= (uint8_t)'Z')) {
            b = (uint8_t)(b + 32U);
        }
        if(a != b) {
            return 0;
        }
    }
    return 1;
}


/**
 * @brief Return 1 when an AttributeValue tag is a string type usable as a DNS name.
 * @internal
 *
 * PrintableString, UTF8String, IA5String and TeletexString carry one octet per ASCII
 * character; BMPString/UniversalString (multi-octet) are never compared as host names.
 *
 * @param[in] tag Tag.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509_cn_value_tag_ok(uint8_t tag)
{
    return ((tag == 0x13U) || (tag == 0x0CU) || (tag == 0x16U) || (tag == 0x14U)) ? 1 : 0;
}

/** Longest commonName value compared as a host name (longer values are ignored). */
#define X509_CN_HOSTNAME_MAX 255U

/**
 * @brief Match @p hostname against the subject commonName attributes (OID 2.5.4.3).
 * @internal
 *
 * Walks the DER RDNSequence (every AttributeTypeAndValue of every RDN, including multi-valued
 * RDNs) instead of searching formatted text, where an attribute such as O="CN=victim.example"
 * would otherwise be taken for a CN. CN values that are not a single-octet string type, contain
 * a NUL, or are longer than X509_CN_HOSTNAME_MAX are ignored; leading/trailing spaces of a value
 * are not compared. Values are compared in place (no copy, no heap).
 *
 * @param[in] cert Parsed certificate.
 * @param[in] hostname Expected hostname.
 * @param[in] host_len Length of @p hostname.
 * @return 1 when a commonName attribute matches, 0 otherwise.
 */
static int x509_subject_cn_matches(const x509_certificate_t *cert, const uint8_t *hostname, uint32_t host_len)
{
    static const uint8_t x509_oid_common_name[] = { 0x55U, 0x04U, 0x03U };
    const uint8_t *dn_ptr = cert->subject;
    const uint8_t *dn_end = NULL;
    int matched = 0;

    if((cert->subject == NULL) || (cert->subject_len == 0U)) {
        return 0;
    }
    dn_end = &cert->subject[cert->subject_len];

    while(((uintptr_t)dn_ptr < (uintptr_t)dn_end) && (matched == 0)) {
        const uint8_t *set_ptr = NULL;
        const uint8_t *set_end = NULL;
        uint32_t set_len = 0U;

        /* RelativeDistinguishedName ::= SET OF AttributeTypeAndValue */
        noxtls_return_t set_rc = asn1_get_tag(&dn_ptr, dn_end, 0x31U);
        if(set_rc == NOXTLS_RETURN_SUCCESS) {
            set_rc = asn1_get_bounded_length(&dn_ptr, dn_end, &set_len);
        }
        if(set_rc != NOXTLS_RETURN_SUCCESS) {
            break;
        }
        set_ptr = dn_ptr;
        set_end = &dn_ptr[set_len];
        dn_ptr = set_end;

        while(((uintptr_t)set_ptr < (uintptr_t)set_end) && (matched == 0)) {
            const uint8_t *atv = NULL;
            const uint8_t *atv_end = NULL;
            uint32_t atv_len = 0U;
            const uint8_t *attr_oid = NULL;
            uint32_t attr_oid_len = 0U;
            uint8_t value_tag = 0U;
            uint32_t value_len = 0U;

            if(asn1_get_sequence(&set_ptr, set_end, &atv, &atv_len) != NOXTLS_RETURN_SUCCESS) {
                break;
            }
            atv_end = &atv[atv_len];
            if(asn1_get_oid_span(&atv, atv_end, &attr_oid, &attr_oid_len) != NOXTLS_RETURN_SUCCESS) {
                continue;
            }
            if((oid_equal(attr_oid, attr_oid_len, x509_oid_common_name, (uint32_t)sizeof(x509_oid_common_name)) == 0) ||
               (x509_bytes_remaining(atv, atv_end) < 2U)) {
                continue;
            }
            value_tag = atv[0];
            atv = &atv[1];
            if(x509_cn_value_tag_ok(value_tag) == 0) {
                continue;
            }
            if((asn1_get_bounded_length(&atv, atv_end, &value_len) != NOXTLS_RETURN_SUCCESS) ||
               (value_len == 0U) || (value_len > X509_CN_HOSTNAME_MAX) || (x509_bytes_have_nul(atv, value_len) != 0)) {
                continue;
            }
            /* Surrounding spaces are not part of a host name (legacy CN values sometimes carry them).
             * Only values accepted by x509_nc_cn_is_hostname() may match as a fallback hostname so
             * Name Constraints dNSName checks cover every CN that hostname matching can accept. */
            x509_trim_cn_spaces(&atv, &value_len);
            if((value_len == 0U) || (x509_nc_cn_is_hostname(atv, value_len) == 0)) {
                continue;
            }
            if(noxtls_x509_dns_name_equal(hostname, host_len, atv, value_len) != 0) {
                matched = 1;
            }
        }
    }
    return matched;
}

/**
 * @brief Parse a dotted-quad IPv4 literal (exactly four decimal octets 0..255, no leading zeros).
 * @internal
 *
 * @param[in] s Text (not NUL-terminated).
 * @param[in] len Length of @p s.
 * @param[out] out Four address octets.
 * @return 1 when @p s is an IPv4 literal, 0 otherwise.
 */
static int x509_parse_ipv4_literal(const uint8_t *s, uint32_t len, uint8_t out[4])
{
    uint32_t i = 0U;
    uint32_t part = 0U;
    uint32_t value = 0U;
    uint32_t digits = 0U;
    int ok = 1;

    if((len < 7U) || (len > 15U)) {
        return 0;
    }
    for(i = 0U; (i <= len) && (ok != 0); i += 1U) {
        if((i == len) || (s[i] == (uint8_t)'.')) {
            if((digits == 0U) || (part >= 4U)) {
                ok = 0;
            } else {
                out[part] = (uint8_t)value;
                part += 1U;
                value = 0U;
                digits = 0U;
            }
        } else if((s[i] >= (uint8_t)'0') && (s[i] <= (uint8_t)'9')) {
            if((digits == 1U) && (value == 0U)) {
                ok = 0;  /* leading zero (ambiguous octal form) */
            } else {
                value = (value * 10U) + ((uint32_t)s[i] - (uint32_t)'0');
                digits += 1U;
                if((digits > 3U) || (value > 255U)) {
                    ok = 0;
                }
            }
        } else {
            ok = 0;
        }
    }
    return ((ok != 0) && (part == 4U)) ? 1 : 0;
}

/**
 * @brief Return the value of a hexadecimal digit, or 16 when @p c is not one.
 * @internal
 *
 * @param[in] c C.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t x509_hex_digit(uint8_t c)
{
    uint32_t v = 16U;
    if((c >= (uint8_t)'0') && (c <= (uint8_t)'9')) {
        v = (uint32_t)c - (uint32_t)'0';
    } else if((c >= (uint8_t)'a') && (c <= (uint8_t)'f')) {
        v = ((uint32_t)c - (uint32_t)'a') + 10U;
    } else if((c >= (uint8_t)'A') && (c <= (uint8_t)'F')) {
        v = ((uint32_t)c - (uint32_t)'A') + 10U;
    } else {
        /* MISRA 15.7: not a hex digit */
    }
    return v;
}

/**
 * @brief Parse an IPv6 literal (RFC 4291 2.2: hex groups, one "::", optional dotted-quad tail).
 * @internal
 *
 * Zone identifiers ("%eth0") are not accepted.
 *
 * @param[in] s Text (not NUL-terminated).
 * @param[in] len Length of @p s.
 * @param[out] out Sixteen address octets.
 * @return 1 when @p s is an IPv6 literal, 0 otherwise.
 */
static int x509_parse_ipv6_literal(const uint8_t *s, uint32_t len, uint8_t out[16])
{
    uint8_t words[16];
    uint32_t nbytes = 0U;
    int gap_at = -1;
    uint32_t i = 0U;

    if((len < 2U) || (len > 45U)) {
        return 0;
    }
    if((s[0] == (uint8_t)':') && (s[1] == (uint8_t)':')) {
        gap_at = 0;
        i = 2U;
    } else if(s[0] == (uint8_t)':') {
        return 0;
    } else {
        /* MISRA 15.7: starts with a group */
    }
    while(i < len) {
        uint32_t start = i;
        uint32_t value = 0U;
        uint32_t ndig = 0U;
        while((i < len) && (ndig <= 4U) && (x509_hex_digit(s[i]) < 16U)) {
            value = (value << 4U) | x509_hex_digit(s[i]);
            ndig += 1U;
            i += 1U;
        }
        if((i < len) && (s[i] == (uint8_t)'.')) {
            /* Embedded IPv4 in the last 32 bits. */
            uint8_t v4[4];
            if(nbytes > 12U) {
                return 0;
            }
            if(x509_parse_ipv4_literal(&s[start], len - start, v4) == 0) {
                return 0;
            }
            words[nbytes] = v4[0];
            words[nbytes + 1U] = v4[1];
            words[nbytes + 2U] = v4[2];
            words[nbytes + 3U] = v4[3];
            nbytes += 4U;
            i = len;
        } else {
            if((ndig == 0U) || (ndig > 4U) || ((nbytes + 2U) > 16U)) {
                return 0;  /* no room for another 16-bit group */
            }
            words[nbytes] = (uint8_t)(value >> 8U);
            words[nbytes + 1U] = (uint8_t)value;
            nbytes += 2U;
            if(i < len) {
                if(s[i] != (uint8_t)':') {
                    return 0;
                }
                i += 1U;
                if((i < len) && (s[i] == (uint8_t)':')) {
                    if(gap_at >= 0) {
                        return 0;  /* a second "::" */
                    }
                    gap_at = (int)nbytes;
                    i += 1U;
                } else if(i == len) {
                    return 0;  /* trailing single ':' */
                } else {
                    /* MISRA 15.7: next group follows */
                }
            }
        }
    }
    if(gap_at >= 0) {
        uint32_t tail = nbytes - (uint32_t)gap_at;
        uint32_t k = 0U;
        if(nbytes >= 16U) {
            return 0;  /* "::" must stand for at least one group */
        }
        for(k = 0U; k < 16U; k += 1U) {
            out[k] = 0U;
        }
        for(k = 0U; k < (uint32_t)gap_at; k += 1U) {
            out[k] = words[k];
        }
        for(k = 0U; k < tail; k += 1U) {
            out[(16U - tail) + k] = words[(uint32_t)gap_at + k];
        }
    } else {
        uint32_t k = 0U;
        if(nbytes != 16U) {
            return 0;
        }
        for(k = 0U; k < 16U; k += 1U) {
            out[k] = words[k];
        }
    }
    return 1;
}

/**
 * @brief Detect an IP address reference identity and convert it to network byte order.
 * @internal
 *
 * @param[in] host Host text (not NUL-terminated); an IPv6 literal may be enclosed in brackets.
 * @param[in] host_len Length of @p host.
 * @param[out] addr Address octets (4 for IPv4, 16 for IPv6).
 * @param[out] addr_len 4 or 16.
 * @return 1 when @p host is an IP literal, 0 when it is to be treated as a DNS name.
 */
static int x509_host_ip_literal(const uint8_t *host, uint32_t host_len, uint8_t addr[16], uint32_t *addr_len)
{
    const uint8_t *h = host;
    uint32_t n = host_len;
    int is_ip = 0;

    if((n >= 2U) && (h[0] == (uint8_t)'[') && (h[n - 1U] == (uint8_t)']')) {
        h = &h[1];
        n -= 2U;
    }
    if(x509_parse_ipv4_literal(h, n, addr) != 0) {
        *addr_len = 4U;
        is_ip = 1;
    } else if(x509_parse_ipv6_literal(h, n, addr) != 0) {
        *addr_len = 16U;
        is_ip = 1;
    } else {
        /* MISRA 15.7: a DNS name */
    }
    return is_ip;
}

/**
 * @brief Check whether the certificate is valid for the given hostname (RFC 6125 style). A certificate with a subjectAltName extension is matched against its dNSName entries only, read from the DER, whatever else the extension holds. Without one the subject commonName attribute(s) are compared (RFC 6125 6.4.4), unless noxtls_x509_set_hostname_cn_fallback() disabled that. Comparison is case-insensitive for DNS. No heap is used.
 *
 * @param[in] cert Parsed certificate.
 * @param[in] hostname Expected hostname (need not be null-terminated).
 * @param[in] hostname_len Length of hostname.
 * @return NOXTLS_RETURN_SUCCESS if hostname matches a SAN dNSName or subject CN; NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH otherwise; NOXTLS_RETURN_NULL if cert or hostname is NULL.
 */
noxtls_return_t noxtls_x509_certificate_matches_hostname(const x509_certificate_t *cert, const uint8_t *hostname, uint32_t hostname_len)
{
    uint32_t host_len = hostname_len;

    if((cert == NULL) || (hostname == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    if(host_len == 0U) {
        while((host_len < 256U) && (hostname[host_len] != 0U)) {
            host_len += 1U;
        }
    }

    if(host_len == 0U) {
        cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH, cert, hostname, 0, 0);
        return NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH;
    }

    {
        /* RFC 6125 6.2.1 / RFC 5280 4.2.1.6: an IP address reference identity matches only an
         * iPAddress SAN, in binary form; never a dNSName, a wildcard or the subject CN. */
        uint8_t ip_addr[16];
        uint32_t ip_len = 0U;
        if(x509_host_ip_literal(hostname, host_len, ip_addr, &ip_len) != 0) {
            noxtls_x509_san_iter_t iter;
            int has_entry = 1;
            if(noxtls_x509_san_iter_init(&iter, cert) != NOXTLS_RETURN_SUCCESS) {
                has_entry = 0;
            }
            while(has_entry != 0) {
                uint8_t type = 0U;
                const uint8_t *name = NULL;
                uint32_t name_len = 0U;
                if(noxtls_x509_san_iter_next(&iter, &type, &name, &name_len, &has_entry) != NOXTLS_RETURN_SUCCESS) {
                    has_entry = 0;
                } else if((has_entry != 0) && (type == NOXTLS_X509_SAN_IP) && (name_len == ip_len)) {
                    if(noxtls_ct_memcmp(name, ip_addr, (size_t)ip_len) == 0) {
                        return NOXTLS_RETURN_SUCCESS;
                    }
                } else {
                    /* MISRA 15.7: keep scanning */
                }
            }
            cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH, cert, hostname, host_len, 0);
            return NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH;
        }
    }

    /* RFC 6125 6.4.4: any subjectAltName rules the commonName out. */
    if((cert->ext_flags & X509_EXT_FLAG_SUBJECT_ALT_NAME) != 0U) {
        noxtls_x509_san_iter_t iter;
        int has_entry = 1;
        if(noxtls_x509_san_iter_init(&iter, cert) != NOXTLS_RETURN_SUCCESS) {
            has_entry = 0;
        }
        while(has_entry != 0) {
            uint8_t type = 0U;
            const uint8_t *name = NULL;
            uint32_t name_len = 0U;
            if(noxtls_x509_san_iter_next(&iter, &type, &name, &name_len, &has_entry) != NOXTLS_RETURN_SUCCESS) {
                has_entry = 0;
            } else if((has_entry != 0) && (type == NOXTLS_X509_SAN_DNS) &&
                      (noxtls_x509_dns_name_equal(hostname, host_len, name, name_len) != 0)) {
                return NOXTLS_RETURN_SUCCESS;
            } else {
                /* MISRA 15.7: keep scanning */
            }
        }
        cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH, cert, hostname, host_len, 0);
        return NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH;
    }

    /* Fallback: subject CN */
    if(s_x509_hostname_cn_fallback != 0) {
        if(x509_subject_cn_matches(cert, hostname, host_len) != 0) {
            return NOXTLS_RETURN_SUCCESS;
        }
    }

    cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH, cert, hostname, hostname_len, 0);
    return NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH;
}

/**
 * @brief Initialize X.509 certificate structure
 *
 * This function initializes the X.509 certificate structure.
 *
 * @param[in] cert The certificate to initialize.
 * @return The return code of the function.
 */
noxtls_return_t noxtls_x509_certificate_init(x509_certificate_t *cert)
{
    if(cert == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    noxtls_secure_zero((cert), sizeof(x509_certificate_t));
    cert->parsed = 0U;

    return NOXTLS_RETURN_SUCCESS;
}

#if NOXTLS_FEATURE_TLS13_RAW_PUBLIC_KEY || NOXTLS_FEATURE_TLS12
static noxtls_return_t x509_parse_spki(x509_certificate_t *cert, const uint8_t *spki, uint32_t spki_len);

/**
 * @brief Fill the public key view of an initialized certificate object from a bare SubjectPublicKeyInfo DER (RFC 7250 raw public keys). The fields borrow @p spki, which must outlive the object; there is no name, validity or extension.
 *
 * @param[in,out] cert X.509 certificate structure.
 * @param[in] spki SubjectPublicKeyInfo.
 * @param[in] spki_len SubjectPublicKeyInfo length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_parse_spki(x509_certificate_t *cert, const uint8_t *spki,
                                                   uint32_t spki_len)
{
    const uint8_t *p = spki;
    const uint8_t *seq = NULL;
    uint32_t seq_len = 0U;
    noxtls_return_t rc;

    if((cert == NULL) || (spki == NULL) || (spki_len == 0U)) {
        return NOXTLS_RETURN_NULL;
    }
    (void)noxtls_x509_certificate_init(cert);
    if((asn1_get_sequence(&p, &spki[spki_len], &seq, &seq_len) != NOXTLS_RETURN_SUCCESS) ||
       (p != &spki[spki_len])) {
        return NOXTLS_RETURN_CERT_PARSE_FAILED;
    }
    rc = x509_parse_spki(cert, seq, seq_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        cert->parsed = 1U;
    }
    return rc;
}
#endif

/**
 * @brief Free X.509 certificate structure
 *
 * Releases the owned DER copy (if any); a borrowed DER is left untouched. Every span into the
 * DER is cleared.
 *
 * @param[in] cert The certificate to free.
 * @return The return code of the function.
 */
noxtls_return_t noxtls_x509_certificate_free(x509_certificate_t *cert)
{
    if(cert == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    if(cert->raw_data_owned != NULL) {
        (void)noxtls_free(cert->raw_data_owned);
        cert->raw_data_owned = NULL;
    }

    noxtls_secure_zero((cert), sizeof(x509_certificate_t));

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Parse one notBefore / notAfter Time (UTCTime 0x17 or GeneralizedTime 0x18).
 * @internal
 *
 * The time is converted once to seconds since the Unix epoch. A malformed time does not fail the
 * parse (as before); it is flagged and reported as NOXTLS_RETURN_BAD_DATA by validity checks. For
 * GeneralizedTime only YYYYMMDDHHMMSS (the first 14 characters) is significant. A missing value,
 * a tag other than UTCTime/GeneralizedTime, or an empty or truncated value fails the parse.
 *
 * @param[in,out] cert Certificate being parsed.
 * @param[in,out] vp Cursor inside the Validity SEQUENCE contents.
 * @param[in] ve End of the Validity SEQUENCE contents.
 * @param[in] is_not_before Nonzero for notBefore, zero for notAfter.
 * @return NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_CERT_PARSE_FAILED for a missing or non-Time element.
 */
static noxtls_return_t x509_parse_validity_time(x509_certificate_t *cert, const uint8_t **vp, const uint8_t *ve, int is_not_before)
{
    const uint8_t *p = *vp;
    uint8_t tag = 0U;
    uint32_t time_len = 0U;

    /* Time ::= CHOICE { utcTime UTCTime, generalTime GeneralizedTime } (RFC 5280 4.1.2.5):
     * any other tag, or a missing value, is a malformed certificate. */
    if(((uintptr_t)p >= (uintptr_t)ve) || ((*p != 0x17U) && (*p != 0x18U))) {
        return NOXTLS_RETURN_CERT_PARSE_FAILED;
    }
    tag = *p;
    p = &p[1];  /* Skip tag */
    if((asn1_get_bounded_length(&p, ve, &time_len) != NOXTLS_RETURN_SUCCESS) || (time_len == 0U)) {
        return NOXTLS_RETURN_CERT_PARSE_FAILED;
    }
    {
        int64_t seconds = 0;
        uint8_t present = (is_not_before != 0) ? X509_VALIDITY_NOT_BEFORE_PRESENT : X509_VALIDITY_NOT_AFTER_PRESENT;
        uint8_t bad = (is_not_before != 0) ? X509_VALIDITY_NOT_BEFORE_BAD : X509_VALIDITY_NOT_AFTER_BAD;
        int tag_len_ok = 0;

        /* Tag must match the decoded time length class (UTCTime: 13 or 17; GeneralizedTime: >= 15). */
        if(tag == 0x17U) {
            tag_len_ok = ((time_len == 13U) || (time_len == 17U)) ? 1 : 0;
        } else if(tag == 0x18U) {
            tag_len_ok = (time_len >= 15U) ? 1 : 0;
        } else {
            /* MISRA 15.7: unreachable, caller verified tag */
        }
        cert->validity_flags = (uint8_t)(cert->validity_flags | present);
        noxtls_return_t time_rc = NOXTLS_RETURN_BAD_DATA;
        if(tag_len_ok != 0) {
            time_rc = x509_asn1_time_to_epoch(p, time_len, &seconds);
        }
        if(time_rc == NOXTLS_RETURN_SUCCESS) {
            if(is_not_before != 0) {
                cert->not_before_time = seconds;
            } else {
                cert->not_after_time = seconds;
            }
        } else {
            cert->validity_flags = (uint8_t)(cert->validity_flags | bad);
        }
    }
    *vp = &p[time_len];
    return NOXTLS_RETURN_SUCCESS;
}

#if NOXTLS_FEATURE_RSA && NOXTLS_FEATURE_X509_RSASSA_PSS
/** RSASSA-PSS-params (RFC 4055 section 3.1). */
typedef struct
{
    noxtls_hash_algos_t hash;
    noxtls_hash_algos_t mgf_hash;
    uint32_t salt_len;
} x509_pss_params_t;

/** Upper bound accepted for saltLength (longer than any digest; an 8192-bit modulus fits less). */
#define X509_PSS_MAX_SALT_LEN 1024U

/**
 * @brief Read a hash AlgorithmIdentifier (parameters absent or NULL) from the contents of an AlgorithmIdentifier SEQUENCE. SHA-1 and SHA-224/256/384/512 are recognised.
 * @internal
 *
 * @param[in] alg Algorithm.
 * @param[in] alg_len Algorithm length.
 * @param[in,out] hash Hash algorithm identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509_pss_hash_from_alg(const uint8_t *alg, uint32_t alg_len, noxtls_hash_algos_t *hash)
{
    static const uint8_t oid_sha1[] = { 0x2BU, 0x0EU, 0x03U, 0x02U, 0x1AU };
    static const uint8_t oid_sha2_prefix[] = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x02U };
    const uint8_t *p = alg;
    const uint8_t *end = &alg[alg_len];
    const uint8_t *oid = NULL;
    const uint8_t *nul = NULL;
    uint32_t oid_len = 0U;
    uint32_t nul_len = 0U;

    if(asn1_get_oid_span(&p, end, &oid, &oid_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if((uintptr_t)p < (uintptr_t)end) {
        const noxtls_return_t nul_rc = asn1_get_tlv_span(&p, end, 0x05U, &nul, &nul_len);
        if((nul_rc != NOXTLS_RETURN_SUCCESS) || (nul_len != 0U) || ((uintptr_t)p != (uintptr_t)end)) {
            return NOXTLS_RETURN_BAD_DATA;
        }
    }
    if(oid_equal(oid, oid_len, oid_sha1, (uint32_t)sizeof(oid_sha1)) != 0) {
        *hash = NOXTLS_HASH_SHA1;
        return NOXTLS_RETURN_SUCCESS;
    }
    int reject = (oid_len != ((uint32_t)sizeof(oid_sha2_prefix) + 1U)) ? 1 : 0;
    if(reject == 0) {
        reject = (noxtls_ct_memcmp(oid, oid_sha2_prefix, sizeof(oid_sha2_prefix)) != 0) ? 1 : 0;
    }
    if(reject != 0) {
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    switch(oid[sizeof(oid_sha2_prefix)]) {
        case 0x01U: *hash = NOXTLS_HASH_SHA_256; break;
        case 0x02U: *hash = NOXTLS_HASH_SHA_384; break;
        case 0x03U: *hash = NOXTLS_HASH_SHA_512; break;
        case 0x04U: *hash = NOXTLS_HASH_SHA_224; break;
        default: return NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Read one EXPLICIT field wrapper [tag] when it is next; *content is NULL when absent.
 * @internal
 *
 * @param[in,out] p P.
 * @param[in] end Pointer one past the end of the input buffer.
 * @param[in] tag Tag.
 * @param[out] content Content.
 * @param[in,out] content_len Content length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509_pss_field(const uint8_t **p, const uint8_t *end, uint8_t tag,
                                      const uint8_t **content, uint32_t *content_len)
{
    *content = NULL;
    *content_len = 0U;
    if(((uintptr_t)(*p) >= (uintptr_t)end) || (**p != tag)) {
        return NOXTLS_RETURN_SUCCESS;
    }
    return asn1_get_tlv_span(p, end, tag, content, content_len);
}

/**
 * @brief Read an INTEGER that must fill @p data and be in 0..X509_PSS_MAX_SALT_LEN.
 * @internal
 *
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @param[in,out] value Value.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509_pss_small_int(const uint8_t *data, uint32_t len, uint32_t *value)
{
    const uint8_t *p = data;
    const uint8_t *v = NULL;
    uint32_t v_len = 0U;
    uint32_t out = 0U;
    uint32_t i = 0U;

    if((asn1_get_integer_span(&p, &data[len], &v, &v_len) != NOXTLS_RETURN_SUCCESS) ||
       ((uintptr_t)p != (uintptr_t)(&data[len])) || (v_len > 2U) || ((v[0] & 0x80U) != 0U)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    for(i = 0U; i < v_len; i += 1U) {
        out = (out << 8U) | (uint32_t)v[i];
    }
    if(out > X509_PSS_MAX_SALT_LEN) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    *value = out;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Read a constructed wrapper that holds exactly one SEQUENCE and return its contents.
 * @internal
 *
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @param[out] seq Sequence number.
 * @param[in,out] seq_len Sequence number length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509_pss_only_sequence(const uint8_t *data, uint32_t len,
                                              const uint8_t **seq, uint32_t *seq_len)
{
    const uint8_t *p = data;

    if((asn1_get_tlv_span(&p, &data[len], 0x30U, seq, seq_len) != NOXTLS_RETURN_SUCCESS) ||
       ((uintptr_t)p != (uintptr_t)(&data[len]))) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Parse the RSASSA-PSS-params TLV at @p der, which must end at or before @p end.
 * @internal
 *
 * Absent fields take their DEFAULT (SHA-1, MGF1 with SHA-1, 20, trailerField 1). Fields out of
 * order, unknown mask generation functions, other trailer fields and trailing bytes fail.
 *
 * @param[in] der Input data buffer.
 * @param[in] end Pointer one past the end of the input buffer.
 * @param[in,out] params Params.
 * @param[out] consumed_end One past the SEQUENCE (may be NULL).
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509_pss_params_parse(const uint8_t *der, const uint8_t *end, x509_pss_params_t *params,
                                             const uint8_t **consumed_end)
{
    static const uint8_t oid_mgf1[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x08U };
    const uint8_t *p = der;
    const uint8_t *seq = NULL;
    const uint8_t *field = NULL;
    const uint8_t *alg = NULL;
    const uint8_t *seq_end = NULL;
    uint32_t seq_len = 0U;
    uint32_t field_len = 0U;
    uint32_t alg_len = 0U;
    uint32_t trailer = 1U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    params->hash = NOXTLS_HASH_SHA1;
    params->mgf_hash = NOXTLS_HASH_SHA1;
    params->salt_len = 20U;

    if(asn1_get_tlv_span(&p, end, 0x30U, &seq, &seq_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(consumed_end != NULL) {
        *consumed_end = p;
    }
    p = seq;
    seq_end = &seq[seq_len];

    /* [0] hashAlgorithm */
    rc = x509_pss_field(&p, seq_end, 0xA0U, &field, &field_len);
    if((rc == NOXTLS_RETURN_SUCCESS) && (field != NULL)) {
        rc = x509_pss_only_sequence(field, field_len, &alg, &alg_len);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = x509_pss_hash_from_alg(alg, alg_len, &params->hash);
        }
    }
    /* [1] maskGenAlgorithm ::= { id-mgf1, HashAlgorithm } */
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = x509_pss_field(&p, seq_end, 0xA1U, &field, &field_len);
    }
    if((rc == NOXTLS_RETURN_SUCCESS) && (field != NULL)) {
        const uint8_t *q = NULL;
        const uint8_t *oid = NULL;
        const uint8_t *inner = NULL;
        uint32_t oid_len = 0U;
        uint32_t inner_len = 0U;
        rc = x509_pss_only_sequence(field, field_len, &alg, &alg_len);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            q = alg;
            rc = asn1_get_oid_span(&q, &alg[alg_len], &oid, &oid_len);
        }
        int matched = (rc == NOXTLS_RETURN_SUCCESS) ? 1 : 0;
        if(matched != 0) {
            matched = (oid_equal(oid, oid_len, oid_mgf1, (uint32_t)sizeof(oid_mgf1)) == 0) ? 1 : 0;
        }
        if(matched != 0) {
            rc = NOXTLS_RETURN_INVALID_ALGORITHM;
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = x509_pss_only_sequence(q, (uint32_t)x509_bytes_remaining(q, &alg[alg_len]), &inner, &inner_len);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = x509_pss_hash_from_alg(inner, inner_len, &params->mgf_hash);
        }
    }
    /* [2] saltLength */
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = x509_pss_field(&p, seq_end, 0xA2U, &field, &field_len);
    }
    if((rc == NOXTLS_RETURN_SUCCESS) && (field != NULL)) {
        rc = x509_pss_small_int(field, field_len, &params->salt_len);
    }
    /* [3] trailerField: only trailerFieldBC(1) is defined. */
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = x509_pss_field(&p, seq_end, 0xA3U, &field, &field_len);
    }
    if((rc == NOXTLS_RETURN_SUCCESS) && (field != NULL)) {
        rc = x509_pss_small_int(field, field_len, &trailer);
        if((rc == NOXTLS_RETURN_SUCCESS) && (trailer != 1U)) {
            rc = NOXTLS_RETURN_BAD_DATA;
        }
    }
    if((rc == NOXTLS_RETURN_SUCCESS) && ((uintptr_t)p != (uintptr_t)seq_end)) {
        rc = NOXTLS_RETURN_BAD_DATA;
    }
    return rc;
}

/**
 * @brief Parse the parameters of the outer signatureAlgorithm of a Certificate or CertificateList (RFC 4055 section 3.1: they MUST be present for id-RSASSA-PSS).
 * @internal
 *
 * @param[in] der Input data buffer.
 * @param[in] der_len Length in bytes.
 * @param[in,out] params Params.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509_pss_signature_params(const uint8_t *der, uint32_t der_len, x509_pss_params_t *params)
{
    const uint8_t *p = der;
    const uint8_t *body = NULL;
    const uint8_t *val = NULL;
    const uint8_t *alg = NULL;
    const uint8_t *alg_end = NULL;
    const uint8_t *params_end = NULL;
    uint32_t body_len = 0U;
    uint32_t val_len = 0U;
    uint32_t alg_len = 0U;
    uint8_t tag = 0U;
    noxtls_return_t step_rc = NOXTLS_RETURN_BAD_DATA;

    if(der == NULL) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    step_rc = asn1_get_tlv_span(&p, &der[der_len], 0x30U, &body, &body_len);
    if(step_rc != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    p = body;
    /* tbs, then signatureAlgorithm ::= { OID, RSASSA-PSS-params } */
    step_rc = asn1_get_any_tlv(&p, &body[body_len], &tag, &val, &val_len);
    if(step_rc == NOXTLS_RETURN_SUCCESS) {
        step_rc = asn1_get_tlv_span(&p, &body[body_len], 0x30U, &alg, &alg_len);
    }
    if(step_rc != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    alg_end = &alg[alg_len];
    p = alg;
    if(asn1_get_oid_span(&p, alg_end, &val, &val_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    {
        noxtls_return_t rc = x509_pss_params_parse(p, alg_end, params, &params_end);
        if((rc == NOXTLS_RETURN_SUCCESS) && ((uintptr_t)params_end != (uintptr_t)alg_end)) {
            rc = NOXTLS_RETURN_BAD_DATA;
        }
        return rc;
    }
}

/**
 * @brief 1 when @p oid is id-RSASSA-PSS (1.2.840.113549.1.1.10).
 * @internal
 *
 * @param[in] oid OID.
 * @param[in] oid_len OID length.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509_oid_is_rsassa_pss(const uint8_t *oid, uint32_t oid_len)
{
    static const uint8_t id_rsassa_pss[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x0AU };

    int matched = (oid != NULL) ? 1 : 0;
    if(matched != 0) {
        matched = (oid_equal(oid, oid_len, id_rsassa_pss, (uint32_t)sizeof(id_rsassa_pss)) != 0) ? 1 : 0;
    }
    return matched;
}

/**
 * @brief RFC 5929 hash for an RSASSA-PSS signed certificate; SHA-1 and unparsable parameters keep SHA-256.
 * @internal
 *
 * @param[in] der Input data buffer.
 * @param[in] der_len Length in bytes.
 * @param[in,out] hash_algo Hash algorithm identifier.
 */
static void x509_channel_binding_pss(const uint8_t *der, uint32_t der_len, noxtls_hash_algos_t *hash_algo)
{
    x509_pss_params_t params;

    if((x509_pss_signature_params(der, der_len, &params) == NOXTLS_RETURN_SUCCESS) &&
       (params.hash != NOXTLS_HASH_SHA1)) {
        *hash_algo = params.hash;
    }
}
#endif /* NOXTLS_FEATURE_RSA && NOXTLS_FEATURE_X509_RSASSA_PSS */

/**
 * @brief Decode SubjectPublicKeyInfo into spans of @p cert.
 * @internal
 *
 * @param[in,out] cert Certificate being parsed.
 * @param[in] spki SubjectPublicKeyInfo SEQUENCE contents.
 * @param[in] spki_len Length of @p spki.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_CERT_PARSE_FAILED, NOXTLS_RETURN_BAD_DATA (invalid EC point) or NOXTLS_RETURN_NOT_ENOUGH_MEMORY.
 */
static noxtls_return_t x509_parse_spki(x509_certificate_t *cert, const uint8_t *spki, uint32_t spki_len)
{
    /* EdDSA algorithm OIDs local to this function (Rule 8.9). */
    static const uint8_t s_oid_ed25519[] = { 0x2BU, 0x65U, 0x70U };
    static const uint8_t s_oid_ed448[] = { 0x2BU, 0x65U, 0x71U };
    /* id-ecPublicKey 1.2.840.10045.2.1 (RFC 5480). */
    static const uint8_t s_oid_ec_public_key[] = { 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x02U, 0x01U };
    /* rsaEncryption 1.2.840.113549.1.1.1 and id-RSASSA-PSS 1.2.840.113549.1.1.10 (RFC 3279, RFC 4055). */
    static const uint8_t s_oid_rsa_encryption[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x01U };
    static const uint8_t s_oid_rsassa_pss[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x0AU };
    /* RFC 9935 id-alg-ml-kem-512/768/1024 OIDs under 2.16.840.1.101.3.4.4.{1,2,3}. */
    static const uint8_t s_oid_mlkem_prefix[] = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x04U };

    const uint8_t *spki_ptr = spki;
    const uint8_t *spki_end = &spki[spki_len];
    const uint8_t *spki_alg_data = NULL;
    uint32_t spki_alg_len = 0U;
    const uint8_t *spki_alg_ptr = NULL;
    const uint8_t *spki_alg_end = NULL;
    const uint8_t *pkalg = NULL;
    uint32_t pkalg_len = 0U;
    uint32_t public_key_len = 0U;

    if(asn1_get_sequence(&spki_ptr, spki_end, &spki_alg_data, &spki_alg_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_CERT_PARSE_FAILED;
    }
    spki_alg_end = &spki_alg_data[spki_alg_len];
    spki_alg_ptr = spki_alg_data;

    if(asn1_get_oid_span(&spki_alg_ptr, spki_alg_end, &pkalg, &pkalg_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_CERT_PARSE_FAILED;
    }
    cert->public_key_algorithm_oid = pkalg;
    cert->public_key_algorithm_oid_len = (uint8_t)pkalg_len;
    cert->public_key_algorithm_params_present = ((uintptr_t)spki_alg_ptr < (uintptr_t)spki_alg_end) ? 1U : 0U;

#if NOXTLS_FEATURE_RSA && NOXTLS_FEATURE_X509_RSASSA_PSS
    /* id-RSASSA-PSS key parameters, when present, restrict the signatures the key may make
     * (RFC 4055 section 3.3): they must be well formed. */
    if((x509_oid_is_rsassa_pss(pkalg, pkalg_len) != 0) &&
       ((uintptr_t)spki_alg_ptr < (uintptr_t)spki_alg_end)) {
        x509_pss_params_t key_params;
        const uint8_t *params_end = NULL;
        if((x509_pss_params_parse(spki_alg_ptr, spki_alg_end, &key_params, &params_end) != NOXTLS_RETURN_SUCCESS) ||
           ((uintptr_t)params_end != (uintptr_t)spki_alg_end)) {
            return NOXTLS_RETURN_CERT_PARSE_FAILED;
        }
    }
#endif

    /* id-ecPublicKey parameters: namedCurve OID (RFC 5480 2.1.1). Fail closed on malformed/trailing params. */
    if((oid_equal(pkalg, pkalg_len, s_oid_ec_public_key, (uint32_t)sizeof(s_oid_ec_public_key)) != 0) &&
       ((uintptr_t)spki_alg_ptr < (uintptr_t)spki_alg_end)) {
        const uint8_t *curve_ptr = spki_alg_ptr;
        const uint8_t *curve = NULL;
        uint32_t curve_len = 0U;
        if(*spki_alg_ptr != 0x06U) {
            return NOXTLS_RETURN_CERT_PARSE_FAILED;
        }
        if((asn1_get_oid_span(&curve_ptr, spki_alg_end, &curve, &curve_len) != NOXTLS_RETURN_SUCCESS) ||
           ((uintptr_t)curve_ptr != (uintptr_t)spki_alg_end)) {
            return NOXTLS_RETURN_CERT_PARSE_FAILED;
        }
        cert->ecc_curve_oid = curve;
        cert->ecc_curve_oid_len = (uint8_t)curve_len;
    }

    if(asn1_get_tag(&spki_ptr, spki_end, 0x03U) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_CERT_PARSE_FAILED;
    }
    if((asn1_get_bounded_length(&spki_ptr, spki_end, &public_key_len) != NOXTLS_RETURN_SUCCESS) ||
       (public_key_len < 2U) || (spki_ptr[0] != 0U) ||
       ((uintptr_t)(&spki_ptr[public_key_len]) != (uintptr_t)spki_end)) {
        return NOXTLS_RETURN_CERT_PARSE_FAILED;
    }
    /* Skip unused bits byte (verified zero above). */
    spki_ptr = &spki_ptr[1];
    public_key_len -= 1U;
    cert->public_key = spki_ptr;
    cert->public_key_len = public_key_len;

#if NOXTLS_FEATURE_ML_KEM
    int is_mlkem = 0;
    if(pkalg_len == (uint32_t)(sizeof(s_oid_mlkem_prefix) + 1U)) {
        is_mlkem = (noxtls_ct_memcmp(pkalg, s_oid_mlkem_prefix, sizeof(s_oid_mlkem_prefix)) == 0) ? 1 : 0;
    }
    if((is_mlkem != 0) &&
       (pkalg[sizeof(s_oid_mlkem_prefix)] >= 1U) && (pkalg[sizeof(s_oid_mlkem_prefix)] <= 3U)) {
        noxtls_mlkem_param_t mlkem_param = (noxtls_mlkem_param_t)pkalg[sizeof(s_oid_mlkem_prefix)];
        if(cert->public_key_algorithm_params_present != 0U) {
            return NOXTLS_RETURN_CERT_PARSE_FAILED;
        }
        if(public_key_len != noxtls_mlkem_public_key_len(mlkem_param)) {
            return NOXTLS_RETURN_CERT_PARSE_FAILED;
        }
        cert->has_mlkem = 1U;
        cert->mlkem_public_key = spki_ptr;
        cert->mlkem_param = mlkem_param;
    }
#else
    (void)s_oid_mlkem_prefix;
#endif

    /* Dispatch on the SubjectPublicKeyInfo algorithm OID, never on the key's first byte. */
    int is_rsa_key = oid_equal(pkalg, pkalg_len, s_oid_rsa_encryption, (uint32_t)sizeof(s_oid_rsa_encryption));
    if(is_rsa_key == 0) {
        is_rsa_key = oid_equal(pkalg, pkalg_len, s_oid_rsassa_pss, (uint32_t)sizeof(s_oid_rsassa_pss));
    }
    if(is_rsa_key != 0) {
        const uint8_t *pk_ptr = spki_ptr;
        const uint8_t *pk_end = &spki_ptr[public_key_len];
        const uint8_t *seq_data = NULL;
        uint32_t seq_len = 0U;
        if((asn1_get_sequence(&pk_ptr, pk_end, &seq_data, &seq_len) != NOXTLS_RETURN_SUCCESS) ||
           ((uintptr_t)pk_ptr != (uintptr_t)pk_end)) {
            return NOXTLS_RETURN_CERT_PARSE_FAILED;
        }
        {
            /* RSA public key: SEQUENCE { modulus INTEGER, exponent INTEGER } */
            const uint8_t *rsa_seq_ptr = seq_data;
            const uint8_t *rsa_seq_end = &seq_data[seq_len];
            const uint8_t *v = NULL;
            uint32_t v_len = 0U;
            if((asn1_get_integer_span(&rsa_seq_ptr, rsa_seq_end, &v, &v_len) != NOXTLS_RETURN_SUCCESS) ||
               ((v[0] & 0x80U) != 0U)) {
                return NOXTLS_RETURN_CERT_PARSE_FAILED;
            }
            cert->rsa_modulus = v;
            cert->rsa_modulus_len = v_len;
            if((asn1_get_integer_span(&rsa_seq_ptr, rsa_seq_end, &v, &v_len) != NOXTLS_RETURN_SUCCESS) ||
               ((v[0] & 0x80U) != 0U) ||
               ((uintptr_t)rsa_seq_ptr != (uintptr_t)rsa_seq_end)) {
                return NOXTLS_RETURN_CERT_PARSE_FAILED;
            }
            cert->rsa_exponent = v;
            cert->rsa_exponent_len = v_len;
        }
    } else if(oid_equal(pkalg, pkalg_len, s_oid_ec_public_key, (uint32_t)sizeof(s_oid_ec_public_key)) != 0) {
        if(spki_ptr[0] != 0x04U) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        {
            /* ECC public key: uncompressed point 0x04 || x || y. */
            noxtls_return_t rc = noxtls_x509_validate_ecc_public_key_bytes(spki_ptr,
                                                                           public_key_len,
                                                                           cert->ecc_curve_oid,
                                                                           cert->ecc_curve_oid_len);
            if(rc == NOXTLS_RETURN_NOT_ENOUGH_MEMORY) {
                return rc;
            }
            if(rc != NOXTLS_RETURN_SUCCESS) {
                CERT_DEBUG_PRINT("x509_certificate_parse_der: invalid ECC public key\n");
                return NOXTLS_RETURN_BAD_DATA;
            }
            cert->ecc_public_key = spki_ptr;
            cert->ecc_public_key_len = public_key_len;
        }
    } else if(oid_equal(pkalg, pkalg_len, s_oid_ed25519, (uint32_t)sizeof(s_oid_ed25519)) != 0) {
        if(public_key_len != 32U) {
            return NOXTLS_RETURN_CERT_PARSE_FAILED;
        }
        /* Ed25519 public key (OID 1.3.101.112 id-Ed25519): 32-byte raw key */
        cert->has_ed25519 = 1U;
        cert->ed25519_public_key = spki_ptr;
    } else if(oid_equal(pkalg, pkalg_len, s_oid_ed448, (uint32_t)sizeof(s_oid_ed448)) != 0) {
        if(public_key_len != 57U) {
            return NOXTLS_RETURN_CERT_PARSE_FAILED;
        }
        /* Ed448 public key (OID 1.3.101.113 id-Ed448): 57-byte raw key (RFC 8410) */
        cert->has_ed448 = 1U;
        cert->ed448_public_key = spki_ptr;
    } else {
        /* MISRA 15.7: other algorithms (PQC below, X25519/X448, unknown) */
    }
#if NOXTLS_FEATURE_ML_DSA
    if((cert->has_ed25519 == 0U) && (cert->has_ed448 == 0U)) {
        int mldsa_param = x509_oid_is_mldsa(pkalg, pkalg_len);
        if(mldsa_param != 0) {
            if(public_key_len == noxtls_mldsa_public_key_len((noxtls_mldsa_param_t)mldsa_param)) {
                cert->has_mldsa = 1U;
                cert->mldsa_public_key = spki_ptr;
                cert->mldsa_param = (noxtls_mldsa_param_t)mldsa_param;
            }
        }
    }
#endif
#if NOXTLS_FEATURE_SLH_DSA
    if((cert->has_ed25519 == 0U) && (cert->has_ed448 == 0U) && (cert->has_mldsa == 0U)) {
        noxtls_slhdsa_param_t slhdsa_param = NOXTLS_SLHDSA_NONE;
        if(noxtls_x509_slhdsa_param_from_oid(pkalg, pkalg_len, &slhdsa_param) == NOXTLS_RETURN_SUCCESS) {
            if(public_key_len == noxtls_slhdsa_public_key_len(slhdsa_param)) {
                cert->has_slhdsa = 1U;
                cert->slhdsa_public_key = spki_ptr;
                cert->slhdsa_param = slhdsa_param;
            }
        }
    }
#endif
#if NOXTLS_FEATURE_FALCON
    if((cert->has_mldsa == 0U) && (cert->has_slhdsa == 0U)) {
        int falcon_param = x509_oid_is_falcon(pkalg, pkalg_len);
        if(falcon_param != 0) {
            if(public_key_len == noxtls_falcon_public_key_len((noxtls_falcon_param_t)falcon_param)) {
                cert->has_falcon = 1U;
                cert->falcon_param = (noxtls_falcon_param_t)falcon_param;
                cert->falcon_public_key = spki_ptr;
            }
        }
    }
#endif
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Parse the certificate DER held in cert->raw_data into spans.
 * @internal
 *
 * Strict outer structure: the Certificate SEQUENCE must span the whole input and its contents
 * must end exactly with the signature BIT STRING (no slack, no trailing bytes).
 *
 * @param[in,out] cert The certificate; raw_data / raw_data_len are set by the caller.
 * @return The return code of the function.
 */
static noxtls_return_t x509_certificate_parse_der_body(x509_certificate_t *cert)
{
    const uint8_t *data = cert->raw_data;
    const uint8_t *end = &data[cert->raw_data_len];
    const uint8_t *ptr = data;
    const uint8_t *cert_body = NULL;
    uint32_t cert_body_len = 0U;
    const uint8_t *cert_end = NULL;
    const uint8_t *tbs_body = NULL;
    uint32_t tbs_body_len = 0U;
    const uint8_t *tbs_ptr = NULL;
    const uint8_t *tbs_end = NULL;
    const uint8_t *seq_data = NULL;
    uint32_t seq_len = 0U;
    const uint8_t *tbs_sig_alg_data = NULL;
    uint32_t tbs_sig_alg_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    /* Extension-derived fields start as "absent" (also for certificates without extensions):
     * basicConstraints -1 / X509_BC_PATH_LEN_ABSENT, no Key Usage / EKU / nameConstraints. */
    cert->basic_constraints_ca = -1;
    cert->basic_constraints_path_len = X509_BC_PATH_LEN_ABSENT;
    cert->ext_flags = 0U;
    cert->signature_algorithm_params_present = 0U;
    cert->public_key_algorithm_params_present = 0U;
    cert->key_usage_critical = 0U;
    cert->basic_constraints_critical = 0U;

    /* Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue } */
    if(asn1_get_tlv_span(&ptr, end, 0x30U, &cert_body, &cert_body_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_CERT_PARSE_FAILED;
    }
    if((uintptr_t)ptr != (uintptr_t)end) {
        return NOXTLS_RETURN_CERT_PARSE_FAILED;  /* bytes after the Certificate SEQUENCE */
    }
    cert_end = &cert_body[cert_body_len];
    ptr = cert_body;

    /* Signature is computed over full DER TBSCertificate (&tag[length+value]), not value only. */
    cert->tbs_certificate = ptr;
    if(asn1_get_tlv_span(&ptr, cert_end, 0x30U, &tbs_body, &tbs_body_len) != NOXTLS_RETURN_SUCCESS) {
        cert->tbs_certificate = NULL;
        return NOXTLS_RETURN_CERT_PARSE_FAILED;
    }
    cert->tbs_certificate_len = (uint32_t)((uintptr_t)ptr - (uintptr_t)cert->tbs_certificate);
    tbs_end = &tbs_body[tbs_body_len];
    tbs_ptr = tbs_body;

    /* Parse version (optional, v1 certificates don't have it) */
    if(((uintptr_t)tbs_ptr < (uintptr_t)tbs_end) && ((*tbs_ptr & 0xE0U) == 0xA0U) && ((*tbs_ptr & 0x1FU) == 0x00U)) {
        /* Context-specific tag [0] EXPLICIT for version. A wrapper whose length is malformed or runs
         * past the TBSCertificate is rejected: there is no in-bounds place to resume parsing from. */
        uint32_t version_wrapper_len = 0U;
        tbs_ptr = &tbs_ptr[1];
        if((asn1_get_bounded_length(&tbs_ptr, tbs_end, &version_wrapper_len) != NOXTLS_RETURN_SUCCESS) ||
           (version_wrapper_len == 0U)) {
            return NOXTLS_RETURN_CERT_PARSE_FAILED;
        }
        {
            const uint8_t *version_end = &tbs_ptr[version_wrapper_len];
            uint32_t ver_len = 0U;
            if(asn1_get_tag(&tbs_ptr, version_end, 0x02U) != NOXTLS_RETURN_SUCCESS) {
                return NOXTLS_RETURN_CERT_PARSE_FAILED;
            }
            if((asn1_get_bounded_length(&tbs_ptr, version_end, &ver_len) != NOXTLS_RETURN_SUCCESS) ||
               (ver_len != 1U) || (tbs_ptr[0] > 2U) ||
               ((uintptr_t)(&tbs_ptr[ver_len]) != (uintptr_t)version_end)) {
                return NOXTLS_RETURN_CERT_PARSE_FAILED;
            }
            cert->version = tbs_ptr[0];
            tbs_ptr = version_end;
        }
    } else {
        cert->version = 0U;  /* v1 */
    }

    {
        const uint8_t *serial = NULL;
        uint32_t serial_len = 0U;
        if((asn1_get_integer_span(&tbs_ptr, tbs_end, &serial, &serial_len) != NOXTLS_RETURN_SUCCESS) ||
           (serial_len > X509_MAX_SERIAL_SIZE)) {
            return NOXTLS_RETURN_CERT_PARSE_FAILED;
        }
        cert->serial_number = serial;
        cert->serial_number_len = (uint8_t)serial_len;
    }

    /* TBSCertificate signature AlgorithmIdentifier (must match outer signatureAlgorithm, RFC 5280 4.1.1.2). */
    if(asn1_get_sequence(&tbs_ptr, tbs_end, &seq_data, &seq_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_CERT_PARSE_FAILED;
    }
    tbs_sig_alg_data = seq_data;
    tbs_sig_alg_len = seq_len;
    {
        const uint8_t *alg_ptr = seq_data;
        const uint8_t *oid = NULL;
        uint32_t oid_len = 0U;
        if(asn1_get_oid_span(&alg_ptr, &seq_data[seq_len], &oid, &oid_len) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_CERT_PARSE_FAILED;
        }
        cert->signature_algorithm_oid = oid;
        cert->signature_algorithm_oid_len = (uint8_t)oid_len;
        cert->signature_algorithm_params_present = ((uintptr_t)alg_ptr < (uintptr_t)(&seq_data[seq_len])) ? 1U : 0U;
    }

    /* issuer Name (RFC 5280 Section 4.1.2.4: issuer DN MUST be non-empty). */
    if((asn1_get_sequence(&tbs_ptr, tbs_end, &seq_data, &seq_len) != NOXTLS_RETURN_SUCCESS) ||
       (seq_len == 0U) || (seq_len > 0xFFFFU)) {
        return NOXTLS_RETURN_CERT_PARSE_FAILED;
    }
    cert->issuer = seq_data;
    cert->issuer_len = (uint16_t)seq_len;

    /* Validity */
    if(asn1_get_sequence(&tbs_ptr, tbs_end, &seq_data, &seq_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_CERT_PARSE_FAILED;
    }
    {
        /* Validity ::= SEQUENCE { notBefore Time, notAfter Time }: exactly two Time values. */
        const uint8_t *validity_ptr = seq_data;
        const uint8_t *validity_end = &seq_data[seq_len];
        if(x509_parse_validity_time(cert, &validity_ptr, validity_end, 1) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_CERT_PARSE_FAILED;
        }
        if((x509_parse_validity_time(cert, &validity_ptr, validity_end, 0) != NOXTLS_RETURN_SUCCESS) ||
           ((uintptr_t)validity_ptr != (uintptr_t)validity_end)) {
            return NOXTLS_RETURN_CERT_PARSE_FAILED;
        }
    }

    /* subject Name */
    if((asn1_get_sequence(&tbs_ptr, tbs_end, &seq_data, &seq_len) != NOXTLS_RETURN_SUCCESS) ||
       (seq_len > 0xFFFFU)) {
        return NOXTLS_RETURN_CERT_PARSE_FAILED;
    }
    cert->subject = seq_data;
    cert->subject_len = (uint16_t)seq_len;

    /* SubjectPublicKeyInfo */
    if(asn1_get_sequence(&tbs_ptr, tbs_end, &seq_data, &seq_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_CERT_PARSE_FAILED;
    }
    rc = x509_parse_spki(cert, seq_data, seq_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    if(cert->version >= 1U) {
        /* issuerUniqueID [1] / subjectUniqueID [2] (v2/v3) precede the extensions: skip them. */
        uint8_t uid_done = 0U;
        while(((uintptr_t)tbs_ptr < (uintptr_t)tbs_end) && (uid_done == 0U)) {
            uint8_t uid_tag_number = (uint8_t)(*tbs_ptr & 0x1FU);
            if(((*tbs_ptr & 0xC0U) == 0x80U) && ((uid_tag_number == 0x01U) || (uid_tag_number == 0x02U))) {
                uint32_t uid_len = 0U;
                const uint8_t *uid_ptr = &tbs_ptr[1];
                if(asn1_get_bounded_length(&uid_ptr, tbs_end, &uid_len) != NOXTLS_RETURN_SUCCESS) {
                    return NOXTLS_RETURN_CERT_PARSE_FAILED;
                }
                tbs_ptr = &uid_ptr[uid_len];
            } else {
                uid_done = 1U;
            }
        }
    }

    if((cert->version >= 2U) && ((uintptr_t)tbs_ptr < (uintptr_t)tbs_end)) {
        if(((*tbs_ptr & 0xE0U) == 0xA0U) && ((*tbs_ptr & 0x1FU) == 0x03U)) {
            uint32_t ext_len = 0U;
            noxtls_return_t ext_rc = NOXTLS_RETURN_FAILED;
            tbs_ptr = &tbs_ptr[1];
            if((asn1_get_bounded_length(&tbs_ptr, tbs_end, &ext_len) != NOXTLS_RETURN_SUCCESS) ||
               (ext_len == 0U)) {
                return NOXTLS_RETURN_CERT_PARSE_FAILED;
            }
            cert->extensions = tbs_ptr;
            cert->extensions_len = ext_len;
            tbs_ptr = &tbs_ptr[ext_len];
            ext_rc = noxtls_x509_parse_extensions(cert);
            if(ext_rc != NOXTLS_RETURN_SUCCESS) {
                rc = (ext_rc == NOXTLS_RETURN_FAILED) ? NOXTLS_RETURN_CERT_PARSE_FAILED : ext_rc;
                return rc;
            }
            if((cert->has_mlkem != 0U) && ((cert->ext_flags & X509_EXT_FLAG_KEY_USAGE) != 0U) &&
               (cert->key_usage_bits != X509_KEY_USAGE_KEY_ENCIPHERMENT)) {
                return NOXTLS_RETURN_CERT_PARSE_FAILED;
            }
        }
    }
    if((uintptr_t)tbs_ptr != (uintptr_t)tbs_end) {
        return NOXTLS_RETURN_CERT_PARSE_FAILED;  /* unexpected/trailing fields in TBSCertificate */
    }

    /* Outer signatureAlgorithm (must match TBSCertificate.signature per RFC 5280 4.1.1.2). */
    {
        const uint8_t *sig_alg_data = NULL;
        uint32_t sig_alg_len = 0U;
        const uint8_t *sig_alg_ptr = NULL;
        const uint8_t *oid = NULL;
        uint32_t oid_len = 0U;
        if(asn1_get_sequence(&ptr, cert_end, &sig_alg_data, &sig_alg_len) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_CERT_PARSE_FAILED;
        }
        if(sig_alg_len != tbs_sig_alg_len) {
            return NOXTLS_RETURN_CERT_PARSE_FAILED;
        }
        if(noxtls_ct_memcmp(sig_alg_data, tbs_sig_alg_data, (size_t)sig_alg_len) != 0) {
            return NOXTLS_RETURN_CERT_PARSE_FAILED;
        }
        sig_alg_ptr = sig_alg_data;
        if(asn1_get_oid_span(&sig_alg_ptr, &sig_alg_data[sig_alg_len], &oid, &oid_len) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_CERT_PARSE_FAILED;
        }
        cert->signature_algorithm_oid = oid;
        cert->signature_algorithm_oid_len = (uint8_t)oid_len;
    }

    /* signatureValue BIT STRING: must end the Certificate SEQUENCE exactly (strict DER). */
    {
        const uint8_t *sig = NULL;
        uint32_t sig_len = 0U;
        if((asn1_get_tlv_span(&ptr, cert_end, 0x03U, &sig, &sig_len) != NOXTLS_RETURN_SUCCESS) ||
           (sig_len < 2U) || (sig[0] != 0U)) {
            return NOXTLS_RETURN_CERT_PARSE_FAILED;
        }
        cert->signature = &sig[1];  /* Skip unused bits (verified zero) */
        cert->signature_len = sig_len - 1U;
    }
    if((uintptr_t)ptr != (uintptr_t)cert_end) {
        return NOXTLS_RETURN_CERT_PARSE_FAILED;
    }

    cert->parsed = 1U;

    return rc;
}

/**
 * @brief Shared implementation of the copying and borrowing DER parsers.
 * @internal
 *
 * @param[out] cert Certificate (previous contents are freed).
 * @param[in] data DER certificate.
 * @param[in] len Length of @p data (at most NOXTLS_MAX_CERT_SIZE).
 * @param[in] copy Nonzero to keep a heap copy of @p data, zero to borrow it.
 * @return The return code of the function.
 */
static noxtls_return_t x509_certificate_parse_der_common(x509_certificate_t *cert, const uint8_t *data,
                                                         uint32_t len, int copy)
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if((cert == NULL) || (data == NULL) || (len == 0U)) {
        return NOXTLS_RETURN_NULL;
    }

    (void)noxtls_x509_certificate_free(cert);

    if(len > X509_MAX_CERT_SIZE) {
        /* NOXTLS_MAX_CERT_SIZE bounds every certificate, not only files (peer certificates too). */
        return NOXTLS_RETURN_CERT_PARSE_FAILED;
    }

#if NOXTLS_CONFIG_STATIC_MEMORY
    if((copy != 0) && (len > (uint32_t)NOXTLS_STATIC_CERT_DER_MAX)) {
        /* Static memory: certificate copies are sized by NOXTLS_STATIC_CERT_DER_MAX. */
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
#endif
    if(copy != 0) {
        uint8_t *owned = (uint8_t*)NOXTLS_MALLOC(len);
        if(owned == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        noxtls_copy_u8((uint8_t *)(void *)(owned), (size_t)len, (const uint8_t *)(const void *)(data), (size_t)len);
        cert->raw_data_owned = owned;
        cert->raw_data = owned;
    } else {
        cert->raw_data = data;
    }
    cert->raw_data_len = len;

    rc = x509_certificate_parse_der_body(cert);

    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_x509_certificate_free(cert);
    }

    return rc;
}

/**
 * @brief Parse X.509 certificate from DER format (keeps one heap copy of the DER).
 *
 * @param[in] cert The certificate to parse.
 * @param[in] data The DER encoded buffer to parse.
 * @param[in] len The length of the DER encoded buffer (at most NOXTLS_MAX_CERT_SIZE).
 * @return The return code of the function.
 */
noxtls_return_t noxtls_x509_certificate_parse_der(x509_certificate_t *cert, const uint8_t *data, uint32_t len)
{
    return x509_certificate_parse_der_common(cert, data, len, 1);
}

/**
 * @brief Parse X.509 certificate from DER without copying it (borrow mode).
 *
 * @param[in] cert The certificate to parse.
 * @param[in] data The DER buffer; must outlive @p cert and stay unchanged.
 * @param[in] len The length of the DER buffer (at most NOXTLS_MAX_CERT_SIZE).
 * @return The return code of the function.
 */
noxtls_return_t noxtls_x509_certificate_parse_der_nocopy(x509_certificate_t *cert, const uint8_t *data, uint32_t len)
{
    return x509_certificate_parse_der_common(cert, data, len, 0);
}

/* -------------------------------------------------------------------------- */
/* Accessors (views into the certificate DER)                                 */
/* -------------------------------------------------------------------------- */

/**
 * @brief Return a span of a parsed certificate after the common argument checks.
 * @internal
 *
 * @param[in] cert X.509 certificate structure.
 * @param[in] ptr Ptr.
 * @param[in] len Length of the input data in bytes.
 * @param[out] out Output buffer.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509_cert_span_out(const x509_certificate_t *cert, const uint8_t *ptr, uint32_t len,
                                          const uint8_t **out, uint32_t *out_len)
{
    if((cert == NULL) || (out == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *out = NULL;
    *out_len = 0U;
    if(cert->parsed == 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    if(ptr == NULL) {
        return NOXTLS_RETURN_FAILED;
    }
    *out = ptr;
    *out_len = len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Complete certificate DER.
 *
 * @param[in] cert X.509 certificate structure.
 * @param[out] der Input data buffer.
 * @param[in,out] der_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_get_der(const x509_certificate_t *cert, const uint8_t **der, uint32_t *der_len)
{
    return x509_cert_span_out(cert, (cert != NULL) ? cert->raw_data : NULL,
                              (cert != NULL) ? cert->raw_data_len : 0U, der, der_len);
}

/**
 * @brief TBSCertificate TLV (the signed bytes).
 *
 * @param[in] cert X.509 certificate structure.
 * @param[out] tbs To-be-signed.
 * @param[in,out] tbs_len To-be-signed length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_get_tbs(const x509_certificate_t *cert, const uint8_t **tbs, uint32_t *tbs_len)
{
    return x509_cert_span_out(cert, (cert != NULL) ? cert->tbs_certificate : NULL,
                              (cert != NULL) ? cert->tbs_certificate_len : 0U, tbs, tbs_len);
}

/**
 * @brief Serial number INTEGER contents.
 *
 * @param[in] cert X.509 certificate structure.
 * @param[out] serial Serial.
 * @param[in,out] serial_len Serial length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_get_serial(const x509_certificate_t *cert, const uint8_t **serial, uint32_t *serial_len)
{
    return x509_cert_span_out(cert, (cert != NULL) ? cert->serial_number : NULL,
                              (cert != NULL) ? (uint32_t)cert->serial_number_len : 0U, serial, serial_len);
}

/**
 * @brief Issuer Name as DER RDNSequence contents (no outer SEQUENCE header).
 *
 * @param[in] cert X.509 certificate structure.
 * @param[out] name Name.
 * @param[in,out] name_len Name length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_get_issuer_der(const x509_certificate_t *cert, const uint8_t **name, uint32_t *name_len)
{
    return x509_cert_span_out(cert, (cert != NULL) ? cert->issuer : NULL,
                              (cert != NULL) ? (uint32_t)cert->issuer_len : 0U, name, name_len);
}

/**
 * @brief Subject Name as DER RDNSequence contents (no outer SEQUENCE header).
 *
 * @param[in] cert X.509 certificate structure.
 * @param[out] name Name.
 * @param[in,out] name_len Name length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_get_subject_der(const x509_certificate_t *cert, const uint8_t **name, uint32_t *name_len)
{
    return x509_cert_span_out(cert, (cert != NULL) ? cert->subject : NULL,
                              (cert != NULL) ? (uint32_t)cert->subject_len : 0U, name, name_len);
}

/**
 * @brief Render a Name span as text, or "" when the certificate is not parsed.
 * @internal
 *
 * @param[in] cert X.509 certificate structure.
 * @param[in] name Name.
 * @param[in] name_len Name length.
 * @param[out] out Output buffer.
 * @param[in] out_size Out size.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509_cert_render_dn(const x509_certificate_t *cert, const uint8_t *name, uint32_t name_len,
                                           uint8_t *out, uint32_t out_size)
{
    if((cert == NULL) || (out == NULL) || (out_size == 0U)) {
        return NOXTLS_RETURN_NULL;
    }
    out[0] = 0U;
    if((cert->parsed == 0U) || (name == NULL)) {
        return NOXTLS_RETURN_FAILED;
    }
    if(name_len == 0U) {
        return NOXTLS_RETURN_SUCCESS;  /* empty Name renders as the empty string */
    }
    return noxtls_x509_parse_distinguished_name(name, name_len, out, out_size);
}

/**
 * @brief Render the issuer / subject Name as text ("CN=..., O=...") into @p out (NUL-terminated, truncated to @p out_size). Formerly the issuer_dn / subject_dn members (256 bytes each).
 *
 * @param[in] cert X.509 certificate structure.
 * @param[out] out Output buffer.
 * @param[in] out_size Out size.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_get_issuer_dn(const x509_certificate_t *cert, uint8_t *out, uint32_t out_size)
{
    return x509_cert_render_dn(cert, (cert != NULL) ? cert->issuer : NULL,
                               (cert != NULL) ? (uint32_t)cert->issuer_len : 0U, out, out_size);
}

/**
 * @brief Handle X.509 certificate get subject Distinguished Name.
 *
 * @param[in] cert X.509 certificate structure.
 * @param[out] out Output buffer.
 * @param[in] out_size Out size.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_get_subject_dn(const x509_certificate_t *cert, uint8_t *out, uint32_t out_size)
{
    return x509_cert_render_dn(cert, (cert != NULL) ? cert->subject : NULL,
                               (cert != NULL) ? (uint32_t)cert->subject_len : 0U, out, out_size);
}

/**
 * @brief notBefore / notAfter in seconds since the Unix epoch. Returns NOXTLS_RETURN_BAD_DATA when a time is present but malformed, NOXTLS_RETURN_FAILED when the certificate has no validity.
 *
 * @param[in] cert X.509 certificate structure.
 * @param[in,out] not_before Not before.
 * @param[in,out] not_after Not after.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_get_validity(const x509_certificate_t *cert, int64_t *not_before, int64_t *not_after)
{
    const uint8_t all = (uint8_t)(X509_VALIDITY_NOT_BEFORE_PRESENT | X509_VALIDITY_NOT_AFTER_PRESENT);

    if((cert == NULL) || (not_before == NULL) || (not_after == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *not_before = 0;
    *not_after = 0;
    if((cert->parsed == 0U) || ((cert->validity_flags & all) != all)) {
        return NOXTLS_RETURN_FAILED;
    }
    if((cert->validity_flags & (X509_VALIDITY_NOT_BEFORE_BAD | X509_VALIDITY_NOT_AFTER_BAD)) != 0U) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    *not_before = cert->not_before_time;
    *not_after = cert->not_after_time;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Locate the notBefore / notAfter Time contents in the TBSCertificate.
 * @internal
 *
 * Walks version, serialNumber, signature, issuer to the Validity SEQUENCE. Absent or malformed
 * times yield NULL / 0.
 *
 * @param[in] cert X.509 certificate structure.
 * @param[out] not_before Not before.
 * @param[in,out] not_before_len Not before length.
 * @param[out] not_after Not after.
 * @param[in,out] not_after_len Not after length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509_cert_find_validity(const x509_certificate_t *cert,
                                               const uint8_t **not_before, uint32_t *not_before_len,
                                               const uint8_t **not_after, uint32_t *not_after_len)
{
    const uint8_t *p = NULL;
    const uint8_t *tbs = NULL;
    const uint8_t *tbs_end = NULL;
    uint32_t tbs_len = 0U;
    uint8_t tag = 0U;
    const uint8_t *val = NULL;
    uint32_t val_len = 0U;
    uint32_t field = 0U;

    *not_before = NULL;
    *not_before_len = 0U;
    *not_after = NULL;
    *not_after_len = 0U;
    if((cert->tbs_certificate == NULL) || (cert->tbs_certificate_len == 0U)) {
        return NOXTLS_RETURN_FAILED;
    }
    p = cert->tbs_certificate;
    if(asn1_get_tlv_span(&p, &cert->tbs_certificate[cert->tbs_certificate_len], 0x30U, &tbs, &tbs_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    tbs_end = &tbs[tbs_len];
    p = tbs;
    if(((uintptr_t)p < (uintptr_t)tbs_end) && (*p == 0xA0U)) {
        if(asn1_get_any_tlv(&p, tbs_end, &tag, &val, &val_len) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_FAILED;
        }
    }
    /* serialNumber, signature, issuer */
    for(field = 0U; field < 3U; field += 1U) {
        if(asn1_get_any_tlv(&p, tbs_end, &tag, &val, &val_len) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_FAILED;
        }
    }
    if(asn1_get_tlv_span(&p, tbs_end, 0x30U, &val, &val_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    {
        const uint8_t *vp = val;
        const uint8_t *ve = &val[val_len];
        const uint8_t *t = NULL;
        uint32_t t_len = 0U;
        if((asn1_get_any_tlv(&vp, ve, &tag, &t, &t_len) == NOXTLS_RETURN_SUCCESS) &&
           ((tag == 0x17U) || (tag == 0x18U)) && (t_len > 0U)) {
            *not_before = t;
            *not_before_len = t_len;
            if((asn1_get_any_tlv(&vp, ve, &tag, &t, &t_len) == NOXTLS_RETURN_SUCCESS) &&
               ((tag == 0x17U) || (tag == 0x18U)) && (t_len > 0U)) {
                *not_after = t;
                *not_after_len = t_len;
            }
        }
    }
    return NOXTLS_RETURN_SUCCESS;
}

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
                                                         const uint8_t **not_after, uint32_t *not_after_len)
{
    const uint8_t *nb = NULL;
    const uint8_t *na = NULL;
    uint32_t nb_len = 0U;
    uint32_t na_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(cert == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(cert->parsed != 0U) {
        rc = x509_cert_find_validity(cert, &nb, &nb_len, &na, &na_len);
    }
    if((not_before != NULL) && (not_before_len != NULL)) {
        *not_before = nb;
        *not_before_len = nb_len;
    }
    if((not_after != NULL) && (not_after_len != NULL)) {
        *not_after = na;
        *not_after_len = na_len;
    }
    return rc;
}

/**
 * @brief Outer signatureAlgorithm OID contents.
 *
 * @param[in] cert X.509 certificate structure.
 * @param[out] oid OID.
 * @param[in,out] oid_len OID length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_get_signature_algorithm(const x509_certificate_t *cert, const uint8_t **oid, uint32_t *oid_len)
{
    return x509_cert_span_out(cert, (cert != NULL) ? cert->signature_algorithm_oid : NULL,
                              (cert != NULL) ? (uint32_t)cert->signature_algorithm_oid_len : 0U, oid, oid_len);
}

/**
 * @brief Signature value (BIT STRING contents after the unused-bits octet).
 *
 * @param[in] cert X.509 certificate structure.
 * @param[out] sig Signature.
 * @param[in,out] sig_len Signature length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_get_signature(const x509_certificate_t *cert, const uint8_t **sig, uint32_t *sig_len)
{
    return x509_cert_span_out(cert, (cert != NULL) ? cert->signature : NULL,
                              (cert != NULL) ? cert->signature_len : 0U, sig, sig_len);
}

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
                                                            const uint8_t **key, uint32_t *key_len)
{
    if(cert == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(cert->parsed == 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    if((alg_oid != NULL) && (alg_oid_len != NULL)) {
        *alg_oid = cert->public_key_algorithm_oid;
        *alg_oid_len = cert->public_key_algorithm_oid_len;
    }
    if((key != NULL) && (key_len != NULL)) {
        *key = cert->public_key;
        *key_len = cert->public_key_len;
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Authority / Subject Key Identifier octets; NOXTLS_RETURN_FAILED when absent.
 *
 * @param[in] cert X.509 certificate structure.
 * @param[out] kid Kid.
 * @param[in,out] kid_len Kid length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_get_authority_key_id(const x509_certificate_t *cert, const uint8_t **kid, uint32_t *kid_len)
{
    return x509_cert_span_out(cert, (cert != NULL) ? cert->authority_key_id : NULL,
                              (cert != NULL) ? (uint32_t)cert->authority_key_id_len : 0U, kid, kid_len);
}

/**
 * @brief Handle X.509 certificate get subject key id.
 *
 * @param[in] cert X.509 certificate structure.
 * @param[out] kid Kid.
 * @param[in,out] kid_len Kid length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_get_subject_key_id(const x509_certificate_t *cert, const uint8_t **kid, uint32_t *kid_len)
{
    return x509_cert_span_out(cert, (cert != NULL) ? cert->subject_key_id : NULL,
                              (cert != NULL) ? (uint32_t)cert->subject_key_id_len : 0U, kid, kid_len);
}

/**
 * @brief Read the SubjectPublicKeyInfo algorithm OID from certificate DER without parsing it.
 *
 * Certificate -> TBSCertificate -> [version] serial signature issuer validity subject ->
 * SubjectPublicKeyInfo -> AlgorithmIdentifier -> OID. Constant small stack, no heap.
 *
 * @param[in] der Certificate DER.
 * @param[in] der_len Length of @p der.
 * @param[out] oid OID contents (points into @p der).
 * @param[out] oid_len Length of @p oid.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL or NOXTLS_RETURN_CERT_PARSE_FAILED.
 */
noxtls_return_t noxtls_x509_der_get_spki_algorithm(const uint8_t *der, uint32_t der_len,
                                                   const uint8_t **oid, uint32_t *oid_len)
{
    const uint8_t *p = der;
    const uint8_t *body = NULL;
    uint32_t body_len = 0U;
    const uint8_t *val = NULL;
    uint32_t val_len = 0U;
    const uint8_t *tbs_end = NULL;
    uint8_t tag = 0U;
    uint32_t field = 0U;

    if((der == NULL) || (oid == NULL) || (oid_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *oid = NULL;
    *oid_len = 0U;
    if(asn1_get_tlv_span(&p, &der[der_len], 0x30U, &body, &body_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_CERT_PARSE_FAILED;
    }
    if(asn1_get_tlv_span(&body, &body[body_len], 0x30U, &val, &val_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_CERT_PARSE_FAILED;
    }
    p = val;
    tbs_end = &val[val_len];
    if(((uintptr_t)p < (uintptr_t)tbs_end) && (*p == 0xA0U)) {
        if(asn1_get_any_tlv(&p, tbs_end, &tag, &val, &val_len) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_CERT_PARSE_FAILED;
        }
    }
    /* serialNumber, signature, issuer, validity, subject */
    for(field = 0U; field < 5U; field += 1U) {
        if(asn1_get_any_tlv(&p, tbs_end, &tag, &val, &val_len) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_CERT_PARSE_FAILED;
        }
    }
    noxtls_return_t span_rc = asn1_get_tlv_span(&p, tbs_end, 0x30U, &val, &val_len);
    if(span_rc == NOXTLS_RETURN_SUCCESS) {
        span_rc = asn1_get_tlv_span(&val, &val[val_len], 0x30U, &body, &body_len);
    }
    if(span_rc == NOXTLS_RETURN_SUCCESS) {
        span_rc = asn1_get_oid_span(&body, &body[body_len], oid, oid_len);
    }
    if(span_rc != NOXTLS_RETURN_SUCCESS) {
        *oid = NULL;
        *oid_len = 0U;
        return NOXTLS_RETURN_CERT_PARSE_FAILED;
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Parse X.509 certificate from PEM format
 *
 * This function parses an X.509 certificate from a PEM encoded buffer.
 *
 * @param[in] cert The certificate to parse.
 * @param[in] data The PEM encoded buffer to parse.
 * @param[in] len The length of the PEM encoded buffer.
 * @return The return code of the function.
 */
noxtls_return_t noxtls_x509_certificate_parse_pem(x509_certificate_t *cert, const uint8_t *data, uint32_t len)
{
    uint8_t *der_data = NULL;
    uint32_t der_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((cert == NULL) || (data == NULL) || (len == 0U)) {
        return NOXTLS_RETURN_NULL;
    }
    if(len > X509_MAX_CERT_PEM_SIZE) {
        return NOXTLS_RETURN_CERT_PARSE_FAILED;
    }

    /* Allocate buffer for DER data */
    der_data = (uint8_t*)NOXTLS_MALLOC(len);
    if(der_data == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }

    /* Convert PEM to DER */
    rc = noxtls_certificate_pem_to_der(data, len, der_data, &der_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_free(der_data);
        return rc;
    }

    /* Parse DER */
    rc = noxtls_x509_certificate_parse_der(cert, der_data, der_len);

    (void)noxtls_free(der_data);

    return rc;
}

/**
 * @brief Load X.509 certificate from file
 *
 * This function loads an X.509 certificate from a file.
 *
 * @param[in] cert The certificate to load.
 * @param[in] filename The name of the file to load the certificate from.
 * @return The return code of the function.
 */
noxtls_return_t noxtls_x509_certificate_load_file(x509_certificate_t *cert, const uint8_t *filename)
{
#if !NOXTLS_HAVE_FILE_IO
    if((cert == NULL) || (filename == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    (void)cert;
    (void)filename;
    return NOXTLS_RETURN_FAILED;
#else
    uint8_t *data = NULL;
    uint32_t len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((cert == NULL) || (filename == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    rc = x509_load_file_bounded(filename, X509_MAX_CERT_SIZE, 0, &data, &len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    /* Try DER first, then PEM */
    rc = noxtls_x509_certificate_parse_der(cert, data, len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        /* If DER parsing failed, try PEM */
        noxtls_return_t pem_rc = noxtls_x509_certificate_parse_pem(cert, data, len);
        if(pem_rc == NOXTLS_RETURN_SUCCESS) {
            rc = NOXTLS_RETURN_SUCCESS;
        } else {
            /* Both failed - return the DER error as it's more specific */
            rc = NOXTLS_RETURN_BAD_DATA;
        }
    }

    (void)noxtls_free(data);

    return rc;
#endif
}

/**
 * @brief Map signature algorithm OID to hash algorithm and signature type
 * @internal
 *
 * @param[in] sig_oid Signature algorithm OID
 * @param[in] sig_oid_len OID length
 * @param[in,out] hash_algo Output hash algorithm
 * @param[in,out] is_rsa Output: 1 if RSA, 0 if ECDSA, 2 if ML-DSA, 3 if SLH-DSA
 * @return NOXTLS_RETURN_SUCCESS on success
 */
static noxtls_return_t noxtls_x509_map_signature_algorithm(const uint8_t *sig_oid, uint32_t sig_oid_len,
                                                      noxtls_hash_algos_t *hash_algo, int *is_rsa)
{
    /* Common signature algorithm OIDs */
    /* sha256WithRSAEncryption: 1.2.840.113549.1.1.11 */
    const uint8_t oid_sha256_rsa[] = {0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x0BU};

    /* sha384WithRSAEncryption: 1.2.840.113549.1.1.12 */
    const uint8_t oid_sha384_rsa[] = {0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x0CU};

    /* sha512WithRSAEncryption: 1.2.840.113549.1.1.13 */
    const uint8_t oid_sha512_rsa[] = {0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x0DU};

    /* ecdsa-with-SHA256: 1.2.840.10045.4.3.2 */
    const uint8_t oid_ecdsa_sha256[] = {0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x04U, 0x03U, 0x02U};

    /* ecdsa-with-SHA384: 1.2.840.10045.4.3.3 */
    const uint8_t oid_ecdsa_sha384[] = {0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x04U, 0x03U, 0x03U};

    /* ecdsa-with-SHA512: 1.2.840.10045.4.3.4 */
    const uint8_t oid_ecdsa_sha512[] = {0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x04U, 0x03U, 0x04U};

    /* ml-dsa-44 / 65 / 87 (private-use parser mapping for PQ cert experiments) */
    const uint8_t oid_mldsa44[] = {0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x03U, 0x11U};
    const uint8_t oid_mldsa65[] = {0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x03U, 0x12U};
    const uint8_t oid_mldsa87[] = {0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x03U, 0x13U};

    if((sig_oid == NULL) || (hash_algo == NULL) || (is_rsa == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    if((size_t)(sig_oid_len) == sizeof(oid_sha256_rsa)) {
        if(noxtls_ct_memcmp(sig_oid, oid_sha256_rsa, (size_t)sig_oid_len) == 0) {
            *hash_algo = NOXTLS_HASH_SHA_256;
            *is_rsa = 1;
            return NOXTLS_RETURN_SUCCESS;
        }
    }
    if((size_t)(sig_oid_len) == sizeof(oid_sha384_rsa)) {
        if(noxtls_ct_memcmp(sig_oid, oid_sha384_rsa, (size_t)sig_oid_len) == 0) {
            *hash_algo = NOXTLS_HASH_SHA_384;
            *is_rsa = 1;
            return NOXTLS_RETURN_SUCCESS;
        }
    }
    if((size_t)(sig_oid_len) == sizeof(oid_sha512_rsa)) {
        if(noxtls_ct_memcmp(sig_oid, oid_sha512_rsa, (size_t)sig_oid_len) == 0) {
            *hash_algo = NOXTLS_HASH_SHA_512;
            *is_rsa = 1;
            return NOXTLS_RETURN_SUCCESS;
        }
    }
    if((size_t)(sig_oid_len) == sizeof(oid_ecdsa_sha256)) {
        if(noxtls_ct_memcmp(sig_oid, oid_ecdsa_sha256, (size_t)sig_oid_len) == 0) {
            *hash_algo = NOXTLS_HASH_SHA_256;
            *is_rsa = 0;
            return NOXTLS_RETURN_SUCCESS;
        }
    }
    if((size_t)(sig_oid_len) == sizeof(oid_ecdsa_sha384)) {
        if(noxtls_ct_memcmp(sig_oid, oid_ecdsa_sha384, (size_t)sig_oid_len) == 0) {
            *hash_algo = NOXTLS_HASH_SHA_384;
            *is_rsa = 0;
            return NOXTLS_RETURN_SUCCESS;
        }
    }
    if((size_t)(sig_oid_len) == sizeof(oid_ecdsa_sha512)) {
        if(noxtls_ct_memcmp(sig_oid, oid_ecdsa_sha512, (size_t)sig_oid_len) == 0) {
            *hash_algo = NOXTLS_HASH_SHA_512;
            *is_rsa = 0;
            return NOXTLS_RETURN_SUCCESS;
        }
    }

    {
        int mldsa_match = 0;
        if((size_t)(sig_oid_len) == sizeof(oid_mldsa44)) {
            if(noxtls_ct_memcmp(sig_oid, oid_mldsa44, (size_t)sig_oid_len) == 0) {
                mldsa_match = 1;
            }
        }
        if(mldsa_match == 0) {
            if((size_t)(sig_oid_len) == sizeof(oid_mldsa65)) {
                if(noxtls_ct_memcmp(sig_oid, oid_mldsa65, (size_t)sig_oid_len) == 0) {
                    mldsa_match = 1;
                }
            }
        }
        if(mldsa_match == 0) {
            if((size_t)(sig_oid_len) == sizeof(oid_mldsa87)) {
                if(noxtls_ct_memcmp(sig_oid, oid_mldsa87, (size_t)sig_oid_len) == 0) {
                    mldsa_match = 1;
                }
            }
        }
        if(mldsa_match != 0) {
            *hash_algo = NOXTLS_HASH_SHA_512;
            *is_rsa = 2;
            return NOXTLS_RETURN_SUCCESS;
        }
    }
#if NOXTLS_FEATURE_SLH_DSA
    {
        noxtls_slhdsa_param_t slhdsa_param = NOXTLS_SLHDSA_NONE;
        if(noxtls_x509_slhdsa_param_from_oid(sig_oid, sig_oid_len, &slhdsa_param) == NOXTLS_RETURN_SUCCESS) {
            *hash_algo = NOXTLS_HASH_SHA_512;
            *is_rsa = 3;
            return NOXTLS_RETURN_SUCCESS;
        }
    }
#endif
#if NOXTLS_FEATURE_FALCON
    const uint8_t oid_falcon512[] = {0x2BU, 0xCEU, 0x0FU, 0x03U, 0x06U};
    const uint8_t oid_falcon1024[] = {0x2BU, 0xCEU, 0x0FU, 0x03U, 0x07U};

    {
        int falcon_oid_match = 0;
        if((size_t)(sig_oid_len) == sizeof(oid_falcon512)) {
            falcon_oid_match = (noxtls_ct_memcmp(sig_oid, oid_falcon512, (size_t)sig_oid_len) == 0) ? 1 : 0;
        }
        if(falcon_oid_match == 0) {
            if((size_t)(sig_oid_len) == sizeof(oid_falcon1024)) {
                falcon_oid_match = (noxtls_ct_memcmp(sig_oid, oid_falcon1024, (size_t)sig_oid_len) == 0) ? 1 : 0;
            }
        }
        if(falcon_oid_match != 0) {
            *hash_algo = NOXTLS_HASH_SHA_512;
            *is_rsa = 4;
            return NOXTLS_RETURN_SUCCESS;
        }
    }
#endif

    return NOXTLS_RETURN_INVALID_ALGORITHM;
}

/**
 * @brief RFC 5929 tls-server-end-point: return hash algorithm for hashing the server certificate.
 * @internal
 *
 * This function returns the hash algorithm for hashing the server certificate.
 * RFC 5929 tls-server-end-point: return hash algorithm for hashing the server certificate.
 * If cert's signatureAlgorithm uses MD5 or SHA-1, use SHA-256; else use the cert's hash.
 *
 * @param[in] sig_oid The certificate to get the channel binding hash algorithm for.
 * @param[out] sig_oid_len The hash algorithm to use for the channel binding.
 * @return The return code of the function.
 */
static noxtls_hash_algos_t x509_channel_binding_hash_from_oid(const uint8_t *sig_oid, uint32_t sig_oid_len)
{
    noxtls_hash_algos_t mapped = NOXTLS_HASH_SHA_256;
    int is_rsa = 0;

    if(sig_oid == NULL) {
        return NOXTLS_HASH_SHA_256;
    }
    /* RFC 5929 §4.1: if signature uses MD5 or SHA-1, use SHA-256 */
    /* md5WithRSAEncryption 1.2.840.113549.1.1.4 */
    static const uint8_t oid_md5_rsa[] = {0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x04U};

    /* sha1WithRSAEncryption 1.2.840.113549.1.1.5 */
    static const uint8_t oid_sha1_rsa[] = {0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x05U};

    /* ecdsa-with-SHA1 1.2.840.10045.4.1 */
    static const uint8_t oid_ecdsa_sha1[] = {0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x04U, 0x01U};

    int weak_hash = oid_equal(sig_oid, sig_oid_len, oid_md5_rsa, (uint32_t)sizeof(oid_md5_rsa));
    if(weak_hash == 0) {
        weak_hash = oid_equal(sig_oid, sig_oid_len, oid_sha1_rsa, (uint32_t)sizeof(oid_sha1_rsa));
    }
    if(weak_hash == 0) {
        weak_hash = oid_equal(sig_oid, sig_oid_len, oid_ecdsa_sha1, (uint32_t)sizeof(oid_ecdsa_sha1));
    }
    if(weak_hash != 0) {
        return NOXTLS_HASH_SHA_256;
    }
    if(noxtls_x509_map_signature_algorithm(sig_oid, sig_oid_len, &mapped, &is_rsa) == NOXTLS_RETURN_SUCCESS) {
        return mapped;
    }
    return NOXTLS_HASH_SHA_256;
}

/**
 * @brief RFC 5929 tls-server-end-point: get hash algorithm for hashing the server certificate. MD5/SHA-1 to SHA-256; else cert's signature hash.
 *
 * @param[in] cert X.509 certificate structure.
 * @param[in,out] hash_algo Hash algorithm identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_get_channel_binding_hash_algo(const x509_certificate_t *cert, noxtls_hash_algos_t *hash_algo)
{
    if((cert == NULL) || (hash_algo == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *hash_algo = x509_channel_binding_hash_from_oid(cert->signature_algorithm_oid, cert->signature_algorithm_oid_len);
#if NOXTLS_FEATURE_RSA && NOXTLS_FEATURE_X509_RSASSA_PSS
    /* RSASSA-PSS names its hash in the parameters, not in the OID. */
    if(x509_oid_is_rsassa_pss(cert->signature_algorithm_oid, cert->signature_algorithm_oid_len) != 0) {
        x509_channel_binding_pss(cert->raw_data, cert->raw_data_len, hash_algo);
    }
#endif
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief RFC 5929 tls-server-end-point hash algorithm straight from certificate DER.
 *
 * Reads the outer signatureAlgorithm OID with a small ASN.1 walk (no parse, no heap) so the
 * channel binding stays available after the parsed peer certificate was released.
 *
 * @param[in] der Certificate DER.
 * @param[in] der_len Length of @p der.
 * @param[out] hash_algo Hash algorithm (same rules as noxtls_x509_get_channel_binding_hash_algo()).
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL or NOXTLS_RETURN_CERT_PARSE_FAILED.
 */
noxtls_return_t noxtls_x509_der_get_channel_binding_hash_algo(const uint8_t *der, uint32_t der_len,
                                                              noxtls_hash_algos_t *hash_algo)
{
    const uint8_t *p = der;
    const uint8_t *body = NULL;
    uint32_t body_len = 0U;
    const uint8_t *val = NULL;
    uint32_t val_len = 0U;
    const uint8_t *oid = NULL;
    uint32_t oid_len = 0U;
    uint8_t tag = 0U;

    if((der == NULL) || (hash_algo == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(asn1_get_tlv_span(&p, &der[der_len], 0x30U, &body, &body_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_CERT_PARSE_FAILED;
    }
    {
        const uint8_t *body_end = &body[body_len];
        /* Skip the TBSCertificate, then read signatureAlgorithm.algorithm. */
        if((asn1_get_any_tlv(&body, body_end, &tag, &val, &val_len) != NOXTLS_RETURN_SUCCESS) ||
           (tag != 0x30U)) {
            return NOXTLS_RETURN_CERT_PARSE_FAILED;
        }
        if(asn1_get_tlv_span(&body, body_end, 0x30U, &val, &val_len) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_CERT_PARSE_FAILED;
        }
        if(asn1_get_oid_span(&val, &val[val_len], &oid, &oid_len) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_CERT_PARSE_FAILED;
        }
    }
    *hash_algo = x509_channel_binding_hash_from_oid(oid, oid_len);
#if NOXTLS_FEATURE_RSA && NOXTLS_FEATURE_X509_RSASSA_PSS
    if(x509_oid_is_rsassa_pss(oid, oid_len) != 0) {
        x509_channel_binding_pss(der, der_len, hash_algo);
    }
#endif
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Map curve OID to ecc_curve_t (for noxtls_x509 API)
 * @internal
 *
 * This function maps a curve OID to an ecc_curve_t.
 *
 * @param[in] curve_oid The OID to map.
 * @param[in] curve_oid_len The length of the OID.
 * @param[out] curve_type The curve type to map to.
 * @return The return code of the function.
 */
static noxtls_return_t noxtls_x509_ecc_curve_from_oid(const uint8_t *curve_oid, uint32_t curve_oid_len, ecc_curve_t *curve_type)
{
    /* Curve OIDs local to this function (Rule 8.9). */
    /* ECC curve OIDs (DER) for noxtls_x509 helpers */
    static const uint8_t noxtls_x509_oid_secp192r1[] = {0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x03U, 0x01U, 0x01U};
    static const uint8_t noxtls_x509_oid_secp224r1[] = {0x2BU, 0x81U, 0x04U, 0x00U, 0x21U};
    static const uint8_t noxtls_x509_oid_secp256r1[] = {0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x03U, 0x01U, 0x07U};
    static const uint8_t noxtls_x509_oid_secp384r1[] = {0x2BU, 0x81U, 0x04U, 0x00U, 0x22U};
    static const uint8_t noxtls_x509_oid_secp521r1[] = {0x2BU, 0x81U, 0x04U, 0x00U, 0x23U};
    static const uint8_t noxtls_x509_oid_bp256r1[] = {0x2BU, 0x24U, 0x03U, 0x03U, 0x02U, 0x08U, 0x01U, 0x01U, 0x07U};
    static const uint8_t noxtls_x509_oid_bp384r1[] = {0x2BU, 0x24U, 0x03U, 0x03U, 0x02U, 0x08U, 0x01U, 0x01U, 0x0BU};
    static const uint8_t noxtls_x509_oid_bp512r1[] = {0x2BU, 0x24U, 0x03U, 0x03U, 0x02U, 0x08U, 0x01U, 0x01U, 0x0DU};
    static const uint8_t noxtls_x509_oid_secp192k1[] = {0x2BU, 0x81U, 0x04U, 0x00U, 0x1FU};
    static const uint8_t noxtls_x509_oid_secp224k1[] = {0x2BU, 0x81U, 0x04U, 0x00U, 0x20U};
    static const uint8_t noxtls_x509_oid_secp256k1[] = {0x2BU, 0x81U, 0x04U, 0x00U, 0x0AU};

    static const struct {
        const uint8_t *curve_oid;
        uint32_t curve_oid_len;
        ecc_curve_t curve;
    } map[] = {
        { noxtls_x509_oid_secp192r1, (uint32_t)sizeof(noxtls_x509_oid_secp192r1), NOXTLS_ECC_SECP192R1 },
        { noxtls_x509_oid_secp224r1, (uint32_t)sizeof(noxtls_x509_oid_secp224r1), NOXTLS_ECC_SECP224R1 },
        { noxtls_x509_oid_secp256r1, (uint32_t)sizeof(noxtls_x509_oid_secp256r1), NOXTLS_ECC_SECP256R1 },
        { noxtls_x509_oid_secp384r1, (uint32_t)sizeof(noxtls_x509_oid_secp384r1), NOXTLS_ECC_SECP384R1 },
        { noxtls_x509_oid_secp521r1, (uint32_t)sizeof(noxtls_x509_oid_secp521r1), NOXTLS_ECC_SECP521R1 },
        { noxtls_x509_oid_bp256r1, (uint32_t)sizeof(noxtls_x509_oid_bp256r1), NOXTLS_ECC_BP256R1 },
        { noxtls_x509_oid_bp384r1, (uint32_t)sizeof(noxtls_x509_oid_bp384r1), NOXTLS_ECC_BP384R1 },
        { noxtls_x509_oid_bp512r1, (uint32_t)sizeof(noxtls_x509_oid_bp512r1), NOXTLS_ECC_BP512R1 },
        { noxtls_x509_oid_secp192k1, (uint32_t)sizeof(noxtls_x509_oid_secp192k1), NOXTLS_ECC_SECP192K1 },
        { noxtls_x509_oid_secp224k1, (uint32_t)sizeof(noxtls_x509_oid_secp224k1), NOXTLS_ECC_SECP224K1 },
        { noxtls_x509_oid_secp256k1, (uint32_t)sizeof(noxtls_x509_oid_secp256k1), NOXTLS_ECC_SECP256K1 },
    };
    uint32_t i = 0U;

    if((curve_oid == NULL) || (curve_type == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(curve_oid_len == 0U) {
        *curve_type = NOXTLS_ECC_SECP256R1; /* default */
        return NOXTLS_RETURN_SUCCESS;
    }
    for(i = 0U; i < (uint32_t)(sizeof(map) / sizeof(map[0])); i += 1U) {
        {
            int oid_map_match = 0;
            if(curve_oid_len == map[i].curve_oid_len) {
                oid_map_match = (noxtls_ct_memcmp(curve_oid, map[i].curve_oid, (size_t)curve_oid_len) == 0) ? 1 : 0;
            }
            if(oid_map_match != 0) {
                *curve_type = map[i].curve;
                return NOXTLS_RETURN_SUCCESS;
            }
        }
    }
    return NOXTLS_RETURN_INVALID_ALGORITHM;
}

/**
 * @brief Infer ecc_curve_t from public key length (uncompressed 0x04 || X || Y)
 * @internal
 *
 * This function infers the ecc_curve_t from the public key length.
 *
 * @param[in] pubkey_len The length of the public key.
 * @param[out] curve_type The curve type to infer.
 * @return The return code of the function.
 */
static noxtls_return_t noxtls_x509_ecc_curve_from_pubkey_len(uint32_t pubkey_len, ecc_curve_t *curve_type)
{
    if(curve_type == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(pubkey_len == 49U) {   /* 0x04U || 24-byte X || 24-byte Y */
        *curve_type = NOXTLS_ECC_SECP192R1;
        return NOXTLS_RETURN_SUCCESS;
    }
    if(pubkey_len == 57U) {   /* 0x04U || 28-byte X || 28-byte Y */
        *curve_type = NOXTLS_ECC_SECP224R1;
        return NOXTLS_RETURN_SUCCESS;
    }
    if(pubkey_len == 65U) {
        *curve_type = NOXTLS_ECC_SECP256R1;
        return NOXTLS_RETURN_SUCCESS;
    }
    if(pubkey_len == 97U) {
        *curve_type = NOXTLS_ECC_SECP384R1;
        return NOXTLS_RETURN_SUCCESS;
    }
    if(pubkey_len == 129U) {  /* 0x04U || 64-byte X || 64-byte Y */
        *curve_type = NOXTLS_ECC_BP512R1;
        return NOXTLS_RETURN_SUCCESS;
    }
    if(pubkey_len == 133U) {
        *curve_type = NOXTLS_ECC_SECP521R1;
        return NOXTLS_RETURN_SUCCESS;
    }
    return NOXTLS_RETURN_INVALID_PARAM;
}

/**
 * @brief Validate ECC public key bytes
 * @internal
 *
 * This function validates the ECC public key bytes.
 *
 * @param[in] pubkey The public key to validate.
 * @param[in] pubkey_len The length of the public key.
 * @param[in] curve_oid The OID of the curve.
 * @param[in] curve_oid_len The length of the OID of the curve.
 * @return The return code of the function.
 */
static noxtls_return_t noxtls_x509_validate_ecc_public_key_bytes(const uint8_t *pubkey,
                                                                 uint32_t pubkey_len,
                                                                 const uint8_t *curve_oid,
                                                                 uint32_t curve_oid_len)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    ecc_curve_t curve_type = NOXTLS_ECC_SECP256R1;
    ecc_curve_params_t curve;
    ecc_point_t point;
    uint32_t coord_size = 0U;

    if((pubkey == NULL) || (pubkey_len == 0U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    if(curve_oid_len > 0U) {
        rc = noxtls_x509_ecc_curve_from_oid(curve_oid, curve_oid_len, &curve_type);
    } else {
        /* MISRA 15.7: final else path */
        rc = noxtls_x509_ecc_curve_from_pubkey_len(pubkey_len, &curve_type);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    rc = noxtls_ecc_curve_init(&curve, curve_type);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    coord_size = curve.size;
    if((pubkey[0] != 0x04U) || (pubkey_len != (1U + (2U * coord_size)))) {
        (void)noxtls_ecc_curve_free(&curve);
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    noxtls_secure_zero((&point), sizeof(point));
    point.size = coord_size;
    noxtls_copy_u8((uint8_t *)(void *)(point.x), (size_t)coord_size, (const uint8_t *)(const void *)(&pubkey[1]), (size_t)coord_size);
    noxtls_copy_u8((uint8_t *)(void *)(point.y), (size_t)coord_size, (const uint8_t *)(const void *)(&pubkey[1U + coord_size]), (size_t)coord_size);

    rc = noxtls_ecc_point_validate_public(&point, &curve);
    (void)noxtls_ecc_curve_free(&curve);

    if(rc == NOXTLS_RETURN_NOT_ENOUGH_MEMORY) {
        return rc;  /* resource failure, not a malformed key */
    }
    return (rc == NOXTLS_RETURN_SUCCESS) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_INVALID_PARAM;
}

#if NOXTLS_FEATURE_RSA
/**
 * @brief Map a modulus length in bytes to a supported RSA key size (up to RSA_MAX_KEY_SIZE).
 * @internal
 *
 * @param[in] mod_len Mod length.
 * @param[in,out] key_size Key size.
 * @return NOXTLS_RETURN_SUCCESS or NOXTLS_RETURN_INVALID_PARAM.
 */
static noxtls_return_t x509_rsa_key_size(uint32_t mod_len, rsa_key_size_t *key_size)
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if((mod_len == X509_RSA_MODULUS_BYTES_1024) || (mod_len == X509_RSA_MODULUS_BYTES_2048) ||
       (mod_len == X509_RSA_MODULUS_BYTES_3072) || (mod_len == X509_RSA_MODULUS_BYTES_4096)) {
        *key_size = (rsa_key_size_t)(mod_len * 8U);
#if NOXTLS_RSA_MAX_KEY_SIZE > 4096U
    } else if(((mod_len == X509_RSA_MODULUS_BYTES_6144) || (mod_len == X509_RSA_MODULUS_BYTES_8192)) &&
              ((mod_len * 8U) <= RSA_MAX_KEY_SIZE)) {
        *key_size = (rsa_key_size_t)(mod_len * 8U);
#endif
    } else {
        rc = NOXTLS_RETURN_INVALID_PARAM;
    }
    return rc;
}

/**
 * @brief 1 when the certificate's public key is restricted to RSASSA-PSS (SPKI id-RSASSA-PSS).
 * @internal
 *
 * @param[in] cert X.509 certificate structure.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509_key_is_rsassa_pss(const x509_certificate_t *cert)
{
    static const uint8_t id_rsassa_pss[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x0AU };

    int matched = (cert->public_key_algorithm_oid != NULL) ? 1 : 0;
    if(matched != 0) {
        matched = (oid_equal(cert->public_key_algorithm_oid, (uint32_t)cert->public_key_algorithm_oid_len,
                    id_rsassa_pss, (uint32_t)sizeof(id_rsassa_pss)) != 0) ? 1 : 0;
    }
    return matched;
}

#if NOXTLS_FEATURE_X509_RSASSA_PSS
/**
 * @brief Verify an RSASSA-PSS signature of a Certificate or CertificateList with @p issuer's key.
 * @internal
 *
 * @param[in] der Complete signed structure (parameters are read from its signatureAlgorithm).
 * @param[in] der_len Length in bytes.
 * @param[in] issuer Issuer X.509 certificate.
 * @param[in] tbs Signed bytes.
 * @param[in] tbs_len To-be-signed length.
 * @param[in] signature Signature.
 * @param[in] signature_len Signature length.
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_FAILED for a bad signature, a missing RSA key or parameters the issuer key does not permit; NOXTLS_RETURN_INVALID_ALGORITHM for SHA-1 or unsupported parameters; NOXTLS_RETURN_BAD_DATA for malformed parameters.
 */
static noxtls_return_t x509_verify_rsassa_pss(const uint8_t *der, uint32_t der_len,
                                              const x509_certificate_t *issuer,
                                              const uint8_t *tbs, uint32_t tbs_len,
                                              const uint8_t *signature, uint32_t signature_len)
{
    x509_pss_params_t params;
    rsa_key_size_t key_size = RSA_2048_BIT;
    rsa_key_t rsa_key;
    const uint8_t *mod = NULL;
    uint32_t mod_len = 0U;
    noxtls_return_t rc = x509_pss_signature_params(der, der_len, &params);

    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    /* As for the PKCS#1 v1.5 schemes, SHA-1 (the ASN.1 default) is not accepted. */
    if((params.hash == NOXTLS_HASH_SHA1) || (params.mgf_hash == NOXTLS_HASH_SHA1)) {
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    if((issuer->rsa_modulus == NULL) || (issuer->rsa_exponent == NULL)) {
        return NOXTLS_RETURN_FAILED;
    }
    /* Parameter consistency with an id-RSASSA-PSS key that carries parameters. */
    if((x509_key_is_rsassa_pss(issuer) != 0) && (issuer->public_key_algorithm_params_present != 0U)) {
        x509_pss_params_t key_params;
        const uint8_t *p = &issuer->public_key_algorithm_oid[issuer->public_key_algorithm_oid_len];
        rc = x509_pss_params_parse(p, issuer->public_key, &key_params, NULL);
        if((rc != NOXTLS_RETURN_SUCCESS) || (key_params.hash != params.hash) ||
           (key_params.mgf_hash != params.mgf_hash) || (params.salt_len < key_params.salt_len)) {
            return NOXTLS_RETURN_FAILED;
        }
    }
    mod = issuer->rsa_modulus;
    mod_len = issuer->rsa_modulus_len;
    while((mod_len > 0U) && (mod[0] == 0U)) {
        mod = &mod[1];
        mod_len -= 1U;
    }
    rc = x509_rsa_key_size(mod_len, &key_size);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_rsa_key_init_public(&rsa_key, key_size, mod, mod_len,
                                        issuer->rsa_exponent, issuer->rsa_exponent_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_rsa_verify_pss_ex(&rsa_key, tbs, tbs_len, signature, signature_len,
                                      params.hash, params.mgf_hash, params.salt_len);
        (void)noxtls_rsa_key_free(&rsa_key);
    }
    return rc;
}

/**
 * @brief Verify an RSASSA-PSS signature of a signed structure shaped SEQUENCE { toBeSigned, signatureAlgorithm, ... } (Certificate, CertificateList, CertificationRequest, BasicOCSPResponse). The parameters are read from @p der.
 *
 * @param[in] der Input data buffer.
 * @param[in] der_len Length in bytes.
 * @param[in] issuer Issuer X.509 certificate.
 * @param[in] tbs To-be-signed.
 * @param[in] tbs_len To-be-signed length.
 * @param[in] signature Signature.
 * @param[in] signature_len Signature length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_internal_verify_pss(const uint8_t *der, uint32_t der_len,
                                                const x509_certificate_t *issuer,
                                                const uint8_t *tbs, uint32_t tbs_len,
                                                const uint8_t *signature, uint32_t signature_len)
{
    if((der == NULL) || (issuer == NULL) || (tbs == NULL) || (signature == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    return x509_verify_rsassa_pss(der, der_len, issuer, tbs, tbs_len, signature, signature_len);
}

/**
 * @brief Digest length of a hash RSASSA-PSS signing accepts, or 0.
 * @internal
 *
 * @param[in] hash_algo Hash algorithm identifier.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t x509_pss_sign_hash_len(noxtls_hash_algos_t hash_algo)
{
    uint32_t len = 0U;

    if(hash_algo == NOXTLS_HASH_SHA_256) {
        len = 32U;
#if NOXTLS_FEATURE_SHA384
    } else if(hash_algo == NOXTLS_HASH_SHA_384) {
        len = 48U;
#endif
#if NOXTLS_FEATURE_SHA512
    } else if(hash_algo == NOXTLS_HASH_SHA_512) {
        len = 64U;
#endif
    } else {
        /* MISRA 15.7: not offered for signing */
    }
    return len;
}

/**
 * @brief Write the id-RSASSA-PSS AlgorithmIdentifier for @p hash_algo (SHA-256/384/512, MGF1 with the same hash, salt length = digest length).
 *
 * @param[in] hash_algo Hash algorithm identifier.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @return The number of octets written, or 0.
 */
uint32_t noxtls_x509_internal_pss_algorithm(noxtls_hash_algos_t hash_algo, uint8_t *out, uint32_t out_max)
{
    /* SEQUENCE { id-RSASSA-PSS, { [0] SHA-2, [1] { id-mgf1, SHA-2 }, [2] saltLength } } */
    static const uint8_t tmpl[NOXTLS_X509_PSS_ALG_ID_LEN] = {
        0x30U, 0x41U, 0x06U, 0x09U, 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x0AU,
        0x30U, 0x34U,
        0xA0U, 0x0FU, 0x30U, 0x0DU, 0x06U, 0x09U, 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x02U, 0x01U,
        0x05U, 0x00U,
        0xA1U, 0x1CU, 0x30U, 0x1AU, 0x06U, 0x09U, 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x08U,
        0x30U, 0x0DU, 0x06U, 0x09U, 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x02U, 0x01U, 0x05U, 0x00U,
        0xA2U, 0x03U, 0x02U, 0x01U, 0x20U
    };
    uint32_t h_len = x509_pss_sign_hash_len(hash_algo);
    uint8_t arc = 1U;

    if((out == NULL) || (out_max < NOXTLS_X509_PSS_ALG_ID_LEN) || (h_len == 0U)) {
        return 0U;
    }
    if(h_len == 48U) {
        arc = 2U;
    } else if(h_len == 64U) {
        arc = 3U;
    } else {
        /* SHA-256 */
    }
    noxtls_copy_u8(out, (size_t)out_max, tmpl, sizeof(tmpl));
    out[29] = arc;
    out[59] = arc;
    out[66] = (uint8_t)h_len;
    return NOXTLS_X509_PSS_ALG_ID_LEN;
}

/**
 * @brief RSASSA-PSS sign with a DER or PEM RSA private key (salt length = digest length). A key restricted by id-RSASSA-PSS parameters refuses parameters it does not permit.
 *
 * @param[in] key Key.
 * @param[in] key_len Key length.
 * @param[in] data Input data buffer.
 * @param[in] data_len Length of the input data in bytes.
 * @param[in] hash_algo Hash algorithm identifier.
 * @param[in,out] signature Signature.
 * @param[in] signature_max Signature max.
 * @param[in,out] signature_len Signature length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_internal_sign_pss(const uint8_t *key, uint32_t key_len,
                                              const uint8_t *data, uint32_t data_len,
                                              noxtls_hash_algos_t hash_algo,
                                              uint8_t *signature, uint32_t signature_max,
                                              uint32_t *signature_len)
{
    x509_private_key_t pk;
    rsa_key_t rsa_key;
    uint32_t h_len = x509_pss_sign_hash_len(hash_algo);
    uint32_t n = signature_max;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((key == NULL) || (data == NULL) || (signature == NULL) || (signature_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *signature_len = 0U;
    if(h_len == 0U) {
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    (void)noxtls_x509_private_key_init(&pk);
    rc = noxtls_x509_private_key_parse_der(&pk, key, key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_x509_private_key_free(&pk);
        (void)noxtls_x509_private_key_init(&pk);
        rc = noxtls_x509_private_key_parse_pem(&pk, key, key_len);
    }
    if((rc == NOXTLS_RETURN_SUCCESS) && (pk.key_type != X509_PRIVATE_KEY_RSA)) {
        rc = NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    if((rc == NOXTLS_RETURN_SUCCESS) && (pk.rsa_pss_params_present != 0U) &&
       ((pk.rsa_pss_hash != hash_algo) || (pk.rsa_pss_mgf_hash != hash_algo) || (pk.rsa_pss_salt_len > h_len))) {
        rc = NOXTLS_RETURN_INVALID_ALGORITHM;  /* RFC 4055 3.3: outside the key's restrictions */
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_x509_private_key_to_rsa_key(&pk, &rsa_key);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            if(signature_max < rsa_key.key_bytes) {
                rc = NOXTLS_RETURN_FAILED;
            } else {
                rc = noxtls_rsa_sign_pss_ex(&rsa_key, data, data_len, signature, &n, hash_algo, hash_algo,
                                            h_len);
            }
            (void)noxtls_rsa_key_free(&rsa_key);
        }
    }
    (void)noxtls_x509_private_key_free(&pk);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        *signature_len = n;
    }
    return rc;
}
#endif /* NOXTLS_FEATURE_X509_RSASSA_PSS */
#endif /* NOXTLS_FEATURE_RSA */

/**
 * @brief Verify certificate signature
 *
 * This function verifies the signature of a certificate.
 *
 * @param[in] cert The certificate to verify the signature of.
 * @param[in] issuer The issuer of the certificate.
 * @return The return code of the function.
 */
noxtls_return_t noxtls_x509_certificate_verify_signature(const x509_certificate_t *cert, const x509_certificate_t *issuer)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
    int is_rsa = 0;
    uint8_t hash[64];  /* Max hash size (SHA-512) */

    if((cert == NULL) || (issuer == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    if((cert->parsed == 0U) || (issuer->parsed == 0U)) {
        CERT_DEBUG_PRINT("x509_certificate_verify_signature: certificate not parsed\n");
        cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED, cert, NULL, 0, 0);
        return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
    }

    if((cert->tbs_certificate == NULL) || (cert->tbs_certificate_len == 0U)) {
        CERT_DEBUG_PRINT("x509_certificate_verify_signature: TBSCertificate not available\n");
        cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED, cert, NULL, 0, 0);
        return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
    }

    if((cert->signature == NULL) || (cert->signature_len == 0U)) {
        CERT_DEBUG_PRINT("x509_certificate_verify_signature: signature not available\n");
        cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED, cert, NULL, 0, 0);
        return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
    }

#if NOXTLS_FEATURE_ED25519 || (NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3)
    {
        /* PureEdDSA over the DER TBSCertificate (RFC 8410 Section 6). */
        static const uint8_t oid_sig_ed25519[] = { 0x2BU, 0x65U, 0x70U };
        static const uint8_t oid_sig_ed448[] = { 0x2BU, 0x65U, 0x71U };
        int eddsa = 0;

        if(oid_equal(cert->signature_algorithm_oid, cert->signature_algorithm_oid_len,
                     oid_sig_ed25519, (uint32_t)sizeof(oid_sig_ed25519)) != 0) {
            eddsa = 1;
        } else if(oid_equal(cert->signature_algorithm_oid, cert->signature_algorithm_oid_len,
                            oid_sig_ed448, (uint32_t)sizeof(oid_sig_ed448)) != 0) {
            eddsa = 2;
        } else {
            /* MISRA 15.7: not an EdDSA signature */
        }
#if NOXTLS_FEATURE_ED25519
        if(eddsa == 1) {
            if((issuer->has_ed25519 == 0U) || (cert->signature_len != NOXTLS_ED25519_SIGNATURE_SIZE)) {
                cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED, cert, NULL, 0, 0);
                return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
            }
            rc = noxtls_ed25519_verify(issuer->ed25519_public_key, cert->tbs_certificate,
                                       cert->tbs_certificate_len, cert->signature);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED, cert, NULL, 0, 0);
                return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
            }
            return NOXTLS_RETURN_SUCCESS;
        }
#endif
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
        if(eddsa == 2) {
            if((issuer->has_ed448 == 0U) || (cert->signature_len != NOXTLS_ED448_SIGNATURE_SIZE)) {
                cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED, cert, NULL, 0, 0);
                return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
            }
            rc = noxtls_ed448_verify(issuer->ed448_public_key, cert->tbs_certificate,
                                     cert->tbs_certificate_len, cert->signature);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED, cert, NULL, 0, 0);
                return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
            }
            return NOXTLS_RETURN_SUCCESS;
        }
#endif
        if(eddsa != 0) {
            return NOXTLS_RETURN_INVALID_ALGORITHM;
        }
    }
#endif

#if NOXTLS_FEATURE_RSA && NOXTLS_FEATURE_X509_RSASSA_PSS
    if(x509_oid_is_rsassa_pss(cert->signature_algorithm_oid, cert->signature_algorithm_oid_len) != 0) {
        rc = x509_verify_rsassa_pss(cert->raw_data, cert->raw_data_len, issuer,
                                    cert->tbs_certificate, cert->tbs_certificate_len,
                                    cert->signature, cert->signature_len);
        if((rc == NOXTLS_RETURN_SUCCESS) || (rc == NOXTLS_RETURN_INVALID_ALGORITHM) ||
           (rc == NOXTLS_RETURN_NOT_ENOUGH_MEMORY)) {
            return rc;
        }
        cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED, cert, NULL, 0, 0);
        return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
    }
#endif

    /* Map signature algorithm OID to hash algorithm and signature type */
    rc = noxtls_x509_map_signature_algorithm(cert->signature_algorithm_oid, cert->signature_algorithm_oid_len,
                                     &hash_algo, &is_rsa);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        CERT_DEBUG_PRINT("x509_certificate_verify_signature: unsupported signature algorithm\n");
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }

    /* Hash the TBSCertificate (digests compiled out of this build are rejected below).
     * ML-DSA, SLH-DSA and Falcon (is_rsa >= 2) sign the TBSCertificate directly and need no digest. */
    if(is_rsa >= 2) {
        rc = NOXTLS_RETURN_SUCCESS;
    } else if(hash_algo == NOXTLS_HASH_SHA_256) {
        noxtls_sha_ctx_t sha_ctx;
        (void)noxtls_sha256_init(&sha_ctx, hash_algo);
        (void)noxtls_sha256_update(&sha_ctx, cert->tbs_certificate, cert->tbs_certificate_len);
        rc = noxtls_sha256_finish(&sha_ctx, hash);
#if NOXTLS_FEATURE_SHA384
    } else if(hash_algo == NOXTLS_HASH_SHA_384) {
        noxtls_sha512_ctx_t sha_ctx;
        (void)noxtls_sha512_init(&sha_ctx, hash_algo);
        (void)noxtls_sha512_update(&sha_ctx, cert->tbs_certificate, cert->tbs_certificate_len);
        rc = noxtls_sha512_finish(&sha_ctx, hash);
#endif
#if NOXTLS_FEATURE_SHA512
    } else if(hash_algo == NOXTLS_HASH_SHA_512) {
        noxtls_sha512_ctx_t sha_ctx;
        (void)noxtls_sha512_init(&sha_ctx, hash_algo);
        (void)noxtls_sha512_update(&sha_ctx, cert->tbs_certificate, cert->tbs_certificate_len);
        rc = noxtls_sha512_finish(&sha_ctx, hash);
#endif
    } else {
        /* MISRA 15.7: final else path */
        CERT_DEBUG_PRINT("x509_certificate_verify_signature: unsupported hash algorithm\n");
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }

    if(rc != NOXTLS_RETURN_SUCCESS) {
        CERT_DEBUG_PRINT("x509_certificate_verify_signature: failed to hash TBSCertificate\n");
        return rc;
    }

    /* Verify signature using issuer's public key */
    if(is_rsa == 1) {
#if NOXTLS_FEATURE_RSA
        /* RSA signature verification */
        int reject = ((issuer->rsa_modulus == NULL) ||
                      (issuer->rsa_exponent == NULL)) ? 1 : 0;
        if(reject == 0) {
            reject = (x509_key_is_rsassa_pss(issuer) != 0) ? 1 : 0;
        }
        if(reject != 0) {  /* RFC 4055: a PSS key makes only PSS signatures */
            CERT_DEBUG_PRINT("x509_certificate_verify_signature: issuer RSA public key not available\n");
            cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED, cert, NULL, 0, 0);
            return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
        }

        /* Determine RSA key size from normalized modulus length (skip ASN.1 INTEGER sign-padding 0x00). */
        const uint8_t *mod_ptr = issuer->rsa_modulus;
        uint32_t mod_len = (uint32_t)(issuer->rsa_modulus_len);
        const uint8_t *exp_ptr = issuer->rsa_exponent;
        uint32_t exp_len = (uint32_t)(issuer->rsa_exponent_len);
        uint32_t key_bytes = 0U;
        rsa_key_size_t key_size = RSA_2048_BIT;
        while((mod_len > 0U) && (mod_ptr[0] == 0U)) {
            mod_ptr = &mod_ptr[1];
            mod_len -= 1U;
        }
        while((exp_len > 0U) && (exp_ptr[0] == 0U)) {
            exp_ptr = &exp_ptr[1];
            exp_len -= 1U;
        }
        key_bytes = mod_len;
        if(x509_rsa_key_size(key_bytes, &key_size) != NOXTLS_RETURN_SUCCESS) {
            CERT_DEBUG_PRINT("x509_certificate_verify_signature: unsupported RSA key size\n");
            return NOXTLS_RETURN_INVALID_PARAM;
        }

        rsa_key_t rsa_key;
        /* Public-only key: no private buffers, e stored at its significant length. */
        rc = noxtls_rsa_key_init_public(&rsa_key, key_size, mod_ptr, mod_len, exp_ptr, exp_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }

        /* noxtls_rsa_verify hashes the message internally (PKCS#1 v1.5 DigestInfo check). */
        rc = noxtls_rsa_verify(&rsa_key,
                               cert->tbs_certificate,
                               cert->tbs_certificate_len,
                               cert->signature,
                               cert->signature_len,
                               hash_algo);
        (void)noxtls_rsa_key_free(&rsa_key);

        CERT_DEBUG_PRINT("x509_certificate_verify_signature: RSA signature verification %s\n",
                         (rc == NOXTLS_RETURN_SUCCESS) ? "SUCCESS" : "FAILED");

        if(rc != NOXTLS_RETURN_SUCCESS) {
            cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED, cert, NULL, 0, 0);
            return ((rc == NOXTLS_RETURN_FAILED) ? NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED : rc);
        }
        return NOXTLS_RETURN_SUCCESS;
#else
        /* RSA is compiled out of this build. */
        CERT_DEBUG_PRINT("x509_certificate_verify_signature: RSA not supported in this build\n");
        return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    }
    if(is_rsa == 2) {
#if NOXTLS_FEATURE_ML_DSA
        /* Pure ML-DSA (FIPS 204, RFC 9881): the signature covers the DER TBSCertificate itself,
         * with an empty context string, and the signature OID must name the issuer key's parameter set. */
        int sig_param = x509_oid_is_mldsa(cert->signature_algorithm_oid, cert->signature_algorithm_oid_len);
        if((sig_param == 0) || (issuer->has_mldsa == 0U) || (issuer->public_key_len == 0U) ||
           (issuer->mldsa_param == 0U) || ((int)issuer->mldsa_param != sig_param)) {
            cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED, cert, NULL, 0, 0);
            return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
        }
        rc = noxtls_mldsa_verify(issuer->mldsa_param,
                                 issuer->mldsa_public_key,
                                 cert->tbs_certificate, cert->tbs_certificate_len,
                                 cert->signature, cert->signature_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED, cert, NULL, 0, 0);
            return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
        }
        return NOXTLS_RETURN_SUCCESS;
#else
        return NOXTLS_RETURN_INVALID_ALGORITHM;
#endif
    }
    if(is_rsa == 3) {
#if NOXTLS_FEATURE_SLH_DSA
        noxtls_slhdsa_param_t sig_param = NOXTLS_SLHDSA_NONE;

        if(noxtls_x509_slhdsa_param_from_oid(cert->signature_algorithm_oid,
                                             cert->signature_algorithm_oid_len,
                                             &sig_param) != NOXTLS_RETURN_SUCCESS ||
           (issuer->has_slhdsa == 0U) ||
           issuer->public_key_len == 0U ||
           issuer->slhdsa_param != sig_param) {
            cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED, cert, NULL, 0, 0);
            return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
        }
        rc = noxtls_slhdsa_verify(sig_param,
                                  issuer->slhdsa_public_key,
                                  cert->tbs_certificate,
                                  cert->tbs_certificate_len,
                                  cert->signature,
                                  cert->signature_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED, cert, NULL, 0, 0);
            return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
        }
        return NOXTLS_RETURN_SUCCESS;
#else
        return NOXTLS_RETURN_INVALID_ALGORITHM;
#endif
    }
    if(is_rsa == 4) {
#if NOXTLS_FEATURE_FALCON
        int falcon_param = x509_oid_is_falcon(cert->signature_algorithm_oid, cert->signature_algorithm_oid_len);
        if(falcon_param == 0 ||
           (issuer->has_falcon == 0U) ||
           issuer->public_key_len == 0U ||
           issuer->falcon_param != (noxtls_falcon_param_t)falcon_param) {
            cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED, cert, NULL, 0, 0);
            return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
        }
        rc = noxtls_falcon_verify((noxtls_falcon_param_t)falcon_param,
                                  issuer->falcon_public_key,
                                  cert->tbs_certificate,
                                  cert->tbs_certificate_len,
                                  cert->signature,
                                  cert->signature_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED, cert, NULL, 0, 0);
            return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
        }
        return NOXTLS_RETURN_SUCCESS;
#else
        return NOXTLS_RETURN_INVALID_ALGORITHM;
#endif
    }
#if NOXTLS_FEATURE_ECDSA
    {
        /* ECDSA signature verification */
        if((issuer->ecc_public_key == NULL) || (issuer->ecc_public_key_len == 0U)) {
            CERT_DEBUG_PRINT("x509_certificate_verify_signature: issuer ECC public key not available\n");
            cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED, cert, NULL, 0, 0);
            return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
        }

        /* Determine curve from issuer's public key */
        ecc_curve_t curve_type = NOXTLS_ECC_SECP256R1;
        if(issuer->ecc_curve_oid_len > 0U) {
            if(noxtls_x509_ecc_curve_from_oid(issuer->ecc_curve_oid, issuer->ecc_curve_oid_len, &curve_type) != NOXTLS_RETURN_SUCCESS) {
                CERT_DEBUG_PRINT("x509_certificate_verify_signature: unsupported ECC curve\n");
                return NOXTLS_RETURN_INVALID_ALGORITHM;
            }
        } else {
            /* MISRA 15.7: final else path */
            if(noxtls_x509_ecc_curve_from_pubkey_len(issuer->ecc_public_key_len, &curve_type) != NOXTLS_RETURN_SUCCESS) {
                CERT_DEBUG_PRINT("x509_certificate_verify_signature: cannot determine ECC curve\n");
                return NOXTLS_RETURN_INVALID_ALGORITHM;
            }
        }

        ecc_key_t ecc_key;
        rc = noxtls_ecc_key_init(&ecc_key, curve_type);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }

        /* Decode ECC public key point (uncompressed format: 0x04 || X || Y) */
        if(issuer->ecc_public_key[0] != 0x04U) {
            CERT_DEBUG_PRINT("x509_certificate_verify_signature: unsupported ECC point format\n");
            (void)noxtls_ecc_key_free(&ecc_key);
            return NOXTLS_RETURN_INVALID_PARAM;
        }

        uint32_t coord_size = (uint32_t)(ecc_key.curve->size);
        if(issuer->ecc_public_key_len != (1U + (2U * coord_size))) {
            CERT_DEBUG_PRINT("x509_certificate_verify_signature: invalid ECC public key length\n");
            (void)noxtls_ecc_key_free(&ecc_key);
            return NOXTLS_RETURN_INVALID_PARAM;
        }

        noxtls_copy_u8((uint8_t *)(void *)(ecc_key.Q.x), (size_t)coord_size, (const uint8_t *)(const void *)(&issuer->ecc_public_key[1]), (size_t)coord_size);
        noxtls_copy_u8((uint8_t *)(void *)(ecc_key.Q.y), (size_t)coord_size, (const uint8_t *)(const void *)(&issuer->ecc_public_key[1U + coord_size]), (size_t)coord_size);
        ecc_key.Q.size = coord_size;
        if(noxtls_ecc_point_validate_public(&ecc_key.Q, ecc_key.curve) != NOXTLS_RETURN_SUCCESS) {
            CERT_DEBUG_PRINT("x509_certificate_verify_signature: invalid issuer ECC public key\n");
            (void)noxtls_ecc_key_free(&ecc_key);
            return NOXTLS_RETURN_INVALID_PARAM;
        }

        /* Parse ECDSA signature: DER SEQUENCE of two INTEGERs (r, s), strictly canonical. */
        /* DER INTEGERs carry a 0x00 sign octet when the top bit is set, so r/s can be one octet
         * longer than the field (two for secp224k1, whose order exceeds its field); with
         * ECC_MAX_KEY_SIZE derived from the enabled curves the buffers need that headroom. */
        uint8_t r[ECC_MAX_KEY_SIZE + 2U];
        uint32_t r_len = (uint32_t)sizeof(r);
        uint8_t s[ECC_MAX_KEY_SIZE + 2U];
        uint32_t s_len = (uint32_t)sizeof(s);

        CERT_DEBUG_PRINT("x509_certificate_verify_signature: signature_len=%u first_byte=0x%02x (expect 0x30 SEQUENCE)\n",
            (uint32_t)cert->signature_len, cert->signature_len > 0U ? cert->signature[0] : 0);
        if(x509_ecdsa_sig_parse_strict(cert->signature, cert->signature_len, r, &r_len, s, &s_len) != NOXTLS_RETURN_SUCCESS) {
            CERT_DEBUG_PRINT("x509_certificate_verify_signature: invalid or non-canonical ECDSA signature encoding\n");
            (void)noxtls_ecc_key_free(&ecc_key);
            return NOXTLS_RETURN_BAD_DATA;
        }

        /* Create ECDSA signature structure */
        ecdsa_signature_t ecdsa_sig;
        ecdsa_sig.size = coord_size;
        noxtls_secure_zero((ecdsa_sig.r), (size_t)ECC_MAX_KEY_SIZE);
        noxtls_secure_zero((ecdsa_sig.s), (size_t)ECC_MAX_KEY_SIZE);

        /* Copy r and s, handling leading zeros */
        if(r_len <= coord_size) {
            noxtls_copy_u8((uint8_t *)(void *)(&ecdsa_sig.r[coord_size - r_len]), (size_t)r_len, (const uint8_t *)(const void *)(r), (size_t)r_len);
        } else {
            /* Skip leading zero padding if r is longer than expected. */
            uint32_t skip = (uint32_t)(r_len - coord_size);
            uint32_t i = 0U;
            for(i = 0U; i < skip; i += 1U) {
                if(r[i] != 0U) {
                    /* r is too large (non-zero overflow prefix). */
                    (void)noxtls_ecc_key_free(&ecc_key);
                    return NOXTLS_RETURN_BAD_DATA;
                }
            }
            noxtls_copy_u8((uint8_t *)(void *)(ecdsa_sig.r), (size_t)coord_size, (const uint8_t *)(const void *)(&r[skip]), (size_t)coord_size);
        }

        if(s_len <= coord_size) {
            noxtls_copy_u8((uint8_t *)(void *)(&ecdsa_sig.s[coord_size - s_len]), (size_t)s_len, (const uint8_t *)(const void *)(s), (size_t)s_len);
        } else {
            uint32_t skip = (uint32_t)(s_len - coord_size);
            uint32_t i = 0U;
            for(i = 0U; i < skip; i += 1U) {
                if(s[i] != 0U) {
                    (void)noxtls_ecc_key_free(&ecc_key);
                    return NOXTLS_RETURN_BAD_DATA;
                }
            }
            noxtls_copy_u8((uint8_t *)(void *)(ecdsa_sig.s), (size_t)coord_size, (const uint8_t *)(const void *)(&s[skip]), (size_t)coord_size);
        }

        /* noxtls_ecdsa_verify hashes its input internally; pass raw TBSCertificate bytes (DER). */
        rc = noxtls_ecdsa_verify(&ecc_key, cert->tbs_certificate, cert->tbs_certificate_len, &ecdsa_sig, hash_algo);
        (void)noxtls_ecc_key_free(&ecc_key);

        CERT_DEBUG_PRINT("x509_certificate_verify_signature: ECDSA signature verification %s\n",
                         (rc == NOXTLS_RETURN_SUCCESS) ? "SUCCESS" : "FAILED");

        if(rc != NOXTLS_RETURN_SUCCESS) {
            cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED, cert, NULL, 0, 0);
            return ((rc == NOXTLS_RETURN_FAILED) ? NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED : rc);
        }
        return NOXTLS_RETURN_SUCCESS;
    }
#else
    /* ECDSA is compiled out of this build. */
    CERT_DEBUG_PRINT("x509_certificate_verify_signature: ECDSA not supported in this build\n");
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/* ASN.1 time decoding is always compiled: validity is parsed once at certificate parse time. */
/**
 * @brief Decode two-digit UTC year (YY) to full year.
 * @internal
 *
 * This function decodes a two-digit UTC year (YY) to a full year.
 *
 * @param[in] time_data The time data to decode.
 * @return The full year.
 */
static int32_t x509_asn1_utc_year(const uint8_t *time_data)
{
    uint32_t year_u = (((uint32_t)time_data[0] - (uint32_t)'0') * 10U) + ((uint32_t)time_data[1] - (uint32_t)'0');
    int32_t year = (int32_t)year_u;
    return (year < 50) ? (year + 2000) : (year + 1900);
}

/**
 * @brief Load month..second from UTCTime digit layout (indices 2..11).
 * @internal
 *
 * This function loads the month, day, hour, minute, and second from the UTCTime digit layout (indices 2..11).
 *
 * @param[in] time_data The time data to load the month, day, hour, minute, and second from.
 * @param[out] month The month to load.
 * @param[out] day The day to load.
 * @param[out] hour The hour to load
 * @param[out] minute The minute to load
 * @param[out] second The second to load
 */
/* NOLINTNEXTLINE(bugprone-easily-swappable-parameters): grouped out-params are positional date-time components. */
static void x509_asn1_utc_load_mdhm(const uint8_t *time_data, int32_t *month, int32_t *day, int32_t *hour, int32_t *minute, int32_t *second)
{
    {
        uint32_t month_u = (((uint32_t)time_data[2] - (uint32_t)'0') * 10U)
            + ((uint32_t)time_data[3] - (uint32_t)'0');
        *month = (int32_t)month_u;
    }
    {
        uint32_t day_u = (((uint32_t)time_data[4] - (uint32_t)'0') * 10U)
            + ((uint32_t)time_data[5] - (uint32_t)'0');
        *day = (int32_t)day_u;
    }
    {
        uint32_t hour_u = (((uint32_t)time_data[6] - (uint32_t)'0') * 10U)
            + ((uint32_t)time_data[7] - (uint32_t)'0');
        *hour = (int32_t)hour_u;
    }
    {
        uint32_t minute_u = (((uint32_t)time_data[8] - (uint32_t)'0') * 10U)
            + ((uint32_t)time_data[9] - (uint32_t)'0');
        *minute = (int32_t)minute_u;
    }
    {
        uint32_t second_u = (((uint32_t)time_data[10] - (uint32_t)'0') * 10U)
            + ((uint32_t)time_data[11] - (uint32_t)'0');
        *second = (int32_t)second_u;
    }
}

/**
 * @brief Decode four-digit GeneralizedTime year (YYYY).
 * @internal
 *
 * This function decodes a four-digit GeneralizedTime year (YYYY).
 *
 * @param[in] time_data The time data to decode.
 * @return The full year.
 */
static int32_t x509_asn1_gt_year(const uint8_t *time_data)
{
    uint32_t year_u =
        (((uint32_t)time_data[0] - (uint32_t)'0') * 1000U)
        + (((uint32_t)time_data[1] - (uint32_t)'0') * 100U)
        + (((uint32_t)time_data[2] - (uint32_t)'0') * 10U)
        + ((uint32_t)time_data[3] - (uint32_t)'0');
    return (int32_t)year_u;
}

/**
 * @brief Load month..second from GeneralizedTime digit layout (indices 4..13).
 * @internal
 *
 * This function loads the month, day, hour, minute, and second from the GeneralizedTime digit layout (indices 4..13).
 *
 * @param[in] time_data The time data to load the month, day, hour, minute, and second from.
 * @param[out] month The month to load.
 * @param[out] day The day to load.
 * @param[out] hour The hour to load
 * @param[out] minute The minute to load
 * @param[out] second The second to load
 */
/* NOLINTNEXTLINE(bugprone-easily-swappable-parameters): grouped out-params are positional date-time components. */
static void x509_asn1_gt_load_mdhm(const uint8_t *time_data, int32_t *month, int32_t *day, int32_t *hour, int32_t *minute, int32_t *second)
{
    {
        uint32_t month_u = (((uint32_t)time_data[4] - (uint32_t)'0') * 10U)
            + ((uint32_t)time_data[5] - (uint32_t)'0');
        *month = (int32_t)month_u;
    }
    {
        uint32_t day_u = (((uint32_t)time_data[6] - (uint32_t)'0') * 10U)
            + ((uint32_t)time_data[7] - (uint32_t)'0');
        *day = (int32_t)day_u;
    }
    {
        uint32_t hour_u = (((uint32_t)time_data[8] - (uint32_t)'0') * 10U)
            + ((uint32_t)time_data[9] - (uint32_t)'0');
        *hour = (int32_t)hour_u;
    }
    {
        uint32_t minute_u = (((uint32_t)time_data[10] - (uint32_t)'0') * 10U)
            + ((uint32_t)time_data[11] - (uint32_t)'0');
        *minute = (int32_t)minute_u;
    }
    {
        uint32_t second_u = (((uint32_t)time_data[12] - (uint32_t)'0') * 10U)
            + ((uint32_t)time_data[13] - (uint32_t)'0');
        *second = (int32_t)second_u;
    }
}

/**
 * @brief Convert ASN.1 time to seconds since the Unix epoch (64-bit, no time_t range check).
 * @internal
 *
 * @param[in] c C.
 * @return NOXTLS_RETURN_SUCCESS on success, error code otherwise
 */
static int x509_is_ascii_digit(uint8_t c)
{
    return ((c >= (uint8_t)'0') && (c <= (uint8_t)'9')) ? 1 : 0;
}

/**
 * @brief Check whether X.509 leap year.
 * @internal
 *
 * @param[in] y Y.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509_is_leap_year(int32_t y)
{
    return ((((y % 4) == 0) && ((y % 100) != 0)) || ((y % 400) == 0)) ? 1 : 0;
}

/**
 * @brief Handle X.509 ASN.1 time to epoch.
 * @internal
 *
 * @param[in] time_data Time data.
 * @param[in] time_len Time length.
 * @param[out] time_out Time out.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509_asn1_time_to_epoch(const uint8_t *time_data, uint32_t time_len, int64_t *time_out)
{
    static const int32_t days_per_month[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    int32_t year = 0;
    int32_t month = 0;
    int32_t day = 0;
    int32_t hour = 0;
    int32_t minute = 0;
    int32_t second = 0;
    int32_t max_day = 0;
    int64_t tz_offset_sec = 0;
    uint32_t tz_pos = 0U;
    uint32_t i = 0U;
    int64_t days = 0;
    int32_t y = 0;
    int64_t seconds = 0;

    if((time_data == NULL) || (time_len == 0U) || (time_out == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    /* UTCTime: YYMMDDHHMMSSZ (13) or YYMMDDHHMMSS+/-HHMM (17). */
    if((time_len == 13U) ||
       ((time_len == 17U) && ((time_data[12] == (uint8_t)'+') || (time_data[12] == (uint8_t)'-')))) {
        for(i = 0U; i < 12U; i += 1U) {
            if(x509_is_ascii_digit(time_data[i]) == 0) {
                return NOXTLS_RETURN_BAD_DATA;
            }
        }
        if(time_len == 13U) {
            if(time_data[12] != (uint8_t)'Z') {
                return NOXTLS_RETURN_BAD_DATA;
            }
            tz_pos = time_len;
        } else {
            tz_pos = 12U;
        }
        year = x509_asn1_utc_year(time_data);
        x509_asn1_utc_load_mdhm(time_data, &month, &day, &hour, &minute, &second);
    } else if(time_len >= 15U) {
        /* GeneralizedTime: YYYYMMDDHHMMSS[.frac](Z|+/-HHMM). All 14 leading chars must be digits. */
        uint32_t pos = 14U;
        for(i = 0U; i < 14U; i += 1U) {
            if(x509_is_ascii_digit(time_data[i]) == 0) {
                return NOXTLS_RETURN_BAD_DATA;
            }
        }
        if((time_data[pos] == (uint8_t)'.') || (time_data[pos] == (uint8_t)',')) {
            uint32_t frac_digits = 0U;
            pos += 1U;
            while((pos < time_len) && (x509_is_ascii_digit(time_data[pos]) != 0)) {
                frac_digits += 1U;
                pos += 1U;
            }
            if(frac_digits == 0U) {
                return NOXTLS_RETURN_BAD_DATA;
            }
        }
        if((pos == (time_len - 1U)) && (time_data[pos] == (uint8_t)'Z')) {
            tz_pos = time_len;
        } else if(((pos + 5U) == time_len) &&
                  ((time_data[pos] == (uint8_t)'+') || (time_data[pos] == (uint8_t)'-'))) {
            tz_pos = pos;
        } else {
            /* MISRA 15.7: unsupported time zone suffix */
            return NOXTLS_RETURN_BAD_DATA;
        }
        year = x509_asn1_gt_year(time_data);
        x509_asn1_gt_load_mdhm(time_data, &month, &day, &hour, &minute, &second);
    } else {
        /* MISRA 15.7: unsupported length */
        return NOXTLS_RETURN_BAD_DATA;
    }

    if(tz_pos < time_len) {
        int32_t tz_h = 0;
        int32_t tz_m = 0;
        if(((tz_pos + 5U) != time_len) ||
           (x509_is_ascii_digit(time_data[tz_pos + 1U]) == 0) ||
           (x509_is_ascii_digit(time_data[tz_pos + 2U]) == 0) ||
           (x509_is_ascii_digit(time_data[tz_pos + 3U]) == 0) ||
           (x509_is_ascii_digit(time_data[tz_pos + 4U]) == 0)) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        /* MISRA 10.8: form the unsigned value first, then convert the object. */
        uint32_t tz_hours = (((uint32_t)time_data[tz_pos + 1U] - (uint32_t)'0') * 10U) +
                            ((uint32_t)time_data[tz_pos + 2U] - (uint32_t)'0');
        uint32_t tz_minutes = (((uint32_t)time_data[tz_pos + 3U] - (uint32_t)'0') * 10U) +
                              ((uint32_t)time_data[tz_pos + 4U] - (uint32_t)'0');
        tz_h = (int32_t)tz_hours;
        tz_m = (int32_t)tz_minutes;
        if((tz_h > 23) || (tz_m > 59)) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        tz_offset_sec = ((int64_t)tz_h * 3600LL) + ((int64_t)tz_m * 60LL);
        if(time_data[tz_pos] == (uint8_t)'+') {
            tz_offset_sec = -tz_offset_sec;  /* +HHMM is ahead of UTC */
        }
    }

    /* Validate parsed date-time components including exact calendar month length and leap day. */
    if((month < 1) || (month > 12) || (day < 1) ||
       (hour < 0) || (hour > 23) || (minute < 0) || (minute > 59) || (second < 0) || (second > 59)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    max_day = days_per_month[month - 1];
    if((month == 2) && (x509_is_leap_year(year) != 0)) {
        max_day = 29;
    }
    if(day > max_day) {
        return NOXTLS_RETURN_BAD_DATA;
    }

    /* Calculate days relative to Unix epoch (1970-01-01 00:00:00 UTC), supporting pre-1970 years. */
    if(year >= 1970) {
        for(y = 1970; y < year; y += 1) {
            days += (x509_is_leap_year(y) != 0) ? 366LL : 365LL;
        }
    } else {
        for(y = year; y < 1970; y += 1) {
            days -= (x509_is_leap_year(y) != 0) ? 366LL : 365LL;
        }
    }

    for(y = 1; y < month; y += 1) {
        days += (int64_t)days_per_month[y - 1];
        if((y == 2) && (x509_is_leap_year(year) != 0)) {
            days += 1LL;
        }
    }

    days += (int64_t)day - 1LL;

    seconds = (days * 86400LL) + ((int64_t)hour * 3600LL) + ((int64_t)minute * 60LL) + (int64_t)second + tz_offset_sec;

    *time_out = seconds;

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Reject epoch values that do not fit the platform noxtls_unix_time_t.
 * @internal
 *
 * @param[in] seconds Seconds since the Unix epoch.
 * @return NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_FAILED when noxtls_unix_time_t is 32-bit and @p seconds exceeds its range.
 */
static noxtls_return_t x509_epoch_fits_time_t(int64_t seconds)
{
    /* Check for overflow/underflow (noxtls_unix_time_t is typically 32-bit or 64-bit) */
    if((seconds < 0) || (seconds > (int64_t)INT32_MAX)) {
        /* For 64-bit noxtls_unix_time_t, we can handle larger values, but check reasonable bounds */
#ifdef _MSC_VER
#ifdef _USE_32BIT_TIME_T
        if(seconds > INT32_MAX) {
            return NOXTLS_RETURN_FAILED;
        }
#endif
#else
        {
            /* Runtime-sized check keeps the failure path reachable on 64-bit hosts (Rule 2.1). */
            size_t time_width = sizeof(noxtls_unix_time_t);
            if((time_width == 4U) && ((seconds < INT32_MIN) || (seconds > INT32_MAX))) {
                return NOXTLS_RETURN_FAILED;
            }
        }
#endif
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Check certificate validity (not expired)
 * @internal
 *
 * This function checks the validity of a certificate.
 *
 * @param[in] cert The certificate to check the validity of.
 * @param[in] current_time Current time.
 * @param[in] is_not_before Is not before.
 * @param[in] check_time Check time.
 * @param[out] out_bound Out bound.
 * @return The return code of the function.
 */
static noxtls_return_t x509_check_time_bound(const x509_certificate_t *cert,
                                              noxtls_unix_time_t current_time,
                                              int is_not_before,
                                              int check_time,
                                              noxtls_unix_time_t *out_bound)
{
    noxtls_unix_time_t bound = 0;
    uint8_t present = (is_not_before != 0) ? X509_VALIDITY_NOT_BEFORE_PRESENT : X509_VALIDITY_NOT_AFTER_PRESENT;
    uint8_t bad = (is_not_before != 0) ? X509_VALIDITY_NOT_BEFORE_BAD : X509_VALIDITY_NOT_AFTER_BAD;
    int64_t parsed_bound = (is_not_before != 0) ? cert->not_before_time : cert->not_after_time;

    if(out_bound != NULL) {
        *out_bound = 0;
    }
    if((cert->validity_flags & present) == 0U) {
        /* notBefore and notAfter are mandatory (RFC 5280 4.1.2.5): an absent bound never means "no limit". */
        CERT_DEBUG_PRINT("x509_certificate_check_validity: validity bound missing\n");
        return NOXTLS_RETURN_BAD_DATA;
    }

    /* The time was decoded once at parse time; a malformed or out-of-range value fails here. */
    if(((cert->validity_flags & bad) != 0U) || (x509_epoch_fits_time_t(parsed_bound) != NOXTLS_RETURN_SUCCESS)) {
        CERT_DEBUG_PRINT("x509_certificate_check_validity: failed to parse validity time\n");
        return NOXTLS_RETURN_BAD_DATA;
    }
    bound = (noxtls_unix_time_t)parsed_bound;
    if(out_bound != NULL) {
        *out_bound = bound;
    }

    if(check_time == 0) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if(is_not_before != 0) {
        if(current_time < bound) {
            CERT_DEBUG_PRINT("x509_certificate_check_validity: certificate not yet valid\n");
            cert_fail_set(NOXTLS_RETURN_CERT_NOT_YET_VALID, cert, NULL, 0, 0);
            return NOXTLS_RETURN_CERT_NOT_YET_VALID;
        }
    } else if(current_time > bound) {
        CERT_DEBUG_PRINT("x509_certificate_check_validity: certificate expired\n");
        cert_fail_set(NOXTLS_RETURN_CERT_EXPIRED, cert, NULL, 0, 0);
        return NOXTLS_RETURN_CERT_EXPIRED;
    } else {
         /* MISRA 15.7: no remaining alternative */
     }

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Check notBefore/notAfter of a parsed certificate against a given time.
 * @internal
 *
 * @param[in] cert Parsed certificate.
 * @param[in] current_time Reference time.
 * @param[in] check_time Nonzero compares the parsed bounds with UTC; zero only validates their encoding and chronological order.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_CERT_EXPIRED, NOXTLS_RETURN_CERT_NOT_YET_VALID or NOXTLS_RETURN_BAD_DATA.
 */
static noxtls_return_t x509_check_validity_window(const x509_certificate_t *cert,
                                                   noxtls_unix_time_t current_time, int check_time)
{
    noxtls_unix_time_t not_before_time = 0;
    noxtls_unix_time_t not_after_time = 0;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    rc = x509_check_time_bound(cert, current_time, 1, check_time, &not_before_time);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = x509_check_time_bound(cert, current_time, 0, check_time, &not_after_time);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    if(not_before_time > not_after_time) {
        CERT_DEBUG_PRINT("x509_certificate_check_validity: invalid validity period (not_before > not_after)\n");
        return NOXTLS_RETURN_BAD_DATA;
    }

    CERT_DEBUG_PRINT("x509_certificate_check_validity: certificate is valid\n");
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Handle X.509 certificate check validity.
 *
 * @param[in] cert X.509 certificate structure.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_certificate_check_validity(const x509_certificate_t *cert)
{
    if(cert == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    if(cert->parsed == 0U) {
        return NOXTLS_RETURN_FAILED;
    }

    /* Skipped only when there is no clock at all. A configured clock that cannot tell the
     * time fails the check. */
    if(noxtls_time_source_configured() == 0) {
        CERT_DEBUG_PRINT("x509_certificate_check_validity: no clock, skipping time-based validation\n");
        return NOXTLS_RETURN_SUCCESS;
    }
    {
        noxtls_unix_time_t current_time = noxtls_time_unix_seconds();

        if(current_time < 0) {
            CERT_DEBUG_PRINT("x509_certificate_check_validity: failed to get current time\n");
            return NOXTLS_RETURN_FAILED;
        }

        return x509_check_validity_window(cert, current_time, 1);
    }
}

/**
 * @brief Check certificate validity at an explicit time.
 *
 * @param[in] cert Parsed certificate.
 * @param[in] now Seconds since the Unix epoch.
 * @return NOXTLS_RETURN_SUCCESS, a CERT_* validity code, or NOXTLS_RETURN_INVALID_PARAM when @p now is negative. The caller supplies the time, so no clock is needed.
 */
noxtls_return_t noxtls_x509_certificate_check_validity_at(const x509_certificate_t *cert, int64_t now)
{
    if(cert == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    if(cert->parsed == 0U) {
        return NOXTLS_RETURN_FAILED;
    }

    if(now < 0) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    return x509_check_validity_window(cert, (noxtls_unix_time_t)now, 1);
}

/**
 * @brief Get public key from certificate (noxtls_ namespace)
 *
 * For ECC: *key is set to an allocated ecc_key_t* (caller must noxtls_ecc_key_free then free).
 * key_type: 1 = RSA, 2 = ECC.
 *
 * @param[in] cert The certificate to get the public key from.
 * @param[out] key The public key.
 * @param[out] key_type The type of the public key.
 * @return The return code of the function.
 */
noxtls_return_t noxtls_x509_certificate_get_public_key(const x509_certificate_t *cert, void **key, uint32_t *key_type)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    ecc_curve_t curve_type = NOXTLS_ECC_SECP256R1;
    ecc_key_t *ecc_key = NULL;
    uint32_t coord_size = 0U;

    if((cert == NULL) || (key == NULL) || (key_type == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    *key = NULL;
    *key_type = 0;

    if(cert->parsed == 0U) {
        return NOXTLS_RETURN_FAILED;
    }

    /* ECC public key from certificate */
    if((cert->ecc_public_key == NULL) || (cert->ecc_public_key_len == 0U)) {
        /* RSA not implemented here */
        return NOXTLS_RETURN_SUCCESS;
    }

    if(cert->ecc_curve_oid_len > 0U) {
        rc = noxtls_x509_ecc_curve_from_oid(cert->ecc_curve_oid, cert->ecc_curve_oid_len, &curve_type);
    } else {
        rc = noxtls_x509_ecc_curve_from_pubkey_len(cert->ecc_public_key_len, &curve_type);
    }

    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    ecc_key = (ecc_key_t *)NOXTLS_CALLOC(1, sizeof(ecc_key_t));
    if(ecc_key == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }

    rc = noxtls_ecc_key_init(ecc_key, curve_type);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_free(ecc_key);
        return rc;
    }

    coord_size = ecc_key->curve->size;
    if((cert->ecc_public_key[0] != 0x04U) || (cert->ecc_public_key_len != (1U + (2U * coord_size)))) {
        (void)noxtls_ecc_key_free(ecc_key);
        (void)noxtls_free(ecc_key);
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    noxtls_copy_u8((uint8_t *)(void *)(ecc_key->Q.x), (size_t)coord_size, (const uint8_t *)(const void *)(&cert->ecc_public_key[1]), (size_t)coord_size);
    noxtls_copy_u8((uint8_t *)(void *)(ecc_key->Q.y), (size_t)coord_size, (const uint8_t *)(const void *)(&cert->ecc_public_key[1U + coord_size]), (size_t)coord_size);
    ecc_key->Q.size = coord_size;
    if(noxtls_ecc_point_validate_public(&ecc_key->Q, ecc_key->curve) != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_ecc_key_free(ecc_key);
        (void)noxtls_free(ecc_key);
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    *key = ecc_key;
    *key_type = 2; /* ECC */
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Get public key from certificate (legacy wrapper)
 *
 * This function gets the public key from a certificate.
 *
 * @param[in] cert The certificate to get the public key from.
 * @param[out] key The public key.
 * @param[out] key_type The type of the public key.
 * @return The return code of the function.
 */
noxtls_return_t x509_certificate_get_public_key(const x509_certificate_t *cert, void **key, uint32_t *key_type)
{
    return noxtls_x509_certificate_get_public_key(cert, key, key_type);
}

/**
 * @brief Parse Distinguished Name Helper function to get attribute name from OID This function parses a Distinguished Name from a buffer.
 * @internal
 *
 * @param[in] attr_oid Attr OID.
 * @param[in] attr_oid_len Attr OID length.
 * @return The return code of the function.
 */
static const uint8_t * noxtls_x509_get_attr_name_from_oid(const uint8_t *attr_oid, uint32_t attr_oid_len)
{
    /* Common OIDs for DN attributes */
    /* CN = 2.5.4.3 */
    if((attr_oid_len == 3U) && (attr_oid[0] == 0x55U) && (attr_oid[1] == 0x04U) && (attr_oid[2] == 0x03U)) {
        return s_u8txt_noxtls_x509_3160;
    }

    /* O = 2.5.4.10 */
    if((attr_oid_len == 3U) && (attr_oid[0] == 0x55U) && (attr_oid[1] == 0x04U) && (attr_oid[2] == 0x0AU)) {
        return s_u8txt_noxtls_x509_3165;
    }

    /* OU = 2.5.4.11 */
    if((attr_oid_len == 3U) && (attr_oid[0] == 0x55U) && (attr_oid[1] == 0x04U) && (attr_oid[2] == 0x0BU)) {
        return s_u8txt_noxtls_x509_3170;
    }

    /* C = 2.5.4.6 */
    if((attr_oid_len == 3U) && (attr_oid[0] == 0x55U) && (attr_oid[1] == 0x04U) && (attr_oid[2] == 0x06U)) {
        return s_u8txt_noxtls_x509_3175;
    }

    /* ST = 2.5.4.8 */
    if((attr_oid_len == 3U) && (attr_oid[0] == 0x55U) && (attr_oid[1] == 0x04U) && (attr_oid[2] == 0x08U)) {
        return s_u8txt_noxtls_x509_3180;
    }

    /* L = 2.5.4.7 */
    if((attr_oid_len == 3U) && (attr_oid[0] == 0x55U) && (attr_oid[1] == 0x04U) && (attr_oid[2] == 0x07U)) {
        return s_u8txt_noxtls_x509_3185;
    }

    /* E = 1.2.840.113549.1.9.1 (emailAddress) */
    if((attr_oid_len == 9U) && (attr_oid[0] == 0x2AU) && (attr_oid[1] == 0x86U) && (attr_oid[2] == 0x48U) &&
       (attr_oid[3] == 0x86U) && (attr_oid[4] == 0xF7U) && (attr_oid[5] == 0x0DU) && (attr_oid[6] == 0x01U) &&
       (attr_oid[7] == 0x09U) && (attr_oid[8] == 0x01U)) {
        return s_u8txt_noxtls_x509_3192;
    }
    return NULL;
}

/**
 * @brief Parse Distinguished Name
 *
 * This function parses a Distinguished Name from a buffer.
 *
 * @param[in] dn_data The buffer to parse the Distinguished Name from.
 * @param[in] dn_len The length of the buffer.
 * @param[out] output The buffer to store the Distinguished Name.
 * @param[in] output_size The size of the buffer to store the Distinguished Name.
 * @return The return code of the function.
 */
noxtls_return_t noxtls_x509_parse_distinguished_name(const uint8_t *dn_data, uint32_t dn_len, uint8_t *output, uint32_t output_size)
{
    uint32_t output_pos = 0U;
    int first = 1;

    if((output == NULL) || (output_size == 0U) || (dn_data == NULL) || (dn_len == 0U)) {
        if((output != NULL) && (output_size > 0U)) {
            output[0] = 0U;
        }
        return NOXTLS_RETURN_NULL;
    }

    output[0] = 0U;

    /* DN is a SEQUENCE OF RelativeDistinguishedName */
    /* The dn_data already points to the SEQUENCE content, so we don't need to parse it again */
    const uint8_t *dn_end = &dn_data[dn_len];
    const uint8_t *dn_ptr = dn_data;

    /* Iterate through RDN sequence */
    {
    uint8_t dn_done = 0U;
    while((((uintptr_t)dn_ptr < (uintptr_t)dn_end)) && (dn_done == 0U)) {
        const uint8_t *rdn_data = NULL;
        uint32_t rdn_len = 0U;

        /* Try SET first (RDN is a SET, tag 0x31); loop guarantees ((uintptr_t)dn_ptr < (uintptr_t)dn_end) */
        if(*dn_ptr == 0x31U) {
            dn_ptr = &dn_ptr[1];  /* Skip SET tag */
            rdn_len = asn1_get_length(&dn_ptr, dn_end);
            if((rdn_len > 0U) && (x509_bytes_remaining(dn_ptr, dn_end) >= (size_t)rdn_len)) {
                rdn_data = dn_ptr;
                dn_ptr = &dn_ptr[rdn_len];
            } else {
                dn_done = 1U;  /* Invalid SET */
            }
        } else if(*dn_ptr == 0x30U) {
            if(asn1_get_sequence(&dn_ptr, dn_end, &rdn_data, &rdn_len) != NOXTLS_RETURN_SUCCESS) {
                dn_done = 1U;  /* End of DN or invalid */
            }
        } else {
            dn_done = 1U;  /* Unexpected tag */
        }
        if(dn_done != 0U) {
            continue;
        }

        const uint8_t *rdn_end = &rdn_data[rdn_len];
        const uint8_t *rdn_ptr = rdn_data;

        /* If RDN is a SET (e.g. Name = SEQUENCE(SET(SEQUENCE(...)))), unwrap to get the AttributeTypeAndValue SEQUENCE */
        if((rdn_len >= 1U) && (*rdn_data == 0x31U)) {
            const uint8_t *set_ptr = &rdn_data[1];
            uint32_t set_content_len = (uint32_t)(asn1_get_length(&set_ptr, rdn_end));
            if((set_content_len == 0U) || (x509_bytes_remaining(set_ptr, rdn_end) < (size_t)set_content_len)) {
                continue;
            }
            rdn_ptr = set_ptr;
            rdn_end = &set_ptr[set_content_len];
        }

        /* Parse AttributeTypeAndValue: SEQUENCE { type OID, value ANY } */
        const uint8_t *attr_data = NULL;
        uint32_t attr_len = 0U;

        if(asn1_get_sequence(&rdn_ptr, rdn_end, &attr_data, &attr_len) != NOXTLS_RETURN_SUCCESS) {
            continue;  /* Skip invalid attribute */
        }

        const uint8_t *attr_end = &attr_data[attr_len];
        const uint8_t *attr_ptr = attr_data;

        /* Parse OID (attribute type) */
        uint8_t dn_oid[32];
        uint32_t dn_oid_len = (uint32_t)sizeof(dn_oid);
        if(asn1_get_oid(&attr_ptr, attr_end, dn_oid, &dn_oid_len) != NOXTLS_RETURN_SUCCESS) {
            continue;  /* Skip if no OID */
        }

        /* Get attribute name */
        const uint8_t *attr_name = noxtls_x509_get_attr_name_from_oid(dn_oid, dn_oid_len);
        if(attr_name == NULL) {
            attr_name = s_u8txt_noxtls_x509_3290;  /* Unknown attribute */
        }

        /* Parse value (can be various types, but usually a string) */
        if(((uintptr_t)attr_ptr < (uintptr_t)attr_end)) {
            attr_ptr = &attr_ptr[1];  /* Skip value tag */
            uint32_t attr_value_len = (uint32_t)(asn1_get_length(&attr_ptr, attr_end));

            if((attr_value_len > 0U) && (x509_bytes_remaining(attr_ptr, attr_end) >= (size_t)attr_value_len) &&
               (output_pos < (output_size - 1U))) {

                /* Format: "attr=value, ". A truncated rendering must be a prefix of the
                 * full text: when the separator or "attr=" does not fit, stop here. */
                size_t name_len = noxtls_u8_strlen(attr_name);
                size_t need = name_len + 1U + ((first == 0) ? 2U : 0U);
                size_t remaining = (size_t)((output_pos < output_size) ? (size_t)(output_size - output_pos) : 0U);
                if((remaining <= 1U) || (need > (remaining - 1U))) {
                    /* Fill the room left with the prefix of the separator / label, then stop. */
                    static const uint8_t k_sep[] = ", ";
                    uint32_t k = 0U;
                    uint32_t room_left = (remaining > 0U) ? (uint32_t)(remaining - 1U) : 0U;
                    for(k = 0U; (k < room_left) && (first == 0) && (k < 2U); k += 1U) {
                        output[output_pos] = k_sep[k];
                        output_pos += 1U;
                    }
                    room_left = (uint32_t)((output_size - output_pos) - 1U);
                    for(k = 0U; (k < room_left) && (k < (uint32_t)name_len) &&
                                (attr_name[k] != 0U); k += 1U) {
                        output[output_pos] = attr_name[k];
                        output_pos += 1U;
                    }
                    dn_done = 1U;
                    continue;
                }
                if(first == 0) {
                    output[output_pos] = (uint8_t)',';
                    output_pos += 1U;
                    output[output_pos] = (uint8_t)' ';
                    output_pos += 1U;
                }
                first = 0;

                /* Add attribute name */
                noxtls_copy_u8((uint8_t *)(void *)(&output[output_pos]), (size_t)name_len, (const uint8_t *)(const void *)(attr_name), (size_t)name_len);
                output_pos += (uint32_t)name_len;
                output[output_pos] = (uint8_t)'=';
                output_pos += 1U;

                /* Add value (limit to printable characters and reasonable length) */
                uint32_t i = 0U;
                uint32_t room = (output_size - output_pos) - 1U;
                uint32_t max_value_len = (room < attr_value_len) ? room : attr_value_len;

                for(i = 0U; (i < max_value_len) && (output_pos < (output_size - 1U)); i += 1U) {
                    uint8_t c = attr_ptr[i];
                    if(((uint8_t)c >= (uint8_t)32) && ((uint8_t)c < (uint8_t)127)) {  /* Printable ASCII */
                        output[output_pos] = (uint8_t)c;
                        output_pos += 1U;
                    } else {
                        output[output_pos] = (uint8_t)'?';
                        output_pos += 1U;
                    }
                }
            }
        }
    }
    }

    output[output_pos] = 0U;

    if(output_pos == 0U) {
        static const uint8_t empty_dn[] = "(empty DN)";
        uint32_t k = 0U;
        while((empty_dn[k] != 0U) && (k + 1U < output_size)) {
            output[k] = empty_dn[k];
            k += 1U;
        }
        output[k] = 0U;
    }

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Parse ASN.1 time
 *
 * This function parses an ASN.1 time from a buffer.
 *
 * @param[in] time_data The buffer to parse the ASN.1 time from.
 * @param[in] time_len The length of the buffer.
 * @param[out] output The buffer to store the ASN.1 time.
 * @param[in] output_size The size of the buffer to store the ASN.1 time.
 * @return The return code of the function.
 */
/** Size of "YYYY-MM-DD HH:MM:SS" plus the NUL terminator. */
#define X509_FORMATTED_TIME_SIZE 20U

/**
 * @brief Format X.509 utctime.
 * @internal
 *
 * @param[out] output Output buffer.
 * @param[in] output_size Maximum capacity of the output buffer in bytes.
 * @param[in] year Year.
 * @param[in] time_str Time str.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509_format_utctime(uint8_t *output, uint32_t output_size, int year, const uint8_t *time_str)
{
    uint8_t ydigits[4];

    if((output == NULL) || (output_size == 0U) || (time_str == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    output[0] = 0U;
    if(output_size < X509_FORMATTED_TIME_SIZE) {
        return NOXTLS_RETURN_INVALID_PARAM;  /* caller buffer cannot hold the formatted time */
    }
    if((year < 0) || (year > 9999)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    {
        uint32_t yu = (uint32_t)year;
        uint32_t d;
        d = yu % 10U; yu = yu / 10U; d = d + 0x30U; ydigits[3] = (uint8_t)d;
        d = yu % 10U; yu = yu / 10U; d = d + 0x30U; ydigits[2] = (uint8_t)d;
        d = yu % 10U; yu = yu / 10U; d = d + 0x30U; ydigits[1] = (uint8_t)d;
        d = yu % 10U; d = d + 0x30U; ydigits[0] = (uint8_t)d;
    }

    output[0] = ydigits[0];
    output[1] = ydigits[1];
    output[2] = ydigits[2];
    output[3] = ydigits[3];
    output[4] = (uint8_t)'-';
    output[5] = time_str[2];
    output[6] = time_str[3];
    output[7] = (uint8_t)'-';
    output[8] = time_str[4];
    output[9] = time_str[5];
    output[10] = (uint8_t)' ';
    output[11] = time_str[6];
    output[12] = time_str[7];
    output[13] = (uint8_t)':';
    output[14] = time_str[8];
    output[15] = time_str[9];
    output[16] = (uint8_t)':';
    output[17] = time_str[10];
    output[18] = time_str[11];
    output[19] = 0U;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Format X.509 generalized time.
 * @internal
 *
 * @param[out] output Output buffer.
 * @param[in] output_size Maximum capacity of the output buffer in bytes.
 * @param[in] time_str Time str.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509_format_generalized_time(uint8_t *output, uint32_t output_size, const uint8_t *time_str)
{
    if((output == NULL) || (output_size == 0U) || (time_str == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    output[0] = 0U;
    if(output_size < X509_FORMATTED_TIME_SIZE) {
        return NOXTLS_RETURN_INVALID_PARAM;  /* caller buffer cannot hold the formatted time */
    }
    output[0] = time_str[0];
    output[1] = time_str[1];
    output[2] = time_str[2];
    output[3] = time_str[3];
    output[4] = (uint8_t)'-';
    output[5] = time_str[4];
    output[6] = time_str[5];
    output[7] = (uint8_t)'-';
    output[8] = time_str[6];
    output[9] = time_str[7];
    output[10] = (uint8_t)' ';
    output[11] = time_str[8];
    output[12] = time_str[9];
    output[13] = (uint8_t)':';
    output[14] = time_str[10];
    output[15] = time_str[11];
    output[16] = (uint8_t)':';
    output[17] = time_str[12];
    output[18] = time_str[13];
    output[19] = 0U;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Format an ASN.1 UTCTime/GeneralizedTime as "YYYY-MM-DD HH:MM:SS" (unrecognised forms are copied raw). The output is NUL-terminated whenever output_size > 0. Returns NOXTLS_RETURN_INVALID_PARAM when output_size is smaller than 20 bytes for a recognised time form, NOXTLS_RETURN_BAD_DATA for an unrepresentable year; output is then the empty string.
 *
 * @param[in] time_data Time data.
 * @param[in] time_len Time length.
 * @param[out] output Output buffer.
 * @param[in] output_size Maximum capacity of the output buffer in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_parse_time(const uint8_t *time_data, uint32_t time_len, uint8_t *output, uint32_t output_size)
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if((output == NULL) || (output_size == 0U) || (time_data == NULL) || (time_len == 0U)) {
        if((output != NULL) && (output_size > 0U)) {
            output[0] = 0U;
        }
        return NOXTLS_RETURN_NULL;
    }

    /* UTCTime format: YYMMDDHHMMSSZ (13 bytes) or YYMMDDHHMMSS+/-HHMM (17 bytes) */
    /* GeneralizedTime format: YYYYMMDDHHMMSSZ (15 bytes) or YYYYMMDDHHMMSS+/-HHMM (19 bytes) */

    /* First, copy the raw time string to a buffer for processing */
    uint8_t time_str[20] = {0};
    uint32_t i = 0U;
    for(i = 0U; (i < time_len) && (i < (sizeof(time_str) - 1U)); i += 1U) {
        uint8_t c = time_data[i];
        if(((uint8_t)c >= (uint8_t)32) && ((uint8_t)c < (uint8_t)127)) {  /* Printable ASCII */
            time_str[i] = (uint8_t)c;
        } else {
            time_str[i] = (uint8_t)'?';
        }
    }
    time_str[i] = 0U;

    /* Format: YYMMDDHHMMSSZ -> YYYY-MM-DD HH:MM:SS */
    if((time_len == 13U) && (time_str[12] == (uint8_t)'Z')) {
        /* UTCTime: convert YY to YYYY */
        int year = ((int)time_str[0] - 0x30) * 10 + ((int)time_str[1] - 0x30);
        if(year < 50) {
            year += 2000;  /* 00-49 = 2000-2049 */
        } else {
            year += 1900;  /* 50-99 = 1950-1999 */
        }

        /* Format: YYYY-MM-DD HH:MM:SS */
        rc = x509_format_utctime(output, output_size, year, time_str);
    } else if((time_len == 15U) && (time_str[14] == (uint8_t)'Z')) {
        /* GeneralizedTime: YYYYMMDDHHMMSSZ */
        rc = x509_format_generalized_time(output, output_size, time_str);
    } else {
        /* Invalid or unsupported time format - just show raw */
        size_t time_str_len = (size_t)i;
        size_t copy_len = (size_t)((time_str_len > (output_size - 1U)) ? (size_t)(output_size - 1U) : time_str_len);
        noxtls_copy_u8((uint8_t *)(void *)(output), (size_t)copy_len, (const uint8_t *)(const void *)(time_str), (size_t)copy_len);
        output[copy_len] = 0U;
    }

    if(rc != NOXTLS_RETURN_SUCCESS) {
        output[0] = 0U;  /* never leave a partial or unterminated string behind on error */
    }
    return rc;
}

/**
 * @brief Initialize certificate chain
 *
 * This function initializes a certificate chain.
 *
 * @param[in] chain The certificate chain to initialize.
 * @return The return code of the function.
 */
noxtls_return_t noxtls_x509_certificate_chain_init(x509_certificate_chain_t *chain)
{
    if(chain == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    /* Nothing is allocated until the first certificate is added (an empty presented chain,
     * e.g. a leaf-only peer, costs no heap). */
    noxtls_secure_zero((chain), sizeof(x509_certificate_chain_t));

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Make room for at least @p capacity certificates in @p chain.
 *
 * Grows the slot array to exactly @p capacity (never shrinks). Slots are small views
 * (sizeof(x509_certificate_t)); each certificate's DER is a separate allocation, so the
 * contiguous request is capacity * sizeof(x509_certificate_t) only.
 *
 * @param[in,out] chain Initialized chain.
 * @param[in] capacity Required number of slots.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, NOXTLS_RETURN_NOT_ENOUGH_MEMORY, or NOXTLS_RETURN_FAILED on size overflow.
 */
noxtls_return_t noxtls_x509_certificate_chain_reserve(x509_certificate_chain_t *chain, uint32_t capacity)
{
    x509_certificate_t *new_certs = NULL;

    if(chain == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(capacity <= chain->capacity) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if(capacity > (UINT32_MAX / (uint32_t)sizeof(x509_certificate_t))) {
        return NOXTLS_RETURN_FAILED;
    }
#if NOXTLS_CONFIG_STATIC_MEMORY
    /* Static memory: one allocation of NOXTLS_STATIC_CHAIN_CAPACITY certificates, never grown. */
    if(capacity > (uint32_t)NOXTLS_STATIC_CHAIN_CAPACITY) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    capacity = (uint32_t)NOXTLS_STATIC_CHAIN_CAPACITY;
#endif
    if(chain->certs == NULL) {
        new_certs = (x509_certificate_t*)NOXTLS_CALLOC((size_t)capacity, sizeof(x509_certificate_t));
    } else {
        new_certs = (x509_certificate_t*)NOXTLS_REALLOC(chain->certs, (size_t)capacity * sizeof(x509_certificate_t));
    }
    if(new_certs == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    chain->certs = new_certs;
    chain->capacity = capacity;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Return the next free slot of @p chain, growing it linearly when full.
 * @internal
 *
 * @param[in,out] chain X.509 certificate chain.
 * @param[out] slot Slot.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509_chain_next_slot(x509_certificate_chain_t *chain, x509_certificate_t **slot)
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if(chain->count >= chain->capacity) {
        /* Linear growth by NOXTLS_X509_CHAIN_INITIAL_CAPACITY slots: no doubling, no reserve. */
#if NOXTLS_X509_CHAIN_INITIAL_CAPACITY > 0U
        uint32_t step = (uint32_t)NOXTLS_X509_CHAIN_INITIAL_CAPACITY;
#else
        uint32_t step = 1U;
#endif
        if(chain->capacity > (UINT32_MAX - step)) {
            return NOXTLS_RETURN_FAILED;
        }
        rc = noxtls_x509_certificate_chain_reserve(chain, chain->capacity + step);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return (rc == NOXTLS_RETURN_NOT_ENOUGH_MEMORY) ? NOXTLS_RETURN_FAILED : rc;
        }
    }
    *slot = &chain->certs[chain->count];
    (void)noxtls_x509_certificate_init(*slot);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Free certificate chain
 *
 * This function frees a certificate chain.
 *
 * @param[in] chain The certificate chain to free.
 * @return The return code of the function.
 */
noxtls_return_t noxtls_x509_certificate_chain_free(x509_certificate_chain_t *chain)
{
    if(chain == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    if(chain->certs != NULL) {
        uint32_t i = 0U;
        for(i = 0U; i < chain->count; i += 1U) {
            (void)noxtls_x509_certificate_free(&chain->certs[i]);
        }
        (void)noxtls_free(chain->certs);
        chain->certs = NULL;
    }

    noxtls_secure_zero((chain), sizeof(x509_certificate_chain_t));

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Add certificate to chain
 *
 * This function adds a certificate to a certificate chain.
 *
 * @param[in] chain The certificate chain to add the certificate to.
 * @param[in] cert The certificate to add to the chain.
 * @return The return code of the function.
 */
noxtls_return_t noxtls_x509_certificate_chain_add(x509_certificate_chain_t *chain, const x509_certificate_t *cert)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    x509_certificate_t *dst = NULL;

    if((chain == NULL) || (cert == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    rc = x509_chain_next_slot(chain, &dst);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    /* Allow adding an init-only cert (no raw_data) for empty slot / unit tests. */
    if((cert->raw_data == NULL) || (cert->raw_data_len == 0U)) {
        chain->count += 1U;
        return NOXTLS_RETURN_SUCCESS;
    }

    /* Deep-copy by reparsing source DER (the copy owns its DER even when @p cert borrows). */
    rc = noxtls_x509_certificate_parse_der(dst, cert->raw_data, cert->raw_data_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_x509_certificate_free(dst);
        return rc;
    }

    chain->count += 1U;

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Parse a DER certificate directly into a new chain slot.
 * @internal
 *
 * @param[in,out] chain X.509 certificate chain.
 * @param[in] der Input data buffer.
 * @param[in] der_len Length in bytes.
 * @param[in] copy Copy.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509_chain_add_der_common(x509_certificate_chain_t *chain, const uint8_t *der, uint32_t der_len,
                                                 int copy)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    x509_certificate_t *dst = NULL;

    if((chain == NULL) || (der == NULL) || (der_len == 0U)) {
        return NOXTLS_RETURN_NULL;
    }
    rc = x509_chain_next_slot(chain, &dst);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = (copy != 0) ? noxtls_x509_certificate_parse_der(dst, der, der_len)
                     : noxtls_x509_certificate_parse_der_nocopy(dst, der, der_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_x509_certificate_free(dst);
        return rc;
    }
    chain->count += 1U;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Parse a DER certificate into the chain (one owned DER copy, no temporary certificate).
 *
 * @param[in,out] chain Initialized chain.
 * @param[in] der Certificate DER.
 * @param[in] der_len Length of @p der.
 * @return NOXTLS_RETURN_SUCCESS or a parse / memory error (the chain is unchanged on error).
 */
noxtls_return_t noxtls_x509_certificate_chain_add_der(x509_certificate_chain_t *chain, const uint8_t *der, uint32_t der_len)
{
    return x509_chain_add_der_common(chain, der, der_len, 1);
}

/**
 * @brief Parse a DER certificate into the chain without copying it (borrow mode).
 *
 * @param[in,out] chain Initialized chain.
 * @param[in] der Certificate DER; must stay valid and unchanged until the chain is freed.
 * @param[in] der_len Length of @p der.
 * @return NOXTLS_RETURN_SUCCESS or a parse / memory error (the chain is unchanged on error).
 */
noxtls_return_t noxtls_x509_certificate_chain_add_der_nocopy(x509_certificate_chain_t *chain, const uint8_t *der,
                                                             uint32_t der_len)
{
    return x509_chain_add_der_common(chain, der, der_len, 0);
}

/**
 * @brief Parse a peer-presented intermediate into a bounded, pre-reserved chain.
 *
 * The leaf is not part of @p chain. Rejecting at the append boundary prevents a peer from
 * spending parser or allocator work on certificates that trust verification cannot consider.
 * In heap builds reserve the configured limit on the first append. Static builds already
 * allocate a fixed, potentially smaller array. Leaf-only messages need no intermediate slots.
 *
 * @param[in,out] chain Initialized peer-presented intermediate chain.
 * @param[in] der Certificate DER borrowed until the chain is freed.
 * @param[in] der_len Length of @p der.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED at the count limit, or the parse / memory error returned by the ordinary borrow-mode append path.
 */
noxtls_return_t noxtls_x509_certificate_chain_add_presented_der_nocopy(x509_certificate_chain_t *chain,
                                                                       const uint8_t *der, uint32_t der_len)
{
    if((chain == NULL) || (der == NULL) || (der_len == 0U)) {
        return NOXTLS_RETURN_NULL;
    }
    if(chain->count >= NOXTLS_X509_MAX_PRESENTED_CERTS) {
        return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
    }
#if !NOXTLS_CONFIG_STATIC_MEMORY
    if(chain->capacity < NOXTLS_X509_MAX_PRESENTED_CERTS) {
        noxtls_return_t rc = noxtls_x509_certificate_chain_reserve(chain, NOXTLS_X509_MAX_PRESENTED_CERTS);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return (rc == NOXTLS_RETURN_NOT_ENOUGH_MEMORY) ? NOXTLS_RETURN_FAILED : rc;
        }
    }
#endif
    return x509_chain_add_der_common(chain, der, der_len, 0);
}

/**
 * @brief Verify certificate chain integrity and RFC 5280 path constraints.
 *
 * Verifies an ordered certificate chain [leaf, intermediate..., root] including DN chaining,
 * signatures, validity windows, BasicConstraints (cA and pathLenConstraint), KeyUsage
 * (keyCertSign), and NameConstraints. Note: this function treats chain->certs[chain->count - 1]
 * as the chain root without checking an external trust store; for verifying untrusted peer
 * chains against configured trust anchors use noxtls_x509_verify_server_cert_trust*() or
 * noxtls_x509_verify_client_cert_trust*().
 *
 * @param[in] chain The certificate chain to verify.
 * @return The return code of the function.
 */
noxtls_return_t noxtls_x509_certificate_chain_verify(const x509_certificate_chain_t *chain)
{
    uint32_t i = 0U;

    if(chain == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    if((chain->count == 0U) || (chain->certs == NULL)) {
        return NOXTLS_RETURN_FAILED;
    }

    if((chain->count > 1U) && (chain->certs[0].basic_constraints_ca == 1)) {
        cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED, &chain->certs[0], NULL, 0, 0);
        return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
    }

    if(chain->count == 1U) {
        const x509_certificate_t *only = &chain->certs[0];
        noxtls_return_t rc = NOXTLS_RETURN_FAILED;
        if(x509_issuer_name_matches(only, only) == 0) {
            cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED, only, NULL, 0, 0);
            return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
        }
        rc = noxtls_x509_certificate_verify_signature(only, only);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            s_cert_fail_info.cert_index = 0U;
            s_cert_fail_info.return_code = NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
            return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
        }
    }

    /* Verify each certificate is issued and signed by the next one, enforcing RFC 5280 constraints. */
    {
        uint32_t non_self_issued = 0U;
        uint32_t nc_budget = NOXTLS_X509_MAX_NC_COMPARISONS;
        for(i = 0U; i < (chain->count - 1U); i += 1U) {
            const x509_certificate_t *child = &chain->certs[i];
            const x509_certificate_t *issuer = &chain->certs[i + 1U];
            int issuer_is_root = ((i + 1U) == (chain->count - 1U)) ? 1 : 0;
            noxtls_return_t rc = NOXTLS_RETURN_FAILED;

            if(x509_issuer_name_matches(child, issuer) == 0) {
                cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED, child, NULL, 0, i);
                return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
            }

            rc = noxtls_x509_certificate_verify_signature(child, issuer);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                s_cert_fail_info.cert_index = i;
                s_cert_fail_info.return_code = NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
                return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
            }

            rc = noxtls_x509_certificate_check_validity(child);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                s_cert_fail_info.cert_index = i;
                return rc;  /* CERT_EXPIRED or CERT_NOT_YET_VALID already set by check_validity */
            }

            rc = x509_issuer_policy_check(issuer, i, non_self_issued, issuer_is_root, 0U);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                return rc;
            }

            if((issuer->ext_flags & X509_EXT_FLAG_NAME_CONSTRAINTS) != 0U) {
                uint32_t k = 0U;
                for(k = 0U; k <= i; k += 1U) {
                    const x509_certificate_t *below = &chain->certs[k];
                    if(k > 0U) {
                        if(x509_issuer_name_matches(below, below) != 0) {
                            continue;
                        }
                    }
                    if(x509_nc_check_cert(issuer, below, (k == 0U) ? 1 : 0, &nc_budget) != NOXTLS_RETURN_SUCCESS) {
                        cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED, below, NULL, 0, k);
                        return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
                    }
                }
            }

            if(issuer_is_root == 0) {
                if(x509_issuer_name_matches(issuer, issuer) == 0) {
                    non_self_issued += 1U;
                }
            }
        }
    }

    /* Check validity of last certificate (root CA) */
    {
        noxtls_return_t rc = noxtls_x509_certificate_check_validity(&chain->certs[chain->count - 1U]);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            s_cert_fail_info.cert_index = chain->count - 1U;
            return rc;
        }
    }

    return NOXTLS_RETURN_SUCCESS;
}
/**
 * @brief Compare two Distinguished Names
 * @internal
 *
 * This function compares two Distinguished Names.
 *
 * @param[in] lhs The left-hand side Distinguished Name.
 * @param[in] lhs_len The length of the left-hand side Distinguished Name.
 * @param[in] rhs The right-hand side Distinguished Name.
 * @param[in] rhs_len The length of the right-hand side Distinguished Name.
 * @return The return code of the function.
 */
static int x509_dn_equal(const uint8_t *lhs, uint32_t lhs_len, const uint8_t *rhs, uint32_t rhs_len)
{
    if((lhs == NULL) || (rhs == NULL)) {
        return 0;
    }
    if(lhs_len != rhs_len) {
        return 0;
    }
    if(lhs_len == 0U) {
        return 1;
    }
    return (noxtls_ct_memcmp(lhs, rhs, (size_t)lhs_len) == 0) ? 1 : 0;
}

/**
 * @brief Check whether two parsed certificates are the same certificate.
 * @internal
 *
 * Identity is decided by the full DER TBSCertificate plus the signature value, never by
 * subject, serial number or public key alone: an attacker can copy any of those fields
 * into a certificate signed with their own key.
 *
 * @param[in] lhs The left-hand side certificate.
 * @param[in] rhs The right-hand side certificate.
 * @return 1 when both certificates are byte-identical, 0 otherwise.
 */
static int x509_cert_identical(const x509_certificate_t *lhs, const x509_certificate_t *rhs)
{
    int same = 0;

    if((lhs == NULL) || (rhs == NULL)) {
        return 0;
    }
    if(lhs == rhs) {
        return 1;
    }
    if((lhs->raw_data != NULL) && (rhs->raw_data != NULL) &&
       (lhs->raw_data_len > 0U) && (rhs->raw_data_len > 0U)) {
        if(lhs->raw_data_len == rhs->raw_data_len) {
            if(noxtls_ct_memcmp(lhs->raw_data, rhs->raw_data, (size_t)lhs->raw_data_len) == 0) {
                same = 1;
            }
        }
        return same;
    }
    if((lhs->tbs_certificate == NULL) || (rhs->tbs_certificate == NULL) ||
       (lhs->tbs_certificate_len == 0U) ||
       (lhs->tbs_certificate_len != rhs->tbs_certificate_len) ||
       (lhs->signature_len == 0U) ||
       (lhs->signature_len != rhs->signature_len) ||
       (lhs->signature == NULL) || (rhs->signature == NULL) ||
       (lhs->signature_algorithm_oid_len != rhs->signature_algorithm_oid_len) ||
       (lhs->signature_algorithm_oid == NULL) || (rhs->signature_algorithm_oid == NULL)) {
        return 0;
    }
    {
        int diff = noxtls_ct_memcmp(lhs->tbs_certificate, rhs->tbs_certificate, (size_t)lhs->tbs_certificate_len);
        if(diff == 0) {
            diff = noxtls_ct_memcmp(lhs->signature_algorithm_oid, rhs->signature_algorithm_oid, (size_t)lhs->signature_algorithm_oid_len);
        }
        if(diff == 0) {
            diff = noxtls_ct_memcmp(lhs->signature, rhs->signature, (size_t)lhs->signature_len);
        }
        if(diff == 0) {
            same = 1;
        }
    }
    return same;
}

/**
 * @brief Check issuer policy
 * @internal
 *
 * This function checks the policy of an issuer.
 *
 * A presented intermediate must assert cA=TRUE. A trust anchor without a basicConstraints
 * extension (v1 roots, or v3 roots generated without it) is accepted as an unconstrained legacy
 * anchor, but constraints an anchor does carry are enforced: cA=FALSE, a Key Usage without
 * keyCertSign and pathLenConstraint all apply to anchors as to intermediates.
 *
 * @param[in] issuer The issuer to check the policy of.
 * @param[in] path_depth_below The path depth below the issuer.
 * @param[in] non_self_issued_below Non self issued below.
 * @param[in] is_anchor Nonzero when @p issuer is a configured trust anchor.
 * @param[in] required_eku Required Extended Key Usage.
 * @return The return code of the function.
 */
static noxtls_return_t x509_issuer_policy_check(const x509_certificate_t *issuer, uint32_t path_depth_below,
                                                uint32_t non_self_issued_below,
                                                int is_anchor, uint32_t required_eku)
{
    if(issuer == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if((issuer->basic_constraints_ca != 1) &&
       ((is_anchor == 0) || (issuer->basic_constraints_ca != -1))) {
        cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED, issuer, NULL, 0, path_depth_below + 1U);
        return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
    }
    if(((issuer->ext_flags & X509_EXT_FLAG_KEY_USAGE) != 0U) &&
       ((issuer->key_usage_bits & X509_KEY_USAGE_KEY_CERT_SIGN) == 0U)) {
        cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED, issuer, NULL, 0, path_depth_below + 1U);
        return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
    }
    if((required_eku != 0U) &&
       ((issuer->ext_flags & X509_EXT_FLAG_EXT_KEY_USAGE) != 0U) &&
       ((issuer->ext_key_usage_bits & (required_eku | X509_EKU_ANY)) == 0U)) {
        cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED, issuer, NULL, 0, path_depth_below + 1U);
        return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
    }
    if((issuer->basic_constraints_path_len != X509_BC_PATH_LEN_ABSENT) &&
       (non_self_issued_below > (uint32_t)issuer->basic_constraints_path_len)) {
        cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED, issuer, NULL, 0, path_depth_below + 1U);
        return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Check leaf policy
 * @internal
 *
 * This function checks the policy of a leaf certificate.
 *
 * @param[in] leaf The leaf certificate to check the policy of.
 * @param[in] required_eku The required Extended Key Usage; 0 = unset, no EKU check.
 * @return The return code of the function.
 */
static noxtls_return_t x509_leaf_policy_check(const x509_certificate_t *leaf, uint32_t required_eku)
{
    uint32_t required_key_usage = X509_KEY_USAGE_DIGITAL_SIGNATURE;

    if(leaf == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(leaf->basic_constraints_ca == 1) {
        cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_PURPOSE, leaf, NULL, 0, 0);
        return NOXTLS_RETURN_CERT_VERIFY_PURPOSE;
    }
    /* required_eku 0 is "no purpose set": no Extended Key Usage check, as with an explicit policy. */
    if((required_eku != 0U) && ((leaf->ext_flags & X509_EXT_FLAG_EXT_KEY_USAGE) != 0U) &&
       ((leaf->ext_key_usage_bits & (required_eku | X509_EKU_ANY)) == 0U)) {
        cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_PURPOSE, leaf, NULL, 0, 0);
        return NOXTLS_RETURN_CERT_VERIFY_PURPOSE;
    }
    if(required_eku == X509_EKU_SERVER_AUTH) {
        required_key_usage = X509_KEY_USAGE_DIGITAL_SIGNATURE |
                             X509_KEY_USAGE_KEY_ENCIPHERMENT |
                             X509_KEY_USAGE_KEY_AGREEMENT;
    } else if(required_eku == X509_EKU_CLIENT_AUTH) {
        required_key_usage = X509_KEY_USAGE_DIGITAL_SIGNATURE |
                             X509_KEY_USAGE_KEY_AGREEMENT;
    } else {
         /* MISRA 15.7: no remaining alternative */
     }
    if(((leaf->ext_flags & X509_EXT_FLAG_KEY_USAGE) != 0U) &&
       ((leaf->key_usage_bits & required_key_usage) == 0U)) {
        cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_PURPOSE, leaf, NULL, 0, 0);
        return NOXTLS_RETURN_CERT_VERIFY_PURPOSE;
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Return 1 for DirectoryString types compared with RFC 4518 caseIgnoreMatch here.
 * @internal
 *
 * @param[in] tag Tag.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509_name_value_is_string(uint8_t tag)
{
    return ((tag == 0x13U) || (tag == 0x0CU)) ? 1 : 0;  /* PrintableString, UTF8String */
}

/**
 * @brief Compare two attribute values after RFC 4518-style preparation.
 * @internal
 *
 * Leading/trailing spaces are ignored, internal runs of spaces count as one, ASCII letters are
 * compared case-insensitively; every other octet must match exactly (no Unicode folding).
 *
 * @param[in] a A.
 * @param[in] a_len A length.
 * @param[in] b B.
 * @param[in] b_len B length.
 * @return 1 when the prepared values are equal, 0 otherwise.
 */
static int x509_name_value_equal_prepared(const uint8_t *a, uint32_t a_len, const uint8_t *b, uint32_t b_len)
{
    uint32_t i = 0U;
    uint32_t j = 0U;

    while((i < a_len) && (a[i] == (uint8_t)' ')) {
        i += 1U;
    }
    while((j < b_len) && (b[j] == (uint8_t)' ')) {
        j += 1U;
    }
    while((a_len > i) && (a[a_len - 1U] == (uint8_t)' ')) {
        a_len -= 1U;
    }
    while((b_len > j) && (b[b_len - 1U] == (uint8_t)' ')) {
        b_len -= 1U;
    }

    while((i < a_len) && (j < b_len)) {
        uint8_t ca = a[i];
        uint8_t cb = b[j];
        if((ca == (uint8_t)' ') && (cb == (uint8_t)' ')) {
            while((i < a_len) && (a[i] == (uint8_t)' ')) {
                i += 1U;
            }
            while((j < b_len) && (b[j] == (uint8_t)' ')) {
                j += 1U;
            }
        } else {
            if((ca >= (uint8_t)'A') && (ca <= (uint8_t)'Z')) {
                ca = (uint8_t)(ca + 32U);
            }
            if((cb >= (uint8_t)'A') && (cb <= (uint8_t)'Z')) {
                cb = (uint8_t)(cb + 32U);
            }
            if(ca != cb) {
                return 0;
            }
            i += 1U;
            j += 1U;
        }
    }
    return ((i == a_len) && (j == b_len)) ? 1 : 0;
}

/**
 * @brief Compare two DER Names (RDNSequence contents) per RFC 5280 Section 7.1.
 * @internal
 *
 * Both names must have the same RDNs in the same order, each with the same attribute types in
 * the same order. Values match when their DER is identical or, for PrintableString/UTF8String
 * values, when they are equal after x509_name_value_equal_prepared(). Malformed names never match.
 *
 * @param[in] a A.
 * @param[in] a_len A length.
 * @param[in] b B.
 * @param[in] b_len B length.
 * @return 1 when the names match, 0 otherwise.
 */
static int x509_name_equal_normalized(const uint8_t *a, uint32_t a_len, const uint8_t *b, uint32_t b_len)
{
    const uint8_t *pa = a;
    const uint8_t *pb = b;
    const uint8_t *ea = NULL;
    const uint8_t *eb = NULL;

    if((a == NULL) || (b == NULL)) {
        return 0;
    }
    ea = &a[a_len];
    eb = &b[b_len];
    while(((uintptr_t)pa < (uintptr_t)ea) && ((uintptr_t)pb < (uintptr_t)eb)) {
        const uint8_t *set_a = NULL;
        const uint8_t *set_b = NULL;
        uint32_t set_a_len = 0U;
        uint32_t set_b_len = 0U;
        const uint8_t *set_a_end = NULL;
        const uint8_t *set_b_end = NULL;

        if(asn1_get_tlv_span(&pa, ea, 0x31U, &set_a, &set_a_len) != NOXTLS_RETURN_SUCCESS) {
            return 0;
        }
        if((asn1_get_tlv_span(&pb, eb, 0x31U, &set_b, &set_b_len) != NOXTLS_RETURN_SUCCESS) ||
           (set_a_len == 0U) || (set_b_len == 0U)) {
            return 0;
        }
        set_a_end = &set_a[set_a_len];
        set_b_end = &set_b[set_b_len];
        while(((uintptr_t)set_a < (uintptr_t)set_a_end) && ((uintptr_t)set_b < (uintptr_t)set_b_end)) {
            const uint8_t *atv_a = NULL;
            const uint8_t *atv_b = NULL;
            uint32_t atv_a_len = 0U;
            uint32_t atv_b_len = 0U;
            const uint8_t *oid_a = NULL;
            const uint8_t *oid_b = NULL;
            uint32_t oid_a_len = 0U;
            uint32_t oid_b_len = 0U;
            uint8_t tag_a = 0U;
            uint8_t tag_b = 0U;
            const uint8_t *val_a = NULL;
            const uint8_t *val_b = NULL;
            uint32_t val_a_len = 0U;
            uint32_t val_b_len = 0U;

            if(asn1_get_tlv_span(&set_a, set_a_end, 0x30U, &atv_a, &atv_a_len) != NOXTLS_RETURN_SUCCESS) {
                return 0;
            }
            if(asn1_get_tlv_span(&set_b, set_b_end, 0x30U, &atv_b, &atv_b_len) != NOXTLS_RETURN_SUCCESS) {
                return 0;
            }
            {
                const uint8_t *atv_a_end = &atv_a[atv_a_len];
                const uint8_t *atv_b_end = &atv_b[atv_b_len];
                if(asn1_get_oid_span(&atv_a, atv_a_end, &oid_a, &oid_a_len) != NOXTLS_RETURN_SUCCESS) {
                    return 0;
                }
                if(asn1_get_oid_span(&atv_b, atv_b_end, &oid_b, &oid_b_len) != NOXTLS_RETURN_SUCCESS) {
                    return 0;
                }
                if(oid_equal(oid_a, oid_a_len, oid_b, oid_b_len) == 0) {
                    return 0;
                }
                if(asn1_get_any_tlv(&atv_a, atv_a_end, &tag_a, &val_a, &val_a_len) != NOXTLS_RETURN_SUCCESS) {
                    return 0;
                }
                if((asn1_get_any_tlv(&atv_b, atv_b_end, &tag_b, &val_b, &val_b_len) != NOXTLS_RETURN_SUCCESS) ||
                   ((uintptr_t)atv_a != (uintptr_t)atv_a_end) ||
                   ((uintptr_t)atv_b != (uintptr_t)atv_b_end)) {
                    return 0;
                }
            }
            int identical = 0;
            if((tag_a == tag_b) && (val_a_len == val_b_len)) {
                identical = (noxtls_ct_memcmp(val_a, val_b, (size_t)val_a_len) == 0) ? 1 : 0;
            }
            if(identical != 0) {
                /* identical encoding */
            } else if((x509_name_value_is_string(tag_a) != 0) && (x509_name_value_is_string(tag_b) != 0) &&
                      (x509_name_value_equal_prepared(val_a, val_a_len, val_b, val_b_len) != 0)) {
                /* equal after string preparation */
            } else {
                /* MISRA 15.7: attribute values differ */
                return 0;
            }
        }
        if(((uintptr_t)set_a != (uintptr_t)set_a_end) || ((uintptr_t)set_b != (uintptr_t)set_b_end)) {
            return 0;  /* different number of attributes in this RDN */
        }
    }
    return (((uintptr_t)pa == (uintptr_t)ea) && ((uintptr_t)pb == (uintptr_t)eb)) ? 1 : 0;
}

/**
 * @brief Check whether a candidate's subject name matches a certificate's issuer name.
 * @internal
 *
 * Name matching only selects candidates; it never establishes trust on its own.
 *
 * @param[in] subject_cert Certificate whose issuer is being looked up.
 * @param[in] candidate Candidate issuer certificate.
 * @return 1 when the names match, 0 otherwise.
 */
static int x509_issuer_name_matches(const x509_certificate_t *subject_cert, const x509_certificate_t *candidate)
{
    int dn_match = x509_dn_equal(subject_cert->issuer, subject_cert->issuer_len,
                                 candidate->subject, candidate->subject_len);

    if(dn_match == 0) {
        /* RFC 5280 Section 7.1: names that differ only in string type (PrintableString /
         * UTF8String), letter case or insignificant spaces still match. Compared per RDN on the
         * DER, never on the (lossy, truncated) rendered text. */
        dn_match = x509_name_equal_normalized(subject_cert->issuer, subject_cert->issuer_len,
                                              candidate->subject, candidate->subject_len);
    }
    return dn_match;
}

/**
 * @brief Check AuthorityKeyIdentifier / SubjectKeyIdentifier consistency (RFC 5280 4.2.1.1, 4.2.1.2).
 * @internal
 *
 * @param[in] subject_cert Certificate whose issuer is being looked up.
 * @param[in] candidate Candidate issuer certificate.
 * @return 1 when either identifier is absent or both are equal, 0 when they differ.
 */
static int x509_key_id_matches(const x509_certificate_t *subject_cert, const x509_certificate_t *candidate)
{
    int match = 1;

    if((subject_cert->authority_key_id_len > 0U) && (candidate->subject_key_id_len > 0U)) {
        if(subject_cert->authority_key_id_len != candidate->subject_key_id_len) {
            match = 0;
        } else if(noxtls_ct_memcmp(subject_cert->authority_key_id, candidate->subject_key_id,
                                   (size_t)subject_cert->authority_key_id_len) != 0) {
            match = 0;
        } else {
            /* MISRA 15.7: identifiers are equal */
        }
    }
    return match;
}

/* -------------------------------------------------------------------------- */
/* Name constraints (RFC 5280 4.2.1.10, 6.1.3 (b)/(c))                         */
/* -------------------------------------------------------------------------- */

/**
 * @brief Lower-case one ASCII octet.
 * @internal
 *
 * @param[in] c C.
 * @return Computed value.
 */
static uint8_t x509_ascii_lower(uint8_t c)
{
    return ((c >= (uint8_t)'A') && (c <= (uint8_t)'Z')) ? (uint8_t)(c + 32U) : c;
}

/**
 * @brief Case-insensitive ASCII comparison of two equal-length spans; 1 when equal.
 * @internal
 *
 * @param[in] a A.
 * @param[in] b B.
 * @param[in] len Length of the input data in bytes.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509_ascii_ieq(const uint8_t *a, const uint8_t *b, uint32_t len)
{
    uint32_t i = 0U;
    int eq = 1;
    for(i = 0U; (i < len) && (eq != 0); i += 1U) {
        if(x509_ascii_lower(a[i]) != x509_ascii_lower(b[i])) {
            eq = 0;
        }
    }
    return eq;
}

/**
 * @brief dNSName subtree match: @p name equals @p base or is a subdomain of it.
 * @internal
 *
 * A base with a leading '.' matches subdomains only; an empty base matches every name.
 * Comparison is ASCII case-insensitive.
 *
 * @param[in] base Base.
 * @param[in] base_len Base length.
 * @param[in] name Name.
 * @param[in] name_len Name length.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509_nc_dns_match(const uint8_t *base, uint32_t base_len, const uint8_t *name, uint32_t name_len)
{
    int match = 0;

    if(base_len == 0U) {
        match = 1;
    } else if(base[0] == (uint8_t)'.') {
        match = ((name_len > base_len) &&
                 (x509_ascii_ieq(&name[name_len - base_len], base, base_len) != 0)) ? 1 : 0;
    } else if(name_len == base_len) {
        match = x509_ascii_ieq(name, base, base_len);
    } else if(name_len > base_len) {
        match = ((name[name_len - base_len - 1U] == (uint8_t)'.') &&
                 (x509_ascii_ieq(&name[name_len - base_len], base, base_len) != 0)) ? 1 : 0;
    } else {
        /* MISRA 15.7: name shorter than the constraint */
    }
    return match;
}

/**
 * @brief Return 1 when a dNSName @p name overlaps an excluded subtree @p base.
 * @internal
 *
 * In addition to standard subtree containment (x509_nc_dns_match()), a wildcard certificate name
 * "*.suffix" matches every single-label subdomain "<label>.suffix" and therefore intersects any
 * excluded subtree whose parent domain is "suffix" (e.g. excluded "admin.example.com" must reject
 * "*.example.com").
 *
 * @param[in] base Base.
 * @param[in] base_len Base length.
 * @param[in] name Name.
 * @param[in] name_len Name length.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509_nc_dns_excluded_match(const uint8_t *base, uint32_t base_len, const uint8_t *name, uint32_t name_len)
{
    if(x509_nc_dns_match(base, base_len, name, name_len) != 0) {
        return 1;
    }
    if((name_len > 2U) && (name[0] == (uint8_t)'*') && (name[1] == (uint8_t)'.')) {
        /* Wildcard "*.<suffix>" covers any single-label "<label>.<suffix>" in base. */
        const uint8_t *suffix = &name[1];  /* includes leading '.' */
        uint32_t suffix_len = name_len - 1U;
        if((base_len > suffix_len) && (base[0] != (uint8_t)'.')) {
            uint32_t first_dot = 0U;
            while((first_dot < base_len) && (base[first_dot] != (uint8_t)'.')) {
                first_dot += 1U;
            }
            if((first_dot > 0U) && ((base_len - first_dot) == suffix_len) &&
               (x509_ascii_ieq(&base[first_dot], suffix, suffix_len) != 0)) {
                return 1;
            }
        }
    }
    return 0;
}

/**
 * @brief rfc822Name subtree match (mailbox, host, or ".domain" constraint).
 * @internal
 *
 * @param[in] base Base.
 * @param[in] base_len Base length.
 * @param[in] name Name.
 * @param[in] name_len Name length.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509_nc_email_match(const uint8_t *base, uint32_t base_len, const uint8_t *name, uint32_t name_len)
{
    uint32_t at = name_len;
    uint32_t i = 0U;
    uint32_t base_at = base_len;
    int match = 0;

    if(base_len == 0U) {
        return 1;  /* empty rfc822Name subtree matches all rfc822Name values (RFC 5280 4.2.1.10) */
    }
    for(i = 0U; i < name_len; i += 1U) {
        if(name[i] == (uint8_t)'@') {
            at = i;
        }
    }
    for(i = 0U; i < base_len; i += 1U) {
        if(base[i] == (uint8_t)'@') {
            base_at = i;
        }
    }
    if(at >= name_len) {
        return 0;  /* not a mailbox */
    }
    if(base_at < base_len) {
        /* Exact mailbox: local part case-sensitive, domain case-insensitive. */
        if((name_len == base_len) && (at == base_at)) {
            if((noxtls_ct_memcmp(name, base, (size_t)at) == 0) &&
               (x509_ascii_ieq(&name[at], &base[at], name_len - at) != 0)) {
                match = 1;
            }
        }
    } else if((base_len > 0U) && (base[0] == (uint8_t)'.')) {
        uint32_t dom_len = name_len - at - 1U;
        match = ((dom_len > base_len) &&
                 (x509_ascii_ieq(&name[name_len - base_len], base, base_len) != 0)) ? 1 : 0;
    } else {
        uint32_t dom_len = name_len - at - 1U;
        match = ((dom_len == base_len) && (x509_ascii_ieq(&name[at + 1U], base, base_len) != 0)) ? 1 : 0;
    }
    return match;
}

/**
 * @brief iPAddress subtree match: @p base is address || mask (8 or 32 octets).
 * @internal
 *
 * @param[in] base Base.
 * @param[in] base_len Base length.
 * @param[in] name Name.
 * @param[in] name_len Name length.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509_nc_ip_match(const uint8_t *base, uint32_t base_len, const uint8_t *name, uint32_t name_len)
{
    uint32_t i = 0U;
    int match = 0;

    if((name_len == 4U) || (name_len == 16U)) {
        if(base_len == (2U * name_len)) {
            match = 1;
            for(i = 0U; i < name_len; i += 1U) {
                uint8_t mask = base[name_len + i];
                if((uint8_t)(name[i] & mask) != (uint8_t)(base[i] & mask)) {
                    match = 0;
                }
            }
        }
    }
    return match;
}

/**
 * @brief directoryName subtree match: @p base_name (Name TLV) is an RDN prefix of @p rdns.
 * @internal
 *
 * @param[in] base_name Contents of the [4] GeneralName (a Name SEQUENCE TLV).
 * @param[in] base_len Length of @p base_name.
 * @param[in] rdns RDNSequence contents of the name being checked.
 * @param[in] rdns_len Length of @p rdns.
 * @return 1 when every RDN of the base matches the leading RDNs of the name (RFC 5280 7.1 rules).
 */
static int x509_nc_dn_match(const uint8_t *base_name, uint32_t base_len, const uint8_t *rdns, uint32_t rdns_len)
{
    const uint8_t *bp = base_name;
    const uint8_t *base_rdns = NULL;
    uint32_t base_rdns_len = 0U;
    const uint8_t *b = NULL;
    const uint8_t *be = NULL;
    const uint8_t *n = rdns;
    const uint8_t *ne = &rdns[rdns_len];

    if((base_name == NULL) || (rdns == NULL)) {
        return -1;  /* missing Name or RDN: fail closed */
    }
    if((asn1_get_tlv_span(&bp, &base_name[base_len], 0x30U, &base_rdns, &base_rdns_len) != NOXTLS_RETURN_SUCCESS) ||
       ((uintptr_t)bp != (uintptr_t)(&base_name[base_len]))) {
        return -1;  /* malformed base Name: fail closed */
    }
    if(x509_validate_dn_rdns(base_rdns, base_rdns_len) == 0) {
        return -1;  /* malformed base RDN: fail closed */
    }
    if(x509_validate_dn_rdns(rdns, rdns_len) == 0) {
        return -1;  /* malformed RDN: fail closed */
    }
    b = base_rdns;
    be = &base_rdns[base_rdns_len];
    /* Advance n past as many RDNs as the base holds, then compare the two prefixes. */
    while((uintptr_t)b < (uintptr_t)be) {
        const uint8_t *set = NULL;
        uint32_t set_len = 0U;
        if(asn1_get_tlv_span(&b, be, 0x31U, &set, &set_len) != NOXTLS_RETURN_SUCCESS) {
            return -1;
        }
        if((uintptr_t)n >= (uintptr_t)ne) {
            return 0;  /* subject has fewer RDNs than the constraint prefix */
        }
        if(asn1_get_tlv_span(&n, ne, 0x31U, &set, &set_len) != NOXTLS_RETURN_SUCCESS) {
            return -1;
        }
    }
    {
        uintptr_t prefix = (uintptr_t)n - (uintptr_t)rdns;
        if(base_rdns_len == 0U) {
            return 1;
        }
        if(x509_dn_equal(base_rdns, base_rdns_len, rdns, (uint32_t)prefix) != 0) {
            return 1;
        }
        return x509_name_equal_normalized(base_rdns, base_rdns_len, rdns, (uint32_t)prefix);
    }
}

/**
 * @brief Check one name of form @p tag against a NameConstraints extension.
 * @internal
 *
 * Excluded subtrees of the same form must not match; when permitted subtrees of the same form
 * exist, at least one must match. Forms this implementation cannot compare (otherName,
 * x400Address, ediPartyName, URI, registeredID) fail closed when the constraint names them
 * (RFC 5280 4.2.1.10: process the constraint or reject).
 *
 * @param[in] tag GeneralName tag of the name (0x81 rfc822Name, 0x82 dNSName, 0xA4 directoryName, 0x87 iPAddress, others unsupported). For 0xA4 @p name is RDNSequence contents.
 * @param[in] name Name.
 * @param[in] name_len Name length.
 * @param[in] permitted Permitted.
 * @param[in] permitted_len Permitted length.
 * @param[in] excluded Excluded.
 * @param[in] excluded_len Excluded length.
 * @param[in,out] budget Budget.
 * @return NOXTLS_RETURN_SUCCESS or NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED.
 */
static noxtls_return_t x509_nc_check_name(uint8_t tag, const uint8_t *name, uint32_t name_len,
                                          const uint8_t *permitted, uint32_t permitted_len,
                                          const uint8_t *excluded, uint32_t excluded_len,
                                          uint32_t *budget)
{
    uint32_t li = 0U;
    int permitted_has_form = 0;
    int permitted_matched = 0;

    for(li = 0U; li < 2U; li += 1U) {
        const uint8_t *sp = (li == 0U) ? excluded : permitted;
        uint32_t sl = (li == 0U) ? excluded_len : permitted_len;
        const uint8_t *se = NULL;
        if(sp == NULL) {
            continue;
        }
        se = &sp[sl];
        while((uintptr_t)sp < (uintptr_t)se) {
            uint8_t btag = 0U;
            const uint8_t *base = NULL;
            uint32_t base_len = 0U;
            int match = 0;
            if(x509_nc_next_subtree(&sp, se, &btag, &base, &base_len) != NOXTLS_RETURN_SUCCESS) {
                return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
            }
            {
                /* One unit per comparison plus one per 64 octets examined. */
                uint32_t cost = 1U;
                if(btag == tag) {
                    cost += (base_len >> 6U) + (name_len >> 6U);
                }
                if(cost > *budget) {
                    *budget = 0U;
                    return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
                }
                *budget -= cost;
            }
            if(btag != tag) {
                continue;
            }
            /* "host.example." names the same host as "host.example" but would not match a
             * subtree, so it cannot be judged. */
            if(((tag == 0x81U) || (tag == 0x82U)) && (name_len != 0U) && (name[name_len - 1U] == (uint8_t)'.')) {
                return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
            }
            if(tag == 0x82U) {
                match = (li == 0U) ? x509_nc_dns_excluded_match(base, base_len, name, name_len)
                                   : x509_nc_dns_match(base, base_len, name, name_len);
            } else if(tag == 0x81U) {
                match = x509_nc_email_match(base, base_len, name, name_len);
            } else if(tag == 0x87U) {
                match = x509_nc_ip_match(base, base_len, name, name_len);
            } else if(tag == 0xA4U) {
                match = x509_nc_dn_match(base, base_len, name, name_len);
                if(match < 0) {
                    return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
                }
            } else {
                /* Unsupported name form constrained by the CA: cannot be processed. */
                return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
            }
            if(li == 0U) {
                if(match != 0) {
                    return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;  /* within an excluded subtree */
                }
            } else {
                permitted_has_form = 1;
                if(match != 0) {
                    permitted_matched = 1;
                }
            }
        }
    }
    if((permitted_has_form != 0) && (permitted_matched == 0)) {
        return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Return 1 when a commonName value looks like a DNS host name (letters, digits, '-', '.', '*', with at least one '.'), so that it is subject to dNSName constraints.
 * @internal
 *
 * @param[in] v V.
 * @param[in] len Length of the input data in bytes.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509_nc_cn_is_hostname(const uint8_t *v, uint32_t len)
{
    uint32_t i = 0U;
    int dots = 0;
    for(i = 0U; i < len; i += 1U) {
        uint8_t c = x509_ascii_lower(v[i]);
        if(c == (uint8_t)'.') {
            dots = 1;
        } else if(((c >= (uint8_t)'a') && (c <= (uint8_t)'z')) || ((c >= (uint8_t)'0') && (c <= (uint8_t)'9')) ||
                  (c == (uint8_t)'-') || (c == (uint8_t)'*')) {
            /* host name character */
        } else {
            /* MISRA 15.7: not a host name character */
            return 0;
        }
    }
    return dots;
}

/**
 * @brief Check the subject attributes of @p cert that carry names subject to constraints: emailAddress (as rfc822Name) and, when @p check_cn is set, host-name-like commonName values (as dNSName).
 * @internal
 *
 * @param[in] cert X.509 certificate structure.
 * @param[in] check_cn Check cn.
 * @param[in] permitted Permitted.
 * @param[in] permitted_len Permitted length.
 * @param[in] excluded Excluded.
 * @param[in] excluded_len Excluded length.
 * @param[in,out] budget Budget.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509_nc_check_subject_attrs(const x509_certificate_t *cert, int check_cn,
                                                   const uint8_t *permitted, uint32_t permitted_len,
                                                   const uint8_t *excluded, uint32_t excluded_len,
                                                   uint32_t *budget)
{
    static const uint8_t oid_cn[] = { 0x55U, 0x04U, 0x03U };
    static const uint8_t oid_email[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x09U, 0x01U };
    const uint8_t *dn = cert->subject;
    const uint8_t *dn_end = NULL;

    if((dn == NULL) || (cert->subject_len == 0U)) {
        return NOXTLS_RETURN_SUCCESS;
    }
    dn_end = &dn[cert->subject_len];
    while((uintptr_t)dn < (uintptr_t)dn_end) {
        const uint8_t *set = NULL;
        uint32_t set_len = 0U;
        const uint8_t *set_end = NULL;
        if(asn1_get_tlv_span(&dn, dn_end, 0x31U, &set, &set_len) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
        }
        set_end = &set[set_len];
        while((uintptr_t)set < (uintptr_t)set_end) {
            const uint8_t *atv = NULL;
            uint32_t atv_len = 0U;
            const uint8_t *oid = NULL;
            uint32_t oid_len = 0U;
            uint8_t vtag = 0U;
            const uint8_t *val = NULL;
            uint32_t val_len = 0U;
            if(asn1_get_tlv_span(&set, set_end, 0x30U, &atv, &atv_len) != NOXTLS_RETURN_SUCCESS) {
                return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
            }
            {
                const uint8_t *atv_end = &atv[atv_len];
                if(asn1_get_oid_span(&atv, atv_end, &oid, &oid_len) != NOXTLS_RETURN_SUCCESS) {
                    return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
                }
                if((asn1_get_any_tlv(&atv, atv_end, &vtag, &val, &val_len) != NOXTLS_RETURN_SUCCESS) ||
                   ((uintptr_t)atv != (uintptr_t)atv_end)) {
                    return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
                }
            }
            if(oid_equal(oid, oid_len, oid_email, (uint32_t)sizeof(oid_email)) != 0) {
                if(x509_nc_check_name(0x81U, val, val_len, permitted, permitted_len, excluded, excluded_len,
                                      budget) != NOXTLS_RETURN_SUCCESS) {
                    return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
                }
            } else if(check_cn != 0) {
                if((oid_equal(oid, oid_len, oid_cn, (uint32_t)sizeof(oid_cn)) != 0) &&
                   (x509_cn_value_tag_ok(vtag) != 0)) {
                    const uint8_t *cn_val = val;
                    uint32_t cn_len = val_len;
                    x509_trim_cn_spaces(&cn_val, &cn_len);
                    if((cn_len > 0U) && (cn_len <= X509_CN_HOSTNAME_MAX) &&
                       (x509_bytes_have_nul(cn_val, cn_len) == 0) &&
                       (x509_nc_cn_is_hostname(cn_val, cn_len) != 0)) {
                        if(x509_nc_check_name(0x82U, cn_val, cn_len, permitted, permitted_len, excluded, excluded_len,
                                              budget) != NOXTLS_RETURN_SUCCESS) {
                            return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
                        }
                    }
                } else {
                    /* MISRA 15.7: attribute not subject to name constraints */
                }
            } else {
                /* MISRA 15.7: commonName checking not requested */
            }
        }
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Find the extnValue of the extension @p oid in a parsed certificate.
 * @internal
 *
 * @param[in] cert X.509 certificate structure.
 * @param[in] oid OID.
 * @param[in] oid_len OID length.
 * @param[out] value Value.
 * @param[in,out] value_len Value length.
 * @return 1 when found (value / value_len set), 0 otherwise.
 */
static int x509_cert_find_extension(const x509_certificate_t *cert, const uint8_t *oid, uint32_t oid_len,
                                    const uint8_t **value, uint32_t *value_len)
{
    const uint8_t *p = cert->extensions;
    const uint8_t *list = NULL;
    uint32_t list_len = 0U;
    const uint8_t *lp = NULL;
    const uint8_t *le = NULL;
    uint8_t step = X509_EXT_STEP_SKIP;

    if((p == NULL) || (cert->extensions_len < 2U)) {
        return 0;
    }
    if(asn1_get_tlv_span(&p, &cert->extensions[cert->extensions_len], 0x30U, &list, &list_len) != NOXTLS_RETURN_SUCCESS) {
        return 0;
    }
    lp = list;
    le = &list[list_len];
    while(step != X509_EXT_STEP_END) {
        const uint8_t *eoid = NULL;
        uint32_t eoid_len = 0U;
        int crit = 0;
        if(x509_ext_list_next(&lp, le, &eoid, &eoid_len, &crit, value, value_len, &step) != NOXTLS_RETURN_SUCCESS) {
            return 0;
        }
        if(step == X509_EXT_STEP_ITEM) {
            if(oid_equal(eoid, eoid_len, oid, oid_len) != 0) {
                return 1;
            }
        }
    }
    return 0;
}

/**
 * @brief Check every name of @p cert against the nameConstraints of @p ca.
 * @internal
 *
 * Names checked: every subjectAltName entry, the subject (as directoryName, when non-empty),
 * subject emailAddress attributes (as rfc822Name) and, for the end-entity certificate without a
 * dNSName SAN, host-name-like subject commonName values (as dNSName, because hostname matching
 * falls back to them).
 *
 * @param[in] ca Certificate carrying the constraints (X509_EXT_FLAG_NAME_CONSTRAINTS set).
 * @param[in] cert Certificate below @p ca in the path.
 * @param[in] is_leaf Nonzero for the end-entity certificate.
 * @param[in,out] budget Comparison units left for this validation.
 * @return NOXTLS_RETURN_SUCCESS or NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED.
 */
static noxtls_return_t x509_nc_check_cert(const x509_certificate_t *ca, const x509_certificate_t *cert, int is_leaf,
                                          uint32_t *budget)
{
    const uint8_t *nc_val = NULL;
    uint32_t nc_len = 0U;
    const uint8_t *permitted = NULL;
    const uint8_t *excluded = NULL;
    uint32_t permitted_len = 0U;
    uint32_t excluded_len = 0U;
    noxtls_x509_san_iter_t iter;
    int has_entry = 1;
    uint32_t subtrees = 0U;
    uint32_t san_entries = 0U;
    uint32_t li = 0U;

    if(x509_cert_find_extension(ca, s_x509_oid_name_constraints, (uint32_t)sizeof(s_x509_oid_name_constraints),
                                &nc_val, &nc_len) == 0) {
        return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;  /* flagged at parse but unreadable now: fail closed */
    }
    if(x509_nc_split(nc_val, nc_len, &permitted, &permitted_len, &excluded, &excluded_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;  /* flagged at parse but unreadable now: fail closed */
    }
    for(li = 0U; li < 2U; li += 1U) {
        const uint8_t *sp = (li == 0U) ? excluded : permitted;
        const uint8_t *se = NULL;
        if(sp == NULL) {
            continue;
        }
        se = &sp[(li == 0U) ? excluded_len : permitted_len];
        while((uintptr_t)sp < (uintptr_t)se) {
            uint8_t btag = 0U;
            const uint8_t *base = NULL;
            uint32_t base_len = 0U;
            if((x509_nc_next_subtree(&sp, se, &btag, &base, &base_len) != NOXTLS_RETURN_SUCCESS) ||
               (subtrees >= NOXTLS_X509_MAX_NC_SUBTREES)) {
                return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
            }
            subtrees += 1U;
        }
    }

    if((cert->subject != NULL) && (cert->subject_len > 0U)) {
        if(x509_nc_check_name(0xA4U, cert->subject, cert->subject_len,
                              permitted, permitted_len, excluded, excluded_len, budget) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
        }
    }
    if(x509_nc_check_subject_attrs(cert, ((is_leaf != 0) && (cert->san_dns_count == 0U)) ? 1 : 0,
                                   permitted, permitted_len, excluded, excluded_len,
                                   budget) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
    }

    if(noxtls_x509_san_iter_init(&iter, cert) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
    }
    while(has_entry != 0) {
        uint8_t type = 0U;
        const uint8_t *v = NULL;
        uint32_t v_len = 0U;
        if(noxtls_x509_san_iter_next(&iter, &type, &v, &v_len, &has_entry) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
        }
        if(has_entry != 0) {
            uint8_t gtag = 0U;
            const uint8_t *nv = v;
            uint32_t nv_len = v_len;
            if(san_entries >= NOXTLS_X509_MAX_NC_SAN_ENTRIES) {
                return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
            }
            san_entries += 1U;
            if(type == NOXTLS_X509_SAN_EMAIL) {
                gtag = 0x81U;
            } else if(type == NOXTLS_X509_SAN_DNS) {
                gtag = 0x82U;
            } else if(type == NOXTLS_X509_SAN_IP) {
                gtag = 0x87U;
            } else if(type == NOXTLS_X509_SAN_DIRECTORY) {
                /* [4] EXPLICIT Name: compare the RDNSequence contents. */
                const uint8_t *dp = v;
                gtag = 0xA4U;
                if((asn1_get_tlv_span(&dp, &v[v_len], 0x30U, &nv, &nv_len) != NOXTLS_RETURN_SUCCESS) ||
                   ((uintptr_t)dp != (uintptr_t)(&v[v_len]))) {
                    return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
                }
            } else {
                /* otherName [0] A0, x400Address [3] A3, ediPartyName [5] A5 (constructed);
                 * URI [6] 86, registeredID [8] 88 (primitive). */
                gtag = ((type == 0U) || (type == 3U) || (type == 5U)) ? (uint8_t)(0xA0U | type) : (uint8_t)(0x80U | type);
            }
            if(x509_nc_check_name(gtag, nv, nv_len, permitted, permitted_len, excluded, excluded_len,
                                  budget) != NOXTLS_RETURN_SUCCESS) {
                return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
            }
        }
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Apply the nameConstraints of @p ca (when present) to @p cert.
 *
 * @param[in] ca Ca.
 * @param[in] cert X.509 certificate structure.
 * @param[in] is_leaf Is leaf.
 * @return NOXTLS_RETURN_SUCCESS or NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED.
 */
noxtls_return_t noxtls_x509_internal_check_name_constraints(const x509_certificate_t *ca,
                                                            const x509_certificate_t *cert, int is_leaf)
{
    uint32_t budget = NOXTLS_X509_MAX_NC_COMPARISONS;

    if((ca == NULL) || (cert == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((ca->ext_flags & X509_EXT_FLAG_NAME_CONSTRAINTS) == 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }
    /* RFC 5280 6.1.3 (b)/(c): a self-issued CA certificate is exempt. */
    if(is_leaf == 0) {
        if(x509_issuer_name_matches(cert, cert) != 0) {
            return NOXTLS_RETURN_SUCCESS;
        }
    }
    return x509_nc_check_cert(ca, cert, is_leaf, &budget);
}

/**
 * @brief Return 1 when @p candidate is already in the active path @p path[0..depth].
 * @internal
 *
 * @param[in,out] path Path.
 * @param[in] depth Depth.
 * @param[in] candidate Candidate.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509_path_contains_cert(const x509_certificate_t * const *path, uint32_t depth,
                                   const x509_certificate_t *candidate)
{
    uint32_t k = 0U;
    for(k = 0U; k <= depth; k += 1U) {
        if(x509_cert_identical(path[k], candidate) != 0) {
            return 1;
        }
    }
    return 0;
}

/**
 * @brief Priority for reporting the most informative failure when all DFS paths fail.
 * @internal
 *
 * @param[in] rc Rc.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t x509_verify_rc_priority(noxtls_return_t rc)
{
    if(rc == NOXTLS_RETURN_CERT_REVOKED) {
        return 4U;
    }
    if((rc == NOXTLS_RETURN_CRL_EXPIRED) || (rc == NOXTLS_RETURN_CRL_VERIFY_FAILED)) {
        return 3U;
    }
    if((rc == NOXTLS_RETURN_CERT_EXPIRED) || (rc == NOXTLS_RETURN_CERT_NOT_YET_VALID) ||
       (rc == NOXTLS_RETURN_BAD_DATA)) {
        return 2U;
    }
    return 1U;
}

/**
 * @brief Check if a certificate chain contains a certificate
 * @internal
 *
 * Membership requires a byte-identical certificate (see x509_cert_identical()).
 *
 * @param[in] chain The certificate chain to check.
 * @param[in] cert The certificate to check for.
 * @return 1 when @p chain contains @p cert, 0 otherwise.
 */
static int x509_chain_contains_cert(const x509_certificate_chain_t *chain, const x509_certificate_t *cert)
{
    uint32_t i = 0U;
    if((chain == NULL) || (cert == NULL) || (chain->certs == NULL)) {
        return 0;
    }
    for(i = 0U; i < chain->count; i += 1U) {
        if(x509_cert_identical(&chain->certs[i], cert) != 0) {
            return 1;
        }
    }
    return 0;
}

/* -------------------------------------------------------------------------- */
/* X.509 CRL (CertificateList) parsing and optional trust verification        */
/* -------------------------------------------------------------------------- */

/**
 * @brief Check if two serial numbers are equal
 * @internal
 *
 * This function checks if two serial numbers are equal.
 *
 * @param[in] a The first serial number.
 * @param[in] alen The length of the first serial number.
 * @param[in] b The second serial number.
 * @param[in] blen The length of the second serial number.
 * @return The return code of the function.
 */
static int x509_serial_equal_normalized(const uint8_t *a, uint32_t alen, const uint8_t *b, uint32_t blen)
{
    uint32_t i = 0U;
    uint32_t j = 0U;
    uint8_t a_neg = 0U;
    uint8_t b_neg = 0U;

    if((a == NULL) || (b == NULL) || (alen == 0U) || (blen == 0U)) {
        return 0;
    }
    a_neg = (uint8_t)(a[0] & 0x80U);
    b_neg = (uint8_t)(b[0] & 0x80U);
    if(a_neg != b_neg) {
        return 0;  /* positive and negative two's-complement INTEGERs never collide */
    }
    if(a_neg == 0U) {
        while((i < alen) && (a[i] == 0x00U)) {
            i += 1U;
        }
        while((j < blen) && (b[j] == 0x00U)) {
            j += 1U;
        }
        if((alen - i) != (blen - j)) {
            return 0;
        }
        if((alen - i) == 0U) {
            return 1;
        }
        return (noxtls_ct_memcmp(&a[i], &b[j], (size_t)(alen - i)) == 0) ? 1 : 0;
    }
    /* Negative two's-complement INTEGER: strip redundant leading 0xFF sign-extension octets. */
    while(((i + 1U) < alen) && (a[i] == 0xFFU) && ((a[i + 1U] & 0x80U) != 0U)) {
        i += 1U;
    }
    while(((j + 1U) < blen) && (b[j] == 0xFFU) && ((b[j + 1U] & 0x80U) != 0U)) {
        j += 1U;
    }
    if((alen - i) != (blen - j)) {
        return 0;
    }
    return (noxtls_ct_memcmp(&a[i], &b[j], (size_t)(alen - i)) == 0) ? 1 : 0;
}

/**
 * @brief Convert PEM CRL to DER
 * @internal
 *
 * This function converts a PEM CRL to DER.
 *
 * @param[in] data The PEM CRL data.
 * @param[in] length The length of the PEM CRL data.
 * @param[out] output The DER CRL data.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len The length of the DER CRL data.
 * @return The return code of the function.
 */
static noxtls_return_t noxtls_x509_crl_pem_to_der(const uint8_t *data, uint32_t length,
                                                  uint8_t *output, uint32_t out_max, uint32_t *out_len)
{
    static const uint8_t begin_str[] = "-----BEGIN X509 CRL-----";
    static const uint8_t end_str[] = "-----END X509 CRL-----";
    uint32_t bi = 0U;
    uint32_t ei = 0U;
    uint32_t b_len = 0U;
    uint32_t e_len = 0U;

    if((data == NULL) || (length == 0U) || (output == NULL) || (out_max == 0U) || (out_len == NULL)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    b_len = (uint32_t)(sizeof(begin_str) - 1U);
    e_len = (uint32_t)(sizeof(end_str) - 1U);
    bi = 0U;
    while((bi + b_len) <= length) {
        if(noxtls_ct_memcmp(&data[bi], begin_str, (size_t)b_len) == 0) {
            break;
        }
        bi += 1U;
    }
    if((bi + b_len) > length) {
        return NOXTLS_RETURN_BAD_DATA;
    }

    ei = bi + b_len;
    while((ei + e_len) <= length) {
        if(noxtls_ct_memcmp(&data[ei], end_str, (size_t)e_len) == 0) {
            break;
        }
        ei += 1U;
    }
    if((ei + e_len) > length) {
        return NOXTLS_RETURN_BAD_DATA;
    }

    {
        uint32_t b64_len = (uint32_t)(ei - (bi + b_len));
        int32_t dec = noxtls_base64_decode_ex(&data[bi + b_len], b64_len, output, out_max);
        if(dec <= 0) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        *out_len = (uint32_t)dec;
    }
    return NOXTLS_RETURN_SUCCESS;
}


/**
 * @brief Initialize a CRL
 *
 * This function initializes a CRL.
 *
 * @param[in] crl The CRL to initialize.
 * @return The return code of the function.
 */
noxtls_return_t noxtls_x509_crl_init(noxtls_x509_crl_t *crl)
{
    if(crl == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    noxtls_secure_zero((crl), sizeof(noxtls_x509_crl_t));
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Free a CRL
 *
 * This function frees a CRL.
 *
 * @param[in] crl The CRL to free.
 */
void noxtls_x509_crl_free(noxtls_x509_crl_t *crl)
{
    noxtls_x509_crl_t *cur = crl;
    while(cur != NULL) {
        noxtls_x509_crl_t *nxt = cur->next;
        cur->next = NULL;
        /* Every span points into raw_data; only the owned copy (if any) is released. */
        if(cur->raw_data_owned != NULL) {
            (void)noxtls_free(cur->raw_data_owned);
            cur->raw_data_owned = NULL;
        }
        noxtls_secure_zero((cur), sizeof(noxtls_x509_crl_t));
        cur = nxt;
    }
}

/**
 * @brief Decode a CRL thisUpdate / nextUpdate Time at @p *p (tag already checked by the caller).
 * @internal
 *
 * @param[in,out] p Cursor at the Time tag; advanced past the Time on success.
 * @param[in] end End of the TBSCertList contents.
 * @param[out] seconds Epoch seconds (valid when *bad is 0).
 * @param[out] bad 1 when the Time is present but not a valid UTCTime/GeneralizedTime.
 * @return NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_CRL_PARSE_FAILED for a malformed TLV.
 */
static noxtls_return_t x509_crl_parse_time(const uint8_t **p, const uint8_t *end, int64_t *seconds, uint8_t *bad)
{
    uint8_t tag = 0U;
    const uint8_t *t = NULL;
    uint32_t t_len = 0U;
    int tag_len_ok = 0;

    if((asn1_get_any_tlv(p, end, &tag, &t, &t_len) != NOXTLS_RETURN_SUCCESS) || (t_len == 0U)) {
        return NOXTLS_RETURN_CRL_PARSE_FAILED;
    }
    if(tag == 0x17U) {
        tag_len_ok = ((t_len == 13U) || (t_len == 17U)) ? 1 : 0;
    } else if(tag == 0x18U) {
        tag_len_ok = (t_len >= 15U) ? 1 : 0;
    } else {
        /* MISRA 15.7: unreachable, caller checked tag */
    }
    *bad = 1U;
    if(tag_len_ok != 0) {
        *bad = (x509_asn1_time_to_epoch(t, t_len, seconds) == NOXTLS_RETURN_SUCCESS) ? 0U : 1U;
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Check the crlEntryExtensions of one revokedCertificates entry.
 * @internal
 *
 * reasonCode, invalidityDate and holdInstructionCode are non-critical and informational here.
 * Any critical entry extension (certificateIssuer of an indirect CRL, or an unknown one) cannot
 * be processed, so the CRL must not be used (RFC 5280 5.3): the CRL is refused at parse.
 *
 * @param[in] p Start of the Extensions SEQUENCE TLV.
 * @param[in] end End of the entry contents.
 * @return NOXTLS_RETURN_SUCCESS or NOXTLS_RETURN_CRL_PARSE_FAILED.
 */
static noxtls_return_t x509_crl_check_entry_extensions(const uint8_t *p, const uint8_t *end)
{
    const uint8_t *list = NULL;
    uint32_t list_len = 0U;
    const uint8_t *lp = NULL;
    const uint8_t *le = NULL;
    uint8_t step = X509_EXT_STEP_SKIP;

    if((asn1_get_tlv_span(&p, end, 0x30U, &list, &list_len) != NOXTLS_RETURN_SUCCESS) ||
       ((uintptr_t)p != (uintptr_t)end) || (list_len == 0U)) {
        return NOXTLS_RETURN_CRL_PARSE_FAILED;
    }
    lp = list;
    le = &list[list_len];
    while(step != X509_EXT_STEP_END) {
        const uint8_t *item_start = lp;
        const uint8_t *oid = NULL;
        uint32_t oid_len = 0U;
        int critical = 0;
        const uint8_t *val = NULL;
        uint32_t val_len = 0U;
        if((x509_ext_list_next(&lp, le, &oid, &oid_len, &critical, &val, &val_len, &step) != NOXTLS_RETURN_SUCCESS) ||
           (critical != 0)) {
            return NOXTLS_RETURN_CRL_PARSE_FAILED;
        }
        if(step == X509_EXT_STEP_ITEM) {
            if(x509_ext_oid_seen_before(list, item_start, oid, oid_len) != 0) {
                return NOXTLS_RETURN_CRL_PARSE_FAILED;
            }
        }
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Decode an issuingDistributionPoint extension value into the CRL scope fields.
 * @internal
 *
 * Supported: distributionPoint fullName, onlyContainsUserCerts, onlyContainsCACerts.
 * Refused (the CRL is not a complete CRL for the issuer's certificates, or cannot be scoped):
 * nameRelativeToCRLIssuer, onlySomeReasons, indirectCRL, onlyContainsAttributeCerts.
 *
 * @param[in,out] crl X.509 Certificate Revocation List.
 * @param[in] val Val.
 * @param[in] val_len Val length.
 * @return NOXTLS_RETURN_SUCCESS or NOXTLS_RETURN_CRL_PARSE_FAILED.
 */
static noxtls_return_t x509_crl_parse_idp(noxtls_x509_crl_t *crl, const uint8_t *val, uint32_t val_len)
{
    const uint8_t *p = val;
    const uint8_t *seq = NULL;
    uint32_t seq_len = 0U;
    const uint8_t *q = NULL;
    const uint8_t *qe = NULL;

    if((asn1_get_tlv_span(&p, &val[val_len], 0x30U, &seq, &seq_len) != NOXTLS_RETURN_SUCCESS) ||
       ((uintptr_t)p != (uintptr_t)(&val[val_len]))) {
        return NOXTLS_RETURN_CRL_PARSE_FAILED;
    }
    q = seq;
    qe = &seq[seq_len];
    if(((uintptr_t)q < (uintptr_t)qe) && (*q == 0xA0U)) {
        const uint8_t *dpn = NULL;
        uint32_t dpn_len = 0U;
        const uint8_t *r = NULL;
        const uint8_t *full = NULL;
        uint32_t full_len = 0U;
        if(asn1_get_tlv_span(&q, qe, 0xA0U, &dpn, &dpn_len) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_CRL_PARSE_FAILED;
        }
        r = dpn;
        if((asn1_get_tlv_span(&r, &dpn[dpn_len], 0xA0U, &full, &full_len) != NOXTLS_RETURN_SUCCESS) ||
           ((uintptr_t)r != (uintptr_t)(&dpn[dpn_len])) || (full_len == 0U)) {
            return NOXTLS_RETURN_CRL_PARSE_FAILED;  /* nameRelativeToCRLIssuer or malformed */
        }
        crl->idp_dist_point = full;
        crl->idp_dist_point_len = full_len;
        crl->scope_flags = (uint8_t)(crl->scope_flags | X509_CRL_SCOPE_DIST_POINT);
    }
    while((uintptr_t)q < (uintptr_t)qe) {
        uint8_t tag = 0U;
        const uint8_t *v = NULL;
        uint32_t v_len = 0U;
        if(asn1_get_any_tlv(&q, qe, &tag, &v, &v_len) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_CRL_PARSE_FAILED;
        }
        if((tag == 0x81U) || (tag == 0x82U)) {
            /* DER: a DEFAULT FALSE BOOLEAN is only ever encoded as TRUE (0xFF). */
            if((v_len != 1U) || (v[0] != 0xFFU)) {
                return NOXTLS_RETURN_CRL_PARSE_FAILED;
            }
            crl->scope_flags = (uint8_t)(crl->scope_flags |
                                         ((tag == 0x81U) ? X509_CRL_SCOPE_ONLY_USER_CERTS : X509_CRL_SCOPE_ONLY_CA_CERTS));
        } else {
            /* onlySomeReasons [3], indirectCRL [4], onlyContainsAttributeCerts [5], or unknown. */
            return NOXTLS_RETURN_CRL_PARSE_FAILED;
        }
    }
    if((crl->scope_flags & (X509_CRL_SCOPE_ONLY_USER_CERTS | X509_CRL_SCOPE_ONLY_CA_CERTS)) ==
       (X509_CRL_SCOPE_ONLY_USER_CERTS | X509_CRL_SCOPE_ONLY_CA_CERTS)) {
        return NOXTLS_RETURN_CRL_PARSE_FAILED;
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Walk crlExtensions ([0] EXPLICIT Extensions) and fail closed on what cannot be processed.
 * @internal
 *
 * RFC 5280 5.2: a CRL with a critical extension the application cannot process must not be used.
 * deltaCRLIndicator (delta CRLs are not supported) and any unknown critical extension refuse the
 * CRL; issuingDistributionPoint is decoded into the CRL scope (x509_crl_parse_idp()). Known
 * non-critical extensions (authorityKeyIdentifier, cRLNumber, issuerAltName, freshestCRL,
 * authorityInfoAccess, ...) are informational.
 *
 * @param[in,out] crl X.509 Certificate Revocation List.
 * @param[in] ext Extension.
 * @param[in] ext_len Extension length.
 * @return NOXTLS_RETURN_SUCCESS or NOXTLS_RETURN_CRL_PARSE_FAILED.
 */
static noxtls_return_t x509_crl_parse_extensions(noxtls_x509_crl_t *crl, const uint8_t *ext, uint32_t ext_len)
{
    /* id-ce-deltaCRLIndicator 2.5.29.27, id-ce-issuingDistributionPoint 2.5.29.28, id-ce-authorityKeyIdentifier 2.5.29.35 */
    static const uint8_t oid_delta_crl[] = { 0x55U, 0x1DU, 0x1BU };
    static const uint8_t oid_idp[] = { 0x55U, 0x1DU, 0x1CU };
    static const uint8_t oid_aki[] = { 0x55U, 0x1DU, 0x23U };
    const uint8_t *p = ext;
    const uint8_t *list = NULL;
    uint32_t list_len = 0U;
    const uint8_t *lp = NULL;
    const uint8_t *le = NULL;
    uint8_t step = X509_EXT_STEP_SKIP;
    int seen_idp = 0;

    if((asn1_get_tlv_span(&p, &ext[ext_len], 0x30U, &list, &list_len) != NOXTLS_RETURN_SUCCESS) ||
       ((uintptr_t)p != (uintptr_t)(&ext[ext_len])) || (list_len == 0U)) {
        return NOXTLS_RETURN_CRL_PARSE_FAILED;
    }
    lp = list;
    le = &list[list_len];
    while(step != X509_EXT_STEP_END) {
        const uint8_t *item_start = lp;
        const uint8_t *oid = NULL;
        uint32_t oid_len = 0U;
        int critical = 0;
        const uint8_t *val = NULL;
        uint32_t val_len = 0U;
        if(x509_ext_list_next(&lp, le, &oid, &oid_len, &critical, &val, &val_len, &step) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_CRL_PARSE_FAILED;
        }
        if(step != X509_EXT_STEP_ITEM) {
            continue;
        }
        if(x509_ext_oid_seen_before(list, item_start, oid, oid_len) != 0) {
            return NOXTLS_RETURN_CRL_PARSE_FAILED;  /* duplicate CRL extension */
        }
        if(oid_equal(oid, oid_len, oid_delta_crl, (uint32_t)sizeof(oid_delta_crl)) != 0) {
            return NOXTLS_RETURN_CRL_PARSE_FAILED;  /* delta CRL: not a complete CRL */
        } else if(oid_equal(oid, oid_len, oid_idp, (uint32_t)sizeof(oid_idp)) != 0) {
            if(seen_idp != 0) {
                return NOXTLS_RETURN_CRL_PARSE_FAILED;
            }
            if(x509_crl_parse_idp(crl, val, val_len) != NOXTLS_RETURN_SUCCESS) {
                return NOXTLS_RETURN_CRL_PARSE_FAILED;
            }
            seen_idp = 1;
        } else if(oid_equal(oid, oid_len, oid_aki, (uint32_t)sizeof(oid_aki)) != 0) {
            /* RFC 5280 Section 5.2.1: CRL AKI MUST be non-critical and well-formed. */
            const uint8_t *kid = NULL;
            uint8_t kid_len = 0U;
            if(critical != 0) {
                return NOXTLS_RETURN_CRL_PARSE_FAILED;
            }
            if(x509_parse_aki_value(val, val_len, &kid, &kid_len) != NOXTLS_RETURN_SUCCESS) {
                return NOXTLS_RETURN_CRL_PARSE_FAILED;
            }
            crl->authority_key_id = kid;
            crl->authority_key_id_len = kid_len;
        } else if(critical != 0) {
            return NOXTLS_RETURN_CRL_PARSE_FAILED;  /* unknown critical CRL extension */
        } else {
            /* MISRA 15.7: non-critical informational extension */
        }
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Parse the CRL DER held in crl->raw_data into spans (no further allocation).
 * @internal
 *
 * revokedCertificates is validated here (every entry is a SEQUENCE starting with an INTEGER
 * serial of at most X509_MAX_SERIAL_SIZE octets, at most NOXTLS_X509_CRL_MAX_REVOKED entries);
 * lookups scan that list in place.
 *
 * @param[in,out] crl The CRL; raw_data / raw_data_len are set by the caller.
 * @return The return code of the function.
 */
static noxtls_return_t x509_crl_parse_der_body(noxtls_x509_crl_t *crl)
{
    const uint8_t *ptr = crl->raw_data;
    const uint8_t *end = &crl->raw_data[crl->raw_data_len];
    const uint8_t *seq_data = NULL;
    uint32_t seq_len = 0U;
    const uint8_t *cert_list_end = NULL;
    const uint8_t *tbs_content = NULL;
    uint32_t tbs_content_len = 0U;
    const uint8_t *tbs_ptr = NULL;
    const uint8_t *tbs_end = NULL;
    const uint8_t *tbs_sig_alg_data = NULL;
    uint32_t tbs_sig_alg_len = 0U;
    uint8_t bad = 0U;

    if(asn1_get_sequence(&ptr, end, &seq_data, &seq_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_CRL_PARSE_FAILED;
    }
    cert_list_end = &seq_data[seq_len];
    /* DER: the CertificateList SEQUENCE must span the whole input (no trailing bytes),
     * as for certificates. */
    if((uintptr_t)cert_list_end != (uintptr_t)end) {
        return NOXTLS_RETURN_CRL_PARSE_FAILED;
    }
    ptr = seq_data;

    crl->tbs_crl = ptr;
    if(asn1_get_sequence(&ptr, cert_list_end, &tbs_content, &tbs_content_len) != NOXTLS_RETURN_SUCCESS) {
        crl->tbs_crl = NULL;
        return NOXTLS_RETURN_CRL_PARSE_FAILED;
    }
    crl->tbs_crl_len = (uint32_t)((uintptr_t)ptr - (uintptr_t)crl->tbs_crl);

    tbs_ptr = tbs_content;
    tbs_end = &tbs_content[tbs_content_len];

    /* Optional version (INTEGER: 0 = v1, 1 = v2). */
    crl->version = 0U;
    if(((uintptr_t)tbs_ptr < (uintptr_t)tbs_end) && (*tbs_ptr == (uint8_t)0x02U)) {
        const uint8_t *version = NULL;
        uint32_t version_len = 0U;
        if((asn1_get_integer_span(&tbs_ptr, tbs_end, &version, &version_len) != NOXTLS_RETURN_SUCCESS) ||
           (version_len != 1U) || (version[0] > 1U)) {
            return NOXTLS_RETURN_CRL_PARSE_FAILED;
        }
        crl->version = version[0];
    }

    /* signature AlgorithmIdentifier inside TBSCertList (must match outer signatureAlgorithm, RFC 5280 5.1.1.2). */
    if(asn1_get_sequence(&tbs_ptr, tbs_end, &seq_data, &seq_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_CRL_PARSE_FAILED;
    }
    tbs_sig_alg_data = seq_data;
    tbs_sig_alg_len = seq_len;
    {
        const uint8_t *alg_ptr = seq_data;
        const uint8_t *oid = NULL;
        uint32_t oid_len = 0U;
        if(asn1_get_oid_span(&alg_ptr, &seq_data[seq_len], &oid, &oid_len) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_CRL_PARSE_FAILED;
        }
        crl->signature_algorithm_oid = oid;
        crl->signature_algorithm_oid_len = oid_len;
        crl->signature_algorithm_params_present = ((uintptr_t)alg_ptr < (uintptr_t)(&seq_data[seq_len])) ? 1U : 0U;
    }

    /* issuer (RFC 5280 Section 5.1.2.3: issuer DN MUST be non-empty). */
    if((asn1_get_sequence(&tbs_ptr, tbs_end, &seq_data, &seq_len) != NOXTLS_RETURN_SUCCESS) ||
       (seq_len == 0U)) {
        return NOXTLS_RETURN_CRL_PARSE_FAILED;
    }
    crl->issuer = seq_data;
    crl->issuer_len = seq_len;

    /* thisUpdate */
    if(((uintptr_t)tbs_ptr >= (uintptr_t)tbs_end) || ((*tbs_ptr != 0x17U) && (*tbs_ptr != 0x18U))) {
        return NOXTLS_RETURN_CRL_PARSE_FAILED;
    }
    if(x509_crl_parse_time(&tbs_ptr, tbs_end, &crl->this_update_time, &bad) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_CRL_PARSE_FAILED;
    }
    crl->time_flags = (bad != 0U) ? X509_CRL_THIS_UPDATE_BAD : 0U;

    /* optional nextUpdate */
    crl->has_next_update = 0U;
    if(((uintptr_t)tbs_ptr < (uintptr_t)tbs_end) && ((*tbs_ptr == 0x17U) || (*tbs_ptr == 0x18U))) {
        if(x509_crl_parse_time(&tbs_ptr, tbs_end, &crl->next_update_time, &bad) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_CRL_PARSE_FAILED;
        }
        if(bad != 0U) {
            crl->time_flags = (uint8_t)(crl->time_flags | X509_CRL_NEXT_UPDATE_BAD);
        }
        crl->has_next_update = 1U;
    }

    /* revokedCertificates (validated, kept as a span) or crlExtensions */
    if(((uintptr_t)tbs_ptr < (uintptr_t)tbs_end) && (*tbs_ptr == 0x30U)) {
        const uint8_t *save = tbs_ptr;
        const uint8_t *list_body = NULL;
        uint32_t list_len = 0U;
        const uint8_t *list_end = NULL;
        if(asn1_get_sequence(&tbs_ptr, tbs_end, &list_body, &list_len) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_CRL_PARSE_FAILED;
        }
        list_end = &list_body[list_len];
        if(list_len == 0U) {
            /* Empty revokedCertificates SEQUENCE */
        } else if(list_body[0] == 0x30U) {
            const uint8_t *probe = list_body;
            const uint8_t *e0 = NULL;
            uint32_t e0_len = 0U;
            if((asn1_get_sequence(&probe, list_end, &e0, &e0_len) == NOXTLS_RETURN_SUCCESS) && (e0_len > 0U) && (*e0 == 0x02U)) {
                const uint8_t *walk = list_body;
                uint32_t count = 0U;
                while((uintptr_t)walk < (uintptr_t)list_end) {
                    const uint8_t *entry = NULL;
                    uint32_t entry_len = 0U;
                    const uint8_t *ep = NULL;
                    const uint8_t *serial = NULL;
                    uint32_t slen = 0U;
                    if(asn1_get_sequence(&walk, list_end, &entry, &entry_len) != NOXTLS_RETURN_SUCCESS) {
                        return NOXTLS_RETURN_CRL_PARSE_FAILED;
                    }
                    ep = entry;
                    if((asn1_get_integer_span(&ep, &entry[entry_len], &serial, &slen) != NOXTLS_RETURN_SUCCESS) ||
                       (slen > X509_MAX_SERIAL_SIZE) || (count >= NOXTLS_X509_CRL_MAX_REVOKED)) {
                        return NOXTLS_RETURN_CRL_PARSE_FAILED;
                    }
                    {
                        /* revocationDate, then optional crlEntryExtensions (no other element). */
                        uint8_t rd_tag = 0U;
                        const uint8_t *rd = NULL;
                        uint32_t rd_len = 0U;
                        if((asn1_get_any_tlv(&ep, &entry[entry_len], &rd_tag, &rd, &rd_len) != NOXTLS_RETURN_SUCCESS) ||
                           ((rd_tag != 0x17U) && (rd_tag != 0x18U))) {
                            return NOXTLS_RETURN_CRL_PARSE_FAILED;
                        }
                        if((uintptr_t)ep < (uintptr_t)(&entry[entry_len])) {
                            /* RFC 5280 Section 5.1.2.1: crlEntryExtensions require v2 (version == 1). */
                            if(crl->version != 1U) {
                                return NOXTLS_RETURN_CRL_PARSE_FAILED;
                            }
                            if(x509_crl_check_entry_extensions(ep, &entry[entry_len]) != NOXTLS_RETURN_SUCCESS) {
                                return NOXTLS_RETURN_CRL_PARSE_FAILED;
                            }
                        }
                    }
                    count += 1U;
                }
                crl->revoked_list = list_body;
                crl->revoked_list_len = list_len;
                crl->revoked_count = count;
            } else {
                tbs_ptr = save;
            }
        } else {
            tbs_ptr = save;
        }
    }

    crl->scope_flags = 0U;
    crl->idp_dist_point = NULL;
    crl->idp_dist_point_len = 0U;
    crl->authority_key_id = NULL;
    crl->authority_key_id_len = 0U;
    if(((uintptr_t)tbs_ptr < (uintptr_t)tbs_end) && (*tbs_ptr == (uint8_t)0xA0U)) {
        /* crlExtensions [0] EXPLICIT Extensions: require v2 (version == 1), walked, never skipped unread. */
        const uint8_t *ext = NULL;
        uint32_t ext_len = 0U;
        if(crl->version != 1U) {
            return NOXTLS_RETURN_CRL_PARSE_FAILED;
        }
        if(asn1_get_tlv_span(&tbs_ptr, tbs_end, 0xA0U, &ext, &ext_len) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_CRL_PARSE_FAILED;
        }
        if(x509_crl_parse_extensions(crl, ext, ext_len) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_CRL_PARSE_FAILED;
        }
    }

    if(tbs_ptr != tbs_end) {
        return NOXTLS_RETURN_CRL_PARSE_FAILED;
    }

    /* Outer signatureAlgorithm + signature (must match TBSCertList.signature, RFC 5280 5.1.1.2). */
    {
        const uint8_t *sig_alg_data = NULL;
        uint32_t sig_alg_len = 0U;
        if(asn1_get_sequence(&ptr, cert_list_end, &sig_alg_data, &sig_alg_len) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_CRL_PARSE_FAILED;
        }
        if(sig_alg_len != tbs_sig_alg_len) {
            return NOXTLS_RETURN_CRL_PARSE_FAILED;
        }
        if(noxtls_ct_memcmp(sig_alg_data, tbs_sig_alg_data, (size_t)sig_alg_len) != 0) {
            return NOXTLS_RETURN_CRL_PARSE_FAILED;
        }
    }
    {
        const uint8_t *sig = NULL;
        uint32_t sig_len = 0U;
        if((asn1_get_tlv_span(&ptr, cert_list_end, 0x03U, &sig, &sig_len) != NOXTLS_RETURN_SUCCESS) ||
           (sig_len < 2U) || (sig[0] != 0U)) {
            return NOXTLS_RETURN_CRL_PARSE_FAILED;
        }
        crl->signature_unused_bits = sig[0];
        crl->signature = &sig[1];
        crl->signature_len = sig_len - 1U;
    }

    if(ptr != cert_list_end) {
        return NOXTLS_RETURN_CRL_PARSE_FAILED;
    }

    crl->parsed = 1;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Shared implementation of the copying and borrowing CRL parsers.
 * @internal
 *
 * @param[in,out] crl X.509 Certificate Revocation List.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @param[in] copy Copy.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509_crl_parse_der_common(noxtls_x509_crl_t *crl, const uint8_t *data, uint32_t len, int copy)
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if((crl == NULL) || (data == NULL) || (len == 0U)) {
        return NOXTLS_RETURN_NULL;
    }

    noxtls_x509_crl_free(crl);

    if(len > X509_MAX_CRL_SIZE) {
        return NOXTLS_RETURN_CRL_PARSE_FAILED;
    }
    if(copy != 0) {
        uint8_t *owned = (uint8_t*)NOXTLS_MALLOC(len);
        if(owned == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        noxtls_copy_u8((uint8_t *)(void *)(owned), (size_t)len, (const uint8_t *)(const void *)(data), (size_t)len);
        crl->raw_data_owned = owned;
        crl->raw_data = owned;
    } else {
        crl->raw_data = data;
    }
    crl->raw_data_len = len;

    rc = x509_crl_parse_der_body(crl);

    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_x509_crl_free(crl);
    }

    return rc;
}

/**
 * @brief Parse a DER CRL (one heap copy of the DER, at most X509_MAX_CRL_SIZE bytes; no other allocation).
 *
 * @param[in,out] crl X.509 Certificate Revocation List.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_crl_parse_der(noxtls_x509_crl_t *crl, const uint8_t *data, uint32_t len)
{
    return x509_crl_parse_der_common(crl, data, len, 1);
}

/**
 * @brief Parse a DER CRL without copying it: @p data must outlive the CRL (no heap).
 *
 * @param[in,out] crl X.509 Certificate Revocation List.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_crl_parse_der_nocopy(noxtls_x509_crl_t *crl, const uint8_t *data, uint32_t len)
{
    return x509_crl_parse_der_common(crl, data, len, 0);
}

/**
 * @brief Parse a CRL from PEM
 *
 * This function parses a CRL from PEM.
 *
 * @param[in] crl The CRL to parse.
 * @param[in] data The PEM data to parse.
 * @param[in] len The length of the PEM data.
 * @return The return code of the function.
 */
noxtls_return_t noxtls_x509_crl_parse_pem(noxtls_x509_crl_t *crl, const uint8_t *data, uint32_t len)
{
    uint8_t *der = NULL;
    uint32_t der_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((crl == NULL) || (data == NULL) || (len == 0U)) {
        return NOXTLS_RETURN_NULL;
    }
    if(len > X509_MAX_CRL_PEM_SIZE) {
        return NOXTLS_RETURN_CRL_PARSE_FAILED;
    }

    der = (uint8_t*)NOXTLS_MALLOC(len);
    if(der == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }

    rc = noxtls_x509_crl_pem_to_der(data, len, der, len, &der_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_free(der);
        return rc;
    }

    rc = noxtls_x509_crl_parse_der(crl, der, der_len);
    (void)noxtls_free(der);
    return rc;
}

/**
 * @brief Load a CRL from a file
 *
 * This function loads a CRL from a file.
 *
 * @param[in] crl The CRL to load.
 * @param[in] filename The name of the file to load the CRL from.
 * @return The return code of the function.
 */
noxtls_return_t noxtls_x509_crl_load_file(noxtls_x509_crl_t *crl, const uint8_t *filename)
{
#if !NOXTLS_HAVE_FILE_IO
    if((crl == NULL) || (filename == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    (void)crl;
    (void)filename;
    return NOXTLS_RETURN_FAILED;
#else
    uint8_t *data = NULL;
    uint32_t file_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((crl == NULL) || (filename == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    rc = x509_load_file_bounded(filename, X509_MAX_CRL_SIZE, 0, &data, &file_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    rc = noxtls_x509_crl_parse_der(crl, data, file_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_x509_crl_parse_pem(crl, data, file_len);
    }
    (void)noxtls_free(data);
    return rc;
#endif
}

/**
 * @brief Check if a certificate is revoked
 *
 * This function checks if a certificate is revoked.
 *
 * @param[in] crl The CRL to check.
 * @param[in] entry_index Entry index.
 * @param[out] serial Serial.
 * @param[in,out] serial_len Serial length.
 * @return The return code of the function.
 */
noxtls_return_t noxtls_x509_crl_get_revoked_serial(const noxtls_x509_crl_t *crl, uint32_t entry_index,
                                                   const uint8_t **serial, uint32_t *serial_len)
{
    const uint8_t *walk = NULL;
    const uint8_t *list_end = NULL;
    uint32_t i = 0U;

    if((crl == NULL) || (serial == NULL) || (serial_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *serial = NULL;
    *serial_len = 0U;
    if((crl->parsed == 0) || (crl->revoked_list == NULL) || (entry_index >= crl->revoked_count)) {
        return NOXTLS_RETURN_FAILED;
    }
    walk = crl->revoked_list;
    list_end = &crl->revoked_list[crl->revoked_list_len];
    /* The list was validated at parse time; walk it in place (no table, no heap). */
    while((uintptr_t)walk < (uintptr_t)list_end) {
        const uint8_t *entry = NULL;
        uint32_t entry_len = 0U;
        const uint8_t *ep = NULL;
        if(asn1_get_sequence(&walk, list_end, &entry, &entry_len) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_FAILED;
        }
        ep = entry;
        if(i == entry_index) {
            return (asn1_get_integer_span(&ep, &entry[entry_len], serial, serial_len) == NOXTLS_RETURN_SUCCESS) ?
                   NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_FAILED;
        }
        i += 1U;
    }
    return NOXTLS_RETURN_FAILED;
}

/**
 * @brief Returns 1 if \p cert serial appears on \p crl (requires parsed CRL).
 *
 * @param[in] crl X.509 Certificate Revocation List.
 * @param[in] cert X.509 certificate structure.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int noxtls_x509_crl_serial_is_revoked(const noxtls_x509_crl_t *crl, const x509_certificate_t *cert)
{
    const uint8_t *walk = NULL;
    const uint8_t *list_end = NULL;

    if((crl == NULL) || (cert == NULL) || (crl->parsed == 0) || (crl->revoked_list == NULL)) {
        return 0;
    }
    walk = crl->revoked_list;
    list_end = &crl->revoked_list[crl->revoked_list_len];
    while((uintptr_t)walk < (uintptr_t)list_end) {
        const uint8_t *entry = NULL;
        uint32_t entry_len = 0U;
        const uint8_t *ep = NULL;
        const uint8_t *s = NULL;
        uint32_t slen = 0U;
        if(asn1_get_sequence(&walk, list_end, &entry, &entry_len) != NOXTLS_RETURN_SUCCESS) {
            return 0;
        }
        ep = entry;
        if(asn1_get_integer_span(&ep, &entry[entry_len], &s, &slen) == NOXTLS_RETURN_SUCCESS) {
            if(x509_serial_equal_normalized(s, slen, cert->serial_number, cert->serial_number_len) != 0) {
                return 1;
            }
        }
    }
    return 0;
}

/**
 * @brief Check the times of a CRL
 * @internal
 *
 * This function checks the times of a CRL.
 *
 * @param[in] crl The CRL to check.
 * @param[in] policy X.509 certificate verification policy.
 * @param[in] flags_out The flags to check.
 * @return The return code of the function.
 */
static noxtls_return_t noxtls_x509_crl_check_times(const noxtls_x509_crl_t *crl,
                                                   const noxtls_x509_verify_policy_t *policy,
                                                   noxtls_x509_verify_flags_t *flags_out)
{
    noxtls_unix_time_t now;
    noxtls_unix_time_t tu = 0;
    noxtls_unix_time_t nu = 0;

    if(crl == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    /* Judge CRL freshness at the same instant as certificate validity: the explicit
     * verification time when the policy sets one, the system clock otherwise. */
    if((policy != NULL) && (policy->time_mode == NOXTLS_X509_TIME_EXPLICIT)) {
        if(policy->verify_time < 0) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        now = (noxtls_unix_time_t)policy->verify_time;
    } else {
        if(noxtls_time_source_configured() == 0) {
            /* No clock: freshness is not judged, as for certificate validity. */
            return NOXTLS_RETURN_SUCCESS;
        }
        now = noxtls_time_unix_seconds();
    }

    /* thisUpdate / nextUpdate were decoded once at parse time. */
    if(((crl->time_flags & X509_CRL_THIS_UPDATE_BAD) != 0U) ||
       (x509_epoch_fits_time_t(crl->this_update_time) != NOXTLS_RETURN_SUCCESS)) {
        return NOXTLS_RETURN_CRL_PARSE_FAILED;
    }
    tu = (noxtls_unix_time_t)crl->this_update_time;
    if(now < tu) {
        if(flags_out != NULL) {
            *flags_out |= NOXTLS_X509_VERIFY_FLAG_CRL_EXPIRED;
        }
        return NOXTLS_RETURN_CRL_EXPIRED;
    }

    if(crl->has_next_update == 0U) {
        /* RFC 5280 Section 5.1.2.5: nextUpdate is required to establish CRL freshness. */
        if(flags_out != NULL) {
            *flags_out |= NOXTLS_X509_VERIFY_FLAG_CRL_EXPIRED;
        }
        return NOXTLS_RETURN_CRL_EXPIRED;
    }
    if(((crl->time_flags & X509_CRL_NEXT_UPDATE_BAD) != 0U) ||
       (x509_epoch_fits_time_t(crl->next_update_time) != NOXTLS_RETURN_SUCCESS)) {
        return NOXTLS_RETURN_CRL_PARSE_FAILED;
    }
    nu = (noxtls_unix_time_t)crl->next_update_time;
    if(now > nu) {
        if(flags_out != NULL) {
            *flags_out |= NOXTLS_X509_VERIFY_FLAG_CRL_EXPIRED;
        }
        return NOXTLS_RETURN_CRL_EXPIRED;
    }

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Verify the signature of a CRL
 *
 * This function verifies the signature of a CRL.
 *
 * @param[in] crl The CRL to verify.
 * @param[in] issuer The issuer of the CRL.
 * @param[in] flags_out The flags to verify.
 * @return The return code of the function.
 */
noxtls_return_t noxtls_x509_crl_verify_signature(const noxtls_x509_crl_t *crl, const x509_certificate_t *issuer,
                                                 noxtls_x509_verify_flags_t *flags_out)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
    int is_rsa = 0;

    if((crl == NULL) || (issuer == NULL) || (crl->parsed == 0) || (issuer->parsed == 0U)) {
        return NOXTLS_RETURN_NULL;
    }
    if((crl->tbs_crl == NULL) || (crl->tbs_crl_len == 0U) || (crl->signature == NULL) || (crl->signature_len == 0U)) {
        return NOXTLS_RETURN_CRL_VERIFY_FAILED;
    }
    if(((issuer->ext_flags & X509_EXT_FLAG_KEY_USAGE) != 0U) &&
       ((issuer->key_usage_bits & X509_KEY_USAGE_CRL_SIGN) == 0U)) {
        if(flags_out != NULL) {
            *flags_out |= NOXTLS_X509_VERIFY_FLAG_CRL_BAD_SIGNATURE;
        }
        return NOXTLS_RETURN_CRL_VERIFY_FAILED;
    }

#if NOXTLS_FEATURE_ED25519 || (NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3)
    {
        static const uint8_t oid_sig_ed25519[] = { 0x2BU, 0x65U, 0x70U };
        static const uint8_t oid_sig_ed448[] = { 0x2BU, 0x65U, 0x71U };
        int eddsa = 0;

        if(oid_equal(crl->signature_algorithm_oid, crl->signature_algorithm_oid_len,
                     oid_sig_ed25519, (uint32_t)sizeof(oid_sig_ed25519)) != 0) {
            eddsa = 1;
        } else if(oid_equal(crl->signature_algorithm_oid, crl->signature_algorithm_oid_len,
                            oid_sig_ed448, (uint32_t)sizeof(oid_sig_ed448)) != 0) {
            eddsa = 2;
        } else {
            /* MISRA 15.7: not an EdDSA signature */
        }
#if NOXTLS_FEATURE_ED25519
        if(eddsa == 1) {
            if((issuer->has_ed25519 == 0U) || (crl->signature_len != NOXTLS_ED25519_SIGNATURE_SIZE)) {
                if(flags_out != NULL) {
                    *flags_out |= NOXTLS_X509_VERIFY_FLAG_CRL_BAD_SIGNATURE;
                }
                return NOXTLS_RETURN_CRL_VERIFY_FAILED;
            }
            rc = noxtls_ed25519_verify(issuer->ed25519_public_key, crl->tbs_crl,
                                       crl->tbs_crl_len, crl->signature);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                if(flags_out != NULL) {
                    *flags_out |= NOXTLS_X509_VERIFY_FLAG_CRL_BAD_SIGNATURE;
                }
                return NOXTLS_RETURN_CRL_VERIFY_FAILED;
            }
            return NOXTLS_RETURN_SUCCESS;
        }
#endif
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
        if(eddsa == 2) {
            if((issuer->has_ed448 == 0U) || (crl->signature_len != NOXTLS_ED448_SIGNATURE_SIZE)) {
                if(flags_out != NULL) {
                    *flags_out |= NOXTLS_X509_VERIFY_FLAG_CRL_BAD_SIGNATURE;
                }
                return NOXTLS_RETURN_CRL_VERIFY_FAILED;
            }
            rc = noxtls_ed448_verify(issuer->ed448_public_key, crl->tbs_crl,
                                     crl->tbs_crl_len, crl->signature);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                if(flags_out != NULL) {
                    *flags_out |= NOXTLS_X509_VERIFY_FLAG_CRL_BAD_SIGNATURE;
                }
                return NOXTLS_RETURN_CRL_VERIFY_FAILED;
            }
            return NOXTLS_RETURN_SUCCESS;
        }
#endif
        if(eddsa != 0) {
            return NOXTLS_RETURN_INVALID_ALGORITHM;
        }
    }
#endif

#if NOXTLS_FEATURE_RSA && NOXTLS_FEATURE_X509_RSASSA_PSS
    if(x509_oid_is_rsassa_pss(crl->signature_algorithm_oid, crl->signature_algorithm_oid_len) != 0) {
        rc = x509_verify_rsassa_pss(crl->raw_data, crl->raw_data_len, issuer, crl->tbs_crl, crl->tbs_crl_len,
                                    crl->signature, crl->signature_len);
        if((rc == NOXTLS_RETURN_SUCCESS) || (rc == NOXTLS_RETURN_INVALID_ALGORITHM) ||
           (rc == NOXTLS_RETURN_NOT_ENOUGH_MEMORY)) {
            return rc;
        }
        if(flags_out != NULL) {
            *flags_out |= NOXTLS_X509_VERIFY_FLAG_CRL_BAD_SIGNATURE;
        }
        return NOXTLS_RETURN_CRL_VERIFY_FAILED;
    }
#endif

    rc = noxtls_x509_map_signature_algorithm(crl->signature_algorithm_oid, crl->signature_algorithm_oid_len, &hash_algo, &is_rsa);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }

    if((is_rsa <= 1) && (hash_algo != NOXTLS_HASH_SHA_256) && (hash_algo != NOXTLS_HASH_SHA_384) &&
       (hash_algo != NOXTLS_HASH_SHA_512)) {
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }

    if(is_rsa == 1) {
#if NOXTLS_FEATURE_RSA
        int reject = ((issuer->rsa_modulus == NULL) ||
                      (issuer->rsa_exponent == NULL)) ? 1 : 0;
        if(reject == 0) {
            reject = (x509_key_is_rsassa_pss(issuer) != 0) ? 1 : 0;
        }
        if(reject != 0) {
            if(flags_out != NULL) {
                *flags_out |= NOXTLS_X509_VERIFY_FLAG_CRL_BAD_SIGNATURE;
            }
            return NOXTLS_RETURN_CRL_VERIFY_FAILED;
        }
        {
            const uint8_t *mod_ptr = issuer->rsa_modulus;
            uint32_t mod_len = (uint32_t)(issuer->rsa_modulus_len);
            const uint8_t *exp_ptr = issuer->rsa_exponent;
            uint32_t exp_len = (uint32_t)(issuer->rsa_exponent_len);
            uint32_t key_bytes = 0U;
            rsa_key_size_t key_size = RSA_2048_BIT;
            rsa_key_t rsa_key;
            while((mod_len > 0U) && (mod_ptr[0] == 0U)) {
                mod_ptr = &mod_ptr[1];
                mod_len -= 1U;
            }
            while((exp_len > 0U) && (exp_ptr[0] == 0U)) {
                exp_ptr = &exp_ptr[1];
                exp_len -= 1U;
            }
            key_bytes = mod_len;
            if(x509_rsa_key_size(key_bytes, &key_size) != NOXTLS_RETURN_SUCCESS) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            rc = noxtls_rsa_key_init_public(&rsa_key, key_size, mod_ptr, mod_len, exp_ptr, exp_len);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                return rc;
            }
            /* PKCS#1 v1.5 verification hashes its message argument internally. */
            rc = noxtls_rsa_verify(&rsa_key, crl->tbs_crl, crl->tbs_crl_len,
                                   crl->signature, crl->signature_len, hash_algo);
            (void)noxtls_rsa_key_free(&rsa_key);
        }
#else
        /* RSA is compiled out of this build: the CRL cannot be verified (reported below). */
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    } else if(is_rsa == 2) {
#if NOXTLS_FEATURE_ML_DSA
        int sig_param = x509_oid_is_mldsa(crl->signature_algorithm_oid, crl->signature_algorithm_oid_len);
        if((sig_param == 0) || (issuer->has_mldsa == 0U) || (issuer->public_key_len == 0U) ||
           (issuer->mldsa_param == 0U) || ((int)issuer->mldsa_param != sig_param)) {
            if(flags_out != NULL) {
                *flags_out |= NOXTLS_X509_VERIFY_FLAG_CRL_BAD_SIGNATURE;
            }
            return NOXTLS_RETURN_CRL_VERIFY_FAILED;
        }
        rc = noxtls_mldsa_verify(issuer->mldsa_param, issuer->mldsa_public_key,
                                 crl->tbs_crl, crl->tbs_crl_len,
                                 crl->signature, crl->signature_len);
#else
        return NOXTLS_RETURN_INVALID_ALGORITHM;
#endif
    } else if(is_rsa == 3) {
#if NOXTLS_FEATURE_SLH_DSA
        noxtls_slhdsa_param_t sig_param = NOXTLS_SLHDSA_NONE;
        if((noxtls_x509_slhdsa_param_from_oid(crl->signature_algorithm_oid,
                                             crl->signature_algorithm_oid_len,
                                             &sig_param) != NOXTLS_RETURN_SUCCESS) ||
           (issuer->has_slhdsa == 0U) || (issuer->public_key_len == 0U) ||
           (issuer->slhdsa_param != sig_param)) {
            if(flags_out != NULL) {
                *flags_out |= NOXTLS_X509_VERIFY_FLAG_CRL_BAD_SIGNATURE;
            }
            return NOXTLS_RETURN_CRL_VERIFY_FAILED;
        }
        rc = noxtls_slhdsa_verify(sig_param, issuer->slhdsa_public_key,
                                  crl->tbs_crl, crl->tbs_crl_len,
                                  crl->signature, crl->signature_len);
#else
        return NOXTLS_RETURN_INVALID_ALGORITHM;
#endif
    } else if(is_rsa == 4) {
#if NOXTLS_FEATURE_FALCON
        int falcon_param = x509_oid_is_falcon(crl->signature_algorithm_oid, crl->signature_algorithm_oid_len);
        if((falcon_param == 0) || (issuer->has_falcon == 0U) || (issuer->public_key_len == 0U) ||
           (issuer->falcon_param != (noxtls_falcon_param_t)falcon_param)) {
            if(flags_out != NULL) {
                *flags_out |= NOXTLS_X509_VERIFY_FLAG_CRL_BAD_SIGNATURE;
            }
            return NOXTLS_RETURN_CRL_VERIFY_FAILED;
        }
        rc = noxtls_falcon_verify((noxtls_falcon_param_t)falcon_param, issuer->falcon_public_key,
                                  crl->tbs_crl, crl->tbs_crl_len,
                                  crl->signature, crl->signature_len);
#else
        return NOXTLS_RETURN_INVALID_ALGORITHM;
#endif
    } else if(is_rsa == 0) {
#if NOXTLS_FEATURE_ECDSA
        ecc_curve_t curve_type = NOXTLS_ECC_SECP256R1;
        ecc_key_t ecc_key;
        /* DER INTEGERs carry a 0x00 sign octet when the top bit is set, so r/s can be one octet
         * longer than the field (two for secp224k1, whose order exceeds its field); with
         * ECC_MAX_KEY_SIZE derived from the enabled curves the buffers need that headroom. */
        uint8_t r[ECC_MAX_KEY_SIZE + 2U];
        uint8_t s[ECC_MAX_KEY_SIZE + 2U];
        uint32_t r_len = (uint32_t)sizeof(r);
        uint32_t s_len = (uint32_t)sizeof(s);
        ecdsa_signature_t ecdsa_sig;

        if((issuer->ecc_public_key == NULL) || (issuer->ecc_public_key_len == 0U)) {
            if(flags_out != NULL) {
                *flags_out |= NOXTLS_X509_VERIFY_FLAG_CRL_BAD_SIGNATURE;
            }
            return NOXTLS_RETURN_CRL_VERIFY_FAILED;
        }
        if(issuer->ecc_curve_oid_len > 0U) {
            if(noxtls_x509_ecc_curve_from_oid(issuer->ecc_curve_oid, issuer->ecc_curve_oid_len, &curve_type) != NOXTLS_RETURN_SUCCESS) {
                return NOXTLS_RETURN_INVALID_ALGORITHM;
            }
        } else {
            /* MISRA 15.7: final else path */
            if(noxtls_x509_ecc_curve_from_pubkey_len(issuer->ecc_public_key_len, &curve_type) != NOXTLS_RETURN_SUCCESS) {
                return NOXTLS_RETURN_INVALID_ALGORITHM;
            }
        }
        rc = noxtls_ecc_key_init(&ecc_key, curve_type);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        if(issuer->ecc_public_key[0] != 0x04U) {
            (void)noxtls_ecc_key_free(&ecc_key);
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        {
            uint32_t coord_size = (uint32_t)(ecc_key.curve->size);
            if(issuer->ecc_public_key_len != (1U + (2U * coord_size))) {
                (void)noxtls_ecc_key_free(&ecc_key);
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            noxtls_copy_u8((uint8_t *)(void *)(ecc_key.Q.x), (size_t)coord_size, (const uint8_t *)(const void *)(&issuer->ecc_public_key[1]), (size_t)coord_size);
            noxtls_copy_u8((uint8_t *)(void *)(ecc_key.Q.y), (size_t)coord_size, (const uint8_t *)(const void *)(&issuer->ecc_public_key[1U + coord_size]), (size_t)coord_size);
            ecc_key.Q.size = coord_size;
            if(noxtls_ecc_point_validate_public(&ecc_key.Q, ecc_key.curve) != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_ecc_key_free(&ecc_key);
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        }

        if(x509_ecdsa_sig_parse_strict(crl->signature, crl->signature_len, r, &r_len, s, &s_len) != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_ecc_key_free(&ecc_key);
            return NOXTLS_RETURN_BAD_DATA;
        }

        ecdsa_sig.size = ecc_key.curve->size;
        noxtls_secure_zero((ecdsa_sig.r), (size_t)ECC_MAX_KEY_SIZE);
        noxtls_secure_zero((ecdsa_sig.s), (size_t)ECC_MAX_KEY_SIZE);
        {
            uint32_t coord_size = (uint32_t)(ecc_key.curve->size);
            if(r_len <= coord_size) {
                noxtls_copy_u8((uint8_t *)(void *)(&ecdsa_sig.r[coord_size - r_len]), (size_t)r_len, (const uint8_t *)(const void *)(r), (size_t)r_len);
            } else {
                uint32_t skip = (uint32_t)(r_len - coord_size);
                uint32_t i = 0U;
                for(i = 0U; i < skip; i += 1U) {
                    if(r[i] != 0U) {
                        (void)noxtls_ecc_key_free(&ecc_key);
                        return NOXTLS_RETURN_BAD_DATA;
                    }
                }
                noxtls_copy_u8((uint8_t *)(void *)(ecdsa_sig.r), (size_t)coord_size, (const uint8_t *)(const void *)(&r[skip]), (size_t)coord_size);
            }
            if(s_len <= coord_size) {
                noxtls_copy_u8((uint8_t *)(void *)(&ecdsa_sig.s[coord_size - s_len]), (size_t)s_len, (const uint8_t *)(const void *)(s), (size_t)s_len);
            } else {
                uint32_t skip = (uint32_t)(s_len - coord_size);
                uint32_t i = 0U;
                for(i = 0U; i < skip; i += 1U) {
                    if(s[i] != 0U) {
                        (void)noxtls_ecc_key_free(&ecc_key);
                        return NOXTLS_RETURN_BAD_DATA;
                    }
                }
                noxtls_copy_u8((uint8_t *)(void *)(ecdsa_sig.s), (size_t)coord_size, (const uint8_t *)(const void *)(&s[skip]), (size_t)coord_size);
            }
        }

        rc = noxtls_ecdsa_verify(&ecc_key, crl->tbs_crl, crl->tbs_crl_len, &ecdsa_sig, hash_algo);
        (void)noxtls_ecc_key_free(&ecc_key);
#else
        /* ECDSA is compiled out of this build: the CRL cannot be verified (reported below). */
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    } else {
        /* MISRA 15.7: unknown signature type fails closed */
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }

    if(rc != NOXTLS_RETURN_SUCCESS) {
        if(flags_out != NULL) {
            *flags_out |= NOXTLS_X509_VERIFY_FLAG_CRL_BAD_SIGNATURE;
        }
        return NOXTLS_RETURN_CRL_VERIFY_FAILED;
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Check whether a CRL issuer name designates @p issuer (same rule as path building).
 * @internal
 *
 * Uses the RFC 5280 Section 7.1 comparison of x509_issuer_name_matches(); the CRL signature
 * check that follows decides whether the CRL is trusted.
 *
 * @param[in] crl X.509 Certificate Revocation List.
 * @param[in] issuer Issuer X.509 certificate.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509_crl_issuer_matches(const noxtls_x509_crl_t *crl, const x509_certificate_t *issuer)
{
    int match = x509_dn_equal(crl->issuer, crl->issuer_len, issuer->subject, issuer->subject_len);
    if(match == 0) {
        match = x509_name_equal_normalized(crl->issuer, crl->issuer_len, issuer->subject, issuer->subject_len);
    }
    return match;
}

/**
 * @brief Check whether a GeneralNames list contains a GeneralName byte-identical to @p gn.
 * @internal
 *
 * @param[in] names Names.
 * @param[in] names_len Names length.
 * @param[in] gn Gn.
 * @param[in] gn_len Gn length.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509_general_names_contain(const uint8_t *names, uint32_t names_len, const uint8_t *gn, uint32_t gn_len)
{
    const uint8_t *p = names;
    const uint8_t *e = &names[names_len];
    int found = 0;

    while(((uintptr_t)p < (uintptr_t)e) && (found == 0)) {
        const uint8_t *start = p;
        uint8_t tag = 0U;
        const uint8_t *v = NULL;
        uint32_t v_len = 0U;
        if(asn1_get_any_tlv(&p, e, &tag, &v, &v_len) != NOXTLS_RETURN_SUCCESS) {
            break;
        }
        {
            uintptr_t tlv_len = (uintptr_t)p - (uintptr_t)start;
            if(tlv_len == (uintptr_t)gn_len) {
                if(noxtls_ct_memcmp(start, gn, (size_t)gn_len) == 0) {
                    found = 1;
                }
            }
        }
    }
    return found;
}

/**
 * @brief Check whether a CRL's issuingDistributionPoint scope covers @p cert (RFC 5280 6.3.3 (b)(2)).
 * @internal
 *
 * onlyContainsUserCerts / onlyContainsCACerts select end-entity or CA certificates. When the IDP
 * names a distribution point, the certificate must carry a cRLDistributionPoints fullName that
 * contains one of the same GeneralNames (compared byte for byte); otherwise the CRL is out of scope.
 *
 * @param[in] crl X.509 Certificate Revocation List.
 * @param[in] cert X.509 certificate structure.
 * @return 1 when the CRL applies to @p cert, 0 otherwise.
 */
static int x509_crl_in_scope(const noxtls_x509_crl_t *crl, const x509_certificate_t *cert)
{
    /* id-ce-cRLDistributionPoints 2.5.29.31 */
    static const uint8_t oid_crldp[] = { 0x55U, 0x1DU, 0x1FU };
    int is_ca = (cert->basic_constraints_ca == 1) ? 1 : 0;
    const uint8_t *dp_val = NULL;
    uint32_t dp_len = 0U;
    int in_scope = 0;

    if(((crl->scope_flags & X509_CRL_SCOPE_ONLY_USER_CERTS) != 0U) && (is_ca != 0)) {
        return 0;
    }
    if(((crl->scope_flags & X509_CRL_SCOPE_ONLY_CA_CERTS) != 0U) && (is_ca == 0)) {
        return 0;
    }
    if((crl->scope_flags & X509_CRL_SCOPE_DIST_POINT) == 0U) {
        return 1;
    }
    if(x509_cert_find_extension(cert, oid_crldp, (uint32_t)sizeof(oid_crldp), &dp_val, &dp_len) == 0) {
        return 0;
    }
    {
        const uint8_t *p = dp_val;
        const uint8_t *seq = NULL;
        uint32_t seq_len = 0U;
        const uint8_t *q = NULL;
        const uint8_t *qe = NULL;
        if((asn1_get_tlv_span(&p, &dp_val[dp_len], 0x30U, &seq, &seq_len) != NOXTLS_RETURN_SUCCESS) ||
           ((uintptr_t)p != (uintptr_t)(&dp_val[dp_len]))) {
            return 0;
        }
        q = seq;
        qe = &seq[seq_len];
        while(((uintptr_t)q < (uintptr_t)qe) && (in_scope == 0)) {
            const uint8_t *dp = NULL;
            uint32_t dp_seq_len = 0U;
            const uint8_t *r = NULL;
            const uint8_t *dpn = NULL;
            uint32_t dpn_len = 0U;
            const uint8_t *dpn_ptr = NULL;
            const uint8_t *dpn_end = NULL;
            const uint8_t *full = NULL;
            uint32_t full_len = 0U;
            if(asn1_get_tlv_span(&q, qe, 0x30U, &dp, &dp_seq_len) != NOXTLS_RETURN_SUCCESS) {
                return 0;
            }
            r = dp;
            /* Reject DP entries with reasons [1], cRLIssuer [2], or trailing bytes (RFC 5280 6.3.3). */
            if((asn1_get_tlv_span(&r, &dp[dp_seq_len], 0xA0U, &dpn, &dpn_len) != NOXTLS_RETURN_SUCCESS) ||
               ((uintptr_t)r != (uintptr_t)(&dp[dp_seq_len]))) {
                continue;
            }
            dpn_ptr = dpn;
            dpn_end = &dpn[dpn_len];
            if((asn1_get_tlv_span(&dpn_ptr, dpn_end, 0xA0U, &full, &full_len) == NOXTLS_RETURN_SUCCESS) &&
               ((uintptr_t)dpn_ptr == (uintptr_t)dpn_end)) {
                /* Any GeneralName of the certificate's DP equal to one of the IDP's. */
                const uint8_t *g = full;
                const uint8_t *ge = &full[full_len];
                while(((uintptr_t)g < (uintptr_t)ge) && (in_scope == 0)) {
                    const uint8_t *start = g;
                    uint8_t tag = 0U;
                    const uint8_t *v = NULL;
                    uint32_t v_len = 0U;
                    if(asn1_get_any_tlv(&g, ge, &tag, &v, &v_len) != NOXTLS_RETURN_SUCCESS) {
                        return 0;
                    }
                    in_scope = x509_general_names_contain(crl->idp_dist_point, crl->idp_dist_point_len,
                                                          start, (uint32_t)((uintptr_t)g - (uintptr_t)start));
                }
            }
        }
    }
    return in_scope;
}

/**
 * @brief Apply the CRL list to one certificate of the path.
 * @internal
 *
 * Every CRL in the list whose issuer name designates @p issuer (RFC 5280 7.1 comparison) and whose
 * issuingDistributionPoint scope covers @p cert is considered; list order never hides a later CRL.
 * The certificate is revoked when any of those CRLs (with a valid signature) lists its serial.
 * A CRL with a bad signature fails verification, except that one whose AKI names a key other than
 * the issuer's is ignored. A CRL outside its thisUpdate / nextUpdate window
 * does not establish status; when no considered CRL is current, NOXTLS_RETURN_CRL_EXPIRED is returned.
 *
 * @param[in] cert The certificate whose status is checked.
 * @param[in] issuer The issuer of @p cert (the CRL signer).
 * @param[in] crl_chain The CRL list.
 * @param[in] policy Explicit policy (time source), or NULL.
 * @param[in] cnsa2_tls_profile Cnsa2 TLS profile.
 * @param[out] flags_out Optional NOXTLS_X509_VERIFY_FLAG_* bits.
 * @param[out] covered 1 when at least one current, in-scope CRL from @p issuer was applied.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_CERT_REVOKED, NOXTLS_RETURN_CRL_VERIFY_FAILED or NOXTLS_RETURN_CRL_EXPIRED.
 */
static noxtls_return_t x509_apply_crl_for_cert(const x509_certificate_t *cert, const x509_certificate_t *issuer,
                                               const noxtls_x509_crl_t *crl_chain,
                                               const noxtls_x509_verify_policy_t *policy,
                                               int cnsa2_tls_profile,
                                               noxtls_x509_verify_flags_t *flags_out,
                                               int *covered)
{
    const noxtls_x509_crl_t *c;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    int stale_seen = 0;

    *covered = 0;
    if((cert == NULL) || (issuer == NULL) || (crl_chain == NULL)) {
        return NOXTLS_RETURN_SUCCESS;
    }

    for(c = crl_chain; c != NULL; c = c->next) {
        if(c->parsed == 0) {
            continue;
        }
        if(x509_crl_issuer_matches(c, issuer) == 0) {
            continue;
        }
        if(x509_crl_in_scope(c, cert) == 0) {
            continue;
        }
        /*
         * Key identifiers are hints only: a CRL whose signature verifies under the issuer key
         * applies whatever its AKI says. A CRL that names another key and does not verify was
         * issued with a different key (CA key rollover); it is skipped, and the level stays
         * uncovered unless another CRL applies.
         */
        if((c->authority_key_id_len > 0U) && (issuer->subject_key_id_len > 0U)) {
            int aki_differs = (c->authority_key_id_len != issuer->subject_key_id_len) ? 1 : 0;
            if(aki_differs == 0) {
                aki_differs = (noxtls_ct_memcmp(c->authority_key_id, issuer->subject_key_id, (size_t)c->authority_key_id_len) != 0) ? 1 : 0;
            }
            if(aki_differs != 0) {
                if(noxtls_x509_crl_verify_signature(c, issuer, NULL) != NOXTLS_RETURN_SUCCESS) {
                    continue;
                }
            }
        }

        if(cnsa2_tls_profile != 0) {
            if(x509_cnsa2_tls_crl_is_compliant(c) == 0) {
                if(flags_out != NULL) {
                    *flags_out |= NOXTLS_X509_VERIFY_FLAG_CRL_BAD_SIGNATURE;
                }
                cert_fail_set(NOXTLS_RETURN_CRL_VERIFY_FAILED, cert, NULL, 0, 0);
                return NOXTLS_RETURN_CRL_VERIFY_FAILED;
            }
        }

        if(flags_out != NULL) {
            *flags_out |= NOXTLS_X509_VERIFY_FLAG_CRL_USED;
        }

        rc = noxtls_x509_crl_verify_signature(c, issuer, flags_out);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            cert_fail_set(NOXTLS_RETURN_CRL_VERIFY_FAILED, cert, NULL, 0, 0);
            return NOXTLS_RETURN_CRL_VERIFY_FAILED;
        }

        if(noxtls_x509_crl_serial_is_revoked(c, cert) != 0) {
            if(flags_out != NULL) {
                *flags_out |= NOXTLS_X509_VERIFY_FLAG_CERT_REVOKED;
            }
            cert_fail_set(NOXTLS_RETURN_CERT_REVOKED, cert, NULL, 0, 0);
            return NOXTLS_RETURN_CERT_REVOKED;
        }

        rc = noxtls_x509_crl_check_times(c, policy, flags_out);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            stale_seen = 1;
        } else {
            *covered = 1;
        }
    }

    if((*covered == 0) && (stale_seen != 0)) {
        cert_fail_set(NOXTLS_RETURN_CRL_EXPIRED, cert, NULL, 0, 0);
        return NOXTLS_RETURN_CRL_EXPIRED;
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Clear the trust store
 * @internal
 *
 * This function clears the trust store.
 */
static void x509_trust_store_clear_unlocked(void)
{
    /* Unpublish first, then release the anchors this store owns (see ownership note above);
     * a borrowed application chain is left untouched. */
    s_x509_trust_anchors = NULL;
    s_x509_trust_anchors_initialized = 0;
    (void)noxtls_x509_certificate_chain_free(&s_x509_trust_store_owned);
}

/**
 * @brief Clear global trust store used by noxtls_x509_verify_server_cert_trust and free its snapshot (see noxtls_x509_trust_store_set()).
 */
void noxtls_x509_trust_store_clear(void)
{
    x509_trust_write_lock();
    x509_trust_store_clear_unlocked();
    x509_trust_write_unlock();
}

/**
 * @brief Check if the trust store has anchors
 *
 * This function checks if the trust store has anchors.
 *
 * @return The return code of the function.
 */
int noxtls_x509_trust_store_has_anchors(void)
{
    const uint32_t slot = x509_trust_read_lock();
    const x509_certificate_chain_t *trust_anchors = s_x509_trust_anchors;
    const int has = (((s_x509_trust_anchors_initialized != 0) && (trust_anchors != NULL) &&
                      (trust_anchors->count > 0U)) ? 1 : 0);

    NOXTLS_GLOBAL_UNLOCK(slot);
    (void)slot;
    return has;
}

/**
 * @brief Set the trust store
 * @internal
 *
 * This function sets the trust store.
 *
 * @param[in] trust_anchors The trust store to set.
 * @return The return code of the function.
 */
static noxtls_return_t x509_trust_store_set_body(const x509_certificate_chain_t *trust_anchors)
{
    x509_trust_store_clear_unlocked();

    if((trust_anchors == NULL) || (trust_anchors->count == 0U)) {
        return NOXTLS_RETURN_SUCCESS;
    }
#if NOXTLS_CONFIG_STATIC_MEMORY
    if(trust_anchors->count > (uint32_t)NOXTLS_STATIC_TRUST_ANCHORS_MAX) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;  /* fail closed: the store stays empty */
    }
#endif
    if(trust_anchors == &s_x509_trust_store_owned) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    if(x509_trust_store_clone(&s_x509_trust_store_owned, trust_anchors) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;  /* fail closed: the store stays empty */
    }

    s_x509_trust_anchors = &s_x509_trust_store_owned;
    s_x509_trust_anchors_initialized = 1;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Replace global trust store with a deep copy of provided trust anchors. Pass NULL or empty chain to clear. The caller keeps ownership of @p trust_anchors and may free it right after the call. The copy has exactly trust_anchors->count slots (one allocation of count * sizeof(x509_certificate_t)) plus one owned DER copy per anchor. To avoid the copy see noxtls_x509_trust_store_set_borrowed(), noxtls_x509_trust_store_set_move() and noxtls_x509_trust_store_set_der_nocopy(). @note Snapshot lifetime: the store owns exactly one copy of the anchors. Each call (and noxtls_x509_trust_store_clear()) frees the previous copy before installing the new one, so repeated calls do not grow the heap. Verification functions that use the global store read it only for the duration of the call (TLS contexts do not cache it); the library has no internal locking, so do not call set/clear while another thread is inside noxtls_x509_verify_server_cert_trust*() / noxtls_x509_verify_client_cert_trust*() or a TLS handshake that verifies against the global store. Per-call anchors can instead be passed through noxtls_x509_verify_cert_with_policy(), whose lifetime the caller controls. On allocation failure the store is left empty (fail closed).
 *
 * @param[in] trust_anchors Trust anchors.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_trust_store_set(const x509_certificate_chain_t *trust_anchors)
{
    noxtls_return_t rc;
#if NOXTLS_CONFIG_STATIC_MEMORY
    /* The store outlives any connection: its storage always comes from the global
     * arena, also when this runs inside a connection's call (a callback). */
    noxtls_mem_scope_t *previous = noxtls_mem_scope_enter(NULL);
#endif
    x509_trust_write_lock();
    rc = x509_trust_store_set_body(trust_anchors);
    x509_trust_write_unlock();
#if NOXTLS_CONFIG_STATIC_MEMORY
    noxtls_mem_scope_exit(previous);
#endif
    return rc;
}

/**
 * @brief Use an application chain as the global trust store without copying it.
 *
 * @param[in] trust_anchors Anchors; must stay valid and unchanged until the next set / set_borrowed / set_move / set_der_nocopy / clear call. NULL or empty clears.
 * @return NOXTLS_RETURN_SUCCESS.
 */
noxtls_return_t noxtls_x509_trust_store_set_borrowed(const x509_certificate_chain_t *trust_anchors)
{
    x509_trust_write_lock();
    x509_trust_store_clear_unlocked();
    if((trust_anchors != NULL) && (trust_anchors->count != 0U)) {
        s_x509_trust_anchors = trust_anchors;
        s_x509_trust_anchors_initialized = 1;
    }
    x509_trust_write_unlock();
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Move an application chain into the global trust store (no copy, no allocation).
 * @internal
 *
 * On return @p trust_anchors is empty (as after noxtls_x509_certificate_chain_init()) and the
 * store owns its certificates; the caller must not free them.
 *
 * @param[in,out] trust_anchors Chain to move; NULL or empty clears the store.
 * @return NOXTLS_RETURN_SUCCESS or NOXTLS_RETURN_INVALID_PARAM.
 */
static noxtls_return_t x509_trust_store_set_move_body(x509_certificate_chain_t *trust_anchors)
{
    if(trust_anchors == &s_x509_trust_store_owned) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    x509_trust_store_clear_unlocked();

    if((trust_anchors == NULL) || (trust_anchors->count == 0U)) {
        if(trust_anchors != NULL) {
            (void)noxtls_x509_certificate_chain_free(trust_anchors);
        }
        return NOXTLS_RETURN_SUCCESS;
    }
#if NOXTLS_CONFIG_STATIC_MEMORY
    if(trust_anchors->count > (uint32_t)NOXTLS_STATIC_TRUST_ANCHORS_MAX) {
        (void)noxtls_x509_certificate_chain_free(trust_anchors);
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;  /* fail closed: the store stays empty */
    }
#endif
    s_x509_trust_store_owned = *trust_anchors;
    noxtls_secure_zero(trust_anchors, sizeof(x509_certificate_chain_t));
    s_x509_trust_anchors = &s_x509_trust_store_owned;
    s_x509_trust_anchors_initialized = 1;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Move @p trust_anchors into the global trust store (no copy, no allocation). On return the caller's chain is empty; the store frees the certificates on clear/replace.
 *
 * @param[in,out] trust_anchors Trust anchors.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_trust_store_set_move(x509_certificate_chain_t *trust_anchors)
{
    noxtls_return_t rc;

    x509_trust_write_lock();
    rc = x509_trust_store_set_move_body(trust_anchors);
    x509_trust_write_unlock();
    return rc;
}

/**
 * @brief Install trust anchors parsed in borrow mode from caller DER (e.g. flash-resident CAs).
 * @internal
 *
 * Uses one allocation of @p count * sizeof(x509_certificate_t); the DER buffers are referenced,
 * not copied, and must stay valid until the store is cleared or replaced.
 *
 * @param[in] ders Array of @p count DER certificates.
 * @param[in] lens Lengths of @p ders.
 * @param[in] count Number of anchors (0 clears the store).
 * @return NOXTLS_RETURN_SUCCESS or a parse / memory error (store left empty).
 */
static noxtls_return_t x509_trust_store_set_der_nocopy_body(const uint8_t *const *ders, const uint32_t *lens, uint32_t count)
{
    uint32_t i = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    x509_trust_store_clear_unlocked();
    if(count == 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if((ders == NULL) || (lens == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
#if NOXTLS_CONFIG_STATIC_MEMORY
    if(count > (uint32_t)NOXTLS_STATIC_TRUST_ANCHORS_MAX) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;  /* fail closed: the store stays empty */
    }
#endif
    rc = noxtls_x509_certificate_chain_reserve(&s_x509_trust_store_owned, count);
    for(i = 0U; (i < count) && (rc == NOXTLS_RETURN_SUCCESS); i += 1U) {
        rc = noxtls_x509_certificate_chain_add_der_nocopy(&s_x509_trust_store_owned, ders[i], lens[i]);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_x509_certificate_chain_free(&s_x509_trust_store_owned);
        return rc;
    }
    s_x509_trust_anchors = &s_x509_trust_store_owned;
    s_x509_trust_anchors_initialized = 1;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Lightweight trust anchors over const DER (e.g. flash): parses @p count certificates in borrow mode into one allocation of count * sizeof(x509_certificate_t); the DER is not copied and must outlive the store.
 *
 * @param[in,out] ders Ders.
 * @param[in] lens Lens.
 * @param[in] count Count.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_trust_store_set_der_nocopy(const uint8_t *const *ders, const uint32_t *lens, uint32_t count)
{
    noxtls_return_t rc;
#if NOXTLS_CONFIG_STATIC_MEMORY
    /* The store outlives any connection: its storage always comes from the global
     * arena, also when this runs inside a connection's call (a callback). */
    noxtls_mem_scope_t *previous = noxtls_mem_scope_enter(NULL);
#endif
    x509_trust_write_lock();
    rc = x509_trust_store_set_der_nocopy_body(ders, lens, count);
    x509_trust_write_unlock();
#if NOXTLS_CONFIG_STATIC_MEMORY
    noxtls_mem_scope_exit(previous);
#endif
    return rc;
}

/**
 * @brief Note if a CRL does not match
 * @internal
 *
 * This function notes if a CRL does not match.
 *
 * @param[in] crl The CRL to note.
 * @param[in] flags_out The flags to note.
 */
static void x509_verify_crl_note_no_match_if_needed(const noxtls_x509_crl_t *crl, noxtls_x509_verify_flags_t *flags_out)
{
    if((crl != NULL) && (flags_out != NULL) && ((*flags_out & NOXTLS_X509_VERIFY_FLAG_CRL_USED) == 0U)) {
        *flags_out |= NOXTLS_X509_VERIFY_FLAG_CRL_NO_MATCH;
    }
}


/**
 * @brief Return the published global trust anchors, or NULL when unset.
 * @internal
 *
 * @return Global trust-anchor snapshot or NULL.
 */
static const x509_certificate_chain_t *x509_global_trust_anchors(void)
{
    return (s_x509_trust_anchors_initialized != 0) ? s_x509_trust_anchors : NULL;
}

/**
 * @brief Check a certificate validity window using the policy time source.
 * @internal
 *
 * @param[in] cert Parsed certificate.
 * @param[in] policy Explicit policy, or NULL for the system clock.
 * @return NOXTLS_RETURN_SUCCESS or the validity failure code.
 */
static noxtls_return_t x509_policy_check_validity(const x509_certificate_t *cert,
                                                  const noxtls_x509_verify_policy_t *policy)
{
    noxtls_return_t rc;

    if((policy != NULL) && (policy->time_mode == NOXTLS_X509_TIME_DEFERRED)) {
        return x509_check_validity_window(cert, 0, 0);
    }

    if((policy != NULL) && (policy->time_mode == NOXTLS_X509_TIME_EXPLICIT)) {
        rc = noxtls_x509_certificate_check_validity_at(cert, policy->verify_time);
        if((rc == NOXTLS_RETURN_CERT_EXPIRED) || (rc == NOXTLS_RETURN_CERT_NOT_YET_VALID)) {
            cert_fail_set(rc, cert, NULL, 0, 0);
        }

        return rc;
    }

    return noxtls_x509_certificate_check_validity(cert);
}

/**
 * @brief Apply explicit leaf constraints from a verification policy.
 * @internal
 *
 * RFC 5280 Section 4.2.1.3 (Key Usage), 4.2.1.9 (Basic Constraints) and
 * 4.2.1.12 (Extended Key Usage).
 *
 * @param[in] leaf Parsed leaf certificate.
 * @param[in] policy Explicit policy.
 * @return NOXTLS_RETURN_SUCCESS or NOXTLS_RETURN_CERT_VERIFY_PURPOSE.
 */
static noxtls_return_t x509_leaf_explicit_policy_check(const x509_certificate_t *leaf,
                                                       const noxtls_x509_verify_policy_t *policy)
{
    uint32_t any_of_key_usage = X509_KEY_USAGE_DIGITAL_SIGNATURE;

    if(leaf->basic_constraints_ca == 1) {
        cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_PURPOSE, leaf, NULL, 0, 0);
        return NOXTLS_RETURN_CERT_VERIFY_PURPOSE;
    }

    if((policy->required_eku != 0U) && ((leaf->ext_flags & X509_EXT_FLAG_EXT_KEY_USAGE) != 0U) &&
       ((leaf->ext_key_usage_bits & (policy->required_eku | X509_EKU_ANY)) == 0U)) {
        cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_PURPOSE, leaf, NULL, 0, 0);
        return NOXTLS_RETURN_CERT_VERIFY_PURPOSE;
    }

    if((leaf->ext_flags & X509_EXT_FLAG_KEY_USAGE) == 0U) {
        if(policy->require_key_usage_extension != 0U) {
            cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_PURPOSE, leaf, NULL, 0, 0);
            return NOXTLS_RETURN_CERT_VERIFY_PURPOSE;
        }

        return NOXTLS_RETURN_SUCCESS;
    }

    if(policy->required_key_usage != 0U) {
        if((leaf->key_usage_bits & policy->required_key_usage) != policy->required_key_usage) {
            cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_PURPOSE, leaf, NULL, 0, 0);
            return NOXTLS_RETURN_CERT_VERIFY_PURPOSE;
        }

        return NOXTLS_RETURN_SUCCESS;
    }

    if(policy->required_eku == X509_EKU_SERVER_AUTH) {
        any_of_key_usage |= X509_KEY_USAGE_KEY_ENCIPHERMENT | X509_KEY_USAGE_KEY_AGREEMENT;
    } else if(policy->required_eku == X509_EKU_CLIENT_AUTH) {
        any_of_key_usage |= X509_KEY_USAGE_KEY_AGREEMENT;
    } else {
        /* MISRA 15.7: no additional key usage for other purposes */
    }

    if((leaf->key_usage_bits & any_of_key_usage) == 0U) {
        cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_PURPOSE, leaf, NULL, 0, 0);
        return NOXTLS_RETURN_CERT_VERIFY_PURPOSE;
    }

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Check one certificate against the CNSA 2.0 TLS authentication profile.
 * @internal
 *
 * @param[in] cert X.509 certificate structure.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509_cnsa2_cert_has_crl_distribution_point(const x509_certificate_t *cert)
{
    /* id-ce-cRLDistributionPoints 2.5.29.31 */
    static const uint8_t oid_crldp[] = { 0x55U, 0x1DU, 0x1FU };
    const uint8_t *value = NULL;
    uint32_t value_len = 0U;
    const uint8_t *p = NULL;
    const uint8_t *points = NULL;
    uint32_t points_len = 0U;
    const uint8_t *q = NULL;
    const uint8_t *q_end = NULL;
    int found_full_name = 0;

    if(cert == NULL) {
        return 0;
    }
    if((x509_cert_find_extension(cert, oid_crldp, (uint32_t)sizeof(oid_crldp), &value, &value_len) == 0) ||
       (value == NULL) || (value_len == 0U)) {
        return 0;
    }
    p = value;
    if((asn1_get_tlv_span(&p, &value[value_len], 0x30U, &points, &points_len) != NOXTLS_RETURN_SUCCESS) ||
       ((uintptr_t)p != (uintptr_t)&value[value_len]) || (points_len == 0U)) {
        return 0;
    }

    q = points;
    q_end = &points[points_len];
    while((uintptr_t)q < (uintptr_t)q_end) {
        const uint8_t *point = NULL;
        uint32_t point_len = 0U;
        const uint8_t *r = NULL;
        const uint8_t *point_end = NULL;
        const uint8_t *dpn = NULL;
        uint32_t dpn_len = 0U;
        const uint8_t *full_names = NULL;
        uint32_t full_names_len = 0U;
        const uint8_t *g = NULL;
        const uint8_t *g_end = NULL;
        uint32_t name_count = 0U;

        if((asn1_get_tlv_span(&q, q_end, 0x30U, &point, &point_len) != NOXTLS_RETURN_SUCCESS) || (point_len == 0U)) {
            return 0;
        }
        r = point;
        point_end = &point[point_len];
        /* This strict path supports explicit fullName distribution points. Reason-limited and
         * cRLIssuer alternatives need additional RFC 5280 coverage accounting. */
        if((asn1_get_tlv_span(&r, point_end, 0xA0U, &dpn, &dpn_len) != NOXTLS_RETURN_SUCCESS) ||
           ((uintptr_t)r != (uintptr_t)point_end)) {
            return 0;
        }
        if((asn1_get_tlv_span(&dpn, &dpn[dpn_len], 0xA0U, &full_names, &full_names_len) != NOXTLS_RETURN_SUCCESS) ||
           ((uintptr_t)dpn != (uintptr_t)(&point[point_len])) || (full_names_len == 0U)) {
            return 0;
        }
        g = full_names;
        g_end = &full_names[full_names_len];
        while((uintptr_t)g < (uintptr_t)g_end) {
            uint8_t tag = 0U;
            const uint8_t *name = NULL;
            uint32_t name_len = 0U;
            if(asn1_get_any_tlv(&g, g_end, &tag, &name, &name_len) != NOXTLS_RETURN_SUCCESS) {
                return 0;
            }
            if((tag != 0xA0U) && (tag != 0x81U) && (tag != 0x82U) && (tag != 0xA3U) &&
               (tag != 0xA4U) && (tag != 0xA5U) && (tag != 0x86U) && (tag != 0x87U) &&
               (tag != 0x88U)) {
                return 0;
            }
            if(name_len == 0U) {
                return 0;
            }
            name_count += 1U;
        }
        if(name_count == 0U) {
            return 0;
        }
        found_full_name = 1;
    }
    return found_full_name;
}

/**
 * @brief Return whether a certificate is actually self-signed, not merely self-issued.
 * @internal
 *
 * @param[in] cert X.509 certificate structure.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509_cnsa2_cert_is_self_signed(const x509_certificate_t *cert)
{
    if(cert == NULL) {
        return 0;
    }
    if(x509_dn_equal(cert->issuer, cert->issuer_len, cert->subject, cert->subject_len) == 0) {
        return 0;
    }
    return (noxtls_x509_certificate_verify_signature(cert, cert) == NOXTLS_RETURN_SUCCESS) ? 1 : 0;
}

#if NOXTLS_FEATURE_ML_DSA
/**
 * @brief Detect CA policy processing extensions unsupported by the path policy engine.
 * @internal
 *
 * @param[in] cert X.509 certificate structure.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509_cnsa2_cert_has_unsupported_policy_extensions(const x509_certificate_t *cert)
{
    /* This verifier does not build RFC 5280 policy trees. Fail closed when any CA policy
     * extension appears rather than silently ignoring a policy assertion or constraint:
     * certificatePolicies 2.5.29.32, policyMappings 2.5.29.33,
     * policyConstraints 2.5.29.36, inhibitAnyPolicy 2.5.29.54. */
    static const uint8_t oid_certificate_policies[] = { 0x55U, 0x1DU, 0x20U };
    static const uint8_t oid_policy_mappings[] = { 0x55U, 0x1DU, 0x21U };
    static const uint8_t oid_policy_constraints[] = { 0x55U, 0x1DU, 0x24U };
    static const uint8_t oid_inhibit_any_policy[] = { 0x55U, 0x1DU, 0x36U };
    const uint8_t *value = NULL;
    uint32_t value_len = 0U;

    int found = x509_cert_find_extension(cert, oid_certificate_policies, (uint32_t)sizeof(oid_certificate_policies), &value, &value_len);
    if(found == 0) {
        found = x509_cert_find_extension(cert, oid_policy_mappings, (uint32_t)sizeof(oid_policy_mappings), &value, &value_len);
    }
    if(found == 0) {
        found = x509_cert_find_extension(cert, oid_policy_constraints, (uint32_t)sizeof(oid_policy_constraints), &value, &value_len);
    }
    if(found == 0) {
        found = x509_cert_find_extension(cert, oid_inhibit_any_policy, (uint32_t)sizeof(oid_inhibit_any_policy), &value, &value_len);
    }
    return (found != 0) ? 1 : 0;
}
#endif

/**
 * @brief Handle X.509 cnsa2 TLS certificate check.
 * @internal
 *
 * @param[in] cert X.509 certificate structure.
 * @param[in] is_ca Is ca.
 * @param[in] required_eku Required Extended Key Usage.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509_cnsa2_tls_certificate_check(const x509_certificate_t *cert,
                                                        int is_ca,
                                                        uint32_t required_eku)
{
#if NOXTLS_FEATURE_ML_DSA
    uint16_t allowed_key_usage = X509_KEY_USAGE_DIGITAL_SIGNATURE | X509_KEY_USAGE_NON_REPUDIATION;
    uint16_t required_key_usage = X509_KEY_USAGE_DIGITAL_SIGNATURE;
    uint32_t expected_signature_len = noxtls_mldsa_signature_len(NOXTLS_MLDSA_87);
    int self_signed = 0;

    /* MISRA 13.5: evaluated in steps; each step runs only while the certificate is still acceptable. */
    int reject = 0;
    if((cert == NULL) || (cert->parsed == 0U) || (cert->raw_data == NULL) || (cert->raw_data_len == 0U) ||
       (cert->version != 2U) || (cert->signature_algorithm_params_present != 0U) ||
       (cert->public_key_algorithm_params_present != 0U) || (cert->signature == NULL) ||
       (cert->signature_len != expected_signature_len) || (cert->signature[-1] != 0U) ||
       (cert->public_key == NULL) || (cert->public_key[-1] != 0U)) {
        reject = 1;
    }
    if(reject == 0) {
        reject = (x509_oid_is_mldsa(cert->signature_algorithm_oid, cert->signature_algorithm_oid_len) != (int)NOXTLS_MLDSA_87) ? 1 : 0;
    }
    if(reject == 0) {
        reject = (x509_oid_is_mldsa(cert->public_key_algorithm_oid, cert->public_key_algorithm_oid_len) != (int)NOXTLS_MLDSA_87) ? 1 : 0;
    }
    if(reject == 0) {
        if((cert->has_mldsa == 0U) || (cert->mldsa_param != NOXTLS_MLDSA_87) ||
           (cert->mldsa_public_key == NULL)) {
            reject = 1;
        }
    }
    if(reject == 0) {
        reject = (cert->public_key_len != noxtls_mldsa_public_key_len(NOXTLS_MLDSA_87)) ? 1 : 0;
    }
    if(reject != 0) {
        cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED, cert, NULL, 0, 0);
        return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
    }

    if(is_ca != 0) {
        self_signed = x509_cnsa2_cert_is_self_signed(cert);
        allowed_key_usage = (uint16_t)(allowed_key_usage | X509_KEY_USAGE_KEY_CERT_SIGN | X509_KEY_USAGE_CRL_SIGN);
        required_key_usage = (uint16_t)(X509_KEY_USAGE_KEY_CERT_SIGN | X509_KEY_USAGE_CRL_SIGN);
        if((cert->basic_constraints_ca != 1) || (cert->basic_constraints_critical == 0U) ||
           ((cert->ext_flags & X509_EXT_FLAG_KEY_USAGE) == 0U) || (cert->key_usage_critical == 0U) ||
           ((cert->key_usage_bits & required_key_usage) != required_key_usage) ||
           ((cert->key_usage_bits & (uint16_t)(~allowed_key_usage)) != 0U) ||
           (cert->subject_key_id_len == 0U)) {
            reject = 1;
        }
        if(reject == 0) {
            reject = (x509_cnsa2_cert_has_unsupported_policy_extensions(cert) != 0) ? 1 : 0;
        }
        if(reject != 0) {
            cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED, cert, NULL, 0, 0);
            return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
        }
        if((self_signed == 0) && (cert->authority_key_id_len == 0U)) {
            cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED, cert, NULL, 0, 0);
            return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
        }
        if((self_signed != 0) && (cert->basic_constraints_path_len != X509_BC_PATH_LEN_ABSENT)) {
            cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED, cert, NULL, 0, 0);
            return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
        }
    } else {
        if((required_eku != X509_EKU_SERVER_AUTH) && (required_eku != X509_EKU_CLIENT_AUTH)) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        if((cert->basic_constraints_ca == 1) ||
           ((cert->ext_flags & X509_EXT_FLAG_KEY_USAGE) == 0U) || (cert->key_usage_critical == 0U) ||
           ((cert->key_usage_bits & X509_KEY_USAGE_DIGITAL_SIGNATURE) == 0U) ||
           ((cert->key_usage_bits & (uint16_t)(~allowed_key_usage)) != 0U) ||
           ((cert->ext_flags & X509_EXT_FLAG_EXT_KEY_USAGE) == 0U) ||
           ((cert->ext_key_usage_bits & X509_EKU_ANY) != 0U) ||
           ((cert->ext_key_usage_bits & required_eku) == 0U)) {
            reject = 1;
        }
        if(reject == 0) {
            reject = (x509_cnsa2_cert_has_unsupported_policy_extensions(cert) != 0) ? 1 : 0;
        }
        if(reject != 0) {
            cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED, cert, NULL, 0, 0);
            return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
        }
    }
    return NOXTLS_RETURN_SUCCESS;
#else
    (void)cert;
    (void)is_ca;
    (void)required_eku;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @brief Check one CRL's CNSA 2.0 profile fields before its signature is consumed.
 * @internal
 *
 * @param[in] crl X.509 Certificate Revocation List.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509_cnsa2_tls_crl_is_compliant(const noxtls_x509_crl_t *crl)
{
#if NOXTLS_FEATURE_ML_DSA
    uint32_t expected_signature_len = noxtls_mldsa_signature_len(NOXTLS_MLDSA_87);
    if((crl == NULL) || (crl->parsed == 0) || (crl->version != 1U) ||
       (crl->signature_algorithm_params_present != 0U) || (crl->signature_unused_bits != 0U) ||
       (crl->signature_algorithm_oid == NULL)) {
        return 0;
    }
    if(x509_oid_is_mldsa(crl->signature_algorithm_oid, crl->signature_algorithm_oid_len) != (int)NOXTLS_MLDSA_87) {
        return 0;
    }
    if((crl->signature == NULL) || (crl->signature_len != expected_signature_len) ||
       (crl->signature[-1] != 0U) || (crl->tbs_crl == NULL) || (crl->raw_data == NULL) ||
       (crl->has_next_update == 0U)) {
        return 0;
    }
    return 1;
#else
    (void)crl;
    return 0;
#endif
}

/**
 * @brief Check the CNSA 2.0 TLS authentication leaf profile for a local identity certificate. The profile needs a purpose: required_eku is X509_EKU_SERVER_AUTH or X509_EKU_CLIENT_AUTH, and 0 (unset elsewhere) is NOXTLS_RETURN_INVALID_PARAM.
 *
 * @param[in] cert X.509 certificate structure.
 * @param[in] required_eku Required Extended Key Usage.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_cnsa2_tls_auth_certificate_is_compliant(const x509_certificate_t *cert,
                                                                    uint32_t required_eku)
{
    if(x509_cnsa2_cert_has_crl_distribution_point(cert) == 0) {
        cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED, cert, NULL, 0, 0);
        return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
    }
    return x509_cnsa2_tls_certificate_check(cert, 0, required_eku);
}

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
                                                               uint32_t required_eku)
{
    uint32_t i = 0U;
    uint32_t chain_count = (presented_chain != NULL) ? presented_chain->count : 0U;
    noxtls_return_t rc = noxtls_x509_cnsa2_tls_auth_certificate_is_compliant(leaf, required_eku);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    if((chain_count > 0U) && (presented_chain->certs == NULL)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(chain_count > NOXTLS_X509_MAX_PRESENTED_CERTS) {
        return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
    }
    if(chain_count > 0U) {
        if(noxtls_x509_certificate_verify_signature(leaf, &presented_chain->certs[0]) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
        }
    }
    for(i = 0U; i < chain_count; i += 1U) {
        const x509_certificate_t *ca = &presented_chain->certs[i];
        int is_final = (i + 1U == chain_count) ? 1 : 0;
        int self_signed = x509_cnsa2_cert_is_self_signed(ca);

        if((self_signed == 0) || (is_final == 0)) {
            if(x509_cnsa2_cert_has_crl_distribution_point(ca) == 0) {
                cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED, ca, NULL, 0, i + 1U);
                return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
            }
        }
        rc = x509_cnsa2_tls_certificate_check(ca, 1, 0U);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        if(i + 1U < chain_count) {
            if(noxtls_x509_certificate_verify_signature(ca, &presented_chain->certs[i + 1U]) != NOXTLS_RETURN_SUCCESS) {
                cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED, ca, NULL, 0, i + 1U);
                return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
            }
        } else if(self_signed != 0) {
            if(noxtls_x509_certificate_verify_signature(ca, ca) != NOXTLS_RETURN_SUCCESS) {
                cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED, ca, NULL, 0, i + 1U);
                return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
            }
        } else {
            /* MISRA 15.7: last presented certificate is not self-signed; nothing further to verify here */
        }
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief 1 when @p cert is identical to an anchor of either set.
 * @internal
 *
 * @param[in] extra Extra.
 * @param[in] anchors Anchors.
 * @param[in] cert X.509 certificate structure.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509_anchor_sets_contain(const x509_certificate_chain_t *extra, const x509_certificate_chain_t *anchors,
                                    const x509_certificate_t *cert)
{
    int found = x509_chain_contains_cert(extra, cert);

    if(found == 0) {
        found = x509_chain_contains_cert(anchors, cert);
    }
    return found;
}

/**
 * @brief Record a validated path for the caller: path[0..count-1], then @p anchor when given.
 * @internal
 *
 * @param[out] out Output buffer.
 * @param[in,out] path Path.
 * @param[in] count Count.
 * @param[in] anchor Anchor.
 */
static void x509_path_publish(noxtls_x509_path_t *out, const x509_certificate_t *const *path, uint32_t count,
                              const x509_certificate_t *anchor)
{
    uint32_t i = 0U;

    if(out != NULL) {
        out->count = 0U;
        for(i = 0U; (i < count) && (i < NOXTLS_X509_PATH_MAX); i += 1U) {
            out->certs[i] = path[i];
            out->count += 1U;
        }
        if((anchor != NULL) && (out->count < NOXTLS_X509_PATH_MAX)) {
            out->certs[out->count] = anchor;
            out->count += 1U;
        }
    }
}

/**
 * @brief Verify the trust of a certificate
 * @internal
 *
 * Walks from the leaf to a trust anchor (RFC 5280 Section 6.1 subset).
 *
 * @param[in] leaf The leaf certificate to verify.
 * @param[in] presented_chain The presented chain to verify.
 * @param[in] trust_anchors Anchors that terminate the path; NULL or empty fails closed.
 * @param[in] policy Explicit leaf/time policy, or NULL for the purpose defaults.
 * @param[in] required_eku The required Extended Key Usage (used when @p policy is NULL); 0 = unset, no EKU check.
 * @param[in] crl The CRL to verify.
 * @param[in] cnsa2_tls_profile Cnsa2 TLS profile.
 * @param[in] flags_out The flags to verify.
 * @param[in] extra_anchors Trust anchors consulted before @p trust_anchors, or NULL.
 * @param[in] ignore_validity 1 to skip the notBefore / notAfter checks.
 * @param[out] path_out Receives the validated path on success, or NULL.
 * @return The return code of the function.
 */
static noxtls_return_t x509_verify_cert_trust_internal(const x509_certificate_t *leaf,
                                                       const x509_certificate_chain_t *presented_chain,
                                                       const x509_certificate_chain_t *trust_anchors,
                                                       const noxtls_x509_verify_policy_t *policy,
                                                       uint32_t required_eku,
                                                       const noxtls_x509_crl_t *crl,
                                                       int cnsa2_tls_profile,
                                                       noxtls_x509_verify_flags_t *flags_out,
                                                       const x509_certificate_chain_t *extra_anchors,
                                                       int ignore_validity,
                                                       noxtls_x509_path_t *path_out)
{
#if NOXTLS_MAX_CERT_CHAIN_DEPTH == 0
    (void)presented_chain;
    (void)trust_anchors;
    (void)required_eku;
    (void)crl;
    (void)cnsa2_tls_profile;
    (void)extra_anchors;
    (void)ignore_validity;
    (void)path_out;
    if(flags_out != NULL) {
        *flags_out = 0;
        if(((policy == NULL) || (policy->time_mode == NOXTLS_X509_TIME_SYSTEM)) &&
           (noxtls_time_source_configured() == 0)) {
            *flags_out = NOXTLS_X509_VERIFY_FLAG_TIME_NOT_CHECKED;
        }
    }
    if(leaf == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED, leaf, NULL, 0, 0);
    return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
#else
    typedef struct {
        uint8_t phase;            /* 0: anchors KID, 1: anchors non-KID, 2: presented KID, 3: presented non-KID */
        uint32_t next_idx;        /* next candidate index within the active phase's chain */
        uint64_t visited_mask;    /* presented_chain indices already on path[0..d] (cycle prevention) */
        uint32_t non_self_issued; /* count of non-self-issued intermediates below the next issuer (RFC 5280 6.1.4(l)) */
        noxtls_x509_verify_flags_t saved_flags;
    } x509_dfs_frame_t;

    const uint32_t max_depth = NOXTLS_MAX_CERT_CHAIN_DEPTH;
    /* path[k] is the certificate at depth k (path[0] = leaf), for name constraint & cycle checks. */
    const x509_certificate_t *path[(uint32_t)NOXTLS_MAX_CERT_CHAIN_DEPTH + 1U];
    x509_dfs_frame_t frames[(uint32_t)NOXTLS_MAX_CERT_CHAIN_DEPTH + 1U];
    uint32_t sig_budget = NOXTLS_X509_MAX_PATH_SIGNATURE_CHECKS;
    uint32_t nc_budget = NOXTLS_X509_MAX_NC_COMPARISONS;
    int require_crl_coverage = s_x509_crl_require_coverage;
    uint32_t depth = 0U;
    int have_best_err = 0;
    uint32_t best_prio = 0U;
    noxtls_return_t best_rc = NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
    noxtls_x509_verify_flags_t best_flags = 0U;
    noxtls_cert_verify_failure_info_t best_fail;

    noxtls_secure_zero(&best_fail, sizeof(best_fail));

    if(flags_out != NULL) {
        *flags_out = 0;
        /* Current-clock mode without any clock: say that no validity period was judged.
         * Set before the path search, so that its saved and reported flags keep the bit. */
        if(((policy == NULL) || (policy->time_mode == NOXTLS_X509_TIME_SYSTEM)) &&
           (noxtls_time_source_configured() == 0)) {
            *flags_out = NOXTLS_X509_VERIFY_FLAG_TIME_NOT_CHECKED;
        }
    }
    if((policy != NULL) && (policy->require_crl_coverage != 0U)) {
        require_crl_coverage = 1;
    }

    if(leaf == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    if(((trust_anchors == NULL) || (trust_anchors->count == 0U)) &&
       ((extra_anchors == NULL) || (extra_anchors->count == 0U))) {
        cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED, leaf, NULL, 0, 0);
        return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
    }
    /* A CNSA TLS authentication leaf is never itself a trust anchor: that shortcut would skip
     * issuer CA profile checks and the required leaf CRL coverage. */
    if(cnsa2_tls_profile != 0) {
        if(x509_chain_contains_cert(trust_anchors, leaf) != 0) {
            cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED, leaf, NULL, 0, 0);
            return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
        }
    }

    /* Bound the peer-supplied work before any signature is verified. */
    if((presented_chain != NULL) && (presented_chain->count > NOXTLS_X509_MAX_PRESENTED_CERTS)) {
        cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED, leaf, NULL, 0, 0);
        return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
    }

    if(ignore_validity == 0) {
        noxtls_return_t rc = x509_policy_check_validity(leaf, policy);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }
    if(policy != NULL) {
        if(x509_leaf_explicit_policy_check(leaf, policy) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_CERT_VERIFY_PURPOSE;
        }
    } else if(x509_leaf_policy_check(leaf, required_eku) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_CERT_VERIFY_PURPOSE;
    } else {
        /* MISRA 15.7: leaf satisfies the default purpose policy */
    }
    if(cnsa2_tls_profile != 0) {
        noxtls_return_t profile_rc = x509_cnsa2_tls_certificate_check(leaf, 0, required_eku);
        if(profile_rc != NOXTLS_RETURN_SUCCESS) {
            return profile_rc;
        }
    }

    /*
     * RFC 5280 Section 6.1: trust is established only when a trust anchor's public key
     * verifies the signature of the last certificate in the path. A presented certificate
     * terminates the path by itself only when it is byte-identical (TBSCertificate and
     * signature) to a configured anchor; names and serial numbers are never sufficient.
     */
    if(x509_anchor_sets_contain(extra_anchors, trust_anchors, leaf) != 0) {
        x509_verify_crl_note_no_match_if_needed(crl, flags_out);
        x509_path_publish(path_out, &leaf, 1U, NULL);
        return NOXTLS_RETURN_SUCCESS;
    }

    /* Initialize iterative bounded DFS at depth 0 (leaf). */
    path[0] = leaf;
    frames[0].phase = 0U;
    frames[0].next_idx = 0U;
    frames[0].visited_mask = 0ULL;
    frames[0].non_self_issued = 0U;
    frames[0].saved_flags = (flags_out != NULL) ? *flags_out : 0U;

    for(;;) {
        const x509_certificate_t *current = path[depth];
        x509_dfs_frame_t *fr = &frames[depth];
        const x509_certificate_t *issuer = NULL;
        int issuer_is_anchor = 0;
        uint32_t issuer_pres_idx = 0U;
        noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

        if(cnsa2_tls_profile != 0) {
            if(x509_cnsa2_cert_has_crl_distribution_point(current) == 0) {
                cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED, current, NULL, 0, depth);
                return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
            }
        }

        /* Find the next signature-verified issuer candidate for current across phases 0..5:
         * on-demand anchors, configured anchors, presented certificates. */
        while((fr->phase < 6U) && (issuer == NULL)) {
            const x509_certificate_chain_t *cand_chain =
                (fr->phase < 2U) ? extra_anchors : ((fr->phase < 4U) ? trust_anchors : presented_chain);
            int cand_is_anchor = (fr->phase < 4U) ? 1 : 0;
            int want_kid = ((fr->phase & 1U) == 0U) ? 1 : 0;

            if((cand_chain == NULL) || (cand_chain->certs == NULL) || (fr->next_idx >= cand_chain->count)) {
                fr->phase = (uint8_t)(fr->phase + 1U);
                fr->next_idx = 0U;
                continue;
            }
            {
                uint32_t idx = fr->next_idx;
                const x509_certificate_t *cand = &cand_chain->certs[idx];
                fr->next_idx += 1U;

                if((cand_is_anchor == 0) && (idx < 64U) && ((fr->visited_mask & (1ULL << idx)) != 0ULL)) {
                    continue;
                }
                if(x509_path_contains_cert(path, depth, cand) != 0) {
                    continue;
                }
                if(x509_issuer_name_matches(current, cand) == 0) {
                    continue;
                }
                if(x509_key_id_matches(current, cand) != want_kid) {
                    continue;
                }
                if(sig_budget == 0U) {
                    /* Budget exhausted: terminate search without further signature verifications. */
                    fr->phase = 6U;
                    break;
                }
                sig_budget -= 1U;
                if(noxtls_x509_certificate_verify_signature(current, cand) == NOXTLS_RETURN_SUCCESS) {
                    issuer = cand;
                    issuer_is_anchor = cand_is_anchor;
                    issuer_pres_idx = idx;
                }
            }
        }

        if(issuer == NULL) {
            if(depth == 0U) {
                break;  /* all candidate paths explored */
            }
            depth -= 1U;
            continue;
        }

        /* Reset flags_out to this depth's baseline before evaluating this candidate edge. */
        if(flags_out != NULL) {
            *flags_out = fr->saved_flags;
        }

        if(crl != NULL) {
            int covered = 0;
            rc = x509_apply_crl_for_cert(current, issuer, crl, policy, cnsa2_tls_profile, flags_out, &covered);
            if((rc == NOXTLS_RETURN_SUCCESS) && (covered == 0)) {
                if(flags_out != NULL) {
                    *flags_out |= NOXTLS_X509_VERIFY_FLAG_CRL_LEVEL_UNCOVERED;
                }
                if(require_crl_coverage != 0) {
                    cert_fail_set(NOXTLS_RETURN_CRL_VERIFY_FAILED, current, NULL, 0, depth);
                    rc = NOXTLS_RETURN_CRL_VERIFY_FAILED;
                }
            }
        }

        if((rc == NOXTLS_RETURN_SUCCESS) && (ignore_validity == 0)) {
            rc = x509_policy_check_validity(issuer, policy);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                s_cert_fail_info.cert_index = depth + 1U;
            }
        }

        if((rc == NOXTLS_RETURN_SUCCESS) && (cnsa2_tls_profile != 0)) {
            rc = x509_cnsa2_tls_certificate_check(issuer, 1, 0U);
        }

        /*
         * Constraints carried in the issuer certificate apply to anchors as well as to presented
         * intermediates: a pinned end-entity anchor (cA=FALSE), an anchor without keyCertSign or
         * with a pathLenConstraint must not gain issuing authority because it is trusted. An
         * anchor without basicConstraints is accepted as a legacy root.
         */
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = x509_issuer_policy_check(issuer, depth, fr->non_self_issued, issuer_is_anchor, required_eku);
        }

        if((rc == NOXTLS_RETURN_SUCCESS) && ((issuer->ext_flags & X509_EXT_FLAG_NAME_CONSTRAINTS) != 0U)) {
            uint32_t k = 0U;
            for(k = 0U; k <= depth; k += 1U) {
                const x509_certificate_t *below = path[k];
                /* RFC 5280 6.1.3 (b)/(c): self-issued intermediates are exempt, the leaf never is. */
                if(k > 0U) {
                    if(x509_issuer_name_matches(below, below) != 0) {
                        continue;
                    }
                }
                if(x509_nc_check_cert(issuer, below, (k == 0U) ? 1 : 0, &nc_budget) != NOXTLS_RETURN_SUCCESS) {
                    cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED, below, NULL, 0, k);
                    rc = NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
                    break;
                }
            }
        }

        if(rc != NOXTLS_RETURN_SUCCESS) {
            if(cnsa2_tls_profile != 0) {
                return rc;
            }
            {
                uint32_t prio = x509_verify_rc_priority(rc);
                if((have_best_err == 0) || (prio > best_prio)) {
                    have_best_err = 1;
                    best_prio = prio;
                    best_rc = rc;
                    best_flags = (flags_out != NULL) ? *flags_out : 0U;
                    noxtls_cert_verify_failure_get(&best_fail);
                }
            }
            continue;  /* backtrack: try next candidate issuer at this depth */
        }

        {
            int anchored = (issuer_is_anchor != 0) ? 1 : 0;
            if(anchored == 0) {
                anchored = x509_anchor_sets_contain(extra_anchors, trust_anchors, issuer);
            }
            if(anchored != 0) {
                x509_verify_crl_note_no_match_if_needed(crl, flags_out);
                x509_path_publish(path_out, path, depth + 1U, issuer);
                return NOXTLS_RETURN_SUCCESS;
            }
        }

        /* Valid intermediate: push onto DFS stack if within max_depth. */
        if((depth + 1U) < max_depth) {
            uint32_t next_depth = depth + 1U;
            uint32_t next_nsi = fr->non_self_issued;
            if(x509_issuer_name_matches(issuer, issuer) == 0) {
                next_nsi += 1U;
            }
            path[next_depth] = issuer;
            frames[next_depth].phase = 0U;
            frames[next_depth].next_idx = 0U;
            frames[next_depth].visited_mask = fr->visited_mask |
                                              ((issuer_pres_idx < 64U) ? (1ULL << issuer_pres_idx) : 0ULL);
            frames[next_depth].non_self_issued = next_nsi;
            frames[next_depth].saved_flags = (flags_out != NULL) ? *flags_out : 0U;
            depth = next_depth;
        } else {
            if(have_best_err == 0) {
                have_best_err = 1;
                best_prio = 1U;
                best_rc = NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
                best_flags = (flags_out != NULL) ? *flags_out : 0U;
                cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED, leaf, NULL, 0, depth + 1U);
                noxtls_cert_verify_failure_get(&best_fail);
            }
        }
    }

    if(have_best_err != 0) {
        if(flags_out != NULL) {
            *flags_out = best_flags;
        }
#if NOXTLS_X509_FAIL_INFO
        noxtls_copy_u8((uint8_t *)(void *)(&s_cert_fail_info), sizeof(s_cert_fail_info),
                       (const uint8_t *)(const void *)(&best_fail), sizeof(best_fail));
#else
        s_cert_fail_info.return_code = best_fail.return_code;
        s_cert_fail_info.cert_index = best_fail.cert_index;
        s_cert_fail_info.populated = best_fail.populated;
#endif
        return best_rc;
    }

    cert_fail_set(NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED, leaf, NULL, 0, depth);
    return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
#endif /* NOXTLS_MAX_CERT_CHAIN_DEPTH == 0 */
}

/**
 * @brief Verify against the global trust store while holding a reader slot.
 * @internal
 *
 * @param[in] leaf Leaf X.509 certificate.
 * @param[in] presented_chain Presented chain.
 * @param[in] eku Extended Key Usage.
 * @param[in] crl X.509 Certificate Revocation List.
 * @param[out] flags_out Flags out.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509_verify_global_trust(const x509_certificate_t *leaf,
                                                const x509_certificate_chain_t *presented_chain,
                                                uint32_t eku,
                                                const noxtls_x509_crl_t *crl,
                                                noxtls_x509_verify_flags_t *flags_out)
{
    const uint32_t slot = x509_trust_read_lock();
    const noxtls_return_t rc = x509_verify_cert_trust_internal(leaf, presented_chain, x509_global_trust_anchors(),
                                                               NULL, eku, crl, 0, flags_out, NULL, 0, NULL);

    NOXTLS_GLOBAL_UNLOCK(slot);
    (void)slot;
    return rc;
}

/**
 * @brief Verify the trust of a server certificate
 *
 * This function verifies the trust of a server certificate.
 *
 * @param[in] leaf The leaf certificate to verify.
 * @param[in] presented_chain The presented chain to verify.
 * @return The return code of the function.
 */
noxtls_return_t noxtls_x509_verify_server_cert_trust(const x509_certificate_t *leaf,
                                                     const x509_certificate_chain_t *presented_chain)
{
    return x509_verify_global_trust(leaf, presented_chain, X509_EKU_SERVER_AUTH, NULL, NULL);
}

/**
 * @brief Verify the trust of a server certificate with a CRL
 *
 * This function verifies the trust of a server certificate with a CRL.
 *
 * @param[in] leaf The leaf certificate to verify.
 * @param[in] presented_chain The presented chain to verify.
 * @param[in] crl The CRL to verify.
 * @param[in] flags_out The flags to verify.
 * @return The return code of the function.
 */
noxtls_return_t noxtls_x509_verify_server_cert_trust_ex(const x509_certificate_t *leaf,
                                                        const x509_certificate_chain_t *presented_chain,
                                                        const noxtls_x509_crl_t *crl,
                                                        noxtls_x509_verify_flags_t *flags_out)
{
    return x509_verify_global_trust(leaf, presented_chain, X509_EKU_SERVER_AUTH, crl, flags_out);
}

/**
 * @brief Verify the trust of a client certificate
 *
 * This function verifies the trust of a client certificate.
 *
 * @param[in] leaf The leaf certificate to verify.
 * @param[in] presented_chain The presented chain to verify.
 * @return The return code of the function.
 */
noxtls_return_t noxtls_x509_verify_client_cert_trust(const x509_certificate_t *leaf,
                                                     const x509_certificate_chain_t *presented_chain)
{
    return x509_verify_global_trust(leaf, presented_chain, X509_EKU_CLIENT_AUTH, NULL, NULL);
}

/**
 * @brief Verify the trust of a client certificate with a CRL
 *
 * This function verifies the trust of a client certificate with a CRL.
 *
 * @param[in] leaf The leaf certificate to verify.
 * @param[in] presented_chain The presented chain to verify.
 * @param[in] crl The CRL to verify.
 * @param[in] flags_out The flags to verify.
 * @return The return code of the function.
 */
noxtls_return_t noxtls_x509_verify_client_cert_trust_ex(const x509_certificate_t *leaf,
                                                         const x509_certificate_chain_t *presented_chain,
                                                         const noxtls_x509_crl_t *crl,
                                                         noxtls_x509_verify_flags_t *flags_out)
{
    return x509_verify_global_trust(leaf, presented_chain, X509_EKU_CLIENT_AUTH, crl, flags_out);
}

/**
 * @brief Verify a certificate against an explicit per-call policy.
 *
 * @param[in] leaf The leaf certificate to verify.
 * @param[in] presented_chain Peer-presented intermediates (leaf excluded), or NULL.
 * @param[in] policy Trust anchors and leaf constraints; anchors are required.
 * @param[out] flags_out Optional NOXTLS_X509_VERIFY_FLAG_* bits.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, NOXTLS_RETURN_INVALID_PARAM for an unknown time mode, or a CERT_* verification failure.
 */
noxtls_return_t noxtls_x509_verify_cert_with_policy(const x509_certificate_t *leaf,
                                                    const x509_certificate_chain_t *presented_chain,
                                                    const noxtls_x509_verify_policy_t *policy,
                                                    noxtls_x509_verify_flags_t *flags_out)
{
    if(flags_out != NULL) {
        *flags_out = 0;
    }

    if((leaf == NULL) || (policy == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    if((policy->time_mode != NOXTLS_X509_TIME_SYSTEM) &&
       (policy->time_mode != NOXTLS_X509_TIME_EXPLICIT) &&
       (policy->time_mode != NOXTLS_X509_TIME_DEFERRED)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    if((policy->time_mode == NOXTLS_X509_TIME_DEFERRED) && (policy->crl != NULL)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    return x509_verify_cert_trust_internal(leaf, presented_chain, policy->trust_anchors, policy,
                                           policy->required_eku, policy->crl, 0, flags_out, NULL, 0, NULL);
}

/**
 * @brief Ask the application for issuer candidates of @p subject and add them to @p anchors.
 * @internal
 *
 * @param[in] lookup CA lookup callback.
 * @param[in] subject Certificate whose issuer is wanted.
 * @param[in,out] anchors Borrow-mode chain of candidates collected so far.
 * @return NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_NOT_ENOUGH_MEMORY.
 */
static noxtls_return_t x509_ca_lookup_collect(const noxtls_x509_ca_lookup_t *lookup,
                                              const x509_certificate_t *subject,
                                              x509_certificate_chain_t *anchors)
{
    uint32_t candidate = 0U;

    for(candidate = 0U; (candidate < NOXTLS_X509_CA_LOOKUP_MAX_CANDIDATES) &&
                        (anchors->count < NOXTLS_X509_CA_LOOKUP_MAX_ANCHORS); candidate += 1U) {
        const uint8_t *der = NULL;
        uint32_t der_len = 0U;
        uint32_t k = 0U;
        int known = 0;

        if(lookup->callback(lookup->user_data, subject, candidate, &der, &der_len) != NOXTLS_RETURN_SUCCESS) {
            break;
        }
        if((der == NULL) || (der_len == 0U)) {
            break;
        }
        for(k = 0U; k < anchors->count; k += 1U) {
            if(anchors->certs[k].raw_data_len == der_len) {
                if(noxtls_ct_memcmp(anchors->certs[k].raw_data, der, (size_t)der_len) == 0) {
                    known = 1;
                    break;
                }
            }
        }
        if(known == 0) {
            /* A candidate that does not parse is no anchor; path building fails without it. */
            (void)noxtls_x509_certificate_chain_add_der_nocopy(anchors, der, der_len);
        }
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Release the anchors held by @p path and clear it. NULL is ignored.
 *
 * @param[in,out] path Path.
 */
void noxtls_x509_path_free(noxtls_x509_path_t *path)
{
    if(path != NULL) {
        (void)noxtls_x509_certificate_chain_free(&path->lookup_anchors);
        path->count = 0U;
    }
}

/**
 * @brief Copy the DER of the leaf's issuer on a validated path. @internal
 * @internal
 *
 * @param[in] path Path.
 * @param[out] issuer_der Issuer DER.
 * @param[in,out] issuer_len Issuer length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509_path_copy_issuer(const noxtls_x509_path_t *path, uint8_t **issuer_der,
                                             uint32_t *issuer_len)
{
    const x509_certificate_t *issuer;

    if((path->count < 2U) || (path->certs[1] == NULL) || (path->certs[1]->raw_data == NULL) ||
       (path->certs[1]->raw_data_len == 0U)) {
        return NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
    }
    issuer = path->certs[1];
    *issuer_der = (uint8_t *)NOXTLS_MALLOC(issuer->raw_data_len);
    if(*issuer_der == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    noxtls_copy_u8(*issuer_der, (size_t)issuer->raw_data_len, issuer->raw_data, (size_t)issuer->raw_data_len);
    *issuer_len = issuer->raw_data_len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Body of noxtls_x509_verify_cert_path(); @p issuer_der (optional) receives the leaf's issuer while the global trust store is still locked.
 * @internal
 *
 * @param[in] leaf Leaf X.509 certificate.
 * @param[in] presented_chain Presented chain.
 * @param[in] params Params.
 * @param[out] flags_out Flags out.
 * @param[out] issuer_der Issuer DER.
 * @param[in,out] issuer_len Issuer length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509_verify_cert_path_body(const x509_certificate_t *leaf,
                                                  const x509_certificate_chain_t *presented_chain,
                                                  const noxtls_x509_verify_params_t *params,
                                                  noxtls_x509_verify_flags_t *flags_out,
                                                  uint8_t **issuer_der, uint32_t *issuer_len)
{
    const noxtls_x509_verify_policy_t *policy;
    const x509_certificate_chain_t *anchors;
    const noxtls_x509_crl_t *crl;
    uint32_t eku;
    uint32_t i = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if(flags_out != NULL) {
        *flags_out = 0;
    }
    if((leaf == NULL) || (params == NULL) || (params->path == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    noxtls_x509_path_free(params->path);
    policy = params->policy;
    if(policy != NULL) {
        if((policy->time_mode != NOXTLS_X509_TIME_SYSTEM) &&
           (policy->time_mode != NOXTLS_X509_TIME_EXPLICIT) &&
           (policy->time_mode != NOXTLS_X509_TIME_DEFERRED)) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        if((policy->time_mode == NOXTLS_X509_TIME_DEFERRED) && (policy->crl != NULL)) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        anchors = policy->trust_anchors;
        eku = policy->required_eku;
        crl = policy->crl;
    } else {
        anchors = x509_global_trust_anchors();
        eku = params->required_eku;
        crl = params->crl;
    }

    if((params->ca_lookup != NULL) && (params->ca_lookup->callback != NULL)) {
        /* Only the leaf and presented certificates can be issued by an anchor on any path. */
        rc = x509_ca_lookup_collect(params->ca_lookup, leaf, &params->path->lookup_anchors);
        if((presented_chain != NULL) && (presented_chain->count <= NOXTLS_X509_MAX_PRESENTED_CERTS)) {
            for(i = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (i < presented_chain->count); i += 1U) {
                rc = x509_ca_lookup_collect(params->ca_lookup, &presented_chain->certs[i],
                                            &params->path->lookup_anchors);
            }
        }
        if(params->ca_lookup->exclusive != 0U) {
            anchors = NULL;
        }
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    if((policy == NULL) && (anchors != NULL)) {
        /* Global trust store: hold the reader slot as the other global-store entry points do.
         * The returned path may point into the store, so the caller must not clear or replace
         * the store while it still reads params->path. */
        const uint32_t slot = x509_trust_read_lock();
        rc = x509_verify_cert_trust_internal(leaf, presented_chain, anchors, policy, eku, crl, 0, flags_out,
                                             &params->path->lookup_anchors,
                                             (params->ignore_validity_period != 0U) ? 1 : 0, params->path);
        if((rc == NOXTLS_RETURN_SUCCESS) && (issuer_der != NULL)) {
            rc = x509_path_copy_issuer(params->path, issuer_der, issuer_len);
        }
        NOXTLS_GLOBAL_UNLOCK(slot);
        (void)slot;
    } else {
        rc = x509_verify_cert_trust_internal(leaf, presented_chain, anchors, policy, eku, crl, 0, flags_out,
                                             &params->path->lookup_anchors,
                                             (params->ignore_validity_period != 0U) ? 1 : 0, params->path);
        if((rc == NOXTLS_RETURN_SUCCESS) && (issuer_der != NULL)) {
            rc = x509_path_copy_issuer(params->path, issuer_der, issuer_len);
        }
    }
    return rc;
}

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
                                             noxtls_x509_verify_flags_t *flags_out)
{
    return x509_verify_cert_path_body(leaf, presented_chain, params, flags_out, NULL, NULL);
}

/**
 * @brief 1 when a CRL of @p crl_chain issued under @p cert's issuer name lists its serial.
 * @internal
 *
 * Without a trusted path there may be no issuer key to check the CRL with. The CRLs are the
 * application's own configuration, so a listed serial refuses the certificate (fail closed).
 *
 * @param[in] cert X.509 certificate structure.
 * @param[in] crl_chain X.509 Certificate Revocation List.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509_listed_as_revoked(const x509_certificate_t *cert, const noxtls_x509_crl_t *crl_chain)
{
    const noxtls_x509_crl_t *c;

    for(c = crl_chain; c != NULL; c = c->next) {
        int same_name;

        if(c->parsed == 0) {
            continue;
        }
        same_name = x509_dn_equal(c->issuer, c->issuer_len, cert->issuer, cert->issuer_len);
        if(same_name == 0) {
            same_name = x509_name_equal_normalized(c->issuer, c->issuer_len, cert->issuer, cert->issuer_len);
        }
        if(same_name != 0) {
            if(noxtls_x509_crl_serial_is_revoked(c, cert) != 0) {
                return 1;
            }
        }
    }
    return 0;
}

/**
 * @brief 1 when an applicable CRL of @p crls covers @p cert, checked with an issuer found in @p issuers that signed it.
 * @internal
 *
 * @param[in] cert X.509 certificate structure.
 * @param[in] issuers Issuers.
 * @param[in,out] crls Crls.
 * @param[in] policy X.509 certificate verification policy.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509_crl_covers_with(const x509_certificate_t *cert, const x509_certificate_chain_t *issuers,
                                const noxtls_x509_crl_t *const *crls, const noxtls_x509_verify_policy_t *policy)
{
    uint32_t i;
    uint32_t k;

    if(issuers == NULL) {
        return 0;
    }
    for(i = 0U; i < issuers->count; i += 1U) {
        const x509_certificate_t *issuer = &issuers->certs[i];

        if(x509_issuer_name_matches(cert, issuer) == 0) {
            continue;
        }
        if(noxtls_x509_certificate_verify_signature(cert, issuer) != NOXTLS_RETURN_SUCCESS) {
            continue;
        }
        for(k = 0U; k < 2U; k += 1U) {
            int covered = 0;

            if(x509_apply_crl_for_cert(cert, issuer, crls[k], policy, 0, NULL, &covered) ==
               NOXTLS_RETURN_SUCCESS) {
                if(covered != 0) {
                    return 1;
                }
            }
        }
    }
    return 0;
}

/**
 * @brief Required CRL coverage of an untrusted chain: the leaf and every presented certificate that is not a self-signed root.
 * @internal
 *
 * @param[in] leaf Leaf X.509 certificate.
 * @param[in] presented Presented.
 * @param[in] anchors Anchors.
 * @param[in,out] crls Crls.
 * @param[in] policy X.509 certificate verification policy.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509_untrusted_chain_covered(const x509_certificate_t *leaf,
                                                    const x509_certificate_chain_t *presented,
                                                    const x509_certificate_chain_t *anchors,
                                                    const noxtls_x509_crl_t *const *crls,
                                                    const noxtls_x509_verify_policy_t *policy)
{
    const uint32_t count = (presented != NULL) ? presented->count : 0U;
    uint32_t i;

    if(count > NOXTLS_X509_MAX_PRESENTED_CERTS) {
        return NOXTLS_RETURN_CRL_VERIFY_FAILED; /* bounds the signature checks */
    }
    for(i = 0U; i <= count; i += 1U) {
        const x509_certificate_t *cert = (i == 0U) ? leaf : &presented->certs[i - 1U];

        if(i != 0U) {
            if(x509_issuer_name_matches(cert, cert) != 0) {
                if(noxtls_x509_certificate_verify_signature(cert, cert) == NOXTLS_RETURN_SUCCESS) {
                    continue; /* a root: path validation asks no CRL for an anchor either */
                }
            }
        }
        if(x509_crl_covers_with(cert, presented, crls, policy) == 0) {
            if(x509_crl_covers_with(cert, anchors, crls, policy) == 0) {
                return NOXTLS_RETURN_CRL_VERIFY_FAILED;
            }
        }
    }
    return NOXTLS_RETURN_SUCCESS;
}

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
                                                  const noxtls_x509_verify_params_t *params)
{
    const noxtls_x509_verify_policy_t *policy;
    const noxtls_x509_crl_t *crls[2];
    uint32_t count = 0U;
    uint32_t i = 0U;
    uint32_t k = 0U;

    if((leaf == NULL) || (params == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    policy = params->policy;
    crls[0] = params->crl;
    crls[1] = (policy != NULL) ? policy->crl : NULL;
    count = (presented_chain != NULL) ? presented_chain->count : 0U;
    for(k = 0U; k < 2U; k += 1U) {
        if(x509_listed_as_revoked(leaf, crls[k]) != 0) {
            return NOXTLS_RETURN_CERT_REVOKED;
        }
        for(i = 0U; i < count; i += 1U) {
            if(x509_listed_as_revoked(&presented_chain->certs[i], crls[k]) != 0) {
                return NOXTLS_RETURN_CERT_REVOKED;
            }
        }
    }
    if(((policy != NULL) ? x509_leaf_explicit_policy_check(leaf, policy) :
                           x509_leaf_policy_check(leaf, params->required_eku)) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_CERT_VERIFY_PURPOSE;
    }
    if((s_x509_crl_require_coverage != 0) || ((policy != NULL) && (policy->require_crl_coverage != 0U))) {
        noxtls_return_t rc;

        if(policy != NULL) {
            rc = x509_untrusted_chain_covered(leaf, presented_chain, policy->trust_anchors, crls, policy);
        } else {
            const uint32_t slot = x509_trust_read_lock();

            rc = x509_untrusted_chain_covered(leaf, presented_chain, x509_global_trust_anchors(), crls, policy);
            NOXTLS_GLOBAL_UNLOCK(slot);
            (void)slot;
        }
        return rc;
    }
    return NOXTLS_RETURN_SUCCESS;
}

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
                                                    uint8_t **issuer_der, uint32_t *issuer_len)
{
    if((issuer_der == NULL) || (issuer_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *issuer_der = NULL;
    *issuer_len = 0U;
    return x509_verify_cert_path_body(leaf, presented_chain, params, NULL, issuer_der, issuer_len);
}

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
                                                                  noxtls_x509_verify_flags_t *flags_out)
{
#if NOXTLS_FEATURE_ML_DSA
    noxtls_x509_verify_policy_t strict_policy;
#endif

    if(flags_out != NULL) {
        *flags_out = 0;
    }
    if((leaf == NULL) || (policy == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((policy->required_eku != X509_EKU_SERVER_AUTH) &&
       (policy->required_eku != X509_EKU_CLIENT_AUTH)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((policy->time_mode != NOXTLS_X509_TIME_EXPLICIT) || (policy->crl == NULL)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
#if !NOXTLS_FEATURE_ML_DSA
    (void)presented_chain;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#else
    strict_policy = *policy;
    strict_policy.required_key_usage = X509_KEY_USAGE_DIGITAL_SIGNATURE;
    strict_policy.require_key_usage_extension = 1U;
    strict_policy.require_crl_coverage = 1U;
    return x509_verify_cert_trust_internal(leaf, presented_chain, strict_policy.trust_anchors, &strict_policy,
                                           strict_policy.required_eku, strict_policy.crl, 1, flags_out, NULL, 0, NULL);
#endif
}

/**
 * @brief Initialize X.509 private key structure
 *
 * This function initializes a X.509 private key structure.
 *
 * @param[in] key The X.509 private key structure to initialize.
 * @return The return code of the function.
 */
noxtls_return_t noxtls_x509_private_key_init(x509_private_key_t *key)
{
    if(key == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    noxtls_secure_zero((key), sizeof(x509_private_key_t));
    key->parsed = 0;
    key->encrypted = 0;

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief 1 when [p, p + n) lies inside the key's raw_data (a span, not a separate allocation).
 * @internal
 *
 * @param[in] key Key.
 * @param[in] p P.
 * @param[in] n N.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509_key_span_in_raw(const x509_private_key_t *key, const uint8_t *p, uint32_t n)
{
    uintptr_t base = (uintptr_t)key->raw_data;
    uintptr_t at = (uintptr_t)p;

    if((key->raw_data == NULL) || (p == NULL)) {
        return 0;
    }
    return ((at >= base) && (n <= key->raw_data_len) && ((at - base) <= (uintptr_t)(key->raw_data_len - n))) ? 1 : 0;
}

/**
 * @brief Wipe and release one private-key component: separately allocated components are freed, spans into raw_data are only dropped (raw_data is wiped and freed last).
 * @internal
 *
 * @param[in] key Key.
 * @param[out] buf Output buffer.
 * @param[in,out] len Length of the buffer in bytes.
 */
static void x509_key_release_component(const x509_private_key_t *key, uint8_t **buf, uint32_t *len)
{
    if(*buf != NULL) {
        if(x509_key_span_in_raw(key, *buf, *len) == 0) {
            noxtls_secure_zero(*buf, (size_t)(*len));
            (void)noxtls_free(*buf);
        }
        *buf = NULL;
    }
    *len = 0U;
}

/**
 * @brief Handle X.509 private key Release.
 *
 * @param[in,out] key Key.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_private_key_free(x509_private_key_t *key)
{
    if(key == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    /* Every component and the raw DER (which contains the whole private key) are wiped before
     * they are released. */
    x509_key_release_component(key, &key->rsa_modulus, &key->rsa_modulus_len);
    x509_key_release_component(key, &key->rsa_public_exponent, &key->rsa_public_exponent_len);
    x509_key_release_component(key, &key->rsa_private_exponent, &key->rsa_private_exponent_len);
    x509_key_release_component(key, &key->rsa_prime1, &key->rsa_prime1_len);
    x509_key_release_component(key, &key->rsa_prime2, &key->rsa_prime2_len);
    x509_key_release_component(key, &key->rsa_exponent1, &key->rsa_exponent1_len);
    x509_key_release_component(key, &key->rsa_exponent2, &key->rsa_exponent2_len);
    x509_key_release_component(key, &key->rsa_coefficient, &key->rsa_coefficient_len);
    x509_key_release_component(key, &key->ecc_private_key, &key->ecc_private_key_len);
    x509_key_release_component(key, &key->ecc_public_key, &key->ecc_public_key_len);
    x509_key_release_component(key, &key->eddsa_seed, &key->eddsa_seed_len);
    /* Secret material from FIPS 204 / 205. */
    x509_key_release_component(key, &key->pqc_secret_key, &key->pqc_secret_key_len);
    if(key->raw_data != NULL) {
        noxtls_secure_zero((key->raw_data), (size_t)key->raw_data_len);
        (void)noxtls_free(key->raw_data);
        key->raw_data = NULL;
    }

    noxtls_secure_zero((key), sizeof(x509_private_key_t));

    return NOXTLS_RETURN_SUCCESS;
}

/** Number of INTEGER components after the version in RSAPrivateKey (RFC 8017 Appendix A.1.2). */
#define X509_PKCS1_COMPONENT_COUNT 8U
/** n, e and d are mandatory; p, q, dP, dQ and qInv may be absent in tolerated short encodings. */
#define X509_PKCS1_REQUIRED_COMPONENTS 3U

/**
 * @brief Collect pointers to the RSA component buffers / lengths of a private key, in RFC 8017 order.
 * @internal
 *
 * @param[in] key Private key.
 * @param[out] bufs Component buffer slots.
 * @param[out] lens Component length slots.
 */
static void x509_pkcs1_component_slots(x509_private_key_t *key, uint8_t **bufs[X509_PKCS1_COMPONENT_COUNT],
                                       uint32_t *lens[X509_PKCS1_COMPONENT_COUNT])
{
    bufs[0] = &key->rsa_modulus;          lens[0] = &key->rsa_modulus_len;
    bufs[1] = &key->rsa_public_exponent;  lens[1] = &key->rsa_public_exponent_len;
    bufs[2] = &key->rsa_private_exponent; lens[2] = &key->rsa_private_exponent_len;
    bufs[3] = &key->rsa_prime1;           lens[3] = &key->rsa_prime1_len;
    bufs[4] = &key->rsa_prime2;           lens[4] = &key->rsa_prime2_len;
    bufs[5] = &key->rsa_exponent1;        lens[5] = &key->rsa_exponent1_len;
    bufs[6] = &key->rsa_exponent2;        lens[6] = &key->rsa_exponent2_len;
    bufs[7] = &key->rsa_coefficient;      lens[7] = &key->rsa_coefficient_len;
}

/**
 * @brief Wipe and free every RSA component of a private key and clear its length.
 * @internal
 *
 * @param[in,out] key Private key.
 */
static void x509_pkcs1_release_components(x509_private_key_t *key)
{
    uint8_t **bufs[X509_PKCS1_COMPONENT_COUNT];
    uint32_t *lens[X509_PKCS1_COMPONENT_COUNT];
    uint32_t i = 0U;

    x509_pkcs1_component_slots(key, bufs, lens);
    for(i = 0U; i < X509_PKCS1_COMPONENT_COUNT; i += 1U) {
        x509_key_release_component(key, bufs[i], lens[i]);
    }
}

/**
 * @brief Read one RSAPrivateKey INTEGER into a freshly allocated buffer.
 * @internal
 *
 * @param[in,out] cursor Parse cursor; advanced past the INTEGER only on success.
 * @param[in] end End of the RSAPrivateKey SEQUENCE content.
 * @param[in,out] span_base Span base.
 * @param[in] span_src Span src.
 * @param[out] out Allocated component (owned by the caller on success).
 * @param[out] out_len Component length.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_FAILED when the next element is not a valid INTEGER, or NOXTLS_RETURN_NOT_ENOUGH_MEMORY when the allocation fails.
 */
static noxtls_return_t x509_pkcs1_read_component(const uint8_t **cursor, const uint8_t *end,
                                                 uint8_t *span_base, const uint8_t *span_src,
                                                 uint8_t **out, uint32_t *out_len)
{
    const uint8_t *probe = *cursor;
    uint32_t len = 0U;
    uint32_t got = 0U;
    uint8_t *buf = NULL;

    if(span_base != NULL) {
        /* Span mode: the component stays in the key's raw_data copy (same bytes as span_src). */
        const uint8_t *v = NULL;
        if(asn1_get_integer_span(&probe, end, &v, &len) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_FAILED;
        }
        *cursor = probe;
        *out = &span_base[(uintptr_t)v - (uintptr_t)span_src];
        *out_len = len;
        return NOXTLS_RETURN_SUCCESS;
    }
    if(asn1_get_integer(&probe, end, NULL, &len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    buf = (uint8_t *)NOXTLS_MALLOC(len);
    if(buf == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    probe = *cursor;
    got = len;
    if(asn1_get_integer(&probe, end, buf, &got) != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_free(buf);
        return NOXTLS_RETURN_FAILED;
    }
    *cursor = probe;
    *out = buf;
    *out_len = got;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Parse PKCS#1 RSA Private Key (DER format)
 * @internal
 *
 * This function parses a PKCS#1 RSA private key (DER format). It either succeeds with every
 * mandatory component (n, e, d) allocated, or fails with no RSA component left allocated and
 * key->key_type / key->format unchanged. An allocation failure is reported as
 * NOXTLS_RETURN_NOT_ENOUGH_MEMORY (never as success with missing components).
 *
 * @param[in] key The X.509 private key structure to parse.
 * @param[in] data The DER data to parse.
 * @param[in] len The length of the DER data.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_FAILED (not PKCS#1) or NOXTLS_RETURN_NOT_ENOUGH_MEMORY.
 */
static noxtls_return_t noxtls_x509_parse_pkcs1_rsa_private_key(x509_private_key_t *key, const uint8_t *data, uint32_t len)
{
    /* When @p data is the DER held in key->raw_data (top-level PKCS#1), the components are spans
     * into raw_data instead of separate heap copies. */
    uint8_t *span_base = NULL;
    const uint8_t *ptr = data;
    const uint8_t *end = &data[len];
    const uint8_t *seq_data = NULL;
    uint32_t seq_len = 0U;
    uint8_t version_buf[1] = { 0U };
    uint32_t version_len = (uint32_t)sizeof(version_buf);
    uint8_t **bufs[X509_PKCS1_COMPONENT_COUNT];
    uint32_t *lens[X509_PKCS1_COMPONENT_COUNT];
    uint32_t i = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if((key->raw_data != NULL) && (key->raw_data_len == len)) {
        if(noxtls_ct_memcmp(key->raw_data, data, (size_t)len) == 0) {
            span_base = key->raw_data;
        }
    }

    if((asn1_get_sequence(&ptr, end, &seq_data, &seq_len) != NOXTLS_RETURN_SUCCESS) ||
       ((uintptr_t)ptr != (uintptr_t)end)) {
        return NOXTLS_RETURN_FAILED;
    }

    const uint8_t *seq_end = &seq_data[seq_len];
    const uint8_t *seq_ptr = seq_data;

    /* RFC 8017 Appendix A.1.2: two-prime RSAPrivateKey MUST have version == 0. */
    if((asn1_get_integer(&seq_ptr, seq_end, version_buf, &version_len) != NOXTLS_RETURN_SUCCESS) ||
       (version_len != 1U) || (version_buf[0] != 0U)) {
        return NOXTLS_RETURN_FAILED;
    }

    /* Start from a clean slate so a failure can release exactly what this call allocated. */
    x509_pkcs1_release_components(key);
    x509_pkcs1_component_slots(key, bufs, lens);

    /* Read mandatory (n, e, d). If the sequence ends cleanly after d, accept short encoding;
     * otherwise all five CRT fields (p, q, dP, dQ, qInv) must be present and well-formed,
     * with no trailing octets. Negative INTEGERs are rejected. */
    for(i = 0U; i < X509_PKCS1_COMPONENT_COUNT; i += 1U) {
        if((i == X509_PKCS1_REQUIRED_COMPONENTS) && ((uintptr_t)seq_ptr == (uintptr_t)seq_end)) {
            rc = NOXTLS_RETURN_SUCCESS;
            break;
        }
        rc = x509_pkcs1_read_component(&seq_ptr, seq_end, span_base, data, bufs[i], lens[i]);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            break;
        }
        if((*lens[i] == 0U) || (((*bufs[i])[0] & 0x80U) != 0U)) {
            rc = NOXTLS_RETURN_FAILED;
            break;
        }
    }

    if((rc == NOXTLS_RETURN_SUCCESS) && ((uintptr_t)seq_ptr != (uintptr_t)seq_end)) {
        rc = NOXTLS_RETURN_FAILED;
    }

    if(rc != NOXTLS_RETURN_SUCCESS) {
        x509_pkcs1_release_components(key);
        return rc;
    }

    key->key_type = X509_PRIVATE_KEY_RSA;
    key->format = X509_PRIVATE_KEY_FORMAT_PKCS1;
    return NOXTLS_RETURN_SUCCESS;
}

/* Forward declaration (defined below). */
static noxtls_return_t noxtls_x509_parse_sec1_ecc_private_key(x509_private_key_t *key, const uint8_t *data, uint32_t len);

#if NOXTLS_FEATURE_ED25519 || (NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3)
/**
 * @brief Parse PKCS#8 PrivateKey OCTET STRING: raw seed or OCTET STRING-wrapped seed (RFC 8410)
 * @internal
 *
 * This function parses a PKCS#8 PrivateKey OCTET STRING: raw seed or OCTET STRING-wrapped seed (RFC 8410).
 *
 * @param[in] content The content to parse.
 * @param[in] content_len The length of the content.
 * @param[in] want_len The length of the seed to want.
 * @param[out] seed_out The seed out.
 * @param[out] seed_len_out The length of the seed out.
 * @return The return code of the function.
 */
static noxtls_return_t x509_pkcs8_ed_seed_from_octet(const uint8_t *content, uint32_t content_len,
    uint32_t want_len, const uint8_t **seed_out, uint32_t *seed_len_out)
{
    const uint8_t *p = content;
    const uint8_t *end = &content[content_len];

    if((seed_out == NULL) || (seed_len_out == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(content_len == want_len) {
        *seed_out = content;
        *seed_len_out = want_len;
        return NOXTLS_RETURN_SUCCESS;
    }
    if(asn1_get_tag(&p, end, 0x04U) == NOXTLS_RETURN_SUCCESS) {
        uint32_t inner = 0U;
        if((asn1_get_bounded_length(&p, end, &inner) == NOXTLS_RETURN_SUCCESS) &&
           (inner == want_len) && ((uintptr_t)(&p[inner]) == (uintptr_t)end)) {
            *seed_out = p;
            *seed_len_out = inner;
            return NOXTLS_RETURN_SUCCESS;
        }
    }
    return NOXTLS_RETURN_FAILED;
}
#endif

#if NOXTLS_FEATURE_ED25519
/**
 * @brief Check if an OID is Ed25519
 * @internal
 *
 * This function checks if an OID is Ed25519.
 *
 * @param[in] o The OID to check.
 * @param[in] l The length of the OID.
 * @return The return code of the function.
 */
static int x509_oid_is_ed25519(const uint8_t *o, uint32_t l)
{
    static const uint8_t id_ed25519[] = { 0x2BU, 0x65U, 0x70U };
    { int oid_eq = 0; if(l == (uint32_t)(sizeof(id_ed25519))) {
    oid_eq = (noxtls_ct_memcmp(o, id_ed25519, (size_t)(sizeof(id_ed25519))) == 0) ? 1 : 0;
    } return oid_eq;
}
}
#endif
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
/**
 * @brief Check if an OID is Ed448
 * @internal
 *
 * This function checks if an OID is Ed448.
 *
 * @param[in] o The OID to check.
 * @param[in] l The length of the OID.
 * @return The return code of the function.
 */
static int x509_oid_is_ed448(const uint8_t *o, uint32_t l)
{
    static const uint8_t id_ed448[] = { 0x2BU, 0x65U, 0x71U };
    { int oid_eq = 0; if(l == (uint32_t)(sizeof(id_ed448))) {
    oid_eq = (noxtls_ct_memcmp(o, id_ed448, (size_t)(sizeof(id_ed448))) == 0) ? 1 : 0;
    } return oid_eq;
}
}
#endif

#if NOXTLS_FEATURE_ML_DSA
/**
 * @brief Decode the RFC 9881 ML-DSA-PrivateKey CHOICE and return its expanded secret key. The OneAsymmetricKey privateKey OCTET STRING contains one of: [0] IMPLICIT OCTET STRING (32-byte seed), OCTET STRING (expanded key), or SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }.
 * @internal
 *
 * @param[in] encoded Encoded.
 * @param[in] encoded_len Encoded length.
 * @param[in] param Param.
 * @param[out] secret_out Secret out.
 * @param[out] secret_len_out Secret length out.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509_mldsa_pkcs8_expanded_secret(const uint8_t *encoded,
                                                       uint32_t encoded_len,
                                                       noxtls_mldsa_param_t param,
                                                       uint8_t **secret_out,
                                                       uint32_t *secret_len_out)
{
    const uint8_t *p = encoded;
    const uint8_t *end = NULL;
    const uint8_t *value = NULL;
    const uint8_t *seed = NULL;
    const uint8_t *expanded = NULL;
    const uint8_t *sequence = NULL;
    uint32_t value_len = 0U;
    uint32_t sequence_len = 0U;
    uint32_t expanded_len = noxtls_mldsa_secret_key_len(param);
    uint32_t public_len = noxtls_mldsa_public_key_len(param);
    uint8_t *secret = NULL;
    uint8_t *public_key = NULL;
    uint8_t choice = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((encoded == NULL) || (encoded_len == 0U) || (secret_out == NULL) ||
       (secret_len_out == NULL) || (expanded_len == 0U) || (public_len == 0U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    *secret_out = NULL;
    *secret_len_out = 0U;
    end = &encoded[encoded_len];
    choice = encoded[0];

    if(choice == 0x80U) {
        /* RFC 9881 seed [0] OCTET STRING, IMPLICIT. */
        if((asn1_get_tlv_span(&p, end, 0x80U, &seed, &value_len) != NOXTLS_RETURN_SUCCESS) ||
           ((uintptr_t)p != (uintptr_t)end) || (value_len != 32U)) {
            return NOXTLS_RETURN_FAILED;
        }
    } else if(choice == 0x04U) {
        /* RFC 9881 expandedKey OCTET STRING. */
        if((asn1_get_tlv_span(&p, end, 0x04U, &value, &value_len) != NOXTLS_RETURN_SUCCESS) ||
           ((uintptr_t)p != (uintptr_t)end) || (value_len != expanded_len)) {
            return NOXTLS_RETURN_FAILED;
        }
        secret = (uint8_t *)NOXTLS_MALLOC(expanded_len);
        if(secret == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        noxtls_copy_u8(secret, (size_t)expanded_len, value, (size_t)expanded_len);
        *secret_out = secret;
        *secret_len_out = expanded_len;
        return NOXTLS_RETURN_SUCCESS;
    } else if(choice == 0x30U) {
        /* RFC 9881 both SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }. */
        const uint8_t *q = NULL;
        const uint8_t *q_end = NULL;
        uint32_t seed_len = 0U;
        if((asn1_get_tlv_span(&p, end, 0x30U, &sequence, &sequence_len) != NOXTLS_RETURN_SUCCESS) ||
           ((uintptr_t)p != (uintptr_t)end)) {
            return NOXTLS_RETURN_FAILED;
        }
        q = sequence;
        q_end = &sequence[sequence_len];
        if((asn1_get_tlv_span(&q, q_end, 0x04U, &seed, &seed_len) != NOXTLS_RETURN_SUCCESS) ||
           (seed_len != 32U)) {
            return NOXTLS_RETURN_FAILED;
        }
        if((asn1_get_tlv_span(&q, q_end, 0x04U, &expanded, &value_len) != NOXTLS_RETURN_SUCCESS) ||
           (value_len != expanded_len) || ((uintptr_t)q != (uintptr_t)q_end)) {
            return NOXTLS_RETURN_FAILED;
        }
    } else {
        /* MISRA 15.7: unsupported ML-DSA private key CHOICE */
        return NOXTLS_RETURN_FAILED;
    }

    /* Seed-only needs expansion. For the both form, regenerate and compare: accepting an
     * inconsistent seed/expanded pair would leave importers using different private keys. */
    secret = (uint8_t *)NOXTLS_MALLOC(expanded_len);
    public_key = (uint8_t *)NOXTLS_MALLOC(public_len);
    if((secret == NULL) || (public_key == NULL)) {
        rc = NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        goto cleanup;
    }
    rc = noxtls_mldsa_keygen_ex(param, seed, public_key, secret, NULL, 0U);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        goto cleanup;
    }
    if(choice == 0x30U) {
        if(noxtls_ct_memcmp(secret, expanded, (size_t)expanded_len) != 0) {
            rc = NOXTLS_RETURN_FAILED;
            goto cleanup;
        }
    }
    *secret_out = secret;
    *secret_len_out = expanded_len;
    secret = NULL;
    rc = NOXTLS_RETURN_SUCCESS;

cleanup:
    if(secret != NULL) {
        noxtls_secure_zero(secret, (size_t)expanded_len);
        (void)noxtls_free(secret);
    }
    if(public_key != NULL) {
        noxtls_secure_zero(public_key, (size_t)public_len);
        (void)noxtls_free(public_key);
    }
    return rc;
}

/**
 * @brief Check if an OID is ML-DSA
 * @internal
 *
 * This function checks if an OID is ML-DSA.
 *
 * @param[in] o The OID to check.
 * @param[in] l The length of the OID.
 * @return The return code of the function. Detect id-ml-dsa-* OIDs (NIST CSOR 2.16.840.1.101.3.4.3.{17,18,19}). Returns 0 on no match, else the noxtls_mldsa_param_t value (1, 2 or 3).
 */
static int x509_oid_is_mldsa(const uint8_t *o, uint32_t l)
{
    /* DER prefix for 2.16.840.1.101.3.4.3 (id-NIST-sigAlgs-experiments root for FIPS204). */
    static const uint8_t prefix[] = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x03U };
    if((size_t)(l) != (sizeof(prefix) + 1U)) {
        return 0;
    }
    if(noxtls_ct_memcmp(o, prefix, sizeof(prefix)) != 0) {
        return 0;
    }
    if(o[sizeof(prefix)] == 0x11U) {
        return (int)NOXTLS_MLDSA_44;
    }
    if(o[sizeof(prefix)] == 0x12U) {
        return (int)NOXTLS_MLDSA_65;
    }
    if(o[sizeof(prefix)] == 0x13U) {
        return (int)NOXTLS_MLDSA_87;
    }
    return 0;
}
#endif

#if NOXTLS_FEATURE_SLH_DSA
/**
 * @brief Detect id-slh-dsa-* OIDs (NIST CSOR 2.16.840.1.101.3.4.3.{20..31}). Returns 0 on no match, else the noxtls_slhdsa_param_t value (1..12).
 * @internal
 *
 * @param[in] o The OID to check.
 * @param[in] l The length of the OID.
 * @return The return code of the function.
 */
static int x509_oid_is_slhdsa(const uint8_t *o, uint32_t l)
{
    static const uint8_t prefix[] = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x03U };
    uint8_t arc = 0U;
    if((size_t)(l) != (sizeof(prefix) + 1U)) {
        return 0;
    }
    if(noxtls_ct_memcmp(o, prefix, sizeof(prefix)) != 0) {
        return 0;
    }
    arc = o[sizeof(prefix)];
    if((arc < 0x14U) || (arc > 0x1FU)) {
        return 0;
    }
    /* 0x14 → SHA2-128S (1), 0x15 → SHA2-128F (2), ... matches noxtls_slhdsa_param_t numbering. */
    return (int)arc - 0x13;
}
#endif

#if NOXTLS_FEATURE_FALCON
/*
 * Detect Falcon OIDs under 1.3.9999.3.{6,7}
 *  - 1.3.9999.3.6 -> Falcon-512
 *  - 1.3.9999.3.7 -> Falcon-1024
 * Returns 0 on no match, else noxtls_falcon_param_t value.
 */

/**
 * @brief Check if an OID is Falcon
 * @internal
 *
 * @param[in] o The OID to check.
 * @param[in] l The length of the OID.
 * @return The return code of the function.
 */
static int x509_oid_is_falcon(const uint8_t *o, uint32_t l)
{
    static const uint8_t oid_falcon512[] = { 0x2BU, 0xCEU, 0x0FU, 0x03U, 0x06U };
    static const uint8_t oid_falcon1024[] = { 0x2BU, 0xCEU, 0x0FU, 0x03U, 0x07U };
    if(o == NULL) {
        return 0;
    }
    if((size_t)(l) == sizeof(oid_falcon512)) {
        if(noxtls_ct_memcmp(o, oid_falcon512, sizeof(oid_falcon512)) == 0) {
            return (int)NOXTLS_FALCON_512;
        }
    }
    if((size_t)(l) == sizeof(oid_falcon1024)) {
        if(noxtls_ct_memcmp(o, oid_falcon1024, sizeof(oid_falcon1024)) == 0) {
            return (int)NOXTLS_FALCON_1024;
        }
    }
    return 0;
}
#endif

/**
 * @brief Parse PKCS#8 Private Key (DER format)
 * @internal
 *
 * This function parses a PKCS#8 Private Key (DER format).
 *
 * @param[in] key The X.509 private key structure to parse.
 * @param[in] data The DER data to parse.
 * @param[in] len The length of the DER data.
 * @return The return code of the function.
 */
static noxtls_return_t noxtls_x509_parse_pkcs8_private_key(x509_private_key_t *key, const uint8_t *data, uint32_t len)
{
    const uint8_t *ptr = data;
    const uint8_t *end = &data[len];
    const uint8_t *seq_data = NULL;
    uint32_t seq_len = 0U;
    uint8_t version_buf[1] = { 0U };
    uint32_t version_len = (uint32_t)sizeof(version_buf);
    uint8_t version = 0U;
    uint8_t pkcs8_algorithm_oid[32];
    uint32_t pkcs8_algorithm_oid_len = 0U;
#if NOXTLS_FEATURE_ML_DSA
    uint8_t pkcs8_algorithm_params_present = 0U;
#endif
    /* id-ecPublicKey namedCurve from the AlgorithmIdentifier (RFC 5915 Section 3 / RFC 5480). */
    uint8_t alg_curve_oid[32];
    uint32_t alg_curve_oid_len = 0U;

    /* Parse PrivateKeyInfo SEQUENCE */
    if(asn1_get_sequence(&ptr, end, &seq_data, &seq_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if((uintptr_t)ptr != (uintptr_t)end) {
        return NOXTLS_RETURN_FAILED;
    }

    const uint8_t *info_end = &seq_data[seq_len];
    const uint8_t *info_ptr = seq_data;

    /* Parse version: a one-byte INTEGER; capacity is the size of version_buf, never the input length. */
    if(asn1_get_integer(&info_ptr, info_end, version_buf, &version_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if(version_len != 1U) {
        return NOXTLS_RETURN_FAILED;
    }
    version = version_buf[0];

    /* RFC 5208: version 0. Some exporters use version 1 for OneAsymmetricKey. Accept both. */
    if((version != 0U) && (version != 1U)) {
        key->encrypted = 1;
        return NOXTLS_RETURN_FAILED;
    }

    /* version 1 followed directly by an OCTET STRING is an RFC 5915 ECPrivateKey (SEC1), not PKCS#8. */
    if((version == 1U) && ((uintptr_t)info_ptr < (uintptr_t)info_end) && (*info_ptr == 0x04U)) {
        return NOXTLS_RETURN_FAILED;
    }

    /* Standard PKCS#8 (RFC 5208 / RFC 5958): AlgorithmIdentifier SEQUENCE then PrivateKey OCTET STRING. */
    const uint8_t *alg_end = NULL;
    const uint8_t *alg_ptr = NULL;
    uint32_t private_key_len = 0U;
    static const uint8_t oid_rsa_encryption[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x01U };
    static const uint8_t oid_rsassa_pss[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x0AU };
    static const uint8_t oid_ec_public_key[] = { 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x02U, 0x01U };

    if((uintptr_t)info_ptr >= (uintptr_t)info_end) {
        return NOXTLS_RETURN_FAILED;
    }

    if(asn1_get_sequence(&info_ptr, info_end, &seq_data, &seq_len) != NOXTLS_RETURN_SUCCESS) {
        CERT_DEBUG_PRINT("x509_parse_pkcs8: no AlgorithmIdentifier SEQUENCE (first_byte=0x%02x)\n",
                         ((uintptr_t)info_ptr < (uintptr_t)info_end) ? *info_ptr : 0);
        return NOXTLS_RETURN_FAILED;
    }
    alg_end = &seq_data[seq_len];
    alg_ptr = seq_data;
    if(asn1_get_oid(&alg_ptr, alg_end, pkcs8_algorithm_oid, &pkcs8_algorithm_oid_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
#if NOXTLS_FEATURE_ML_DSA
    pkcs8_algorithm_params_present = ((uintptr_t)alg_ptr < (uintptr_t)alg_end) ? 1U : 0U;
#endif
    if(((uintptr_t)alg_ptr < (uintptr_t)alg_end) && (*alg_ptr == 0x06U)) {
        const uint8_t *curve_ptr = alg_ptr;
        if((asn1_get_oid(&curve_ptr, alg_end, alg_curve_oid, &alg_curve_oid_len) != NOXTLS_RETURN_SUCCESS) ||
           ((uintptr_t)curve_ptr != (uintptr_t)alg_end)) {
            return NOXTLS_RETURN_FAILED;
        }
    }
    if(asn1_get_tag(&info_ptr, info_end, 0x04U) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if((asn1_get_bounded_length(&info_ptr, info_end, &private_key_len) != NOXTLS_RETURN_SUCCESS) ||
       (private_key_len == 0U)) {
        CERT_DEBUG_PRINT("x509_parse_pkcs8: bad privateKey length or overflow\n");
        return NOXTLS_RETURN_FAILED;
    }

    /* Validate optional trailing attributes [0] and OneAsymmetricKey publicKey [1] (RFC 5958). */
    {
        const uint8_t *tail = &info_ptr[private_key_len];
        if(((uintptr_t)tail < (uintptr_t)info_end) && (*tail == 0xA0U)) {
            uint32_t attr_len = 0U;
            tail = &tail[1];
            if(asn1_get_bounded_length(&tail, info_end, &attr_len) != NOXTLS_RETURN_SUCCESS) {
                return NOXTLS_RETURN_FAILED;
            }
            tail = &tail[attr_len];
        }
        if((version == 1U) && ((uintptr_t)tail < (uintptr_t)info_end) && ((*tail == 0x81U) || (*tail == 0xA1U))) {
            uint32_t pub_len = 0U;
            tail = &tail[1];
            if(asn1_get_bounded_length(&tail, info_end, &pub_len) != NOXTLS_RETURN_SUCCESS) {
                return NOXTLS_RETURN_FAILED;
            }
            tail = &tail[pub_len];
        }
        if((uintptr_t)tail != (uintptr_t)info_end) {
            return NOXTLS_RETURN_FAILED;
        }
    }

    CERT_DEBUG_PRINT("x509_parse_pkcs8: privateKey len=%u first_byte=0x%02x\n", private_key_len, info_ptr[0]);

    /* Dispatch strictly by privateKeyAlgorithm OID (never guess by parsing inner bytes). */
    int is_rsa_alg = oid_equal(pkcs8_algorithm_oid, pkcs8_algorithm_oid_len, oid_rsa_encryption, (uint32_t)sizeof(oid_rsa_encryption));
    if(is_rsa_alg == 0) {
        is_rsa_alg = oid_equal(pkcs8_algorithm_oid, pkcs8_algorithm_oid_len, oid_rsassa_pss, (uint32_t)sizeof(oid_rsassa_pss));
    }
    if(is_rsa_alg != 0) {
        noxtls_return_t rc = noxtls_x509_parse_pkcs1_rsa_private_key(key, info_ptr, private_key_len);
        int matched = (rc == NOXTLS_RETURN_SUCCESS) ? 1 : 0;
        if(matched != 0) {
            matched = (oid_equal(pkcs8_algorithm_oid, pkcs8_algorithm_oid_len, oid_rsassa_pss,
                        (uint32_t)sizeof(oid_rsassa_pss)) != 0) ? 1 : 0;
        }
        if(matched != 0) {
            /* RFC 4055 section 1.2: the key is restricted to RSASSA-PSS. */
            key->rsa_pss_restricted = 1U;
#if NOXTLS_FEATURE_RSA && NOXTLS_FEATURE_X509_RSASSA_PSS
            if((uintptr_t)alg_ptr < (uintptr_t)alg_end) {
                x509_pss_params_t key_params;
                const uint8_t *params_end = NULL;
                if((x509_pss_params_parse(alg_ptr, alg_end, &key_params, &params_end) != NOXTLS_RETURN_SUCCESS) ||
                   ((uintptr_t)params_end != (uintptr_t)alg_end)) {
                    (void)noxtls_x509_private_key_free(key);
                    return NOXTLS_RETURN_FAILED;
                }
                key->rsa_pss_params_present = 1U;
                key->rsa_pss_hash = key_params.hash;
                key->rsa_pss_mgf_hash = key_params.mgf_hash;
                key->rsa_pss_salt_len = key_params.salt_len;
            }
#endif
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            key->format = X509_PRIVATE_KEY_FORMAT_PKCS8;
            CERT_DEBUG_PRINT("x509_parse_pkcs8: parsed as PKCS#1 RSA\n");
            return NOXTLS_RETURN_SUCCESS;
        }
        return rc;
    }

#if NOXTLS_FEATURE_ED25519
    if(x509_oid_is_ed25519(pkcs8_algorithm_oid, pkcs8_algorithm_oid_len) != 0) {
        const uint8_t *seed_ptr = NULL;
        uint32_t seed_len = 0U;
        if(x509_pkcs8_ed_seed_from_octet(info_ptr, private_key_len, 32U, &seed_ptr, &seed_len) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_FAILED;
        }
        (void)noxtls_x509_private_key_free(key);
        key->raw_data = (uint8_t*)NOXTLS_MALLOC(len);
        if(key->raw_data == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        noxtls_copy_u8((uint8_t *)(void *)(key->raw_data), (size_t)len, (const uint8_t *)(const void *)(data), (size_t)len);
        key->raw_data_len = len;
        key->key_type = X509_PRIVATE_KEY_ED25519;
        key->format = X509_PRIVATE_KEY_FORMAT_PKCS8;
        key->eddsa_seed = (uint8_t*)NOXTLS_MALLOC(32);
        if(key->eddsa_seed == NULL) {
            (void)noxtls_x509_private_key_free(key);
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        noxtls_copy_u8((uint8_t *)(void *)(key->eddsa_seed), (size_t)32, (const uint8_t *)(const void *)(seed_ptr), (size_t)32);
        key->eddsa_seed_len = 32U;
        CERT_DEBUG_PRINT("x509_parse_pkcs8: parsed as Ed25519 PKCS#8\n");
        return NOXTLS_RETURN_SUCCESS;
    }
#endif
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
    if(x509_oid_is_ed448(pkcs8_algorithm_oid, pkcs8_algorithm_oid_len) != 0) {
        const uint8_t *seed_ptr = NULL;
        uint32_t seed_len = 0U;
        if(x509_pkcs8_ed_seed_from_octet(info_ptr, private_key_len, 57U, &seed_ptr, &seed_len) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_FAILED;
        }
        (void)noxtls_x509_private_key_free(key);
        key->raw_data = (uint8_t*)NOXTLS_MALLOC(len);
        if(key->raw_data == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        noxtls_copy_u8((uint8_t *)(void *)(key->raw_data), (size_t)len, (const uint8_t *)(const void *)(data), (size_t)len);
        key->raw_data_len = len;
        key->key_type = X509_PRIVATE_KEY_ED448;
        key->format = X509_PRIVATE_KEY_FORMAT_PKCS8;
        key->eddsa_seed = (uint8_t*)NOXTLS_MALLOC(57);
        if(key->eddsa_seed == NULL) {
            (void)noxtls_x509_private_key_free(key);
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        noxtls_copy_u8((uint8_t *)(void *)(key->eddsa_seed), (size_t)57, (const uint8_t *)(const void *)(seed_ptr), (size_t)57);
        key->eddsa_seed_len = 57U;
        CERT_DEBUG_PRINT("x509_parse_pkcs8: parsed as Ed448 PKCS#8\n");
        return NOXTLS_RETURN_SUCCESS;
    }
#endif
    /* X25519 (1.3.101.110) and X448 (1.3.101.111): CurvePrivateKey ::= OCTET STRING (RFC 8410). */
    if((pkcs8_algorithm_oid_len == 3U) && (pkcs8_algorithm_oid[0] == 0x2BU) && (pkcs8_algorithm_oid[1] == 0x65U) &&
       ((pkcs8_algorithm_oid[2] == 0x6EU) || (pkcs8_algorithm_oid[2] == 0x6FU))) {
        const uint32_t want = (pkcs8_algorithm_oid[2] == 0x6EU) ? 32U : 56U;
        const uint8_t *p = info_ptr;
        const uint8_t *raw = NULL;
        uint32_t raw_len = 0U;
        if((asn1_get_tlv_span(&p, &info_ptr[private_key_len], 0x04U, &raw, &raw_len) != NOXTLS_RETURN_SUCCESS) ||
           (raw_len != want) || ((uintptr_t)p != (uintptr_t)(&info_ptr[private_key_len]))) {
            return NOXTLS_RETURN_FAILED;
        }
        (void)noxtls_x509_private_key_free(key);
        key->raw_data = (uint8_t*)NOXTLS_MALLOC(len);
        key->eddsa_seed = (uint8_t*)NOXTLS_MALLOC(want);
        if((key->raw_data == NULL) || (key->eddsa_seed == NULL)) {
            (void)noxtls_free(key->raw_data);
            (void)noxtls_free(key->eddsa_seed);
            key->raw_data = NULL;
            key->eddsa_seed = NULL;
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        noxtls_copy_u8(key->raw_data, (size_t)len, data, (size_t)len);
        key->raw_data_len = len;
        noxtls_copy_u8(key->eddsa_seed, (size_t)want, raw, (size_t)want);
        key->eddsa_seed_len = want;
        key->key_type = (want == 32U) ? X509_PRIVATE_KEY_X25519 : X509_PRIVATE_KEY_X448;
        key->format = X509_PRIVATE_KEY_FORMAT_PKCS8;
        return NOXTLS_RETURN_SUCCESS;
    }

#if NOXTLS_FEATURE_ML_DSA
    {
        int mldsa_param = x509_oid_is_mldsa(pkcs8_algorithm_oid, pkcs8_algorithm_oid_len);
        if(mldsa_param != 0) {
            /* RFC 9881 requires absent parameters in the ML-DSA AlgorithmIdentifier. */
            if(pkcs8_algorithm_params_present != 0U) {
                return NOXTLS_RETURN_FAILED;
            }
            uint32_t sk_len = private_key_len;
            uint32_t expected_sk = noxtls_mldsa_secret_key_len((noxtls_mldsa_param_t)mldsa_param);
            uint8_t *expanded_secret = NULL;
            noxtls_return_t rc = NOXTLS_RETURN_FAILED;
            if(expected_sk == 0U) {
                return NOXTLS_RETURN_FAILED;
            }
            rc = x509_mldsa_pkcs8_expanded_secret(info_ptr, private_key_len,
                                                   (noxtls_mldsa_param_t)mldsa_param,
                                                   &expanded_secret, &sk_len);
            if((rc != NOXTLS_RETURN_SUCCESS) || (sk_len != expected_sk) || (expanded_secret == NULL)) {
                CERT_DEBUG_PRINT("x509_parse_pkcs8: invalid ML-DSA PKCS#8 privateKey choice\n");
                return rc;
            }
            (void)noxtls_x509_private_key_free(key);
            key->raw_data = (uint8_t*)NOXTLS_MALLOC(len);
            if(key->raw_data == NULL) {
                noxtls_secure_zero(expanded_secret, (size_t)sk_len);
                (void)noxtls_free(expanded_secret);
                return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            }
            noxtls_copy_u8((uint8_t *)(void *)(key->raw_data), (size_t)len, (const uint8_t *)(const void *)(data), (size_t)len);
            key->raw_data_len = len;
            key->key_type = X509_PRIVATE_KEY_ML_DSA;
            key->format = X509_PRIVATE_KEY_FORMAT_PKCS8;
            key->pqc_param = (uint32_t)mldsa_param;
            key->pqc_secret_key = expanded_secret;
            key->pqc_secret_key_len = sk_len;
            CERT_DEBUG_PRINT("x509_parse_pkcs8: parsed as ML-DSA PKCS#8 param=%d sk_len=%u\n", mldsa_param, sk_len);
            return NOXTLS_RETURN_SUCCESS;
        }
    }
#endif
#if NOXTLS_FEATURE_SLH_DSA
    {
        int slhdsa_param = x509_oid_is_slhdsa(pkcs8_algorithm_oid, pkcs8_algorithm_oid_len);
        if(slhdsa_param != 0) {
            const uint8_t *sk_ptr = info_ptr;
            uint32_t sk_len = private_key_len;
            uint32_t expected_sk = noxtls_slhdsa_secret_key_len((noxtls_slhdsa_param_t)slhdsa_param);
            if(expected_sk == 0U) {
                return NOXTLS_RETURN_FAILED;
            }
            if(sk_len != expected_sk) {
                const uint8_t *p = info_ptr;
                const uint8_t *pend = &info_ptr[private_key_len];
                uint32_t inner = 0U;
                noxtls_return_t inner_rc = asn1_get_tag(&p, pend, 0x04U);
                if(inner_rc == NOXTLS_RETURN_SUCCESS) {
                    inner_rc = asn1_get_bounded_length(&p, pend, &inner);
                }
                if((inner_rc == NOXTLS_RETURN_SUCCESS) &&
                   (inner == expected_sk) && ((uintptr_t)(&p[inner]) == (uintptr_t)pend)) {
                    sk_ptr = p;
                    sk_len = inner;
                }
            }
            if(sk_len != expected_sk) {
                CERT_DEBUG_PRINT("x509_parse_pkcs8: SLH-DSA secret length mismatch (%u vs %u)\n", sk_len, expected_sk);
                return NOXTLS_RETURN_FAILED;
            }
            (void)noxtls_x509_private_key_free(key);
            key->raw_data = (uint8_t*)NOXTLS_MALLOC(len);
            if(key->raw_data == NULL) {
                return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            }
            noxtls_copy_u8((uint8_t *)(void *)(key->raw_data), (size_t)len, (const uint8_t *)(const void *)(data), (size_t)len);
            key->raw_data_len = len;
            key->key_type = X509_PRIVATE_KEY_SLH_DSA;
            key->format = X509_PRIVATE_KEY_FORMAT_PKCS8;
            key->pqc_param = (uint32_t)slhdsa_param;
            key->pqc_secret_key = (uint8_t*)NOXTLS_MALLOC(sk_len);
            if(key->pqc_secret_key == NULL) {
                (void)noxtls_x509_private_key_free(key);
                return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            }
            noxtls_copy_u8((uint8_t *)(void *)(key->pqc_secret_key), (size_t)sk_len, (const uint8_t *)(const void *)(sk_ptr), (size_t)sk_len);
            key->pqc_secret_key_len = sk_len;
            CERT_DEBUG_PRINT("x509_parse_pkcs8: parsed as SLH-DSA PKCS#8 param=%d sk_len=%u\n", slhdsa_param, sk_len);
            return NOXTLS_RETURN_SUCCESS;
        }
    }
#endif
#if NOXTLS_FEATURE_FALCON
    {
        int falcon_param = x509_oid_is_falcon(pkcs8_algorithm_oid, pkcs8_algorithm_oid_len);
        if(falcon_param != 0) {
            const uint8_t *sk_ptr = info_ptr;
            uint32_t sk_len = private_key_len;
            uint32_t expected_sk = noxtls_falcon_secret_key_len((noxtls_falcon_param_t)falcon_param);
            if(expected_sk == 0U) {
                return NOXTLS_RETURN_FAILED;
            }
            if(sk_len != expected_sk) {
                const uint8_t *p = info_ptr;
                const uint8_t *pend = &info_ptr[private_key_len];
                uint32_t inner = 0U;
                noxtls_return_t inner_rc = asn1_get_tag(&p, pend, 0x04U);
                if(inner_rc == NOXTLS_RETURN_SUCCESS) {
                    inner_rc = asn1_get_bounded_length(&p, pend, &inner);
                }
                if((inner_rc == NOXTLS_RETURN_SUCCESS) &&
                   (inner == expected_sk) && ((uintptr_t)(&p[inner]) == (uintptr_t)pend)) {
                    sk_ptr = p;
                    sk_len = inner;
                }
            }
            if(sk_len != expected_sk) {
                CERT_DEBUG_PRINT("x509_parse_pkcs8: FALCON secret length mismatch (%u vs %u)\n", sk_len, expected_sk);
                return NOXTLS_RETURN_FAILED;
            }
            (void)noxtls_x509_private_key_free(key);
            key->raw_data = (uint8_t*)NOXTLS_MALLOC(len);
            if(key->raw_data == NULL) {
                return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            }
            noxtls_copy_u8((uint8_t *)(void *)(key->raw_data), (size_t)len, (const uint8_t *)(const void *)(data), (size_t)len);
            key->raw_data_len = len;
            key->key_type = X509_PRIVATE_KEY_FALCON;
            key->format = X509_PRIVATE_KEY_FORMAT_PKCS8;
            key->pqc_param = (uint32_t)falcon_param;
            key->pqc_secret_key = (uint8_t*)NOXTLS_MALLOC(sk_len);
            if(key->pqc_secret_key == NULL) {
                (void)noxtls_x509_private_key_free(key);
                return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            }
            noxtls_copy_u8((uint8_t *)(void *)(key->pqc_secret_key), (size_t)sk_len, (const uint8_t *)(const void *)(sk_ptr), (size_t)sk_len);
            key->pqc_secret_key_len = sk_len;
            CERT_DEBUG_PRINT("x509_parse_pkcs8: parsed as FALCON PKCS#8 param=%d sk_len=%u\n", falcon_param, sk_len);
            return NOXTLS_RETURN_SUCCESS;
        }
    }
#endif

    if(oid_equal(pkcs8_algorithm_oid, pkcs8_algorithm_oid_len, oid_ec_public_key, (uint32_t)sizeof(oid_ec_public_key)) != 0) {
        /* SEC1 ECC inside PKCS#8 (RFC 5915 Section 3) */
        if(info_ptr[0] == 0x30U) {
            noxtls_return_t rc = NOXTLS_RETURN_FAILED;
            (void)noxtls_x509_private_key_free(key);
            key->raw_data = (uint8_t*)NOXTLS_MALLOC(len);
            if(key->raw_data == NULL) {
                return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            }
            noxtls_copy_u8((uint8_t *)(void *)(key->raw_data), (size_t)len, (const uint8_t *)(const void *)(data), (size_t)len);
            key->raw_data_len = len;
            rc = noxtls_x509_parse_sec1_ecc_private_key(key, info_ptr, private_key_len);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                key->format = X509_PRIVATE_KEY_FORMAT_PKCS8;
                if(alg_curve_oid_len > 0U) {
                    if(key->ecc_curve_oid_len == 0U) {
                        noxtls_copy_u8(key->ecc_curve_oid, sizeof(key->ecc_curve_oid), alg_curve_oid, (size_t)alg_curve_oid_len);
                        key->ecc_curve_oid_len = alg_curve_oid_len;
                    } else {
                        int curve_differs = (key->ecc_curve_oid_len != alg_curve_oid_len) ? 1 : 0;
                        if(curve_differs == 0) {
                            curve_differs = (noxtls_ct_memcmp(key->ecc_curve_oid, alg_curve_oid, (size_t)alg_curve_oid_len) != 0) ? 1 : 0;
                        }
                        if(curve_differs != 0) {
                            (void)noxtls_x509_private_key_free(key);
                            return NOXTLS_RETURN_FAILED;
                        }
                    }
                }
                if(key->ecc_curve_oid_len == 0U) {
                    (void)noxtls_x509_private_key_free(key);
                    return NOXTLS_RETURN_FAILED;
                }
                CERT_DEBUG_PRINT("x509_parse_pkcs8: parsed as SEC1 ECC\n");
                return NOXTLS_RETURN_SUCCESS;
            }
            (void)noxtls_x509_private_key_free(key);
            return rc;
        }
        return NOXTLS_RETURN_FAILED;
    }

    return NOXTLS_RETURN_FAILED;
}

/**
 * @brief Parse SEC1 ECC Private Key (DER format)
 * @internal
 *
 * This function parses a SEC1 ECC Private Key (DER format).
 *
 * @param[in] key The X.509 private key structure to parse.
 * @param[in] data The DER data to parse.
 * @param[in] len The length of the DER data.
 * @return The return code of the function.
 */
static noxtls_return_t noxtls_x509_parse_sec1_ecc_private_key(x509_private_key_t *key, const uint8_t *data, uint32_t len)
{
    /*
     * RFC 5915 Section 3:
     * ECPrivateKey ::= SEQUENCE { version INTEGER { ecPrivkeyVer1(1) }, privateKey OCTET STRING,
     *                             parameters [0] ECParameters OPTIONAL, publicKey [1] BIT STRING OPTIONAL }
     * All fields are parsed strictly; malformed optional fields or trailing bytes fail closed.
     */
    const uint8_t *ptr = data;
    const uint8_t *end = &data[len];
    const uint8_t *seq_data = NULL;
    uint32_t seq_len = 0U;
    uint8_t version_buf[1] = { 0U };
    uint32_t version_len = (uint32_t)sizeof(version_buf);
    uint32_t private_key_len = 0U;

    /* Parse ECPrivateKey SEQUENCE spanning the entire input. */
    if((asn1_get_sequence(&ptr, end, &seq_data, &seq_len) != NOXTLS_RETURN_SUCCESS) ||
       ((uintptr_t)ptr != (uintptr_t)end)) {
        return NOXTLS_RETURN_FAILED;
    }

    const uint8_t *seq_end = &seq_data[seq_len];
    const uint8_t *seq_ptr = seq_data;

    key->key_type = X509_PRIVATE_KEY_ECC;
    key->format = X509_PRIVATE_KEY_FORMAT_SEC1;

    /* Parse version (must be ecPrivkeyVer1) */
    if(asn1_get_integer(&seq_ptr, seq_end, version_buf, &version_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if((version_len != 1U) || (version_buf[0] != 1U)) {
        return NOXTLS_RETURN_FAILED;
    }

    /* Parse private key (OCTET STRING) */
    if(asn1_get_tag(&seq_ptr, seq_end, 0x04U) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if((asn1_get_bounded_length(&seq_ptr, seq_end, &private_key_len) != NOXTLS_RETURN_SUCCESS) ||
       (private_key_len == 0U)) {
        return NOXTLS_RETURN_FAILED;
    }

    key->ecc_private_key = (uint8_t*)NOXTLS_MALLOC(private_key_len);
    if(key->ecc_private_key == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    key->ecc_private_key_len = private_key_len;
    noxtls_copy_u8((uint8_t *)(void *)(key->ecc_private_key), (size_t)private_key_len, (const uint8_t *)(const void *)(seq_ptr), (size_t)private_key_len);
    seq_ptr = &seq_ptr[private_key_len];

    /* parameters [0] EXPLICIT ECParameters (namedCurve OID). */
    if(((uintptr_t)seq_ptr < (uintptr_t)seq_end) && (*seq_ptr == 0xA0U)) {
        uint32_t params_len = 0U;
        const uint8_t *params_ptr = NULL;
        const uint8_t *params_end = NULL;
        seq_ptr = &seq_ptr[1];
        if((asn1_get_bounded_length(&seq_ptr, seq_end, &params_len) != NOXTLS_RETURN_SUCCESS) ||
           (params_len == 0U)) {
            x509_key_release_component(key, &key->ecc_private_key, &key->ecc_private_key_len);
            return NOXTLS_RETURN_FAILED;
        }
        params_ptr = seq_ptr;
        params_end = &seq_ptr[params_len];
        if((asn1_get_oid(&params_ptr, params_end, key->ecc_curve_oid, &key->ecc_curve_oid_len) != NOXTLS_RETURN_SUCCESS) ||
           ((uintptr_t)params_ptr != (uintptr_t)params_end)) {
            key->ecc_curve_oid_len = 0U;
            x509_key_release_component(key, &key->ecc_private_key, &key->ecc_private_key_len);
            return NOXTLS_RETURN_FAILED;
        }
        seq_ptr = params_end;
    }

    /* publicKey [1] EXPLICIT BIT STRING: 0x00 unused-bits octet followed by the encoded point. */
    if(((uintptr_t)seq_ptr < (uintptr_t)seq_end) && (*seq_ptr == 0xA1U)) {
        uint32_t wrap_len = 0U;
        const uint8_t *bs_ptr = NULL;
        const uint8_t *bs_end = NULL;
        uint32_t bs_len = 0U;
        uint32_t public_key_len = 0U;
        seq_ptr = &seq_ptr[1];
        if((asn1_get_bounded_length(&seq_ptr, seq_end, &wrap_len) != NOXTLS_RETURN_SUCCESS) ||
           (wrap_len == 0U)) {
            x509_key_release_component(key, &key->ecc_private_key, &key->ecc_private_key_len);
            return NOXTLS_RETURN_FAILED;
        }
        bs_ptr = seq_ptr;
        bs_end = &seq_ptr[wrap_len];
        noxtls_return_t bs_rc = asn1_get_tag(&bs_ptr, bs_end, 0x03U);
        if(bs_rc == NOXTLS_RETURN_SUCCESS) {
            bs_rc = asn1_get_bounded_length(&bs_ptr, bs_end, &bs_len);
        }
        if((bs_rc != NOXTLS_RETURN_SUCCESS) ||
           (bs_len < 2U) || (bs_ptr[0] != 0x00U) ||
           ((uintptr_t)(&bs_ptr[bs_len]) != (uintptr_t)bs_end)) {
            x509_key_release_component(key, &key->ecc_private_key, &key->ecc_private_key_len);
            return NOXTLS_RETURN_FAILED;
        }
        public_key_len = bs_len - 1U;
        key->ecc_public_key = (uint8_t*)NOXTLS_MALLOC(public_key_len);
        if(key->ecc_public_key == NULL) {
            x509_key_release_component(key, &key->ecc_private_key, &key->ecc_private_key_len);
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        key->ecc_public_key_len = public_key_len;
        noxtls_copy_u8((uint8_t *)(void *)(key->ecc_public_key), (size_t)public_key_len, (const uint8_t *)(const void *)(&bs_ptr[1]), (size_t)public_key_len);
        seq_ptr = bs_end;
    }

    if((uintptr_t)seq_ptr != (uintptr_t)seq_end) {
        x509_key_release_component(key, &key->ecc_public_key, &key->ecc_public_key_len);
        x509_key_release_component(key, &key->ecc_private_key, &key->ecc_private_key_len);
        return NOXTLS_RETURN_FAILED;
    }

    return NOXTLS_RETURN_SUCCESS;
}

#if NOXTLS_FEATURE_AES_CBC
/** AES-CBC IV length (RFC 3565 Section 4.1 AES-IV). */
#define X509_PBES2_AES_IV_LEN 16U

/**
 * @brief Map a PBKDF2 prf AlgorithmIdentifier OID to an HMAC hash (RFC 8018 Appendix B.1).
 * @internal
 *
 * @param[in] oid DER OID body.
 * @param[in] oid_len OID length.
 * @param[out] hash_algo Hash for HMAC.
 * @return NOXTLS_RETURN_SUCCESS or NOXTLS_RETURN_INVALID_ALGORITHM.
 */
static noxtls_return_t x509_pbkdf2_prf_from_oid(const uint8_t *oid, uint32_t oid_len, noxtls_hash_algos_t *hash_algo)
{
    /* 1.2.840.113549.2.{7,8,9,10,11}: hmacWithSHA1/SHA224/SHA256/SHA384/SHA512 */
    static const uint8_t prf_prefix[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x02U };
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if((size_t)oid_len != (sizeof(prf_prefix) + 1U)) {
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    if(noxtls_ct_memcmp(oid, prf_prefix, sizeof(prf_prefix)) != 0) {
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    switch(oid[sizeof(prf_prefix)]) {
        case 0x07U:
            *hash_algo = NOXTLS_HASH_SHA1;
            break;
        case 0x08U:
            *hash_algo = NOXTLS_HASH_SHA_224;
            break;
        case 0x09U:
            *hash_algo = NOXTLS_HASH_SHA_256;
            break;
        case 0x0AU:
            *hash_algo = NOXTLS_HASH_SHA_384;
            break;
        case 0x0BU:
            *hash_algo = NOXTLS_HASH_SHA_512;
            break;
        default:
            rc = NOXTLS_RETURN_INVALID_ALGORITHM;
            break;
    }
    return rc;
}

/**
 * @brief Read a small non-negative DER INTEGER (at most 4 content octets).
 * @internal
 *
 * @param[in,out] ptr Cursor, advanced past the INTEGER on success.
 * @param[in] end One past the end of the enclosing element.
 * @param[out] value Decoded value.
 * @return NOXTLS_RETURN_SUCCESS or NOXTLS_RETURN_FAILED.
 */
static noxtls_return_t x509_asn1_get_small_uint(const uint8_t **ptr, const uint8_t *end, uint32_t *value)
{
    uint8_t int_buf[4];
    uint32_t int_len = (uint32_t)sizeof(int_buf);
    uint32_t v = 0U;
    uint32_t i = 0U;

    if(asn1_get_integer(ptr, end, int_buf, &int_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if((int_buf[0] & 0x80U) != 0U) {
        return NOXTLS_RETURN_FAILED;  /* negative */
    }
    for(i = 0U; i < int_len; i += 1U) {
        v = (v << 8U) | (uint32_t)int_buf[i];
    }
    *value = v;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Parse EncryptedPrivateKeyInfo (RFC 5958 Section 3), decrypt it with PBES2 and parse the inner key.
 * @internal
 *
 * Supported: PBES2 (RFC 8018 Section 6.2) with PBKDF2 (prf hmacWithSHA1 (default), SHA224,
 * SHA256, SHA384 or SHA512, subject to the PBKDF2 module) and encryptionScheme aes128-CBC,
 * aes192-CBC or aes256-CBC with the IV taken from the scheme parameters (RFC 3565). A file whose
 * derivation costs more than NOXTLS_CERT_KDF_MAX_WORK is refused with NOXTLS_RETURN_NOT_SUPPORTED.
 *
 * @param[in] key The X.509 private key structure to parse.
 * @param[in] data The DER data to parse.
 * @param[in] len The length of the DER data.
 * @param[in] password The password to decrypt the key.
 * @param[in] password_len The length of the password.
 * @return NOXTLS_RETURN_SUCCESS and fills key on success; an error code otherwise (including a wrong password, detected by the padding or inner key parse).
 */
static noxtls_return_t noxtls_x509_parse_encrypted_pkcs8(x509_private_key_t *key, const uint8_t *data, uint32_t len,
                                                         const uint8_t *password, uint32_t password_len)
{
    /* PKCS#8 encryption OIDs local to this function (Rule 8.9). */
    /* id-PBES2  1.2.840.113549.1.5.13 */
    static const uint8_t oid_pbes2[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x05U, 0x0DU };
    /* id-PBKDF2 1.2.840.113549.1.5.12 */
    static const uint8_t oid_pbkdf2[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x05U, 0x0CU };
    /* aes 2.16.840.1.101.3.4.1: .2 aes128-CBC, .22 aes192-CBC, .42 aes256-CBC */
    static const uint8_t oid_aes_prefix[] = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x01U };

    const uint8_t *ptr = data;
    const uint8_t *end = &data[len];
    const uint8_t *epki = NULL;
    uint32_t epki_len = 0U;
    const uint8_t *alg = NULL;
    uint32_t alg_len = 0U;
    const uint8_t *pbes2 = NULL;
    uint32_t pbes2_len = 0U;
    const uint8_t *kdf = NULL;
    uint32_t kdf_len = 0U;
    const uint8_t *kdf_params = NULL;
    uint32_t kdf_params_len = 0U;
    const uint8_t *enc_scheme = NULL;
    uint32_t enc_scheme_len = 0U;
    const uint8_t *salt = NULL;
    uint32_t salt_len = 0U;
    const uint8_t *iv = NULL;
    uint32_t iv_len = 0U;
    const uint8_t *enc_data = NULL;
    uint32_t enc_data_len = 0U;
    uint8_t oid_buf[32];
    uint32_t oid_len = 0U;
    uint32_t iterations = 0U;
    uint32_t key_len_param = 0U;
    uint32_t key_bytes = 0U;
    uint32_t budget = NOXTLS_CERT_KDF_MAX_WORK;
    uint32_t i = 0U;
    noxtls_hash_algos_t prf_hash = NOXTLS_HASH_SHA1;
    noxtls_aes_type_t aes_type = NOXTLS_AES_128_BIT;
    uint8_t derived_key[32];
    uint8_t *decrypted = NULL;
    uint32_t plain_len = 0U;
    uint32_t pad_bad = 0U;
    uint8_t pad = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((key == NULL) || (data == NULL) || (password == NULL) || (password_len == 0U)) {
        return NOXTLS_RETURN_NULL;
    }

    /* EncryptedPrivateKeyInfo ::= SEQUENCE { encryptionAlgorithm AlgorithmIdentifier, encryptedData OCTET STRING } */
    if((asn1_get_sequence(&ptr, end, &epki, &epki_len) != NOXTLS_RETURN_SUCCESS) ||
       ((uintptr_t)ptr != (uintptr_t)end)) {
        return NOXTLS_RETURN_FAILED;
    }
    ptr = epki;
    end = &epki[epki_len];
    if(asn1_get_sequence(&ptr, end, &alg, &alg_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if((asn1_get_octet_string(&ptr, end, &enc_data, &enc_data_len) != NOXTLS_RETURN_SUCCESS) ||
       ((uintptr_t)ptr != (uintptr_t)end)) {
        return NOXTLS_RETURN_FAILED;
    }

    /* encryptionAlgorithm ::= { id-PBES2, PBES2-params } */
    ptr = alg;
    end = &alg[alg_len];
    if(asn1_get_oid(&ptr, end, oid_buf, &oid_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if(oid_equal(oid_buf, oid_len, oid_pbes2, (uint32_t)sizeof(oid_pbes2)) == 0) {
        return NOXTLS_RETURN_INVALID_ALGORITHM;  /* only PBES2 is supported */
    }
    if((asn1_get_sequence(&ptr, end, &pbes2, &pbes2_len) != NOXTLS_RETURN_SUCCESS) ||
       ((uintptr_t)ptr != (uintptr_t)end)) {
        return NOXTLS_RETURN_FAILED;
    }

    /* PBES2-params ::= SEQUENCE { keyDerivationFunc AlgorithmIdentifier, encryptionScheme AlgorithmIdentifier } */
    ptr = pbes2;
    end = &pbes2[pbes2_len];
    if(asn1_get_sequence(&ptr, end, &kdf, &kdf_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if((asn1_get_sequence(&ptr, end, &enc_scheme, &enc_scheme_len) != NOXTLS_RETURN_SUCCESS) ||
       ((uintptr_t)ptr != (uintptr_t)end)) {
        return NOXTLS_RETURN_FAILED;
    }

    /* keyDerivationFunc ::= { id-PBKDF2, PBKDF2-params } */
    ptr = kdf;
    end = &kdf[kdf_len];
    if(asn1_get_oid(&ptr, end, oid_buf, &oid_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if(oid_equal(oid_buf, oid_len, oid_pbkdf2, (uint32_t)sizeof(oid_pbkdf2)) == 0) {
        return NOXTLS_RETURN_INVALID_ALGORITHM;  /* only PBKDF2 is supported */
    }
    if((asn1_get_sequence(&ptr, end, &kdf_params, &kdf_params_len) != NOXTLS_RETURN_SUCCESS) ||
       ((uintptr_t)ptr != (uintptr_t)end)) {
        return NOXTLS_RETURN_FAILED;
    }

    /* PBKDF2-params ::= SEQUENCE { salt OCTET STRING, iterationCount INTEGER,
     *                              keyLength INTEGER OPTIONAL, prf AlgorithmIdentifier DEFAULT hmacWithSHA1 } */
    ptr = kdf_params;
    end = &kdf_params[kdf_params_len];
    if((asn1_get_octet_string(&ptr, end, &salt, &salt_len) != NOXTLS_RETURN_SUCCESS) || (salt_len == 0U)) {
        return NOXTLS_RETURN_FAILED;
    }
    if(x509_asn1_get_small_uint(&ptr, end, &iterations) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if(iterations == 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    if(((uintptr_t)ptr < (uintptr_t)end) && (*ptr == 0x02U)) {
        if(x509_asn1_get_small_uint(&ptr, end, &key_len_param) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_FAILED;
        }
    }
    if(((uintptr_t)ptr < (uintptr_t)end) && (*ptr == 0x30U)) {
        const uint8_t *prf_alg = NULL;
        uint32_t prf_alg_len = 0U;
        const uint8_t *prf_ptr = NULL;
        if(asn1_get_sequence(&ptr, end, &prf_alg, &prf_alg_len) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_FAILED;
        }
        prf_ptr = prf_alg;
        if(asn1_get_oid(&prf_ptr, &prf_alg[prf_alg_len], oid_buf, &oid_len) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_FAILED;
        }
        rc = x509_pbkdf2_prf_from_oid(oid_buf, oid_len, &prf_hash);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        /* The PRF parameters are NULL or absent (RFC 8018 B.1). */
        if((uintptr_t)prf_ptr != (uintptr_t)(&prf_alg[prf_alg_len])) {
            if((((uintptr_t)(&prf_alg[prf_alg_len]) - (uintptr_t)prf_ptr) != (uintptr_t)2U) ||
               (prf_ptr[0] != 0x05U) || (prf_ptr[1] != 0U)) {
                return NOXTLS_RETURN_FAILED;
            }
        }
    }
    if((uintptr_t)ptr != (uintptr_t)end) {
        return NOXTLS_RETURN_FAILED;  /* trailing or misordered PBKDF2 parameters */
    }

    /* encryptionScheme ::= { aesNNN-CBC, AES-IV OCTET STRING (SIZE(16)) } */
    ptr = enc_scheme;
    end = &enc_scheme[enc_scheme_len];
    if(asn1_get_oid(&ptr, end, oid_buf, &oid_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if((size_t)oid_len != (sizeof(oid_aes_prefix) + 1U)) {
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    if(noxtls_ct_memcmp(oid_buf, oid_aes_prefix, sizeof(oid_aes_prefix)) != 0) {
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    if(oid_buf[sizeof(oid_aes_prefix)] == 0x02U) {
        key_bytes = 16U;
        aes_type = NOXTLS_AES_128_BIT;
    } else if(oid_buf[sizeof(oid_aes_prefix)] == 0x16U) {
        key_bytes = 24U;
        aes_type = NOXTLS_AES_192_BIT;
    } else if(oid_buf[sizeof(oid_aes_prefix)] == 0x2AU) {
        key_bytes = 32U;
        aes_type = NOXTLS_AES_256_BIT;
    } else {
        return NOXTLS_RETURN_INVALID_ALGORITHM;  /* only AES-CBC schemes are supported */
    }
    if((asn1_get_octet_string(&ptr, end, &iv, &iv_len) != NOXTLS_RETURN_SUCCESS) ||
       (iv_len != X509_PBES2_AES_IV_LEN) || ((uintptr_t)ptr != (uintptr_t)end)) {
        return NOXTLS_RETURN_FAILED;
    }
    if((key_len_param != 0U) && (key_len_param != key_bytes)) {
        return NOXTLS_RETURN_FAILED;
    }
    if((enc_data_len == 0U) || ((enc_data_len % (uint32_t)NOXTLS_AES_BLOCK_LEN) != 0U)) {
        return NOXTLS_RETURN_FAILED;
    }
    /* The iteration count is not authenticated: bound the work before doing any of it. */
    if(noxtls_cert_kdf_charge(&budget, iterations, key_bytes, noxtls_cert_kdf_hash_len(prf_hash)) == 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    rc = x509_pbes2_kdf(prf_hash, password, password_len, salt, salt_len, iterations, derived_key, key_bytes);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(derived_key, sizeof(derived_key));
        return rc;
    }

    decrypted = (uint8_t*)NOXTLS_MALLOC((size_t)enc_data_len);
    if(decrypted == NULL) {
        noxtls_secure_zero(derived_key, sizeof(derived_key));
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    rc = noxtls_aes_decrypt_cbc(derived_key, enc_data, enc_data_len, iv, decrypted, aes_type);
    noxtls_secure_zero(derived_key, sizeof(derived_key));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(decrypted, (size_t)enc_data_len);
        (void)noxtls_free(decrypted);
        return NOXTLS_RETURN_FAILED;
    }

    /* RFC 8018 Section 6.1.1 step 4 padding: 1..16 octets, each equal to the padding length. */
    pad = decrypted[enc_data_len - 1U];
    if((pad == 0U) || (pad > (uint8_t)NOXTLS_AES_BLOCK_LEN)) {
        pad_bad = 1U;
    } else {
        for(i = 0U; i < (uint32_t)pad; i += 1U) {
            pad_bad |= (decrypted[(enc_data_len - 1U) - i] != pad) ? 1U : 0U;
        }
    }
    if(pad_bad != 0U) {
        noxtls_secure_zero(decrypted, (size_t)enc_data_len);
        (void)noxtls_free(decrypted);
        return NOXTLS_RETURN_FAILED;  /* wrong password or corrupt data */
    }
    plain_len = enc_data_len - (uint32_t)pad;

    (void)noxtls_x509_private_key_free(key);
    rc = (plain_len > 0U) ? noxtls_x509_private_key_parse_der(key, decrypted, plain_len) : NOXTLS_RETURN_FAILED;
    noxtls_secure_zero(decrypted, (size_t)enc_data_len);
    (void)noxtls_free(decrypted);
    return rc;
}
#endif

/**
 * @brief Parse X.509 private key from DER format (optionally decrypt with password). If \p password is non-NULL and the key is EncryptedPrivateKeyInfo (PBES2/PBKDF2/AES), decrypts then parses. If \p password is NULL and the blob is encrypted, sets key->encrypted=1 and returns NOXTLS_RETURN_FAILED.
 *
 * @param[in] key The X.509 private key structure to parse.
 * @param[in] data The DER data to parse.
 * @param[in] len The length of the DER data.
 * @param[in] password The password to decrypt the key.
 * @param[in] password_len The length of the password.
 * @return The return code of the function.
 */
noxtls_return_t noxtls_x509_private_key_parse_der_with_password(x509_private_key_t *key, const uint8_t *data, uint32_t len,
                                                                 const uint8_t *password, uint32_t password_len)
{
    if((key == NULL) || (data == NULL) || (len == 0U)) {
        return NOXTLS_RETURN_NULL;
    }
    if(len > X509_MAX_PRIVATE_KEY_SIZE) {
        return NOXTLS_RETURN_FAILED;
    }
#if NOXTLS_FEATURE_AES_CBC
    if((len >= 2U) && (data[0] == 0x30U)) {
        const uint8_t *ptr = data;
        const uint8_t *end = &data[len];
        const uint8_t *seq_data = NULL;
        uint32_t seq_len = 0U;
        if((asn1_get_sequence(&ptr, end, &seq_data, &seq_len) == NOXTLS_RETURN_SUCCESS) && (seq_len > 0U) && (seq_data[0] == 0x30U)) {
            /* EncryptedPrivateKeyInfo: first element is SEQUENCE (AlgorithmIdentifier) */
            if((password != NULL) && (password_len > 0U)) {
                noxtls_return_t dec_rc = noxtls_x509_parse_encrypted_pkcs8(key, data, len, password, password_len);
                if(dec_rc == NOXTLS_RETURN_SUCCESS) {
                    return NOXTLS_RETURN_SUCCESS;
                }
                (void)noxtls_x509_private_key_free(key);
                if(dec_rc == NOXTLS_RETURN_NOT_ENOUGH_MEMORY) {
                    return dec_rc;
                }
                key->raw_data = (uint8_t*)NOXTLS_MALLOC(len);
                if(key->raw_data == NULL) {
                    return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
                }
                noxtls_copy_u8((uint8_t *)(void *)(key->raw_data), (size_t)len, (const uint8_t *)(const void *)(data), (size_t)len);
                key->raw_data_len = len;
                key->encrypted = 1;
                return dec_rc;
            }
            (void)noxtls_x509_private_key_free(key);
            key->raw_data = (uint8_t*)NOXTLS_MALLOC(len);
            if(key->raw_data == NULL) {
                return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            }
            noxtls_copy_u8((uint8_t *)(void *)(key->raw_data), (size_t)len, (const uint8_t *)(const void *)(data), (size_t)len);
            key->raw_data_len = len;
            key->encrypted = 1;
            return NOXTLS_RETURN_FAILED;
        }
    }
#endif
    return noxtls_x509_private_key_parse_der(key, data, len);
}

/**
 * @brief Parse X.509 private key from DER format
 *
 * This function parses a X.509 private key from DER format.
 *
 * @param[in] key The X.509 private key structure to parse.
 * @param[in] data The DER data to parse.
 * @param[in] len The length of the DER data.
 * @return The return code of the function.
 */
noxtls_return_t noxtls_x509_private_key_parse_der(x509_private_key_t *key, const uint8_t *data, uint32_t len)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((key == NULL) || (data == NULL) || (len == 0U)) {
        return NOXTLS_RETURN_NULL;
    }
    if(len > X509_MAX_PRIVATE_KEY_SIZE) {
        return NOXTLS_RETURN_FAILED;
    }

    /* Free any existing data */
    (void)noxtls_x509_private_key_free(key);

    /* Detect EncryptedPrivateKeyInfo (first element of outer SEQUENCE is SEQUENCE, not INTEGER) */
    if((len >= 2U) && (data[0] == 0x30U)) {
        const uint8_t *ptr = data;
        const uint8_t *end = &data[len];
        const uint8_t *seq_data = NULL;
        uint32_t seq_len = 0U;
        if((asn1_get_sequence(&ptr, end, &seq_data, &seq_len) == NOXTLS_RETURN_SUCCESS) && (seq_len > 0U) && (seq_data[0] == 0x30U)) {
            key->raw_data = (uint8_t*)NOXTLS_MALLOC(len);
            if(key->raw_data == NULL) {
                return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            }
            noxtls_copy_u8((uint8_t *)(void *)(key->raw_data), (size_t)len, (const uint8_t *)(const void *)(data), (size_t)len);
            key->raw_data_len = len;
            key->encrypted = 1;
            return NOXTLS_RETURN_FAILED;
        }
    }

    /* Store raw private key data */
    key->raw_data = (uint8_t*)NOXTLS_MALLOC(len);
    if(key->raw_data == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    noxtls_copy_u8((uint8_t *)(void *)(key->raw_data), (size_t)len, (const uint8_t *)(const void *)(data), (size_t)len);
    key->raw_data_len = len;

    /* Try different formats */
    CERT_DEBUG_PRINT("x509_private_key_parse_der: len=%u first_bytes=0x%02x 0x%02x 0x%02x\n",
        len, len > 0U ? data[0] : 0, len > 1U ? data[1] : 0, len > 2U ? data[2] : 0);
    rc = noxtls_x509_parse_pkcs1_rsa_private_key(key, data, len);

    if(rc == NOXTLS_RETURN_SUCCESS) {
        key->parsed = 1;
        CERT_DEBUG_PRINT("x509_private_key_parse_der: parsed as PKCS#1 RSA\n");
        return NOXTLS_RETURN_SUCCESS;
    }

    /* An allocation failure in any format is final: report it and leave the key unparsed and empty,
     * rather than retrying another format (which could leak or mis-detect the key). */
    if(rc != NOXTLS_RETURN_NOT_ENOUGH_MEMORY) {
        rc = noxtls_x509_parse_pkcs8_private_key(key, data, len);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            key->parsed = 1;
            CERT_DEBUG_PRINT("x509_private_key_parse_der: parsed as PKCS#8 key_type=%d\n", key->key_type);
            return NOXTLS_RETURN_SUCCESS;
        }
    }

    if(rc != NOXTLS_RETURN_NOT_ENOUGH_MEMORY) {
        rc = noxtls_x509_parse_sec1_ecc_private_key(key, data, len);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            key->parsed = 1;
            CERT_DEBUG_PRINT("x509_private_key_parse_der: parsed as SEC1 ECC\n");
            return NOXTLS_RETURN_SUCCESS;
        }
    }

    CERT_DEBUG_PRINT("x509_private_key_parse_der: all formats failed\n");
    (void)noxtls_x509_private_key_free(key);
    return (rc == NOXTLS_RETURN_NOT_ENOUGH_MEMORY) ? NOXTLS_RETURN_NOT_ENOUGH_MEMORY : NOXTLS_RETURN_FAILED;
}

/**
 * Find first occurrence of NUL-terminated \p needle in \p buf[0..len).
 * PEM file contents are not NUL-terminated; using strstr() on them is undefined
 * behavior and may read past the allocation (FORTIFY/ASAN).
 *
 * @param[in] buf The buffer to search.
 * @param[in] len The length of the buffer.
 * @param[in] needle The needle to search for.
 *
 * @return The pointer to the first occurrence of the needle.
 */

static const uint8_t s_pem_begin_rsa[] = "-----BEGIN RSA PRIVATE KEY-----";
static const uint8_t s_pem_end_rsa[] = "-----END RSA PRIVATE KEY-----";
static const uint8_t s_pem_begin_pkcs8[] = "-----BEGIN PRIVATE KEY-----";
static const uint8_t s_pem_end_pkcs8[] = "-----END PRIVATE KEY-----";
static const uint8_t s_pem_begin_ec[] = "-----BEGIN EC PRIVATE KEY-----";
static const uint8_t s_pem_end_ec[] = "-----END EC PRIVATE KEY-----";
static const uint8_t s_pem_begin_enc[] = "-----BEGIN ENCRYPTED PRIVATE KEY-----";
static const uint8_t s_pem_end_enc[] = "-----END ENCRYPTED PRIVATE KEY-----";

/**
 * @brief Handle X.509 8-bit noxtls 8-bit strlen.
 * @internal
 *
 * @param[in] s S.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t x509_u8_noxtls_u8_strlen(const uint8_t *s)
{
    uint32_t n = 0U;
    if(s == NULL) {
        return 0U;
    }
    while(s[n] != 0U) {
        n += 1U;
    }
    return n;
}

/**
 * @brief Handle X.509 memfind.
 * @internal
 *
 * @param[in] buf Output buffer.
 * @param[in] len Length of the input data in bytes.
 * @param[in] needle Needle.
 * @param[in] nlen Nlen.
 * @return Pointer to the result on success, or NULL on failure.
 */
static const uint8_t *x509_memfind(const uint8_t *buf, uint32_t len, const uint8_t *needle, uint32_t nlen)
{
    uint32_t i = 0U;

    if((buf == NULL) || (needle == NULL)) {
        return NULL;
    }
    if((nlen == 0U) || (len < nlen)) {
        return NULL;
    }
    for(i = 0U; (i + nlen) <= len; i += 1U) {
        if(noxtls_ct_memcmp(&buf[i], needle, (size_t)nlen) == 0) {
            return &buf[i];
        }
    }
    return NULL;
}

/**
 * @brief Parse X.509 private key from PEM format
 *
 * This function parses a X.509 private key from PEM format.
 *
 * @param[in] key The X.509 private key structure to parse.
 * @param[in] data The PEM data to parse.
 * @param[in] len The length of the PEM data.
 * @return The return code of the function.
 */
noxtls_return_t noxtls_x509_private_key_parse_pem(x509_private_key_t *key, const uint8_t *data, uint32_t len)
{
    uint8_t *der_data = NULL;
    uint32_t der_len = 0U;
    int decoded_len = 0;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    const uint8_t *begin_marker = NULL;
    const uint8_t *end_marker = NULL;
    const uint8_t *pem_start = NULL;
    const uint8_t *pem_end = NULL;
    uint32_t pem_data_len = 0U;

    if((key == NULL) || (data == NULL) || (len == 0U)) {
        return NOXTLS_RETURN_NULL;
    }
    if(len > X509_MAX_PRIVATE_KEY_PEM_SIZE) {
        return NOXTLS_RETURN_FAILED;
    }

    /* Find PEM markers */
    if(x509_memfind(data, len, s_pem_begin_rsa, x509_u8_noxtls_u8_strlen(s_pem_begin_rsa)) != NULL) {
        begin_marker = s_pem_begin_rsa;
        end_marker = s_pem_end_rsa;
    } else if(x509_memfind(data, len, s_pem_begin_pkcs8, x509_u8_noxtls_u8_strlen(s_pem_begin_pkcs8)) != NULL) {
        begin_marker = s_pem_begin_pkcs8;
        end_marker = s_pem_end_pkcs8;
    } else if(x509_memfind(data, len, s_pem_begin_ec, x509_u8_noxtls_u8_strlen(s_pem_begin_ec)) != NULL) {
        begin_marker = s_pem_begin_ec;
        end_marker = s_pem_end_ec;
    } else if(x509_memfind(data, len, s_pem_begin_enc, x509_u8_noxtls_u8_strlen(s_pem_begin_enc)) != NULL) {
        begin_marker = s_pem_begin_enc;
        end_marker = s_pem_end_enc;
    } else {
        /* MISRA 15.7: final else path */
        return NOXTLS_RETURN_FAILED;
    }

    /* Find start of base64 data */
    pem_start = x509_memfind(data, len, begin_marker, x509_u8_noxtls_u8_strlen(begin_marker));
    if(pem_start == NULL) {
        return NOXTLS_RETURN_FAILED;
    }

    pem_start = &pem_start[x509_u8_noxtls_u8_strlen(begin_marker)];

    /* Skip whitespace */
    while(((uintptr_t)pem_start < (uintptr_t)(&data[len])) && ((*pem_start == (uint8_t)'\n') || (*pem_start == (uint8_t)'\r') || (*pem_start == (uint8_t)' '))) {
        pem_start = &pem_start[1];
    }

    /* Find end of base64 data */
    if((uintptr_t)pem_start > (uintptr_t)(&data[len])) {
        return NOXTLS_RETURN_FAILED;
    }
    {
        uintptr_t tail_delta = (uintptr_t)(&data[len]) - (uintptr_t)pem_start;
        uint32_t tail_len = (uint32_t)tail_delta;
        pem_end = x509_memfind(pem_start, tail_len, end_marker, x509_u8_noxtls_u8_strlen(end_marker));
    }
    if(pem_end == NULL) {
        return NOXTLS_RETURN_FAILED;
    }

    /* Skip trailing whitespace before end marker */
    while(((uintptr_t)pem_end > (uintptr_t)pem_start) && ((pem_end[-1] == (uint8_t)'\n') || (pem_end[-1] == (uint8_t)'\r') || (pem_end[-1] == (uint8_t)' '))) {
        pem_end = &pem_end[-1];
    }

    {
        uintptr_t pem_end_u = (uintptr_t)pem_end;
        uintptr_t pem_start_u = (uintptr_t)pem_start;
        if(pem_end_u < pem_start_u) {
            return NOXTLS_RETURN_FAILED;
        }
        {
            uintptr_t pem_delta = pem_end_u - pem_start_u;
            if(pem_delta > (uintptr_t)UINT32_MAX) {
                return NOXTLS_RETURN_FAILED;
            }
            pem_data_len = (uint32_t)pem_delta;
        }
    }

    if((pem_data_len == 0U) || (pem_data_len > X509_MAX_PRIVATE_KEY_PEM_SIZE)) {
        return NOXTLS_RETURN_FAILED;  /* empty or oversized PEM body */
    }

    /* Allocate buffer for DER data */
    der_data = (uint8_t*)NOXTLS_MALLOC(pem_data_len);
    if(der_data == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }

    /* Convert PEM to DER */
    decoded_len = noxtls_base64_decode_ex(pem_start, pem_data_len, der_data, pem_data_len);
    if(decoded_len <= 0) {
        noxtls_secure_zero(der_data, (size_t)pem_data_len);
        (void)noxtls_free(der_data);
        return NOXTLS_RETURN_FAILED;
    }
    if((unsigned long)decoded_len > UINT32_MAX) {
        noxtls_secure_zero(der_data, (size_t)pem_data_len);
        (void)noxtls_free(der_data);
        return NOXTLS_RETURN_FAILED;
    }
    der_len = (uint32_t)decoded_len;

    /* Parse DER */
    rc = noxtls_x509_private_key_parse_der(key, der_data, der_len);

    noxtls_secure_zero(der_data, (size_t)pem_data_len);
    (void)noxtls_free(der_data);

    return rc;
}

#if NOXTLS_FEATURE_PEM_LEGACY_ENCRYPTION
/**
 * @brief Value of a hexadecimal digit, or 16 when @p c is not one.
 * @internal
 *
 * @param[in] c C.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t x509_hex_value(uint8_t c)
{
    uint32_t v = 16U;

    if((c >= (uint8_t)'0') && (c <= (uint8_t)'9')) {
        v = (uint32_t)c - (uint32_t)'0';
    } else if((c >= (uint8_t)'A') && (c <= (uint8_t)'F')) {
        v = ((uint32_t)c - (uint32_t)'A') + 10U;
    } else if((c >= (uint8_t)'a') && (c <= (uint8_t)'f')) {
        v = ((uint32_t)c - (uint32_t)'a') + 10U;
    } else {
        /* MISRA 15.7: not a hex digit */
    }
    return v;
}

/**
 * @brief OpenSSL EVP_BytesToKey with MD5 and one iteration: the key derivation of legacy encrypted PEM. D_i = MD5(D_{i-1} || password || salt).
 * @internal
 *
 * @param[in] password Password.
 * @param[in] password_len Password length.
 * @param[in] salt Salt.
 * @param[in,out] key Key.
 * @param[in] key_len Key length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509_legacy_pem_kdf(const uint8_t *password, uint32_t password_len,
                                           const uint8_t *salt, uint8_t *key, uint32_t key_len)
{
    uint8_t digest[16];
    uint32_t done = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    while((done < key_len) && (rc == NOXTLS_RETURN_SUCCESS)) {
        noxtls_sha_ctx_t ctx;
        uint32_t take = key_len - done;

        rc = noxtls_md5_init(&ctx);
        if((rc == NOXTLS_RETURN_SUCCESS) && (done != 0U)) {
            rc = noxtls_md5_update(&ctx, digest, (uint32_t)sizeof(digest));
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_md5_update(&ctx, password, password_len);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_md5_update(&ctx, salt, 8U);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_md5_finish(&ctx, digest);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            if(take > (uint32_t)sizeof(digest)) {
                take = (uint32_t)sizeof(digest);
            }
            noxtls_copy_u8(&key[done], (size_t)take, digest, (size_t)take);
            done += take;
        }
        noxtls_secure_zero(&ctx, sizeof(ctx));
    }
    noxtls_secure_zero(digest, sizeof(digest));
    return rc;
}

/**
 * @brief Decrypt and parse the first PEM block when it carries "DEK-Info: AES-nnn-CBC,iv".
 * @internal
 *
 * @param[in,out] key Key.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @param[in] password Password.
 * @param[in] password_len Password length.
 * @return NOXTLS_RETURN_NOT_SUPPORTED when the first block is not a legacy encrypted private key; NOXTLS_RETURN_INVALID_ALGORITHM for a cipher other than AES-CBC; NOXTLS_RETURN_FAILED for a missing or wrong password or corrupt data.
 */
static noxtls_return_t x509_parse_legacy_encrypted_pem(x509_private_key_t *key, const uint8_t *data, uint32_t len,
                                                       const uint8_t *password, uint32_t password_len)
{
    static const uint8_t proc_type[] = "Proc-Type: 4,ENCRYPTED";
    static const uint8_t dek_info[] = "DEK-Info: AES-";
    static const uint8_t cbc[] = "-CBC,";
    noxtls_pem_block_t block;
    uint32_t offset = 0U;
    const uint8_t *p = NULL;
    const uint8_t *end = NULL;
    uint8_t iv[16];
    uint8_t aes_key[32];
    uint8_t *buf = NULL;
    uint32_t key_len = 0U;
    uint32_t enc_len = 0U;
    uint32_t i = 0U;
    uint32_t bad = 0U;
    uint8_t pad = 0U;
    int32_t dec = 0;
    noxtls_aes_type_t aes_type = NOXTLS_AES_128_BIT;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    int reject = (noxtls_pem_next(data, len, &offset, &block) != NOXTLS_RETURN_SUCCESS) ? 1 : 0;
    if(reject == 0) {
        reject = (x509_memfind(block.body, block.body_len, proc_type, (uint32_t)sizeof(proc_type) - 1U) == NULL) ? 1 : 0;
    }
    if(reject != 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    end = &block.body[block.body_len];
    p = x509_memfind(block.body, block.body_len, dek_info, (uint32_t)sizeof(dek_info) - 1U);
    if(p == NULL) {
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    p = &p[sizeof(dek_info) - 1U];
    /* "nnn-CBC," + 32 hex digits */
    if(x509_bytes_remaining(p, end) < (3U + (sizeof(cbc) - 1U) + 32U)) {
        return NOXTLS_RETURN_FAILED;
    }
    if(noxtls_ct_memcmp(&p[3], cbc, sizeof(cbc) - 1U) != 0) {
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    if((p[0] == (uint8_t)'1') && (p[1] == (uint8_t)'2') && (p[2] == (uint8_t)'8')) {
        key_len = 16U;
    } else if((p[0] == (uint8_t)'1') && (p[1] == (uint8_t)'9') && (p[2] == (uint8_t)'2')) {
        key_len = 24U;
        aes_type = NOXTLS_AES_192_BIT;
    } else if((p[0] == (uint8_t)'2') && (p[1] == (uint8_t)'5') && (p[2] == (uint8_t)'6')) {
        key_len = 32U;
        aes_type = NOXTLS_AES_256_BIT;
    } else {
        /* MISRA 15.7: unsupported AES key size */
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    p = &p[3U + (sizeof(cbc) - 1U)];
    for(i = 0U; i < 16U; i += 1U) {
        uint32_t hi = x509_hex_value(p[2U * i]);
        uint32_t lo = x509_hex_value(p[(2U * i) + 1U]);
        if((hi > 15U) || (lo > 15U)) {
            return NOXTLS_RETURN_FAILED;
        }
        iv[i] = (uint8_t)((hi << 4U) | lo);
    }
    p = &p[32];
    if((password == NULL) || (password_len == 0U)) {
        return NOXTLS_RETURN_FAILED;
    }

    enc_len = (uint32_t)x509_bytes_remaining(p, end);
    if(enc_len == 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    /* Ciphertext in the first half, plaintext in the second. */
    buf = (uint8_t*)NOXTLS_MALLOC((size_t)enc_len * 2U);
    if(buf == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    dec = noxtls_base64_decode_ex(p, enc_len, buf, enc_len);
    if((dec > 0) && (((uint32_t)dec % (uint32_t)NOXTLS_AES_BLOCK_LEN) == 0U)) {
        rc = x509_legacy_pem_kdf(password, password_len, iv, aes_key, key_len);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_aes_decrypt_cbc(aes_key, buf, (uint32_t)dec, iv, &buf[enc_len], aes_type);
        }
        noxtls_secure_zero(aes_key, sizeof(aes_key));
        if(rc == NOXTLS_RETURN_SUCCESS) {
            pad = buf[(enc_len + (uint32_t)dec) - 1U];
            if((pad == 0U) || (pad > (uint8_t)NOXTLS_AES_BLOCK_LEN)) {
                bad = 1U;
            } else {
                for(i = 0U; i < (uint32_t)pad; i += 1U) {
                    bad |= (buf[((enc_len + (uint32_t)dec) - 1U) - i] != pad) ? 1U : 0U;
                }
            }
            rc = ((bad == 0U) && ((uint32_t)dec > (uint32_t)pad)) ?
                 noxtls_x509_private_key_parse_der(key, &buf[enc_len], (uint32_t)dec - (uint32_t)pad) :
                 NOXTLS_RETURN_FAILED;
        }
    }
    noxtls_secure_zero(buf, (size_t)enc_len * 2U);
    (void)noxtls_free(buf);
    return rc;
}
#endif /* NOXTLS_FEATURE_PEM_LEGACY_ENCRYPTION */

/**
 * @brief Parse X.509 private key from PEM format with optional password. Use for "-----BEGIN ENCRYPTED PRIVATE KEY-----" or when a password might be needed. For unencrypted PEM, \p password may be NULL.
 *
 * @param[in] key The X.509 private key structure to parse.
 * @param[in] data The PEM data to parse.
 * @param[in] len The length of the PEM data.
 * @param[in] password The password to decrypt the key.
 * @param[in] password_len The length of the password.
 * @return The return code of the function.
 */
noxtls_return_t noxtls_x509_private_key_parse_pem_with_password(x509_private_key_t *key, const uint8_t *data, uint32_t len,
                                                                 const uint8_t *password, uint32_t password_len)
{
    uint8_t *der_data = NULL;
    uint32_t der_len = 0U;
    int decoded_len = 0;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    const uint8_t *begin_marker = NULL;
    const uint8_t *end_marker = NULL;
    const uint8_t *pem_start = NULL;
    const uint8_t *pem_end = NULL;
    uint32_t pem_data_len = 0U;
    int is_encrypted = 0;

    if((key == NULL) || (data == NULL) || (len == 0U)) {
        return NOXTLS_RETURN_NULL;
    }
    if(len > X509_MAX_PRIVATE_KEY_PEM_SIZE) {
        return NOXTLS_RETURN_FAILED;
    }

#if NOXTLS_FEATURE_PEM_LEGACY_ENCRYPTION
    {
        /* OpenSSL "Proc-Type: 4,ENCRYPTED" keys; NOT_SUPPORTED means "not such a block". */
        noxtls_return_t legacy_rc = x509_parse_legacy_encrypted_pem(key, data, len, password, password_len);
        if(legacy_rc != NOXTLS_RETURN_NOT_SUPPORTED) {
            return legacy_rc;
        }
    }
#endif

    if(x509_memfind(data, len, s_pem_begin_enc, x509_u8_noxtls_u8_strlen(s_pem_begin_enc)) != NULL) {
        begin_marker = s_pem_begin_enc;
        end_marker = s_pem_end_enc;
        is_encrypted = 1;
    } else if(x509_memfind(data, len, s_pem_begin_rsa, x509_u8_noxtls_u8_strlen(s_pem_begin_rsa)) != NULL) {
        begin_marker = s_pem_begin_rsa;
        end_marker = s_pem_end_rsa;
    } else if(x509_memfind(data, len, s_pem_begin_pkcs8, x509_u8_noxtls_u8_strlen(s_pem_begin_pkcs8)) != NULL) {
        begin_marker = s_pem_begin_pkcs8;
        end_marker = s_pem_end_pkcs8;
    } else if(x509_memfind(data, len, s_pem_begin_ec, x509_u8_noxtls_u8_strlen(s_pem_begin_ec)) != NULL) {
        begin_marker = s_pem_begin_ec;
        end_marker = s_pem_end_ec;
    } else {
        /* MISRA 15.7: final else path */
        return NOXTLS_RETURN_FAILED;
    }

    pem_start = x509_memfind(data, len, begin_marker, x509_u8_noxtls_u8_strlen(begin_marker));
    if(pem_start == NULL) {
        return NOXTLS_RETURN_FAILED;
    }
    pem_start = &pem_start[x509_u8_noxtls_u8_strlen(begin_marker)];

    while(((uintptr_t)pem_start < (uintptr_t)(&data[len])) && ((*pem_start == (uint8_t)'\n') || (*pem_start == (uint8_t)'\r') || (*pem_start == (uint8_t)' '))) {
        pem_start = &pem_start[1];
    }

    if((uintptr_t)pem_start > (uintptr_t)(&data[len])) {
        return NOXTLS_RETURN_FAILED;
    }
    {
        uintptr_t tail_delta = (uintptr_t)(&data[len]) - (uintptr_t)pem_start;
        uint32_t tail_len = (uint32_t)tail_delta;
        pem_end = x509_memfind(pem_start, tail_len, end_marker, x509_u8_noxtls_u8_strlen(end_marker));
    }
    if(pem_end == NULL) {
        return NOXTLS_RETURN_FAILED;
    }
    while(((uintptr_t)pem_end > (uintptr_t)pem_start) && ((pem_end[-1] == (uint8_t)'\n') || (pem_end[-1] == (uint8_t)'\r') || (pem_end[-1] == (uint8_t)' '))) {
        pem_end = &pem_end[-1];
    }

    {
        uintptr_t pem_end_u = (uintptr_t)pem_end;
        uintptr_t pem_start_u = (uintptr_t)pem_start;
        if(pem_end_u < pem_start_u) {
            return NOXTLS_RETURN_FAILED;
        }
        {
            uintptr_t pem_delta = pem_end_u - pem_start_u;
            if(pem_delta > (uintptr_t)UINT32_MAX) {
                return NOXTLS_RETURN_FAILED;
            }
            pem_data_len = (uint32_t)pem_delta;
        }
    }

    if((pem_data_len == 0U) || (pem_data_len > X509_MAX_PRIVATE_KEY_PEM_SIZE)) {
        return NOXTLS_RETURN_FAILED;
    }
    der_data = (uint8_t*)NOXTLS_MALLOC(pem_data_len);
    if(der_data == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    decoded_len = noxtls_base64_decode_ex(pem_start, pem_data_len, der_data, pem_data_len);
    if(decoded_len <= 0) {
        noxtls_secure_zero(der_data, (size_t)pem_data_len);
        (void)noxtls_free(der_data);
        return NOXTLS_RETURN_FAILED;
    }
    if((unsigned long)decoded_len > UINT32_MAX) {
        noxtls_secure_zero(der_data, (size_t)pem_data_len);
        (void)noxtls_free(der_data);
        return NOXTLS_RETURN_FAILED;
    }
    der_len = (uint32_t)decoded_len;

    if(is_encrypted != 0) {
        rc = noxtls_x509_private_key_parse_der_with_password(key, der_data, der_len, password, password_len);
    } else {
        rc = noxtls_x509_private_key_parse_der_with_password(key, der_data, der_len, NULL, 0U);
    }

    noxtls_secure_zero(der_data, (size_t)pem_data_len);
    (void)noxtls_free(der_data);
    return rc;
}

/**
 * @brief Load X.509 private key from file
 *
 * This function loads a X.509 private key from a file.
 *
 * @param[in] key The X.509 private key structure to load.
 * @param[in] filename The name of the file to load the private key from.
 * @return The return code of the function.
 */
noxtls_return_t noxtls_x509_private_key_load_file(x509_private_key_t *key, const uint8_t *filename)
{
#if !NOXTLS_HAVE_FILE_IO
    if((key == NULL) || (filename == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    (void)key;
    (void)filename;
    return NOXTLS_RETURN_FAILED;
#else
    uint8_t *data = NULL;
    uint32_t len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((key == NULL) || (filename == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    rc = x509_load_file_bounded(filename, X509_MAX_PRIVATE_KEY_SIZE, 1, &data, &len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    /* Try DER first, then PEM */
    rc = noxtls_x509_private_key_parse_der(key, data, len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        /* If DER parsing failed, try PEM */
        noxtls_return_t pem_rc = noxtls_x509_private_key_parse_pem(key, data, len);
        if(pem_rc == NOXTLS_RETURN_SUCCESS) {
            rc = NOXTLS_RETURN_SUCCESS;
        } else {
            /* Both failed - return the DER error as it's more specific */
            rc = NOXTLS_RETURN_BAD_DATA;
        }
    }

    /* data holds the raw key file (plaintext key for DER and unencrypted PEM). */
    noxtls_secure_zero(data, (size_t)len);
    (void)noxtls_free(data);

    return rc;
#endif
}

#if NOXTLS_FEATURE_RSA
/**
 * @brief Normalize a DER non-negative INTEGER span by stripping at most one leading 0x00 sign byte.
 * @internal
 *
 * @param[in,out] src Input data buffer.
 * @param[in,out] src_len Length of the buffer in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t rsa_strip_sign_byte(const uint8_t **src, uint32_t *src_len)
{
    const uint8_t *p = NULL;
    uint32_t n = 0U;

    if((src == NULL) || (*src == NULL) || (src_len == NULL) || (*src_len == 0U)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    p = *src;
    n = *src_len;
    if((p[0] & 0x80U) != 0U) {
        return NOXTLS_RETURN_BAD_DATA;  /* negative DER INTEGER */
    }
    if((n > 1U) && (p[0] == 0x00U)) {
        if((p[1] & 0x80U) == 0U) {
            return NOXTLS_RETURN_BAD_DATA;  /* redundant leading 0x00 (non-minimal DER) */
        }
        p = &p[1];
        n -= 1U;
    }
    *src = p;
    *src_len = n;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Copy a big-number component into an RSA key buffer (right-aligned, big-endian).
 * @internal
 *
 * @param[out] dest Destination buffer.
 * @param[in] dest_len Allocated size of @p dest in bytes.
 * @param[in] src Source DER integer bytes.
 * @param[in] src_len Length of @p src in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t rsa_copy_component(uint8_t *dest, uint32_t dest_len,
                                          const uint8_t *src, uint32_t src_len)
{
    if((dest == NULL) || (dest_len == 0U)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(rsa_strip_sign_byte(&src, &src_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(src_len > dest_len) {
        return NOXTLS_RETURN_BAD_DATA;  /* never silently truncate MSBs */
    }
    if(src_len < dest_len) {
        noxtls_secure_zero(dest, (size_t)(dest_len - src_len));
    }
    noxtls_copy_u8((uint8_t *)(void *)(&dest[dest_len - src_len]), (size_t)src_len,
                   (const uint8_t *)(const void *)(src), (size_t)src_len);
    return NOXTLS_RETURN_SUCCESS;
}
#endif /* NOXTLS_FEATURE_RSA */

/**
 * @brief Convert X.509 private key to RSA key structure
 *
 * This function converts a X.509 private key to a RSA key structure.
 *
 * @param[in] key The X.509 private key structure to convert.
 * @param[in] rsa_key The RSA key structure to convert to.
 * @return @see noxtls_return_t
 */
noxtls_return_t noxtls_x509_private_key_to_rsa_key(const x509_private_key_t *key, void *rsa_key)
{
#if !NOXTLS_FEATURE_RSA
    if((key == NULL) || (rsa_key == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    /* RSA is compiled out of this build. */
    return NOXTLS_RETURN_NOT_SUPPORTED;
#else
    rsa_key_t *rk = (rsa_key_t *)rsa_key;
    rsa_key_size_t key_size = RSA_2048_BIT;
    uint32_t key_bytes = 0U;
    uint32_t prime_len = 0U;
    const uint8_t *mod_ptr = NULL;
    uint32_t mod_len = 0U;

    if((key == NULL) || (rsa_key == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    if((key->key_type != X509_PRIVATE_KEY_RSA) || (key->parsed == 0)) {
        return NOXTLS_RETURN_FAILED;
    }

    if((key->rsa_modulus == NULL) || (key->rsa_modulus_len == 0U) ||
       (key->rsa_public_exponent == NULL) || (key->rsa_public_exponent_len == 0U) ||
       (key->rsa_private_exponent == NULL) || (key->rsa_private_exponent_len == 0U)) {
        return NOXTLS_RETURN_FAILED;
    }

    /* Strip at most one DER leading 0x00 sign byte before matching canonical modulus size. */
    mod_ptr = key->rsa_modulus;
    mod_len = key->rsa_modulus_len;
    if(rsa_strip_sign_byte(&mod_ptr, &mod_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_BAD_DATA;
    }

    if(x509_rsa_key_size(mod_len, &key_size) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    key_bytes = mod_len;

    prime_len = (uint32_t)key_bytes >> 1U;
    if((key->rsa_prime1 == NULL) || (key->rsa_prime1_len == 0U) ||
       (key->rsa_prime2 == NULL) || (key->rsa_prime2_len == 0U) ||
       (key->rsa_exponent1 == NULL) || (key->rsa_exponent1_len == 0U) ||
       (key->rsa_exponent2 == NULL) || (key->rsa_exponent2_len == 0U) ||
       (key->rsa_coefficient == NULL) || (key->rsa_coefficient_len == 0U)) {
        return NOXTLS_RETURN_FAILED;
    }

    if(noxtls_rsa_key_init(rk, key_size) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }

    noxtls_return_t copy_rc = rsa_copy_component(rk->n, key_bytes, key->rsa_modulus, key->rsa_modulus_len);
    if(copy_rc == NOXTLS_RETURN_SUCCESS) {
        copy_rc = rsa_copy_component(rk->e, key_bytes, key->rsa_public_exponent, key->rsa_public_exponent_len);
    }
    if(copy_rc == NOXTLS_RETURN_SUCCESS) {
        copy_rc = rsa_copy_component(rk->d, key_bytes, key->rsa_private_exponent, key->rsa_private_exponent_len);
    }
    if(copy_rc == NOXTLS_RETURN_SUCCESS) {
        copy_rc = rsa_copy_component(rk->p, prime_len, key->rsa_prime1, key->rsa_prime1_len);
    }
    if(copy_rc == NOXTLS_RETURN_SUCCESS) {
        copy_rc = rsa_copy_component(rk->q, prime_len, key->rsa_prime2, key->rsa_prime2_len);
    }
    if(copy_rc == NOXTLS_RETURN_SUCCESS) {
        copy_rc = rsa_copy_component(rk->dp, prime_len, key->rsa_exponent1, key->rsa_exponent1_len);
    }
    if(copy_rc == NOXTLS_RETURN_SUCCESS) {
        copy_rc = rsa_copy_component(rk->dq, prime_len, key->rsa_exponent2, key->rsa_exponent2_len);
    }
    if(copy_rc == NOXTLS_RETURN_SUCCESS) {
        copy_rc = rsa_copy_component(rk->qi, prime_len, key->rsa_coefficient, key->rsa_coefficient_len);
    }
    if(copy_rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_rsa_key_free(rk);
        return NOXTLS_RETURN_BAD_DATA;
    }

    /* Validate RSA key parameters and CRT consistency (RFC 8017 / FIPS 186-5). */
    {
        uint8_t prod[RSA_MAX_KEY_SIZE / 8U];
        uint8_t pm1[RSA_MAX_KEY_SIZE / 16U];
        uint8_t rem[RSA_MAX_KEY_SIZE / 16U];
        uint8_t emod[RSA_MAX_KEY_SIZE / 16U];
        noxtls_return_t vrc = NOXTLS_RETURN_SUCCESS;

        /* n must have full bit length (MSB set) and be odd. */
        if(((rk->n[0] & 0x80U) == 0U) || ((rk->n[key_bytes - 1U] & 0x01U) == 0U)) {
            vrc = NOXTLS_RETURN_BAD_DATA;
        }
        /* e must be odd, >= 3, and < n. */
        if((vrc == NOXTLS_RETURN_SUCCESS) &&
           (((rk->e[key_bytes - 1U] & 0x01U) == 0U) ||
            (noxtls_bn_is_zero(rk->e, key_bytes) != 0) ||
            (noxtls_bn_is_one(rk->e, key_bytes) != 0) ||
            (noxtls_bn_cmp(rk->e, rk->n, key_bytes) >= 0))) {
            vrc = NOXTLS_RETURN_BAD_DATA;
        }
        /* 1 < d < n. */
        if((vrc == NOXTLS_RETURN_SUCCESS) &&
           ((noxtls_bn_is_zero(rk->d, key_bytes) != 0) ||
            (noxtls_bn_is_one(rk->d, key_bytes) != 0) ||
            (noxtls_bn_cmp(rk->d, rk->n, key_bytes) >= 0))) {
            vrc = NOXTLS_RETURN_BAD_DATA;
        }
        /* p > 1, q > 1, p and q odd, p != q. */
        if((vrc == NOXTLS_RETURN_SUCCESS) &&
           ((noxtls_bn_is_zero(rk->p, prime_len) != 0) ||
            (noxtls_bn_is_one(rk->p, prime_len) != 0) ||
            ((rk->p[prime_len - 1U] & 0x01U) == 0U) ||
            (noxtls_bn_is_zero(rk->q, prime_len) != 0) ||
            (noxtls_bn_is_one(rk->q, prime_len) != 0) ||
            ((rk->q[prime_len - 1U] & 0x01U) == 0U) ||
            (noxtls_bn_cmp(rk->p, rk->q, prime_len) == 0))) {
            vrc = NOXTLS_RETURN_BAD_DATA;
        }
        /* p * q == n. */
        if(vrc == NOXTLS_RETURN_SUCCESS) {
            int pq_bad = (noxtls_bn_mul(prod, rk->p, prime_len, rk->q, prime_len) != NOXTLS_RETURN_SUCCESS) ? 1 : 0;
            if(pq_bad == 0) {
                pq_bad = (noxtls_ct_memcmp(prod, rk->n, (size_t)key_bytes) != 0) ? 1 : 0;
            }
            if(pq_bad != 0) {
                vrc = NOXTLS_RETURN_BAD_DATA;
            }
        }
        /* CRT consistency for p: dp == d mod (p - 1) and (e * dp) mod (p - 1) == 1. */
        if(vrc == NOXTLS_RETURN_SUCCESS) {
            noxtls_copy_u8(pm1, sizeof(pm1), rk->p, (size_t)prime_len);
            pm1[prime_len - 1U] = (uint8_t)(pm1[prime_len - 1U] - 1U);  /* p is odd */
            int dp_bad = ((noxtls_bn_is_zero(rk->dp, prime_len) != 0) ||
                          (noxtls_bn_cmp(rk->dp, pm1, prime_len) >= 0)) ? 1 : 0;
            if(dp_bad == 0) {
                dp_bad = (noxtls_bn_mod_ct(rem, rk->d, key_bytes, pm1, prime_len) != NOXTLS_RETURN_SUCCESS) ? 1 : 0;
            }
            if(dp_bad == 0) {
                dp_bad = (noxtls_ct_memcmp(rem, rk->dp, (size_t)prime_len) != 0) ? 1 : 0;
            }
            if(dp_bad == 0) {
                dp_bad = (noxtls_bn_mod_ct(emod, rk->e, key_bytes, pm1, prime_len) != NOXTLS_RETURN_SUCCESS) ? 1 : 0;
            }
            if(dp_bad == 0) {
                dp_bad = (noxtls_bn_mul(prod, emod, prime_len, rk->dp, prime_len) != NOXTLS_RETURN_SUCCESS) ? 1 : 0;
            }
            if(dp_bad == 0) {
                dp_bad = (noxtls_bn_mod_ct(rem, prod, key_bytes, pm1, prime_len) != NOXTLS_RETURN_SUCCESS) ? 1 : 0;
            }
            if(dp_bad == 0) {
                dp_bad = (noxtls_bn_is_one(rem, prime_len) == 0) ? 1 : 0;
            }
            if(dp_bad != 0) {
                vrc = NOXTLS_RETURN_BAD_DATA;
            }
        }
        /* CRT consistency for q: dq == d mod (q - 1) and (e * dq) mod (q - 1) == 1. */
        if(vrc == NOXTLS_RETURN_SUCCESS) {
            noxtls_copy_u8(pm1, sizeof(pm1), rk->q, (size_t)prime_len);
            pm1[prime_len - 1U] = (uint8_t)(pm1[prime_len - 1U] - 1U);  /* q is odd */
            int dq_bad = ((noxtls_bn_is_zero(rk->dq, prime_len) != 0) ||
                          (noxtls_bn_cmp(rk->dq, pm1, prime_len) >= 0)) ? 1 : 0;
            if(dq_bad == 0) {
                dq_bad = (noxtls_bn_mod_ct(rem, rk->d, key_bytes, pm1, prime_len) != NOXTLS_RETURN_SUCCESS) ? 1 : 0;
            }
            if(dq_bad == 0) {
                dq_bad = (noxtls_ct_memcmp(rem, rk->dq, (size_t)prime_len) != 0) ? 1 : 0;
            }
            if(dq_bad == 0) {
                dq_bad = (noxtls_bn_mod_ct(emod, rk->e, key_bytes, pm1, prime_len) != NOXTLS_RETURN_SUCCESS) ? 1 : 0;
            }
            if(dq_bad == 0) {
                dq_bad = (noxtls_bn_mul(prod, emod, prime_len, rk->dq, prime_len) != NOXTLS_RETURN_SUCCESS) ? 1 : 0;
            }
            if(dq_bad == 0) {
                dq_bad = (noxtls_bn_mod_ct(rem, prod, key_bytes, pm1, prime_len) != NOXTLS_RETURN_SUCCESS) ? 1 : 0;
            }
            if(dq_bad == 0) {
                dq_bad = (noxtls_bn_is_one(rem, prime_len) == 0) ? 1 : 0;
            }
            if(dq_bad != 0) {
                vrc = NOXTLS_RETURN_BAD_DATA;
            }
        }
        /* CRT coefficient: 0 < qi < p and (q * qi) mod p == 1. */
        if(vrc == NOXTLS_RETURN_SUCCESS) {
            int qi_bad = ((noxtls_bn_is_zero(rk->qi, prime_len) != 0) ||
                          (noxtls_bn_cmp(rk->qi, rk->p, prime_len) >= 0)) ? 1 : 0;
            if(qi_bad == 0) {
                qi_bad = (noxtls_bn_mul(prod, rk->q, prime_len, rk->qi, prime_len) != NOXTLS_RETURN_SUCCESS) ? 1 : 0;
            }
            if(qi_bad == 0) {
                qi_bad = (noxtls_bn_mod_ct(rem, prod, key_bytes, rk->p, prime_len) != NOXTLS_RETURN_SUCCESS) ? 1 : 0;
            }
            if(qi_bad == 0) {
                qi_bad = (noxtls_bn_is_one(rem, prime_len) == 0) ? 1 : 0;
            }
            if(qi_bad != 0) {
                vrc = NOXTLS_RETURN_BAD_DATA;
            }
        }

        noxtls_secure_zero(prod, sizeof(prod));
        noxtls_secure_zero(pm1, sizeof(pm1));
        noxtls_secure_zero(rem, sizeof(rem));
        noxtls_secure_zero(emod, sizeof(emod));

        if(vrc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_rsa_key_free(rk);
            return vrc;
        }
    }

    return NOXTLS_RETURN_SUCCESS;
#endif /* NOXTLS_FEATURE_RSA */
}

/**
 * @brief Check 1 <= d <= n - 1 for an EC private scalar (both big-endian).
 * @internal
 *
 * Runs over every byte without data-dependent branches on d. @p n may be longer than @p d
 * (secp224k1: 29-byte order, 28-byte field), in which case its extra leading bytes are part
 * of the comparison.
 *
 * @param[in] d Private scalar, @p d_len bytes.
 * @param[in] d_len Length of @p d.
 * @param[in] n Group order, @p n_len bytes.
 * @param[in] n_len Length of @p n (>= @p d_len).
 * @return 1 when d is in [1, n - 1], 0 otherwise (also for invalid arguments).
 */
static int x509_ecc_scalar_in_range(const uint8_t *d, uint32_t d_len, const uint8_t *n, uint32_t n_len)
{
    uint32_t i = 0U;
    uint32_t nonzero = 0U;
    uint32_t lt = 0U;  /* 1 once d < n is decided */
    uint32_t gt = 0U;  /* 1 once d > n is decided */

    if((d == NULL) || (n == NULL) || (d_len == 0U) || (n_len < d_len)) {
        return 0;
    }
    for(i = 0U; i < n_len; i += 1U) {
        /* Align d to the low-order end of n; missing high-order bytes of d are zero. */
        uint32_t a = (i < (n_len - d_len)) ? 0U : (uint32_t)d[i - (n_len - d_len)];
        uint32_t b = (uint32_t)n[i];
        uint32_t undecided = 1U ^ (lt | gt);
        uint32_t a_lt_b = ((a - b) >> 31U) & 1U;
        uint32_t b_lt_a = ((b - a) >> 31U) & 1U;
        lt |= undecided & a_lt_b;
        gt |= undecided & b_lt_a;
        nonzero |= a;
    }
    return ((nonzero != 0U) && (lt != 0U)) ? 1 : 0;
}

/**
 * @brief Convert X.509 private key to ecc_key_t (noxtls_ namespace) Caller provides ecc_key; it is filled and must be freed with noxtls_ecc_key_free.
 *
 * @param[in] key The X.509 private key structure to convert.
 * @param[in] ecc_key The ECC key structure to convert to.
 * @return @see noxtls_return_t
 */
noxtls_return_t noxtls_x509_private_key_to_ecc_key(const x509_private_key_t *key, ecc_key_t *ecc_key)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    ecc_curve_t curve_type = NOXTLS_ECC_SECP256R1;
    uint32_t size = 0U;

    if((key == NULL) || (ecc_key == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    if((key->key_type != X509_PRIVATE_KEY_ECC) || (key->parsed == 0)) {
        return NOXTLS_RETURN_FAILED;
    }

    if((key->ecc_private_key == NULL) || (key->ecc_private_key_len == 0U)) {
        return NOXTLS_RETURN_FAILED;
    }

    if(key->ecc_curve_oid_len == 0U) {
        return NOXTLS_RETURN_BAD_DATA;  /* never silently default to P-256 without explicit curve OID */
    }
    rc = noxtls_x509_ecc_curve_from_oid(key->ecc_curve_oid, key->ecc_curve_oid_len, &curve_type);

    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    rc = noxtls_ecc_key_init(ecc_key, curve_type);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    size = ecc_key->curve->size;
    if(key->ecc_private_key_len > size) {
        (void)noxtls_ecc_key_free(ecc_key);
        return NOXTLS_RETURN_BAD_DATA;
    }
    noxtls_copy_u8((uint8_t *)(void *)(&ecc_key->d[(size - key->ecc_private_key_len)]), (size_t)key->ecc_private_key_len, (const uint8_t *)(const void *)(key->ecc_private_key), (size_t)key->ecc_private_key_len);
    /* SEC 1 v2 Section 3.2.1 / RFC 5915: the private key d must satisfy 1 <= d <= n - 1. */
    if(x509_ecc_scalar_in_range(ecc_key->d, size, ecc_key->curve->n, noxtls_ecc_curve_order_size(ecc_key->curve)) == 0) {
        (void)noxtls_ecc_key_free(ecc_key);
        return NOXTLS_RETURN_BAD_DATA;
    }

    if((key->ecc_public_key != NULL) && (key->ecc_public_key_len > 0U)) {
        if((key->ecc_public_key[0] != 0x04U) || (key->ecc_public_key_len != (1U + (2U * size)))) {
            (void)noxtls_ecc_key_free(ecc_key);
            return NOXTLS_RETURN_BAD_DATA;
        }
        noxtls_copy_u8((uint8_t *)(void *)(ecc_key->Q.x), (size_t)size, (const uint8_t *)(const void *)(&key->ecc_public_key[1U]), (size_t)size);
        noxtls_copy_u8((uint8_t *)(void *)(ecc_key->Q.y), (size_t)size, (const uint8_t *)(const void *)(&key->ecc_public_key[1U + size]), (size_t)size);
        ecc_key->Q.size = size;
        rc = noxtls_ecc_point_validate_public(&ecc_key->Q, ecc_key->curve);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_ecc_key_free(ecc_key);
            return rc;
        }
        /* The embedded SEC1 publicKey must belong to the private scalar (Q == d*G). */
        {
            ecc_point_t derived;
            noxtls_secure_zero(&derived, sizeof(derived));
            rc = noxtls_ecc_point_multiply(&derived, ecc_key->d, &ecc_key->curve->G, ecc_key->curve);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                int q_differs = (noxtls_ct_memcmp(derived.x, ecc_key->Q.x, (size_t)size) != 0) ? 1 : 0;
                if(q_differs == 0) {
                    q_differs = (noxtls_ct_memcmp(derived.y, ecc_key->Q.y, (size_t)size) != 0) ? 1 : 0;
                }
                if(q_differs != 0) {
                    rc = NOXTLS_RETURN_BAD_DATA;
                }
            }
            noxtls_secure_zero(&derived, sizeof(derived));
            if(rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_ecc_key_free(ecc_key);
                return rc;
            }
        }
    } else {
        /* MISRA 15.7: final else path */
        rc = noxtls_ecc_point_multiply(&ecc_key->Q, ecc_key->d, &ecc_key->curve->G, ecc_key->curve);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_ecc_key_free(ecc_key);
            return rc;
        }
        ecc_key->Q.size = size;
    }

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief High-level sign data with X.509 private key; output DER signature.
 *
 * This function signs data with a X.509 private key and outputs a DER signature.
 *
 * @param[in] key The X.509 private key structure to sign.
 * @param[in] key_len The length of the X.509 private key.
 * @param[in] data The data to sign.
 * @param[in] data_len The length of the data to sign.
 * @param[in] hash_algo The hash algorithm to use.
 * @param[out] out_der The output buffer for the DER signature.
 * @param[in] out_max The maximum length of the output buffer.
 * @param[out] out_len The length of the DER signature.
 * @return @see noxtls_return_t
 */
noxtls_return_t noxtls_x509_private_key_sign_data(const uint8_t *key, uint32_t key_len,
    const uint8_t *data, uint32_t data_len, noxtls_hash_algos_t hash_algo,
    uint8_t *out_der, uint32_t out_max, uint32_t *out_len)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    x509_private_key_t pk;
#if NOXTLS_FEATURE_ECDSA
    ecc_key_t ecc_key;
    ecdsa_signature_t sig;
    uint8_t *der_buf = NULL;
    const uint32_t der_buf_size = 256U;
    /* ASN.1 INTEGER encoding: 1 tag + up to 2 length + 1 leading 0x00 sign pad + ECC_MAX_KEY_SIZE. */
    uint8_t r_enc[ECC_MAX_KEY_SIZE + 8U];
    uint8_t s_enc[ECC_MAX_KEY_SIZE + 8U];
    uint32_t r_enc_len = 0U;
    uint32_t s_enc_len = 0U;
    uint32_t seq_len = 0U;
    uint32_t total = 0U;
#endif

    if((key == NULL) || (data == NULL) || (out_der == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    if(out_max < 8U) {
        return NOXTLS_RETURN_FAILED; /* minimum for tiny DER; Ed/ECDSA paths check larger out_max */
    }

    (void)noxtls_x509_private_key_init(&pk);
    rc = noxtls_x509_private_key_parse_der(&pk, key, key_len);

    if(rc != NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_x509_private_key_parse_pem(&pk, key, key_len);
    }

    if(rc != NOXTLS_RETURN_SUCCESS) {
        CERT_DEBUG_PRINT("x509_private_key_sign_data: parse failed rc=%d\n", rc);
        (void)noxtls_x509_private_key_free(&pk);
        return rc;
    }

    if(pk.key_type == X509_PRIVATE_KEY_ECC) {
#if NOXTLS_FEATURE_ECDSA
        rc = noxtls_x509_private_key_to_ecc_key(&pk, &ecc_key);
        (void)noxtls_x509_private_key_free(&pk);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            CERT_DEBUG_PRINT("x509_private_key_sign_data: to_ecc_key failed rc=%d\n", rc);
            return rc;
        }

        noxtls_secure_zero((&sig), sizeof(sig));
        sig.size = ecc_key.curve->size;
        rc = noxtls_ecdsa_sign(&ecc_key, data, data_len, &sig, hash_algo);
        (void)noxtls_ecc_key_free(&ecc_key);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }

        r_enc_len = noxtls_asn1_put_integer(r_enc, sizeof(r_enc), sig.r, sig.size);
        s_enc_len = noxtls_asn1_put_integer(s_enc, sizeof(s_enc), sig.s, sig.size);
        if((r_enc_len == 0U) || (s_enc_len == 0U)) {
            return NOXTLS_RETURN_FAILED;
        }
        seq_len = r_enc_len + s_enc_len;

        der_buf = (uint8_t *)NOXTLS_MALLOC(der_buf_size);
        if(der_buf == NULL) {
            return NOXTLS_RETURN_FAILED;
        }
        if(seq_len > (der_buf_size - 8U)) {
            (void)noxtls_free(der_buf);
            return NOXTLS_RETURN_FAILED;
        }
        noxtls_copy_u8((uint8_t *)(void *)(der_buf), (size_t)r_enc_len, (const uint8_t *)(const void *)(r_enc), (size_t)r_enc_len);
        noxtls_copy_u8((uint8_t *)(void *)(&der_buf[r_enc_len]), (size_t)s_enc_len, (const uint8_t *)(const void *)(s_enc), (size_t)s_enc_len);
        total = noxtls_asn1_put_sequence(out_der, out_max, der_buf, seq_len);
        (void)noxtls_free(der_buf);
        if(total == 0U) {
            return NOXTLS_RETURN_FAILED;
        }
        *out_len = total;
        return NOXTLS_RETURN_SUCCESS;
#else
        /* ECDSA is compiled out of this build. */
        (void)data_len;
        (void)hash_algo;
        (void)noxtls_x509_private_key_free(&pk);
        return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    }

    if(pk.key_type == X509_PRIVATE_KEY_RSA) {
#if NOXTLS_FEATURE_RSA
        /*
         * RSA: PKCS#1 v1.5 signature. The signature is a single big-endian
         * integer of exactly key_bytes; X.509 wraps that raw value in a
         * BIT STRING via the caller (noxtls_asn1_put_bit_string).
         */
        rsa_key_t rsa_key;
        uint32_t sig_len = 0U;

        if(pk.rsa_pss_restricted != 0U) {
            (void)noxtls_x509_private_key_free(&pk);
            return NOXTLS_RETURN_INVALID_ALGORITHM;  /* RFC 4055: no PKCS#1 v1.5 with a PSS key */
        }
        rc = noxtls_x509_private_key_to_rsa_key(&pk, &rsa_key);
        (void)noxtls_x509_private_key_free(&pk);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            CERT_DEBUG_PRINT("x509_private_key_sign_data: to_rsa_key failed rc=%d\n", rc);
            return rc;
        }

        if(out_max < rsa_key.key_bytes) {
            (void)noxtls_rsa_key_free(&rsa_key);
            return NOXTLS_RETURN_FAILED;
        }

        sig_len = out_max;
        rc = noxtls_rsa_sign(&rsa_key, data, data_len, out_der, &sig_len, hash_algo);
        (void)noxtls_rsa_key_free(&rsa_key);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            CERT_DEBUG_PRINT("x509_private_key_sign_data: rsa_sign failed rc=%d\n", rc);
            return rc;
        }
        *out_len = sig_len;
        return NOXTLS_RETURN_SUCCESS;
#else
        /* RSA is compiled out of this build. */
        (void)noxtls_x509_private_key_free(&pk);
        return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    }

#if NOXTLS_FEATURE_ED25519
    if(pk.key_type == X509_PRIVATE_KEY_ED25519) {
        uint32_t slen = 0U;
        const uint8_t *seed = noxtls_x509_private_key_get_eddsa_seed(&pk, &slen);
        (void)hash_algo;
        if((seed == NULL) || (slen != 32U) || (out_max < NOXTLS_ED25519_SIGNATURE_SIZE)) {
            (void)noxtls_x509_private_key_free(&pk);
            return NOXTLS_RETURN_FAILED;
        }
        /* Sign from the key's own seed before freeing it, so no unwiped local copy is left on the stack. */
        rc = noxtls_ed25519_sign(seed, data, data_len, out_der);
        (void)noxtls_x509_private_key_free(&pk);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        *out_len = NOXTLS_ED25519_SIGNATURE_SIZE;
        return NOXTLS_RETURN_SUCCESS;
    }
#endif

#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
    if(pk.key_type == X509_PRIVATE_KEY_ED448) {
        uint32_t slen = 0U;
        const uint8_t *seed = noxtls_x509_private_key_get_eddsa_seed(&pk, &slen);
        (void)hash_algo;
        if((seed == NULL) || (slen != 57U) || (out_max < NOXTLS_ED448_SIGNATURE_SIZE)) {
            (void)noxtls_x509_private_key_free(&pk);
            return NOXTLS_RETURN_FAILED;
        }
        /* Sign from the key's own seed before freeing it, so no unwiped local copy is left on the stack. */
        rc = noxtls_ed448_sign(seed, data, data_len, out_der);
        (void)noxtls_x509_private_key_free(&pk);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        *out_len = NOXTLS_ED448_SIGNATURE_SIZE;
        return NOXTLS_RETURN_SUCCESS;
    }
#endif

#if NOXTLS_FEATURE_ML_DSA
    if(pk.key_type == X509_PRIVATE_KEY_ML_DSA) {
        noxtls_mldsa_param_t param = (noxtls_mldsa_param_t)pk.pqc_param;
        uint32_t sig_max = noxtls_mldsa_signature_len(param);
        uint32_t sig_len = sig_max;
        (void)hash_algo; /* ML-DSA is hash-and-sign internal; caller-supplied digest unused. */
        if(sig_max == 0U || out_max < sig_max ||
           pk.pqc_secret_key == NULL || pk.pqc_secret_key_len == 0U) {
            (void)noxtls_x509_private_key_free(&pk);
            return NOXTLS_RETURN_FAILED;
        }
        rc = noxtls_mldsa_sign(param, pk.pqc_secret_key, data, data_len, out_der, &sig_len);
        (void)noxtls_x509_private_key_free(&pk);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        *out_len = sig_len;
        return NOXTLS_RETURN_SUCCESS;
    }
#endif

#if NOXTLS_FEATURE_SLH_DSA
    if(pk.key_type == X509_PRIVATE_KEY_SLH_DSA) {
        noxtls_slhdsa_param_t param = (noxtls_slhdsa_param_t)pk.pqc_param;
        uint32_t sig_max = noxtls_slhdsa_signature_len(param);
        uint32_t sig_len = sig_max;
        (void)hash_algo;
        if(sig_max == 0U || out_max < sig_max ||
           pk.pqc_secret_key == NULL || pk.pqc_secret_key_len == 0U) {
            (void)noxtls_x509_private_key_free(&pk);
            return NOXTLS_RETURN_FAILED;
        }
        rc = noxtls_slhdsa_sign(param, pk.pqc_secret_key, data, data_len, out_der, &sig_len);
        (void)noxtls_x509_private_key_free(&pk);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        *out_len = sig_len;
        return NOXTLS_RETURN_SUCCESS;
    }
#endif
#if NOXTLS_FEATURE_FALCON
    if(pk.key_type == X509_PRIVATE_KEY_FALCON) {
        noxtls_falcon_param_t param = (noxtls_falcon_param_t)pk.pqc_param;
        uint32_t sig_max = noxtls_falcon_signature_len(param);
        uint32_t sig_len = sig_max;
        (void)hash_algo;
        if(sig_max == 0U || out_max < sig_max ||
           pk.pqc_secret_key == NULL || pk.pqc_secret_key_len == 0U) {
            (void)noxtls_x509_private_key_free(&pk);
            return NOXTLS_RETURN_FAILED;
        }
        rc = noxtls_falcon_sign(param, pk.pqc_secret_key, data, data_len, out_der, &sig_len);
        (void)noxtls_x509_private_key_free(&pk);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        *out_len = sig_len;
        return NOXTLS_RETURN_SUCCESS;
    }
#endif

    CERT_DEBUG_PRINT("x509_private_key_sign_data: key_type=%d (unsupported)\n", pk.key_type);
    (void)noxtls_x509_private_key_free(&pk);
    return NOXTLS_RETURN_FAILED;
}

/**
 * @brief Get the EdDSA seed from a X.509 private key
 *
 * This function gets the EdDSA seed from a X.509 private key.
 *
 * @param[in] key The X.509 private key structure to get the EdDSA seed from.
 * @param[out] out_len The length of the EdDSA seed.
 * @return The EdDSA seed.
 */
const uint8_t *noxtls_x509_private_key_get_eddsa_seed(const x509_private_key_t *key, uint32_t *out_len)
{
    if((key == NULL) || (out_len == NULL)) {
        return NULL;
    }
    *out_len = 0U;
#if NOXTLS_FEATURE_ED25519
    if((key->key_type == X509_PRIVATE_KEY_ED25519) && (key->eddsa_seed != NULL) && (key->eddsa_seed_len == 32U)) {
        *out_len = 32U;
        return key->eddsa_seed;
    }
#endif
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
    if((key->key_type == X509_PRIVATE_KEY_ED448) && (key->eddsa_seed != NULL) && (key->eddsa_seed_len == 57U)) {
        *out_len = 57U;
        return key->eddsa_seed;
    }
#endif
    return NULL;
}

/**
 * @brief Get the PQC secret from a X.509 private key
 *
 * This function gets the PQC secret from a X.509 private key.
 *
 * @param[in] key The X.509 private key structure to get the PQC secret from.
 * @param[out] out_len The length of the PQC secret.
 * @param[out] out_param The parameter set value of the PQC secret.
 * @return The PQC secret as a pointer to the buffer.
 */
const uint8_t *noxtls_x509_private_key_get_pqc_secret(const x509_private_key_t *key, uint32_t *out_len, uint32_t *out_param)
{
    if(out_len != NULL) {
        *out_len = 0U;
    }
    if(out_param != NULL) {
        *out_param = 0;
    }
    if((key == NULL) || (out_len == NULL) || (out_param == NULL)) {
        return NULL;
    }
    if((key->key_type != X509_PRIVATE_KEY_ML_DSA) &&
       (key->key_type != X509_PRIVATE_KEY_SLH_DSA) &&
       (key->key_type != X509_PRIVATE_KEY_FALCON)) {
        return NULL;
    }
    if((key->pqc_secret_key == NULL) || (key->pqc_secret_key_len == 0U)) {
        return NULL;
    }
    *out_len = key->pqc_secret_key_len;
    *out_param = key->pqc_param;
    return key->pqc_secret_key;
}

/**
 * @brief Convert X.509 private key to ECC key structure (legacy wrapper)
 *
 * This function converts a X.509 private key to a ECC key structure.
 *
 * @param[in] key The X.509 private key structure to convert.
 * @param[in] ecc_key The ECC key structure to convert to.
 * @return @see noxtls_return_t
 */
noxtls_return_t x509_private_key_to_ecc_key(const x509_private_key_t *key, void *ecc_key)
{
    if((key == NULL) || (ecc_key == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    return noxtls_x509_private_key_to_ecc_key(key, (ecc_key_t *)ecc_key);
}

/**
 * @brief Print OID in readable format
 *
 * This function prints an OID in readable format.
 *
 * @param[in] label The label to print.
 * @param[in] oid_bytes OID bytes.
 * @param[in] oid_bytes_len OID bytes length.
 */
void noxtls_x509_debug_print_oid(const uint8_t *label, const uint8_t *oid_bytes, uint32_t oid_bytes_len)
{
    if(label != NULL) {
        (void)noxtls_debug_printf((const uint8_t *)"%s: ", label);
    }

    if((oid_bytes == NULL) || (oid_bytes_len == 0U)) {
        (void)noxtls_debug_printf((const uint8_t *)"(empty)\n");
        return;
    }

    /* Print OID in dot notation (oid_bytes_len > 0U guaranteed by check above) */
    {
        /* First two arcs are packed into the first byte (X.690 8.19.4). Computed inline so
         * nothing is stored when noxtls_debug_printf compiles out. */
        (void)noxtls_debug_printf((const uint8_t *)"%u.%u", (uint32_t)oid_bytes[0] / 40U, (uint32_t)oid_bytes[0] % 40U);

        uint32_t oid_arc = 0U;
        uint32_t i = 0U;
        for(i = 1U; i < oid_bytes_len; i += 1U) {
            oid_arc = (oid_arc << 7U) | ((uint32_t)oid_bytes[i] & 0x7FU);
            if((oid_bytes[i] & 0x80U) == 0U) {
                (void)noxtls_debug_printf((const uint8_t *)".%u", oid_arc);
                oid_arc = 0U;
            }
        }
    }
    (void)noxtls_debug_printf((const uint8_t *)"\n");
}

/**
 * @brief Print hex data with formatting
 *
 * This function prints hex data with formatting.
 *
 * @param[in] label The label to print.
 * @param[in] data The data to print.
 * @param[in] len The length of the data.
 * @param[in] verbose The verbose level.
 */
/* NOLINTNEXTLINE(bugprone-easily-swappable-parameters): debug helper preserves existing (label,data,len,verbose) convention. */
void noxtls_x509_debug_print_hex(const uint8_t *label, const uint8_t *data, uint32_t len, uint8_t verbose)
{
    uint32_t i = 0U;

    if(label != NULL) {
        (void)noxtls_debug_printf((const uint8_t *)"%s", label);
    }

    if((data == NULL) || (len == 0U)) {
        (void)noxtls_debug_printf((const uint8_t *)"(empty)\n");
        return;
    }

    if(verbose != 0U) {
        /* Print with line breaks every 16 bytes */
        (void)noxtls_debug_printf((const uint8_t *)" (%u bytes):\n", len);
        for(i = 0U; i < len; i += 1U) {
            if((i > 0U) && ((i % 16U) == 0U)) {
                (void)noxtls_debug_printf((const uint8_t *)"\n    ");
            }
            (void)noxtls_debug_printf((const uint8_t *)"%02x ", data[i]);
        }
        (void)noxtls_debug_printf((const uint8_t *)"\n");
    } else {
        /* Print compact format */
        (void)noxtls_debug_printf((const uint8_t *)" (%u bytes): ", len);
        for(i = 0U; (i < len) && (i < 32U); i += 1U) {
            (void)noxtls_debug_printf((const uint8_t *)"%02x", data[i]);
        }
        if(len > 32U) {
            (void)noxtls_debug_printf((const uint8_t *)"...");
        }
        (void)noxtls_debug_printf((const uint8_t *)"\n");
    }
}

/**
 * @brief Debug print certificate information
 *
 * This function prints certificate information.
 *
 * @param[in] cert The certificate to print.
 * @param[in] verbose The verbose level.
 * @return @see noxtls_return_t
 */
/* cppcheck-suppress constParameterPointer ; public API signature kept for compatibility */
noxtls_return_t noxtls_x509_certificate_debug_print(x509_certificate_t *cert, uint8_t verbose)
{
    /* Printed in place of a distinguished name that cannot be rendered. */
    static const uint8_t dn_not_parsed[] = "(not parsed)";
    uint32_t i = 0U;
    uint8_t dn_text[256];  /* debug-only rendering buffer (DN text is not stored in the certificate) */
    const uint8_t *nb = NULL;
    const uint8_t *na = NULL;
    uint32_t nb_len = 0U;
    uint32_t na_len = 0U;

    if(cert == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    (void)noxtls_debug_printf((const uint8_t *)"\n");
    (void)noxtls_debug_printf((const uint8_t *)"========================================\n");
    (void)noxtls_debug_printf((const uint8_t *)"X.509 Certificate Debug Information\n");
    (void)noxtls_debug_printf((const uint8_t *)"========================================\n\n");

    if(cert->parsed == 0U) {
        (void)noxtls_debug_printf((const uint8_t *)"Status: NOT PARSED\n");
        if(cert->raw_data != NULL) {
            (void)noxtls_debug_printf((const uint8_t *)"Raw data available: %u bytes\n", cert->raw_data_len);
        }
        return NOXTLS_RETURN_FAILED;
    }

    (void)noxtls_debug_printf((const uint8_t *)"Status: PARSED\n\n");

    /* Basic Information */
    (void)noxtls_debug_printf((const uint8_t *)"--- Basic Information ---\n");
    (void)noxtls_debug_printf((const uint8_t *)"Version: %d", cert->version);
    if(cert->version == 0U) {
        (void)noxtls_debug_printf((const uint8_t *)" (v1)");
    } else if(cert->version == 1U) {
        (void)noxtls_debug_printf((const uint8_t *)" (v2)");
    } else if(cert->version == 2U) {
        (void)noxtls_debug_printf((const uint8_t *)" (v3)");
    } else {
         /* MISRA 15.7: no remaining alternative */
     }
    (void)noxtls_debug_printf((const uint8_t *)"\n");

    (void)noxtls_debug_printf((const uint8_t *)"Raw Data Length: %u bytes\n", cert->raw_data_len);
    (void)noxtls_debug_printf((const uint8_t *)"\n");

    /* Serial Number */
    (void)noxtls_debug_printf((const uint8_t *)"--- Serial Number ---\n");
    noxtls_x509_debug_print_hex(NULL, cert->serial_number, cert->serial_number_len, verbose);
    (void)noxtls_debug_printf((const uint8_t *)"\n");

    /* Signature Algorithm */
    (void)noxtls_debug_printf((const uint8_t *)"--- Signature Algorithm ---\n");
    noxtls_x509_debug_print_oid(NULL, cert->signature_algorithm_oid, cert->signature_algorithm_oid_len);
    (void)noxtls_debug_printf((const uint8_t *)"\n");

    /* Issuer */
    (void)noxtls_debug_printf((const uint8_t *)"--- Issuer ---\n");
    if((noxtls_x509_certificate_get_issuer_dn(cert, dn_text, (uint32_t)sizeof(dn_text)) != NOXTLS_RETURN_SUCCESS) ||
       (dn_text[0] == 0U)) {
        noxtls_copy_u8(dn_text, sizeof(dn_text), dn_not_parsed, sizeof(dn_not_parsed));
    }
    (void)noxtls_debug_printf((const uint8_t *)"Distinguished Name: %s\n", dn_text);
    noxtls_x509_debug_print_hex(NULL, cert->issuer, cert->issuer_len, verbose);
    (void)noxtls_debug_printf((const uint8_t *)"\n");

    /* Validity */
    (void)noxtls_debug_printf((const uint8_t *)"--- Validity ---\n");
    (void)noxtls_x509_certificate_get_validity_raw(cert, &nb, &nb_len, &na, &na_len);
    (void)noxtls_debug_printf((const uint8_t *)"Not Before: ");
    for(i = 0U; i < nb_len; i += 1U) {
        (void)noxtls_debug_printf((const uint8_t *)"%c", nb[i]);
    }
    (void)noxtls_debug_printf((const uint8_t *)"\n");

    (void)noxtls_debug_printf((const uint8_t *)"Not After: ");
    for(i = 0U; i < na_len; i += 1U) {
        (void)noxtls_debug_printf((const uint8_t *)"%c", na[i]);
    }
    (void)noxtls_debug_printf((const uint8_t *)"\n");
    (void)noxtls_debug_printf((const uint8_t *)"\n");

    /* Subject */
    (void)noxtls_debug_printf((const uint8_t *)"--- Subject ---\n");
    if((noxtls_x509_certificate_get_subject_dn(cert, dn_text, (uint32_t)sizeof(dn_text)) != NOXTLS_RETURN_SUCCESS) ||
       (dn_text[0] == 0U)) {
        noxtls_copy_u8(dn_text, sizeof(dn_text), dn_not_parsed, sizeof(dn_not_parsed));
    }
    (void)noxtls_debug_printf((const uint8_t *)"Distinguished Name: %s\n", dn_text);
    noxtls_x509_debug_print_hex(NULL, cert->subject, cert->subject_len, verbose);
    (void)noxtls_debug_printf((const uint8_t *)"\n");

    /* Public Key Information */
    (void)noxtls_debug_printf((const uint8_t *)"--- Public Key Information ---\n");
    noxtls_x509_debug_print_oid(NULL, cert->public_key_algorithm_oid, cert->public_key_algorithm_oid_len);

    if(cert->rsa_modulus != NULL) {
        (void)noxtls_debug_printf((const uint8_t *)"Key Type: RSA\n");
        noxtls_x509_debug_print_hex(NULL, cert->rsa_modulus, cert->rsa_modulus_len, verbose);
        noxtls_x509_debug_print_hex(NULL, cert->rsa_exponent, cert->rsa_exponent_len, verbose);
        (void)noxtls_debug_printf((const uint8_t *)"Key Size: %u bits\n", cert->rsa_modulus_len * 8U);
    } else if(cert->ecc_public_key != NULL) {
        (void)noxtls_debug_printf((const uint8_t *)"Key Type: ECC\n");
        noxtls_x509_debug_print_oid(NULL, cert->ecc_curve_oid, cert->ecc_curve_oid_len);
        noxtls_x509_debug_print_hex(NULL, cert->ecc_public_key, cert->ecc_public_key_len, verbose);
    } else {
        (void)noxtls_debug_printf((const uint8_t *)"Key Type: Unknown\n");
        noxtls_x509_debug_print_hex(NULL, cert->public_key, cert->public_key_len, verbose);
    }
    (void)noxtls_debug_printf((const uint8_t *)"\n");

    /* Extensions (v3) */
    if((cert->version >= 2U) && (cert->extensions != NULL)) {
        (void)noxtls_debug_printf((const uint8_t *)"--- Extensions (v3) ---\n");
        noxtls_x509_debug_print_hex(NULL, cert->extensions, cert->extensions_len, verbose);
        (void)noxtls_debug_printf((const uint8_t *)"\n");
    }

    /* Signature */
    (void)noxtls_debug_printf((const uint8_t *)"--- Signature ---\n");
    if(cert->signature != NULL) {
        noxtls_x509_debug_print_hex(NULL, cert->signature, cert->signature_len, verbose);
    } else {
        /* MISRA 15.7: intentional empty final else */
        (void)0;
    }
    (void)noxtls_debug_printf((const uint8_t *)"\n");

    /* Raw Data (if verbose) */
    if((verbose != 0U) && (cert->raw_data != NULL)) {
        (void)noxtls_debug_printf((const uint8_t *)"--- Raw Certificate Data ---\n");
        noxtls_x509_debug_print_hex(NULL, cert->raw_data, cert->raw_data_len, 1);
        (void)noxtls_debug_printf((const uint8_t *)"\n");
    }

    (void)noxtls_debug_printf((const uint8_t *)"========================================\n");
    (void)noxtls_debug_printf((const uint8_t *)"\n");

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Debug print private key information
 *
 * This function prints private key information.
 *
 * @param[in] key The private key to print.
 * @param[in] verbose The verbose level.
 * @return @see noxtls_return_t
 */
/* cppcheck-suppress constParameterPointer ; public API signature kept for compatibility */
noxtls_return_t noxtls_x509_private_key_debug_print(x509_private_key_t *key, uint8_t verbose)
{
    if(key == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    (void)noxtls_debug_printf((const uint8_t *)"\n");
    (void)noxtls_debug_printf((const uint8_t *)"========================================\n");
    (void)noxtls_debug_printf((const uint8_t *)"X.509 Private Key Debug Information\n");
    (void)noxtls_debug_printf((const uint8_t *)"========================================\n\n");

    if(key->parsed == 0) {
        (void)noxtls_debug_printf((const uint8_t *)"Status: NOT PARSED\n");
        if(key->raw_data != NULL) {
            (void)noxtls_debug_printf((const uint8_t *)"Raw data available: %u bytes\n", key->raw_data_len);
        }
        return NOXTLS_RETURN_FAILED;
    }

    (void)noxtls_debug_printf((const uint8_t *)"Status: PARSED\n\n");

    /* Key Type and Format */
    (void)noxtls_debug_printf((const uint8_t *)"--- Key Information ---\n");
    if(key->key_type == X509_PRIVATE_KEY_RSA) {
        (void)noxtls_debug_printf((const uint8_t *)"Key Type: RSA\n");
    } else if(key->key_type == X509_PRIVATE_KEY_ECC) {
        (void)noxtls_debug_printf((const uint8_t *)"Key Type: ECC\n");
    } else if(key->key_type == X509_PRIVATE_KEY_ED25519) {
        (void)noxtls_debug_printf((const uint8_t *)"Key Type: Ed25519\n");
    } else if(key->key_type == X509_PRIVATE_KEY_ED448) {
        (void)noxtls_debug_printf((const uint8_t *)"Key Type: Ed448\n");
    } else {
        /* MISRA 15.7: intentional empty final else */
        (void)0;
    }

    if(key->format == X509_PRIVATE_KEY_FORMAT_PKCS1) {
        (void)noxtls_debug_printf((const uint8_t *)"Format: PKCS#1\n");
    } else if(key->format == X509_PRIVATE_KEY_FORMAT_PKCS8) {
        (void)noxtls_debug_printf((const uint8_t *)"Format: PKCS#8\n");
    } else if(key->format == X509_PRIVATE_KEY_FORMAT_SEC1) {
        (void)noxtls_debug_printf((const uint8_t *)"Format: SEC1\n");
    } else {
        /* MISRA 15.7: intentional empty final else */
        (void)0;
    }

    (void)noxtls_debug_printf((const uint8_t *)"Encrypted: %s\n", (key->encrypted != 0) ? "YES" : "NO");
    (void)noxtls_debug_printf((const uint8_t *)"Raw Data Length: %u bytes\n", key->raw_data_len);
    (void)noxtls_debug_printf((const uint8_t *)"\n");

    if(key->key_type == X509_PRIVATE_KEY_RSA) {
        (void)noxtls_debug_printf((const uint8_t *)"--- RSA Private Key Components ---\n");

        if(key->rsa_modulus != NULL) {
            noxtls_x509_debug_print_hex(NULL, key->rsa_modulus, key->rsa_modulus_len, verbose);
            (void)noxtls_debug_printf((const uint8_t *)"Key Size: %u bits\n", key->rsa_modulus_len * 8U);
        }

        if(key->rsa_public_exponent != NULL) {
            noxtls_x509_debug_print_hex(NULL, key->rsa_public_exponent, key->rsa_public_exponent_len, verbose);
        }

        if(key->rsa_private_exponent != NULL) {
            (void)noxtls_debug_printf((const uint8_t *)"Private Exponent: [REDACTED (%u bytes)]\n", key->rsa_private_exponent_len);
        }

        if(key->rsa_prime1 != NULL) {
            (void)noxtls_debug_printf((const uint8_t *)"Prime 1: [REDACTED (%u bytes)]\n", key->rsa_prime1_len);
        }

        if(key->rsa_prime2 != NULL) {
            (void)noxtls_debug_printf((const uint8_t *)"Prime 2: [REDACTED (%u bytes)]\n", key->rsa_prime2_len);
        }

        if(key->rsa_exponent1 != NULL) {
            (void)noxtls_debug_printf((const uint8_t *)"Exponent 1: [REDACTED (%u bytes)]\n", key->rsa_exponent1_len);
        }

        if(key->rsa_exponent2 != NULL) {
            (void)noxtls_debug_printf((const uint8_t *)"Exponent 2: [REDACTED (%u bytes)]\n", key->rsa_exponent2_len);
        }

        if(key->rsa_coefficient != NULL) {
            (void)noxtls_debug_printf((const uint8_t *)"Coefficient: [REDACTED (%u bytes)]\n", key->rsa_coefficient_len);
        }

    } else if(key->key_type == X509_PRIVATE_KEY_ECC) {
        (void)noxtls_debug_printf((const uint8_t *)"--- ECC Private Key Components ---\n");

        if(key->ecc_private_key != NULL) {
            (void)noxtls_debug_printf((const uint8_t *)"ECC Private Scalar: [REDACTED (%u bytes)]\n", key->ecc_private_key_len);
        }

        if(key->ecc_curve_oid_len > 0U) {
            noxtls_x509_debug_print_oid(NULL, key->ecc_curve_oid, key->ecc_curve_oid_len);
        }

        if(key->ecc_public_key != NULL) {
            noxtls_x509_debug_print_hex(NULL, key->ecc_public_key, key->ecc_public_key_len, verbose);
        }
    } else if((key->key_type == X509_PRIVATE_KEY_ED25519) || (key->key_type == X509_PRIVATE_KEY_ED448)) {
        (void)noxtls_debug_printf((const uint8_t *)"--- EdDSA private key (RFC 8410 seed) ---\n");
        if(key->eddsa_seed != NULL) {
            (void)noxtls_debug_printf((const uint8_t *)"EdDSA Seed: [REDACTED (%u bytes)]\n", key->eddsa_seed_len);
        }
    } else {
         /* MISRA 15.7: no remaining alternative */
     }

    (void)noxtls_debug_printf((const uint8_t *)"\n");

    /* Encryption Info */
    if(key->encrypted != 0) {
        (void)noxtls_debug_printf((const uint8_t *)"--- Encryption Information ---\n");
        noxtls_x509_debug_print_oid(NULL, key->encryption_algorithm_oid, key->encryption_algorithm_oid_len);
        (void)noxtls_debug_printf((const uint8_t *)"Use noxtls_x509_private_key_parse_der_with_password or parse_pem_with_password to decrypt.\n");
        (void)noxtls_debug_printf((const uint8_t *)"\n");
    }

    /* Raw Data (if verbose): redact unencrypted private key bytes */
    if((verbose != 0U) && (key->raw_data != NULL)) {
        (void)noxtls_debug_printf((const uint8_t *)"--- Raw Private Key Data ---\n");
        (void)noxtls_debug_printf((const uint8_t *)"[REDACTED (%u bytes)]\n\n", key->raw_data_len);
    }

    (void)noxtls_debug_printf((const uint8_t *)"========================================\n");
    (void)noxtls_debug_printf((const uint8_t *)"\n");

    return NOXTLS_RETURN_SUCCESS;
}

/* ------------------------------------------------------------------------- */
/* Public ASN.1 DER parse API (asn1.h): wrappers over the readers above       */
/* ------------------------------------------------------------------------- */

/**
 * @brief Handle ASN.1 cursor Initialize.
 *
 * @param[in,out] cursor ASN.1 DER cursor.
 * @param[in] der Input data buffer.
 * @param[in] der_len Length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_asn1_cursor_init(noxtls_asn1_cursor_t *cursor, const uint8_t *der, uint32_t der_len)
{
    if((cursor == NULL) || (der == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    cursor->ptr = der;
    cursor->end = &der[der_len];
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Octets left at this level (0 when @p cursor is NULL or exhausted).
 *
 * @param[in] cursor ASN.1 DER cursor.
 * @return Computed length or value, or 0 on error.
 */
uint32_t noxtls_asn1_remaining(const noxtls_asn1_cursor_t *cursor)
{
    if((cursor == NULL) || (cursor->ptr == NULL)) {
        return 0U;
    }
    return (uint32_t)x509_bytes_remaining(cursor->ptr, cursor->end);
}

/**
 * @brief Tag octet (class, constructed bit and number) of the next element, without consuming it.
 *
 * @param[in] cursor ASN.1 DER cursor.
 * @param[out] tag Tag.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_asn1_peek_tag(const noxtls_asn1_cursor_t *cursor, uint8_t *tag)
{
    if((cursor == NULL) || (tag == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(noxtls_asn1_remaining(cursor) == 0U) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    *tag = cursor->ptr[0];
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Next element of any tag; @p value / @p value_len are its contents.
 *
 * @param[in,out] cursor ASN.1 DER cursor.
 * @param[out] tag Tag.
 * @param[out] value Value.
 * @param[in,out] value_len Value length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_asn1_get_tlv(noxtls_asn1_cursor_t *cursor, uint8_t *tag,
                                    const uint8_t **value, uint32_t *value_len)
{
    const uint8_t *p = NULL;

    if((cursor == NULL) || (cursor->ptr == NULL) || (tag == NULL) || (value == NULL) || (value_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    p = cursor->ptr;
    /* Multi-octet tag numbers are not supported. */
    if((noxtls_asn1_remaining(cursor) < 2U) || ((p[0] & 0x1FU) == 0x1FU)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(asn1_get_any_tlv(&p, cursor->end, tag, value, value_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    cursor->ptr = p;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Next element, which must carry the tag octet @p expected_tag (e.g. 0xA0 for [0] EXPLICIT).
 *
 * @param[in,out] cursor ASN.1 DER cursor.
 * @param[in] expected_tag Expected tag.
 * @param[out] value Value.
 * @param[in,out] value_len Value length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_asn1_get_expected(noxtls_asn1_cursor_t *cursor, uint8_t expected_tag,
                                         const uint8_t **value, uint32_t *value_len)
{
    uint8_t tag = 0U;

    if((noxtls_asn1_remaining(cursor) != 0U) && (cursor->ptr[0] != expected_tag)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    return noxtls_asn1_get_tlv(cursor, &tag, value, value_len);
}

/**
 * @brief Enter a constructed element with tag @p expected_tag.
 * @internal
 *
 * @param[in,out] cursor ASN.1 DER cursor.
 * @param[in] expected_tag Expected tag.
 * @param[in,out] child Child ASN.1 DER cursor receiving nested contents.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509_asn1_enter(noxtls_asn1_cursor_t *cursor, uint8_t expected_tag,
                                       noxtls_asn1_cursor_t *child)
{
    const uint8_t *value = NULL;
    uint32_t value_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_NULL;

    if(child != NULL) {
        rc = noxtls_asn1_get_expected(cursor, expected_tag, &value, &value_len);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            child->ptr = value;
            child->end = &value[value_len];
        }
    }
    return rc;
}

/**
 * @brief Enter a SEQUENCE / SET: @p child covers its contents; iterate until noxtls_asn1_remaining() is 0.
 *
 * @param[in,out] cursor ASN.1 DER cursor.
 * @param[in,out] child Child ASN.1 DER cursor receiving nested contents.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_asn1_get_sequence(noxtls_asn1_cursor_t *cursor, noxtls_asn1_cursor_t *child)
{
    return x509_asn1_enter(cursor, 0x30U, child);
}

/**
 * @brief Retrieve ASN.1 set.
 *
 * @param[in,out] cursor ASN.1 DER cursor.
 * @param[in,out] child Child ASN.1 DER cursor receiving nested contents.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_asn1_get_set(noxtls_asn1_cursor_t *cursor, noxtls_asn1_cursor_t *child)
{
    return x509_asn1_enter(cursor, 0x31U, child);
}

/**
 * @brief INTEGER contents: big-endian two's complement, minimal (a positive value may start with 0x00).
 *
 * @param[in,out] cursor ASN.1 DER cursor.
 * @param[out] value Value.
 * @param[in,out] value_len Value length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_asn1_get_integer(noxtls_asn1_cursor_t *cursor, const uint8_t **value, uint32_t *value_len)
{
    noxtls_asn1_cursor_t next;
    const uint8_t *v = NULL;
    uint32_t n = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_NULL;

    if((cursor == NULL) || (value == NULL) || (value_len == NULL)) {
        return rc;
    }
    next = *cursor;
    rc = noxtls_asn1_get_expected(&next, 0x02U, &v, &n);
    if((rc == NOXTLS_RETURN_SUCCESS) &&
       ((n == 0U) || ((n > 1U) && (((v[0] == 0x00U) && ((v[1] & 0x80U) == 0U)) ||
                                  ((v[0] == 0xFFU) && ((v[1] & 0x80U) != 0U)))))) {
        rc = NOXTLS_RETURN_BAD_DATA;
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        *cursor = next;
        *value = v;
        *value_len = n;
    }
    return rc;
}

/**
 * @brief Non-negative INTEGER that fits 32 bits.
 *
 * @param[in,out] cursor ASN.1 DER cursor.
 * @param[in,out] value Value.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_asn1_get_uint32(noxtls_asn1_cursor_t *cursor, uint32_t *value)
{
    noxtls_asn1_cursor_t next;
    const uint8_t *v = NULL;
    uint32_t n = 0U;
    uint32_t out = 0U;
    uint32_t i = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_NULL;

    if((cursor == NULL) || (value == NULL)) {
        return rc;
    }
    next = *cursor;
    rc = noxtls_asn1_get_integer(&next, &v, &n);
    if((rc == NOXTLS_RETURN_SUCCESS) &&
       (((v[0] & 0x80U) != 0U) || (n > 5U) || ((n == 5U) && (v[0] != 0U)))) {
        rc = NOXTLS_RETURN_BAD_DATA;
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        for(i = 0U; i < n; i += 1U) {
            out = (out << 8U) | (uint32_t)v[i];
        }
        *cursor = next;
        *value = out;
    }
    return rc;
}

/**
 * @brief Retrieve ASN.1 boolean.
 *
 * @param[in,out] cursor ASN.1 DER cursor.
 * @param[in,out] value Value.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_asn1_get_boolean(noxtls_asn1_cursor_t *cursor, int *value)
{
    const uint8_t *p = NULL;

    if((cursor == NULL) || (value == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(noxtls_asn1_remaining(cursor) == 0U) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    p = cursor->ptr;
    if(asn1_get_boolean(&p, cursor->end, value) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    cursor->ptr = p;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief OBJECT IDENTIFIER contents (1..32 octets).
 *
 * @param[in,out] cursor ASN.1 DER cursor.
 * @param[out] oid OID.
 * @param[in,out] oid_len OID length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_asn1_get_oid(noxtls_asn1_cursor_t *cursor, const uint8_t **oid, uint32_t *oid_len)
{
    const uint8_t *p = NULL;

    if((cursor == NULL) || (oid == NULL) || (oid_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(noxtls_asn1_remaining(cursor) == 0U) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    p = cursor->ptr;
    if(asn1_get_oid_span(&p, cursor->end, oid, oid_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    cursor->ptr = p;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief BIT STRING: @p data excludes the unused-bits octet, whose value (0..7) goes to @p unused_bits.
 *
 * @param[in,out] cursor ASN.1 DER cursor.
 * @param[in,out] data Input data buffer.
 * @param[in,out] data_len Length of the buffer in bytes.
 * @param[in,out] unused_bits Unused bits.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_asn1_get_bit_string(noxtls_asn1_cursor_t *cursor, const uint8_t **data,
                                           uint32_t *data_len, uint8_t *unused_bits)
{
    noxtls_asn1_cursor_t next;
    const uint8_t *v = NULL;
    uint32_t n = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_NULL;

    if((cursor == NULL) || (data == NULL) || (data_len == NULL) || (unused_bits == NULL)) {
        return rc;
    }
    next = *cursor;
    rc = noxtls_asn1_get_expected(&next, 0x03U, &v, &n);
    /* DER: 0..7 unused bits, none when there are no data octets, and the unused bits are zero. */
    if((rc == NOXTLS_RETURN_SUCCESS) &&
       ((n == 0U) || (v[0] > 7U) || ((n == 1U) && (v[0] != 0U)) ||
        ((n > 1U) && (((uint32_t)v[n - 1U] & ((1UL << v[0]) - 1UL)) != 0U)))) {
        rc = NOXTLS_RETURN_BAD_DATA;
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        *cursor = next;
        *unused_bits = v[0];
        *data = &v[1];
        *data_len = n - 1U;
    }
    return rc;
}

/**
 * @brief Retrieve ASN.1 octet string.
 *
 * @param[in,out] cursor ASN.1 DER cursor.
 * @param[in,out] data Input data buffer.
 * @param[in,out] data_len Length of the buffer in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_asn1_get_octet_string(noxtls_asn1_cursor_t *cursor, const uint8_t **data,
                                             uint32_t *data_len)
{
    if((data == NULL) || (data_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    return noxtls_asn1_get_expected(cursor, 0x04U, data, data_len);
}

/**
 * @brief UTCTime or GeneralizedTime as seconds since the Unix epoch.
 *
 * @param[in,out] cursor ASN.1 DER cursor.
 * @param[in,out] epoch_seconds Epoch seconds.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_asn1_get_time(noxtls_asn1_cursor_t *cursor, int64_t *epoch_seconds)
{
    noxtls_asn1_cursor_t next;
    const uint8_t *v = NULL;
    uint32_t n = 0U;
    uint8_t tag = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_NULL;

    if((cursor == NULL) || (epoch_seconds == NULL)) {
        return rc;
    }
    next = *cursor;
    rc = noxtls_asn1_get_tlv(&next, &tag, &v, &n);
    if((rc == NOXTLS_RETURN_SUCCESS) &&
       (!(((tag == 0x17U) && ((n == 13U) || (n == 17U))) || ((tag == 0x18U) && (n >= 15U))))) {
        rc = NOXTLS_RETURN_BAD_DATA;
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = (x509_asn1_time_to_epoch(v, n, epoch_seconds) == NOXTLS_RETURN_SUCCESS) ?
             NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_BAD_DATA;
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        *cursor = next;
    }
    return rc;
}

/* ------------------------------------------------------------------------- */
/* Standalone public keys (noxtls_keys.h)                                     */
/* ------------------------------------------------------------------------- */

/**
 * @brief Fill type/param of @p key from a parsed SPKI held in @p cert.
 * @internal
 *
 * @param[in] cert X.509 certificate structure.
 * @param[in,out] key Key.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509_public_key_classify(const x509_certificate_t *cert, noxtls_public_key_t *key)
{
    static const uint8_t oid_rsa[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x01U };
    static const uint8_t oid_ec[] = { 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x02U, 0x01U };
    const uint8_t *oid = cert->public_key_algorithm_oid;
    const uint32_t oid_len = (uint32_t)cert->public_key_algorithm_oid_len;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if(cert->rsa_modulus != NULL) {
        key->type = (oid_equal(oid, oid_len, oid_rsa, (uint32_t)sizeof(oid_rsa)) != 0) ?
                    NOXTLS_KEY_TYPE_RSA : NOXTLS_KEY_TYPE_RSA_PSS;
        key->rsa_n = cert->rsa_modulus;
        key->rsa_n_len = cert->rsa_modulus_len;
        key->rsa_e = cert->rsa_exponent;
        key->rsa_e_len = cert->rsa_exponent_len;
    } else if(oid_equal(oid, oid_len, oid_ec, (uint32_t)sizeof(oid_ec)) != 0) {
        ecc_curve_t curve = NOXTLS_ECC_SECP256R1;
        noxtls_return_t curve_rc = NOXTLS_RETURN_NOT_SUPPORTED;
        if(cert->ecc_curve_oid_len != 0U) {
            curve_rc = noxtls_x509_ecc_curve_from_oid(cert->ecc_curve_oid, cert->ecc_curve_oid_len, &curve);
        }
        if(curve_rc != NOXTLS_RETURN_SUCCESS) {
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
        } else {
            key->type = NOXTLS_KEY_TYPE_EC;
            key->param = (uint32_t)curve;
        }
    } else if(cert->has_ed25519 != 0U) {
        key->type = NOXTLS_KEY_TYPE_ED25519;
    } else if(cert->has_ed448 != 0U) {
        key->type = NOXTLS_KEY_TYPE_ED448;
    } else if((oid_len == 3U) && (oid[0] == 0x2BU) && (oid[1] == 0x65U) && (oid[2] == 0x6EU) &&
              (key->key_len == 32U)) {
        key->type = NOXTLS_KEY_TYPE_X25519;
    } else if((oid_len == 3U) && (oid[0] == 0x2BU) && (oid[1] == 0x65U) && (oid[2] == 0x6FU) &&
              (key->key_len == 56U)) {
        key->type = NOXTLS_KEY_TYPE_X448;
#if NOXTLS_FEATURE_ML_DSA
    } else if(cert->has_mldsa != 0U) {
        key->type = NOXTLS_KEY_TYPE_ML_DSA;
        key->param = (uint32_t)cert->mldsa_param;
#endif
#if NOXTLS_FEATURE_ML_KEM
    } else if(cert->has_mlkem != 0U) {
        key->type = NOXTLS_KEY_TYPE_ML_KEM;
        key->param = (uint32_t)cert->mlkem_param;
#endif
#if NOXTLS_FEATURE_SLH_DSA
    } else if(cert->has_slhdsa != 0U) {
        key->type = NOXTLS_KEY_TYPE_SLH_DSA;
        key->param = (uint32_t)cert->slhdsa_param;
#endif
#if NOXTLS_FEATURE_FALCON
    } else if(cert->has_falcon != 0U) {
        key->type = NOXTLS_KEY_TYPE_FALCON;
        key->param = (uint32_t)cert->falcon_param;
#endif
    } else {
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
    }
    return rc;
}

/**
 * @brief Parse the owned DER of @p key: PKCS#1 RSAPublicKey or SubjectPublicKeyInfo.
 * @internal
 *
 * @param[in,out] key Key.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509_public_key_parse_owned(noxtls_public_key_t *key)
{
    const uint8_t *p = key->der;
    const uint8_t *end = &key->der[key->der_len];
    const uint8_t *seq = NULL;
    uint32_t seq_len = 0U;
    x509_certificate_t *cert = NULL;
    noxtls_return_t rc = NOXTLS_RETURN_BAD_DATA;

    if((asn1_get_tlv_span(&p, end, 0x30U, &seq, &seq_len) != NOXTLS_RETURN_SUCCESS) ||
       ((uintptr_t)p != (uintptr_t)end) || (seq_len == 0U)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(seq[0] == 0x02U) {
        /* RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER } */
        p = seq;
        rc = asn1_get_integer_span(&p, end, &key->rsa_n, &key->rsa_n_len);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = asn1_get_integer_span(&p, end, &key->rsa_e, &key->rsa_e_len);
        }
        if((rc != NOXTLS_RETURN_SUCCESS) ||
           ((uintptr_t)p != (uintptr_t)end) || ((key->rsa_n[0] & 0x80U) != 0U) ||
           ((key->rsa_e[0] & 0x80U) != 0U)) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        key->type = NOXTLS_KEY_TYPE_RSA;
        key->key = key->der;
        key->key_len = key->der_len;
        return NOXTLS_RETURN_SUCCESS;
    }

    cert = (x509_certificate_t*)NOXTLS_CALLOC(1U, sizeof(x509_certificate_t));
    if(cert == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    rc = x509_parse_spki(cert, seq, seq_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        key->key = cert->public_key;
        key->key_len = cert->public_key_len;
        rc = x509_public_key_classify(cert, key);
    }
    (void)noxtls_free(cert);
    return rc;
}

/** Longest SubjectPublicKeyInfo accepted (the largest supported post-quantum keys). */
#define X509_MAX_SPKI_SIZE 8192U

/**
 * @brief Parse a SubjectPublicKeyInfo or a PKCS#1 RSAPublicKey (detected from the encoding). @p key is overwritten; it must be zeroed or already freed.
 *
 * @param[in,out] key Key.
 * @param[in] der Input data buffer.
 * @param[in] der_len Length in bytes.
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_NOT_SUPPORTED for an unknown or compiled-out algorithm or curve; NOXTLS_RETURN_BAD_DATA / NOXTLS_RETURN_CERT_PARSE_FAILED for malformed input (including an EC point that is not on its curve).
 */
noxtls_return_t noxtls_public_key_parse_der(noxtls_public_key_t *key, const uint8_t *der, uint32_t der_len)
{
    noxtls_return_t rc = NOXTLS_RETURN_NULL;

    if((key == NULL) || (der == NULL)) {
        return rc;
    }
    noxtls_secure_zero(key, sizeof(*key));
    if((der_len == 0U) || (der_len > X509_MAX_SPKI_SIZE)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    key->der = (uint8_t*)NOXTLS_MALLOC(der_len);
    if(key->der == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    noxtls_copy_u8(key->der, (size_t)der_len, der, (size_t)der_len);
    key->der_len = der_len;
    rc = x509_public_key_parse_owned(key);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_public_key_free(key);
    }
    return rc;
}

/**
 * @brief As noxtls_public_key_parse_der() on the first "PUBLIC KEY", "RSA PUBLIC KEY" or "EC PUBLIC KEY" PEM block.
 *
 * @param[in,out] key Key.
 * @param[in] pem Input data buffer.
 * @param[in] pem_len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_public_key_parse_pem(noxtls_public_key_t *key, const uint8_t *pem, uint32_t pem_len)
{
    static const uint8_t label_spki[] = "PUBLIC KEY";
    static const uint8_t label_rsa[] = "RSA PUBLIC KEY";
    static const uint8_t label_ec[] = "EC PUBLIC KEY";
    noxtls_pem_block_t block;
    uint32_t offset = 0U;
    uint8_t *der = NULL;
    uint32_t der_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_NULL;

    if((key == NULL) || (pem == NULL)) {
        return rc;
    }
    noxtls_secure_zero(key, sizeof(*key));
    do {
        rc = noxtls_pem_next(pem, pem_len, &offset, &block);
    } while((rc == NOXTLS_RETURN_SUCCESS) && (noxtls_pem_label_is(&block, label_spki) == 0) &&
            (noxtls_pem_label_is(&block, label_rsa) == 0) && (noxtls_pem_label_is(&block, label_ec) == 0));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if((block.body_len == 0U) || (block.body_len > (X509_MAX_SPKI_SIZE * 2U))) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    der = (uint8_t*)NOXTLS_MALLOC(block.body_len);
    if(der == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    rc = noxtls_pem_decode(&block, der, block.body_len, &der_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_public_key_parse_der(key, der, der_len);
    }
    (void)noxtls_free(der);
    return rc;
}

/**
 * @brief Handle public key Release.
 *
 * @param[in,out] key Key.
 */
void noxtls_public_key_free(noxtls_public_key_t *key)
{
    if(key != NULL) {
        (void)noxtls_free(key->der);
        noxtls_secure_zero(key, sizeof(*key));
    }
}

/**
 * @brief Build a public-only rsa_key_t (NOXTLS_KEY_TYPE_RSA or _RSA_PSS); free with noxtls_rsa_key_free().
 *
 * @param[in] key Key.
 * @param[in,out] rsa RSA.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_public_key_to_rsa_key(const noxtls_public_key_t *key, rsa_key_t *rsa)
{
#if NOXTLS_FEATURE_RSA
    const uint8_t *n = NULL;
    uint32_t n_len = 0U;
    rsa_key_size_t key_size = RSA_2048_BIT;
    noxtls_return_t rc = NOXTLS_RETURN_NULL;

    if((key == NULL) || (rsa == NULL)) {
        return rc;
    }
    if(((key->type != NOXTLS_KEY_TYPE_RSA) && (key->type != NOXTLS_KEY_TYPE_RSA_PSS)) || (key->rsa_n == NULL)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    n = key->rsa_n;
    n_len = key->rsa_n_len;
    while((n_len > 0U) && (n[0] == 0U)) {
        n = &n[1];
        n_len -= 1U;
    }
    rc = x509_rsa_key_size(n_len, &key_size);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_rsa_key_init_public(rsa, key_size, n, n_len, key->rsa_e, key->rsa_e_len);
    }
    return rc;
#else
    (void)key;
    (void)rsa;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @brief Build an ecc_key_t holding the public point; free with noxtls_ecc_key_free().
 *
 * @param[in] key Key.
 * @param[in,out] ecc ECC.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_public_key_to_ecc_key(const noxtls_public_key_t *key, ecc_key_t *ecc)
{
#if NOXTLS_FEATURE_ECC
    uint32_t coord = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_NULL;

    if((key == NULL) || (ecc == NULL)) {
        return rc;
    }
    if((key->type != NOXTLS_KEY_TYPE_EC) || (key->key == NULL) || (key->key_len < 3U) || (key->key[0] != 0x04U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    coord = (key->key_len - 1U) / 2U;
    rc = noxtls_ecc_key_init(ecc, (ecc_curve_t)key->param);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        if((ecc->curve == NULL) || (coord != ecc->curve->size) || (coord > (uint32_t)sizeof(ecc->Q.x))) {
            (void)noxtls_ecc_key_free(ecc);
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        noxtls_copy_u8(ecc->Q.x, sizeof(ecc->Q.x), &key->key[1], (size_t)coord);
        noxtls_copy_u8(ecc->Q.y, sizeof(ecc->Q.y), &key->key[1U + coord], (size_t)coord);
        ecc->Q.size = coord;
    }
    return rc;
#else
    (void)key;
    (void)ecc;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/* ------------------------------------------------------------------------- */
/* PEM certificate bundles                                                    */
/* ------------------------------------------------------------------------- */

/**
 * @brief Append every certificate of a PEM bundle ("CERTIFICATE" and "X509 CERTIFICATE" blocks; other blocks and surrounding text are skipped) to @p chain.
 *
 * @param[in,out] chain Initialized chain.
 * @param[in] pem Input data buffer.
 * @param[in] pem_len Length of the input data in bytes.
 * @param[out] added Certificates appended (may be NULL).
 * @param[out] failed Certificate blocks that could not be decoded or parsed (may be NULL).
 * @return NOXTLS_RETURN_SUCCESS when at least one certificate was added and none failed; NOXTLS_RETURN_CERT_PARSE_FAILED when any failed (the others stay in @p chain) or the bundle holds no certificate; NOXTLS_RETURN_BAD_DATA for a block without END line; NOXTLS_RETURN_NOT_ENOUGH_MEMORY.
 */
noxtls_return_t noxtls_x509_certificate_chain_add_pem(x509_certificate_chain_t *chain, const uint8_t *pem,
                                                      uint32_t pem_len, uint32_t *added, uint32_t *failed)
{
    static const uint8_t label_cert[] = "CERTIFICATE";
    static const uint8_t label_x509[] = "X509 CERTIFICATE";
    noxtls_pem_block_t block;
    uint32_t offset = 0U;
    uint32_t ok = 0U;
    uint32_t bad = 0U;
    noxtls_return_t scan = NOXTLS_RETURN_SUCCESS;

    if(added != NULL) {
        *added = 0U;
    }
    if(failed != NULL) {
        *failed = 0U;
    }
    if((chain == NULL) || (pem == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    while(scan == NOXTLS_RETURN_SUCCESS) {
        uint8_t *der = NULL;
        uint32_t der_len = 0U;
        noxtls_return_t rc = NOXTLS_RETURN_CERT_PARSE_FAILED;

        scan = noxtls_pem_next(pem, pem_len, &offset, &block);
        if((scan != NOXTLS_RETURN_SUCCESS) ||
           ((noxtls_pem_label_is(&block, label_cert) == 0) && (noxtls_pem_label_is(&block, label_x509) == 0))) {
            continue;
        }
        if((block.body_len != 0U) && (block.body_len <= X509_MAX_CERT_PEM_SIZE)) {
            der = (uint8_t*)NOXTLS_MALLOC(block.body_len);
            if(der == NULL) {
                return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            }
            rc = noxtls_pem_decode(&block, der, block.body_len, &der_len);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                rc = noxtls_x509_certificate_chain_add_der(chain, der, der_len);
            }
            (void)noxtls_free(der);
        }
        if(rc == NOXTLS_RETURN_NOT_ENOUGH_MEMORY) {
            return rc;
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            ok += 1U;
        } else {
            bad += 1U;
        }
        if(added != NULL) {
            *added = ok;
        }
        if(failed != NULL) {
            *failed = bad;
        }
    }
    if(scan == NOXTLS_RETURN_BAD_DATA) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    return ((bad == 0U) && (ok != 0U)) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_CERT_PARSE_FAILED;
}

/**
 * @brief Replace the global trust store with the certificates of a PEM CA bundle. Unparsable certificates are counted in @p failed and left out; the store is changed only when at least one certificate was loaded. Return values as noxtls_x509_certificate_chain_add_pem().
 *
 * @param[in] pem Input data buffer.
 * @param[in] pem_len Length of the input data in bytes.
 * @param[out] added Added.
 * @param[out] failed Failed.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_trust_store_set_pem(const uint8_t *pem, uint32_t pem_len,
                                                uint32_t *added, uint32_t *failed)
{
    x509_certificate_chain_t chain;
    uint32_t ok = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(added != NULL) {
        *added = 0U;
    }
    if(failed != NULL) {
        *failed = 0U;
    }
    if(pem == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    rc = noxtls_x509_certificate_chain_init(&chain);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = noxtls_x509_certificate_chain_add_pem(&chain, pem, pem_len, &ok, failed);
    if(added != NULL) {
        *added = ok;
    }
    if((ok != 0U) && (rc != NOXTLS_RETURN_NOT_ENOUGH_MEMORY) && (rc != NOXTLS_RETURN_BAD_DATA)) {
        noxtls_return_t set_rc = noxtls_x509_trust_store_set(&chain);
        if(set_rc != NOXTLS_RETURN_SUCCESS) {
            rc = set_rc;
        }
    }
    (void)noxtls_x509_certificate_chain_free(&chain);
    return rc;
}

#if NOXTLS_FEATURE_KEY_WRITE
/**
 * @brief Describe a parsed private key for writing. RSA components are converted into @p rsa, which the caller releases with noxtls_rsa_key_free() when material->rsa is non-NULL; the other pointers reference @p key, which must outlive @p material.
 *
 * @param[in] key Key.
 * @param[in,out] rsa RSA.
 * @param[in,out] material Material.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_key_material_from_private_key(const x509_private_key_t *key, rsa_key_t *rsa,
                                                     noxtls_key_material_t *material)
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if((key == NULL) || (rsa == NULL) || (material == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    noxtls_secure_zero(material, sizeof(*material));
    if(key->key_type == X509_PRIVATE_KEY_RSA) {
        rc = noxtls_x509_private_key_to_rsa_key(key, rsa);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            material->type = NOXTLS_KEY_TYPE_RSA;
            material->rsa = rsa;
        }
    } else if(key->key_type == X509_PRIVATE_KEY_ECC) {
        ecc_curve_t curve = NOXTLS_ECC_SECP256R1;
        noxtls_return_t curve_rc = NOXTLS_RETURN_NOT_SUPPORTED;
        if(key->ecc_curve_oid_len != 0U) {
            curve_rc = noxtls_x509_ecc_curve_from_oid(key->ecc_curve_oid, key->ecc_curve_oid_len, &curve);
        }
        if(curve_rc != NOXTLS_RETURN_SUCCESS) {
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
        } else {
            material->type = NOXTLS_KEY_TYPE_EC;
            material->param = (uint32_t)curve;
            material->priv = key->ecc_private_key;
            material->priv_len = key->ecc_private_key_len;
            material->pub = key->ecc_public_key;
            material->pub_len = key->ecc_public_key_len;
        }
    } else if((key->key_type == X509_PRIVATE_KEY_ED25519) || (key->key_type == X509_PRIVATE_KEY_ED448) ||
              (key->key_type == X509_PRIVATE_KEY_X25519) || (key->key_type == X509_PRIVATE_KEY_X448)) {
        material->type = (key->key_type == X509_PRIVATE_KEY_ED25519) ? NOXTLS_KEY_TYPE_ED25519 :
                         ((key->key_type == X509_PRIVATE_KEY_ED448) ? NOXTLS_KEY_TYPE_ED448 :
                          ((key->key_type == X509_PRIVATE_KEY_X25519) ? NOXTLS_KEY_TYPE_X25519 :
                           NOXTLS_KEY_TYPE_X448));
        material->priv = key->eddsa_seed;
        material->priv_len = key->eddsa_seed_len;
    } else if((key->key_type == X509_PRIVATE_KEY_ML_DSA) || (key->key_type == X509_PRIVATE_KEY_SLH_DSA) ||
              (key->key_type == X509_PRIVATE_KEY_FALCON)) {
        material->type = (key->key_type == X509_PRIVATE_KEY_ML_DSA) ? NOXTLS_KEY_TYPE_ML_DSA :
                         ((key->key_type == X509_PRIVATE_KEY_SLH_DSA) ? NOXTLS_KEY_TYPE_SLH_DSA :
                          NOXTLS_KEY_TYPE_FALCON);
        material->param = key->pqc_param;
        material->priv = key->pqc_secret_key;
        material->priv_len = key->pqc_secret_key_len;
    } else {
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
    }
    return rc;
}
#endif /* NOXTLS_FEATURE_KEY_WRITE */

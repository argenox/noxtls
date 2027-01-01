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
* File:    noxtls_dtls13_stateless.c
* Summary: DTLS 1.3 stateless HelloRetryRequest and second-ClientHello binder check
*
* A server that keeps no state for a first ClientHello answers it with a HelloRetryRequest
* that carries a cookie (RFC 9147 Section 5.1; RFC 8446 Sections 4.1.4 and 4.2.2). The
* second ClientHello returns the cookie; the transcript then starts with
* message_hash(ClientHello1) followed by the HelloRetryRequest (RFC 8446 Section 4.4.1).
* The HelloRetryRequest is a deterministic function of the echoed legacy_session_id, the
* cookie, the cipher suite and the group, so it is rebuilt from the second ClientHello
* instead of being stored. Nothing here allocates or touches a connection context.
*
*****************************************************************************/

#include <stdint.h>

#include "noxtls_common.h"
#include "noxtls_ct.h"
#include "noxtls_tls_common.h"
#include "noxtls_dtls_common.h"
#include "noxtls_tls13.h"
#include "noxtls_tls13_psk.h"
#include "noxtls_dtls13_stateless.h"
#include "mdigest/noxtls_hash.h"
#include "mdigest/sha256/noxtls_sha256.h"
#include "mac/noxtls_hmac.h"

#if NOXTLS_FEATURE_DTLS

/* RFC 8446 Section 4.1.3: ServerHello.random of a HelloRetryRequest, SHA-256("HelloRetryRequest"). */
static const uint8_t s_dtls13_hrr_random[32] = {
    0xCFU, 0x21U, 0xADU, 0x74U, 0xE5U, 0x9AU, 0x61U, 0x11U,
    0xBEU, 0x1DU, 0x8CU, 0x02U, 0x1EU, 0x65U, 0xB8U, 0x91U,
    0xC2U, 0xA2U, 0x11U, 0x16U, 0x7AU, 0xBBU, 0x8CU, 0x5EU,
    0x07U, 0x9EU, 0x09U, 0xE2U, 0xC8U, 0xA8U, 0x33U, 0x9CU
};

/* Offsets inside a ClientHello body, RFC 8446 Section 4.1.2 and RFC 9147 Section 5.3. */
#define ST_CH_RANDOM_OFFSET     2U
#define ST_CH_SESSION_ID_OFFSET 34U
/* Smallest ClientHello body: version, random, empty session_id, empty legacy_cookie, one
 * suite, one compression method and an extension block length. */
#define ST_CH_BODY_MIN          (2U + 32U + 1U + 1U + 2U + 2U + 1U + 1U + 2U)

/**
 * @brief Handle stateless DTLS 1.3 16-bit.
 * @internal
 *
 * @param[in] p P.
 * @return Computed value.
 */
static uint16_t st_u16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8U) | (uint16_t)p[1]);
}

/**
 * @brief Handle stateless DTLS 1.3 24-bit.
 * @internal
 *
 * @param[in] p P.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t st_u24(const uint8_t *p)
{
    return ((uint32_t)p[0] << 16U) | ((uint32_t)p[1] << 8U) | (uint32_t)p[2];
}

/**
 * @brief Handle stateless DTLS 1.3 48-bit.
 * @internal
 *
 * @param[in] p P.
 * @return Computed value.
 */
static uint64_t st_u48(const uint8_t *p)
{
    uint64_t v = 0U;
    uint32_t i;

    for(i = 0U; i < 6U; i += 1U) {
        v = (v << 8U) | (uint64_t)p[i];
    }
    return v;
}

/**
 * @brief Encode and write stateless DTLS 1.3 16-bit.
 * @internal
 *
 * @param[in,out] p P.
 * @param[in] v V.
 */
static void st_put_u16(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 8U) & 0xFFU);
    p[1] = (uint8_t)(v & 0xFFU);
}

/**
 * @brief Encode and write stateless DTLS 1.3 48-bit.
 * @internal
 *
 * @param[in,out] p P.
 * @param[in] v V.
 */
static void st_put_u48(uint8_t *p, uint64_t v)
{
    uint64_t rest = v;
    uint32_t i;

    for(i = 6U; i > 0U; i -= 1U) {
        p[i - 1U] = (uint8_t)(rest & 0xFFU);
        rest >>= 8U;
    }
}

/**
 * @brief Encode and write stateless DTLS 1.3 24-bit.
 * @internal
 *
 * @param[in,out] p P.
 * @param[in] v V.
 */
static void st_put_u24(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 16U) & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
    p[2] = (uint8_t)(v & 0xFFU);
}

/**
 * @brief 1 when @p cipher_suite is a TLS 1.3 suite whose hash is SHA-256 (RFC 8446 Appendix B.4).
 *
 * @param[in] cipher_suite TLS cipher suite identifier.
 * @return Computed value.
 */
uint8_t dtls13_suite_is_sha256(uint16_t cipher_suite)
{
    return ((cipher_suite == TLS_CIPHER_SUITE_AES_128_GCM_SHA256) ||
            (cipher_suite == TLS_CIPHER_SUITE_CHACHA20_POLY1305_SHA256) ||
            (cipher_suite == TLS_CIPHER_SUITE_AES_128_CCM_SHA256) ||
            (cipher_suite == TLS_CIPHER_SUITE_AES_128_CCM_8_SHA256)) ? 1U : 0U;
}

/**
 * @brief Write the synthetic message_hash handshake message for the 32-byte @p ch1_hash into the 36 bytes at @p out, RFC 8446 Section 4.4.1.
 *
 * @param[in] ch1_hash Ch1 hash.
 * @param[out] out Output buffer.
 */
void dtls13_message_hash(const uint8_t *ch1_hash, uint8_t *out)
{
    out[0] = TLS_HANDSHAKE_MESSAGE_HASH;
    st_put_u24(&out[1], 32U);
    noxtls_copy_u8(&out[4], 32U, ch1_hash, 32U);
}

/**
 * @brief Check the record and handshake headers of a datagram that must hold exactly one epoch-0 record with one unfragmented ClientHello (RFC 9147 Sections 4 and 5.2); the body is not parsed.
 * @internal
 *
 * @param[in] dgram Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @param[out] body ClientHello body, @p body_len its length.
 * @param[in,out] body_len Body length.
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_BAD_DATA.
 */
static noxtls_return_t st_client_hello_record(const uint8_t *dgram, uint32_t len,
                                              const uint8_t **body, uint32_t *body_len)
{
    const uint8_t *hs;
    uint32_t record_len;
    uint32_t msg_len;
    uint16_t version;

    if(len < (DTLS_RECORD_HEADER_SIZE + DTLS_HANDSHAKE_HEADER_SIZE)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    /* RFC 9147 Section 4: DTLSPlaintext, epoch 0; the first ClientHello may use 0xFEFF. */
    version = st_u16(&dgram[DTLS_RECORD_VERSION_OFFSET]);
    if((dgram[DTLS_RECORD_TYPE_OFFSET] != TLS_RECORD_HANDSHAKE) ||
       ((version != DTLS_1_3_LEGACY_RECORD_VERSION) && (version != 0xFEFFU)) ||
       (st_u16(&dgram[DTLS_RECORD_EPOCH_OFFSET]) != 0U)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    record_len = (uint32_t)st_u16(&dgram[DTLS_RECORD_LENGTH_OFFSET]);
    if((DTLS_RECORD_HEADER_SIZE + record_len) != len) {
        return NOXTLS_RETURN_BAD_DATA;  /* exactly one record */
    }
    hs = &dgram[DTLS_RECORD_HEADER_SIZE];
    msg_len = st_u24(&hs[DTLS_HANDSHAKE_LENGTH_OFFSET]);
    if((hs[DTLS_HANDSHAKE_TYPE_OFFSET] != TLS_HANDSHAKE_CLIENT_HELLO) ||
       (st_u24(&hs[DTLS_HANDSHAKE_FRAGMENT_OFFSET]) != 0U) ||
       (st_u24(&hs[DTLS_HANDSHAKE_FRAGMENT_LEN_OFFSET]) != msg_len) ||
       ((DTLS_HANDSHAKE_HEADER_SIZE + msg_len) != record_len)) {
        return NOXTLS_RETURN_BAD_DATA;  /* exactly one unfragmented ClientHello */
    }
    *body = &hs[DTLS_HANDSHAKE_BODY_OFFSET];
    *body_len = msg_len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Parse a datagram that must hold exactly one epoch-0, unfragmented ClientHello record (RFC 9147 Sections 4 and 5.2). Every length is checked; the legacy_cookie must be empty (RFC 9147 Section 5.1).
 *
 * @param[in] dgram Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @param[in,out] view View.
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_INVALID_PARAM for NULL; NOXTLS_RETURN_BAD_DATA.
 */
noxtls_return_t dtls13_parse_client_hello_datagram(const uint8_t *dgram, uint32_t len, dtls13_ch_view_t *view)
{
    const uint8_t *body = NULL;
    uint32_t msg_len = 0U;
    uint32_t off;
    uint8_t sid_len;
    uint16_t suites_len;
    uint16_t exts_len;
    uint32_t p;
    noxtls_return_t rc;

    if((dgram == NULL) || (view == NULL)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    noxtls_secure_zero(view, sizeof(*view));
    rc = st_client_hello_record(dgram, len, &body, &msg_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    if((msg_len < ST_CH_BODY_MIN) || (st_u16(body) != DTLS_1_3_LEGACY_RECORD_VERSION)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    sid_len = body[ST_CH_SESSION_ID_OFFSET];
    off = ST_CH_SESSION_ID_OFFSET + 1U;
    if((sid_len > TLS_SESSION_ID_MAX_LEN) || ((off + (uint32_t)sid_len + 1U) > msg_len)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    view->session_id = &body[off];
    view->session_id_len = sid_len;
    off += (uint32_t)sid_len;
    /* RFC 9147 Section 5.1: a DTLS 1.3 ClientHello has an empty legacy_cookie. */
    if(body[off] != 0U) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    off += 1U;
    if((off + 2U) > msg_len) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    suites_len = st_u16(&body[off]);
    off += 2U;
    if((suites_len == 0U) || ((suites_len & 1U) != 0U) || ((off + (uint32_t)suites_len + 2U) > msg_len)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    view->suites = &body[off];
    view->suites_len = suites_len;
    off += (uint32_t)suites_len;
    /* RFC 8446 Section 4.1.2: exactly one compression method, null. */
    if((body[off] != 1U) || (body[off + 1U] != 0U)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    off += 2U;
    if((off + 2U) > msg_len) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    exts_len = st_u16(&body[off]);
    off += 2U;
    if((off + (uint32_t)exts_len) != msg_len) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    view->exts = &body[off];
    view->exts_len = exts_len;
    {
        uint16_t seen_types[64];
        uint32_t seen_count = 0U;
        uint8_t has_dtls13_version = 0U;
        p = 0U;
        while(p < (uint32_t)exts_len) {
            uint16_t ext_type;
            uint32_t ext_len;
            uint32_t j;
            if((p + 4U) > (uint32_t)exts_len) {
                return NOXTLS_RETURN_BAD_DATA;
            }
            ext_type = st_u16(&view->exts[p]);
            ext_len = (uint32_t)st_u16(&view->exts[p + 2U]);
            p += 4U;
            if((p + ext_len) > (uint32_t)exts_len) {
                return NOXTLS_RETURN_BAD_DATA;
            }
            /* RFC 8446 Section 4.2: duplicate extensions in a ClientHello are forbidden. */
            if(seen_count >= 64U) {
                return NOXTLS_RETURN_BAD_DATA;
            }
            for(j = 0U; j < seen_count; j += 1U) {
                if(seen_types[j] == ext_type) {
                    return NOXTLS_RETURN_BAD_DATA;
                }
            }
            seen_types[seen_count] = ext_type;
            seen_count += 1U;
            /* RFC 9147 Section 5.1: DTLS 1.3 ClientHello MUST offer 0xFEFC in supported_versions. */
            if(ext_type == TLS_EXTENSION_SUPPORTED_VERSIONS) {
                uint32_t vlen;
                uint32_t vi;
                if(ext_len < 3U) {
                    return NOXTLS_RETURN_BAD_DATA;
                }
                vlen = (uint32_t)view->exts[p];
                if((vlen < 2U) || ((vlen & 1U) != 0U) || ((1U + vlen) != ext_len)) {
                    return NOXTLS_RETURN_BAD_DATA;
                }
                for(vi = 1U; (vi + 2U) <= ext_len; vi += 2U) {
                    if(st_u16(&view->exts[p + vi]) == DTLS_VERSION_1_3) {
                        has_dtls13_version = 1U;
                    }
                }
            }
            p += ext_len;
        }
        if(has_dtls13_version == 0U) {
            return NOXTLS_RETURN_BAD_DATA;
        }
    }
    view->record_seq = st_u48(&dgram[DTLS_RECORD_SEQUENCE_OFFSET]);
    view->message_seq = st_u16(&dgram[DTLS_RECORD_HEADER_SIZE + DTLS_HANDSHAKE_MESSAGE_SEQ_OFFSET]);
    view->body = body;
    view->body_len = msg_len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Find extension @p type in a parsed ClientHello.
 *
 * @param[in] view View.
 * @param[in] type Type.
 * @param[in,out] data Input data buffer.
 * @param[in,out] data_len Length of the buffer in bytes.
 * @return NOXTLS_RETURN_SUCCESS with @p data / @p data_len; NOXTLS_RETURN_FAILED when absent.
 */
noxtls_return_t dtls13_ch_find_extension(const dtls13_ch_view_t *view, uint16_t type,
                                         const uint8_t **data, uint16_t *data_len)
{
    uint32_t p = 0U;

    if((view == NULL) || (view->exts == NULL) || (data == NULL) || (data_len == NULL)) {
        return NOXTLS_RETURN_FAILED;
    }
    while((p + 4U) <= (uint32_t)view->exts_len) {
        uint16_t ext_type = st_u16(&view->exts[p]);
        uint16_t ext_len = st_u16(&view->exts[p + 2U]);
        p += 4U;
        if((p + (uint32_t)ext_len) > (uint32_t)view->exts_len) {
            return NOXTLS_RETURN_FAILED;
        }
        if(ext_type == type) {
            *data = &view->exts[p];
            *data_len = ext_len;
            return NOXTLS_RETURN_SUCCESS;
        }
        p += (uint32_t)ext_len;
    }
    return NOXTLS_RETURN_FAILED;
}

/**
 * @brief Cookie of the cookie extension of a (second) ClientHello (RFC 8446 Section 4.2.2).
 *
 * @param[in] view View.
 * @param[out] cookie Cookie.
 * @param[in,out] cookie_len Cookie length.
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_BAD_DATA when absent or malformed.
 */
noxtls_return_t dtls13_ch_cookie(const dtls13_ch_view_t *view, const uint8_t **cookie, uint16_t *cookie_len)
{
    const uint8_t *data = NULL;
    uint16_t data_len = 0U;
    uint16_t len;

    if(dtls13_ch_find_extension(view, TLS_EXTENSION_COOKIE, &data, &data_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    /* RFC 8446 Section 4.2.2: opaque cookie<1..2^16-1>. */
    if(data_len < 3U) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    len = st_u16(data);
    if((len == 0U) || (((uint32_t)len + 2U) != (uint32_t)data_len) || (len > NOXTLS_DTLS13_STATELESS_COOKIE_MAX)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    *cookie = &data[2];
    *cookie_len = len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief 1 when @p suite is in the ClientHello's cipher_suites.
 * @internal
 *
 * @param[in] view View.
 * @param[in] suite Suite.
 * @return Computed value.
 */
static uint8_t st_ch_offers_suite(const dtls13_ch_view_t *view, uint16_t suite)
{
    uint32_t i;

    for(i = 0U; (i + 2U) <= (uint32_t)view->suites_len; i += 2U) {
        if(st_u16(&view->suites[i]) == suite) {
            return 1U;
        }
    }
    return 0U;
}

/**
 * @brief Walk the key_share extension, RFC 8446 Section 4.2.8.
 * @internal
 *
 * @param[in] view View.
 * @param[in] group IANA TLS named group identifier.
 * @param[out] entries Number of KeyShareEntry values.
 * @param[out] has_group 1 when one of them is for @p group.
 * @return NOXTLS_RETURN_SUCCESS (also when absent: 0 entries); NOXTLS_RETURN_BAD_DATA.
 */
static noxtls_return_t st_ch_key_shares(const dtls13_ch_view_t *view, uint16_t group,
                                        uint32_t *entries, uint8_t *has_group)
{
    const uint8_t *data = NULL;
    uint16_t data_len = 0U;
    uint32_t p = 2U;

    *entries = 0U;
    *has_group = 0U;
    if(dtls13_ch_find_extension(view, TLS_EXTENSION_KEY_SHARE, &data, &data_len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if((data_len < 2U) || (((uint32_t)st_u16(data) + 2U) != (uint32_t)data_len)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    while(p < (uint32_t)data_len) {
        uint32_t kex_len;
        if((p + 4U) > (uint32_t)data_len) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        kex_len = (uint32_t)st_u16(&data[p + 2U]);
        if((kex_len == 0U) || ((p + 4U + kex_len) > (uint32_t)data_len)) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        if(st_u16(&data[p]) == group) {
            *has_group = 1U;
        }
        *entries += 1U;
        p += 4U + kex_len;
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief 1 when the ClientHello's supported_groups lists @p group (RFC 8446 Section 4.2.7).
 * @internal
 *
 * @param[in] view View.
 * @param[in] group IANA TLS named group identifier.
 * @return Computed value.
 */
static uint8_t st_ch_lists_group(const dtls13_ch_view_t *view, uint16_t group)
{
    const uint8_t *data = NULL;
    uint16_t data_len = 0U;
    uint32_t i;

    if(dtls13_ch_find_extension(view, TLS_EXTENSION_SUPPORTED_GROUPS, &data, &data_len) != NOXTLS_RETURN_SUCCESS) {
        return 0U;
    }
    if((data_len < 2U) || (((uint32_t)st_u16(data) + 2U) != (uint32_t)data_len)) {
        return 0U;
    }
    for(i = 2U; (i + 2U) <= (uint32_t)data_len; i += 2U) {
        if(st_u16(&data[i]) == group) {
            return 1U;
        }
    }
    return 0U;
}

/**
 * @brief Check the stateless HelloRetryRequest parameters against a second ClientHello: the suite is a SHA-256 TLS 1.3 suite that CH2 offers and, with a @p group, CH2 carries exactly one KeyShareEntry for it (RFC 8446 Sections 4.1.2 and 4.1.4).
 *
 * @param[in] view View.
 * @param[in] cipher_suite TLS cipher suite identifier.
 * @param[in] group IANA TLS named group identifier.
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_INVALID_PARAM for a suite that is not a SHA-256 TLS 1.3 suite; NOXTLS_RETURN_BAD_DATA when CH2 contradicts them.
 */
noxtls_return_t dtls13_ch2_check_hrr_params(const dtls13_ch_view_t *view, uint16_t cipher_suite, uint16_t group)
{
    uint32_t entries = 0U;
    uint8_t has_group = 0U;

    if((view == NULL) || (dtls13_suite_is_sha256(cipher_suite) == 0U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    /* RFC 8446 Section 4.1.2: the second ClientHello keeps the cipher suites. */
    if(st_ch_offers_suite(view, cipher_suite) == 0U) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(group != 0U) {
        /* RFC 8446 Section 4.1.2: one KeyShareEntry for the group the HelloRetryRequest named. */
        if((st_ch_key_shares(view, group, &entries, &has_group) != NOXTLS_RETURN_SUCCESS) ||
           (entries != 1U) || (has_group == 0U)) {
            return NOXTLS_RETURN_BAD_DATA;
        }
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Build the HelloRetryRequest handshake message (TLS 1.3 four-byte header, as it enters the transcript): legacy_version DTLS 1.2, the HelloRetryRequest random, the echoed legacy_session_id, @p cipher_suite, supported_versions DTLS 1.3, key_share(@p group) when @p group is not 0, and the cookie (RFC 8446 Sections 4.1.3 and 4.1.4).
 *
 * @param[in] session_id Session id.
 * @param[in] session_id_len Session id length.
 * @param[in] cipher_suite TLS cipher suite identifier.
 * @param[in] group IANA TLS named group identifier.
 * @param[in] cookie Cookie.
 * @param[in] cookie_len Cookie length.
 * @param[out] out Output buffer.
 * @param[in] cap Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_BUFFER_TOO_SMALL (*out_len = size needed).
 */
noxtls_return_t dtls13_build_hrr_message(const uint8_t *session_id, uint8_t session_id_len,
                                         uint16_t cipher_suite, uint16_t group,
                                         const uint8_t *cookie, uint16_t cookie_len,
                                         uint8_t *out, uint32_t cap, uint32_t *out_len)
{
    uint32_t need;
    uint32_t off = 0U;

    if((out_len == NULL) || (cookie == NULL) || ((session_id == NULL) && (session_id_len != 0U)) ||
       (session_id_len > TLS_SESSION_ID_MAX_LEN)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    need = 4U + 2U + 32U + 1U + (uint32_t)session_id_len + 2U + 1U + 2U + 6U +
           ((group != 0U) ? 6U : 0U) + 6U + (uint32_t)cookie_len;
    *out_len = need;
    if((out == NULL) || (cap < need)) {
        return NOXTLS_RETURN_BUFFER_TOO_SMALL;
    }
    out[off] = TLS_HANDSHAKE_SERVER_HELLO;
    st_put_u24(&out[off + 1U], need - 4U);
    off += 4U;
    st_put_u16(&out[off], DTLS_VERSION_1_2);  /* legacy_version */
    off += 2U;
    noxtls_copy_u8(&out[off], 32U, s_dtls13_hrr_random, 32U);
    off += 32U;
    out[off] = session_id_len;
    off += 1U;
    if(session_id_len > 0U) {
        noxtls_copy_u8(&out[off], (size_t)session_id_len, session_id, (size_t)session_id_len);
        off += (uint32_t)session_id_len;
    }
    st_put_u16(&out[off], (uint32_t)cipher_suite);
    off += 2U;
    out[off] = 0U;  /* legacy_compression_method */
    off += 1U;
    st_put_u16(&out[off], need - off - 2U);
    off += 2U;
    /* Extension order as in the NoxTLS stateful HelloRetryRequest. */
    st_put_u16(&out[off], (uint32_t)TLS_EXTENSION_SUPPORTED_VERSIONS);
    st_put_u16(&out[off + 2U], 2U);
    st_put_u16(&out[off + 4U], DTLS_VERSION_1_3);
    off += 6U;
    if(group != 0U) {
        st_put_u16(&out[off], (uint32_t)TLS_EXTENSION_KEY_SHARE);
        st_put_u16(&out[off + 2U], 2U);
        st_put_u16(&out[off + 4U], (uint32_t)group);
        off += 6U;
    }
    st_put_u16(&out[off], (uint32_t)TLS_EXTENSION_COOKIE);
    st_put_u16(&out[off + 2U], (uint32_t)cookie_len + 2U);
    st_put_u16(&out[off + 4U], (uint32_t)cookie_len);
    off += 6U;
    noxtls_copy_u8(&out[off], (size_t)cookie_len, cookie, (size_t)cookie_len);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief N3a. Build a complete epoch-0 HelloRetryRequest datagram for the ClientHello datagram @p ch1 without any context (RFC 9147 Section 5.1; RFC 8446 Sections 4.1.4 and 4.2.2). The message echoes legacy_session_id, selects @p cipher_suite (a SHA-256 TLS 1.3 suite that CH1 offers), carries a key_share for @p group when it is not 0 (a group CH1 lists in supported_groups without a share, RFC 8446 Section 4.2.8) and the @p cookie extension. The record reuses CH1's record sequence number and the handshake message CH1's message_seq. noxtls_dtls13_ch2_binder_check() and noxtls_dtls13_accept_after_stateless_hrr() rebuild the same message from the second ClientHello with the same @p cipher_suite and @p group.
 *
 * @param[in] ch1 Datagram holding exactly one unfragmented ClientHello record.
 * @param[in] ch1_len Ch1 length.
 * @param[in] cookie Cookie.
 * @param[in] cookie_len Cookie length.
 * @param[in] cipher_suite TLS cipher suite identifier.
 * @param[in] group IANA TLS named group identifier.
 * @param[out] out Datagram; NOXTLS_DTLS13_STATELESS_HRR_MAX(cookie_len) bytes always suffice.
 * @param[in] cap Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_INVALID_PARAM for a NULL pointer, an empty or too long cookie, or a suite or group that CH1 does not allow; NOXTLS_RETURN_BAD_DATA for a malformed CH1; NOXTLS_RETURN_BUFFER_TOO_SMALL when @p cap is short (*out_len is then the size needed). The cookie is the only thing that proves the second ClientHello comes from the address that received this message, and the library does not check it on this path. The application must make it (1) bind the client's transport address (IP address and port), (2) expire after a short time, and (3) be authenticated with a key only the server holds, so that it cannot be forged or replayed from another address. It should also bind the hash of ClientHello1, which the second step needs. noxtls_dtls13_cookie_build() and noxtls_dtls13_cookie_check() do all of this.
 */
noxtls_return_t noxtls_dtls13_stateless_hrr(const uint8_t *ch1, uint32_t ch1_len,
                                            const uint8_t *cookie, uint16_t cookie_len,
                                            uint16_t cipher_suite, uint16_t group,
                                            uint8_t *out, uint32_t cap, uint32_t *out_len)
{
    dtls13_ch_view_t view;
    uint32_t msg_len = 0U;
    uint32_t total;
    uint32_t body_len;
    noxtls_return_t rc;

    if((ch1 == NULL) || (cookie == NULL) || (out == NULL) || (out_len == NULL) ||
       (cookie_len == 0U) || (cookie_len > NOXTLS_DTLS13_STATELESS_COOKIE_MAX) ||
       (dtls13_suite_is_sha256(cipher_suite) == 0U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    rc = dtls13_parse_client_hello_datagram(ch1, ch1_len, &view);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    if(st_ch_offers_suite(&view, cipher_suite) == 0U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(group != 0U) {
        uint32_t entries = 0U;
        uint8_t has_group = 0U;
        rc = st_ch_key_shares(&view, group, &entries, &has_group);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        /* RFC 8446 Section 4.2.8: a group the client supports and sent no share for. */
        const uint8_t listed = st_ch_lists_group(&view, group);
        if((has_group != 0U) || (listed == 0U)) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
    }
    (void)dtls13_build_hrr_message(view.session_id, view.session_id_len, cipher_suite, group,
                                   cookie, cookie_len, NULL, 0U, &msg_len);
    /* Record header, then the 12-byte DTLS handshake header in place of the 4-byte one. */
    total = DTLS_RECORD_HEADER_SIZE + 8U + msg_len;
    *out_len = total;
    if(cap < total) {
        return NOXTLS_RETURN_BUFFER_TOO_SMALL;
    }
    rc = dtls13_build_hrr_message(view.session_id, view.session_id_len, cipher_suite, group, cookie, cookie_len,
                                  &out[DTLS_RECORD_HEADER_SIZE + 8U], cap - (DTLS_RECORD_HEADER_SIZE + 8U), &msg_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    body_len = msg_len - 4U;
    /* RFC 9147 Section 4: epoch 0 DTLSPlaintext with CH1's record sequence number. */
    out[DTLS_RECORD_TYPE_OFFSET] = TLS_RECORD_HANDSHAKE;
    st_put_u16(&out[DTLS_RECORD_VERSION_OFFSET], DTLS_1_3_LEGACY_RECORD_VERSION);
    st_put_u16(&out[DTLS_RECORD_EPOCH_OFFSET], 0U);
    st_put_u48(&out[DTLS_RECORD_SEQUENCE_OFFSET], view.record_seq);
    st_put_u16(&out[DTLS_RECORD_LENGTH_OFFSET], DTLS_HANDSHAKE_HEADER_SIZE + body_len);
    /* RFC 9147 Section 5.2: one unfragmented message with CH1's message_seq. */
    out[DTLS_RECORD_HEADER_SIZE + DTLS_HANDSHAKE_TYPE_OFFSET] = TLS_HANDSHAKE_SERVER_HELLO;
    st_put_u24(&out[DTLS_RECORD_HEADER_SIZE + DTLS_HANDSHAKE_LENGTH_OFFSET], body_len);
    st_put_u16(&out[DTLS_RECORD_HEADER_SIZE + DTLS_HANDSHAKE_MESSAGE_SEQ_OFFSET], (uint32_t)view.message_seq);
    st_put_u24(&out[DTLS_RECORD_HEADER_SIZE + DTLS_HANDSHAKE_FRAGMENT_OFFSET], 0U);
    st_put_u24(&out[DTLS_RECORD_HEADER_SIZE + DTLS_HANDSHAKE_FRAGMENT_LEN_OFFSET], body_len);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief SHA-256 over the msg_type, length and body of the ClientHello in a datagram, without message_seq and the fragment fields (the transcript form, RFC 9147 Section 5.2): the value of the synthetic message_hash (RFC 8446 Section 4.4.1) that noxtls_dtls13_ch2_binder_check() and noxtls_dtls13_accept_after_stateless_hrr() take as @p ch1_hash. Only the framing is checked: one epoch-0 record holding one unfragmented ClientHello.
 *
 * @param[in] ch ClientHello.
 * @param[in] ch_len ClientHello length.
 * @param[in,out] hash Hash algorithm identifier.
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_INVALID_PARAM; NOXTLS_RETURN_BAD_DATA.
 */
noxtls_return_t noxtls_dtls13_client_hello_hash(const uint8_t *ch, uint32_t ch_len, uint8_t hash[32])
{
    noxtls_sha_ctx_t sha;
    uint8_t header[4];
    const uint8_t *body = NULL;
    uint32_t body_len = 0U;
    noxtls_return_t rc;

    if((ch == NULL) || (hash == NULL)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    /* Only the framing is checked: the hash covers whatever ClientHello body is there. */
    rc = st_client_hello_record(ch, ch_len, &body, &body_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    /* RFC 9147 Section 5.2: the transcript uses msg_type, length and body, without
     * message_seq and the fragment fields. */
    header[0] = TLS_HANDSHAKE_CLIENT_HELLO;
    st_put_u24(&header[1], body_len);
    rc = noxtls_sha256_init(&sha, NOXTLS_HASH_SHA_256);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sha256_update(&sha, header, sizeof(header));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sha256_update(&sha, body, body_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sha256_finish(&sha, hash);
    }
    noxtls_secure_zero(&sha, sizeof(sha));
    return rc;
}

/**
 * @brief Find the binder of @p identity in a ClientHello handshake message in a single O(N) pass.
 * @internal
 *
 * @param[in] ch ClientHello.
 * @param[in] ch_len ClientHello length.
 * @param[in] view View.
 * @param[in] identity Identity.
 * @param[in] identity_len Identity length.
 * @param[in,out] binder_offset Binder offset.
 * @param[in,out] binder_len Binder length.
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_AUTH_FAILED when not offered; NOXTLS_RETURN_BAD_DATA for a malformed pre_shared_key extension.
 */
static noxtls_return_t st_find_identity_binder(const uint8_t *ch, uint32_t ch_len,
                                               const dtls13_ch_view_t *view,
                                               const uint8_t *identity, uint16_t identity_len,
                                               uint32_t *binder_offset, uint16_t *binder_len)
{
    uint32_t exts_base;
    uint32_t exts_end;
    uint32_t p;
    uint32_t psk_data_off = 0U;
    uint32_t psk_data_end = 0U;
    uint8_t found_psk = 0U;
    uint16_t identities_len;
    uint32_t identities_end;
    uint16_t binders_len;
    uint32_t binders_end;
    uint16_t idx = 0U;
    uint16_t matched_idx = 0U;
    uint8_t matched = 0U;
    uint16_t bidx = 0U;

    if((view == NULL) || (view->exts == NULL) || (view->body == NULL) ||
       (view->exts < view->body) || (view->exts > (view->body + view->body_len))) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    const ptrdiff_t exts_off = view->exts - view->body;
    exts_base = 4U + (uint32_t)exts_off;
    exts_end = exts_base + (uint32_t)view->exts_len;
    if(exts_end > ch_len) {
        return NOXTLS_RETURN_BAD_DATA;
    }

    p = exts_base;
    while(p < exts_end) {
        uint16_t ext_type;
        uint32_t ext_len;
        if((p + 4U) > exts_end) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        ext_type = st_u16(&ch[p]);
        ext_len = (uint32_t)st_u16(&ch[p + 2U]);
        p += 4U;
        if((p + ext_len) > exts_end) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        if(ext_type == TLS_EXTENSION_PRE_SHARED_KEY) {
            /* RFC 8446 Section 4.2.11: pre_shared_key MUST be the last extension. */
            if((p + ext_len) != exts_end) {
                return NOXTLS_RETURN_BAD_DATA;
            }
            psk_data_off = p;
            psk_data_end = p + ext_len;
            found_psk = 1U;
            break;
        }
        p += ext_len;
    }
    if(found_psk == 0U) {
        return NOXTLS_RETURN_AUTH_FAILED;
    }

    p = psk_data_off;
    if((p + 2U) > psk_data_end) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    identities_len = st_u16(&ch[p]);
    p += 2U;
    if((identities_len < (2U + 4U)) || ((uint32_t)identities_len > (psk_data_end - p))) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    identities_end = p + (uint32_t)identities_len;
    while(p < identities_end) {
        uint16_t id_len;
        if((p + 2U) > identities_end) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        id_len = st_u16(&ch[p]);
        p += 2U;
        if((id_len == 0U) || (((uint32_t)id_len + 4U) > (identities_end - p))) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        if((matched == 0U) && (id_len == identity_len)) {
            if(noxtls_ct_equal(&ch[p], identity, (size_t)identity_len) != 0) {
                matched = 1U;
                matched_idx = idx;
            }
        }
        p += (uint32_t)id_len + 4U;
        if(idx == 0xFFFFU) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        idx += 1U;
    }

    if((p + 2U) > psk_data_end) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    binders_len = st_u16(&ch[p]);
    p += 2U;
    if((binders_len < (1U + 32U)) || ((p + (uint32_t)binders_len) != psk_data_end)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    binders_end = p + (uint32_t)binders_len;
    while(p < binders_end) {
        uint16_t bl = (uint16_t)ch[p];
        p += 1U;
        if((bl < 32U) || ((uint32_t)bl > (binders_end - p))) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        if((matched != 0U) && (bidx == matched_idx)) {
            *binder_offset = p;
            *binder_len = bl;
        }
        p += (uint32_t)bl;
        bidx += 1U;
        if(bidx > idx) {
            return NOXTLS_RETURN_BAD_DATA;
        }
    }
    if(bidx != idx) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    return (matched != 0U) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_AUTH_FAILED;
}

/**
 * @brief N4a. Verify the external PSK binder of the second ClientHello datagram @p ch2 for @p identity and @p psk over message_hash(CH1) || HelloRetryRequest || Truncate(CH2) (RFC 8446 Sections 4.2.11.2 and 4.4.1). The HelloRetryRequest is rebuilt from CH2 (legacy_session_id, cookie) and the @p cipher_suite and @p group that were given to noxtls_dtls13_stateless_hrr(). No context is touched, nothing is allocated, and only @p scratch is written: NOXTLS_DTLS13_CH2_BINDER_SCRATCH(len, cookie length) bytes, wiped before the call returns.
 *
 * @param[in] ch2 Ch2.
 * @param[in] len Length of the input data in bytes.
 * @param[in] ch1_hash Ch1 hash.
 * @param[in] cipher_suite TLS cipher suite identifier.
 * @param[in] group IANA TLS named group identifier.
 * @param[in] identity Identity.
 * @param[in] identity_len Identity length.
 * @param[in] psk PSK.
 * @param[in] psk_len PSK length.
 * @param[in,out] scratch Scratch.
 * @param[in] scratch_len Scratch length.
 * @return NOXTLS_RETURN_SUCCESS when the binder verifies; NOXTLS_RETURN_AUTH_FAILED for a wrong binder or an identity CH2 does not offer; NOXTLS_RETURN_BAD_DATA for a malformed CH2 (no cookie, or a suite or key_share that contradicts the HelloRetryRequest); NOXTLS_RETURN_BUFFER_TOO_SMALL; NOXTLS_RETURN_INVALID_PARAM.
 */
noxtls_return_t noxtls_dtls13_ch2_binder_check(const uint8_t *ch2, uint32_t len,
                                               const uint8_t ch1_hash[32],
                                               uint16_t cipher_suite, uint16_t group,
                                               const uint8_t *identity, uint16_t identity_len,
                                               const uint8_t *psk, uint16_t psk_len,
                                               uint8_t *scratch, uint32_t scratch_len)
{
    dtls13_ch_view_t view;
    const uint8_t *cookie = NULL;
    uint16_t cookie_len = 0U;
    uint32_t hrr_len = 0U;
    uint32_t prefix_len;
    uint32_t ch_len;
    uint32_t need;
    uint8_t *ch;
    uint8_t expected[32];
    uint32_t binder_offset = 0U;
    uint16_t binder_len = 0U;
    noxtls_return_t rc;

    if((ch2 == NULL) || (ch1_hash == NULL) || (identity == NULL) || (identity_len == 0U) ||
       (psk == NULL) || (psk_len == 0U) || (scratch == NULL) || (dtls13_suite_is_sha256(cipher_suite) == 0U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    rc = dtls13_parse_client_hello_datagram(ch2, len, &view);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = dtls13_ch_cookie(&view, &cookie, &cookie_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = dtls13_ch2_check_hrr_params(&view, cipher_suite, group);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    (void)dtls13_build_hrr_message(view.session_id, view.session_id_len, cipher_suite, group,
                                   cookie, cookie_len, NULL, 0U, &hrr_len);
    /* scratch: message_hash(CH1) || HelloRetryRequest || CH2 (TLS 1.3 header) || identity copy */
    prefix_len = 36U + hrr_len;
    ch_len = 4U + view.body_len;
    need = prefix_len + ch_len + (uint32_t)identity_len;
    if(scratch_len < need) {
        return NOXTLS_RETURN_BUFFER_TOO_SMALL;
    }
    dtls13_message_hash(ch1_hash, scratch);
    rc = dtls13_build_hrr_message(view.session_id, view.session_id_len, cipher_suite, group, cookie, cookie_len,
                                  &scratch[36], scratch_len - 36U, &hrr_len);
    ch = &scratch[prefix_len];
    if(rc == NOXTLS_RETURN_SUCCESS) {
        ch[0] = TLS_HANDSHAKE_CLIENT_HELLO;
        st_put_u24(&ch[1], view.body_len);
        noxtls_copy_u8(&ch[4], (size_t)view.body_len, view.body, (size_t)view.body_len);
        rc = st_find_identity_binder(ch, ch_len, &view, identity, identity_len, &binder_offset, &binder_len);
    }
    if((rc == NOXTLS_RETURN_SUCCESS) && (binder_len != 32U)) {
        rc = NOXTLS_RETURN_BAD_DATA;  /* a SHA-256 PSK has 32-byte binders */
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        /* RFC 8446 Section 4.2.11.2: binder over Transcript-Hash(message_hash, HRR, Truncate(CH2)). */
        rc = tls13_psk_compute_external_binder(NOXTLS_HASH_SHA_256, 1U, psk, psk_len, ch, ch_len,
                                               binder_offset, binder_len, expected,
                                               scratch, prefix_len, NULL);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = (noxtls_secret_memcmp(&ch[binder_offset], expected, sizeof(expected)) == 0) ?
                 NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_AUTH_FAILED;
        } else if(rc == NOXTLS_RETURN_BAD_DATA) {
            /* Malformed ClientHello: keep BAD_DATA. */
        } else {
            rc = NOXTLS_RETURN_FAILED;
        }
    }
    noxtls_secure_zero(expected, sizeof(expected));
    noxtls_secure_zero(scratch, (size_t)need);
    return rc;
}

/* Cookie layout: time (4) | cipher_suite (2) | group (2) | ClientHello1 hash (32) | MAC (32). */
#define ST_COOKIE_SUITE_OFFSET  4U
#define ST_COOKIE_GROUP_OFFSET  6U
#define ST_COOKIE_HASH_OFFSET   8U
#define ST_COOKIE_MAC_OFFSET    40U
#define ST_COOKIE_KEY_MIN       32U
#define ST_COOKIE_ADDR_MAX      255U

/**
 * @brief MAC of a cookie: HMAC-SHA-256(key, label || address length || address || fields).
 * @internal
 *
 * @param[in] key Key.
 * @param[in] key_len Key length.
 * @param[in] addr Addr.
 * @param[in] addr_len Addr length.
 * @param[in] cookie Cookie.
 * @param[out] mac Mac.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t st_cookie_mac(const uint8_t *key, uint32_t key_len,
                                     const uint8_t *addr, uint32_t addr_len,
                                     const uint8_t *cookie, uint8_t mac[32])
{
    static const uint8_t label[] = "noxtls dtls13 cookie v1";
    hmac_context_t hmac;
    uint32_t mac_len = 32U;
    const uint8_t len8 = (uint8_t)addr_len;
    noxtls_return_t rc = noxtls_hmac_init(&hmac, NOXTLS_HASH_SHA_256, key, key_len);

    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hmac_update(&hmac, label, (uint32_t)sizeof(label));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hmac_update(&hmac, &len8, 1U);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hmac_update(&hmac, addr, addr_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hmac_update(&hmac, cookie, ST_COOKIE_MAC_OFFSET);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hmac_final(&hmac, mac, &mac_len);
    }
    (void)noxtls_hmac_free(&hmac);
    return rc;
}

/**
 * @brief Build an address-bound, expiring cookie for noxtls_dtls13_stateless_hrr(): time, suite, group and ClientHello1 hash, authenticated with HMAC-SHA-256 together with the peer's transport address. Nothing is stored.
 *
 * @param[in] key Server secret, at least 32 bytes; rotate it from time to time.
 * @param[in] key_len Length of @p key.
 * @param[in] addr Peer transport address, for example IP address and port bytes.
 * @param[in] addr_len 1 to 255.
 * @param[in] now_s Current time in seconds from any steady clock.
 * @param[in] cipher_suite Suite that will be given to noxtls_dtls13_stateless_hrr().
 * @param[in] group Group that will be given to it, or 0.
 * @param[in] ch1 ClientHello1 datagram.
 * @param[in] ch1_len Its length.
 * @param[out] cookie NOXTLS_DTLS13_COOKIE_LEN bytes.
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_INVALID_PARAM; NOXTLS_RETURN_BAD_DATA for a malformed ClientHello1.
 */
noxtls_return_t noxtls_dtls13_cookie_build(const uint8_t *key, uint32_t key_len,
                                           const uint8_t *addr, uint32_t addr_len,
                                           uint32_t now_s, uint16_t cipher_suite, uint16_t group,
                                           const uint8_t *ch1, uint32_t ch1_len,
                                           uint8_t cookie[NOXTLS_DTLS13_COOKIE_LEN])
{
    noxtls_return_t rc;

    if((key == NULL) || (key_len < ST_COOKIE_KEY_MIN) || (addr == NULL) || (addr_len == 0U) ||
       (addr_len > ST_COOKIE_ADDR_MAX) || (ch1 == NULL) || (cookie == NULL)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    cookie[0] = (uint8_t)(now_s >> 24U);
    cookie[1] = (uint8_t)(now_s >> 16U);
    cookie[2] = (uint8_t)(now_s >> 8U);
    cookie[3] = (uint8_t)now_s;
    cookie[ST_COOKIE_SUITE_OFFSET] = (uint8_t)(cipher_suite >> 8U);
    cookie[ST_COOKIE_SUITE_OFFSET + 1U] = (uint8_t)cipher_suite;
    cookie[ST_COOKIE_GROUP_OFFSET] = (uint8_t)(group >> 8U);
    cookie[ST_COOKIE_GROUP_OFFSET + 1U] = (uint8_t)group;
    rc = noxtls_dtls13_client_hello_hash(ch1, ch1_len, &cookie[ST_COOKIE_HASH_OFFSET]);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = st_cookie_mac(key, key_len, addr, addr_len, cookie, &cookie[ST_COOKIE_MAC_OFFSET]);
    }
    return rc;
}

/**
 * @brief Check the cookie of a second ClientHello made by noxtls_dtls13_cookie_build(), and return the values noxtls_dtls13_accept_after_stateless_hrr() needs.
 *
 * @param[in] key Key.
 * @param[in] key_len Key length.
 * @param[in] addr Addr.
 * @param[in] addr_len Addr length.
 * @param[in] now_s Now s.
 * @param[in] lifetime_s Largest accepted age in seconds.
 * @param[in] ch2 ClientHello2 datagram.
 * @param[in] ch2_len Ch2 length.
 * @param[out] cipher_suite Suite of the HelloRetryRequest.
 * @param[out] group Group of the HelloRetryRequest.
 * @param[out] ch1_hash Hash of ClientHello1.
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_AUTH_FAILED for a forged or expired cookie or another address; NOXTLS_RETURN_BAD_DATA for a ClientHello without such a cookie; NOXTLS_RETURN_INVALID_PARAM.
 */
noxtls_return_t noxtls_dtls13_cookie_check(const uint8_t *key, uint32_t key_len,
                                           const uint8_t *addr, uint32_t addr_len,
                                           uint32_t now_s, uint32_t lifetime_s,
                                           const uint8_t *ch2, uint32_t ch2_len,
                                           uint16_t *cipher_suite, uint16_t *group,
                                           uint8_t ch1_hash[32])
{
    dtls13_ch_view_t view;
    const uint8_t *cookie = NULL;
    uint16_t cookie_len = 0U;
    uint8_t mac[32];
    uint32_t issued = 0U;
    noxtls_return_t rc;

    if((key == NULL) || (key_len < ST_COOKIE_KEY_MIN) || (addr == NULL) || (addr_len == 0U) ||
       (addr_len > ST_COOKIE_ADDR_MAX) || (ch2 == NULL) || (cipher_suite == NULL) ||
       (group == NULL) || (ch1_hash == NULL)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    rc = dtls13_parse_client_hello_datagram(ch2, ch2_len, &view);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = dtls13_ch_cookie(&view, &cookie, &cookie_len);
    }
    if((rc != NOXTLS_RETURN_SUCCESS) || (cookie_len != NOXTLS_DTLS13_COOKIE_LEN)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    rc = st_cookie_mac(key, key_len, addr, addr_len, cookie, mac);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        if(noxtls_secret_memcmp(mac, &cookie[ST_COOKIE_MAC_OFFSET], sizeof(mac)) != 0) {
            rc = NOXTLS_RETURN_AUTH_FAILED;
        }
    }
    noxtls_secure_zero(mac, sizeof(mac));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    issued = ((uint32_t)cookie[0] << 24U) | ((uint32_t)cookie[1] << 16U) |
             ((uint32_t)cookie[2] << 8U) | (uint32_t)cookie[3];
    /* Unsigned difference: a time from the future is as old as the clock is wide. */
    if((uint32_t)(now_s - issued) > lifetime_s) {
        return NOXTLS_RETURN_AUTH_FAILED;
    }
    *cipher_suite = st_u16(&cookie[ST_COOKIE_SUITE_OFFSET]);
    *group = st_u16(&cookie[ST_COOKIE_GROUP_OFFSET]);
    noxtls_copy_u8(ch1_hash, 32U, &cookie[ST_COOKIE_HASH_OFFSET], 32U);
    return NOXTLS_RETURN_SUCCESS;
}

#endif /* NOXTLS_FEATURE_DTLS */

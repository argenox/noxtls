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
* File:    noxtls_tls12_psk.c
* Summary: TLS 1.2 / DTLS 1.2 pre-shared key exchanges (RFC 4279, RFC 5489)
*
*****************************************************************************/

/**
 * @file noxtls_tls12_psk.c
 * @brief PSK, DHE_PSK, ECDHE_PSK and RSA_PSK key exchange for TLS 1.2 / DTLS 1.2.
 * @ingroup noxtls_tls
 *
 * Message formats: RFC 4279 sections 2 to 4 and RFC 5489 section 2. The premaster
 * secret is uint16(other_len) || other_secret || uint16(psk_len) || psk.
 */

#include "noxtls_tls12_psk_internal.h"

#if NOXTLS_FEATURE_TLS12_PSK

#include "noxtls_tls_key_exchange.h"
#include "drbg/noxtls_drbg.h"
#include "common/noxtls_memory.h"
#include "common/noxtls_memory_compat.h"
#include "common/noxtls_ct.h"
#if NOXTLS_FEATURE_RSA
#include "pkc/rsa/noxtls_rsa.h"
#endif
#include "certs/noxtls_x509.h"

/* Encoded ECPoint: 1 + 2 * 66 octets for secp521r1. */
#define TLS12_PSK_POINT_MAX      133U
/* PKCS#1 v1.5 premaster secret of RSA_PSK: client version and 46 random octets. */
#define TLS12_PSK_RSA_PMS_LEN    48U
/* Largest RSA ciphertext of this build. */
#define TLS12_PSK_RSA_CT_MAX     NOXTLS_TLS12_RSA_SIG_MAX

/** PSK configuration and handshake values of one context. */
struct noxtls_tls12_psk_s
{
    noxtls_tls_psk_client_callback_t client_cb;
    void *client_cb_data;
    noxtls_tls_psk_server_callback_t server_cb;
    void *server_cb_data;
    /* Configured by the application. */
    uint16_t identity_len;
    uint16_t key_len;
    uint16_t hint_len;      /* Server: configured hint. */
    /* Current handshake. */
    uint16_t peer_hint_len; /* Client: received hint. */
    uint16_t hs_identity_len;
    uint16_t hs_key_len;
    uint8_t alert;
    uint16_t offer[TLS12_PSK_MAX_SUITES]; /* Client: cipher_suites of the ClientHello. */
    uint8_t identity[NOXTLS_TLS_PSK_MAX_IDENTITY_LEN];
    uint8_t key[NOXTLS_TLS_PSK_MAX_KEY_LEN];
    uint8_t hint[NOXTLS_TLS_PSK_MAX_IDENTITY_LEN];
    uint8_t peer_hint[NOXTLS_TLS_PSK_MAX_IDENTITY_LEN];
    uint8_t hs_identity[NOXTLS_TLS_PSK_MAX_IDENTITY_LEN];
    uint8_t hs_key[NOXTLS_TLS_PSK_MAX_KEY_LEN];
};

#define PSK_SUITE(id, kx, bulk, klen, sha384) { (uint16_t)(id), (kx), (bulk), (klen), (sha384) }

/*
 * Suites of this build in preference order: ECDHE_PSK, DHE_PSK, PSK, RSA_PSK. CBC suites
 * exist only with NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES. Every list has a leading
 * conditional entry, so the array is never empty in a supported configuration.
 */
static const tls12_psk_suite_t tls12_psk_suite_table[] = {
#if NOXTLS_FEATURE_ECDH
#if NOXTLS_FEATURE_AES_GCM
    PSK_SUITE(0xD001U, TLS12_PSK_KX_ECDHE, TLS12_PSK_BULK_GCM, 16U, 0U),      /* RFC 8442 */
#if NOXTLS_FEATURE_SHA384
    PSK_SUITE(0xD002U, TLS12_PSK_KX_ECDHE, TLS12_PSK_BULK_GCM, 32U, 1U),      /* RFC 8442 */
#endif
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305
    PSK_SUITE(0xCCACU, TLS12_PSK_KX_ECDHE, TLS12_PSK_BULK_CHACHA, 32U, 0U),   /* RFC 7905 */
#endif
#if NOXTLS_FEATURE_AES_CCM
    PSK_SUITE(0xD005U, TLS12_PSK_KX_ECDHE, TLS12_PSK_BULK_CCM, 16U, 0U),      /* RFC 8442 */
    PSK_SUITE(0xD003U, TLS12_PSK_KX_ECDHE, TLS12_PSK_BULK_CCM8, 16U, 0U),     /* RFC 8442 */
#endif
#if NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES && NOXTLS_FEATURE_AES_CBC
    PSK_SUITE(0xC037U, TLS12_PSK_KX_ECDHE, TLS12_PSK_BULK_CBC, 16U, 0U),      /* RFC 5489 */
#if NOXTLS_FEATURE_SHA384
    PSK_SUITE(0xC038U, TLS12_PSK_KX_ECDHE, TLS12_PSK_BULK_CBC, 32U, 1U),      /* RFC 5489 */
#endif
#endif
#endif /* NOXTLS_FEATURE_ECDH */
#if NOXTLS_FEATURE_DH
#if NOXTLS_FEATURE_AES_GCM
    PSK_SUITE(0x00AAU, TLS12_PSK_KX_DHE, TLS12_PSK_BULK_GCM, 16U, 0U),        /* RFC 5487 */
#if NOXTLS_FEATURE_SHA384
    PSK_SUITE(0x00ABU, TLS12_PSK_KX_DHE, TLS12_PSK_BULK_GCM, 32U, 1U),
#endif
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305
    PSK_SUITE(0xCCADU, TLS12_PSK_KX_DHE, TLS12_PSK_BULK_CHACHA, 32U, 0U),     /* RFC 7905 */
#endif
#if NOXTLS_FEATURE_AES_CCM
    PSK_SUITE(0xC0A6U, TLS12_PSK_KX_DHE, TLS12_PSK_BULK_CCM, 16U, 0U),        /* RFC 6655 */
    PSK_SUITE(0xC0A7U, TLS12_PSK_KX_DHE, TLS12_PSK_BULK_CCM, 32U, 0U),
    PSK_SUITE(0xC0AAU, TLS12_PSK_KX_DHE, TLS12_PSK_BULK_CCM8, 16U, 0U),
    PSK_SUITE(0xC0ABU, TLS12_PSK_KX_DHE, TLS12_PSK_BULK_CCM8, 32U, 0U),
#endif
#if NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES && NOXTLS_FEATURE_AES_CBC
    PSK_SUITE(0x00B2U, TLS12_PSK_KX_DHE, TLS12_PSK_BULK_CBC, 16U, 0U),        /* RFC 5487 */
#if NOXTLS_FEATURE_SHA384
    PSK_SUITE(0x00B3U, TLS12_PSK_KX_DHE, TLS12_PSK_BULK_CBC, 32U, 1U),
#endif
#endif
#endif /* NOXTLS_FEATURE_DH */
#if NOXTLS_FEATURE_AES_GCM
    PSK_SUITE(0x00A8U, TLS12_PSK_KX_PSK, TLS12_PSK_BULK_GCM, 16U, 0U),        /* RFC 5487 */
#if NOXTLS_FEATURE_SHA384
    PSK_SUITE(0x00A9U, TLS12_PSK_KX_PSK, TLS12_PSK_BULK_GCM, 32U, 1U),
#endif
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305
    PSK_SUITE(0xCCABU, TLS12_PSK_KX_PSK, TLS12_PSK_BULK_CHACHA, 32U, 0U),     /* RFC 7905 */
#endif
#if NOXTLS_FEATURE_AES_CCM
    PSK_SUITE(0xC0A4U, TLS12_PSK_KX_PSK, TLS12_PSK_BULK_CCM, 16U, 0U),        /* RFC 6655 */
    PSK_SUITE(0xC0A5U, TLS12_PSK_KX_PSK, TLS12_PSK_BULK_CCM, 32U, 0U),
    PSK_SUITE(0xC0A8U, TLS12_PSK_KX_PSK, TLS12_PSK_BULK_CCM8, 16U, 0U),
    PSK_SUITE(0xC0A9U, TLS12_PSK_KX_PSK, TLS12_PSK_BULK_CCM8, 32U, 0U),
#endif
#if NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES && NOXTLS_FEATURE_AES_CBC
    PSK_SUITE(0x00AEU, TLS12_PSK_KX_PSK, TLS12_PSK_BULK_CBC, 16U, 0U),        /* RFC 5487 */
#if NOXTLS_FEATURE_SHA384
    PSK_SUITE(0x00AFU, TLS12_PSK_KX_PSK, TLS12_PSK_BULK_CBC, 32U, 1U),
#endif
#endif
#if NOXTLS_FEATURE_TLS12_RSA_PSK
#if NOXTLS_FEATURE_AES_GCM
    PSK_SUITE(0x00ACU, TLS12_PSK_KX_RSA, TLS12_PSK_BULK_GCM, 16U, 0U),        /* RFC 5487 */
#if NOXTLS_FEATURE_SHA384
    PSK_SUITE(0x00ADU, TLS12_PSK_KX_RSA, TLS12_PSK_BULK_GCM, 32U, 1U),
#endif
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305
    PSK_SUITE(0xCCAEU, TLS12_PSK_KX_RSA, TLS12_PSK_BULK_CHACHA, 32U, 0U),     /* RFC 7905 */
#endif
#if NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES && NOXTLS_FEATURE_AES_CBC
    PSK_SUITE(0x00B6U, TLS12_PSK_KX_RSA, TLS12_PSK_BULK_CBC, 16U, 0U),        /* RFC 5487 */
#if NOXTLS_FEATURE_SHA384
    PSK_SUITE(0x00B7U, TLS12_PSK_KX_RSA, TLS12_PSK_BULK_CBC, 32U, 1U),
#endif
#endif
#endif /* NOXTLS_FEATURE_TLS12_RSA_PSK */
};

#define TLS12_PSK_SUITE_COUNT  ((uint32_t)(sizeof(tls12_psk_suite_table) / sizeof(tls12_psk_suite_table[0])))

/**
 * @brief Handle TLS 1.2 PSK suite find.
 *
 * @param[in] cipher_suite TLS cipher suite identifier.
 * @return Table entry of @p cipher_suite, or NULL when it is not a PSK suite of this build.
 */
const tls12_psk_suite_t *tls12_psk_suite_find(uint16_t cipher_suite)
{
    const tls12_psk_suite_t *found = NULL;
    uint32_t i = 0U;

    for(i = 0U; (i < TLS12_PSK_SUITE_COUNT) && (found == NULL); i += 1U) {
        if(tls12_psk_suite_table[i].suite == cipher_suite) {
            found = &tls12_psk_suite_table[i];
        }
    }
    return found;
}

/**
 * @brief Handle TLS 1.2 PSK kx.
 *
 * @param[in] cipher_suite TLS cipher suite identifier.
 * @return TLS12_PSK_KX_* of @p cipher_suite.
 */
uint8_t tls12_psk_kx(uint16_t cipher_suite)
{
    const tls12_psk_suite_t *s = tls12_psk_suite_find(cipher_suite);
    return (s != NULL) ? s->kx : (uint8_t)TLS12_PSK_KX_NONE;
}

/**
 * @brief Handle TLS 1.2 PSK negotiated.
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return TLS12_PSK_KX_* of the negotiated suite of @p ctx.
 */
uint8_t tls12_psk_negotiated(const tls12_context_t *ctx)
{
    return (ctx != NULL) ? tls12_psk_kx(ctx->cipher_suite) : (uint8_t)TLS12_PSK_KX_NONE;
}

/**
 * @brief Handle TLS 1.2 PSK configured.
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return 1 when @p ctx holds what its role needs to run a PSK handshake.
 */
int tls12_psk_configured(const tls12_context_t *ctx)
{
    const struct noxtls_tls12_psk_s *psk = (ctx != NULL) ? ctx->psk : NULL;
    int ok = 0;

    if(psk != NULL) {
        if(ctx->base.base.role == TLS_ROLE_CLIENT) {
            ok = ((psk->key_len != 0U) || (psk->client_cb != NULL)) ? 1 : 0;
        } else {
            ok = ((psk->key_len != 0U) || (psk->server_cb != NULL)) ? 1 : 0;
        }
    }
    return ok;
}

/**
 * @brief Handle TLS 1.2 PSK suite id.
 *
 * @param[in] position Position.
 * @return PSK suite number @p position of this build in preference order, 0 past the end.
 */
uint16_t tls12_psk_suite_id(uint32_t position)
{
    return (position < TLS12_PSK_SUITE_COUNT) ? tls12_psk_suite_table[position].suite : (uint16_t)0U;
}

/**
 * @brief Handle TLS 1.2 PSK offer.
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @param[out] list List.
 * @return Length of the PSK suite list stored in @p ctx (returned in @p list) for a ClientHello.
 */
uint32_t tls12_psk_offer(const tls12_context_t *ctx, const uint16_t **list)
{
    uint32_t i = 0U;

    if((ctx == NULL) || (ctx->psk == NULL) || (list == NULL)) {
        return 0U;
    }
    for(i = 0U; (i < TLS12_PSK_SUITE_COUNT) && (i < TLS12_PSK_MAX_SUITES); i += 1U) {
        ctx->psk->offer[i] = tls12_psk_suite_table[i].suite;
    }
    *list = ctx->psk->offer;
    return i;
}

/**
 * @brief Wipe and free the PSK state of a context.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 */
void tls12_psk_release(tls12_context_t *ctx)
{
    if((ctx != NULL) && (ctx->psk != NULL)) {
        noxtls_secure_zero(ctx->psk, sizeof(*ctx->psk));
        (void)noxtls_free(ctx->psk);
        ctx->psk = NULL;
    }
}

/**
 * @brief Client: forget the identity hint of an earlier handshake.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 */
void tls12_psk_client_reset_hint(tls12_context_t *ctx)
{
    if((ctx != NULL) && (ctx->psk != NULL)) {
        ctx->psk->peer_hint_len = 0U;
        ctx->psk->alert = 0U;
    }
}

/**
 * @brief Handle TLS 1.2 PSK alert.
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return Alert to send after the last failed hook (0 when none).
 */
uint8_t tls12_psk_alert(const tls12_context_t *ctx)
{
    return ((ctx != NULL) && (ctx->psk != NULL)) ? ctx->psk->alert : 0U;
}

/* ---- Application configuration ------------------------------------------- */

/**
 * @brief Handle TLS 1.2 PSK state.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return Pointer to the result on success, or NULL on failure.
 */
static struct noxtls_tls12_psk_s *tls12_psk_state(tls12_context_t *ctx)
{
    if(ctx->psk == NULL) {
        ctx->psk = (struct noxtls_tls12_psk_s *)NOXTLS_MALLOC(sizeof(*ctx->psk));
        if(ctx->psk != NULL) {
            noxtls_secure_zero(ctx->psk, sizeof(*ctx->psk));
        }
    }
    return ctx->psk;
}

/**
 * @brief Set one static identity and key.
 *
 * Client: the identity sent in ClientKeyExchange. Server: the one identity accepted without
 * consulting a server callback.
 *
 * @param[in,out] ctx TLS 1.2 or DTLS 1.2 context.
 * @param[in] identity PSK identity (binary).
 * @param[in] identity_len 1..NOXTLS_TLS_PSK_MAX_IDENTITY_LEN.
 * @param[in] key Pre-shared key.
 * @param[in] key_len 1..NOXTLS_TLS_PSK_MAX_KEY_LEN.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, NOXTLS_RETURN_INVALID_PARAM or NOXTLS_RETURN_NOT_ENOUGH_MEMORY.
 */
noxtls_return_t noxtls_tls12_set_psk(tls12_context_t *ctx, const uint8_t *identity, uint16_t identity_len,
                                     const uint8_t *key, uint16_t key_len)
{
    struct noxtls_tls12_psk_s *psk = NULL;

    if((ctx == NULL) || (identity == NULL) || (key == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((identity_len == 0U) || ((uint32_t)identity_len > (uint32_t)NOXTLS_TLS_PSK_MAX_IDENTITY_LEN) ||
       (key_len == 0U) || ((uint32_t)key_len > (uint32_t)NOXTLS_TLS_PSK_MAX_KEY_LEN)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    psk = tls12_psk_state(ctx);
    if(psk == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    noxtls_secure_zero(psk->identity, sizeof(psk->identity));
    noxtls_secure_zero(psk->key, sizeof(psk->key));
    (void)noxtls_copy_u8(psk->identity, sizeof(psk->identity), identity, (size_t)identity_len);
    (void)noxtls_copy_u8(psk->key, sizeof(psk->key), key, (size_t)key_len);
    psk->identity_len = identity_len;
    psk->key_len = key_len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Server: set the psk_identity_hint sent in ServerKeyExchange.
 *
 * Length 0 (default) sends an empty hint with DHE_PSK / ECDHE_PSK and no ServerKeyExchange
 * with PSK / RSA_PSK.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] hint Hint.
 * @param[in] hint_len Hint length.
 * @return As noxtls_tls12_set_psk(); NOXTLS_RETURN_INVALID_PARAM above NOXTLS_TLS_PSK_MAX_IDENTITY_LEN.
 */
noxtls_return_t noxtls_tls12_set_psk_identity_hint(tls12_context_t *ctx, const uint8_t *hint, uint16_t hint_len)
{
    struct noxtls_tls12_psk_s *psk = NULL;

    if((ctx == NULL) || ((hint == NULL) && (hint_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    if((uint32_t)hint_len > (uint32_t)NOXTLS_TLS_PSK_MAX_IDENTITY_LEN) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    psk = tls12_psk_state(ctx);
    if(psk == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    if(hint_len != 0U) {
        (void)noxtls_copy_u8(psk->hint, sizeof(psk->hint), hint, (size_t)hint_len);
    }
    psk->hint_len = hint_len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Client: choose identity and key per connection; replaces the static pair. NULL removes.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] callback Callback.
 * @param[in,out] user_data User data.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_set_psk_client_callback(tls12_context_t *ctx, noxtls_tls_psk_client_callback_t callback,
                                                     void *user_data)
{
    struct noxtls_tls12_psk_s *psk = NULL;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    psk = tls12_psk_state(ctx);
    if(psk == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    psk->client_cb = callback;
    psk->client_cb_data = user_data;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Server: look up keys for identities other than the static one. NULL removes.
 *
 * A rejected identity ends the handshake with the unknown_psk_identity alert.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] callback Callback.
 * @param[in,out] user_data User data.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_set_psk_server_callback(tls12_context_t *ctx, noxtls_tls_psk_server_callback_t callback,
                                                     void *user_data)
{
    struct noxtls_tls12_psk_s *psk = NULL;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    psk = tls12_psk_state(ctx);
    if(psk == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    psk->server_cb = callback;
    psk->server_cb_data = user_data;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief PSK identity of an established connection (sent by a client, accepted by a server).
 *
 * The pointer refers to context memory and is valid until the context is freed.
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @param[out] identity Identity.
 * @param[in,out] identity_len Identity length.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, or NOXTLS_RETURN_BAD_STATE when the connection is not established or did not use a PSK suite.
 */
noxtls_return_t noxtls_tls12_get_psk_identity(const tls12_context_t *ctx, const uint8_t **identity,
                                              uint16_t *identity_len)
{
    if((ctx == NULL) || (identity == NULL) || (identity_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((ctx->psk == NULL) || (tls12_psk_negotiated(ctx) == TLS12_PSK_KX_NONE) ||
       (ctx->base.base.state != TLS_STATE_CONNECTED)) {
        return NOXTLS_RETURN_BAD_STATE;
    }
    *identity = ctx->psk->hs_identity;
    *identity_len = ctx->psk->hs_identity_len;
    return NOXTLS_RETURN_SUCCESS;
}

/* ---- Helpers ------------------------------------------------------------- */

/**
 * @brief Encode and write TLS 1.2 PSK 16-bit.
 * @internal
 *
 * @param[out] out Output buffer.
 * @param[in] value Value.
 */
static void tls12_psk_put_u16(uint8_t *out, uint32_t value)
{
    out[0] = (uint8_t)((value >> 8U) & 0xFFU);
    out[1] = (uint8_t)(value & 0xFFU);
}

/**
 * @brief Retrieve TLS 1.2 PSK 16-bit.
 * @internal
 *
 * @param[in] in Input data buffer.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t tls12_psk_get_u16(const uint8_t *in)
{
    return ((uint32_t)in[0] << 8U) | (uint32_t)in[1];
}

/* Record the alert of a failed hook and return its error code. */
/**
 * @brief Handle TLS 1.2 PSK fail.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] alert Receives the TLS alert description code on failure.
 * @param[in] rc Rc.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_psk_fail(tls12_context_t *ctx, uint8_t alert, noxtls_return_t rc)
{
    ctx->psk->alert = alert;
    return rc;
}

#if NOXTLS_FEATURE_ECDH
/* Premaster length of a supported ECDHE group, 0 otherwise. */
/**
 * @brief Handle TLS 1.2 PSK ecdh length.
 * @internal
 *
 * @param[in] group IANA TLS named group identifier.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t tls12_psk_ecdh_len(uint16_t group)
{
    uint32_t len = 0U;

    switch(group) {
        case TLS_NAMED_GROUP_SECP256R1:
        case TLS_NAMED_GROUP_BRAINPOOLP256R1:
        case TLS_NAMED_GROUP_X25519:
            len = 32U;
            break;
        case TLS_NAMED_GROUP_SECP384R1:
        case TLS_NAMED_GROUP_BRAINPOOLP384R1:
            len = 48U;
            break;
        case TLS_NAMED_GROUP_BRAINPOOLP512R1:
            len = 64U;
            break;
        case TLS_NAMED_GROUP_SECP521R1:
            len = 66U;
            break;
        case TLS_NAMED_GROUP_X448:
            len = 56U;
            break;
        default:
            /* MISRA 16.4: unsupported group */
            break;
    }
#if NOXTLS_TLS_ALGORITHM_FILTER
    if((len != 0U) && (noxtls_tls_named_group_is_available(group) == 0)) {
        len = 0U;
    }
#endif
    return len;
}

/* ECDH with the peer's key share; the result becomes ctx->premaster_secret. */
/**
 * @brief Handle TLS 1.2 PSK ecdh agree.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] point Point.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_psk_ecdh_agree(tls12_context_t *ctx, const uint8_t *point, uint32_t len)
{
    tls_ecdhe_context_t *ecdhe = (tls_ecdhe_context_t *)ctx->ecdhe_ctx;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint32_t pms_len = 0U;

    if(ecdhe == NULL) {
        return NOXTLS_RETURN_FAILED;
    }
    pms_len = tls12_psk_ecdh_len(ecdhe->named_group);
    if(ecdhe->named_group == TLS_NAMED_GROUP_X25519) {
        rc = (len == 32U) ? noxtls_tls_ecdhe_compute_shared_secret_x25519(ecdhe, point) : NOXTLS_RETURN_FAILED;
    } else if(ecdhe->named_group == TLS_NAMED_GROUP_X448) {
        rc = (len == 56U) ? noxtls_tls_ecdhe_compute_shared_secret_x448(ecdhe, point) : NOXTLS_RETURN_FAILED;
    } else {
        ecc_point_t peer;
        rc = noxtls_tls_decode_ecc_point_uncompressed(point, len, &peer, ecdhe->curve_type);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_tls_ecdhe_compute_shared_secret(ecdhe, &peer);
        }
    }
    if((rc != NOXTLS_RETURN_SUCCESS) || (pms_len == 0U) || (ecdhe->shared_secret == NULL) ||
       (ecdhe->shared_secret_len < pms_len) || ((size_t)pms_len > sizeof(ctx->premaster_secret))) {
        return NOXTLS_RETURN_FAILED;
    }
    (void)noxtls_copy_u8(ctx->premaster_secret, sizeof(ctx->premaster_secret), ecdhe->shared_secret,
                         (size_t)pms_len);
    ctx->premaster_secret_len = pms_len;
    return NOXTLS_RETURN_SUCCESS;
}

/* Append uint8(len) || public key of ctx->ecdhe_ctx. */
/**
 * @brief Write TLS 1.2 PSK point.
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @param[out] out Output buffer.
 * @param[in] cap Maximum capacity of the output buffer in bytes.
 * @param[in,out] offset Offset.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_psk_write_point(const tls12_context_t *ctx, uint8_t *out, uint32_t cap,
                                             uint32_t *offset)
{
    uint8_t point[TLS12_PSK_POINT_MAX];
    uint32_t len = (uint32_t)sizeof(point);
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx->ecdhe_ctx != NULL) {
        rc = noxtls_tls_ecdhe_get_public_key_encoded((const tls_ecdhe_context_t *)ctx->ecdhe_ctx, point, &len);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    if((len > 255U) || ((*offset + 1U + len) > cap)) {
        return NOXTLS_RETURN_FAILED;
    }
    out[*offset] = (uint8_t)len;
    (void)noxtls_copy_u8(&out[*offset + 1U], (size_t)(cap - *offset - 1U), point, (size_t)len);
    *offset += 1U + len;
    return NOXTLS_RETURN_SUCCESS;
}
#endif /* NOXTLS_FEATURE_ECDH */

#if NOXTLS_FEATURE_TLS12_RSA_PSK && NOXTLS_FEATURE_RSA
#if NOXTLS_FEATURE_TLS_CLIENT
/* Client: encrypt a fresh 48-octet premaster to the server certificate key. */
/**
 * @brief Handle TLS 1.2 PSK RSA encrypt.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[out] out Output buffer.
 * @param[in] cap Maximum capacity of the output buffer in bytes.
 * @param[in,out] offset Offset.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_psk_rsa_encrypt(tls12_context_t *ctx, uint8_t *out, uint32_t cap, uint32_t *offset)
{
    const x509_certificate_t *cert = (const x509_certificate_t *)ctx->server_cert_parsed;
    const uint8_t *mod = NULL;
    const uint8_t *exp = NULL;
    uint32_t mod_len = 0U;
    uint32_t exp_len = 0U;
    uint32_t ct_len = 0U;
    uint16_t version = (uint16_t)ctx->base.base.version; /* ClientHello.client_version */
    rsa_key_size_t size = RSA_2048_BIT;
    rsa_key_t pub;
    drbg_state_t drbg;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((cert == NULL) || (cert->rsa_modulus == NULL) || (cert->rsa_exponent == NULL)) {
        return NOXTLS_RETURN_FAILED;
    }
    mod = cert->rsa_modulus;
    mod_len = cert->rsa_modulus_len;
    exp = cert->rsa_exponent;
    exp_len = cert->rsa_exponent_len;
    /* DER INTEGER may carry a leading zero octet. */
    if((mod_len > 0U) && (mod[0] == 0x00U)) {
        mod = &mod[1];
        mod_len -= 1U;
    }
    if((exp_len > 0U) && (exp[0] == 0x00U)) {
        exp = &exp[1];
        exp_len -= 1U;
    }
    if(noxtls_tls12_rsa_key_size(mod_len, &size) != NOXTLS_RETURN_SUCCESS) {
        /* Other modulus sizes are not supported. */
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if((*offset + 2U + mod_len) > cap) {
        return NOXTLS_RETURN_FAILED;
    }
    tls12_psk_put_u16(ctx->premaster_secret, (uint32_t)version);
    rc = drbg_instantiate(&drbg, DRBG_AES256, NULL, 0, NULL, 0, NULL, 0U);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = drbg_generate(&drbg, &ctx->premaster_secret[2], 46U * 8U, NULL, 0U);
    }
    (void)noxtls_drbg_uninstantiate(&drbg);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    ctx->premaster_secret_len = TLS12_PSK_RSA_PMS_LEN;
    rc = noxtls_rsa_key_init_public(&pub, size, mod, mod_len, exp, exp_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    ct_len = cap - *offset - 2U;
    rc = noxtls_rsa_encrypt(&pub, ctx->premaster_secret, TLS12_PSK_RSA_PMS_LEN, &out[*offset + 2U], &ct_len);
    (void)noxtls_rsa_key_free(&pub);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        tls12_psk_put_u16(&out[*offset], ct_len);
        *offset += 2U + ct_len;
    }
    return rc;
}
#endif /* NOXTLS_FEATURE_TLS_CLIENT */

#if NOXTLS_FEATURE_TLS_SERVER
/*
 * Server: decrypt the RSA_PSK premaster. RFC 5246 7.4.7.1: a padding or version failure is
 * replaced by a random value without a branch on the result (Bleichenbacher/ROBOT), so the
 * handshake fails later at Finished.
 */
/**
 * @brief Handle TLS 1.2 PSK RSA decrypt.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] ct Ct.
 * @param[in] ct_len Ct length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_psk_rsa_decrypt(tls12_context_t *ctx, const uint8_t *ct, uint32_t ct_len)
{
    uint8_t decrypted[TLS12_PSK_RSA_PMS_LEN];
    uint8_t fallback[TLS12_PSK_RSA_PMS_LEN];
    uint32_t decrypted_len = (uint32_t)sizeof(decrypted);
    uint16_t version = (uint16_t)ctx->base.base.version;
    uint32_t diff = 0U;
    uint32_t i = 0U;
    uint8_t mask = 0U;
    drbg_state_t drbg;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    int provider = ((ctx->crypto_provider != NULL) && (ctx->crypto_provider->ops != NULL) &&
                    (ctx->crypto_provider->ops->rsa_decrypt != NULL) &&
                    (ctx->server_private_key_handle != NULL)) ? 1 : 0;

    if((provider == 0) && (ctx->server_private_rsa == NULL)) {
        return NOXTLS_RETURN_FAILED;
    }
    if(ctx->client_hello_version != 0U) {
        version = ctx->client_hello_version;
    }
    tls12_psk_put_u16(fallback, (uint32_t)version);
    rc = drbg_instantiate(&drbg, DRBG_AES256, NULL, 0, NULL, 0, NULL, 0U);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = drbg_generate(&drbg, &fallback[2], 46U * 8U, NULL, 0U);
    }
    (void)noxtls_drbg_uninstantiate(&drbg);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(fallback, sizeof(fallback));
        return NOXTLS_RETURN_FAILED;
    }
    noxtls_secure_zero(decrypted, sizeof(decrypted));
    if(provider != 0) {
        rc = ctx->crypto_provider->ops->rsa_decrypt(ctx->crypto_provider->ctx, ctx->server_private_key_handle,
                                                    ct, ct_len, decrypted, &decrypted_len);
    } else {
        rc = noxtls_rsa_decrypt((const rsa_key_t *)ctx->server_private_rsa, ct, ct_len, decrypted,
                                &decrypted_len);
    }
    diff = (uint32_t)rc;
    diff |= decrypted_len ^ (uint32_t)sizeof(decrypted);
    diff |= (uint32_t)decrypted[0] ^ (((uint32_t)version >> 8U) & 0xFFU);
    diff |= (uint32_t)decrypted[1] ^ ((uint32_t)version & 0xFFU);
    /* 0xFF when every check passed, 0x00 otherwise. */
    mask = (uint8_t)(0U - (uint8_t)(((diff | (uint32_t)(0U - diff)) >> 31U) ^ 1U));
    for(i = 0U; i < (uint32_t)sizeof(decrypted); i += 1U) {
        ctx->premaster_secret[i] = (uint8_t)((decrypted[i] & mask) | (fallback[i] & (uint8_t)~mask));
    }
    ctx->premaster_secret_len = TLS12_PSK_RSA_PMS_LEN;
    noxtls_secure_zero(decrypted, sizeof(decrypted));
    noxtls_secure_zero(fallback, sizeof(fallback));
    return NOXTLS_RETURN_SUCCESS;
}
#endif /* NOXTLS_FEATURE_TLS_SERVER */
#endif /* NOXTLS_FEATURE_TLS12_RSA_PSK && NOXTLS_FEATURE_RSA */

/* ---- Server ---------------------------------------------------------------- */

#if NOXTLS_FEATURE_TLS_SERVER
/**
 * @brief Server: write the ServerKeyExchange body (identity hint, ephemeral parameters).
 *
 * @p out_len is 0 when the message must be omitted (PSK / RSA_PSK without a hint).
 * For DHE_PSK and ECDHE_PSK ctx->dhe_ctx / ctx->ecdhe_ctx hold the group.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[out] out Output buffer.
 * @param[in] out_cap Out capacity.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls12_psk_server_write_ske(tls12_context_t *ctx, uint8_t *out, uint32_t out_cap, uint32_t *out_len)
{
    struct noxtls_tls12_psk_s *psk = NULL;
    uint32_t offset = 0U;
    uint8_t kx = tls12_psk_negotiated(ctx);
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if((ctx == NULL) || (ctx->psk == NULL) || (out == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    psk = ctx->psk;
    psk->alert = 0U;
    *out_len = 0U;
    if(((kx == TLS12_PSK_KX_PSK) || (kx == TLS12_PSK_KX_RSA)) && (psk->hint_len == 0U)) {
        return NOXTLS_RETURN_SUCCESS; /* RFC 4279 section 2: omit the message. */
    }
    if(out_cap < (2U + (uint32_t)psk->hint_len + 3U)) {
        return NOXTLS_RETURN_FAILED;
    }
    tls12_psk_put_u16(out, (uint32_t)psk->hint_len);
    (void)noxtls_copy_u8(&out[2], (size_t)(out_cap - 2U), psk->hint, (size_t)psk->hint_len);
    offset = 2U + (uint32_t)psk->hint_len;
    if(kx == TLS12_PSK_KX_DHE) {
        uint32_t params_len = 0U;
        rc = noxtls_tls12_dhe_write_params((tls_dhe_context_t *)ctx->dhe_ctx, &out[offset], out_cap - offset,
                                           &params_len);
        offset += params_len;
#if NOXTLS_FEATURE_ECDH
    } else if(kx == TLS12_PSK_KX_ECDHE) {
        const tls_ecdhe_context_t *ecdhe = (const tls_ecdhe_context_t *)ctx->ecdhe_ctx;
        if(ecdhe == NULL) {
            rc = NOXTLS_RETURN_FAILED;
        } else {
            out[offset] = (uint8_t)TLS_EC_CURVE_TYPE_NAMED;
            tls12_psk_put_u16(&out[offset + 1U], (uint32_t)ecdhe->named_group);
            offset += 3U;
            rc = tls12_psk_write_point(ctx, out, out_cap, &offset);
        }
#endif
    } else {
        /* MISRA 15.7: PSK / RSA_PSK carry only the hint */
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        *out_len = offset;
    }
    return rc;
}

/* Look up the key of the received identity: the static pair first, then the callback. */
/**
 * @brief Look up TLS 1.2 PSK server state.
 * @internal
 *
 * @param[in,out] psk PSK.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_psk_server_lookup(struct noxtls_tls12_psk_s *psk)
{
    int found = 0;

    psk->hs_key_len = 0U;
    noxtls_secure_zero(psk->hs_key, sizeof(psk->hs_key));
    int matched = ((psk->key_len != 0U) &&
                   (psk->identity_len == psk->hs_identity_len)) ? 1 : 0;
    if(matched != 0) {
        matched = (noxtls_ct_memcmp(psk->identity, psk->hs_identity, (size_t)psk->identity_len) == 0) ? 1 : 0;
    }
    if(matched != 0) {
        (void)noxtls_copy_u8(psk->hs_key, sizeof(psk->hs_key), psk->key, (size_t)psk->key_len);
        psk->hs_key_len = psk->key_len;
        found = 1;
    } else if(psk->server_cb != NULL) {
        uint16_t key_len = 0U;
        noxtls_return_t rc = psk->server_cb(psk->server_cb_data, psk->hs_identity, psk->hs_identity_len,
                                            psk->hs_key, (uint16_t)sizeof(psk->hs_key), &key_len);
        if((rc == NOXTLS_RETURN_SUCCESS) && (key_len != 0U) && ((size_t)key_len <= sizeof(psk->hs_key))) {
            psk->hs_key_len = key_len;
            found = 1;
        } else {
            noxtls_secure_zero(psk->hs_key, sizeof(psk->hs_key));
        }
    } else {
        /* MISRA 15.7: unknown identity */
    }
    return found;
}

/**
 * @brief Server: parse the ClientKeyExchange body, look up the key and derive the other secret.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] body Body.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls12_psk_server_read_cke(tls12_context_t *ctx, const uint8_t *body, uint32_t len)
{
    struct noxtls_tls12_psk_s *psk = NULL;
    uint32_t offset = 0U;
    uint32_t identity_len = 0U;
    uint8_t kx = tls12_psk_negotiated(ctx);
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if((ctx == NULL) || (ctx->psk == NULL) || (body == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    psk = ctx->psk;
    psk->alert = 0U;
    psk->hs_identity_len = 0U;
    if(len < 2U) {
        return tls12_psk_fail(ctx, TLS_ALERT_DECODE_ERROR, NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR);
    }
    identity_len = tls12_psk_get_u16(body);
    if(identity_len > (len - 2U)) {
        return tls12_psk_fail(ctx, TLS_ALERT_DECODE_ERROR, NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR);
    }
    if(identity_len > (uint32_t)NOXTLS_TLS_PSK_MAX_IDENTITY_LEN) {
        return tls12_psk_fail(ctx, TLS_ALERT_ILLEGAL_PARAMETER, NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER);
    }
    if(identity_len != 0U) {
        (void)noxtls_copy_u8(psk->hs_identity, sizeof(psk->hs_identity), &body[2], (size_t)identity_len);
    }
    psk->hs_identity_len = (uint16_t)identity_len;
    offset = 2U + identity_len;
    if((kx == TLS12_PSK_KX_PSK) && (offset != len)) {
        return tls12_psk_fail(ctx, TLS_ALERT_DECODE_ERROR, NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR);
    }
    if(tls12_psk_server_lookup(psk) == 0) {
        return tls12_psk_fail(ctx, TLS_ALERT_UNKNOWN_PSK_IDENTITY, NOXTLS_RETURN_AUTH_FAILED);
    }
    if(kx == TLS12_PSK_KX_PSK) {
        /* other_secret is derived from the key length; the placeholder marks it present. */
        ctx->premaster_secret[0] = 0U;
        ctx->premaster_secret_len = 1U;
    } else if(kx == TLS12_PSK_KX_DHE) {
        uint32_t yc_len = 0U;
        if((len - offset) < 2U) {
            return tls12_psk_fail(ctx, TLS_ALERT_DECODE_ERROR, NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR);
        }
        yc_len = tls12_psk_get_u16(&body[offset]);
        offset += 2U;
        if((yc_len == 0U) || (yc_len != (len - offset))) {
            return tls12_psk_fail(ctx, TLS_ALERT_DECODE_ERROR, NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR);
        }
        rc = noxtls_tls12_dhe_server_agree((tls_dhe_context_t *)ctx->dhe_ctx, &body[offset], yc_len);
#if NOXTLS_FEATURE_ECDH
    } else if(kx == TLS12_PSK_KX_ECDHE) {
        if((len - offset) < 1U) {
            return tls12_psk_fail(ctx, TLS_ALERT_DECODE_ERROR, NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR);
        }
        if((uint32_t)body[offset] != (len - offset - 1U)) {
            return tls12_psk_fail(ctx, TLS_ALERT_DECODE_ERROR, NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR);
        }
        rc = tls12_psk_ecdh_agree(ctx, &body[offset + 1U], len - offset - 1U);
#endif
#if NOXTLS_FEATURE_TLS12_RSA_PSK && NOXTLS_FEATURE_RSA
    } else if(kx == TLS12_PSK_KX_RSA) {
        uint32_t ct_len = 0U;
        if((len - offset) < 2U) {
            return tls12_psk_fail(ctx, TLS_ALERT_DECODE_ERROR, NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR);
        }
        ct_len = tls12_psk_get_u16(&body[offset]);
        offset += 2U;
        if((ct_len != (len - offset)) || (ct_len > TLS12_PSK_RSA_CT_MAX)) {
            return tls12_psk_fail(ctx, TLS_ALERT_DECODE_ERROR, NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR);
        }
        rc = tls12_psk_rsa_decrypt(ctx, &body[offset], ct_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return tls12_psk_fail(ctx, TLS_ALERT_INTERNAL_ERROR, rc);
        }
#endif
    } else {
        rc = NOXTLS_RETURN_FAILED;
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return tls12_psk_fail(ctx, TLS_ALERT_ILLEGAL_PARAMETER, NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER);
    }
    return NOXTLS_RETURN_SUCCESS;
}
#endif /* NOXTLS_FEATURE_TLS_SERVER */

/* ---- Client ---------------------------------------------------------------- */

#if NOXTLS_FEATURE_TLS_CLIENT
#if NOXTLS_FEATURE_ECDH
/* Client: ServerECDHParams (RFC 8422 section 5.4) without a signature. */
/**
 * @brief Handle TLS 1.2 PSK client ECDHE params.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_psk_client_ecdhe_params(tls12_context_t *ctx, const uint8_t *data, uint32_t len)
{
    tls_ecdhe_context_t *ecdhe = NULL;
    uint16_t group = 0U;
    uint32_t i = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((len < 4U) || ((uint32_t)data[3] != (len - 4U))) {
        return tls12_psk_fail(ctx, TLS_ALERT_DECODE_ERROR, NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR);
    }
    group = (uint16_t)tls12_psk_get_u16(&data[1]);
    if((data[0] != (uint8_t)TLS_EC_CURVE_TYPE_NAMED) || (tls12_psk_ecdh_len(group) == 0U)) {
        return tls12_psk_fail(ctx, TLS_ALERT_ILLEGAL_PARAMETER, NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER);
    }
    if((ctx->client_groups != NULL) && (ctx->client_groups_count > 0U)) {
        int offered = 0;
        for(i = 0U; i < ctx->client_groups_count; i += 1U) {
            if(ctx->client_groups[i] == group) {
                offered = 1;
            }
        }
        if(offered == 0) {
            return tls12_psk_fail(ctx, TLS_ALERT_ILLEGAL_PARAMETER, NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER);
        }
    }
    if(ctx->ecdhe_ctx != NULL) {
        (void)noxtls_tls_ecdhe_context_free((tls_ecdhe_context_t *)ctx->ecdhe_ctx);
        (void)noxtls_free(ctx->ecdhe_ctx);
        ctx->ecdhe_ctx = NULL;
    }
    ecdhe = (tls_ecdhe_context_t *)NOXTLS_MALLOC(sizeof(*ecdhe));
    if(ecdhe == NULL) {
        return tls12_psk_fail(ctx, TLS_ALERT_INTERNAL_ERROR, NOXTLS_RETURN_NOT_ENOUGH_MEMORY);
    }
    rc = noxtls_tls_ecdhe_context_init(ecdhe, group);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_free(ecdhe);
        return tls12_psk_fail(ctx, TLS_ALERT_INTERNAL_ERROR, rc);
    }
    ctx->ecdhe_ctx = ecdhe;
    rc = noxtls_tls_ecdhe_generate_ephemeral_key(ecdhe);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return tls12_psk_fail(ctx, TLS_ALERT_INTERNAL_ERROR, rc);
    }
    if(tls12_psk_ecdh_agree(ctx, &data[4], len - 4U) != NOXTLS_RETURN_SUCCESS) {
        return tls12_psk_fail(ctx, TLS_ALERT_ILLEGAL_PARAMETER, NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER);
    }
    return NOXTLS_RETURN_SUCCESS;
}
#endif /* NOXTLS_FEATURE_ECDH */

/**
 * @brief Client: parse the ServerKeyExchange body and compute the ephemeral shared secret.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] body Body.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls12_psk_client_read_ske(tls12_context_t *ctx, const uint8_t *body, uint32_t len)
{
    struct noxtls_tls12_psk_s *psk = NULL;
    uint32_t hint_len = 0U;
    uint32_t offset = 0U;
    uint8_t kx = tls12_psk_negotiated(ctx);
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if((ctx == NULL) || (ctx->psk == NULL) || (body == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    psk = ctx->psk;
    psk->alert = 0U;
    if(len < 2U) {
        return tls12_psk_fail(ctx, TLS_ALERT_DECODE_ERROR, NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR);
    }
    hint_len = tls12_psk_get_u16(body);
    if(hint_len > (len - 2U)) {
        return tls12_psk_fail(ctx, TLS_ALERT_DECODE_ERROR, NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR);
    }
    if(hint_len > (uint32_t)NOXTLS_TLS_PSK_MAX_IDENTITY_LEN) {
        return tls12_psk_fail(ctx, TLS_ALERT_ILLEGAL_PARAMETER, NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER);
    }
    if(hint_len != 0U) {
        (void)noxtls_copy_u8(psk->peer_hint, sizeof(psk->peer_hint), &body[2], (size_t)hint_len);
    }
    psk->peer_hint_len = (uint16_t)hint_len;
    offset = 2U + hint_len;
    if(kx == TLS12_PSK_KX_DHE) {
        tls_dhe_context_t *dhe = NULL;
        if(ctx->dhe_ctx != NULL) {
            return tls12_psk_fail(ctx, TLS_ALERT_UNEXPECTED_MESSAGE, NOXTLS_RETURN_TLS_ERROR);
        }
        dhe = (tls_dhe_context_t *)NOXTLS_MALLOC(sizeof(*dhe));
        if(dhe == NULL) {
            return tls12_psk_fail(ctx, TLS_ALERT_INTERNAL_ERROR, NOXTLS_RETURN_NOT_ENOUGH_MEMORY);
        }
        rc = noxtls_tls12_dhe_client_params(ctx, dhe, &body[offset], len - offset);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_tls_dhe_context_free(dhe);
            (void)noxtls_free(dhe);
            uint8_t alert = (uint8_t)TLS_ALERT_ILLEGAL_PARAMETER;
#if NOXTLS_FEATURE_TLS_CLIENT && NOXTLS_FEATURE_DH
            if(rc == NOXTLS_RETURN_TLS_WEAK_DHE_PARAMS) {
                alert = noxtls_tls12_client_dhe_alert(ctx, &body[offset], len - offset);
            }
#endif
            return tls12_psk_fail(ctx, alert, rc);
        }
        ctx->dhe_ctx = dhe;
#if NOXTLS_FEATURE_ECDH
    } else if(kx == TLS12_PSK_KX_ECDHE) {
        rc = tls12_psk_client_ecdhe_params(ctx, &body[offset], len - offset);
#endif
    } else if(offset != len) {
        return tls12_psk_fail(ctx, TLS_ALERT_DECODE_ERROR, NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR);
    } else {
        /* MISRA 15.7: PSK / RSA_PSK carry only the hint */
    }
    return rc;
}

/* Fill hs_identity / hs_key from the callback or the static configuration. */
/**
 * @brief Select TLS 1.2 PSK client state.
 * @internal
 *
 * @param[in,out] psk PSK.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_psk_client_select(struct noxtls_tls12_psk_s *psk)
{
    uint16_t identity_len = 0U;
    uint16_t key_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    psk->hs_identity_len = 0U;
    psk->hs_key_len = 0U;
    noxtls_secure_zero(psk->hs_key, sizeof(psk->hs_key));
    if(psk->client_cb != NULL) {
        rc = psk->client_cb(psk->client_cb_data, (psk->peer_hint_len != 0U) ? psk->peer_hint : NULL,
                            psk->peer_hint_len, psk->hs_identity, (uint16_t)sizeof(psk->hs_identity), &identity_len,
                            psk->hs_key, (uint16_t)sizeof(psk->hs_key), &key_len);
        if((rc != NOXTLS_RETURN_SUCCESS) || (identity_len == 0U) || (key_len == 0U) ||
           ((size_t)identity_len > sizeof(psk->hs_identity)) || ((size_t)key_len > sizeof(psk->hs_key))) {
            noxtls_secure_zero(psk->hs_key, sizeof(psk->hs_key));
            return NOXTLS_RETURN_AUTH_FAILED;
        }
    } else {
        identity_len = psk->identity_len;
        key_len = psk->key_len;
        if(key_len == 0U) {
            return NOXTLS_RETURN_AUTH_FAILED;
        }
        (void)noxtls_copy_u8(psk->hs_identity, sizeof(psk->hs_identity), psk->identity, (size_t)identity_len);
        (void)noxtls_copy_u8(psk->hs_key, sizeof(psk->hs_key), psk->key, (size_t)key_len);
    }
    psk->hs_identity_len = identity_len;
    psk->hs_key_len = key_len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Client: choose identity and key and write the ClientKeyExchange body.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[out] out Output buffer.
 * @param[in] out_cap Out capacity.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls12_psk_client_write_cke(tls12_context_t *ctx, uint8_t *out, uint32_t out_cap, uint32_t *out_len)
{
    struct noxtls_tls12_psk_s *psk = NULL;
    uint32_t offset = 0U;
    uint8_t kx = tls12_psk_negotiated(ctx);
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if((ctx == NULL) || (ctx->psk == NULL) || (out == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    psk = ctx->psk;
    psk->alert = 0U;
    rc = tls12_psk_client_select(psk);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return tls12_psk_fail(ctx, TLS_ALERT_HANDSHAKE_FAILURE, rc);
    }
    if(out_cap < (2U + (uint32_t)psk->hs_identity_len + 2U)) {
        return NOXTLS_RETURN_FAILED;
    }
    tls12_psk_put_u16(out, (uint32_t)psk->hs_identity_len);
    (void)noxtls_copy_u8(&out[2], (size_t)(out_cap - 2U), psk->hs_identity, (size_t)psk->hs_identity_len);
    offset = 2U + (uint32_t)psk->hs_identity_len;
    if(kx == TLS12_PSK_KX_PSK) {
        ctx->premaster_secret[0] = 0U;
        ctx->premaster_secret_len = 1U;
    } else if(kx == TLS12_PSK_KX_DHE) {
        const tls_dhe_context_t *dhe = (const tls_dhe_context_t *)ctx->dhe_ctx;
        if((dhe == NULL) || ((offset + 2U + dhe->p_len) > out_cap)) {
            return NOXTLS_RETURN_FAILED;
        }
        tls12_psk_put_u16(&out[offset], dhe->p_len);
        (void)noxtls_copy_u8(&out[offset + 2U], (size_t)(out_cap - offset - 2U), dhe->client_public,
                             (size_t)dhe->p_len);
        offset += 2U + dhe->p_len;
#if NOXTLS_FEATURE_ECDH
    } else if(kx == TLS12_PSK_KX_ECDHE) {
        rc = tls12_psk_write_point(ctx, out, out_cap, &offset);
#endif
#if NOXTLS_FEATURE_TLS12_RSA_PSK && NOXTLS_FEATURE_RSA
    } else if(kx == TLS12_PSK_KX_RSA) {
        rc = tls12_psk_rsa_encrypt(ctx, out, out_cap, &offset);
#endif
    } else {
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        *out_len = offset;
    }
    return rc;
}
#endif /* NOXTLS_FEATURE_TLS_CLIENT */

/**
 * @brief Build the RFC 4279 premaster secret and wipe the handshake copy of the key.
 *
 * premaster = uint16(len(other_secret)) || other_secret || uint16(len(psk)) || psk.
 * The result is allocated; the caller wipes and frees it with noxtls_free().
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] other Other.
 * @param[in] other_len Other length.
 * @param[out] out Output buffer.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls12_psk_premaster(tls12_context_t *ctx, const uint8_t *other, uint32_t other_len,
                                    uint8_t **out, uint32_t *out_len)
{
    struct noxtls_tls12_psk_s *psk = NULL;
    const uint8_t *z = other;
    uint32_t z_len = other_len;
    uint32_t total = 0U;
    uint8_t *buf = NULL;
    uint8_t kx = tls12_psk_negotiated(ctx);

    if((ctx == NULL) || (ctx->psk == NULL) || (other == NULL) || (out == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    psk = ctx->psk;
    if(psk->hs_key_len == 0U) {
        return NOXTLS_RETURN_BAD_STATE;
    }
    if(kx == TLS12_PSK_KX_PSK) {
        z_len = (uint32_t)psk->hs_key_len; /* RFC 4279 section 2: zero octets. */
    } else if(kx == TLS12_PSK_KX_DHE) {
        /* RFC 5246 section 8.1.2: strip leading zero octets of Z. */
        while((z_len > 1U) && (z[0] == 0x00U)) {
            z = &z[1];
            z_len -= 1U;
        }
    } else {
        /* MISRA 15.7: ECDH x-coordinate and RSA premaster are used as they are */
    }
    if((z_len == 0U) || (z_len > 0xFFFFU)) {
        return NOXTLS_RETURN_FAILED;
    }
    total = 2U + z_len + 2U + (uint32_t)psk->hs_key_len;
    buf = (uint8_t *)NOXTLS_MALLOC(total);
    if(buf == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    noxtls_secure_zero(buf, (size_t)total);
    tls12_psk_put_u16(buf, z_len);
    if(kx != TLS12_PSK_KX_PSK) {
        (void)noxtls_copy_u8(&buf[2], (size_t)(total - 2U), z, (size_t)z_len);
    }
    tls12_psk_put_u16(&buf[2U + z_len], (uint32_t)psk->hs_key_len);
    (void)noxtls_copy_u8(&buf[4U + z_len], (size_t)(total - 4U - z_len), psk->hs_key, (size_t)psk->hs_key_len);
    noxtls_secure_zero(psk->hs_key, sizeof(psk->hs_key));
    psk->hs_key_len = 0U;
    *out = buf;
    *out_len = total;
    return NOXTLS_RETURN_SUCCESS;
}

#endif /* NOXTLS_FEATURE_TLS12_PSK */

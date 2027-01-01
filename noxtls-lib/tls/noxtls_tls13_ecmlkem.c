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
* File:    noxtls_tls13_ecmlkem.c
* Summary: TLS 1.3 SecP256r1MLKEM768 and SecP384r1MLKEM1024 key shares
*
*****************************************************************************/
/**
 * @file noxtls_tls13_ecmlkem.c
 * @brief TLS 1.3 SecP256r1MLKEM768 and SecP384r1MLKEM1024 key shares.
 */
#include "noxtls_tls13_ecmlkem.h"

#if NOXTLS_FEATURE_TLS13_ECDHE_MLKEM && NOXTLS_FEATURE_TLS13
#include "common/noxtls_ct.h"
#include "common/noxtls_memory.h"
#include "noxtls_tls_key_exchange.h"
#include "pkc/mlkem/noxtls_mlkem.h"

/* Uncompressed point length (0x04 || X || Y) of the two curves. */
#define ECMLKEM_P256_POINT_LEN 65U
#define ECMLKEM_P384_POINT_LEN 97U

typedef struct
{
    uint16_t group;
    uint16_t ec_group;
    noxtls_mlkem_param_t mlkem;
    uint32_t point_len;
} ecmlkem_group_t;

static const ecmlkem_group_t ecmlkem_groups[] = {
    {TLS_NAMED_GROUP_SECP256R1_MLKEM768, TLS_NAMED_GROUP_SECP256R1, NOXTLS_MLKEM_768, ECMLKEM_P256_POINT_LEN},
    {TLS_NAMED_GROUP_SECP384R1_MLKEM1024, TLS_NAMED_GROUP_SECP384R1, NOXTLS_MLKEM_1024, ECMLKEM_P384_POINT_LEN},
};

/**
 * @brief Locate ECDHE-ML-KEM state.
 * @internal
 *
 * @param[in] group IANA TLS named group identifier.
 * @return Pointer to the result on success, or NULL on failure.
 */
static const ecmlkem_group_t *ecmlkem_find(uint16_t group)
{
    const ecmlkem_group_t *found = NULL;
    uint32_t i;

    for(i = 0U; i < (uint32_t)(sizeof(ecmlkem_groups) / sizeof(ecmlkem_groups[0])); i += 1U) {
        if(ecmlkem_groups[i].group == group) {
            found = &ecmlkem_groups[i];
        }
    }
    return found;
}

/**
 * @brief 1 when @p group is one of the ECDHE-MLKEM groups of this module, else 0.
 *
 * @param[in] group IANA TLS named group identifier.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int tls13_ecmlkem_group(uint16_t group)
{
    return (ecmlkem_find(group) != NULL) ? 1 : 0;
}

/**
 * @brief Length of the client KeyShareEntry value for @p group (0 if unknown).
 *
 * @param[in] group IANA TLS named group identifier.
 * @return Computed length or value, or 0 on error.
 */
uint32_t tls13_ecmlkem_client_share_len(uint16_t group)
{
    const ecmlkem_group_t *g = ecmlkem_find(group);
    return (g == NULL) ? 0U : (g->point_len + noxtls_mlkem_public_key_len(g->mlkem));
}

/**
 * @brief Length of the server KeyShareEntry value for @p group (0 if unknown).
 *
 * @param[in] group IANA TLS named group identifier.
 * @return Computed length or value, or 0 on error.
 */
uint32_t tls13_ecmlkem_server_share_len(uint16_t group)
{
    const ecmlkem_group_t *g = ecmlkem_find(group);
    return (g == NULL) ? 0U : (g->point_len + noxtls_mlkem_ciphertext_len(g->mlkem));
}

/* ECDH with the peer point; writes the x-coordinate to @p secret. */
/**
 * @brief Handle ECDHE-ML-KEM ecdh.
 * @internal
 *
 * @param[in,out] ec Ec.
 * @param[in] point Point.
 * @param[in] point_len Point length.
 * @param[in,out] secret Secret.
 * @param[in] secret_cap Secret capacity.
 * @param[in,out] secret_len Secret length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t ecmlkem_ecdh(tls_ecdhe_context_t *ec, const uint8_t *point, uint32_t point_len,
                                    uint8_t *secret, uint32_t secret_cap, uint32_t *secret_len)
{
    ecc_point_t peer;
    noxtls_return_t rc;

    rc = noxtls_tls_decode_ecc_point_uncompressed(point, point_len, &peer, ec->curve_type);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }
    rc = noxtls_tls_ecdhe_compute_shared_secret(ec, &peer);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return (rc == NOXTLS_RETURN_NOT_ENOUGH_MEMORY) ? rc : NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }
    if((ec->shared_secret == NULL) || (ec->shared_secret_len == 0U) || (ec->shared_secret_len > secret_cap)) {
        return NOXTLS_RETURN_FAILED;
    }
    noxtls_copy_u8(secret, secret_cap, ec->shared_secret, ec->shared_secret_len);
    *secret_len = ec->shared_secret_len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Client: generate the key share for @p group and make it the only offered share. The ECDHE private key is kept in the context's inline ECDHE context, which the caller must have released first.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[in] group IANA TLS named group identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_ecmlkem_make_client_share(tls13_context_t *ctx, uint16_t group)
{
    const ecmlkem_group_t *g = ecmlkem_find(group);
    tls_ecdhe_context_t *ec;
    tls13_key_share_entry_t *entry;
    uint8_t *share;
    uint32_t share_len;
    uint32_t point_len;
    noxtls_return_t rc;

    if((ctx == NULL) || (ctx->hs == NULL) || (g == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    share_len = tls13_ecmlkem_client_share_len(group);
    entry = (tls13_key_share_entry_t *)NOXTLS_CALLOC(1U, sizeof(tls13_key_share_entry_t));
    share = (uint8_t *)NOXTLS_MALLOC(share_len);
    if((entry == NULL) || (share == NULL)) {
        (void)noxtls_free(entry);
        (void)noxtls_free(share);
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    ec = &ctx->hs->ecdhe_ctx_inline;
    rc = noxtls_tls_ecdhe_context_init(ec, g->ec_group);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        ctx->hs->ecdhe_ctx = ec;
        rc = noxtls_tls_ecdhe_generate_ephemeral_key(ec);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        point_len = g->point_len;
        rc = noxtls_tls_ecdhe_get_public_key_encoded(ec, share, &point_len);
        if((rc == NOXTLS_RETURN_SUCCESS) && (point_len != g->point_len)) {
            rc = NOXTLS_RETURN_FAILED;
        }
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_mlkem_keygen(g->mlkem, ctx->hs->mlkem_client_public_key, ctx->hs->mlkem_client_secret_key);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(ctx->hs->mlkem_client_secret_key, sizeof(ctx->hs->mlkem_client_secret_key));
        (void)noxtls_free(entry);
        (void)noxtls_free(share);
        return rc;
    }
    ctx->hs->mlkem_client_public_key_len = noxtls_mlkem_public_key_len(g->mlkem);
    ctx->hs->mlkem_client_secret_key_len = noxtls_mlkem_secret_key_len(g->mlkem);
    noxtls_copy_u8(&share[g->point_len], (size_t)share_len - (size_t)g->point_len,
                   ctx->hs->mlkem_client_public_key, ctx->hs->mlkem_client_public_key_len);
    entry->group = group;
    entry->key_exchange_len = (uint16_t)share_len;
    entry->key_exchange = share;
    ctx->hs->client_key_shares = entry;
    ctx->hs->client_key_shares_count = 1U;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Server: consume the client share and write the server share value to @p output (tls13_ecmlkem_server_share_len() bytes). The shared secret is stored in the handshake state.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[in] peer Peer.
 * @param[out] output Output buffer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_ecmlkem_server_encaps(tls13_context_t *ctx, const tls13_key_share_entry_t *peer,
                                            uint8_t *output)
{
    const ecmlkem_group_t *g;
    tls_ecdhe_context_t ec;
    uint32_t point_len;
    uint32_t ec_len = 0U;
    uint32_t pk_len;
    noxtls_return_t rc;

    if((ctx == NULL) || (ctx->hs == NULL) || (peer == NULL) || (output == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    g = ecmlkem_find(peer->group);
    int reject = ((g == NULL) ||
                  (peer->key_exchange == NULL)) ? 1 : 0;
    if(reject == 0) {
        reject = ((uint32_t)peer->key_exchange_len != tls13_ecmlkem_client_share_len(peer->group)) ? 1 : 0;
    }
    if(reject != 0) {
        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }
    pk_len = noxtls_mlkem_public_key_len(g->mlkem);
    rc = noxtls_tls_ecdhe_context_init(&ec, g->ec_group);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = noxtls_tls_ecdhe_generate_ephemeral_key(&ec);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        point_len = g->point_len;
        rc = noxtls_tls_ecdhe_get_public_key_encoded(&ec, output, &point_len);
        if((rc == NOXTLS_RETURN_SUCCESS) && (point_len != g->point_len)) {
            rc = NOXTLS_RETURN_FAILED;
        }
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = ecmlkem_ecdh(&ec, peer->key_exchange, g->point_len, ctx->hs->hybrid_shared_secret,
                          (uint32_t)sizeof(ctx->hs->hybrid_shared_secret) - NOXTLS_MLKEM_SHARED_SECRET_LEN,
                          &ec_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_mlkem_encaps_ex(g->mlkem, &peer->key_exchange[g->point_len], pk_len,
                                    &output[g->point_len], &ctx->hs->hybrid_shared_secret[ec_len]);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            rc = NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
        }
    }
    (void)noxtls_tls_ecdhe_context_free(&ec);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(ctx->hs->hybrid_shared_secret, sizeof(ctx->hs->hybrid_shared_secret));
        ctx->hs->hybrid_shared_secret_len = 0U;
        return rc;
    }
    ctx->hs->hybrid_shared_secret_len = ec_len + NOXTLS_MLKEM_SHARED_SECRET_LEN;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Client: consume the server share and store the shared secret in the handshake state.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[in] peer Peer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_ecmlkem_client_decaps(tls13_context_t *ctx, const tls13_key_share_entry_t *peer)
{
    const ecmlkem_group_t *g;
    tls_ecdhe_context_t *ec;
    uint32_t ec_len = 0U;
    noxtls_return_t rc;

    if((ctx == NULL) || (ctx->hs == NULL) || (peer == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    g = ecmlkem_find(peer->group);
    ec = (tls_ecdhe_context_t *)ctx->hs->ecdhe_ctx;
    int reject = ((g == NULL) ||
                  (ec == NULL) ||
                  (ec->named_group != g->ec_group) ||
                  (peer->key_exchange == NULL)) ? 1 : 0;
    if(reject == 0) {
        reject = ((uint32_t)peer->key_exchange_len != tls13_ecmlkem_server_share_len(peer->group)) ? 1 : 0;
    }
    if(reject != 0) {
        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }
    rc = ecmlkem_ecdh(ec, peer->key_exchange, g->point_len, ctx->hs->hybrid_shared_secret,
                      (uint32_t)sizeof(ctx->hs->hybrid_shared_secret) - NOXTLS_MLKEM_SHARED_SECRET_LEN,
                      &ec_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_mlkem_decaps_ex(g->mlkem, ctx->hs->mlkem_client_public_key,
                                    ctx->hs->mlkem_client_secret_key, &peer->key_exchange[g->point_len],
                                    noxtls_mlkem_ciphertext_len(g->mlkem),
                                    &ctx->hs->hybrid_shared_secret[ec_len]);
    }
    noxtls_secure_zero(ctx->hs->mlkem_client_secret_key, sizeof(ctx->hs->mlkem_client_secret_key));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(ctx->hs->hybrid_shared_secret, sizeof(ctx->hs->hybrid_shared_secret));
        ctx->hs->hybrid_shared_secret_len = 0U;
        return rc;
    }
    ctx->hs->hybrid_shared_secret_len = ec_len + NOXTLS_MLKEM_SHARED_SECRET_LEN;
    return NOXTLS_RETURN_SUCCESS;
}
#else
/* ISO C requires a translation unit to hold at least one declaration. */
typedef int noxtls_tls13_ecmlkem_unused_t;
#endif /* NOXTLS_FEATURE_TLS13_ECDHE_MLKEM && NOXTLS_FEATURE_TLS13 */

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
* File:    noxtls_tls13_hqc.c
* Summary: TLS 1.3 HQC and hybrid HQC key shares
*
*****************************************************************************/
#include "noxtls_tls13_hqc.h"

#if NOXTLS_FEATURE_HQC && NOXTLS_FEATURE_TLS13
#include "common/noxtls_ct.h"
#include "common/noxtls_memory.h"
#include "pkc/x25519/noxtls_x25519.h"
#include "pkc/x448/noxtls_x448.h"

static const tls13_hqc_group_t hqc_groups[] = {
    {TLS_NAMED_GROUP_HQCKEM128, NOXTLS_HQC_128, NOXTLS_MLKEM_NONE, 0U},
    {TLS_NAMED_GROUP_HQCKEM192, NOXTLS_HQC_192, NOXTLS_MLKEM_NONE, 0U},
    {TLS_NAMED_GROUP_HQCKEM256, NOXTLS_HQC_256, NOXTLS_MLKEM_NONE, 0U},
#if NOXTLS_FEATURE_X25519
    {TLS_NAMED_GROUP_HQCKEM192X25519, NOXTLS_HQC_192, NOXTLS_MLKEM_NONE, NOXTLS_X25519_KEY_SIZE},
#endif
#if NOXTLS_FEATURE_X448
    {TLS_NAMED_GROUP_HQCKEM256X448, NOXTLS_HQC_256, NOXTLS_MLKEM_NONE, NOXTLS_X448_KEY_SIZE},
#endif
#if NOXTLS_FEATURE_ML_KEM
    {TLS_NAMED_GROUP_HQCKEM192MLKEM768, NOXTLS_HQC_192, NOXTLS_MLKEM_768, 0U},
    {TLS_NAMED_GROUP_HQCKEM256MLKEM1024, NOXTLS_HQC_256, NOXTLS_MLKEM_1024, 0U},
#if NOXTLS_FEATURE_X25519
    {TLS_NAMED_GROUP_HQCKEM192MLKEM768X25519, NOXTLS_HQC_192, NOXTLS_MLKEM_768, NOXTLS_X25519_KEY_SIZE},
#endif
#if NOXTLS_FEATURE_X448
    {TLS_NAMED_GROUP_HQCKEM256MLKEM1024X448, NOXTLS_HQC_256, NOXTLS_MLKEM_1024, NOXTLS_X448_KEY_SIZE},
#endif
#endif
};

/**
 * @brief Handle TLS 1.3 HQC group.
 *
 * @param[in] group IANA TLS named group identifier.
 * @return Pointer to the result on success, or NULL on failure.
 */
const tls13_hqc_group_t *tls13_hqc_group(uint16_t group)
{
    for(size_t i = 0U; i < sizeof(hqc_groups) / sizeof(hqc_groups[0]); ++i) {
        if(hqc_groups[i].group == group) {
            return &hqc_groups[i];
        }
    }
    return NULL;
}

/**
 * @brief Handle HQC ML-KEM pk length.
 * @internal
 *
 * @param[in] group IANA TLS named group identifier.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t hqc_mlkem_pk_len(const tls13_hqc_group_t *group)
{
#if NOXTLS_FEATURE_ML_KEM
    return noxtls_mlkem_public_key_len(group->mlkem);
#else
    (void)group;
    return 0U;
#endif
}

/**
 * @brief Handle HQC ML-KEM ct length.
 * @internal
 *
 * @param[in] group IANA TLS named group identifier.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t hqc_mlkem_ct_len(const tls13_hqc_group_t *group)
{
#if NOXTLS_FEATURE_ML_KEM
    return noxtls_mlkem_ciphertext_len(group->mlkem);
#else
    (void)group;
    return 0U;
#endif
}

/**
 * @brief Handle TLS 1.3 HQC client share length.
 *
 * @param[in] group IANA TLS named group identifier.
 * @return Computed length or value, or 0 on error.
 */
uint32_t tls13_hqc_client_share_len(const tls13_hqc_group_t *group)
{
    return noxtls_hqc_public_key_len(group->hqc) + hqc_mlkem_pk_len(group) + group->ecdh_len;
}

/**
 * @brief Handle TLS 1.3 HQC server share length.
 *
 * @param[in] group IANA TLS named group identifier.
 * @return Computed length or value, or 0 on error.
 */
uint32_t tls13_hqc_server_share_len(const tls13_hqc_group_t *group)
{
    return noxtls_hqc_ciphertext_len(group->hqc) + hqc_mlkem_ct_len(group) + group->ecdh_len;
}

/**
 * @brief Handle HQC kem secret bytes.
 * @internal
 *
 * @param[in] group IANA TLS named group identifier.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t hqc_kem_secret_bytes(const tls13_hqc_group_t *group)
{
    return NOXTLS_HQC_SHARED_SECRET_LEN +
           ((group->mlkem != NOXTLS_MLKEM_NONE) ? NOXTLS_MLKEM_SHARED_SECRET_LEN : 0U);
}

/**
 * @brief Handle HQC generate ecdh.
 * @internal
 *
 * @param[in] len Length of the input data in bytes.
 * @param[in,out] private_key Private key.
 * @param[out] public_key Public key.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t hqc_generate_ecdh(uint32_t len, uint8_t *private_key, uint8_t *public_key)
{
    (void)private_key;
    (void)public_key;
#if NOXTLS_FEATURE_X25519
    if(len == NOXTLS_X25519_KEY_SIZE) {
        return noxtls_x25519_generate_key(private_key, public_key);
    }
#endif
#if NOXTLS_FEATURE_X448
    if(len == NOXTLS_X448_KEY_SIZE) {
        return noxtls_x448_generate_key(private_key, public_key);
    }
#endif
    return (len == 0U) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_NOT_SUPPORTED;
}

/**
 * @brief Handle HQC ecdh secret.
 * @internal
 *
 * @param[in] len Length of the input data in bytes.
 * @param[in] private_key Private key.
 * @param[in] public_key Public key.
 * @param[in,out] secret Secret.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t hqc_ecdh_secret(uint32_t len, const uint8_t *private_key,
                                        const uint8_t *public_key, uint8_t *secret)
{
    static const uint8_t zero[NOXTLS_X448_KEY_SIZE] = {0};
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;
    (void)private_key;
    (void)public_key;
    if(len == 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }
#if NOXTLS_FEATURE_X25519
    if(len == NOXTLS_X25519_KEY_SIZE) {
        rc = noxtls_x25519_shared_secret(private_key, public_key, secret);
    }
#endif
#if NOXTLS_FEATURE_X448
    if(len == NOXTLS_X448_KEY_SIZE) {
        rc = noxtls_x448_shared_secret(private_key, public_key, secret);
    }
#endif
    if((rc == NOXTLS_RETURN_SUCCESS) && (noxtls_secret_memcmp(secret, zero, len) == 0)) {
        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }
    return rc;
}

/**
 * @brief Construct TLS 1.3 HQC client share.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_hqc_make_client_share(tls13_context_t *ctx)
{
    const tls13_hqc_group_t *group = NULL;
    uint32_t pk_len = 0U;
    uint32_t share_len = 0U;
    tls13_key_share_entry_t *entry = NULL;
    uint8_t *share = NULL;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((ctx == NULL) || (ctx->hs == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    group = tls13_hqc_group(ctx->hqc_group);
    if(group == NULL) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    pk_len = noxtls_hqc_public_key_len(group->hqc);
    share_len = tls13_hqc_client_share_len(group);
    entry = (tls13_key_share_entry_t *)NOXTLS_MALLOC(sizeof(*entry));
    if(entry == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    share = (uint8_t *)NOXTLS_MALLOC(share_len);
    if(share == NULL) {
        (void)noxtls_free(entry);
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    rc = noxtls_hqc_keygen(group->hqc, share, pk_len, ctx->hs->hqc_client_secret_key,
                            sizeof(ctx->hs->hqc_client_secret_key));
#if NOXTLS_FEATURE_ML_KEM
    if((rc == NOXTLS_RETURN_SUCCESS) && (group->mlkem != NOXTLS_MLKEM_NONE)) {
        rc = noxtls_mlkem_keygen(group->mlkem, &share[pk_len], ctx->hs->mlkem_client_secret_key);
    }
#endif
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = hqc_generate_ecdh(group->ecdh_len, ctx->hs->hqc_client_ecdh_private,
                               &share[pk_len + hqc_mlkem_pk_len(group)]);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(ctx->hs->hqc_client_secret_key, sizeof(ctx->hs->hqc_client_secret_key));
        noxtls_secure_zero(ctx->hs->hqc_client_ecdh_private, sizeof(ctx->hs->hqc_client_ecdh_private));
        noxtls_secure_zero(ctx->hs->mlkem_client_secret_key, sizeof(ctx->hs->mlkem_client_secret_key));
        (void)noxtls_free(share);
        (void)noxtls_free(entry);
        return rc;
    }
    /* Release any previous client key shares (e.g. before HelloRetryRequest retry) to avoid leaks. */
    if(ctx->hs->client_key_shares != NULL) {
        uint32_t i = 0U;
        for(i = 0U; i < ctx->hs->client_key_shares_count; i += 1U) {
            if(ctx->hs->client_key_shares[i].key_exchange != NULL) {
                (void)noxtls_free(ctx->hs->client_key_shares[i].key_exchange);
            }
        }
        (void)noxtls_free(ctx->hs->client_key_shares);
        ctx->hs->client_key_shares = NULL;
        ctx->hs->client_key_shares_count = 0U;
    }
    entry->group = group->group;
    entry->key_exchange_len = (uint16_t)share_len;
    entry->key_exchange = share;
    ctx->hs->client_key_shares = entry;
    ctx->hs->client_key_shares_count = 1U;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Handle TLS 1.3 HQC server Encapsulate.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[in] peer Peer.
 * @param[out] output Output buffer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_hqc_server_encaps(tls13_context_t *ctx, const tls13_key_share_entry_t *peer,
                                         uint8_t *output)
{
    const tls13_hqc_group_t *group = NULL;
    uint32_t pk_len = 0U;
    uint32_t ct_len = 0U;
    const uint8_t *key = NULL;
    uint8_t *secret = NULL;
    uint8_t private_key[NOXTLS_X448_KEY_SIZE];
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((ctx == NULL) || (ctx->hs == NULL) || (peer == NULL) || (output == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    group = tls13_hqc_group(ctx->hqc_group);
    if(group == NULL) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    pk_len = noxtls_hqc_public_key_len(group->hqc);
    ct_len = noxtls_hqc_ciphertext_len(group->hqc);
    key = peer->key_exchange;
    secret = ctx->hs->hybrid_shared_secret;
    if((peer->group != group->group) || (key == NULL) ||
       (peer->key_exchange_len != tls13_hqc_client_share_len(group))) {
        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }
    rc = noxtls_hqc_encaps(group->hqc, key, pk_len, output, ct_len, secret, NOXTLS_HQC_SHARED_SECRET_LEN);
#if NOXTLS_FEATURE_ML_KEM
    if((rc == NOXTLS_RETURN_SUCCESS) && (group->mlkem != NOXTLS_MLKEM_NONE)) {
        rc = noxtls_mlkem_encaps_ex(group->mlkem, &key[pk_len], hqc_mlkem_pk_len(group),
                                    &output[ct_len], &secret[NOXTLS_HQC_SHARED_SECRET_LEN]);
    }
#endif
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = hqc_generate_ecdh(group->ecdh_len, private_key, &output[ct_len + hqc_mlkem_ct_len(group)]);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = hqc_ecdh_secret(group->ecdh_len, private_key, &key[pk_len + hqc_mlkem_pk_len(group)],
                              &secret[hqc_kem_secret_bytes(group)]);
    }
    noxtls_secure_zero(private_key, sizeof(private_key));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(secret, sizeof(ctx->hs->hybrid_shared_secret));
        return (rc == NOXTLS_RETURN_BAD_DATA) ? NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER : rc;
    }
    ctx->hs->hybrid_shared_secret_len = hqc_kem_secret_bytes(group) + group->ecdh_len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Handle TLS 1.3 HQC client Decapsulate.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[in] peer Peer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_hqc_client_decaps(tls13_context_t *ctx, const tls13_key_share_entry_t *peer)
{
    const tls13_hqc_group_t *group = NULL;
    uint32_t ct_len = 0U;
    const uint8_t *ciphertext = NULL;
    uint8_t *secret = NULL;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((ctx == NULL) || (ctx->hs == NULL) || (peer == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    group = tls13_hqc_group(ctx->hqc_group);
    if(group == NULL) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    ct_len = noxtls_hqc_ciphertext_len(group->hqc);
    ciphertext = peer->key_exchange;
    secret = ctx->hs->hybrid_shared_secret;
    if((peer->group != group->group) || (ciphertext == NULL) ||
       (peer->key_exchange_len != tls13_hqc_server_share_len(group))) {
        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }
    rc = noxtls_hqc_decaps(group->hqc, ctx->hs->hqc_client_secret_key, NOXTLS_HQC_SECRET_KEY_LEN,
                           ciphertext, ct_len, secret, NOXTLS_HQC_SHARED_SECRET_LEN);
#if NOXTLS_FEATURE_ML_KEM
    if((rc == NOXTLS_RETURN_SUCCESS) && (group->mlkem != NOXTLS_MLKEM_NONE)) {
        const uint32_t hqc_pk_len = noxtls_hqc_public_key_len(group->hqc);
        const uint32_t mlkem_pk_len = noxtls_mlkem_public_key_len(group->mlkem);
        if((ctx->hs->client_key_shares == NULL) || (ctx->hs->client_key_shares_count == 0U) ||
           (ctx->hs->client_key_shares[0].group != group->group) ||
           (ctx->hs->client_key_shares[0].key_exchange == NULL) ||
           (ctx->hs->client_key_shares[0].key_exchange_len < (hqc_pk_len + mlkem_pk_len))) {
            rc = NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
        } else {
            const uint8_t *mlkem_pk = &ctx->hs->client_key_shares[0].key_exchange[hqc_pk_len];
            rc = noxtls_mlkem_decaps_ex(group->mlkem, mlkem_pk, ctx->hs->mlkem_client_secret_key,
                                        &ciphertext[ct_len], hqc_mlkem_ct_len(group), &secret[NOXTLS_HQC_SHARED_SECRET_LEN]);
        }
    }
#endif
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = hqc_ecdh_secret(group->ecdh_len, ctx->hs->hqc_client_ecdh_private,
                             &ciphertext[ct_len + hqc_mlkem_ct_len(group)], &secret[hqc_kem_secret_bytes(group)]);
    }
    noxtls_secure_zero(ctx->hs->hqc_client_secret_key, sizeof(ctx->hs->hqc_client_secret_key));
    noxtls_secure_zero(ctx->hs->hqc_client_ecdh_private, sizeof(ctx->hs->hqc_client_ecdh_private));
    noxtls_secure_zero(ctx->hs->mlkem_client_secret_key, sizeof(ctx->hs->mlkem_client_secret_key));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(secret, sizeof(ctx->hs->hybrid_shared_secret));
        return rc;
    }
    ctx->hs->hybrid_shared_secret_len = hqc_kem_secret_bytes(group) + group->ecdh_len;
    return NOXTLS_RETURN_SUCCESS;
}
#endif

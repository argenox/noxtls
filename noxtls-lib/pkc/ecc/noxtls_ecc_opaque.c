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
* File:    noxtls_ecc_opaque.c
* Summary: Opaque (provider held) ECC private keys for ECDSA signing and ECDH
*
*****************************************************************************/

#include <stddef.h>
#include <stdint.h>

#include "noxtls_ecc_opaque.h"
#include "noxtls_ct.h"
#include "common/noxtls_threading.h"

#if NOXTLS_FEATURE_ATECC608

/** TLS NamedGroup for secp256r1 (RFC 8422), the only group a 64 byte public point is exchanged for here. */
#define OPAQUE_GROUP_SECP256R1 23U
/** Uncompressed P-256 point as X || Y. */
#define OPAQUE_P256_POINT_LEN 64U
/** P-256 coordinate size in bytes. */
#define OPAQUE_P256_COORD 32U
/** Largest ECDSA DER signature for a 66 byte (P-521) curve is below this. */
#define OPAQUE_DER_MAX 160U

typedef struct
{
    const ecc_key_t *key;
    const noxtls_crypto_provider_t *provider;
    noxtls_crypto_key_handle_t handle;
} opaque_entry_t;

static opaque_entry_t g_opaque[NOXTLS_ECC_OPAQUE_MAX];
static const noxtls_crypto_provider_t *g_ecdhe_provider;
#if NOXTLS_FEATURE_THREADING
/* A blocking mutex: spinning can deadlock priority-preemptive schedulers. */
/**
 * @internal
 * @brief Opaque table lock.
 */
static void opaque_table_lock(void)
{
    NOXTLS_GLOBAL_LOCK(NOXTLS_LOCK_OPAQUE);
}
/**
 * @internal
 * @brief Opaque table unlock.
 */
static void opaque_table_unlock(void)
{
    NOXTLS_GLOBAL_UNLOCK(NOXTLS_LOCK_OPAQUE);
}
#elif defined(__GNUC__) || defined(__clang__)
static volatile unsigned char g_opaque_lock = 0U;
/**
 * @internal
 * @brief Opaque table lock.
 */
static void opaque_table_lock(void)
{
    while (__atomic_test_and_set(&g_opaque_lock, __ATOMIC_ACQUIRE)) {
        /* spin */
    }
}
/**
 * @internal
 * @brief Opaque table unlock.
 */
static void opaque_table_unlock(void)
{
    __atomic_clear(&g_opaque_lock, __ATOMIC_RELEASE);
}
#else
/**
 * @internal
 * @brief Opaque table lock.
 */
static void opaque_table_lock(void)
{
}
/**
 * @internal
 * @brief Opaque table unlock.
 */
static void opaque_table_unlock(void)
{
}
#endif

/**
 * @internal
 * @brief Opaque find locked.
 * @param key Cryptographic key structure.
 * @return Pointer to the resulting object, or NULL on failure.
 */
static opaque_entry_t *opaque_find_locked(const ecc_key_t *key)
{
    uint32_t i;

    if (key == NULL) {
        return NULL;
    }

    for (i = 0U; i < NOXTLS_ECC_OPAQUE_MAX; i++) {
        if (g_opaque[i].key == key) {
            return &g_opaque[i];
        }
    }

    return NULL;
}

/**
 * @internal
 * @brief Opaque lookup.
 * @param key Cryptographic key structure.
 * @param out Output buffer or value.
 * @return Computed result or status value.
 */
static int opaque_lookup(const ecc_key_t *key, opaque_entry_t *out)
{
    opaque_entry_t *e;
    int found = 0;

    opaque_table_lock();
    e = opaque_find_locked(key);
    if (e != NULL) {
        if (out != NULL) {
            *out = *e;
        }
        found = 1;
    }
    opaque_table_unlock();
    return found;
}

/**
 * @brief ECC opaque bind.
 * @param key Cryptographic key structure.
 * @param provider Provider input.
 * @param handle Handle parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecc_opaque_bind(const ecc_key_t *key, const noxtls_crypto_provider_t *provider, noxtls_crypto_key_handle_t handle)
{
    opaque_entry_t *e;
    opaque_entry_t old_entry;
    int release_old = 0;
    uint32_t i;

    if ((key == NULL) || (provider == NULL) || (provider->ops == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    old_entry.key = NULL;
    old_entry.provider = NULL;
    old_entry.handle = NULL;

    opaque_table_lock();
    e = opaque_find_locked(key);
    if (e != NULL) {
        if ((e->provider != provider) || (e->handle != handle)) {
            old_entry = *e;
            release_old = 1;
        }
    } else {
        for (i = 0U; i < NOXTLS_ECC_OPAQUE_MAX; i++) {
            if (g_opaque[i].key == NULL) {
                e = &g_opaque[i];
                break;
            }
        }
    }

    if (e == NULL) {
        opaque_table_unlock();
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }

    e->key = key;
    e->provider = provider;
    e->handle = handle;
    opaque_table_unlock();

    if ((release_old != 0) && (old_entry.provider != NULL) && (old_entry.provider->ops != NULL) &&
        (old_entry.provider->ops->ecdh_release != NULL)) {
        old_entry.provider->ops->ecdh_release(old_entry.provider->ctx, old_entry.handle);
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief ECC opaque unbind.
 * @param key Cryptographic key structure.
 */
void noxtls_ecc_opaque_unbind(const ecc_key_t *key)
{
    opaque_entry_t *e;
    opaque_entry_t old_entry;
    int had_entry = 0;

    old_entry.key = NULL;
    old_entry.provider = NULL;
    old_entry.handle = NULL;

    opaque_table_lock();
    e = opaque_find_locked(key);
    if (e != NULL) {
        old_entry = *e;
        had_entry = 1;
        e->key = NULL;
        e->provider = NULL;
        e->handle = NULL;
    }
    opaque_table_unlock();

    if ((had_entry != 0) && (old_entry.provider != NULL) && (old_entry.provider->ops != NULL) &&
        (old_entry.provider->ops->ecdh_release != NULL)) {
        old_entry.provider->ops->ecdh_release(old_entry.provider->ctx, old_entry.handle);
    }
}

/**
 * @brief ECC opaque is bound.
 * @param key Cryptographic key structure.
 * @return Computed result or status value.
 */
int noxtls_ecc_opaque_is_bound(const ecc_key_t *key)
{
    return opaque_lookup(key, NULL);
}

/**
 * @brief ECC opaque ECDSA sign.
 * @param key Cryptographic key structure.
 * @param message Input message buffer.
 * @param message_len Input message length in bytes.
 * @param signature Signature buffer.
 * @param hash_algo Hash algorithm identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecc_opaque_ecdsa_sign(const ecc_key_t *key, const uint8_t *message, uint32_t message_len, ecdsa_signature_t *signature, uint32_t hash_algo)
{
    opaque_entry_t e;
    uint8_t der[OPAQUE_DER_MAX];
    uint32_t der_len = (uint32_t)sizeof(der);
    noxtls_return_t rc;

    if ((opaque_lookup(key, &e) == 0) || (e.provider->ops->ecdsa_sign == NULL)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    if ((message == NULL) || (signature == NULL) || (key->curve == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    rc = e.provider->ops->ecdsa_sign(e.provider->ctx, e.handle, message, message_len, der, &der_len,
                                     (noxtls_crypto_hash_algo_t)hash_algo);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(der, sizeof(der));
        return rc;
    }

    if (signature->size != key->curve->size) {
        rc = noxtls_ecdsa_signature_init(signature, key->curve->size);
        if (rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(der, sizeof(der));
            return rc;
        }
    } else {
        noxtls_secure_zero(signature->r, sizeof(signature->r));
        noxtls_secure_zero(signature->s, sizeof(signature->s));
    }

    rc = noxtls_ecdsa_signature_parse_der(der, der_len, signature, key->curve->size);
    noxtls_secure_zero(der, sizeof(der));
    return rc;
}

/**
 * @brief ECC opaque ECDH.
 * @param key Cryptographic key structure.
 * @param peer Peer input.
 * @param secret Secret parameter.
 * @param secret_len Secret len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecc_opaque_ecdh(const ecc_key_t *key, const ecc_point_t *peer, uint8_t *secret, uint32_t *secret_len)
{
    opaque_entry_t e;
    uint8_t xy[2U * ECC_MAX_KEY_SIZE];
    uint8_t zero[ECC_MAX_KEY_SIZE];
    uint32_t size;
    uint32_t i;
    noxtls_return_t rc;

    if ((opaque_lookup(key, &e) == 0) || (e.provider->ops->ecdh_shared == NULL)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    if ((peer == NULL) || (secret == NULL) || (secret_len == NULL) || (key->curve == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    size = key->curve->size;
    if ((size == 0U) || (size > ECC_MAX_KEY_SIZE) || (peer->size != size)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    /* Security (NX-A09): validate peer point is on curve and not at infinity before hardware ECDH. */
    rc = noxtls_ecc_point_validate_public(peer, key->curve);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    for (i = 0U; i < size; i++) {
        xy[i] = peer->x[i];
        xy[size + i] = peer->y[i];
    }

    rc = e.provider->ops->ecdh_shared(e.provider->ctx, e.handle, xy, 2U * size, secret, secret_len);
    noxtls_secure_zero(xy, sizeof(xy));
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    /* Security (NX-A09): reject an all-zero shared secret in constant time. */
    noxtls_secure_zero(zero, sizeof(zero));
    if ((*secret_len == 0U) || (*secret_len > ECC_MAX_KEY_SIZE) ||
        (noxtls_secret_memcmp(secret, zero, (size_t)(*secret_len)) == 0)) {
        noxtls_secure_zero(secret, (size_t)((*secret_len <= ECC_MAX_KEY_SIZE) ? *secret_len : size));
        *secret_len = 0U;
        return NOXTLS_RETURN_BAD_DATA;
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief ECC opaque set ecdhe provider.
 * @param provider Provider input.
 */
void noxtls_ecc_opaque_set_ecdhe_provider(const noxtls_crypto_provider_t *provider)
{
    g_ecdhe_provider = provider;
}

/**
 * @brief ECC opaque ecdhe generate.
 * @param key Cryptographic key structure.
 * @param named_group Named group parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecc_opaque_ecdhe_generate(ecc_key_t *key, uint16_t named_group)
{
    uint8_t xy[OPAQUE_P256_POINT_LEN];
    uint32_t xy_len = (uint32_t)sizeof(xy);
    noxtls_crypto_key_handle_t handle = NULL;
    noxtls_return_t rc;
    uint32_t i;

    if ((g_ecdhe_provider == NULL) || (g_ecdhe_provider->ops == NULL) || (g_ecdhe_provider->ops->ecdh_keygen == NULL) ||
        (g_ecdhe_provider->ops->ecdh_shared == NULL) || (named_group != OPAQUE_GROUP_SECP256R1)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    if ((key == NULL) || (key->curve == NULL) || (key->curve->size != OPAQUE_P256_COORD)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    /* Release any prior ephemeral binding on this key (e.g., HelloRetryRequest) before allocating a slot. */
    noxtls_ecc_opaque_unbind(key);

    rc = g_ecdhe_provider->ops->ecdh_keygen(g_ecdhe_provider->ctx, named_group, &handle, xy, &xy_len);
    if ((rc != NOXTLS_RETURN_SUCCESS) || (xy_len != OPAQUE_P256_POINT_LEN)) {
        return (rc != NOXTLS_RETURN_SUCCESS) ? rc : NOXTLS_RETURN_FAILED;
    }

    for (i = 0U; i < OPAQUE_P256_COORD; i++) {
        key->Q.x[i] = xy[i];
        key->Q.y[i] = xy[OPAQUE_P256_COORD + i];
    }

    key->Q.size = OPAQUE_P256_COORD;
    rc = noxtls_ecc_opaque_bind(key, g_ecdhe_provider, handle);
    if ((rc != NOXTLS_RETURN_SUCCESS) && (g_ecdhe_provider->ops->ecdh_release != NULL)) {
        g_ecdhe_provider->ops->ecdh_release(g_ecdhe_provider->ctx, handle);
    }
    return rc;
}

#endif /* NOXTLS_FEATURE_ATECC608 */

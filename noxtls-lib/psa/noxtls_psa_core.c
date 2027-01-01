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
* File:    noxtls_psa_core.c
* Summary: PSA frontend: initialization, random, key store, policy, persistence
*
*****************************************************************************/

#include <stddef.h>
#include <stdint.h>

#include "noxtls_psa_internal.h"
#if NOXTLS_FEATURE_CRYPTO_HOOKS
#include "common/noxtls_crypto_provider.h"
#endif
#include "drbg/noxtls_drbg.h"
#if NOXTLS_FEATURE_SELFTEST || NOXTLS_FEATURE_KEYGEN_PCT
#include "selftest/noxtls_selftest_state.h"
#endif
#if NOXTLS_SELFTEST_POWER_ON
#include "selftest/noxtls_selftest.h"
#endif

#define PSA_I_SLOTS ((uint32_t)NOXTLS_PSA_KEY_SLOT_COUNT)

#if (NOXTLS_PSA_KEY_SLOT_COUNT < 1) || (NOXTLS_PSA_KEY_SLOT_COUNT > 255)
#error "NOXTLS_PSA_KEY_SLOT_COUNT must be in 1..255."
#endif

/*
 * Volatile identifiers: vendor range | generation << 8 | slot. Every slot counts its own
 * generations over all identifier bits above the slot number and is not used for another
 * volatile key once they are spent, so a stale identifier never names a later key.
 */
#define PSA_I_GENERATION_BITS_MAX 0x003FFFFFU
#ifndef NOXTLS_PSA_VOLATILE_GENERATION_MAX
#define NOXTLS_PSA_VOLATILE_GENERATION_MAX PSA_I_GENERATION_BITS_MAX /* lowered by tests only */
#endif
#if (NOXTLS_PSA_VOLATILE_GENERATION_MAX < 1) || (NOXTLS_PSA_VOLATILE_GENERATION_MAX > 0x003FFFFF)
#error "NOXTLS_PSA_VOLATILE_GENERATION_MAX must be in 1..0x3FFFFF."
#endif
#define PSA_I_VOLATILE_ID(gen, slot) (PSA_KEY_ID_VENDOR_MIN | ((gen) << 8) | (slot))

#define PSA_I_RECORD_HEADER 29U
#define PSA_I_RECORD_VERSION 1U

#if NOXTLS_FEATURE_AES_256
#define PSA_I_DRBG_TYPE DRBG_AES256
#define PSA_I_DRBG_ENTROPY 48U
#else
#define PSA_I_DRBG_TYPE DRBG_AES128
#define PSA_I_DRBG_ENTROPY 32U
#endif
#define PSA_I_DRBG_CHUNK 4096U

static int psa_initialized = 0;
static drbg_state_t psa_drbg;
static psa_i_slot_t psa_slots[NOXTLS_PSA_KEY_SLOT_COUNT];
/* Kept across noxtls_psa_crypto_deinit(). */
static uint32_t psa_generation[NOXTLS_PSA_KEY_SLOT_COUNT];
static noxtls_psa_storage_t psa_storage = { NULL, NULL, NULL, NULL };

static int psa_i_has_storage(void)
{
    return ((psa_storage.read != NULL) && (psa_storage.write != NULL) &&
            (psa_storage.remove != NULL)) ? 1 : 0;
}

static int psa_i_operational(void)
{
#if NOXTLS_FEATURE_SELFTEST || NOXTLS_FEATURE_KEYGEN_PCT
    return noxtls_selftest_is_operational();
#else
    return 1;
#endif
}

psa_status_t psa_i_ready(void)
{
    if(psa_initialized == 0) {
        return PSA_ERROR_BAD_STATE;
    }
    return psa_i_state();
}

psa_status_t psa_i_state(void)
{
    return (psa_i_operational() != 0) ? PSA_SUCCESS : PSA_ERROR_SERVICE_FAILURE;
}

psa_status_t psa_i_status(noxtls_return_t rc)
{
    psa_status_t status;

    switch(rc) {
        case NOXTLS_RETURN_SUCCESS:            status = PSA_SUCCESS; break;
        case NOXTLS_RETURN_NULL:
        case NOXTLS_RETURN_INVALID_PARAM:
        case NOXTLS_RETURN_INVALID_BLOCK_SIZE:
        case NOXTLS_RETURN_INVALID_KEY_SIZE:
        case NOXTLS_RETURN_BAD_DATA:           status = PSA_ERROR_INVALID_ARGUMENT; break;
        case NOXTLS_RETURN_INVALID_MODE:
        case NOXTLS_RETURN_INVALID_ALGORITHM:
        case NOXTLS_RETURN_NOT_SUPPORTED:      status = PSA_ERROR_NOT_SUPPORTED; break;
        case NOXTLS_RETURN_NOT_ENOUGH_MEMORY:  status = PSA_ERROR_INSUFFICIENT_MEMORY; break;
        case NOXTLS_RETURN_NOT_ENOUGH_ENTROPY: status = PSA_ERROR_INSUFFICIENT_ENTROPY; break;
        case NOXTLS_RETURN_NOT_INITIALIZED:    status = PSA_ERROR_BAD_STATE; break;
        default:                               status = PSA_ERROR_GENERIC_ERROR; break;
    }
    return status;
}

/* ---- Random ---------------------------------------------------------------- */

static noxtls_return_t psa_i_drbg_seed(void)
{
    /* "NoxTLS PSA" */
    static const uint8_t personalization[] = { 0x4EU, 0x6FU, 0x78U, 0x54U, 0x4CU, 0x53U, 0x20U, 0x50U, 0x53U, 0x41U };
    uint8_t entropy[PSA_I_DRBG_ENTROPY];
    noxtls_return_t rc;

    rc = noxtls_drbg_get_entropy(entropy, (uint32_t)sizeof(entropy));
    if(rc == NOXTLS_RETURN_SUCCESS) {
        /* Entropy input followed by the nonce (SP 800-90A 8.6.7). */
        rc = drbg_instantiate(&psa_drbg, PSA_I_DRBG_TYPE,
                              entropy, ((uint32_t)sizeof(entropy) * 2U) / 3U,
                              &entropy[((uint32_t)sizeof(entropy) * 2U) / 3U],
                              (uint32_t)sizeof(entropy) / 3U,
                              personalization, (uint32_t)sizeof(personalization));
    }
    noxtls_secure_zero(entropy, sizeof(entropy));
    return rc;
}

psa_status_t psa_i_random(uint8_t *output, size_t length)
{
    size_t offset = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if(psa_i_state() != PSA_SUCCESS) {
        noxtls_secure_zero(output, length);
        return PSA_ERROR_SERVICE_FAILURE;
    }

#if NOXTLS_FEATURE_CRYPTO_HOOKS
    {
        const noxtls_crypto_hooks_t *hooks = noxtls_crypto_get_hooks();

        if((hooks->random != NULL) && (length <= 0xFFFFFFFFU)) {
            rc = hooks->random(hooks->ctx, output, (uint32_t)length);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                return PSA_SUCCESS;
            }
            if(rc != NOXTLS_RETURN_NOT_SUPPORTED) {
                noxtls_secure_zero(output, length);
                return PSA_ERROR_INSUFFICIENT_ENTROPY;
            }
            rc = NOXTLS_RETURN_SUCCESS;
        }
    }
#endif
    noxtls_drbg_shared_lock();
    if(psa_drbg.instantiated == 0U) {
        rc = psa_i_drbg_seed();
    }
    while((rc == NOXTLS_RETURN_SUCCESS) && (offset < length)) {
        const size_t left = length - offset;
        const uint32_t n = (left > PSA_I_DRBG_CHUNK) ? PSA_I_DRBG_CHUNK : (uint32_t)left;

        rc = drbg_generate(&psa_drbg, &output[offset], n * 8U, NULL, 0U);
        offset += n;
    }
    noxtls_drbg_shared_unlock();
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(output, length);
        return PSA_ERROR_INSUFFICIENT_ENTROPY;
    }
    return PSA_SUCCESS;
}

psa_status_t psa_generate_random(uint8_t *output, size_t output_size)
{
    psa_status_t status = psa_i_ready();

    if(status != PSA_SUCCESS) {
        return status;
    }
    if(output_size == 0U) {
        return PSA_SUCCESS;
    }
    if(output == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    return psa_i_random(output, output_size);
}

psa_status_t psa_crypto_init(void)
{
    if(psa_i_operational() == 0) {
        return PSA_ERROR_SERVICE_FAILURE;
    }
    if(psa_initialized != 0) {
        return PSA_SUCCESS;
    }
#if NOXTLS_SELFTEST_POWER_ON
    if(noxtls_selftest_power_on() != NOXTLS_RETURN_SUCCESS) {
        return PSA_ERROR_SERVICE_FAILURE;
    }
#endif
    if(psa_i_drbg_seed() != NOXTLS_RETURN_SUCCESS) {
        return PSA_ERROR_INSUFFICIENT_ENTROPY;
    }
    psa_initialized = 1;
    return PSA_SUCCESS;
}

/* ---- Attributes ------------------------------------------------------------ */

psa_key_attributes_t psa_key_attributes_init(void)
{
    const psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    return attributes;
}

void psa_reset_key_attributes(psa_key_attributes_t *attributes)
{
    if(attributes != NULL) {
        noxtls_secure_zero(attributes, sizeof(*attributes));
    }
}

void psa_set_key_id(psa_key_attributes_t *attributes, psa_key_id_t id)
{
    attributes->id = id;
    if(attributes->lifetime == PSA_KEY_LIFETIME_VOLATILE) {
        attributes->lifetime = PSA_KEY_LIFETIME_PERSISTENT;
    }
}

void psa_set_key_lifetime(psa_key_attributes_t *attributes, psa_key_lifetime_t lifetime)
{
    attributes->lifetime = lifetime;
    if(PSA_KEY_LIFETIME_GET_PERSISTENCE(lifetime) == PSA_KEY_PERSISTENCE_VOLATILE) {
        attributes->id = PSA_KEY_ID_NULL;
    }
}

void psa_set_key_usage_flags(psa_key_attributes_t *attributes, psa_key_usage_t usage_flags)
{
    psa_key_usage_t usage = usage_flags;

    /* Permission to sign or verify a hash implies the same for a message. */
    if((usage & PSA_KEY_USAGE_SIGN_HASH) != 0U) {
        usage |= PSA_KEY_USAGE_SIGN_MESSAGE;
    }
    if((usage & PSA_KEY_USAGE_VERIFY_HASH) != 0U) {
        usage |= PSA_KEY_USAGE_VERIFY_MESSAGE;
    }
    attributes->usage = usage;
}

void psa_set_key_algorithm(psa_key_attributes_t *attributes, psa_algorithm_t alg)
{
    attributes->alg = alg;
}

void psa_set_key_type(psa_key_attributes_t *attributes, psa_key_type_t type)
{
    attributes->type = type;
}

void psa_set_key_bits(psa_key_attributes_t *attributes, size_t bits)
{
    attributes->bits = bits;
}

psa_key_id_t psa_get_key_id(const psa_key_attributes_t *attributes)
{
    return attributes->id;
}

psa_key_lifetime_t psa_get_key_lifetime(const psa_key_attributes_t *attributes)
{
    return attributes->lifetime;
}

psa_key_usage_t psa_get_key_usage_flags(const psa_key_attributes_t *attributes)
{
    return attributes->usage;
}

psa_algorithm_t psa_get_key_algorithm(const psa_key_attributes_t *attributes)
{
    return attributes->alg;
}

psa_key_type_t psa_get_key_type(const psa_key_attributes_t *attributes)
{
    return attributes->type;
}

size_t psa_get_key_bits(const psa_key_attributes_t *attributes)
{
    return attributes->bits;
}

/* ---- Policy ---------------------------------------------------------------- */

/* Truncated or minimum length of a MAC policy or operation, full length resolved. */
static size_t psa_i_mac_length(psa_algorithm_t alg, psa_key_type_t type)
{
    size_t length = PSA_MAC_TRUNCATED_LENGTH(alg);

    if(length == 0U) {
        if(PSA_ALG_IS_HMAC(alg)) {
            length = PSA_HASH_LENGTH(PSA_ALG_HMAC_GET_HASH(alg));
        } else {
            /* PSA_BLOCK_CIPHER_BLOCK_LENGTH(), evaluated in 32 bits */
            const uint32_t shift = ((uint32_t)type >> 8) & 7U;

            length = (size_t)1U << shift;
        }
    }
    return length;
}

int psa_i_policy_permits(psa_algorithm_t policy, psa_key_type_t type, psa_algorithm_t alg)
{
    int permitted = 0;

    if((alg == PSA_ALG_NONE) || (policy == PSA_ALG_NONE)) {
        permitted = 0;
    } else if(policy == alg) {
        permitted = 1;
    } else if(PSA_ALG_IS_SIGN(alg) && PSA_ALG_IS_SIGN(policy) &&
              ((policy & PSA_ALG_HASH_MASK) == PSA_ALG_HASH_MASK)) {
        /* Hash-and-sign wildcard: same scheme with any hash. */
        permitted = (((policy & ~PSA_ALG_HASH_MASK) == (alg & ~PSA_ALG_HASH_MASK)) &&
                     ((alg & PSA_ALG_HASH_MASK) != 0U)) ? 1 : 0;
    } else if(PSA_ALG_IS_MAC(alg) && PSA_ALG_IS_MAC(policy) &&
              (PSA_ALG_FULL_LENGTH_MAC(policy) == PSA_ALG_FULL_LENGTH_MAC(alg))) {
        if((alg & PSA_ALG_MAC_AT_LEAST_THIS_LENGTH_FLAG) != 0U) {
            permitted = 0;
        } else if((policy & PSA_ALG_MAC_AT_LEAST_THIS_LENGTH_FLAG) != 0U) {
            permitted = (psa_i_mac_length(alg, type) >= psa_i_mac_length(policy, type)) ? 1 : 0;
        } else {
            permitted = (psa_i_mac_length(alg, type) == psa_i_mac_length(policy, type)) ? 1 : 0;
        }
    } else if(PSA_ALG_IS_AEAD(alg) && PSA_ALG_IS_AEAD(policy) &&
              ((policy & PSA_ALG_AEAD_AT_LEAST_THIS_LENGTH_FLAG) != 0U) &&
              ((alg & PSA_ALG_AEAD_AT_LEAST_THIS_LENGTH_FLAG) == 0U) &&
              (PSA_ALG_AEAD_WITH_SHORTENED_TAG(policy, 0U) == PSA_ALG_AEAD_WITH_SHORTENED_TAG(alg, 0U))) {
        permitted = (PSA_ALG_AEAD_GET_TAG_LENGTH(alg) >= PSA_ALG_AEAD_GET_TAG_LENGTH(policy)) ? 1 : 0;
    } else {
        permitted = 0;
    }
    return permitted;
}

psa_algorithm_t psa_i_stricter_minimum(psa_algorithm_t a, psa_algorithm_t b, psa_key_type_t type)
{
    psa_algorithm_t result = PSA_ALG_NONE;

    if(PSA_ALG_IS_MAC(a) && PSA_ALG_IS_MAC(b) &&
       ((a & b & PSA_ALG_MAC_AT_LEAST_THIS_LENGTH_FLAG) != 0U) &&
       (PSA_ALG_FULL_LENGTH_MAC(a) == PSA_ALG_FULL_LENGTH_MAC(b))) {
        result = (psa_i_mac_length(a, type) >= psa_i_mac_length(b, type)) ? a : b;
    } else if(PSA_ALG_IS_AEAD(a) && PSA_ALG_IS_AEAD(b) &&
              ((a & b & PSA_ALG_AEAD_AT_LEAST_THIS_LENGTH_FLAG) != 0U) &&
              (PSA_ALG_AEAD_WITH_SHORTENED_TAG(a, 0U) == PSA_ALG_AEAD_WITH_SHORTENED_TAG(b, 0U))) {
        result = (PSA_ALG_AEAD_GET_TAG_LENGTH(a) >= PSA_ALG_AEAD_GET_TAG_LENGTH(b)) ? a : b;
    } else {
        /* not two minimum-length policies of one algorithm */
    }
    return result;
}

/* Wildcards describe policies only; they never name an operation. */
static int psa_i_is_wildcard(psa_algorithm_t alg)
{
    int wildcard = 0;

    if((PSA_ALG_IS_SIGN(alg) && ((alg & PSA_ALG_HASH_MASK) == PSA_ALG_HASH_MASK)) ||
       (PSA_ALG_IS_MAC(alg) && ((alg & PSA_ALG_MAC_AT_LEAST_THIS_LENGTH_FLAG) != 0U)) ||
       (PSA_ALG_IS_AEAD(alg) && ((alg & PSA_ALG_AEAD_AT_LEAST_THIS_LENGTH_FLAG) != 0U)) ||
       (alg == PSA_ALG_ANY_HASH)) {
        wildcard = 1;
    }
    return wildcard;
}

/* ---- Slots and persistent records ------------------------------------------ */

static void psa_i_wipe_slot(psa_i_slot_t *slot)
{
    if(slot->data != NULL) {
        noxtls_secure_zero(slot->data, slot->data_length);
        noxtls_free(slot->data);
    }
    noxtls_secure_zero(slot, sizeof(*slot));
}

static psa_i_slot_t *psa_i_find(psa_key_id_t id)
{
    psa_i_slot_t *found = NULL;
    uint32_t i = 0U;

    for(i = 0U; i < PSA_I_SLOTS; i += 1U) {
        if((psa_slots[i].data != NULL) && (psa_slots[i].attr.id == id)) {
            found = &psa_slots[i];
        }
    }
    return found;
}

/* A slot can take a volatile key while it has generations left. */
static int psa_i_slot_usable(uint32_t slot, int for_volatile)
{
    return ((for_volatile == 0) || (psa_generation[slot] < NOXTLS_PSA_VOLATILE_GENERATION_MAX)) ? 1 : 0;
}

/* A free slot; a cached persistent key is dropped when no usable slot is free. */
static psa_i_slot_t *psa_i_free_slot(uint32_t *slot_index, int for_volatile)
{
    uint32_t i = 0U;

    for(i = 0U; i < PSA_I_SLOTS; i += 1U) {
        if((psa_slots[i].data == NULL) && (psa_i_slot_usable(i, for_volatile) != 0)) {
            *slot_index = i;
            return &psa_slots[i];
        }
    }
    for(i = 0U; i < PSA_I_SLOTS; i += 1U) {
        if((psa_slots[i].data != NULL) && (psa_slots[i].attr.lifetime != PSA_KEY_LIFETIME_VOLATILE) &&
           (psa_i_slot_usable(i, for_volatile) != 0)) {
            psa_i_wipe_slot(&psa_slots[i]);
            *slot_index = i;
            return &psa_slots[i];
        }
    }
    return NULL;
}

static psa_status_t psa_i_fill_slot(psa_i_slot_t *slot, const psa_key_attributes_t *attributes,
                                    const uint8_t *data, size_t data_length)
{
    uint8_t *copy = (uint8_t *)NOXTLS_CALLOC(data_length, 1U);

    if(copy == NULL) {
        return PSA_ERROR_INSUFFICIENT_MEMORY;
    }
    noxtls_copy_u8(copy, data_length, data, data_length);
    slot->attr = *attributes;
    slot->data = copy;
    slot->data_length = data_length;
    return PSA_SUCCESS;
}

static void psa_i_put_u32(uint8_t *out, uint32_t value)
{
    out[0] = (uint8_t)(value >> 24);
    out[1] = (uint8_t)(value >> 16);
    out[2] = (uint8_t)(value >> 8);
    out[3] = (uint8_t)value;
}

static uint32_t psa_i_get_u32(const uint8_t *in)
{
    return ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) | ((uint32_t)in[2] << 8) | (uint32_t)in[3];
}

/* "NXPK" || version || id || lifetime || type(2) || bits(2) || usage || alg || length || data */
static psa_status_t psa_i_save(const psa_key_attributes_t *attributes, const uint8_t *data,
                               size_t data_length)
{
    const size_t total = PSA_I_RECORD_HEADER + data_length;
    uint8_t *record = (uint8_t *)NOXTLS_CALLOC(total, 1U);
    psa_status_t status;

    if(record == NULL) {
        return PSA_ERROR_INSUFFICIENT_MEMORY;
    }
    record[0] = (uint8_t)'N';
    record[1] = (uint8_t)'X';
    record[2] = (uint8_t)'P';
    record[3] = (uint8_t)'K';
    record[4] = PSA_I_RECORD_VERSION;
    psa_i_put_u32(&record[5], attributes->id);
    psa_i_put_u32(&record[9], attributes->lifetime);
    record[13] = (uint8_t)(attributes->type >> 8);
    record[14] = (uint8_t)attributes->type;
    record[15] = (uint8_t)(attributes->bits >> 8);
    record[16] = (uint8_t)attributes->bits;
    psa_i_put_u32(&record[17], attributes->usage);
    psa_i_put_u32(&record[21], attributes->alg);
    psa_i_put_u32(&record[25], (uint32_t)data_length);
    noxtls_copy_u8(&record[PSA_I_RECORD_HEADER], data_length, data, data_length);
    status = psa_storage.write(psa_storage.user, attributes->id, record, total);
    noxtls_secure_zero(record, total);
    noxtls_free(record);
    return status;
}

/* Read a persistent key into a free slot. */
static psa_status_t psa_i_load(psa_key_id_t id, psa_i_slot_t **slot_out)
{
    uint8_t *record;
    size_t length = 0U;
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_i_slot_t *slot;
    uint32_t slot_index = 0U;
    psa_status_t status;

    if((id < PSA_KEY_ID_USER_MIN) || (id > PSA_KEY_ID_USER_MAX) || (psa_i_has_storage() == 0)) {
        return PSA_ERROR_INVALID_HANDLE;
    }
    record = (uint8_t *)NOXTLS_CALLOC(NOXTLS_PSA_STORAGE_RECORD_MAX_SIZE, 1U);
    if(record == NULL) {
        return PSA_ERROR_INSUFFICIENT_MEMORY;
    }
    status = psa_storage.read(psa_storage.user, id, record, NOXTLS_PSA_STORAGE_RECORD_MAX_SIZE,
                              &length);
    if(status == PSA_ERROR_DOES_NOT_EXIST) {
        status = PSA_ERROR_INVALID_HANDLE;
    }
    if(status == PSA_SUCCESS) {
        if((length <= PSA_I_RECORD_HEADER) || (length > NOXTLS_PSA_STORAGE_RECORD_MAX_SIZE) ||
           (record[0] != (uint8_t)'N') || (record[1] != (uint8_t)'X') ||
           (record[2] != (uint8_t)'P') || (record[3] != (uint8_t)'K') ||
           (record[4] != PSA_I_RECORD_VERSION) || (psa_i_get_u32(&record[5]) != id) ||
           (psa_i_get_u32(&record[9]) != PSA_KEY_LIFETIME_PERSISTENT) ||
           ((size_t)psa_i_get_u32(&record[25]) != (length - PSA_I_RECORD_HEADER))) {
            status = PSA_ERROR_DATA_INVALID;
        }
    }
    if(status == PSA_SUCCESS) {
        attributes.id = id;
        attributes.lifetime = PSA_KEY_LIFETIME_PERSISTENT;
        attributes.type = (psa_key_type_t)(((uint16_t)record[13] << 8) | record[14]);
        attributes.bits = ((size_t)record[15] << 8) | record[16];
        attributes.usage = psa_i_get_u32(&record[17]);
        attributes.alg = psa_i_get_u32(&record[21]);
        if(psa_i_check_key(&attributes, &record[PSA_I_RECORD_HEADER],
                           length - PSA_I_RECORD_HEADER) != PSA_SUCCESS) {
            status = PSA_ERROR_DATA_INVALID;
        }
    }
    if(status == PSA_SUCCESS) {
        slot = psa_i_free_slot(&slot_index, 0);
        if(slot == NULL) {
            status = PSA_ERROR_INSUFFICIENT_MEMORY;
        } else {
            status = psa_i_fill_slot(slot, &attributes, &record[PSA_I_RECORD_HEADER],
                                     length - PSA_I_RECORD_HEADER);
            if(status == PSA_SUCCESS) {
                *slot_out = slot;
            }
        }
    }
    noxtls_secure_zero(record, NOXTLS_PSA_STORAGE_RECORD_MAX_SIZE);
    noxtls_free(record);
    return status;
}

static psa_status_t psa_i_lookup(psa_key_id_t id, psa_i_slot_t **slot)
{
    psa_status_t status = psa_i_ready();

    if(status != PSA_SUCCESS) {
        return status;
    }
    if(id == PSA_KEY_ID_NULL) {
        return PSA_ERROR_INVALID_HANDLE;
    }
    *slot = psa_i_find(id);
    if(*slot == NULL) {
        status = psa_i_load(id, slot);
    }
    return status;
}

psa_status_t psa_i_get_key(psa_key_id_t id, psa_key_usage_t usage, psa_algorithm_t alg,
                           const psa_i_slot_t **slot)
{
    psa_i_slot_t *found = NULL;
    psa_status_t status = psa_i_lookup(id, &found);

    if(status != PSA_SUCCESS) {
        return status;
    }
    if((found->attr.usage & usage) != usage) {
        return PSA_ERROR_NOT_PERMITTED;
    }
    if(alg != PSA_ALG_NONE) {
        if(psa_i_is_wildcard(alg) != 0) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        if(psa_i_policy_permits(found->attr.alg, found->attr.type, alg) == 0) {
            return PSA_ERROR_NOT_PERMITTED;
        }
    }
    *slot = found;
    return PSA_SUCCESS;
}

psa_status_t psa_i_store(const psa_key_attributes_t *attributes, const uint8_t *data,
                         size_t data_length, psa_key_id_t *key)
{
    psa_key_attributes_t attr = *attributes;
    psa_i_slot_t *slot;
    uint32_t slot_index = 0U;
    psa_status_t status;
    const psa_key_persistence_t persistence = PSA_KEY_LIFETIME_GET_PERSISTENCE(attr.lifetime);

    if((data_length == 0U) || (data_length > PSA_I_MAX_KEY_DATA)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if(PSA_KEY_LIFETIME_GET_LOCATION(attr.lifetime) != PSA_KEY_LOCATION_LOCAL_STORAGE) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if(persistence == PSA_KEY_PERSISTENCE_VOLATILE) {
        attr.id = PSA_KEY_ID_NULL;
    } else if(persistence == PSA_KEY_PERSISTENCE_DEFAULT) {
        uint8_t probe[PSA_I_RECORD_HEADER];
        size_t probe_length = 0U;

        if(psa_i_has_storage() == 0) {
            return PSA_ERROR_NOT_SUPPORTED;
        }
        if((attr.id < PSA_KEY_ID_USER_MIN) || (attr.id > PSA_KEY_ID_USER_MAX)) {
            return PSA_ERROR_INVALID_HANDLE;
        }
        if(psa_i_find(attr.id) != NULL) {
            return PSA_ERROR_ALREADY_EXISTS;
        }
        /* Anything but "no such record" means the identifier is taken or unusable. */
        status = psa_storage.read(psa_storage.user, attr.id, probe, sizeof(probe), &probe_length);
        noxtls_secure_zero(probe, sizeof(probe));
        if((status == PSA_SUCCESS) || (status == PSA_ERROR_BUFFER_TOO_SMALL)) {
            return PSA_ERROR_ALREADY_EXISTS;
        }
        if(status != PSA_ERROR_DOES_NOT_EXIST) {
            return status;
        }
    } else {
        /* read-only and other persistence levels cannot be created here */
        return PSA_ERROR_NOT_SUPPORTED;
    }

    slot = psa_i_free_slot(&slot_index, (persistence == PSA_KEY_PERSISTENCE_VOLATILE) ? 1 : 0);
    if(slot == NULL) {
        return PSA_ERROR_INSUFFICIENT_MEMORY;
    }
    if(persistence == PSA_KEY_PERSISTENCE_VOLATILE) {
        psa_generation[slot_index] += 1U;
        attr.id = PSA_I_VOLATILE_ID(psa_generation[slot_index], slot_index);
    }
    status = psa_i_fill_slot(slot, &attr, data, data_length);
    if((status == PSA_SUCCESS) && (persistence != PSA_KEY_PERSISTENCE_VOLATILE)) {
        status = psa_i_save(&attr, data, data_length);
        if(status != PSA_SUCCESS) {
            psa_i_wipe_slot(slot);
        }
    }
    if(status == PSA_SUCCESS) {
        *key = attr.id;
    }
    return status;
}

psa_status_t psa_get_key_attributes(psa_key_id_t key, psa_key_attributes_t *attributes)
{
    psa_i_slot_t *slot = NULL;
    psa_status_t status;

    if(attributes == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    psa_reset_key_attributes(attributes);
    status = psa_i_lookup(key, &slot);
    if(status == PSA_SUCCESS) {
        *attributes = slot->attr;
    }
    return status;
}

psa_status_t psa_destroy_key(psa_key_id_t key)
{
    psa_i_slot_t *slot;
    psa_status_t status;

    /* Allowed in the error state: destroying keys is always safe. */
    if(psa_initialized == 0) {
        return PSA_ERROR_BAD_STATE;
    }
    if(key == PSA_KEY_ID_NULL) {
        return PSA_SUCCESS;
    }
    slot = psa_i_find(key);
    status = (slot != NULL) ? PSA_SUCCESS : PSA_ERROR_INVALID_HANDLE;
    if((key >= PSA_KEY_ID_USER_MIN) && (key <= PSA_KEY_ID_USER_MAX) && (psa_i_has_storage() != 0)) {
        status = psa_storage.remove(psa_storage.user, key);
        if(status == PSA_ERROR_DOES_NOT_EXIST) {
            status = (slot != NULL) ? PSA_SUCCESS : PSA_ERROR_INVALID_HANDLE;
        }
    }
    if(slot != NULL) {
        psa_i_wipe_slot(slot);
    }
    return status;
}

psa_status_t psa_purge_key(psa_key_id_t key)
{
    psa_i_slot_t *slot = NULL;
    psa_status_t status = psa_i_lookup(key, &slot);

    if((status == PSA_SUCCESS) && (slot->attr.lifetime != PSA_KEY_LIFETIME_VOLATILE)) {
        psa_i_wipe_slot(slot);
    }
    return status;
}

psa_status_t noxtls_psa_set_storage(const noxtls_psa_storage_t *storage)
{
    static const noxtls_psa_storage_t none = { NULL, NULL, NULL, NULL };

    if((storage != NULL) &&
       ((storage->read == NULL) || (storage->write == NULL) || (storage->remove == NULL))) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    psa_storage = (storage != NULL) ? *storage : none;
    return PSA_SUCCESS;
}

void noxtls_psa_crypto_deinit(void)
{
    uint32_t i = 0U;

    for(i = 0U; i < PSA_I_SLOTS; i += 1U) {
        psa_i_wipe_slot(&psa_slots[i]);
    }
    if(psa_drbg.instantiated != 0U) {
        (void)noxtls_drbg_uninstantiate(&psa_drbg);
    }
    noxtls_secure_zero(&psa_drbg, sizeof(psa_drbg));
    psa_initialized = 0;
}

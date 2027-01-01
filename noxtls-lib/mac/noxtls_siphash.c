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
* File:    noxtls_siphash.c
* Summary: SipHash-2-4
*
*****************************************************************************/

/**
 * @file noxtls_siphash.c
 * @brief SipHash-2-4.
 */

#include <stddef.h>
#include <stdint.h>

#include "noxtls_siphash.h"

#if NOXTLS_FEATURE_SIPHASH

#include "common/noxtls_ct.h"

#define NOXTLS_SIPHASH_ROTL(x, b) (((x) << (b)) | ((x) >> (64U - (b))))

static uint64_t noxtls_siphash_load(const uint8_t *p, uint32_t n)
{
    uint64_t v = 0U;
    uint32_t i;

    for (i = 0U; i < n; i += 1U) {
        v |= (uint64_t)p[i] << (8U * i);
    }
    return v;
}

static void noxtls_siphash_rounds(uint64_t v[4], uint32_t rounds)
{
    uint32_t i;

    for (i = 0U; i < rounds; i += 1U) {
        v[0] += v[1];
        v[1] = NOXTLS_SIPHASH_ROTL(v[1], 13U);
        v[1] ^= v[0];
        v[0] = NOXTLS_SIPHASH_ROTL(v[0], 32U);
        v[2] += v[3];
        v[3] = NOXTLS_SIPHASH_ROTL(v[3], 16U);
        v[3] ^= v[2];
        v[0] += v[3];
        v[3] = NOXTLS_SIPHASH_ROTL(v[3], 21U);
        v[3] ^= v[0];
        v[2] += v[1];
        v[1] = NOXTLS_SIPHASH_ROTL(v[1], 17U);
        v[1] ^= v[2];
        v[2] = NOXTLS_SIPHASH_ROTL(v[2], 32U);
    }
}

noxtls_return_t noxtls_siphash24(const uint8_t key[NOXTLS_SIPHASH_KEY_SIZE],
                                 const uint8_t *data, uint32_t data_len,
                                 uint8_t tag[NOXTLS_SIPHASH_TAG_SIZE])
{
    uint64_t v[4];
    uint64_t k0;
    uint64_t k1;
    uint64_t m;
    uint32_t offset = 0U;
    uint32_t i;

    if ((key == NULL) || (tag == NULL) || ((data == NULL) && (data_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    k0 = noxtls_siphash_load(key, 8U);
    k1 = noxtls_siphash_load(&key[8], 8U);
    v[0] = 0x736f6d6570736575ULL ^ k0;
    v[1] = 0x646f72616e646f6dULL ^ k1;
    v[2] = 0x6c7967656e657261ULL ^ k0;
    v[3] = 0x7465646279746573ULL ^ k1;

    while ((data_len - offset) >= 8U) {
        m = noxtls_siphash_load(&data[offset], 8U);
        v[3] ^= m;
        noxtls_siphash_rounds(v, 2U);
        v[0] ^= m;
        offset += 8U;
    }
    m = ((uint64_t)data_len & 0xFFULL) << 56U;
    if (data_len != offset) {
        m |= noxtls_siphash_load(&data[offset], data_len - offset);
    }
    v[3] ^= m;
    noxtls_siphash_rounds(v, 2U);
    v[0] ^= m;
    v[2] ^= 0xFFU;
    noxtls_siphash_rounds(v, 4U);
    m = v[0] ^ v[1] ^ v[2] ^ v[3];
    for (i = 0U; i < NOXTLS_SIPHASH_TAG_SIZE; i += 1U) {
        tag[i] = (uint8_t)((m >> (8U * i)) & 0xFFU);
    }
    noxtls_secure_zero(v, sizeof(v));
    k0 = 0U;
    k1 = 0U;
    noxtls_secure_zero(&k0, sizeof(k0));
    noxtls_secure_zero(&k1, sizeof(k1));
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_siphash_self_test(void)
{
    static const uint8_t expected[8] = { 0xe5U, 0x45U, 0xbeU, 0x49U, 0x61U, 0xcaU, 0x29U, 0xa1U };
    uint8_t key[16];
    uint8_t tag[8];
    uint32_t i;
    noxtls_return_t rc;

    for (i = 0U; i < 16U; i += 1U) {
        key[i] = (uint8_t)i;
    }
    /* Key and message are both the byte sequence 00, 01, ... */
    rc = noxtls_siphash24(key, key, 15U, tag);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        if (noxtls_ct_memcmp(tag, expected, sizeof(tag)) != 0) {
            rc = NOXTLS_RETURN_FAILED;
        }
    }
    return rc;
}

#endif /* NOXTLS_FEATURE_SIPHASH */

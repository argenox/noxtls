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
* File:    noxtls_argon2.c
* Summary: Argon2id password hashing (RFC 9106)
*
*****************************************************************************/

/**
 * @file noxtls_argon2.c
 * @brief Argon2id (RFC 9106).
 * @ingroup noxtls_kdf
 */

#include <stddef.h>
#include <stdint.h>

#include "noxtls_argon2.h"

#if NOXTLS_FEATURE_ARGON2

#include "common/noxtls_ct.h"
#include "common/noxtls_memory.h"
#include "mdigest/blake2/noxtls_blake2.h"

#define NOXTLS_ARGON2_BLOCK_WORDS   (128U)   /* 1024-byte block */
#define NOXTLS_ARGON2_BLOCK_BYTES   (1024U)
#define NOXTLS_ARGON2_SYNC_POINTS   (4U)
#define NOXTLS_ARGON2_SCRATCH       (3U)     /* R, address, input blocks */
#define NOXTLS_ARGON2_VERSION       (0x13U)
#define NOXTLS_ARGON2_TYPE_ID       (2U)

#define NOXTLS_ARGON2_ROTR(x, n) (((x) >> (n)) | ((x) << (64U - (n))))

static void noxtls_argon2_store_le32(uint8_t out[4], uint32_t v)
{
    out[0] = (uint8_t)(v & 0xFFU);
    out[1] = (uint8_t)((v >> 8U) & 0xFFU);
    out[2] = (uint8_t)((v >> 16U) & 0xFFU);
    out[3] = (uint8_t)((v >> 24U) & 0xFFU);
}

/* Absorb LE32(len) || data. */
static noxtls_return_t noxtls_argon2_absorb(noxtls_blake2_ctx_t *ctx, const uint8_t *data, uint32_t len)
{
    uint8_t le[4];
    noxtls_return_t rc;

    noxtls_argon2_store_le32(le, len);
    rc = noxtls_blake2_update(ctx, le, 4U);
    if ((rc == NOXTLS_RETURN_SUCCESS) && (len != 0U)) {
        rc = noxtls_blake2_update(ctx, data, len);
    }
    return rc;
}

/* Variable-length hash H' (RFC 9106 section 3.3). */
static noxtls_return_t noxtls_argon2_hprime(const uint8_t *in, uint32_t in_len, uint8_t *out, uint32_t out_len)
{
    noxtls_blake2_ctx_t ctx;
    uint8_t v[64];
    uint8_t le[4];
    uint32_t offset = 0U;
    uint32_t remain = out_len;
    noxtls_return_t rc;

    noxtls_argon2_store_le32(le, out_len);
    rc = noxtls_blake2b_init(&ctx, (out_len <= 64U) ? out_len : 64U, NULL, 0U);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_blake2_update(&ctx, le, 4U);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_blake2_update(&ctx, in, in_len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_blake2_finish(&ctx, (out_len <= 64U) ? out : v);
    }
    if (out_len > 64U) {
        /* Emit 32 bytes of each V_i; the last V has the remaining (33..64) bytes. */
        while ((rc == NOXTLS_RETURN_SUCCESS) && (remain > 64U)) {
            noxtls_copy_u8(&out[offset], 32U, v, 32U);
            offset += 32U;
            remain -= 32U;
            rc = noxtls_blake2b_init(&ctx, (remain > 64U) ? 64U : remain, NULL, 0U);
            if (rc == NOXTLS_RETURN_SUCCESS) {
                rc = noxtls_blake2_update(&ctx, v, 64U);
            }
            if (rc == NOXTLS_RETURN_SUCCESS) {
                rc = noxtls_blake2_finish(&ctx, v);
            }
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            noxtls_copy_u8(&out[offset], (size_t)remain, v, (size_t)remain);
        }
    }
    noxtls_secure_zero(&ctx, sizeof(ctx));
    noxtls_secure_zero(v, sizeof(v));
    return rc;
}

/* fBlaMka: a + b + 2 * lo32(a) * lo32(b). */
static uint64_t noxtls_argon2_mix(uint64_t a, uint64_t b)
{
    return a + b + (2U * (a & 0xFFFFFFFFULL) * (b & 0xFFFFFFFFULL));
}

/* Permutation P over 16 words of blk selected by idx. */
static void noxtls_argon2_permute(uint64_t *blk, const uint32_t idx[16])
{
    static const uint8_t g[8][4] = {
        { 0U, 4U, 8U, 12U }, { 1U, 5U, 9U, 13U }, { 2U, 6U, 10U, 14U }, { 3U, 7U, 11U, 15U },
        { 0U, 5U, 10U, 15U }, { 1U, 6U, 11U, 12U }, { 2U, 7U, 8U, 13U }, { 3U, 4U, 9U, 14U }
    };
    uint32_t i;

    for (i = 0U; i < 8U; i += 1U) {
        uint64_t *a = &blk[idx[g[i][0]]];
        uint64_t *b = &blk[idx[g[i][1]]];
        uint64_t *c = &blk[idx[g[i][2]]];
        uint64_t *d = &blk[idx[g[i][3]]];

        *a = noxtls_argon2_mix(*a, *b);
        *d = NOXTLS_ARGON2_ROTR(*d ^ *a, 32U);
        *c = noxtls_argon2_mix(*c, *d);
        *b = NOXTLS_ARGON2_ROTR(*b ^ *c, 24U);
        *a = noxtls_argon2_mix(*a, *b);
        *d = NOXTLS_ARGON2_ROTR(*d ^ *a, 16U);
        *c = noxtls_argon2_mix(*c, *d);
        *b = NOXTLS_ARGON2_ROTR(*b ^ *c, 63U);
    }
}

/*
 * Compression G: next = P(prev ^ ref) ^ prev ^ ref (^ old next when with_xor).
 * r is a scratch block; next may alias ref.
 */
static void noxtls_argon2_compress(const uint64_t *prev, const uint64_t *ref, uint64_t *next,
                                   uint64_t *r, int with_xor)
{
    uint32_t idx[16];
    uint32_t i;
    uint32_t j;

    for (i = 0U; i < NOXTLS_ARGON2_BLOCK_WORDS; i += 1U) {
        r[i] = prev[i] ^ ref[i];
    }
    /* next keeps prev ^ ref (^ old next) while r is permuted. */
    for (i = 0U; i < NOXTLS_ARGON2_BLOCK_WORDS; i += 1U) {
        next[i] = (with_xor != 0) ? (next[i] ^ r[i]) : r[i];
    }
    for (i = 0U; i < 8U; i += 1U) {
        for (j = 0U; j < 16U; j += 1U) {
            idx[j] = (16U * i) + j;
        }
        noxtls_argon2_permute(r, idx);
    }
    for (i = 0U; i < 8U; i += 1U) {
        for (j = 0U; j < 8U; j += 1U) {
            idx[2U * j] = (2U * i) + (16U * j);
            idx[(2U * j) + 1U] = (2U * i) + (16U * j) + 1U;
        }
        noxtls_argon2_permute(r, idx);
    }
    for (i = 0U; i < NOXTLS_ARGON2_BLOCK_WORDS; i += 1U) {
        next[i] ^= r[i];
    }
}

size_t noxtls_argon2id_work_size(uint32_t memory_kib, uint32_t lanes)
{
    uint64_t blocks;
    uint64_t total;

    if ((lanes == 0U) || (lanes > 0xFFFFFFU) || ((uint64_t)memory_kib < (8ULL * (uint64_t)lanes))) {
        return 0U;
    }
    blocks = ((uint64_t)memory_kib / (4ULL * (uint64_t)lanes)) * (4ULL * (uint64_t)lanes);
    total = (blocks + NOXTLS_ARGON2_SCRATCH) * NOXTLS_ARGON2_BLOCK_BYTES;
    return (total > (uint64_t)SIZE_MAX) ? 0U : (size_t)total;
}

/* H0 || LE32(column) || LE32(lane) -> first two blocks of each lane. */
static noxtls_return_t noxtls_argon2_first_blocks(const noxtls_argon2id_params_t *params, uint32_t out_len,
                                                  uint64_t *blocks, uint32_t lane_len)
{
    noxtls_blake2_ctx_t ctx;
    uint8_t h0[72];
    uint8_t bytes[NOXTLS_ARGON2_BLOCK_BYTES];
    uint32_t head[6];
    uint32_t i;
    uint32_t j;
    uint32_t lane;
    noxtls_return_t rc;

    head[0] = params->lanes;
    head[1] = out_len;
    head[2] = params->memory_kib;
    head[3] = params->passes;
    head[4] = NOXTLS_ARGON2_VERSION;
    head[5] = NOXTLS_ARGON2_TYPE_ID;

    rc = noxtls_blake2b_init(&ctx, 64U, NULL, 0U);
    for (i = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (i < 6U); i += 1U) {
        uint8_t le[4];

        noxtls_argon2_store_le32(le, head[i]);
        rc = noxtls_blake2_update(&ctx, le, 4U);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_argon2_absorb(&ctx, params->password, params->password_len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_argon2_absorb(&ctx, params->salt, params->salt_len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_argon2_absorb(&ctx, params->secret, params->secret_len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_argon2_absorb(&ctx, params->ad, params->ad_len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_blake2_finish(&ctx, h0);
    }
    for (lane = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (lane < params->lanes); lane += 1U) {
        for (j = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (j < 2U); j += 1U) {
            uint64_t *dst = &blocks[(((size_t)lane * lane_len) + j) * NOXTLS_ARGON2_BLOCK_WORDS];

            noxtls_argon2_store_le32(&h0[64], j);
            noxtls_argon2_store_le32(&h0[68], lane);
            rc = noxtls_argon2_hprime(h0, 72U, bytes, NOXTLS_ARGON2_BLOCK_BYTES);
            for (i = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (i < NOXTLS_ARGON2_BLOCK_WORDS); i += 1U) {
                uint64_t w = 0U;
                uint32_t k;

                for (k = 0U; k < 8U; k += 1U) {
                    w |= (uint64_t)bytes[(8U * i) + k] << (8U * k);
                }
                dst[i] = w;
            }
        }
    }
    noxtls_secure_zero(&ctx, sizeof(ctx));
    noxtls_secure_zero(h0, sizeof(h0));
    noxtls_secure_zero(bytes, sizeof(bytes));
    return rc;
}

/* Position of the segment being filled. */
typedef struct
{
    uint32_t pass;
    uint32_t slice;
    uint32_t lane;
    uint32_t lanes;
    uint32_t passes;
    uint32_t lane_len;
    uint32_t seg_len;
} noxtls_argon2_pos_t;

static void noxtls_argon2_fill_segment(uint64_t *blocks, uint64_t *scratch, const noxtls_argon2_pos_t *pos)
{
    uint64_t *r = &scratch[0];
    uint64_t *address = &scratch[NOXTLS_ARGON2_BLOCK_WORDS];
    uint64_t *input = &scratch[2U * NOXTLS_ARGON2_BLOCK_WORDS];
    /* Argon2id: data-independent addressing in the first two slices of the first pass. */
    int independent = ((pos->pass == 0U) && (pos->slice < 2U)) ? 1 : 0;
    uint32_t start = ((pos->pass == 0U) && (pos->slice == 0U)) ? 2U : 0U;
    uint32_t i;

    if (independent != 0) {
        noxtls_secure_zero(input, NOXTLS_ARGON2_BLOCK_BYTES);
        input[0] = pos->pass;
        input[1] = pos->lane;
        input[2] = pos->slice;
        input[3] = (uint64_t)pos->lanes * pos->lane_len;
        input[4] = pos->passes;
        input[5] = NOXTLS_ARGON2_TYPE_ID;
    }

    for (i = 0U; i < pos->seg_len; i += 1U) {
        uint32_t col = (pos->slice * pos->seg_len) + i;
        uint32_t prev_col = (col == 0U) ? (pos->lane_len - 1U) : (col - 1U);
        uint64_t *cur = &blocks[(((size_t)pos->lane * pos->lane_len) + col) * NOXTLS_ARGON2_BLOCK_WORDS];
        const uint64_t *prev = &blocks[(((size_t)pos->lane * pos->lane_len) + prev_col) * NOXTLS_ARGON2_BLOCK_WORDS];
        uint64_t rnd;
        uint32_t ref_lane;
        uint32_t area;
        uint32_t ref_col;
        uint64_t x;

        /* Address blocks are generated even for the two skipped entries of the first segment. */
        if ((independent != 0) && (((i % NOXTLS_ARGON2_BLOCK_WORDS) == 0U) || (i == start))) {
            static const uint64_t zero_block[NOXTLS_ARGON2_BLOCK_WORDS] = { 0U };

            if (i >= start) {
                input[6] = ((uint64_t)i / NOXTLS_ARGON2_BLOCK_WORDS) + 1U;
                noxtls_argon2_compress(zero_block, input, address, r, 0);
                noxtls_argon2_compress(zero_block, address, address, r, 0);
            }
        }
        if (i < start) {
            continue;
        }
        rnd = (independent != 0) ? address[i % NOXTLS_ARGON2_BLOCK_WORDS] : prev[0];

        ref_lane = (uint32_t)(rnd >> 32U) % pos->lanes;
        if ((pos->pass == 0U) && (pos->slice == 0U)) {
            ref_lane = pos->lane;
        }
        /* Size of the reference area (RFC 9106 section 3.4.1.3). */
        if (pos->pass == 0U) {
            area = pos->slice * pos->seg_len;
        } else {
            area = pos->lane_len - pos->seg_len;
        }
        if (ref_lane == pos->lane) {
            area = (area + i) - 1U;
        } else if (i == 0U) {
            area -= 1U;
        } else {
            /* Other lane, not the first index: whole finished slices. */
        }
        x = rnd & 0xFFFFFFFFULL;
        x = (x * x) >> 32U;
        x = ((uint64_t)area * x) >> 32U;
        ref_col = (uint32_t)(area - 1U - (uint32_t)x);
        if ((pos->pass != 0U) && (pos->slice != (NOXTLS_ARGON2_SYNC_POINTS - 1U))) {
            ref_col = (uint32_t)((ref_col + ((pos->slice + 1U) * pos->seg_len)) % pos->lane_len);
        }
        noxtls_argon2_compress(prev,
                               &blocks[(((size_t)ref_lane * pos->lane_len) + ref_col) * NOXTLS_ARGON2_BLOCK_WORDS],
                               cur, r, (pos->pass != 0U) ? 1 : 0);
    }
}

noxtls_return_t noxtls_argon2id_with_limit(const noxtls_argon2id_params_t *params,
                                           size_t max_memory, uint64_t max_work,
                                           uint64_t *work, size_t work_len,
                                           uint8_t *out, uint32_t out_len)
{
    noxtls_argon2_pos_t pos;
    uint8_t bytes[NOXTLS_ARGON2_BLOCK_BYTES];
    uint64_t *mem = work;
    uint64_t *blocks;
    uint64_t *final_block;
    size_t need;
    uint32_t i;
    uint32_t lane;
    uint64_t cost;
    noxtls_return_t rc;

    if ((params == NULL) || (out == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if (((params->password == NULL) && (params->password_len != 0U)) || (params->salt == NULL) ||
        ((params->secret == NULL) && (params->secret_len != 0U)) ||
        ((params->ad == NULL) && (params->ad_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    need = noxtls_argon2id_work_size(params->memory_kib, params->lanes);
    if ((need == 0U) || (params->passes == 0U) || (params->salt_len < 8U) || (out_len < 4U)) {
        noxtls_secure_zero(out, (size_t)out_len);
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    pos.lanes = params->lanes;
    pos.passes = params->passes;
    pos.seg_len = params->memory_kib / (params->lanes * NOXTLS_ARGON2_SYNC_POINTS);
    pos.lane_len = pos.seg_len * NOXTLS_ARGON2_SYNC_POINTS;
    /*
     * Both ceilings are checked before any allocation or work. The work is
     * passes * m' block operations plus, for a tag over 64 bytes, H' hashing one
     * 128-byte BLAKE2b block per 32 tag bytes (8 of them per block operation),
     * plus one per whole KiB that the H0 pre-hash absorbs from the inputs.
     * The sum is below 2^64.
     */
    cost = (uint64_t)pos.passes * ((uint64_t)pos.lanes * (uint64_t)pos.lane_len);
    if (out_len > 64U) {
        cost += ((((uint64_t)out_len - 1U) / 32U) + 8U) / 8U;
    }
    cost += ((uint64_t)params->password_len + (uint64_t)params->salt_len +
             (uint64_t)params->secret_len + (uint64_t)params->ad_len) / 1024U;
    if ((need > max_memory) || (cost > max_work)) {
        noxtls_secure_zero(out, (size_t)out_len);
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if (mem == NULL) {
        mem = (uint64_t *)noxtls_malloc(need);
        if (mem == NULL) {
            noxtls_secure_zero(out, (size_t)out_len);
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
    } else if (work_len < need) {
        noxtls_secure_zero(out, (size_t)out_len);
        return NOXTLS_RETURN_BUFFER_TOO_SMALL;
    } else {
        /* Caller buffer is large enough. */
    }

    /* Layout: three scratch blocks, then the m' memory blocks. */
    blocks = &mem[NOXTLS_ARGON2_SCRATCH * NOXTLS_ARGON2_BLOCK_WORDS];

    rc = noxtls_argon2_first_blocks(params, out_len, blocks, pos.lane_len);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        for (pos.pass = 0U; pos.pass < params->passes; pos.pass += 1U) {
            for (pos.slice = 0U; pos.slice < NOXTLS_ARGON2_SYNC_POINTS; pos.slice += 1U) {
                for (pos.lane = 0U; pos.lane < params->lanes; pos.lane += 1U) {
                    noxtls_argon2_fill_segment(blocks, mem, &pos);
                }
            }
        }
        /* C = XOR of the last column; tag = H'(C). */
        final_block = &mem[0];
        noxtls_secure_zero(final_block, NOXTLS_ARGON2_BLOCK_BYTES);
        for (lane = 0U; lane < params->lanes; lane += 1U) {
            const uint64_t *last = &blocks[(((size_t)lane * pos.lane_len) + (pos.lane_len - 1U)) *
                                           NOXTLS_ARGON2_BLOCK_WORDS];

            for (i = 0U; i < NOXTLS_ARGON2_BLOCK_WORDS; i += 1U) {
                final_block[i] ^= last[i];
            }
        }
        for (i = 0U; i < NOXTLS_ARGON2_BLOCK_BYTES; i += 1U) {
            bytes[i] = (uint8_t)((final_block[i / 8U] >> (8U * (i % 8U))) & 0xFFU);
        }
        rc = noxtls_argon2_hprime(bytes, NOXTLS_ARGON2_BLOCK_BYTES, out, out_len);
    }
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(out, (size_t)out_len);
    }
    noxtls_secure_zero(bytes, sizeof(bytes));
    noxtls_secure_zero(mem, need);
    if (work == NULL) {
        noxtls_free(mem);
    }
    return rc;
}

noxtls_return_t noxtls_argon2id(const noxtls_argon2id_params_t *params,
                                uint64_t *work, size_t work_len,
                                uint8_t *out, uint32_t out_len)
{
    return noxtls_argon2id_with_limit(params, (size_t)NOXTLS_KDF_MAX_MEMORY_BYTES,
                                      (uint64_t)NOXTLS_KDF_MAX_WORK_BLOCKS, work, work_len, out, out_len);
}

noxtls_return_t noxtls_argon2id_self_test(void)
{
    static const uint8_t expected[32] = {
        0x0dU, 0x64U, 0x0dU, 0xf5U, 0x8dU, 0x78U, 0x76U, 0x6cU, 0x08U, 0xc0U, 0x37U, 0xa3U, 0x4aU, 0x8bU, 0x53U, 0xc9U,
        0xd0U, 0x1eU, 0xf0U, 0x45U, 0x2dU, 0x75U, 0xb6U, 0x5eU, 0xb5U, 0x25U, 0x20U, 0xe9U, 0x6bU, 0x01U, 0xe6U, 0x59U
    };
    uint8_t password[32];
    uint8_t salt[16];
    uint8_t secret[8];
    uint8_t ad[12];
    uint8_t out[32];
    noxtls_argon2id_params_t params;
    noxtls_return_t rc;

    noxtls_fill_u8(password, sizeof(password), 0x01U, sizeof(password));
    noxtls_fill_u8(salt, sizeof(salt), 0x02U, sizeof(salt));
    noxtls_fill_u8(secret, sizeof(secret), 0x03U, sizeof(secret));
    noxtls_fill_u8(ad, sizeof(ad), 0x04U, sizeof(ad));
    params.password = password;
    params.password_len = (uint32_t)sizeof(password);
    params.salt = salt;
    params.salt_len = (uint32_t)sizeof(salt);
    params.secret = secret;
    params.secret_len = (uint32_t)sizeof(secret);
    params.ad = ad;
    params.ad_len = (uint32_t)sizeof(ad);
    params.passes = 3U;
    params.memory_kib = 32U;
    params.lanes = 4U;
    /* Explicit limits (35 KiB, 3 passes of 32 blocks): independent of the configured ceilings. */
    rc = noxtls_argon2id_with_limit(&params, (size_t)35U * 1024U, 96U, NULL, 0U, out, (uint32_t)sizeof(out));
    if (rc == NOXTLS_RETURN_SUCCESS) {
        if (noxtls_ct_memcmp(out, expected, sizeof(out)) != 0) {
            rc = NOXTLS_RETURN_FAILED;
        }
    }
    return rc;
}

#endif /* NOXTLS_FEATURE_ARGON2 */

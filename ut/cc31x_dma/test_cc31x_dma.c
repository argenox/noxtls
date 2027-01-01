/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    test_cc31x_dma.c
* Summary: Host-mocked unit tests for clean-room Nordic CryptoCell-310 / 312
*          bulk DMA AES (ECB/CBC/CTR/CMAC/CCM/GCM) & SHA-224/256 backend.
*****************************************************************************/

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "noxtls_aes.h"
#include "noxtls_aes_accel.h"
#include "noxtls_cc31x_dma.h"
#include "noxtls_cc31x_regs.h"
#include "noxtls_common.h"
#include "noxtls_sha.h"
#include "noxtls_sha256_accel_port.h"

/* =========================================================================
 * Minimal standalone reference AES-128/192/256 + SHA-256 for functional mock
 * ========================================================================= */
static const uint8_t k_sbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static const uint8_t k_inv_sbox[256] = {
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
};

static uint8_t gf_mul(uint8_t a, uint8_t b)
{
    uint8_t p = 0U;
    uint32_t i = 0U;
    for (i = 0U; i < 8U; i += 1U) {
        if ((b & 1U) != 0U) { p ^= a; }
        uint8_t hi = (uint8_t)(a & 0x80U);
        a = (uint8_t)(a << 1U);
        if (hi != 0U) { a ^= 0x1BU; }
        b >>= 1U;
    }
    return p;
}

static void ref_aes_expand(const uint8_t *key, uint32_t nk, uint8_t rk[240])
{
    static const uint8_t rcon[11] = {0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36};
    uint32_t nr = nk + 6U;
    uint32_t total = 4U * (nr + 1U);
    uint32_t i = 0U;
    memcpy(rk, key, nk * 4U);
    for (i = nk; i < total; i += 1U) {
        uint8_t t[4];
        memcpy(t, &rk[(i - 1U) * 4U], 4U);
        if ((i % nk) == 0U) {
            uint8_t tmp = t[0];
            t[0] = (uint8_t)(k_sbox[t[1]] ^ rcon[i / nk]);
            t[1] = k_sbox[t[2]];
            t[2] = k_sbox[t[3]];
            t[3] = k_sbox[tmp];
        } else if ((nk > 6U) && ((i % nk) == 4U)) {
            t[0] = k_sbox[t[0]]; t[1] = k_sbox[t[1]];
            t[2] = k_sbox[t[2]]; t[3] = k_sbox[t[3]];
        } else {
            /* No extra transform. */
        }
        rk[i * 4U + 0U] = (uint8_t)(rk[(i - nk) * 4U + 0U] ^ t[0]);
        rk[i * 4U + 1U] = (uint8_t)(rk[(i - nk) * 4U + 1U] ^ t[1]);
        rk[i * 4U + 2U] = (uint8_t)(rk[(i - nk) * 4U + 2U] ^ t[2]);
        rk[i * 4U + 3U] = (uint8_t)(rk[(i - nk) * 4U + 3U] ^ t[3]);
    }
}

static void ref_aes_enc_block(const uint8_t *key, uint32_t nk, const uint8_t in[16], uint8_t out[16])
{
    uint8_t rk[240];
    uint8_t s[16];
    uint32_t nr = nk + 6U;
    uint32_t r = 0U, i = 0U;
    ref_aes_expand(key, nk, rk);
    for (i = 0U; i < 16U; i += 1U) { s[i] = (uint8_t)(in[i] ^ rk[i]); }
    for (r = 1U; r <= nr; r += 1U) {
        uint8_t t[16];
        for (i = 0U; i < 16U; i += 1U) { s[i] = k_sbox[s[i]]; }
        t[0]=s[0];  t[1]=s[5];  t[2]=s[10]; t[3]=s[15];
        t[4]=s[4];  t[5]=s[9];  t[6]=s[14]; t[7]=s[3];
        t[8]=s[8];  t[9]=s[13]; t[10]=s[2]; t[11]=s[7];
        t[12]=s[12];t[13]=s[1]; t[14]=s[6]; t[15]=s[11];
        if (r < nr) {
            for (i = 0U; i < 4U; i += 1U) {
                uint8_t a0=t[4*i+0], a1=t[4*i+1], a2=t[4*i+2], a3=t[4*i+3];
                s[4*i+0] = (uint8_t)(gf_mul(a0,2)^gf_mul(a1,3)^a2^a3);
                s[4*i+1] = (uint8_t)(a0^gf_mul(a1,2)^gf_mul(a2,3)^a3);
                s[4*i+2] = (uint8_t)(a0^a1^gf_mul(a2,2)^gf_mul(a3,3));
                s[4*i+3] = (uint8_t)(gf_mul(a0,3)^a1^a2^gf_mul(a3,2));
            }
        } else {
            memcpy(s, t, 16U);
        }
        for (i = 0U; i < 16U; i += 1U) { s[i] ^= rk[r * 16U + i]; }
    }
    memcpy(out, s, 16U);
}

static void ref_aes_dec_block(const uint8_t *key, uint32_t nk, const uint8_t in[16], uint8_t out[16])
{
    uint8_t rk[240];
    uint8_t s[16];
    uint32_t nr = nk + 6U;
    uint32_t r = 0U, i = 0U;
    ref_aes_expand(key, nk, rk);
    for (i = 0U; i < 16U; i += 1U) { s[i] = (uint8_t)(in[i] ^ rk[nr * 16U + i]); }
    for (r = nr; r >= 1U; r -= 1U) {
        uint8_t t[16];
        t[0]=s[0];  t[1]=s[13]; t[2]=s[10]; t[3]=s[7];
        t[4]=s[4];  t[5]=s[1];  t[6]=s[14]; t[7]=s[11];
        t[8]=s[8];  t[9]=s[5];  t[10]=s[2]; t[11]=s[15];
        t[12]=s[12];t[13]=s[9]; t[14]=s[6]; t[15]=s[3];
        for (i = 0U; i < 16U; i += 1U) { s[i] = (uint8_t)(k_inv_sbox[t[i]] ^ rk[(r - 1U) * 16U + i]); }
        if (r > 1U) {
            for (i = 0U; i < 4U; i += 1U) {
                uint8_t a0=s[4*i+0], a1=s[4*i+1], a2=s[4*i+2], a3=s[4*i+3];
                t[4*i+0] = (uint8_t)(gf_mul(a0,14)^gf_mul(a1,11)^gf_mul(a2,13)^gf_mul(a3,9));
                t[4*i+1] = (uint8_t)(gf_mul(a0,9)^gf_mul(a1,14)^gf_mul(a2,11)^gf_mul(a3,13));
                t[4*i+2] = (uint8_t)(gf_mul(a0,13)^gf_mul(a1,9)^gf_mul(a2,14)^gf_mul(a3,11));
                t[4*i+3] = (uint8_t)(gf_mul(a0,11)^gf_mul(a1,13)^gf_mul(a2,9)^gf_mul(a3,14));
            }
            memcpy(s, t, 16U);
        }
    }
    memcpy(out, s, 16U);
}

static uint32_t rotr32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32U - n)); }

static void ref_sha256_block(uint32_t h[8], const uint8_t blk[64])
{
    static const uint32_t k[64] = {
        0x428a2f98U,0x71374491U,0xb5c0fbcfU,0xe9b5dba5U,0x3956c25bU,0x59f111f1U,0x923f82a4U,0xab1c5ed5U,
        0xd807aa98U,0x12835b01U,0x243185beU,0x550c7dc3U,0x72be5d74U,0x80deb1feU,0x9bdc06a7U,0xc19bf174U,
        0xe49b69c1U,0xefbe4786U,0x0fc19dc6U,0x240ca1ccU,0x2de92c6fU,0x4a7484aaU,0x5cb0a9dcU,0x76f988daU,
        0x983e5152U,0xa831c66dU,0xb00327c8U,0xbf597fc7U,0xc6e00bf3U,0xd5a79147U,0x06ca6351U,0x14292967U,
        0x27b70a85U,0x2e1b2138U,0x4d2c6dfcU,0x53380d13U,0x650a7354U,0x766a0abbU,0x81c2c92eU,0x92722c85U,
        0xa2bfe8a1U,0xa81a664bU,0xc24b8b70U,0xc76c51a3U,0xd192e819U,0xd6990624U,0xf40e3585U,0x106aa070U,
        0x19a4c116U,0x1e376c08U,0x2748774cU,0x34b0bcb5U,0x391c0cb3U,0x4ed8aa4aU,0x5b9cca4fU,0x682e6ff3U,
        0x748f82eeU,0x78a5636fU,0x84c87814U,0x8cc70208U,0x90befffaU,0xa4506cebU,0xbef9a3f7U,0xc67178f2U
    };
    uint32_t w[64], a, b, c, d, e, f, g, hh, i;
    for (i = 0U; i < 16U; i += 1U) {
        w[i] = ((uint32_t)blk[4*i] << 24U) | ((uint32_t)blk[4*i+1] << 16U) |
               ((uint32_t)blk[4*i+2] << 8U) | (uint32_t)blk[4*i+3];
    }
    for (i = 16U; i < 64U; i += 1U) {
        uint32_t s0 = rotr32(w[i-15], 7U) ^ rotr32(w[i-15], 18U) ^ (w[i-15] >> 3U);
        uint32_t s1 = rotr32(w[i-2], 17U) ^ rotr32(w[i-2], 19U) ^ (w[i-2] >> 10U);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    a=h[0]; b=h[1]; c=h[2]; d=h[3]; e=h[4]; f=h[5]; g=h[6]; hh=h[7];
    for (i = 0U; i < 64U; i += 1U) {
        uint32_t s1 = rotr32(e, 6U) ^ rotr32(e, 11U) ^ rotr32(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = hh + s1 + ch + k[i] + w[i];
        uint32_t s0 = rotr32(a, 2U) ^ rotr32(a, 13U) ^ rotr32(a, 22U);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + maj;
        hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
}

/* =========================================================================
 * Functional CC310 / CC312 DMA MMIO emulator
 * ========================================================================= */
typedef struct {
    uint32_t wrapper_en;
    uint32_t aes_clk;
    uint32_t hash_clk;
    uint32_t pka_clk;
    uint32_t dma_clk;
    uint32_t crypto_ctl;
    uint32_t aes_ctrl;
    uint32_t aes_key[8];
    uint32_t aes_iv[4];
    uint32_t aes_ctr[4];
    uint32_t aes_rem;
    uint8_t  cmac_k1[16];
    uint8_t  cmac_k2[16];
    uint32_t hash_ctrl;
    uint32_t hash_pad_en;
    uint32_t hash_pad_auto;
    uint32_t hash_h[8];
    const uint8_t *src_ptr;
    uint8_t *dst_ptr;
    uint32_t src_addr;
    uint32_t dst_addr;
    uint32_t dst_size;
    /* Protocol/audit assertions */
    const uint8_t *flash_base;
    uint32_t flash_len;
    uint32_t dma_transfers;
    uint32_t flash_dma_violations;
    uint32_t pka_clk_touches;
    uint32_t key_order_violations;
    uint32_t hash_h_order_violations;
    int32_t  last_key_idx;
    int32_t  last_hash_idx;
    uint32_t last_aes_ctrl_used;
    uint32_t inject_timeout;
} cc31x_mock_t;

static cc31x_mock_t g_m;

static void mock_reset(void)
{
    memset(&g_m, 0, sizeof(g_m));
    g_m.last_key_idx = -1;
    g_m.last_hash_idx = 8;
}

static void u32_to_le(uint8_t *b, const uint32_t *w, uint32_t nw)
{
    uint32_t i;
    for (i = 0U; i < nw; i += 1U) {
        b[4*i+0] = (uint8_t)(w[i] & 0xFFU);
        b[4*i+1] = (uint8_t)((w[i] >> 8U) & 0xFFU);
        b[4*i+2] = (uint8_t)((w[i] >> 16U) & 0xFFU);
        b[4*i+3] = (uint8_t)((w[i] >> 24U) & 0xFFU);
    }
}

static void le_to_u32(uint32_t *w, const uint8_t *b, uint32_t nw)
{
    uint32_t i;
    for (i = 0U; i < nw; i += 1U) {
        w[i] = ((uint32_t)b[4*i+0]) | ((uint32_t)b[4*i+1] << 8U) |
               ((uint32_t)b[4*i+2] << 16U) | ((uint32_t)b[4*i+3] << 24U);
    }
}

static void cmac_shift_rb(uint8_t out[16], const uint8_t in[16])
{
    uint8_t msb = (uint8_t)(in[0] >> 7U);
    uint32_t i;
    for (i = 0U; i < 15U; i += 1U) {
        out[i] = (uint8_t)((in[i] << 1U) | (in[i + 1U] >> 7U));
    }
    out[15] = (uint8_t)(in[15] << 1U);
    if (msb != 0U) { out[15] ^= 0x87U; }
}

static void ctr_inc_be(uint8_t c[16])
{
    int i;
    for (i = 15; i >= 0; i -= 1) {
        uint32_t v = (uint32_t)c[i] + 1U;
        c[i] = (uint8_t)v;
        if ((v & 0xFFU) != 0U) { break; }
    }
}

static void mock_exec_dma(uint32_t src_size)
{
    const uint8_t *src = g_m.src_ptr;
    uint8_t *dst = g_m.dst_ptr;

    if ((g_m.flash_base != NULL) &&
        ((uintptr_t)src >= (uintptr_t)g_m.flash_base) &&
        ((uintptr_t)src < ((uintptr_t)g_m.flash_base + g_m.flash_len))) {
        g_m.flash_dma_violations += 1U;
    }
    g_m.dma_transfers += 1U;

    if (g_m.crypto_ctl == NOXTLS_CC31X_CTL_MODE_HASH_ONLY) {
        uint32_t off;
        for (off = 0U; (off + 64U) <= src_size; off += 64U) {
            ref_sha256_block(g_m.hash_h, &src[off]);
        }
        return;
    }

    if (g_m.crypto_ctl == NOXTLS_CC31X_CTL_MODE_AES_ONLY) {
        uint32_t dec = (g_m.aes_ctrl >> NOXTLS_CC31X_AES_CTRL_DEC_SHIFT) & 1U;
        uint32_t mode = (g_m.aes_ctrl >> NOXTLS_CC31X_AES_CTRL_MODE_SHIFT) & 7U;
        uint32_t nk_enc = (g_m.aes_ctrl >> NOXTLS_CC31X_AES_CTRL_NK_SHIFT) & 3U;
        uint32_t nk = (nk_enc == 0U) ? 4U : ((nk_enc == 1U) ? 6U : 8U);
        uint8_t key[32], iv[16], ctr[16];
        uint32_t off;

        g_m.last_aes_ctrl_used = g_m.aes_ctrl;
        u32_to_le(key, g_m.aes_key, nk);
        u32_to_le(iv, g_m.aes_iv, 4U);
        u32_to_le(ctr, g_m.aes_ctr, 4U);

        if (mode == NOXTLS_CC31X_AES_MODE_ECB) {
            for (off = 0U; off < src_size; off += 16U) {
                uint8_t tmp[16];
                if (dec != 0U) { ref_aes_dec_block(key, nk, &src[off], tmp); }
                else           { ref_aes_enc_block(key, nk, &src[off], tmp); }
                memcpy(&dst[off], tmp, 16U);
            }
        } else if (mode == NOXTLS_CC31X_AES_MODE_CBC) {
            for (off = 0U; off < src_size; off += 16U) {
                uint8_t blk[16], out[16];
                uint32_t j;
                if (dec == 0U) {
                    for (j = 0U; j < 16U; j += 1U) { blk[j] = (uint8_t)(src[off + j] ^ iv[j]); }
                    ref_aes_enc_block(key, nk, blk, out);
                    memcpy(iv, out, 16U);
                    memcpy(&dst[off], out, 16U);
                } else {
                    memcpy(blk, &src[off], 16U);
                    ref_aes_dec_block(key, nk, blk, out);
                    for (j = 0U; j < 16U; j += 1U) { dst[off + j] = (uint8_t)(out[j] ^ iv[j]); }
                    memcpy(iv, blk, 16U);
                }
            }
            le_to_u32(g_m.aes_iv, iv, 4U);
        } else if (mode == NOXTLS_CC31X_AES_MODE_CTR) {
            for (off = 0U; off < src_size; off += 16U) {
                uint8_t ks[16];
                uint32_t j;
                ref_aes_enc_block(key, nk, ctr, ks);
                ctr_inc_be(ctr);
                for (j = 0U; j < 16U; j += 1U) { dst[off + j] = (uint8_t)(src[off + j] ^ ks[j]); }
            }
            le_to_u32(g_m.aes_ctr, ctr, 4U);
        } else if (mode == NOXTLS_CC31X_AES_MODE_CBC_MAC) {
            for (off = 0U; off < src_size; off += 16U) {
                uint32_t j;
                for (j = 0U; j < 16U; j += 1U) { iv[j] ^= src[off + j]; }
                ref_aes_enc_block(key, nk, iv, iv);
            }
            le_to_u32(g_m.aes_iv, iv, 4U);
        } else if (mode == NOXTLS_CC31X_AES_MODE_CMAC) {
            off = 0U;
            while (off < src_size) {
                uint32_t take = (src_size - off >= 16U) ? 16U : (src_size - off);
                uint8_t blk[16] = { 0U };
                uint32_t j;
                memcpy(blk, &src[off], take);
                g_m.aes_rem -= take;
                if (g_m.aes_rem == 0U) {
                    if (take == 16U) {
                        for (j = 0U; j < 16U; j += 1U) { blk[j] ^= g_m.cmac_k1[j]; }
                    } else {
                        blk[take] = 0x80U;
                        for (j = 0U; j < 16U; j += 1U) { blk[j] ^= g_m.cmac_k2[j]; }
                    }
                }
                for (j = 0U; j < 16U; j += 1U) { iv[j] ^= blk[j]; }
                ref_aes_enc_block(key, nk, iv, iv);
                off += take;
            }
            le_to_u32(g_m.aes_iv, iv, 4U);
        } else {
            /* Other mode. */
        }
    }
}

uint32_t noxtls_cc31x_dma_mock_read(uint32_t offset)
{
    if (g_m.inject_timeout != 0U) {
        if ((offset == NOXTLS_CC31X_DIN_MEM_DMA_BUSY_OFF) ||
            (offset == NOXTLS_CC31X_DOUT_MEM_DMA_BUSY_OFF) ||
            (offset == NOXTLS_CC31X_CRYPTO_BUSY_OFF) ||
            (offset == NOXTLS_CC31X_AES_BUSY_OFF) ||
            (offset == NOXTLS_CC31X_HASH_BUSY_OFF)) {
            return 1U;
        }
    }
    if ((offset >= NOXTLS_CC31X_AES_IV_0_BASE_OFF) && (offset < NOXTLS_CC31X_AES_IV_0_BASE_OFF + 16U)) {
        return g_m.aes_iv[(offset - NOXTLS_CC31X_AES_IV_0_BASE_OFF) / 4U];
    }
    if ((offset >= NOXTLS_CC31X_HASH_H_BASE_OFF) && (offset < NOXTLS_CC31X_HASH_H_BASE_OFF + 32U)) {
        return g_m.hash_h[(offset - NOXTLS_CC31X_HASH_H_BASE_OFF) / 4U];
    }
    return 0U;
}

void noxtls_cc31x_dma_mock_write(uint32_t offset, uint32_t val)
{
    if (offset == NOXTLS_CC31X_AES_CLK_ENABLE_OFF) { g_m.aes_clk = val; return; }
    if (offset == NOXTLS_CC31X_HASH_CLK_ENABLE_OFF) { g_m.hash_clk = val; return; }
    if (offset == NOXTLS_CC31X_PKA_CLK_ENABLE_OFF) { g_m.pka_clk = val; g_m.pka_clk_touches += 1U; return; }
    if (offset == NOXTLS_CC31X_DMA_CLK_ENABLE_OFF) { g_m.dma_clk = val; return; }
    if (offset == NOXTLS_CC31X_CRYPTO_CTL_OFF) { g_m.crypto_ctl = val; return; }
    if (offset == NOXTLS_CC31X_AES_CONTROL_OFF) { g_m.aes_ctrl = val; g_m.last_key_idx = -1; return; }
    if (offset == NOXTLS_CC31X_AES_REMAINING_OFF) { g_m.aes_rem = val; return; }
    if (offset == NOXTLS_CC31X_AES_CMAC_INIT_OFF) {
        uint32_t nk_enc = (g_m.aes_ctrl >> NOXTLS_CC31X_AES_CTRL_NK_SHIFT) & 3U;
        uint32_t nk = (nk_enc == 0U) ? 4U : ((nk_enc == 1U) ? 6U : 8U);
        uint8_t key[32], z[16] = {0U}, l_blk[16];
        u32_to_le(key, g_m.aes_key, nk);
        ref_aes_enc_block(key, nk, z, l_blk);
        cmac_shift_rb(g_m.cmac_k1, l_blk);
        cmac_shift_rb(g_m.cmac_k2, g_m.cmac_k1);
        return;
    }
    if ((offset >= NOXTLS_CC31X_AES_KEY_0_BASE_OFF) && (offset < NOXTLS_CC31X_AES_KEY_0_BASE_OFF + 32U)) {
        int32_t idx = (int32_t)((offset - NOXTLS_CC31X_AES_KEY_0_BASE_OFF) / 4U);
        if ((val != 0U) && (idx != (g_m.last_key_idx + 1))) {
            g_m.key_order_violations += 1U;
        }
        g_m.last_key_idx = idx;
        g_m.aes_key[idx] = val;
        return;
    }
    if ((offset >= NOXTLS_CC31X_AES_IV_0_BASE_OFF) && (offset < NOXTLS_CC31X_AES_IV_0_BASE_OFF + 16U)) {
        g_m.aes_iv[(offset - NOXTLS_CC31X_AES_IV_0_BASE_OFF) / 4U] = val;
        return;
    }
    if ((offset >= NOXTLS_CC31X_AES_CTR_BASE_OFF) && (offset < NOXTLS_CC31X_AES_CTR_BASE_OFF + 16U)) {
        g_m.aes_ctr[(offset - NOXTLS_CC31X_AES_CTR_BASE_OFF) / 4U] = val;
        return;
    }
    if (offset == NOXTLS_CC31X_HASH_CONTROL_OFF) { g_m.hash_ctrl = val; g_m.last_hash_idx = 8; return; }
    if (offset == NOXTLS_CC31X_HASH_PAD_EN_OFF) { g_m.hash_pad_en = val; return; }
    if (offset == NOXTLS_CC31X_HASH_PAD_AUTO_OFF) { g_m.hash_pad_auto = val; return; }
    if ((offset >= NOXTLS_CC31X_HASH_H_BASE_OFF) && (offset < NOXTLS_CC31X_HASH_H_BASE_OFF + 32U)) {
        int32_t idx = (int32_t)((offset - NOXTLS_CC31X_HASH_H_BASE_OFF) / 4U);
        if ((val != 0U) && (idx != (g_m.last_hash_idx - 1))) {
            g_m.hash_h_order_violations += 1U;
        }
        g_m.last_hash_idx = idx;
        g_m.hash_h[idx] = val;
        return;
    }
    if (offset == NOXTLS_CC31X_DST_MEM_ADDR_OFF) { g_m.dst_addr = val; return; }
    if (offset == NOXTLS_CC31X_DST_MEM_SIZE_OFF) { g_m.dst_size = val; return; }
    if (offset == NOXTLS_CC31X_SRC_MEM_ADDR_OFF) { g_m.src_addr = val; return; }
    if (offset == NOXTLS_CC31X_SRC_MEM_SIZE_OFF) {
        if (g_m.inject_timeout == 0U) { mock_exec_dma(val); }
        return;
    }
}

uint32_t noxtls_cc31x_dma_mock_wrapper_read(void) { return g_m.wrapper_en; }
void noxtls_cc31x_dma_mock_wrapper_write(uint32_t val) { g_m.wrapper_en = val; }

void noxtls_cc31x_dma_mock_set_src_ptr(const void *ptr) { g_m.src_ptr = (const uint8_t *)ptr; }
void noxtls_cc31x_dma_mock_set_dst_ptr(void *ptr) { g_m.dst_ptr = (uint8_t *)ptr; }

uint8_t noxtls_cc31x_dma_mock_is_sram(const void *ptr, uint32_t len)
{
    uintptr_t p = (uintptr_t)ptr;
    (void)len;
    if ((g_m.flash_base != NULL) &&
        (p >= (uintptr_t)g_m.flash_base) &&
        (p < ((uintptr_t)g_m.flash_base + g_m.flash_len))) {
        return 0U;
    }
    return 1U;
}

/* =========================================================================
 * Test Runner
 * ========================================================================= */
static uint32_t g_pass = 0U;
static uint32_t g_fail = 0U;

static void expect(const char *msg, int cond)
{
    if (cond) {
        g_pass += 1U;
    } else {
        g_fail += 1U;
        fprintf(stderr, "FAIL: %s\n", msg);
    }
}

static void assert_hw_zeroized(const char *tag)
{
    uint32_t i;
    uint32_t nz = g_m.aes_clk | g_m.hash_clk | g_m.dma_clk | g_m.aes_ctrl | g_m.hash_ctrl | g_m.crypto_ctl;
    for (i = 0U; i < 8U; i += 1U) { nz |= g_m.aes_key[i] | g_m.hash_h[i]; }
    for (i = 0U; i < 4U; i += 1U) { nz |= g_m.aes_iv[i] | g_m.aes_ctr[i]; }
    expect(tag, nz == 0U);
}

int main(void)
{
    static const uint8_t key128[16] = {
        0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
    };
    static const uint8_t key256[32] = {
        0x60,0x3d,0xeb,0x10,0x15,0xca,0x71,0xbe,0x2b,0x73,0xae,0xf0,0x85,0x7d,0x77,0x81,
        0x1f,0x35,0x2c,0x07,0x3b,0x61,0x08,0xd7,0x2d,0x98,0x10,0xa3,0x09,0x14,0xdf,0xf4
    };
    static const uint8_t pt64[64] = {
        0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a,
        0xae,0x2d,0x8a,0x57,0x1e,0x03,0xac,0x9c,0x9e,0xb7,0x6f,0xac,0x45,0xaf,0x8e,0x51,
        0x30,0xc8,0x1c,0x46,0xa3,0x5c,0xe4,0x11,0xe5,0xfb,0xc1,0x19,0x1a,0x0a,0x52,0xef,
        0xf6,0x9f,0x24,0x45,0xdf,0x4f,0x9b,0x17,0xad,0x2b,0x41,0x7b,0xe6,0x6c,0x37,0x10
    };
    static const uint8_t cbc_iv[16] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
    };
    static const uint8_t cbc_exp[64] = {
        0x76,0x49,0xab,0xac,0x81,0x19,0xb2,0x46,0xce,0xe9,0x8e,0x9b,0x12,0xe9,0x19,0x7d,
        0x50,0x86,0xcb,0x9b,0x50,0x72,0x19,0xee,0x95,0xdb,0x11,0x3a,0x91,0x76,0x78,0xb2,
        0x73,0xbe,0xd6,0xb8,0xe3,0xc1,0x74,0x3b,0x71,0x16,0xe6,0x9e,0x22,0x22,0x95,0x16,
        0x3f,0xf1,0xca,0xa1,0x68,0x1f,0xac,0x09,0x12,0x0e,0xca,0x30,0x75,0x86,0xe1,0xa7
    };
    static const uint8_t ctr_iv[16] = {
        0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9,0xfa,0xfb,0xfc,0xfd,0xfe,0xff
    };
    static const uint8_t ctr_exp[64] = {
        0x87,0x4d,0x61,0x91,0xb6,0x20,0xe3,0x26,0x1b,0xef,0x68,0x64,0x99,0x0d,0xb6,0xce,
        0x98,0x06,0xf6,0x6b,0x79,0x70,0xfd,0xff,0x86,0x17,0x18,0x7b,0xb9,0xff,0xfd,0xff,
        0x5a,0xe4,0xdf,0x3e,0xdb,0xd5,0xd3,0x5e,0x5b,0x4f,0x09,0x02,0x0d,0xb0,0x3e,0xab,
        0x1e,0x03,0x1d,0xda,0x2f,0xbe,0x03,0xd1,0x79,0x21,0x70,0xa0,0xf3,0x00,0x9c,0xee
    };
    static const uint8_t cmac_exp[16] = {
        0x51,0xf0,0xbe,0xbf,0x7e,0x3b,0x9d,0x92,0xfc,0x49,0x74,0x17,0x79,0x36,0x3c,0xfe
    };
    static const uint8_t nonce12[12] = {1,2,3,4,5,6,7,8,9,10,11,12};
    static const uint8_t aad37[38] = "Associated Data longer than 16 bytes!";
    static const uint8_t ref_gcm77_ct[77] = {
        0x13,0xcd,0x98,0x25,0x10,0x11,0xc9,0xc1,0x2c,0x98,0x63,0xf3,0x8f,0x04,0xb3,0x39,
        0xa2,0x11,0xc6,0xf4,0xe1,0x2c,0x32,0x2f,0xb0,0xce,0xf6,0x8e,0xa2,0xf7,0x72,0x52,
        0xd9,0x87,0x48,0xa5,0x9a,0x39,0x8b,0x8a,0x9e,0x0b,0x83,0xa1,0x4f,0x7b,0xd6,0x68,
        0x87,0xb5,0xe1,0xf0,0xf7,0x9a,0x9d,0x8b,0x89,0x36,0x90,0x8d,0x34,0xe2,0xac,0x8c,
        0xa8,0xeb,0xe0,0x60,0x47,0x47,0x56,0x44,0x32,0xc9,0x6c,0x77,0xee
    };
    static const uint8_t ref_gcm77_tag[16] = {
        0x19,0x2e,0x09,0xae,0xeb,0xbc,0x76,0x5d,0x9b,0xb9,0x45,0x7f,0x46,0x9d,0xd2,0x05
    };
    static const uint8_t ref_ccm77_ct[77] = {
        0xc3,0x6b,0xcd,0x78,0x8d,0x5d,0xf9,0xb8,0x4b,0x41,0x72,0x54,0x30,0xbd,0x40,0x15,
        0x45,0x0b,0x99,0x43,0x7f,0xf4,0x86,0xf6,0x04,0x6c,0xfe,0xac,0x33,0xeb,0x55,0x43,
        0x93,0xb1,0x08,0x44,0x31,0x54,0xf4,0x5c,0x13,0x7f,0xd2,0x6b,0x46,0x68,0x2e,0xe6,
        0xab,0x1b,0x52,0x5a,0x26,0xd1,0x49,0xd8,0x25,0x57,0x17,0xad,0x07,0x43,0x5e,0x71,
        0xba,0x4c,0xb2,0x93,0x9a,0xf8,0x76,0x36,0x95,0x45,0x1c,0x13,0xce
    };
    static const uint8_t ref_ccm77_tag[16] = {
        0xaf,0x4c,0xe0,0x0f,0xa9,0x7f,0xff,0x9c,0x5f,0x8d,0xc8,0x22,0x56,0xa4,0x63,0x6c
    };

    uint8_t sram_in[1088] = { 0U };
    uint8_t sram_out[1088] = { 0U };
    uint8_t sram_dec[1088] = { 0U };
    uint8_t flash_sim[1024] = { 0U };
    uint8_t tag[16] = { 0U };
    uint32_t i;

    mock_reset();
    noxtls_cc31x_dma_reset_stats();
    g_m.flash_base = flash_sim;
    g_m.flash_len = (uint32_t)sizeof(flash_sim);

    /* 1. Smart size-threshold dispatch (below threshold -> NOT_SUPPORTED, 0 HW ops) */
    expect("block_enc_sw", noxtls_aes_accel_port_encrypt_block(key128, pt64, sram_out, NOXTLS_AES_128_BIT) == NOXTLS_RETURN_NOT_SUPPORTED);
    expect("block_dec_sw", noxtls_aes_accel_port_decrypt_block(key128, pt64, sram_out, NOXTLS_AES_128_BIT) == NOXTLS_RETURN_NOT_SUPPORTED);
    expect("blocks3_sw", noxtls_aes_accel_port_encrypt_blocks(key128, pt64, sram_out, 3U, NOXTLS_AES_128_BIT) == NOXTLS_RETURN_NOT_SUPPORTED);
    expect("cbc48_sw", noxtls_aes_mode_accel_port(NOXTLS_AES_ACCEL_MODE_CBC, 0U, key128, NOXTLS_AES_128_BIT, cbc_iv, pt64, 48U, sram_out) == NOXTLS_RETURN_NOT_SUPPORTED);
    expect("ctr32_sw", noxtls_aes_mode_accel_port(NOXTLS_AES_ACCEL_MODE_CTR, 0U, key128, NOXTLS_AES_128_BIT, ctr_iv, pt64, 32U, sram_out) == NOXTLS_RETURN_NOT_SUPPORTED);
    expect("cmac48_sw", noxtls_aes_cmac_accel_port(key128, NOXTLS_AES_128_BIT, pt64, 48U, tag) == NOXTLS_RETURN_NOT_SUPPORTED);
    expect("ccm48_sw", noxtls_aes_ccm_encrypt_accel_port(key128, NOXTLS_AES_128_BIT, nonce12, 12U, aad37, 37U, pt64, 48U, sram_out, tag, 16U) == NOXTLS_RETURN_NOT_SUPPORTED);
    expect("gcm48_sw", noxtls_aes_gcm_encrypt_accel_port(key128, NOXTLS_AES_128_BIT, nonce12, aad37, 37U, pt64, 48U, sram_out, tag) == NOXTLS_RETURN_NOT_SUPPORTED);
    {
        noxtls_sha_ctx_t sctx;
        memset(&sctx, 0, sizeof(sctx));
        sctx.algo = NOXTLS_HASH_SHA_256;
        expect("sha_round_sw", noxtls_sha256_round_accel_port(&sctx, sram_in) == NOXTLS_RETURN_NOT_SUPPORTED);
        expect("sha_1blk_sw", noxtls_sha256_blocks_accel_port(&sctx, sram_in, 1U) == NOXTLS_RETURN_NOT_SUPPORTED);
    }
    expect("zero_hw_ops_below_thresh", (noxtls_cc31x_dma_aes_op_count() == 0U) && (noxtls_cc31x_dma_sha256_block_count() == 0U));

    /* 2. NIST SP 800-38A CBC, CTR, and RFC 4493 CMAC at 64B */
    memcpy(sram_in, pt64, 64U);
    expect("cbc64_enc", noxtls_aes_mode_accel_port(NOXTLS_AES_ACCEL_MODE_CBC, 0U, key128, NOXTLS_AES_128_BIT, cbc_iv, sram_in, 64U, sram_out) == NOXTLS_RETURN_SUCCESS);
    expect("cbc64_kat", memcmp(sram_out, cbc_exp, 64U) == 0);
    expect("cbc64_ctrl_enc", g_m.last_aes_ctrl_used == (1U << 2U));
    assert_hw_zeroized("cbc64_enc_zeroized");

    expect("cbc64_dec", noxtls_aes_mode_accel_port(NOXTLS_AES_ACCEL_MODE_CBC, 1U, key128, NOXTLS_AES_128_BIT, cbc_iv, sram_out, 64U, sram_dec) == NOXTLS_RETURN_SUCCESS);
    expect("cbc64_dec_kat", memcmp(sram_dec, pt64, 64U) == 0);
    expect("cbc64_ctrl_dec", g_m.last_aes_ctrl_used == ((1U << 0U) | (1U << 2U)));
    assert_hw_zeroized("cbc64_dec_zeroized");

    expect("ctr64_enc", noxtls_aes_mode_accel_port(NOXTLS_AES_ACCEL_MODE_CTR, 0U, key128, NOXTLS_AES_128_BIT, ctr_iv, sram_in, 64U, sram_out) == NOXTLS_RETURN_SUCCESS);
    expect("ctr64_kat", memcmp(sram_out, ctr_exp, 64U) == 0);
    expect("ctr64_ctrl", g_m.last_aes_ctrl_used == (2U << 2U));
    assert_hw_zeroized("ctr64_zeroized");

    expect("cmac64", noxtls_aes_cmac_accel_port(key128, NOXTLS_AES_128_BIT, sram_in, 64U, tag) == NOXTLS_RETURN_SUCCESS);
    expect("cmac64_kat", memcmp(tag, cmac_exp, 16U) == 0);
    assert_hw_zeroized("cmac64_zeroized");

    /* 3. Exact CCM & GCM 77B + 37B AAD + tamper rejection */
    for (i = 0U; i < 77U; i += 1U) { sram_in[i] = (uint8_t)(0x5AU ^ (uint8_t)(i * 3U)); }
    expect("ccm77_enc", noxtls_aes_ccm_encrypt_accel_port(key128, NOXTLS_AES_128_BIT, nonce12, 12U, aad37, 37U, sram_in, 77U, sram_out, tag, 16U) == NOXTLS_RETURN_SUCCESS);
    expect("ccm77_ct", memcmp(sram_out, ref_ccm77_ct, 77U) == 0);
    expect("ccm77_tag", memcmp(tag, ref_ccm77_tag, 16U) == 0);
    expect("ccm77_dec", noxtls_aes_ccm_decrypt_accel_port(key128, NOXTLS_AES_128_BIT, nonce12, 12U, aad37, 37U, sram_out, 77U, tag, 16U, sram_dec) == NOXTLS_RETURN_SUCCESS);
    expect("ccm77_rt", memcmp(sram_dec, sram_in, 77U) == 0);
    tag[0] ^= 0x01U;
    expect("ccm77_tamper", noxtls_aes_ccm_decrypt_accel_port(key128, NOXTLS_AES_128_BIT, nonce12, 12U, aad37, 37U, sram_out, 77U, tag, 16U, sram_dec) == NOXTLS_RETURN_BAD_DATA);
    assert_hw_zeroized("ccm77_zeroized");

    expect("gcm77_enc", noxtls_aes_gcm_encrypt_accel_port(key128, NOXTLS_AES_128_BIT, nonce12, aad37, 37U, sram_in, 77U, sram_out, tag) == NOXTLS_RETURN_SUCCESS);
    expect("gcm77_ct", memcmp(sram_out, ref_gcm77_ct, 77U) == 0);
    expect("gcm77_tag", memcmp(tag, ref_gcm77_tag, 16U) == 0);
    expect("gcm77_dec", noxtls_aes_gcm_decrypt_accel_port(key128, NOXTLS_AES_128_BIT, nonce12, aad37, 37U, sram_out, 77U, tag, sram_dec) == NOXTLS_RETURN_SUCCESS);
    expect("gcm77_rt", memcmp(sram_dec, sram_in, 77U) == 0);
    tag[15] ^= 0x80U;
    expect("gcm77_tamper", noxtls_aes_gcm_decrypt_accel_port(key128, NOXTLS_AES_128_BIT, nonce12, aad37, 37U, sram_out, 77U, tag, sram_dec) == NOXTLS_RETURN_BAD_DATA);
    assert_hw_zeroized("gcm77_zeroized");

    /* 4. CC310 vs CC312 AES-256 key-length gating */
    {
        noxtls_return_t rc256 = noxtls_aes_mode_accel_port(NOXTLS_AES_ACCEL_MODE_CBC, 0U, key256, NOXTLS_AES_256_BIT, cbc_iv, sram_in, 64U, sram_out);
#if defined(NOXTLS_NRF52840_CC310_ECC) && NOXTLS_NRF52840_CC310_ECC
        expect("cc310_aes256_fallback", rc256 == NOXTLS_RETURN_NOT_SUPPORTED);
#else
        expect("cc312_aes256_hw", rc256 == NOXTLS_RETURN_SUCCESS);
        expect("cc312_aes256_nk2", ((g_m.last_aes_ctrl_used >> NOXTLS_CC31X_AES_CTRL_NK_SHIFT) & 3U) == 2U);
        expect("cc312_aes256_dec", noxtls_aes_mode_accel_port(NOXTLS_AES_ACCEL_MODE_CBC, 1U, key256, NOXTLS_AES_256_BIT, cbc_iv, sram_out, 64U, sram_dec) == NOXTLS_RETURN_SUCCESS);
        expect("cc312_aes256_rt", memcmp(sram_dec, sram_in, 64U) == 0);
        assert_hw_zeroized("cc312_aes256_zeroized");
#endif
    }

    /* 5. Flash bounce-buffer safety (> 512B = 1024B across 2 chunks) + non-SRAM output rejection */
    for (i = 0U; i < 1024U; i += 1U) { flash_sim[i] = (uint8_t)(i * 11U + 7U); }
    {
        uint32_t xfers0 = g_m.dma_transfers;
        expect("aes_flash_src_1k", noxtls_aes_mode_accel_port(NOXTLS_AES_ACCEL_MODE_CTR, 0U, key128, NOXTLS_AES_128_BIT, ctr_iv, flash_sim, 1024U, sram_out) == NOXTLS_RETURN_SUCCESS);
        expect("aes_flash_chunked_2", (g_m.dma_transfers - xfers0) == 2U);
        expect("aes_flash_dec_rt", noxtls_aes_mode_accel_port(NOXTLS_AES_ACCEL_MODE_CTR, 0U, key128, NOXTLS_AES_128_BIT, ctr_iv, sram_out, 1024U, sram_dec) == NOXTLS_RETURN_SUCCESS);
        expect("aes_flash_rt_eq", memcmp(sram_dec, flash_sim, 1024U) == 0);
        expect("aes_flash_dst_reject", noxtls_aes_mode_accel_port(NOXTLS_AES_ACCEL_MODE_CTR, 0U, key128, NOXTLS_AES_128_BIT, ctr_iv, sram_in, 64U, flash_sim) == NOXTLS_RETURN_NOT_SUPPORTED);
        expect("aes_partial_overlap_reject", noxtls_aes_mode_accel_port(NOXTLS_AES_ACCEL_MODE_CBC, 0U, key128, NOXTLS_AES_128_BIT, cbc_iv, sram_in, 64U, &sram_in[16]) == NOXTLS_RETURN_NOT_SUPPORTED);
    }

    /* 6. SHA-256 bulk DMA (SRAM + Flash bounce) */
    {
        noxtls_sha_ctx_t sctx;
        uint32_t ref_h[8] = {
            0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
            0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
        };
        memset(&sctx, 0, sizeof(sctx));
        sctx.algo = NOXTLS_HASH_SHA_256;
        memcpy(sctx.u.md32.h, ref_h, sizeof(ref_h));

        expect("sha256_flash_1k", noxtls_sha256_blocks_accel_port(&sctx, flash_sim, 16U) == NOXTLS_RETURN_SUCCESS);
        for (i = 0U; i < 16U; i += 1U) {
            ref_sha256_block(ref_h, &flash_sim[i * 64U]);
        }
        expect("sha256_flash_1k_match", memcmp(sctx.u.md32.h, ref_h, sizeof(ref_h)) == 0);
        assert_hw_zeroized("sha256_zeroized");
    }

    /* 7. Lock contention & timeout error handling */
    expect("lock_acquire", noxtls_nordic_crypto_try_acquire() == 1);
    expect("aes_busy_lock", noxtls_aes_mode_accel_port(NOXTLS_AES_ACCEL_MODE_CBC, 0U, key128, NOXTLS_AES_128_BIT, cbc_iv, sram_in, 64U, sram_out) == NOXTLS_RETURN_NOT_SUPPORTED);
    noxtls_nordic_crypto_release();

    memset(sram_out, 0xEE, 64U);
    g_m.inject_timeout = 1U;
    expect("aes_timeout_fail", noxtls_aes_mode_accel_port(NOXTLS_AES_ACCEL_MODE_CBC, 0U, key128, NOXTLS_AES_128_BIT, cbc_iv, sram_in, 64U, sram_out) == NOXTLS_RETURN_FAILED);
    expect("aes_timeout_wiped", sram_out[0] == 0U && sram_out[63] == 0U);
    assert_hw_zeroized("aes_timeout_hw_zeroized");
    g_m.inject_timeout = 0U;

    /* 8. Global protocol invariants */
    expect("zero_flash_dma_violations", g_m.flash_dma_violations == 0U);
    expect("zero_pka_clk_touches", g_m.pka_clk_touches == 0U);
    expect("zero_key_order_violations", g_m.key_order_violations == 0U);
    expect("zero_hash_h_order_violations", g_m.hash_h_order_violations == 0U);

#if defined(NOXTLS_NRF52840_CC310_ECC) && NOXTLS_NRF52840_CC310_ECC
    printf("cc310_dma_mock_test: pass=%u fail=%u\n", g_pass, g_fail);
#else
    printf("cc312_dma_mock_test: pass=%u fail=%u\n", g_pass, g_fail);
#endif
    return (g_fail == 0U) ? 0 : 1;
}

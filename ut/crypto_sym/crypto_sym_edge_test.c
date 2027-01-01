/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    crypto_sym_edge_test.c
* Summary: Deep edge-case, multi-block, streaming, and error-path tests for
*          AES-XTS, AES-CCM, AES-CMAC, CTR-DRBG, and ChaCha20-Poly1305.
*****************************************************************************/

#include <stdint.h>
#include <string.h>

#include "noxtls_common.h"
#include "encryption/aes/noxtls_aes.h"
#if NOXTLS_FEATURE_AES_CCM
#include "encryption/aes/noxtls_aes_ccm.h"
#endif
#if NOXTLS_FEATURE_AES_CMAC
#include "encryption/aes/noxtls_aes_cmac.h"
#endif
#if NOXTLS_FEATURE_AES_GCM
#include "encryption/aes/noxtls_aes_gcm.h"
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305
#include "encryption/chacha20/noxtls_chacha20.h"
#include "encryption/chacha20/noxtls_chacha20_poly1305.h"
#include "encryption/chacha20/noxtls_chacha20_poly1305_stream.h"
#endif
#if NOXTLS_FEATURE_DRBG
#include "drbg/noxtls_drbg.h"
#if NOXTLS_FEATURE_HMAC_DRBG
#include "drbg/noxtls_drbg_hmac.h"
#endif
#if NOXTLS_FEATURE_HASH_DRBG
#include "drbg/noxtls_drbg_hash.h"
#endif
#endif

#include "crypto_sym_test_util.h"

#define EDGE_MAX_BUF 4200U

static uint8_t g_pt[EDGE_MAX_BUF];
static uint8_t g_ct[EDGE_MAX_BUF];
static uint8_t g_dec[EDGE_MAX_BUF];
static uint8_t g_aad[300];

/* ------------------------------------------------------------------------- */
/* AES-XTS: multi-block, CTS non-aligned, tweak carry, error paths           */
/* ------------------------------------------------------------------------- */
#if NOXTLS_FEATURE_AES_XTS
static void test_xts_edges(void)
{
    static const uint32_t lens[] = { 16U, 17U, 23U, 31U, 32U, 33U, 47U, 48U, 63U, 64U, 65U, 512U, 1024U, 1031U };
    uint8_t k1[32], k2[32], tweak[16];
    uint32_t i;

    cs_section("AES-XTS multi-block, CTS, tweaks & error paths");
    cs_fill(k1, sizeof(k1), 0x101U);
    cs_fill(k2, sizeof(k2), 0x202U);

    /* Tweak with high bit set in every byte to force GF(2^128) polynomial reduction (0x87). */
    (void)memset(tweak, 0xFF, sizeof(tweak));

    for (i = 0U; i < (uint32_t)(sizeof(lens) / sizeof(lens[0])); i += 1U) {
        uint32_t n = lens[i];
        cs_fill(g_pt, n, 0x300U + i);

        CHECK_RC(noxtls_aes_xts_encrypt(k1, k2, g_pt, n, tweak, g_ct, NOXTLS_AES_128_BIT), NOXTLS_RETURN_SUCCESS);
        CHECK_RC(noxtls_aes_xts_decrypt(k1, k2, g_ct, n, tweak, g_dec, NOXTLS_AES_128_BIT), NOXTLS_RETURN_SUCCESS);
        (void)EXPECT_MEM("XTS-128 roundtrip", g_dec, g_pt, n);

        /* Flipping any bit in tweak changes ciphertext. */
        tweak[15] ^= 0x80U;
        CHECK_RC(noxtls_aes_xts_encrypt(k1, k2, g_pt, n, tweak, g_dec, NOXTLS_AES_128_BIT), NOXTLS_RETURN_SUCCESS);
        CHECK(memcmp(g_dec, g_ct, n) != 0);
        tweak[15] ^= 0x80U;

        CHECK_RC(noxtls_aes_xts_encrypt(k1, k2, g_pt, n, tweak, g_ct, NOXTLS_AES_256_BIT), NOXTLS_RETURN_SUCCESS);
        CHECK_RC(noxtls_aes_xts_decrypt(k1, k2, g_ct, n, tweak, g_dec, NOXTLS_AES_256_BIT), NOXTLS_RETURN_SUCCESS);
        (void)EXPECT_MEM("XTS-256 roundtrip", g_dec, g_pt, n);
    }

    /* Single-key legacy API multi-block + non-aligned. */
    cs_fill(g_pt, 73U, 0x555U);
    CHECK_RC(noxtls_aes_encrypt_xts(k1, g_pt, 73U, tweak, g_ct, NOXTLS_AES_128_BIT), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_aes_decrypt_xts(k1, g_ct, 73U, tweak, g_dec, NOXTLS_AES_128_BIT), NOXTLS_RETURN_SUCCESS);
    (void)EXPECT_MEM("XTS single-key 73B", g_dec, g_pt, 73U);

    /* NULL tweak rejected, AES-192 roundtrip, and invalid-arg checks. */
    CHECK(noxtls_aes_xts_encrypt(k1, k2, g_pt, 32U, NULL, g_ct, NOXTLS_AES_128_BIT) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_aes_xts_decrypt(k1, k2, g_ct, 32U, NULL, g_dec, NOXTLS_AES_128_BIT) != NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_aes_xts_encrypt(k1, k2, g_pt, 32U, tweak, g_ct, NOXTLS_AES_192_BIT), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_aes_xts_decrypt(k1, k2, g_ct, 32U, tweak, g_dec, NOXTLS_AES_192_BIT), NOXTLS_RETURN_SUCCESS);
    (void)EXPECT_MEM("XTS-192 roundtrip", g_dec, g_pt, 32U);

    /* Error paths: NULLs, identical keys, short data (<16), invalid type. */
    CHECK(noxtls_aes_xts_encrypt(NULL, k2, g_pt, 32U, tweak, g_ct, NOXTLS_AES_128_BIT) == NOXTLS_RETURN_NULL);
    CHECK(noxtls_aes_xts_encrypt(k1, NULL, g_pt, 32U, tweak, g_ct, NOXTLS_AES_128_BIT) == NOXTLS_RETURN_NULL);
    CHECK(noxtls_aes_xts_encrypt(k1, k2, NULL, 32U, tweak, g_ct, NOXTLS_AES_128_BIT) == NOXTLS_RETURN_NULL);
    CHECK(noxtls_aes_xts_encrypt(k1, k2, g_pt, 32U, tweak, NULL, NOXTLS_AES_128_BIT) == NOXTLS_RETURN_NULL);
    CHECK(noxtls_aes_xts_decrypt(NULL, k2, g_ct, 32U, tweak, g_dec, NOXTLS_AES_128_BIT) == NOXTLS_RETURN_NULL);
    CHECK(noxtls_aes_xts_decrypt(k1, NULL, g_ct, 32U, tweak, g_dec, NOXTLS_AES_128_BIT) == NOXTLS_RETURN_NULL);
    CHECK(noxtls_aes_xts_decrypt(k1, k2, NULL, 32U, tweak, g_dec, NOXTLS_AES_128_BIT) == NOXTLS_RETURN_NULL);
    CHECK(noxtls_aes_xts_decrypt(k1, k2, g_ct, 32U, tweak, NULL, NOXTLS_AES_128_BIT) == NOXTLS_RETURN_NULL);
    CHECK(noxtls_aes_xts_encrypt(k1, k1, g_pt, 32U, tweak, g_ct, NOXTLS_AES_256_BIT) == NOXTLS_RETURN_INVALID_PARAM);
    CHECK(noxtls_aes_xts_decrypt(k1, k1, g_ct, 32U, tweak, g_dec, NOXTLS_AES_256_BIT) == NOXTLS_RETURN_INVALID_PARAM);
    CHECK(noxtls_aes_xts_encrypt(k1, k2, g_pt, 0U, tweak, g_ct, NOXTLS_AES_128_BIT) == NOXTLS_RETURN_INVALID_BLOCK_SIZE);
    CHECK(noxtls_aes_xts_decrypt(k1, k2, g_ct, 15U, tweak, g_dec, NOXTLS_AES_128_BIT) == NOXTLS_RETURN_INVALID_BLOCK_SIZE);
    CHECK(noxtls_aes_xts_encrypt(k1, k2, g_pt, 32U, tweak, g_ct, (noxtls_aes_type_t)99) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_aes_xts_decrypt(k1, k2, g_ct, 32U, tweak, g_dec, (noxtls_aes_type_t)99) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_aes_encrypt_xts(NULL, g_pt, 32U, tweak, g_ct, NOXTLS_AES_128_BIT) == NOXTLS_RETURN_NULL);
    CHECK(noxtls_aes_decrypt_xts(NULL, g_ct, 32U, tweak, g_dec, NOXTLS_AES_128_BIT) == NOXTLS_RETURN_NULL);
}
#endif

/* ------------------------------------------------------------------------- */
/* AES-CCM: all L (2..8), all M (4..16 even), AES-128/192/256, multi-block   */
/* ------------------------------------------------------------------------- */
#if NOXTLS_FEATURE_AES_CCM
static void test_ccm_edges(void)
{
    static const noxtls_aes_type_t types[] = { NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT, NOXTLS_AES_256_BIT };
    static const uint32_t pt_lens[] = { 0U, 1U, 16U, 64U, 129U, 512U };
    static const uint32_t aad_lens[] = { 0U, 1U, 14U, 15U, 64U, 260U };
    uint8_t key[32], nonce[16], tag[16];
    uint32_t nl, tl, t, pi, ai;

    cs_section("AES-CCM matrix (L=2..8, M=4..16, key sizes, multi-block, errors)");
    cs_fill(key, sizeof(key), 0x410U);
    cs_fill(nonce, sizeof(nonce), 0x420U);
    cs_fill(g_aad, sizeof(g_aad), 0x430U);
    cs_fill(g_pt, 600U, 0x440U);

    /* Sweep every valid nonce_len (7..13 => L=8..2) and every valid tag_len (4..16 even). */
    for (nl = 7U; nl <= 13U; nl += 1U) {
        for (tl = 4U; tl <= 16U; tl += 2U) {
            noxtls_aes_type_t kt = types[(nl + tl) % 3U];
            uint32_t pl = pt_lens[(nl + (tl / 2U)) % (sizeof(pt_lens) / sizeof(pt_lens[0]))];
            uint32_t al = aad_lens[(nl + tl) % (sizeof(aad_lens) / sizeof(aad_lens[0]))];
            const uint8_t *ap = (al > 0U) ? g_aad : NULL;
            const uint8_t *pp = g_pt;
            uint8_t *cp = g_ct;
            uint8_t *dp = g_dec;

            CHECK_RC(noxtls_aes_ccm_encrypt(key, kt, nonce, nl, ap, al, pp, pl, cp, tag, tl), NOXTLS_RETURN_SUCCESS);
            CHECK_RC(noxtls_aes_ccm_decrypt(key, kt, nonce, nl, ap, al, cp, pl, tag, tl, dp), NOXTLS_RETURN_SUCCESS);
            if (pl > 0U) {
                (void)EXPECT_MEM("CCM roundtrip", g_dec, g_pt, pl);
            }
            /* Bad tag must fail and wipe output. */
            tag[tl - 1U] ^= 0x40U;
            if (pl > 0U) {
                (void)memset(g_dec, 0xCC, pl);
            }
            CHECK_RC(noxtls_aes_ccm_decrypt(key, kt, nonce, nl, ap, al, cp, pl, tag, tl, dp), NOXTLS_RETURN_BAD_DATA);
            if (pl > 0U) {
                CHECK(cs_all_zero(g_dec, pl));
            }
        }
    }

    /* Multi-block >64B across all 3 key sizes. */
    for (t = 0U; t < 3U; t += 1U) {
        for (pi = 0U; pi < (sizeof(pt_lens) / sizeof(pt_lens[0])); pi += 1U) {
            uint32_t pl = pt_lens[pi];
            ai = (t + pi) % (sizeof(aad_lens) / sizeof(aad_lens[0]));
            uint32_t al = aad_lens[ai];
            CHECK_RC(noxtls_aes_ccm_encrypt(key, types[t], nonce, 12U, (al > 0U) ? g_aad : NULL, al,
                                            g_pt, pl, g_ct, tag, 16U), NOXTLS_RETURN_SUCCESS);
            CHECK_RC(noxtls_aes_ccm_decrypt(key, types[t], nonce, 12U, (al > 0U) ? g_aad : NULL, al,
                                            g_ct, pl, tag, 16U, g_dec), NOXTLS_RETURN_SUCCESS);
            if (pl > 0U) {
                (void)EXPECT_MEM("CCM multi-block", g_dec, g_pt, pl);
            }
        }
    }

    /* Invalid parameters: bad nonce_len, bad tag_len, NULL pointers, bad AES type. */
    CHECK(noxtls_aes_ccm_encrypt(NULL, NOXTLS_AES_128_BIT, nonce, 12U, NULL, 0U, g_pt, 16U, g_ct, tag, 16U) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_aes_ccm_encrypt(key, NOXTLS_AES_128_BIT, NULL, 12U, NULL, 0U, g_pt, 16U, g_ct, tag, 16U) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_aes_ccm_encrypt(key, NOXTLS_AES_128_BIT, nonce, 12U, NULL, 0U, g_pt, 16U, g_ct, NULL, 16U) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_aes_ccm_encrypt(key, NOXTLS_AES_128_BIT, nonce, 6U, NULL, 0U, g_pt, 16U, g_ct, tag, 16U) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_aes_ccm_encrypt(key, NOXTLS_AES_128_BIT, nonce, 14U, NULL, 0U, g_pt, 16U, g_ct, tag, 16U) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_aes_ccm_encrypt(key, NOXTLS_AES_128_BIT, nonce, 12U, NULL, 0U, g_pt, 16U, g_ct, tag, 2U) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_aes_ccm_encrypt(key, NOXTLS_AES_128_BIT, nonce, 12U, NULL, 0U, g_pt, 16U, g_ct, tag, 5U) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_aes_ccm_encrypt(key, NOXTLS_AES_128_BIT, nonce, 12U, NULL, 0U, g_pt, 16U, g_ct, tag, 18U) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_aes_ccm_encrypt(key, NOXTLS_AES_128_BIT, nonce, 12U, NULL, 5U, g_pt, 16U, g_ct, tag, 16U) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_aes_ccm_encrypt(key, NOXTLS_AES_128_BIT, nonce, 12U, NULL, 0U, NULL, 16U, g_ct, tag, 16U) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_aes_ccm_encrypt(key, (noxtls_aes_type_t)99, nonce, 12U, NULL, 0U, g_pt, 16U, g_ct, tag, 16U) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_aes_ccm_decrypt(NULL, NOXTLS_AES_128_BIT, nonce, 12U, NULL, 0U, g_ct, 16U, tag, 16U, g_dec) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_aes_ccm_decrypt(key, NOXTLS_AES_128_BIT, nonce, 6U, NULL, 0U, g_ct, 16U, tag, 16U, g_dec) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_aes_ccm_decrypt(key, NOXTLS_AES_128_BIT, nonce, 12U, NULL, 0U, g_ct, 16U, tag, 7U, g_dec) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_aes_ccm_decrypt(key, NOXTLS_AES_128_BIT, nonce, 12U, NULL, 5U, g_ct, 16U, tag, 16U, g_dec) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_aes_ccm_decrypt(key, NOXTLS_AES_128_BIT, nonce, 12U, NULL, 0U, NULL, 16U, tag, 16U, g_dec) != NOXTLS_RETURN_SUCCESS);
}
#endif

/* ------------------------------------------------------------------------- */
/* AES-CMAC: error paths, streaming state checks, large messages             */
/* ------------------------------------------------------------------------- */
#if NOXTLS_FEATURE_AES_CMAC
static void test_cmac_edges(void)
{
    noxtls_aes_cmac_context_t ctx;
    uint8_t key[32], mac1[16], mac2[16];
    static const uint32_t lens[] = { 0U, 1U, 15U, 16U, 17U, 40U, 64U, 128U, 255U };
    uint32_t i;

    cs_section("AES-CMAC streaming & error paths");
    cs_fill(key, sizeof(key), 0x510U);
    cs_fill(g_pt, 256U, 0x520U);

    for (i = 0U; i < (uint32_t)(sizeof(lens) / sizeof(lens[0])); i += 1U) {
        uint32_t n = lens[i];
        CHECK_RC(noxtls_aes_cmac(key, (n > 0U) ? g_pt : NULL, n, mac1, NOXTLS_AES_128_BIT), NOXTLS_RETURN_SUCCESS);
        CHECK_RC(noxtls_aes_cmac_init(&ctx, key, NOXTLS_AES_128_BIT), NOXTLS_RETURN_SUCCESS);
        if (n > 0U) {
            uint32_t half = n / 2U;
            CHECK_RC(noxtls_aes_cmac_update(&ctx, g_pt, half), NOXTLS_RETURN_SUCCESS);
            CHECK_RC(noxtls_aes_cmac_update(&ctx, NULL, 0U), NOXTLS_RETURN_SUCCESS);
            CHECK_RC(noxtls_aes_cmac_update(&ctx, &g_pt[half], n - half), NOXTLS_RETURN_SUCCESS);
        }
        CHECK_RC(noxtls_aes_cmac_final(&ctx, mac2), NOXTLS_RETURN_SUCCESS);
        (void)EXPECT_MEM("CMAC stream vs one-shot", mac2, mac1, 16U);
    }

    /* Error paths: NULLs, uninitialized context, double final, invalid AES type. */
    CHECK(noxtls_aes_cmac_init(NULL, key, NOXTLS_AES_128_BIT) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_aes_cmac_init(&ctx, NULL, NOXTLS_AES_128_BIT) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_aes_cmac_init(&ctx, key, (noxtls_aes_type_t)99) != NOXTLS_RETURN_SUCCESS);
    (void)memset(&ctx, 0, sizeof(ctx));
    CHECK(noxtls_aes_cmac_update(&ctx, g_pt, 16U) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_aes_cmac_final(&ctx, mac1) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_aes_cmac_update(NULL, g_pt, 16U) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_aes_cmac_final(NULL, mac1) != NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_aes_cmac_init(&ctx, key, NOXTLS_AES_128_BIT), NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_aes_cmac_update(&ctx, NULL, 5U) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_aes_cmac_final(&ctx, NULL) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_aes_cmac(NULL, g_pt, 16U, mac1, NOXTLS_AES_128_BIT) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_aes_cmac(key, NULL, 16U, mac1, NOXTLS_AES_128_BIT) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_aes_cmac(key, g_pt, 16U, NULL, NOXTLS_AES_128_BIT) != NOXTLS_RETURN_SUCCESS);
}
#endif

/* ------------------------------------------------------------------------- */
/* ChaCha20-Poly1305: 1KB..4KB multi-block, counter-wrap, streaming, XChaCha */
/* ------------------------------------------------------------------------- */
#if NOXTLS_FEATURE_CHACHA20_POLY1305
static void test_chachapoly_edges(void)
{
    uint8_t key[32], nonce[24], tag1[16], tag2[16];
    static const uint32_t big_lens[] = { 1024U, 1536U, 2048U, 4096U, 4113U };
    uint32_t i;

    cs_section("ChaCha20-Poly1305 multi-block 1KB-4KB, counter-wrap & streaming");
    cs_fill(key, sizeof(key), 0x610U);
    cs_fill(nonce, sizeof(nonce), 0x620U);
    cs_fill(g_aad, 257U, 0x630U);

    for (i = 0U; i < (uint32_t)(sizeof(big_lens) / sizeof(big_lens[0])); i += 1U) {
        uint32_t n = big_lens[i];
        cs_fill(g_pt, n, 0x640U + i);

        CHECK_RC(noxtls_chacha20_poly1305_encrypt(key, nonce, g_aad, 257U, g_pt, n, g_ct, tag1), NOXTLS_RETURN_SUCCESS);
        CHECK_RC(noxtls_chacha20_poly1305_decrypt(key, nonce, g_aad, 257U, g_ct, n, tag1, g_dec), NOXTLS_RETURN_SUCCESS);
        (void)EXPECT_MEM("ChaCha20-Poly1305 multi-block", g_dec, g_pt, n);

        /* Bad tag must fail. */
        tag1[15] ^= 0x01U;
        CHECK_RC(noxtls_chacha20_poly1305_decrypt(key, nonce, g_aad, 257U, g_ct, n, tag1, g_dec), NOXTLS_RETURN_BAD_DATA);
        tag1[15] ^= 0x01U;

#if NOXTLS_FEATURE_AEAD_STREAMING
        /* Streaming encrypt + decrypt with irregular chunks must match one-shot. */
        {
            noxtls_chacha20_poly1305_context_t sctx;
            uint32_t off = 0U;
            uint32_t step = 37U;
            CHECK_RC(noxtls_chacha20_poly1305_init(&sctx, key, nonce, 12U, NOXTLS_AEAD_ENCRYPT), NOXTLS_RETURN_SUCCESS);
            CHECK_RC(noxtls_chacha20_poly1305_update_aad(&sctx, g_aad, 100U), NOXTLS_RETURN_SUCCESS);
            CHECK_RC(noxtls_chacha20_poly1305_update_aad(&sctx, &g_aad[100], 157U), NOXTLS_RETURN_SUCCESS);
            while (off < n) {
                uint32_t chunk = ((n - off) < step) ? (n - off) : step;
                CHECK_RC(noxtls_chacha20_poly1305_update(&sctx, &g_pt[off], chunk, &g_dec[off]), NOXTLS_RETURN_SUCCESS);
                off += chunk;
                step = (step * 3U) % 251U + 1U;
            }
            CHECK_RC(noxtls_chacha20_poly1305_finish(&sctx, tag2), NOXTLS_RETURN_SUCCESS);
            (void)EXPECT_MEM("stream ct", g_dec, g_ct, n);
            (void)EXPECT_MEM("stream tag", tag2, tag1, 16U);

            /* Streaming decrypt + verify. */
            CHECK_RC(noxtls_chacha20_poly1305_init(&sctx, key, nonce, 12U, NOXTLS_AEAD_DECRYPT), NOXTLS_RETURN_SUCCESS);
            CHECK_RC(noxtls_chacha20_poly1305_update_aad(&sctx, g_aad, 257U), NOXTLS_RETURN_SUCCESS);
            off = 0U;
            while (off < n) {
                uint32_t chunk = ((n - off) < 113U) ? (n - off) : 113U;
                CHECK_RC(noxtls_chacha20_poly1305_update(&sctx, &g_ct[off], chunk, &g_dec[off]), NOXTLS_RETURN_SUCCESS);
                off += chunk;
            }
            CHECK_RC(noxtls_chacha20_poly1305_verify_finish(&sctx, tag1), NOXTLS_RETURN_SUCCESS);
            (void)EXPECT_MEM("stream pt", g_dec, g_pt, n);

            /* Streaming decrypt bad tag wipes plaintext. */
            CHECK_RC(noxtls_chacha20_poly1305_init(&sctx, key, nonce, 12U, NOXTLS_AEAD_DECRYPT), NOXTLS_RETURN_SUCCESS);
            CHECK_RC(noxtls_chacha20_poly1305_update_aad(&sctx, g_aad, 257U), NOXTLS_RETURN_SUCCESS);
            CHECK_RC(noxtls_chacha20_poly1305_update(&sctx, g_ct, n, g_dec), NOXTLS_RETURN_SUCCESS);
            tag2[0] ^= 0x80U;
            CHECK_RC(noxtls_chacha20_poly1305_verify_finish(&sctx, tag2), NOXTLS_RETURN_BAD_DATA);
            CHECK(cs_all_zero(g_dec, n));

            /* Abort path & state errors. */
            CHECK_RC(noxtls_chacha20_poly1305_init(&sctx, key, nonce, 12U, NOXTLS_AEAD_ENCRYPT), NOXTLS_RETURN_SUCCESS);
            CHECK_RC(noxtls_chacha20_poly1305_update(&sctx, g_pt, 64U, g_dec), NOXTLS_RETURN_SUCCESS);
            CHECK(noxtls_chacha20_poly1305_update_aad(&sctx, g_aad, 16U) != NOXTLS_RETURN_SUCCESS);
            CHECK(noxtls_chacha20_poly1305_verify_finish(&sctx, tag1) != NOXTLS_RETURN_SUCCESS);
            noxtls_chacha20_poly1305_abort(&sctx);
            noxtls_chacha20_poly1305_abort(NULL);
        }
#endif
    }

    /* Counter-wrap boundary: 0xFFFFFFFE allows 2 blocks (128B), 3 blocks (192B) wraps and must be rejected or handled. */
    {
        noxtls_chacha20_context_t cctx;
        CHECK_RC(noxtls_chacha20_init(&cctx, key, nonce, 0xFFFFFFFEU), NOXTLS_RETURN_SUCCESS);
        CHECK_RC(noxtls_chacha20_process(&cctx, g_pt, g_ct, 128U), NOXTLS_RETURN_SUCCESS);
        /* Next byte crosses 32-bit block counter wrap. */
        CHECK(noxtls_chacha20_process(&cctx, g_pt, g_ct, 1U) != NOXTLS_RETURN_SUCCESS);

        CHECK_RC(noxtls_chacha20_encrypt(key, nonce, 0xFFFFFFFFU, g_pt, 64U, g_ct), NOXTLS_RETURN_SUCCESS);
        CHECK(noxtls_chacha20_encrypt(key, nonce, 0xFFFFFFFFU, g_pt, 65U, g_ct) != NOXTLS_RETURN_SUCCESS);
    }

    /* One-shot & Poly1305 NULL/error paths. */
    CHECK(noxtls_chacha20_encrypt(NULL, nonce, 1U, g_pt, 64U, g_ct) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_chacha20_encrypt(key, NULL, 1U, g_pt, 64U, g_ct) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_chacha20_poly1305_encrypt(NULL, nonce, NULL, 0U, g_pt, 16U, g_ct, tag1) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_chacha20_poly1305_decrypt(NULL, nonce, NULL, 0U, g_ct, 16U, tag1, g_dec) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_poly1305_init(NULL, key) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_poly1305_mac(NULL, g_pt, 16U, tag1) != NOXTLS_RETURN_SUCCESS);

#if NOXTLS_FEATURE_XCHACHA20_POLY1305
    CHECK_RC(noxtls_xchacha20_poly1305_encrypt(key, nonce, g_aad, 32U, g_pt, 512U, g_ct, tag1), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_xchacha20_poly1305_decrypt(key, nonce, g_aad, 32U, g_ct, 512U, tag1, g_dec), NOXTLS_RETURN_SUCCESS);
    (void)EXPECT_MEM("XChaCha20-Poly1305 512B", g_dec, g_pt, 512U);
    tag1[0] ^= 1U;
    CHECK_RC(noxtls_xchacha20_poly1305_decrypt(key, nonce, g_aad, 32U, g_ct, 512U, tag1, g_dec), NOXTLS_RETURN_BAD_DATA);
#endif
}
#endif

/* ------------------------------------------------------------------------- */
/* CTR-DRBG: multi-block >64B, reseed, prediction resistance, error paths    */
/* ------------------------------------------------------------------------- */
#if NOXTLS_FEATURE_DRBG && NOXTLS_FEATURE_CTR_DRBG
static uint32_t g_entropy_counter = 1U;
static int g_entropy_fail = 0;

static noxtls_return_t test_entropy_cb(uint8_t *out, uint32_t len)
{
    uint32_t i;
    if (g_entropy_fail != 0) {
        return NOXTLS_RETURN_FAILED;
    }
    for (i = 0U; i < len; i += 1U) {
        out[i] = (uint8_t)((g_entropy_counter * 37U + i * 13U + 7U) & 0xFFU);
    }
    g_entropy_counter += 1U;
    return NOXTLS_RETURN_SUCCESS;
}

static void test_drbg_edges(void)
{
    drbg_state_t st;
    uint8_t ent[64], add[64], out1[2048], out2[2048];
    noxtls_entropy_source_t prev_src = NOXTLS_ENTROPY_SOURCE_AUTO;

    cs_section("CTR-DRBG multi-block, prediction resistance, reseed & error paths");
    cs_fill(ent, sizeof(ent), 0x710U);
    cs_fill(add, sizeof(add), 0x720U);

    /* Multi-block >64B generate (2048B = 128 blocks) + reseed. */
    CHECK_RC(drbg_instantiate_ex(&st, DRBG_AES256, 0U, ent, 48U, ent, 16U, add, 32U), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(drbg_generate(&st, out1, 2048U * 8U, add, 32U), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(drbg_generate(&st, out2, 2048U * 8U, NULL, 0U), NOXTLS_RETURN_SUCCESS);
    CHECK(memcmp(out1, out2, sizeof(out1)) != 0);
    CHECK_RC(drbg_reseed(&st, ent, 48U, add, 64U), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(drbg_generate(&st, out1, 1024U * 8U, add, 64U), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_drbg_uninstantiate(&st), NOXTLS_RETURN_SUCCESS);

    /* Prediction resistance with custom entropy callback (success + failure). */
    (void)prev_src;
    noxtls_drbg_set_entropy_callback(test_entropy_cb);
    noxtls_drbg_set_entropy_source(NOXTLS_ENTROPY_SOURCE_CUSTOM);
    g_entropy_fail = 0;
    CHECK_RC(drbg_instantiate_ex(&st, DRBG_AES256, DRBG_FLAG_PREDICTION_RESISTANCE,
                                 ent, 48U, NULL, 0U, NULL, 0U), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(drbg_generate(&st, out1, 128U * 8U, add, 16U), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(drbg_generate(&st, out2, 128U * 8U, add, 16U), NOXTLS_RETURN_SUCCESS);
    CHECK(memcmp(out1, out2, 128U) != 0);
    g_entropy_fail = 1;
    CHECK(drbg_generate(&st, out1, 64U * 8U, NULL, 0U) != NOXTLS_RETURN_SUCCESS);
    g_entropy_fail = 0;
    (void)noxtls_drbg_uninstantiate(&st);

    /* Restore default entropy source. */
    noxtls_drbg_set_entropy_source(NOXTLS_ENTROPY_SOURCE_AUTO);

    /* Error paths: NULLs, invalid aes_type, short entropy, excessive bits, bad flags. */
    CHECK(drbg_instantiate_ex(NULL, DRBG_AES256, 0U, ent, 48U, NULL, 0U, NULL, 0U) == NOXTLS_RETURN_NULL);
    CHECK(drbg_instantiate_ex(&st, (drbg_aes_type_t)99U, 0U, ent, 48U, NULL, 0U, NULL, 0U) != NOXTLS_RETURN_SUCCESS);
    CHECK(drbg_instantiate_ex(&st, DRBG_AES256, 0xFFU, ent, 48U, NULL, 0U, NULL, 0U) != NOXTLS_RETURN_SUCCESS);
    CHECK(drbg_instantiate_ex(&st, DRBG_AES256, 0U, ent, 8U, NULL, 0U, NULL, 0U) != NOXTLS_RETURN_SUCCESS);
    CHECK(drbg_instantiate_ex(&st, DRBG_AES256, DRBG_FLAG_NO_DF, ent, 32U, NULL, 0U, NULL, 0U) != NOXTLS_RETURN_SUCCESS);
    CHECK_RC(drbg_instantiate_ex(&st, DRBG_AES128, 0U, ent, 32U, NULL, 0U, NULL, 0U), NOXTLS_RETURN_SUCCESS);
    CHECK(drbg_generate(&st, NULL, 128U, NULL, 0U) != NOXTLS_RETURN_SUCCESS);
    CHECK_RC(drbg_generate(&st, out1, 0U, NULL, 0U), NOXTLS_RETURN_SUCCESS);
    CHECK(drbg_generate(&st, out1, DRBG_MAX_BITS_PER_REQUEST + 8U, NULL, 0U) != NOXTLS_RETURN_SUCCESS);
    CHECK_RC(drbg_generate(&st, out1, 128U, NULL, 10U), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(drbg_reseed(&st, NULL, 0U, NULL, 0U), NOXTLS_RETURN_SUCCESS);
    CHECK(drbg_reseed(&st, ent, 4U, NULL, 0U) != NOXTLS_RETURN_SUCCESS);
    CHECK_RC(drbg_reseed(&st, ent, 32U, NULL, 10U), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_drbg_uninstantiate(&st), NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_drbg_uninstantiate(NULL) != NOXTLS_RETURN_SUCCESS);
}
#endif

int main(void)
{
#if NOXTLS_FEATURE_AES_XTS
    test_xts_edges();
#endif
#if NOXTLS_FEATURE_AES_CCM
    test_ccm_edges();
#endif
#if NOXTLS_FEATURE_AES_CMAC
    test_cmac_edges();
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305
    test_chachapoly_edges();
#endif
#if NOXTLS_FEATURE_DRBG && NOXTLS_FEATURE_CTR_DRBG
    test_drbg_edges();
#endif
    return cs_finish("crypto_sym_edge_test");
}

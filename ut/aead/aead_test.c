/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    aead_test.c
* Summary: AEAD layer tests: published and generated vectors, incremental
*          APIs split at every byte boundary, tampering, in-place use, and the
*          additional AES / SM4 modes. Sections follow the NOXTLS_FEATURE_*
*          selection.
*****************************************************************************/

#include <string.h>

#include "crypto_sym_test_util.h"
#include "noxtls_config.h"
#include "noxtls_aead_common.h"
#include "noxtls_aead.h"
#include "noxtls_gcm.h"
#include "noxtls_ccm.h"
#include "noxtls_chacha20_poly1305.h"
#include "noxtls_chacha20_poly1305_stream.h"
#if NOXTLS_FEATURE_AES
#include "noxtls_aes.h"
#include "noxtls_aes_gcm.h"
#include "noxtls_aes_eax.h"
#include "noxtls_aes_siv.h"
#include "noxtls_aes_gcm_siv.h"
#include "noxtls_aes_ocb.h"
#include "noxtls_aes_keywrap.h"
#endif
#if NOXTLS_FEATURE_SM4
#include "noxtls_sm4.h"
#endif

/* Algorithm ids of the vector table: the values of NOXTLS_AEAD_ALG_*. */
#define TV_AES_GCM             1U
#define TV_AES_CCM             2U
#define TV_CHACHA20_POLY1305   3U
#define TV_XCHACHA20_POLY1305  4U
#define TV_ARIA_GCM            5U
#define TV_ARIA_CCM            6U
#define TV_CAMELLIA_GCM        7U
#define TV_CAMELLIA_CCM        8U
#define TV_SM4_GCM             9U
#define TV_SM4_CCM             10U
#define TV_AES_SIV             11U
#define TV_AES_EAX             12U
#define TV_AES_GCM_SIV         13U
#define TV_AES_OCB3            14U

#include "aead_vectors.h"

#define BUF 512U

typedef struct
{
    uint32_t alg;
    uint8_t key[64], nonce[160], aad[256], pt[BUF], ct[BUF], tag[16];
    uint32_t key_len, nonce_len, aad_len, len, tag_len;
} case_t;

static uint32_t g_run[16];

static void load(case_t *c, const aead_vector_t *v)
{
    memset(c, 0, sizeof(*c));
    c->alg = v->alg;
    c->key_len = cs_hex(v->key, c->key, sizeof(c->key));
    c->nonce_len = cs_hex(v->nonce, c->nonce, sizeof(c->nonce));
    c->aad_len = cs_hex(v->aad, c->aad, sizeof(c->aad));
    c->len = cs_hex(v->pt, c->pt, sizeof(c->pt));
    (void)cs_hex(v->ct, c->ct, sizeof(c->ct));
    c->tag_len = cs_hex(v->tag, c->tag, sizeof(c->tag));
}

/* Block cipher of a GCM/CCM id, 0 when that combination is not built. */
static uint32_t block_family(uint32_t alg, noxtls_cipher_id_t *cipher)
{
    uint32_t ccm = 0U;

    *cipher = 0U;
    switch (alg) {
#if NOXTLS_AEAD_HAVE_AES_GCM_CORE
    case TV_AES_GCM: *cipher = NOXTLS_CIPHER_AES; break;
#endif
#if NOXTLS_AEAD_HAVE_AES_CCM_CORE
    case TV_AES_CCM: *cipher = NOXTLS_CIPHER_AES; ccm = 1U; break;
#endif
#if NOXTLS_AEAD_HAVE_ARIA
    case TV_ARIA_GCM: *cipher = NOXTLS_CIPHER_ARIA; break;
    case TV_ARIA_CCM: *cipher = NOXTLS_CIPHER_ARIA; ccm = 1U; break;
#endif
#if NOXTLS_AEAD_HAVE_CAMELLIA
    case TV_CAMELLIA_GCM: *cipher = NOXTLS_CIPHER_CAMELLIA; break;
    case TV_CAMELLIA_CCM: *cipher = NOXTLS_CIPHER_CAMELLIA; ccm = 1U; break;
#endif
#if NOXTLS_FEATURE_SM4
    case TV_SM4_GCM: *cipher = NOXTLS_CIPHER_SM4; break;
    case TV_SM4_CCM: *cipher = NOXTLS_CIPHER_SM4; ccm = 1U; break;
#endif
    default: break;
    }
    return ccm;
}

/* One-shot through the algorithm specific API. */
static noxtls_return_t oneshot(const case_t *c, int decrypt, const uint8_t *aad, const uint8_t *in,
                               uint8_t *out, uint8_t *tag)
{
    noxtls_cipher_id_t cipher;
    const uint32_t ccm = block_family(c->alg, &cipher);

    (void)cipher;
    (void)ccm;
    (void)decrypt;
    (void)aad;
    (void)in;
    (void)out;
    (void)tag;
#if NOXTLS_AEAD_HAVE_GCM
    if ((cipher != 0U) && (ccm == 0U)) {
        return decrypt ? noxtls_gcm_decrypt(cipher, c->key, c->key_len, c->nonce, c->nonce_len, aad, c->aad_len,
                                            in, c->len, tag, c->tag_len, out)
                       : noxtls_gcm_encrypt(cipher, c->key, c->key_len, c->nonce, c->nonce_len, aad, c->aad_len,
                                            in, c->len, out, tag, c->tag_len);
    }
#endif
#if NOXTLS_AEAD_HAVE_CCM
    if ((cipher != 0U) && (ccm != 0U)) {
        return decrypt ? noxtls_ccm_decrypt(cipher, c->key, c->key_len, c->nonce, c->nonce_len, aad, c->aad_len,
                                            in, c->len, tag, c->tag_len, out)
                       : noxtls_ccm_encrypt(cipher, c->key, c->key_len, c->nonce, c->nonce_len, aad, c->aad_len,
                                            in, c->len, out, tag, c->tag_len);
    }
#endif
    switch (c->alg) {
#if NOXTLS_FEATURE_CHACHA20_POLY1305
    case TV_CHACHA20_POLY1305:
        return decrypt ? noxtls_chacha20_poly1305_decrypt(c->key, c->nonce, aad, c->aad_len, in, c->len, tag, out)
                       : noxtls_chacha20_poly1305_encrypt(c->key, c->nonce, aad, c->aad_len, in, c->len, out, tag);
#if NOXTLS_FEATURE_XCHACHA20_POLY1305
    case TV_XCHACHA20_POLY1305:
        return decrypt ? noxtls_xchacha20_poly1305_decrypt(c->key, c->nonce, aad, c->aad_len, in, c->len, tag, out)
                       : noxtls_xchacha20_poly1305_encrypt(c->key, c->nonce, aad, c->aad_len, in, c->len, out, tag);
#endif
#endif
#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_SIV
    case TV_AES_SIV: {
        noxtls_aes_siv_ad_t ad[2];
        uint32_t n = (c->nonce_len > 0U) ? 2U : 1U;

        ad[0].data = aad;
        ad[0].len = c->aad_len;
        ad[1].data = c->nonce;
        ad[1].len = c->nonce_len;
        return decrypt ? noxtls_aes_siv_decrypt(c->key, c->key_len, ad, n, tag, in, c->len, out)
                       : noxtls_aes_siv_encrypt(c->key, c->key_len, ad, n, in, c->len, tag, out);
    }
#endif
#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_EAX
    case TV_AES_EAX:
        return decrypt ? noxtls_aes_eax_decrypt(c->key, c->key_len, c->nonce, c->nonce_len, aad, c->aad_len,
                                                in, c->len, tag, c->tag_len, out)
                       : noxtls_aes_eax_encrypt(c->key, c->key_len, c->nonce, c->nonce_len, aad, c->aad_len,
                                                in, c->len, out, tag, c->tag_len);
#endif
#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_GCM_SIV
    case TV_AES_GCM_SIV:
        return decrypt ? noxtls_aes_gcm_siv_decrypt(c->key, c->key_len, c->nonce, aad, c->aad_len,
                                                    in, c->len, tag, out)
                       : noxtls_aes_gcm_siv_encrypt(c->key, c->key_len, c->nonce, aad, c->aad_len,
                                                    in, c->len, out, tag);
#endif
#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_OCB
    case TV_AES_OCB3:
        return decrypt ? noxtls_aes_ocb_decrypt(c->key, c->key_len, c->nonce, c->nonce_len, aad, c->aad_len,
                                                in, c->len, tag, c->tag_len, out)
                       : noxtls_aes_ocb_encrypt(c->key, c->key_len, c->nonce, c->nonce_len, aad, c->aad_len,
                                                in, c->len, out, tag, c->tag_len);
#endif
    default:
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
}

static void test_oneshot(const case_t *c)
{
    uint8_t out[BUF], tag[16], bad[BUF];
    noxtls_return_t rc;

    rc = oneshot(c, 0, c->aad, c->pt, out, tag);
    if (rc == NOXTLS_RETURN_NOT_SUPPORTED) {
        return;
    }
    g_run[c->alg] += 1U;
    CHECK_RC(rc, NOXTLS_RETURN_SUCCESS);
    (void)EXPECT_MEM("ciphertext", out, c->ct, c->len);
    (void)EXPECT_MEM("tag", tag, c->tag, c->tag_len);

    memset(out, 0x5A, sizeof(out));
    CHECK_RC(oneshot(c, 1, c->aad, c->ct, out, (uint8_t *)c->tag), NOXTLS_RETURN_SUCCESS);
    (void)EXPECT_MEM("plaintext", out, c->pt, c->len);

    /* In place. */
    memcpy(out, c->pt, c->len);
    CHECK_RC(oneshot(c, 0, c->aad, out, out, tag), NOXTLS_RETURN_SUCCESS);
    (void)EXPECT_MEM("in-place ciphertext", out, c->ct, c->len);
    CHECK_RC(oneshot(c, 1, c->aad, out, out, tag), NOXTLS_RETURN_SUCCESS);
    (void)EXPECT_MEM("in-place plaintext", out, c->pt, c->len);

    /* Tampered tag, ciphertext and AAD: rejected, no plaintext left. */
    memcpy(tag, c->tag, sizeof(tag));
    tag[0] ^= 1U;
    memset(out, 0, sizeof(out));
    CHECK(oneshot(c, 1, c->aad, c->ct, out, tag) != NOXTLS_RETURN_SUCCESS);
    CHECK(cs_all_zero(out, c->len));
    memcpy(tag, c->tag, sizeof(tag));
    tag[c->tag_len - 1U] ^= 0x80U;
    CHECK_RC(oneshot(c, 1, c->aad, c->ct, out, tag), NOXTLS_RETURN_BAD_DATA);
    if (c->len > 0U) {
        memcpy(bad, c->ct, c->len);
        bad[c->len - 1U] ^= 1U;
        memset(out, 0, sizeof(out));
        CHECK_RC(oneshot(c, 1, c->aad, bad, out, (uint8_t *)c->tag), NOXTLS_RETURN_BAD_DATA);
        CHECK(cs_all_zero(out, c->len));
    }
    if (c->aad_len > 0U) {
        memcpy(bad, c->aad, c->aad_len);
        bad[0] ^= 1U;
        CHECK_RC(oneshot(c, 1, bad, c->ct, out, (uint8_t *)c->tag), NOXTLS_RETURN_BAD_DATA);
    }
}

#if NOXTLS_FEATURE_AEAD_API
static void test_generic(const case_t *c)
{
    noxtls_aead_context_t ctx;
    uint8_t out[BUF], tag[16];

    if (noxtls_aead_is_supported(c->alg) == 0U) {
        return;
    }
    CHECK_RC(noxtls_aead_setup(&ctx, c->alg, c->key, c->key_len, c->tag_len), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_aead_encrypt(&ctx, c->nonce, c->nonce_len, c->aad, c->aad_len, c->pt, c->len, out, tag),
             NOXTLS_RETURN_SUCCESS);
    (void)EXPECT_MEM("generic ciphertext", out, c->ct, c->len);
    (void)EXPECT_MEM("generic tag", tag, c->tag, c->tag_len);
    CHECK_RC(noxtls_aead_decrypt(&ctx, c->nonce, c->nonce_len, c->aad, c->aad_len, c->ct, c->len, c->tag, out),
             NOXTLS_RETURN_SUCCESS);
    (void)EXPECT_MEM("generic plaintext", out, c->pt, c->len);

    /* Incremental, in two halves. */
    if (noxtls_aead_start(&ctx, NOXTLS_AEAD_ENCRYPT, c->nonce, c->nonce_len, c->aad_len, c->len) ==
        NOXTLS_RETURN_SUCCESS) {
        const uint32_t h = c->len / 2U;

        CHECK_RC(noxtls_aead_update_aad(&ctx, c->aad, c->aad_len), NOXTLS_RETURN_SUCCESS);
        CHECK_RC(noxtls_aead_update(&ctx, c->pt, h, out), NOXTLS_RETURN_SUCCESS);
        CHECK_RC(noxtls_aead_update(&ctx, &c->pt[h], c->len - h, &out[h]), NOXTLS_RETURN_SUCCESS);
        CHECK_RC(noxtls_aead_finish(&ctx, tag), NOXTLS_RETURN_SUCCESS);
        (void)EXPECT_MEM("generic stream ciphertext", out, c->ct, c->len);
        (void)EXPECT_MEM("generic stream tag", tag, c->tag, c->tag_len);
        CHECK_RC(noxtls_aead_start(&ctx, NOXTLS_AEAD_DECRYPT, c->nonce, c->nonce_len, c->aad_len, c->len),
                 NOXTLS_RETURN_SUCCESS);
        CHECK_RC(noxtls_aead_update_aad(&ctx, c->aad, c->aad_len), NOXTLS_RETURN_SUCCESS);
        CHECK_RC(noxtls_aead_update(&ctx, c->ct, c->len, out), NOXTLS_RETURN_SUCCESS);
        CHECK_RC(noxtls_aead_verify_finish(&ctx, c->tag), NOXTLS_RETURN_SUCCESS);
        (void)EXPECT_MEM("generic stream plaintext", out, c->pt, c->len);
        /* A finished operation cannot be continued. */
        CHECK_RC(noxtls_aead_update(&ctx, c->ct, c->len, out), NOXTLS_RETURN_NOT_INITIALIZED);
    }
    noxtls_aead_free(&ctx);
    CHECK(cs_all_zero(&ctx, sizeof(ctx)));
    CHECK(noxtls_aead_encrypt(&ctx, c->nonce, c->nonce_len, c->aad, c->aad_len, c->pt, c->len, out, tag) !=
          NOXTLS_RETURN_SUCCESS);
}
#endif

#if NOXTLS_FEATURE_AEAD_STREAMING || NOXTLS_AEAD_HAVE_GCM || NOXTLS_AEAD_HAVE_CCM
typedef struct
{
    uint32_t kind; /* 1 GCM, 2 CCM, 3 ChaCha */
    union
    {
#if NOXTLS_AEAD_HAVE_GCM
        noxtls_gcm_context_t gcm;
#endif
#if NOXTLS_AEAD_HAVE_CCM
        noxtls_ccm_context_t ccm;
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305 && NOXTLS_FEATURE_AEAD_STREAMING
        noxtls_chacha20_poly1305_context_t cc;
#endif
        uint32_t unused;
    } u;
} stream_t;

static uint32_t stream_kind(uint32_t alg)
{
    noxtls_cipher_id_t cipher;
    const uint32_t ccm = block_family(alg, &cipher);

    if (cipher != 0U) {
        return (ccm != 0U) ? 2U : 1U;
    }
#if NOXTLS_FEATURE_CHACHA20_POLY1305 && NOXTLS_FEATURE_AEAD_STREAMING
    if ((alg == TV_CHACHA20_POLY1305) || (NOXTLS_FEATURE_XCHACHA20_POLY1305 && (alg == TV_XCHACHA20_POLY1305))) {
        return 3U;
    }
#endif
    return 0U;
}

static noxtls_return_t s_init(stream_t *s, const case_t *c, noxtls_aead_dir_t dir)
{
    noxtls_cipher_id_t cipher;

    (void)block_family(c->alg, &cipher);
    (void)dir;
    s->kind = stream_kind(c->alg);
#if NOXTLS_AEAD_HAVE_GCM
    if (s->kind == 1U) {
        return noxtls_gcm_init(&s->u.gcm, cipher, c->key, c->key_len, dir, c->nonce, c->nonce_len);
    }
#endif
#if NOXTLS_AEAD_HAVE_CCM
    if (s->kind == 2U) {
        return noxtls_ccm_init(&s->u.ccm, cipher, c->key, c->key_len, dir, c->nonce, c->nonce_len,
                               c->aad_len, c->len, c->tag_len);
    }
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305 && NOXTLS_FEATURE_AEAD_STREAMING
    if (s->kind == 3U) {
        return noxtls_chacha20_poly1305_init(&s->u.cc, c->key, c->nonce, c->nonce_len, dir);
    }
#endif
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

static noxtls_return_t s_aad(stream_t *s, const uint8_t *p, uint32_t n)
{
    (void)p;
    (void)n;
#if NOXTLS_AEAD_HAVE_GCM
    if (s->kind == 1U) {
        return noxtls_gcm_update_aad(&s->u.gcm, p, n);
    }
#endif
#if NOXTLS_AEAD_HAVE_CCM
    if (s->kind == 2U) {
        return noxtls_ccm_update_aad(&s->u.ccm, p, n);
    }
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305 && NOXTLS_FEATURE_AEAD_STREAMING
    if (s->kind == 3U) {
        return noxtls_chacha20_poly1305_update_aad(&s->u.cc, p, n);
    }
#endif
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

static noxtls_return_t s_update(stream_t *s, const uint8_t *in, uint32_t n, uint8_t *out)
{
    (void)in;
    (void)n;
    (void)out;
#if NOXTLS_AEAD_HAVE_GCM
    if (s->kind == 1U) {
        return noxtls_gcm_update(&s->u.gcm, in, n, out);
    }
#endif
#if NOXTLS_AEAD_HAVE_CCM
    if (s->kind == 2U) {
        return noxtls_ccm_update(&s->u.ccm, in, n, out);
    }
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305 && NOXTLS_FEATURE_AEAD_STREAMING
    if (s->kind == 3U) {
        return noxtls_chacha20_poly1305_update(&s->u.cc, in, n, out);
    }
#endif
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

static noxtls_return_t s_finish(stream_t *s, uint8_t *tag, uint32_t tag_len)
{
    (void)tag;
    (void)tag_len;
#if NOXTLS_AEAD_HAVE_GCM
    if (s->kind == 1U) {
        return noxtls_gcm_finish(&s->u.gcm, tag, tag_len);
    }
#endif
#if NOXTLS_AEAD_HAVE_CCM
    if (s->kind == 2U) {
        return noxtls_ccm_finish(&s->u.ccm, tag, tag_len);
    }
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305 && NOXTLS_FEATURE_AEAD_STREAMING
    if (s->kind == 3U) {
        return noxtls_chacha20_poly1305_finish(&s->u.cc, tag);
    }
#endif
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

static noxtls_return_t s_verify(stream_t *s, const uint8_t *tag, uint32_t tag_len)
{
    (void)tag;
    (void)tag_len;
#if NOXTLS_AEAD_HAVE_GCM
    if (s->kind == 1U) {
        return noxtls_gcm_verify_finish(&s->u.gcm, tag, tag_len);
    }
#endif
#if NOXTLS_AEAD_HAVE_CCM
    if (s->kind == 2U) {
        return noxtls_ccm_verify_finish(&s->u.ccm, tag, tag_len);
    }
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305 && NOXTLS_FEATURE_AEAD_STREAMING
    if (s->kind == 3U) {
        return noxtls_chacha20_poly1305_verify_finish(&s->u.cc, tag);
    }
#endif
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

/* One pass: AAD split at a_cut, data split at d_cut (or byte by byte). */
static int stream_pass(const case_t *c, noxtls_aead_dir_t dir, uint32_t a_cut, uint32_t d_cut, int bytewise,
                       int in_place)
{
    stream_t s;
    uint8_t out[BUF], tag[16];
    const uint8_t *in = (dir == NOXTLS_AEAD_ENCRYPT) ? c->pt : c->ct;
    const uint8_t *exp = (dir == NOXTLS_AEAD_ENCRYPT) ? c->ct : c->pt;
    uint32_t i;
    int ok = 1;

    if (s_init(&s, c, dir) != NOXTLS_RETURN_SUCCESS) {
        return 0;
    }
    if (in_place) {
        memcpy(out, in, c->len);
        in = out;
    }
    if (bytewise) {
        for (i = 0U; i < c->aad_len; i++) {
            ok &= (s_aad(&s, &c->aad[i], 1U) == NOXTLS_RETURN_SUCCESS);
        }
        for (i = 0U; i < c->len; i++) {
            ok &= (s_update(&s, &in[i], 1U, &out[i]) == NOXTLS_RETURN_SUCCESS);
        }
    } else {
        ok &= (s_aad(&s, c->aad, a_cut) == NOXTLS_RETURN_SUCCESS);
        ok &= (s_aad(&s, &c->aad[a_cut], c->aad_len - a_cut) == NOXTLS_RETURN_SUCCESS);
        ok &= (s_update(&s, in, d_cut, out) == NOXTLS_RETURN_SUCCESS);
        ok &= (s_update(&s, &in[d_cut], c->len - d_cut, &out[d_cut]) == NOXTLS_RETURN_SUCCESS);
    }
    if (dir == NOXTLS_AEAD_ENCRYPT) {
        ok &= (s_finish(&s, tag, c->tag_len) == NOXTLS_RETURN_SUCCESS);
        ok &= (memcmp(tag, c->tag, c->tag_len) == 0);
    } else {
        ok &= (s_verify(&s, c->tag, c->tag_len) == NOXTLS_RETURN_SUCCESS);
    }
    ok &= ((c->len == 0U) || (memcmp(out, exp, c->len) == 0));
    ok &= cs_all_zero(&s.u, (s.kind == 1U) ? 16U : 4U);
    return ok;
}

static void test_stream(const case_t *c)
{
    static const noxtls_aead_dir_t dirs[3] = { NOXTLS_AEAD_ENCRYPT, NOXTLS_AEAD_DECRYPT,
                                               NOXTLS_AEAD_DECRYPT_UNVERIFIED };
    stream_t s;
    uint8_t out[BUF], other[BUF], tag[16];
    uint32_t d, cut;
    int ok = 1;

    if (stream_kind(c->alg) == 0U) {
        return;
    }
    for (d = 0U; d < 3U; d++) {
        for (cut = 0U; cut <= c->len; cut++) {
            ok &= stream_pass(c, dirs[d], c->aad_len / 2U, cut, 0, 0);
        }
        for (cut = 0U; cut <= c->aad_len; cut++) {
            ok &= stream_pass(c, dirs[d], cut, c->len / 2U, 0, 0);
        }
        ok &= stream_pass(c, dirs[d], 0U, 0U, 1, 0);
        ok &= stream_pass(c, dirs[d], 0U, 0U, 1, 1);
        ok &= stream_pass(c, dirs[d], 0U, c->len / 3U, 0, 1);
    }
    CHECK(ok);

    /* Wrong tag: rejected; verified mode wipes what it wrote. */
    memcpy(tag, c->tag, sizeof(tag));
    tag[0] ^= 1U;
    memset(out, 0x5A, sizeof(out));
    CHECK_RC(s_init(&s, c, NOXTLS_AEAD_DECRYPT), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(s_aad(&s, c->aad, c->aad_len), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(s_update(&s, c->ct, c->len, out), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(s_verify(&s, tag, c->tag_len), NOXTLS_RETURN_BAD_DATA);
    CHECK(cs_all_zero(out, c->len));
    CHECK(s_verify(&s, c->tag, c->tag_len) != NOXTLS_RETURN_SUCCESS);

    if (c->len > 1U) {
        /* Verified mode refuses a second buffer and wipes the first one. */
        memset(out, 0x5A, sizeof(out));
        CHECK_RC(s_init(&s, c, NOXTLS_AEAD_DECRYPT), NOXTLS_RETURN_SUCCESS);
        CHECK_RC(s_aad(&s, c->aad, c->aad_len), NOXTLS_RETURN_SUCCESS);
        CHECK_RC(s_update(&s, c->ct, 1U, out), NOXTLS_RETURN_SUCCESS);
        CHECK_RC(s_update(&s, &c->ct[1], c->len - 1U, other), NOXTLS_RETURN_INVALID_PARAM);
        CHECK(out[0] == 0U);
        CHECK(s_update(&s, &c->ct[1], c->len - 1U, &out[1]) != NOXTLS_RETURN_SUCCESS);

        /* AAD after data is refused. */
        CHECK_RC(s_init(&s, c, NOXTLS_AEAD_ENCRYPT), NOXTLS_RETURN_SUCCESS);
        CHECK_RC(s_aad(&s, c->aad, c->aad_len), NOXTLS_RETURN_SUCCESS);
        CHECK_RC(s_update(&s, c->pt, c->len, out), NOXTLS_RETURN_SUCCESS);
        CHECK(s_aad(&s, c->aad, 1U) != NOXTLS_RETURN_SUCCESS);
    }
    /* Finish in the wrong direction. */
    CHECK_RC(s_init(&s, c, NOXTLS_AEAD_DECRYPT), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(s_finish(&s, tag, c->tag_len), NOXTLS_RETURN_INVALID_MODE);
    CHECK_RC(s_init(&s, c, NOXTLS_AEAD_ENCRYPT), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(s_verify(&s, c->tag, c->tag_len), NOXTLS_RETURN_INVALID_MODE);
}
#endif

static void test_vectors(void)
{
    static case_t c;
    uint32_t i;

    for (i = 0U; i < (uint32_t)(sizeof(aead_vectors) / sizeof(aead_vectors[0])); i++) {
        const uint32_t before = g_cs_failures;

        cs_section(aead_vectors[i].source);
        load(&c, &aead_vectors[i]);
        test_oneshot(&c);
#if NOXTLS_FEATURE_AEAD_API
        test_generic(&c);
#endif
#if NOXTLS_FEATURE_AEAD_STREAMING || NOXTLS_AEAD_HAVE_GCM || NOXTLS_AEAD_HAVE_CCM
        if ((c.len <= 80U) && (c.aad_len <= 40U)) {
            test_stream(&c);
        }
#endif
        if (g_cs_failures != before) {
            (void)fprintf(stderr, "  ... vector %u alg %u len %u aad %u nonce %u tag %u\n", (unsigned)i,
                          (unsigned)c.alg, (unsigned)c.len, (unsigned)c.aad_len, (unsigned)c.nonce_len,
                          (unsigned)c.tag_len);
        }
    }
}

#if NOXTLS_AEAD_HAVE_AES_CCM_CORE
static void test_ccm_extras(void)
{
    static uint8_t big[70000];
    static uint8_t out[64], pt[64], exp_ct[64];
    uint8_t key[16], nonce[13], aad[64], tag[16], exp_tag[16];
    noxtls_ccm_context_t ctx;
    uint32_t i, klen, nlen, alen, len;

    cs_section("IEEE 802.15.4 annex C CCM*");
    klen = cs_hex("c0c1c2c3c4c5c6c7c8c9cacbcccdcecf", key, sizeof(key));
    /* C.2.2: data frame, security level 4 (encryption only). */
    nlen = cs_hex("acde4800000000010000000504", nonce, sizeof(nonce));
    len = cs_hex("61626364", pt, sizeof(pt));
    CHECK_RC(noxtls_ccm_star_encrypt(NOXTLS_CIPHER_AES, key, klen, nonce, nlen, NULL, 0U, pt, len, out, NULL, 0U),
             NOXTLS_RETURN_SUCCESS);
    (void)EXPECT_HEX("C.2.2 ciphertext", out, len, "d43e022b");
    CHECK_RC(noxtls_ccm_star_decrypt(NOXTLS_CIPHER_AES, key, klen, nonce, nlen, NULL, 0U, out, len, NULL, 0U, out),
             NOXTLS_RETURN_SUCCESS);
    (void)EXPECT_MEM("C.2.2 plaintext", out, pt, len);
    /* C.2.3: MAC command frame, level 6 (ENC-MIC-64). */
    nlen = cs_hex("acde4800000000010000000506", nonce, sizeof(nonce));
    alen = cs_hex("2bdc842143020000000048deacffff010000000048deac060500000001", aad, sizeof(aad));
    len = cs_hex("ce", pt, sizeof(pt));
    CHECK_RC(noxtls_ccm_star_encrypt(NOXTLS_CIPHER_AES, key, klen, nonce, nlen, aad, alen, pt, len, out, tag, 8U),
             NOXTLS_RETURN_SUCCESS);
    (void)EXPECT_HEX("C.2.3 ciphertext", out, len, "d8");
    (void)EXPECT_HEX("C.2.3 MIC", tag, 8U, "4fde529061f9c6f1");
    CHECK_RC(noxtls_ccm_star_decrypt(NOXTLS_CIPHER_AES, key, klen, nonce, nlen, aad, alen, out, len, tag, 8U, out),
             NOXTLS_RETURN_SUCCESS);
    tag[0] ^= 1U;
    CHECK_RC(noxtls_ccm_star_decrypt(NOXTLS_CIPHER_AES, key, klen, nonce, nlen, aad, alen, out, len, tag, 8U, out),
             NOXTLS_RETURN_BAD_DATA);

    cs_section("CCM parameter checks");
    CHECK_RC(noxtls_ccm_star_encrypt(NOXTLS_CIPHER_AES, key, klen, nonce, nlen, aad, alen, pt, len, out, tag, 6U),
             NOXTLS_RETURN_INVALID_PARAM);
    CHECK_RC(noxtls_ccm_encrypt(NOXTLS_CIPHER_AES, key, klen, nonce, nlen, aad, alen, pt, len, out, tag, 0U),
             NOXTLS_RETURN_INVALID_PARAM);
    CHECK_RC(noxtls_ccm_init(&ctx, NOXTLS_CIPHER_AES, key, klen, NOXTLS_AEAD_ENCRYPT, nonce, 6U, 0U, 1U, 16U),
             NOXTLS_RETURN_INVALID_PARAM);
    CHECK_RC(noxtls_ccm_init(&ctx, NOXTLS_CIPHER_AES, key, klen, NOXTLS_AEAD_ENCRYPT, nonce, 13U, 0U, 65536U, 16U),
             NOXTLS_RETURN_INVALID_PARAM);
    /* Declared lengths are enforced. */
    CHECK_RC(noxtls_ccm_init(&ctx, NOXTLS_CIPHER_AES, key, klen, NOXTLS_AEAD_ENCRYPT, nonce, 13U, 4U, 4U, 16U),
             NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_ccm_update(&ctx, pt, 4U, out), NOXTLS_RETURN_INVALID_PARAM); /* AAD missing */
    CHECK_RC(noxtls_ccm_init(&ctx, NOXTLS_CIPHER_AES, key, klen, NOXTLS_AEAD_ENCRYPT, nonce, 13U, 0U, 4U, 16U),
             NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_ccm_update(&ctx, pt, 5U, out), NOXTLS_RETURN_INVALID_PARAM);
    CHECK_RC(noxtls_ccm_init(&ctx, NOXTLS_CIPHER_AES, key, klen, NOXTLS_AEAD_ENCRYPT, nonce, 13U, 0U, 4U, 16U),
             NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_ccm_update(&ctx, pt, 3U, out), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_ccm_finish(&ctx, tag, 16U), NOXTLS_RETURN_INVALID_PARAM); /* short */

    cs_section("CCM long associated data");
    for (i = 0U; i < sizeof(big); i++) {
        big[i] = (uint8_t)((i * 7U) + 3U);
    }
    for (i = 0U; i < 16U; i++) {
        key[i] = (uint8_t)i;
    }
    for (i = 0U; i < 40U; i++) {
        pt[i] = (uint8_t)i;
    }
    (void)cs_hex(ccm_big_aad_ct, exp_ct, sizeof(exp_ct));
    (void)cs_hex(ccm_big_aad_tag, exp_tag, sizeof(exp_tag));
    CHECK_RC(noxtls_ccm_init(&ctx, NOXTLS_CIPHER_AES, key, 16U, NOXTLS_AEAD_ENCRYPT, key, 12U,
                             (uint32_t)sizeof(big), 40U, 16U), NOXTLS_RETURN_SUCCESS);
    for (i = 0U; i < sizeof(big); i += 1000U) {
        const uint32_t n = ((sizeof(big) - i) < 1000U) ? (uint32_t)(sizeof(big) - i) : 1000U;
        CHECK_RC(noxtls_ccm_update_aad(&ctx, &big[i], n), NOXTLS_RETURN_SUCCESS);
    }
    CHECK_RC(noxtls_ccm_update(&ctx, pt, 40U, out), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_ccm_finish(&ctx, tag, 16U), NOXTLS_RETURN_SUCCESS);
    (void)EXPECT_MEM("ciphertext", out, exp_ct, 40U);
    (void)EXPECT_MEM("tag", tag, exp_tag, 16U);
}
#endif

#if NOXTLS_AEAD_HAVE_AES_GCM_CORE
static void test_gmac(void)
{
    uint8_t key[32], iv[12], data[100], tag[16], tag2[16], out[1];
    uint32_t i;
    noxtls_gcm_context_t ctx;

    cs_section("GMAC");
    cs_fill(key, sizeof(key), 1U);
    cs_fill(iv, sizeof(iv), 2U);
    cs_fill(data, sizeof(data), 3U);
    CHECK_RC(noxtls_gmac(NOXTLS_CIPHER_AES, key, 32U, iv, 12U, data, 100U, tag, 16U), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_aes_gcm_encrypt(key, NOXTLS_AES_256_BIT, iv, data, 100U, out, 0U, out, tag2),
             NOXTLS_RETURN_SUCCESS);
    (void)EXPECT_MEM("GMAC equals GCM with empty plaintext", tag, tag2, 16U);
    CHECK_RC(noxtls_gmac_verify(NOXTLS_CIPHER_AES, key, 32U, iv, 12U, data, 100U, tag, 16U), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_gcm_init(&ctx, NOXTLS_CIPHER_AES, key, 32U, NOXTLS_AEAD_ENCRYPT, iv, 12U),
             NOXTLS_RETURN_SUCCESS);
    for (i = 0U; i < 100U; i += 7U) {
        CHECK_RC(noxtls_gcm_update_aad(&ctx, &data[i], ((100U - i) < 7U) ? (100U - i) : 7U), NOXTLS_RETURN_SUCCESS);
    }
    CHECK_RC(noxtls_gcm_finish(&ctx, tag2, 16U), NOXTLS_RETURN_SUCCESS);
    (void)EXPECT_MEM("incremental GMAC", tag, tag2, 16U);
    data[99] ^= 1U;
    CHECK_RC(noxtls_gmac_verify(NOXTLS_CIPHER_AES, key, 32U, iv, 12U, data, 100U, tag, 16U), NOXTLS_RETURN_BAD_DATA);

    cs_section("GCM parameter checks");
    CHECK_RC(noxtls_gmac(NOXTLS_CIPHER_AES, key, 32U, iv, 12U, data, 100U, tag, 5U), NOXTLS_RETURN_INVALID_PARAM);
    CHECK_RC(noxtls_gmac(NOXTLS_CIPHER_AES, key, 32U, iv, 0U, data, 100U, tag, 16U), NOXTLS_RETURN_INVALID_PARAM);
    CHECK_RC(noxtls_gmac(NOXTLS_CIPHER_AES, key, 20U, iv, 12U, data, 100U, tag, 16U),
             NOXTLS_RETURN_INVALID_KEY_SIZE);
}
#endif

#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_ECB && NOXTLS_FEATURE_AES_KWP
static void test_kwp(void)
{
    uint8_t kek[32], p[80], w[96], out[96];
    uint32_t i, j;

    cs_section("AES-KWP (RFC 5649)");
    for (i = 0U; i < (uint32_t)(sizeof(kwp_vectors) / sizeof(kwp_vectors[0])); i++) {
        const uint32_t klen = cs_hex(kwp_vectors[i].f[0], kek, sizeof(kek));
        const uint32_t plen = cs_hex(kwp_vectors[i].f[1], p, sizeof(p));
        const uint32_t wlen = cs_hex_len(kwp_vectors[i].f[2]);
        const noxtls_aes_type_t type = (noxtls_aes_type_t)((klen - 16U) / 8U);
        uint32_t n = 0U;

        CHECK_RC(noxtls_aes_key_wrap_pad(kek, type, p, plen, w, sizeof(w), &n), NOXTLS_RETURN_SUCCESS);
        CHECK(n == wlen);
        (void)EXPECT_HEX("wrapped", w, n, kwp_vectors[i].f[2]);
        CHECK_RC(noxtls_aes_key_unwrap_pad(kek, type, w, wlen, out, sizeof(out), &n), NOXTLS_RETURN_SUCCESS);
        CHECK(n == plen);
        (void)EXPECT_MEM("unwrapped", out, p, plen);
        for (j = 0U; j < wlen; j += 5U) {
            w[j] ^= 4U;
            CHECK_RC(noxtls_aes_key_unwrap_pad(kek, type, w, wlen, out, sizeof(out), &n), NOXTLS_RETURN_FAILED);
            CHECK(cs_all_zero(out, wlen - 8U));
            CHECK(n == 0U);
            w[j] ^= 4U;
        }
    }
    CHECK_RC(noxtls_aes_key_wrap_pad(kek, NOXTLS_AES_128_BIT, p, 0U, w, sizeof(w), &i), NOXTLS_RETURN_INVALID_PARAM);
    CHECK_RC(noxtls_aes_key_wrap_pad(kek, NOXTLS_AES_128_BIT, p, 9U, w, 16U, &i), NOXTLS_RETURN_INVALID_PARAM);
    CHECK_RC(noxtls_aes_key_unwrap_pad(kek, NOXTLS_AES_128_BIT, w, 8U, out, sizeof(out), &i),
             NOXTLS_RETURN_INVALID_PARAM);
    CHECK_RC(noxtls_aes_key_unwrap_pad(kek, NOXTLS_AES_128_BIT, w, 20U, out, sizeof(out), &i),
             NOXTLS_RETURN_INVALID_PARAM);
}
#endif

#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_CFB && NOXTLS_FEATURE_AES_CFB_SEGMENT
static void test_cfb_segment(void)
{
    uint8_t key[32], iv[16], p[64], exp[64], out[64];
    uint32_t i;

    cs_section("AES-CFB8 / CFB1");
    for (i = 0U; i < (uint32_t)(sizeof(cfb8_vectors) / sizeof(cfb8_vectors[0])); i++) {
        uint32_t klen = cs_hex(cfb8_vectors[i].f[0], key, sizeof(key));
        uint32_t n;
        noxtls_aes_type_t type = (noxtls_aes_type_t)((klen - 16U) / 8U);

        (void)cs_hex(cfb8_vectors[i].f[1], iv, sizeof(iv));
        n = cs_hex(cfb8_vectors[i].f[2], p, sizeof(p));
        (void)cs_hex(cfb8_vectors[i].f[3], exp, sizeof(exp));
        CHECK_RC(noxtls_aes_encrypt_cfb8(key, p, n, iv, out, type), NOXTLS_RETURN_SUCCESS);
        (void)EXPECT_MEM("cfb8", out, exp, n);
        CHECK_RC(noxtls_aes_decrypt_cfb8(key, out, n, iv, out, type), NOXTLS_RETURN_SUCCESS);
        (void)EXPECT_MEM("cfb8 decrypt in place", out, p, n);

        klen = cs_hex(cfb1_vectors[i].f[0], key, sizeof(key));
        type = (noxtls_aes_type_t)((klen - 16U) / 8U);
        (void)cs_hex(cfb1_vectors[i].f[1], iv, sizeof(iv));
        n = cs_hex(cfb1_vectors[i].f[2], p, sizeof(p));
        (void)cs_hex(cfb1_vectors[i].f[3], exp, sizeof(exp));
        CHECK_RC(noxtls_aes_encrypt_cfb1(key, p, n * 8U, iv, out, type), NOXTLS_RETURN_SUCCESS);
        (void)EXPECT_MEM("cfb1", out, exp, n);
        memcpy(out, p, n);
        CHECK_RC(noxtls_aes_encrypt_cfb1(key, out, n * 8U, iv, out, type), NOXTLS_RETURN_SUCCESS);
        (void)EXPECT_MEM("cfb1 in place", out, exp, n);
        CHECK_RC(noxtls_aes_decrypt_cfb1(key, out, n * 8U, iv, out, type), NOXTLS_RETURN_SUCCESS);
        (void)EXPECT_MEM("cfb1 decrypt in place", out, p, n);
        /* A bit count inside a byte: the same leading bits, the rest zero. */
        CHECK_RC(noxtls_aes_encrypt_cfb1(key, p, 5U, iv, out, type), NOXTLS_RETURN_SUCCESS);
        CHECK(out[0] == (uint8_t)(exp[0] & 0xF8U));
    }
}
#endif

#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_CBC && NOXTLS_FEATURE_AES_CBC_PKCS7
static void test_pkcs7(void)
{
    uint8_t key[32], iv[16], p[64], exp[80], out[80], dec[80];
    uint32_t i, n, on;

    cs_section("AES-CBC PKCS#7");
    for (i = 0U; i < (uint32_t)(sizeof(pkcs7_vectors) / sizeof(pkcs7_vectors[0])); i++) {
        const uint32_t klen = cs_hex(pkcs7_vectors[i].f[0], key, sizeof(key));
        const noxtls_aes_type_t type = (noxtls_aes_type_t)((klen - 16U) / 8U);
        uint32_t elen;

        (void)cs_hex(pkcs7_vectors[i].f[1], iv, sizeof(iv));
        n = cs_hex(pkcs7_vectors[i].f[2], p, sizeof(p));
        elen = cs_hex(pkcs7_vectors[i].f[3], exp, sizeof(exp));
        CHECK_RC(noxtls_aes_encrypt_cbc_pkcs7(key, type, iv, p, n, out, sizeof(out), &on), NOXTLS_RETURN_SUCCESS);
        CHECK(on == elen);
        (void)EXPECT_MEM("ciphertext", out, exp, elen);
        CHECK_RC(noxtls_aes_decrypt_cbc_pkcs7(key, type, iv, out, on, dec, sizeof(dec), &on), NOXTLS_RETURN_SUCCESS);
        CHECK(on == n);
        (void)EXPECT_MEM("plaintext", dec, p, n);
        memcpy(out, p, n);
        CHECK_RC(noxtls_aes_encrypt_cbc_pkcs7(key, type, iv, out, n, out, sizeof(out), &on), NOXTLS_RETURN_SUCCESS);
        (void)EXPECT_MEM("in-place ciphertext", out, exp, elen);
        CHECK_RC(noxtls_aes_decrypt_cbc_pkcs7(key, type, iv, out, elen, out, sizeof(out), &on),
                 NOXTLS_RETURN_SUCCESS);
        (void)EXPECT_MEM("in-place plaintext", out, p, n);
    }
    /* Every invalid padding shape: last byte 0, 17, 255, or inconsistent. */
    cs_fill(key, 16U, 9U);
    cs_fill(iv, 16U, 10U);
    {
        static const uint8_t bad_tail[5][3] = { { 1, 1, 0 }, { 17, 17, 17 }, { 1, 1, 255 }, { 3, 2, 3 }, { 9, 1, 2 } };

        for (i = 0U; i < 5U; i++) {
            memset(p, 7, 32U);
            memcpy(&p[29], bad_tail[i], 3U);
            CHECK_RC(noxtls_aes_encrypt_cbc(key, p, 32U, iv, out, NOXTLS_AES_128_BIT), NOXTLS_RETURN_SUCCESS);
            CHECK_RC(noxtls_aes_decrypt_cbc_pkcs7(key, NOXTLS_AES_128_BIT, iv, out, 32U, dec, sizeof(dec), &on),
                     NOXTLS_RETURN_BAD_DATA);
            CHECK(on == 0U);
            CHECK(cs_all_zero(dec, 32U));
        }
    }
    CHECK_RC(noxtls_aes_decrypt_cbc_pkcs7(key, NOXTLS_AES_128_BIT, iv, out, 0U, dec, sizeof(dec), &on),
             NOXTLS_RETURN_INVALID_BLOCK_SIZE);
    CHECK_RC(noxtls_aes_encrypt_cbc_pkcs7(key, NOXTLS_AES_128_BIT, iv, p, 16U, out, 16U, &on),
             NOXTLS_RETURN_INVALID_PARAM);
}
#endif

#if NOXTLS_FEATURE_SM4
static void test_sm4(void)
{
    uint8_t key[16], iv[16], p[96], exp[288], out[96];
    noxtls_sm4_key_t sk;
    uint32_t i, n;

    cs_section("SM4 GB/T 32907");
    (void)cs_hex("0123456789abcdeffedcba9876543210", key, sizeof(key));
    CHECK_RC(noxtls_sm4_set_key(&sk, key), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_sm4_encrypt_block(&sk, key, out), NOXTLS_RETURN_SUCCESS);
    (void)EXPECT_HEX("example 1", out, 16U, "681edf34d206965e86b3e94f536e4246");
    CHECK_RC(noxtls_sm4_decrypt_block(&sk, out, out), NOXTLS_RETURN_SUCCESS);
    (void)EXPECT_MEM("decrypt", out, key, 16U);
    memcpy(out, key, 16U);
    for (i = 0U; i < 1000000U; i++) {
        (void)noxtls_sm4_encrypt_block(&sk, out, out);
    }
    (void)EXPECT_HEX("example 2 (10^6 iterations)", out, 16U, "595298c7c6fd271f0402f804c33d3f66");

    cs_section("SM4 modes");
    for (i = 0U; i < (uint32_t)(sizeof(sm4_vectors) / sizeof(sm4_vectors[0])); i++) {
        (void)cs_hex(sm4_vectors[i].f[0], key, sizeof(key));
        (void)cs_hex(sm4_vectors[i].f[1], iv, sizeof(iv));
        n = cs_hex(sm4_vectors[i].f[2], p, sizeof(p));
        (void)cs_hex(sm4_vectors[i].f[3], exp, sizeof(exp));
        CHECK_RC(noxtls_sm4_encrypt_ecb(key, p, n, out), NOXTLS_RETURN_SUCCESS);
        (void)EXPECT_MEM("ecb", out, exp, n);
        CHECK_RC(noxtls_sm4_decrypt_ecb(key, out, n, out), NOXTLS_RETURN_SUCCESS);
        (void)EXPECT_MEM("ecb decrypt", out, p, n);
        CHECK_RC(noxtls_sm4_encrypt_cbc(key, iv, p, n, out), NOXTLS_RETURN_SUCCESS);
        (void)EXPECT_MEM("cbc", out, &exp[n], n);
        CHECK_RC(noxtls_sm4_decrypt_cbc(key, iv, out, n, out), NOXTLS_RETURN_SUCCESS);
        (void)EXPECT_MEM("cbc decrypt in place", out, p, n);
        CHECK_RC(noxtls_sm4_crypt_ctr(key, iv, p, n, out), NOXTLS_RETURN_SUCCESS);
        (void)EXPECT_MEM("ctr", out, &exp[2U * n], n);
    }
    CHECK_RC(noxtls_sm4_encrypt_ecb(key, p, 15U, out), NOXTLS_RETURN_INVALID_BLOCK_SIZE);
}
#endif

#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_OCB
/* RFC 7253 appendix A: iterated test over plaintext lengths 0..127. */
static void test_ocb_iterated(void)
{
    static const struct { uint32_t klen, tlen; const char *out; } it[] = {
        { 16U, 16U, "67e944d23256c5e0b6c61fa22fdf1ea2" }, { 24U, 16U, "f673f2c3e7174aae7bae986ca9f29e17" },
        { 32U, 16U, "d90eb8e9c977c88b79dd793d7ffa161c" }, { 16U, 12U, "77a3d8e73589158d25d01209" },
        { 24U, 12U, "05d56ead2752c86be6932c5e" },         { 32U, 12U, "5458359ac23b0cba9e6330dd" },
        { 16U, 8U, "192c9b7bd90ba06a" },                  { 24U, 8U, "0066bc6e0ef34e24" },
        { 32U, 8U, "7d4ea5d445501cbe" },
    };
    static uint8_t c[24000];
    uint8_t key[32], nonce[12], s[128], tag[16];
    uint32_t v, i, n, used;

    cs_section("RFC 7253 iterated");
    memset(s, 0, sizeof(s));
    for (v = 0U; v < (uint32_t)(sizeof(it) / sizeof(it[0])); v++) {
        const uint32_t tl = it[v].tlen;

        memset(key, 0, sizeof(key));
        key[it[v].klen - 1U] = (uint8_t)(tl * 8U);
        used = 0U;
        for (i = 0U; i < 128U; i++) {
            for (n = 1U; n <= 3U; n++) {
                const uint32_t num = (3U * i) + n;
                const uint32_t alen = (n == 2U) ? 0U : i;
                const uint32_t plen = (n == 3U) ? 0U : i;

                memset(nonce, 0, sizeof(nonce));
                nonce[10] = (uint8_t)(num >> 8U);
                nonce[11] = (uint8_t)num;
                (void)noxtls_aes_ocb_encrypt(key, it[v].klen, nonce, 12U, s, alen, s, plen, &c[used],
                                             &c[used + plen], tl);
                used += plen + tl;
            }
        }
        memset(nonce, 0, sizeof(nonce));
        nonce[10] = 0x01U;
        nonce[11] = 0x81U; /* 385 */
        CHECK_RC(noxtls_aes_ocb_encrypt(key, it[v].klen, nonce, 12U, c, used, NULL, 0U, NULL, tag, tl),
                 NOXTLS_RETURN_SUCCESS);
        (void)EXPECT_HEX("iterated output", tag, tl, it[v].out);
    }
}
#endif

#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_SIV
static void test_siv_multi_ad(void)
{
    uint8_t key[32], ad1[64], ad2[16], nonce[16], p[64], out[64], siv[16];
    noxtls_aes_siv_ad_t ad[3];
    uint32_t n;

    cs_section("RFC 5297 A.2");
    (void)cs_hex("7f7e7d7c7b7a79787776757473727170404142434445464748494a4b4c4d4e4f", key, sizeof(key));
    ad[0].len = cs_hex("00112233445566778899aabbccddeeffdeaddadadeaddadaffeeddccbbaa99887766554433221100",
                       ad1, sizeof(ad1));
    ad[0].data = ad1;
    ad[1].len = cs_hex("102030405060708090a0", ad2, sizeof(ad2));
    ad[1].data = ad2;
    ad[2].len = cs_hex("09f911029d74e35bd84156c5635688c0", nonce, sizeof(nonce));
    ad[2].data = nonce;
    n = cs_hex("7468697320697320736f6d6520706c61696e7465787420746f20656e6372797074207573696e67205349562d414553",
               p, sizeof(p));
    CHECK_RC(noxtls_aes_siv_encrypt(key, 32U, ad, 3U, p, n, siv, out), NOXTLS_RETURN_SUCCESS);
    (void)EXPECT_HEX("siv", siv, 16U, "7bdb6e3b432667eb06f4d14bff2fbd0f");
    (void)EXPECT_HEX("ciphertext", out, n, "cb900f2fddbe404326601965c889bf17dba77ceb094fa663b7a3f748ba8af829"
                                          "ea64ad544a272e9c485b62a3fd5c0d");
    CHECK_RC(noxtls_aes_siv_decrypt(key, 32U, ad, 3U, siv, out, n, out), NOXTLS_RETURN_SUCCESS);
    (void)EXPECT_MEM("plaintext", out, p, n);
    CHECK_RC(noxtls_aes_siv_encrypt(key, 31U, ad, 3U, p, n, siv, out), NOXTLS_RETURN_INVALID_KEY_SIZE);
    CHECK_RC(noxtls_aes_siv_encrypt(key, 32U, ad, 127U, p, n, siv, out), NOXTLS_RETURN_INVALID_PARAM);
}
#endif

int main(void)
{
    uint32_t i;

    test_vectors();
#if NOXTLS_AEAD_HAVE_AES_GCM_CORE
    test_gmac();
#endif
#if NOXTLS_AEAD_HAVE_AES_CCM_CORE
    test_ccm_extras();
#endif
#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_ECB && NOXTLS_FEATURE_AES_KWP
    test_kwp();
#endif
#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_CFB && NOXTLS_FEATURE_AES_CFB_SEGMENT
    test_cfb_segment();
#endif
#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_CBC && NOXTLS_FEATURE_AES_CBC_PKCS7
    test_pkcs7();
#endif
#if NOXTLS_FEATURE_SM4
    test_sm4();
#endif
#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_OCB
    test_ocb_iterated();
#endif
#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_SIV
    test_siv_multi_ad();
#endif
    (void)printf("vectors run per algorithm:");
    for (i = 1U; i <= 14U; i++) {
        (void)printf(" %u=%u", (unsigned)i, (unsigned)g_run[i]);
    }
    (void)printf("\n");
    return cs_finish("aead_test");
}

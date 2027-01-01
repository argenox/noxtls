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
* File:    noxtls_selftest_sym.c
* Summary: AES and AEAD known-answer tests
*
*****************************************************************************/

#include <stddef.h>
#include <stdint.h>

#include "noxtls_selftest_internal.h"
#include "common/noxtls_ct.h"
#if NOXTLS_FEATURE_CHACHA20_POLY1305 && NOXTLS_FEATURE_XCHACHA20_POLY1305
#include "encryption/chacha20/noxtls_chacha20_poly1305_stream.h"
#endif

#if NOXTLS_FEATURE_AES
#include "encryption/aes/noxtls_aes.h"
#if NOXTLS_FEATURE_AES_GCM
#include "encryption/aes/noxtls_aes_gcm.h"
#endif
#if NOXTLS_FEATURE_AES_CCM
#include "encryption/aes/noxtls_aes_ccm.h"
#endif
#if NOXTLS_FEATURE_AES_CMAC
#include "encryption/aes/noxtls_aes_cmac.h"
#endif
#include "noxtls_selftest_vectors_sym_aes.h"
#if NOXTLS_FEATURE_AEAD_STREAMING && NOXTLS_FEATURE_AES_GCM
#include "encryption/aead/noxtls_gcm.h"
#endif
#if NOXTLS_FEATURE_AES_SIV
#include "encryption/aead/noxtls_aes_siv.h"
#endif
#if NOXTLS_FEATURE_AES_OCB
#include "encryption/aead/noxtls_aes_ocb.h"
#endif

#define ST_PT_LEN 32U

#if NOXTLS_FEATURE_AES_ECB || NOXTLS_FEATURE_AES_CBC || NOXTLS_FEATURE_AES_CTR || \
    NOXTLS_FEATURE_AES_CFB || NOXTLS_FEATURE_AES_OFB
/* Encrypt and decrypt the shared 32-byte plaintext through the streaming API. */
static noxtls_return_t st_aes_mode(const uint8_t *key, noxtls_aes_type_t type,
                                   noxtls_aes_mode_t mode, const uint8_t *ct)
{
    noxtls_aes_context_t ctx;
    uint8_t out[ST_PT_LEN];
    uint32_t n = 0U;
    uint32_t pass = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    for(pass = 0U; (pass < 2U) && (rc == NOXTLS_RETURN_SUCCESS); pass += 1U) {
        const uint8_t *in = (pass == 0U) ? st_aes_pt : ct;
        const uint8_t *want = (pass == 0U) ? ct : st_aes_pt;

        rc = noxtls_aes_init(&ctx, key, st_aes_iv, type, mode,
                             (pass == 0U) ? NOXTLS_AES_OP_ENCRYPT : NOXTLS_AES_OP_DECRYPT);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_aes_update(&ctx, in, ST_PT_LEN, out, &n);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = (n == ST_PT_LEN) ? noxtls_st_equal(out, want, ST_PT_LEN) : NOXTLS_RETURN_FAILED;
        }
        noxtls_aes_free(&ctx);
    }
    noxtls_secure_zero(out, sizeof(out));
    return rc;
}
#endif

#if NOXTLS_FEATURE_AES_ECB
noxtls_return_t noxtls_st_aes_ecb(void)
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;
#if NOXTLS_FEATURE_AES_128
    rc = st_aes_mode(st_aes128_key, NOXTLS_AES_128_BIT, NOXTLS_AES_ECB, st_aes128_ecb_ct);
#endif
#if NOXTLS_FEATURE_AES_256
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = st_aes_mode(st_aes256_key, NOXTLS_AES_256_BIT, NOXTLS_AES_ECB, st_aes256_ecb_ct);
    }
#endif
    return rc;
}
#endif

#if NOXTLS_FEATURE_AES_CBC
noxtls_return_t noxtls_st_aes_cbc(void)
{
    return st_aes_mode(st_aes128_key, NOXTLS_AES_128_BIT, NOXTLS_AES_CBC, st_aes128_cbc_ct);
}
#endif

#if NOXTLS_FEATURE_AES_CTR
noxtls_return_t noxtls_st_aes_ctr(void)
{
    return st_aes_mode(st_aes128_key, NOXTLS_AES_128_BIT, NOXTLS_AES_CTR, st_aes128_ctr_ct);
}
#endif

#if NOXTLS_FEATURE_AES_CFB
noxtls_return_t noxtls_st_aes_cfb(void)
{
    return st_aes_mode(st_aes128_key, NOXTLS_AES_128_BIT, NOXTLS_AES_CFB, st_aes128_cfb_ct);
}
#endif

#if NOXTLS_FEATURE_AES_OFB
noxtls_return_t noxtls_st_aes_ofb(void)
{
    return st_aes_mode(st_aes128_key, NOXTLS_AES_128_BIT, NOXTLS_AES_OFB, st_aes128_ofb_ct);
}
#endif

#if NOXTLS_FEATURE_AES_GCM
noxtls_return_t noxtls_st_aes_gcm(void)
{
    uint8_t out[ST_PT_LEN];
    uint8_t tag[16];
    noxtls_return_t rc;

    rc = noxtls_aes_gcm_encrypt(st_aes128_key, NOXTLS_AES_128_BIT, st_aes_iv, st_aead_aad,
                                (uint32_t)sizeof(st_aead_aad), st_aes_pt, ST_PT_LEN, out, tag);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(out, st_aes128_gcm_ct_tag, ST_PT_LEN);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(tag, &st_aes128_gcm_ct_tag[ST_PT_LEN], sizeof(tag));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_aes_gcm_decrypt(st_aes128_key, NOXTLS_AES_128_BIT, st_aes_iv, st_aead_aad,
                                    (uint32_t)sizeof(st_aead_aad), st_aes128_gcm_ct_tag, ST_PT_LEN,
                                    &st_aes128_gcm_ct_tag[ST_PT_LEN], out);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(out, st_aes_pt, ST_PT_LEN);
    }
    noxtls_secure_zero(out, sizeof(out));
    return rc;
}
#endif

#if NOXTLS_FEATURE_AES_CCM
noxtls_return_t noxtls_st_aes_ccm(void)
{
    uint8_t out[ST_PT_LEN];
    uint8_t tag[16];
    noxtls_return_t rc;

    rc = noxtls_aes_ccm_encrypt(st_aes128_key, NOXTLS_AES_128_BIT, st_aes_iv, 12U, st_aead_aad,
                                (uint32_t)sizeof(st_aead_aad), st_aes_pt, ST_PT_LEN, out, tag, 16U);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(out, st_aes128_ccm_ct_tag, ST_PT_LEN);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(tag, &st_aes128_ccm_ct_tag[ST_PT_LEN], sizeof(tag));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_aes_ccm_decrypt(st_aes128_key, NOXTLS_AES_128_BIT, st_aes_iv, 12U, st_aead_aad,
                                    (uint32_t)sizeof(st_aead_aad), st_aes128_ccm_ct_tag, ST_PT_LEN,
                                    &st_aes128_ccm_ct_tag[ST_PT_LEN], 16U, out);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(out, st_aes_pt, ST_PT_LEN);
    }
    noxtls_secure_zero(out, sizeof(out));
    return rc;
}
#endif

#if NOXTLS_FEATURE_AES_XTS
noxtls_return_t noxtls_st_aes_xts(void)
{
    uint8_t out[ST_PT_LEN];
    noxtls_return_t rc;

    rc = noxtls_aes_xts_encrypt(st_aes_xts_key, &st_aes_xts_key[16], st_aes_pt, ST_PT_LEN,
                                st_aes_iv, out, NOXTLS_AES_128_BIT);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(out, st_aes128_xts_ct, ST_PT_LEN);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_aes_xts_decrypt(st_aes_xts_key, &st_aes_xts_key[16], st_aes128_xts_ct, ST_PT_LEN,
                                    st_aes_iv, out, NOXTLS_AES_128_BIT);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(out, st_aes_pt, ST_PT_LEN);
    }
    noxtls_secure_zero(out, sizeof(out));
    return rc;
}
#endif

#if NOXTLS_FEATURE_AES_CMAC
noxtls_return_t noxtls_st_aes_cmac(void)
{
    uint8_t mac[16];
    noxtls_return_t rc;

    rc = noxtls_aes_cmac(st_aes128_key, st_aes_pt, 27U, mac, NOXTLS_AES_128_BIT);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(mac, st_aes128_cmac, sizeof(mac));
    }
    return rc;
}
#endif

#if NOXTLS_FEATURE_AEAD_STREAMING && NOXTLS_FEATURE_AES_GCM
/* The AES-GCM vector above, fed to the incremental API in uneven pieces. */
noxtls_return_t noxtls_st_aead_streaming(void)
{
    noxtls_gcm_context_t ctx;
    uint8_t out[ST_PT_LEN];
    uint8_t tag[16];
    uint32_t pass = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    for(pass = 0U; (pass < 2U) && (rc == NOXTLS_RETURN_SUCCESS); pass += 1U) {
        const uint8_t *in = (pass == 0U) ? st_aes_pt : st_aes128_gcm_ct_tag;

        rc = noxtls_gcm_init(&ctx, NOXTLS_CIPHER_AES, st_aes128_key, (uint32_t)sizeof(st_aes128_key),
                             (pass == 0U) ? NOXTLS_AEAD_ENCRYPT : NOXTLS_AEAD_DECRYPT, st_aes_iv, 12U);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_gcm_update_aad(&ctx, st_aead_aad, 7U);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_gcm_update_aad(&ctx, &st_aead_aad[7], (uint32_t)sizeof(st_aead_aad) - 7U);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_gcm_update(&ctx, in, 5U, out);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_gcm_update(&ctx, &in[5], ST_PT_LEN - 5U, &out[5]);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = (pass == 0U)
                 ? noxtls_gcm_finish(&ctx, tag, (uint32_t)sizeof(tag))
                 : noxtls_gcm_verify_finish(&ctx, &st_aes128_gcm_ct_tag[ST_PT_LEN], (uint32_t)sizeof(tag));
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_st_equal(out, (pass == 0U) ? st_aes128_gcm_ct_tag : st_aes_pt, ST_PT_LEN);
        }
        if((rc == NOXTLS_RETURN_SUCCESS) && (pass == 0U)) {
            rc = noxtls_st_equal(tag, &st_aes128_gcm_ct_tag[ST_PT_LEN], sizeof(tag));
        }
        noxtls_gcm_abort(&ctx);
    }
    noxtls_secure_zero(out, sizeof(out));
    return rc;
}
#endif

#if NOXTLS_FEATURE_AES_SIV
/* RFC 5297 appendix A.1. */
static const uint8_t st_siv_key[32U] = {
    0xFFU, 0xFEU, 0xFDU, 0xFCU, 0xFBU, 0xFAU, 0xF9U, 0xF8U, 0xF7U, 0xF6U, 0xF5U, 0xF4U,
    0xF3U, 0xF2U, 0xF1U, 0xF0U, 0xF0U, 0xF1U, 0xF2U, 0xF3U, 0xF4U, 0xF5U, 0xF6U, 0xF7U,
    0xF8U, 0xF9U, 0xFAU, 0xFBU, 0xFCU, 0xFDU, 0xFEU, 0xFFU,
};
static const uint8_t st_siv_aad[24U] = {
    0x10U, 0x11U, 0x12U, 0x13U, 0x14U, 0x15U, 0x16U, 0x17U, 0x18U, 0x19U, 0x1AU, 0x1BU,
    0x1CU, 0x1DU, 0x1EU, 0x1FU, 0x20U, 0x21U, 0x22U, 0x23U, 0x24U, 0x25U, 0x26U, 0x27U,
};
static const uint8_t st_siv_pt[14U] = {
    0x11U, 0x22U, 0x33U, 0x44U, 0x55U, 0x66U, 0x77U, 0x88U, 0x99U, 0xAAU, 0xBBU, 0xCCU,
    0xDDU, 0xEEU,
};
static const uint8_t st_siv_ct[14U] = {
    0x40U, 0xC0U, 0x2BU, 0x96U, 0x90U, 0xC4U, 0xDCU, 0x04U, 0xDAU, 0xEFU, 0x7FU, 0x6AU,
    0xFEU, 0x5CU,
};
static const uint8_t st_siv_tag[16U] = {
    0x85U, 0x63U, 0x2DU, 0x07U, 0xC6U, 0xE8U, 0xF3U, 0x7FU, 0x95U, 0x0AU, 0xCDU, 0x32U,
    0x0AU, 0x2EU, 0xCCU, 0x93U,
};

noxtls_return_t noxtls_st_aes_siv(void)
{
    const noxtls_aes_siv_ad_t ad = { st_siv_aad, (uint32_t)sizeof(st_siv_aad) };
    uint8_t out[sizeof(st_siv_pt)];
    uint8_t siv[sizeof(st_siv_tag)];
    noxtls_return_t rc;

    rc = noxtls_aes_siv_encrypt(st_siv_key, (uint32_t)sizeof(st_siv_key), &ad, 1U, st_siv_pt,
                                (uint32_t)sizeof(st_siv_pt), siv, out);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(out, st_siv_ct, sizeof(st_siv_ct));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(siv, st_siv_tag, sizeof(st_siv_tag));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_aes_siv_decrypt(st_siv_key, (uint32_t)sizeof(st_siv_key), &ad, 1U, st_siv_tag,
                                    st_siv_ct, (uint32_t)sizeof(st_siv_ct), out);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(out, st_siv_pt, sizeof(st_siv_pt));
    }
    noxtls_secure_zero(out, sizeof(out));
    return rc;
}
#endif

#if NOXTLS_FEATURE_AES_OCB
/* RFC 7253 appendix A, second sample. */
static const uint8_t st_ocb_key[16U] = {
    0x00U, 0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0x06U, 0x07U, 0x08U, 0x09U, 0x0AU, 0x0BU,
    0x0CU, 0x0DU, 0x0EU, 0x0FU,
};
static const uint8_t st_ocb_nonce[12U] = {
    0xBBU, 0xAAU, 0x99U, 0x88U, 0x77U, 0x66U, 0x55U, 0x44U, 0x33U, 0x22U, 0x11U, 0x01U,
};
static const uint8_t st_ocb_aad[8U] = {
    0x00U, 0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0x06U, 0x07U,
};
static const uint8_t st_ocb_pt[8U] = {
    0x00U, 0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0x06U, 0x07U,
};
static const uint8_t st_ocb_ct[8U] = {
    0x68U, 0x20U, 0xB3U, 0x65U, 0x7BU, 0x6FU, 0x61U, 0x5AU,
};
static const uint8_t st_ocb_tag[16U] = {
    0x57U, 0x25U, 0xBDU, 0xA0U, 0xD3U, 0xB4U, 0xEBU, 0x3AU, 0x25U, 0x7CU, 0x9AU, 0xF1U,
    0xF8U, 0xF0U, 0x30U, 0x09U,
};

noxtls_return_t noxtls_st_aes_ocb(void)
{
    uint8_t out[sizeof(st_ocb_pt)];
    uint8_t tag[sizeof(st_ocb_tag)];
    noxtls_return_t rc;

    rc = noxtls_aes_ocb_encrypt(st_ocb_key, (uint32_t)sizeof(st_ocb_key), st_ocb_nonce,
                                (uint32_t)sizeof(st_ocb_nonce), st_ocb_aad, (uint32_t)sizeof(st_ocb_aad),
                                st_ocb_pt, (uint32_t)sizeof(st_ocb_pt), out, tag, (uint32_t)sizeof(tag));
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(out, st_ocb_ct, sizeof(st_ocb_ct));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(tag, st_ocb_tag, sizeof(st_ocb_tag));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_aes_ocb_decrypt(st_ocb_key, (uint32_t)sizeof(st_ocb_key), st_ocb_nonce,
                                    (uint32_t)sizeof(st_ocb_nonce), st_ocb_aad,
                                    (uint32_t)sizeof(st_ocb_aad), st_ocb_ct,
                                    (uint32_t)sizeof(st_ocb_ct), st_ocb_tag,
                                    (uint32_t)sizeof(st_ocb_tag), out);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(out, st_ocb_pt, sizeof(st_ocb_pt));
    }
    noxtls_secure_zero(out, sizeof(out));
    return rc;
}
#endif

#endif /* NOXTLS_FEATURE_AES */

#if NOXTLS_FEATURE_CHACHA20_POLY1305 && NOXTLS_FEATURE_XCHACHA20_POLY1305
/* draft-irtf-cfrg-xchacha appendix A.3.1. */
static const uint8_t st_xc_key[32U] = {
    0x80U, 0x81U, 0x82U, 0x83U, 0x84U, 0x85U, 0x86U, 0x87U, 0x88U, 0x89U, 0x8AU, 0x8BU,
    0x8CU, 0x8DU, 0x8EU, 0x8FU, 0x90U, 0x91U, 0x92U, 0x93U, 0x94U, 0x95U, 0x96U, 0x97U,
    0x98U, 0x99U, 0x9AU, 0x9BU, 0x9CU, 0x9DU, 0x9EU, 0x9FU,
};
static const uint8_t st_xc_nonce[24U] = {
    0x40U, 0x41U, 0x42U, 0x43U, 0x44U, 0x45U, 0x46U, 0x47U, 0x48U, 0x49U, 0x4AU, 0x4BU,
    0x4CU, 0x4DU, 0x4EU, 0x4FU, 0x50U, 0x51U, 0x52U, 0x53U, 0x54U, 0x55U, 0x56U, 0x57U,
};
static const uint8_t st_xc_aad[12U] = {
    0x50U, 0x51U, 0x52U, 0x53U, 0xC0U, 0xC1U, 0xC2U, 0xC3U, 0xC4U, 0xC5U, 0xC6U, 0xC7U,
};
static const uint8_t st_xc_pt[114U] = {
    0x4CU, 0x61U, 0x64U, 0x69U, 0x65U, 0x73U, 0x20U, 0x61U, 0x6EU, 0x64U, 0x20U, 0x47U,
    0x65U, 0x6EU, 0x74U, 0x6CU, 0x65U, 0x6DU, 0x65U, 0x6EU, 0x20U, 0x6FU, 0x66U, 0x20U,
    0x74U, 0x68U, 0x65U, 0x20U, 0x63U, 0x6CU, 0x61U, 0x73U, 0x73U, 0x20U, 0x6FU, 0x66U,
    0x20U, 0x27U, 0x39U, 0x39U, 0x3AU, 0x20U, 0x49U, 0x66U, 0x20U, 0x49U, 0x20U, 0x63U,
    0x6FU, 0x75U, 0x6CU, 0x64U, 0x20U, 0x6FU, 0x66U, 0x66U, 0x65U, 0x72U, 0x20U, 0x79U,
    0x6FU, 0x75U, 0x20U, 0x6FU, 0x6EU, 0x6CU, 0x79U, 0x20U, 0x6FU, 0x6EU, 0x65U, 0x20U,
    0x74U, 0x69U, 0x70U, 0x20U, 0x66U, 0x6FU, 0x72U, 0x20U, 0x74U, 0x68U, 0x65U, 0x20U,
    0x66U, 0x75U, 0x74U, 0x75U, 0x72U, 0x65U, 0x2CU, 0x20U, 0x73U, 0x75U, 0x6EU, 0x73U,
    0x63U, 0x72U, 0x65U, 0x65U, 0x6EU, 0x20U, 0x77U, 0x6FU, 0x75U, 0x6CU, 0x64U, 0x20U,
    0x62U, 0x65U, 0x20U, 0x69U, 0x74U, 0x2EU,
};
static const uint8_t st_xc_ct[114U] = {
    0xBDU, 0x6DU, 0x17U, 0x9DU, 0x3EU, 0x83U, 0xD4U, 0x3BU, 0x95U, 0x76U, 0x57U, 0x94U,
    0x93U, 0xC0U, 0xE9U, 0x39U, 0x57U, 0x2AU, 0x17U, 0x00U, 0x25U, 0x2BU, 0xFAU, 0xCCU,
    0xBEU, 0xD2U, 0x90U, 0x2CU, 0x21U, 0x39U, 0x6CU, 0xBBU, 0x73U, 0x1CU, 0x7FU, 0x1BU,
    0x0BU, 0x4AU, 0xA6U, 0x44U, 0x0BU, 0xF3U, 0xA8U, 0x2FU, 0x4EU, 0xDAU, 0x7EU, 0x39U,
    0xAEU, 0x64U, 0xC6U, 0x70U, 0x8CU, 0x54U, 0xC2U, 0x16U, 0xCBU, 0x96U, 0xB7U, 0x2EU,
    0x12U, 0x13U, 0xB4U, 0x52U, 0x2FU, 0x8CU, 0x9BU, 0xA4U, 0x0DU, 0xB5U, 0xD9U, 0x45U,
    0xB1U, 0x1BU, 0x69U, 0xB9U, 0x82U, 0xC1U, 0xBBU, 0x9EU, 0x3FU, 0x3FU, 0xACU, 0x2BU,
    0xC3U, 0x69U, 0x48U, 0x8FU, 0x76U, 0xB2U, 0x38U, 0x35U, 0x65U, 0xD3U, 0xFFU, 0xF9U,
    0x21U, 0xF9U, 0x66U, 0x4CU, 0x97U, 0x63U, 0x7DU, 0xA9U, 0x76U, 0x88U, 0x12U, 0xF6U,
    0x15U, 0xC6U, 0x8BU, 0x13U, 0xB5U, 0x2EU,
};
static const uint8_t st_xc_tag[16U] = {
    0xC0U, 0x87U, 0x59U, 0x24U, 0xC1U, 0xC7U, 0x98U, 0x79U, 0x47U, 0xDEU, 0xAFU, 0xD8U,
    0x78U, 0x0AU, 0xCFU, 0x49U,
};

noxtls_return_t noxtls_st_xchacha20_poly1305(void)
{
    uint8_t out[sizeof(st_xc_pt)];
    uint8_t tag[sizeof(st_xc_tag)];
    noxtls_return_t rc;

    rc = noxtls_xchacha20_poly1305_encrypt(st_xc_key, st_xc_nonce, st_xc_aad, (uint32_t)sizeof(st_xc_aad),
                                           st_xc_pt, (uint32_t)sizeof(st_xc_pt), out, tag);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(out, st_xc_ct, sizeof(st_xc_ct));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(tag, st_xc_tag, sizeof(st_xc_tag));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_xchacha20_poly1305_decrypt(st_xc_key, st_xc_nonce, st_xc_aad,
                                               (uint32_t)sizeof(st_xc_aad), st_xc_ct,
                                               (uint32_t)sizeof(st_xc_ct), st_xc_tag, out);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(out, st_xc_pt, sizeof(st_xc_pt));
    }
    noxtls_secure_zero(out, sizeof(out));
    return rc;
}
#endif

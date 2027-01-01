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
* File:    noxtls_selftest_hash.c
* Summary: Hash, MAC, KDF and DRBG known-answer tests
*
*****************************************************************************/

#include <stddef.h>
#include <stdint.h>

#include "noxtls_selftest_internal.h"
#include "common/noxtls_ct.h"
#include "mdigest/noxtls_hash.h"
#include "mdigest/noxtls_sha.h"
#if NOXTLS_FEATURE_HMAC
#include "mac/noxtls_hmac.h"
#endif
#if NOXTLS_FEATURE_HKDF && NOXTLS_FEATURE_SHA256
#include "kdf/noxtls_hkdf.h"
#endif
#if NOXTLS_FEATURE_DRBG
#include "drbg/noxtls_drbg.h"
#endif
#include "noxtls_selftest_vectors_sym_hash.h"

#define ST_MAX_DIGEST 64U

/* "abc" through the generic hash API, fed in two pieces. */
static NOXTLS_UNUSED_ATTR noxtls_return_t st_hash(noxtls_hash_algos_t algo, const uint8_t *md, size_t md_len)
{
    noxtls_sha_ctx_t ctx;
    uint8_t out[ST_MAX_DIGEST];
    noxtls_return_t rc;

    rc = noxtls_sha_init(&ctx, algo);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sha_update(&ctx, st_hash_msg, 1U);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sha_update(&ctx, &st_hash_msg[1], (uint32_t)sizeof(st_hash_msg) - 1U);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sha_finish(&ctx, out);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(out, md, md_len);
    }
    return rc;
}

#define ST_HASH_STEP(rc, algo, vec) \
    do { \
        if((rc) == NOXTLS_RETURN_SUCCESS) { \
            (rc) = st_hash((algo), (vec), sizeof(vec)); \
        } \
    } while(0 == 1)

#if NOXTLS_FEATURE_SHA1
noxtls_return_t noxtls_st_sha1(void)
{
    return st_hash(NOXTLS_HASH_SHA1, st_sha1_md, sizeof(st_sha1_md));
}
#endif

#if NOXTLS_FEATURE_SHA224 || NOXTLS_FEATURE_SHA256
noxtls_return_t noxtls_st_sha2_256(void)
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;
#if NOXTLS_FEATURE_SHA224
    ST_HASH_STEP(rc, NOXTLS_HASH_SHA_224, st_sha224_md);
#endif
#if NOXTLS_FEATURE_SHA256
    ST_HASH_STEP(rc, NOXTLS_HASH_SHA_256, st_sha256_md);
#endif
    return rc;
}
#endif

#if NOXTLS_FEATURE_SHA384 || NOXTLS_FEATURE_SHA512
noxtls_return_t noxtls_st_sha2_512(void)
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;
#if NOXTLS_FEATURE_SHA384
    ST_HASH_STEP(rc, NOXTLS_HASH_SHA_384, st_sha384_md);
#endif
#if NOXTLS_FEATURE_SHA512
    ST_HASH_STEP(rc, NOXTLS_HASH_SHA_512, st_sha512_md);
#endif
    return rc;
}
#endif

#if NOXTLS_FEATURE_SHA3
noxtls_return_t noxtls_st_sha3(void)
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;
    ST_HASH_STEP(rc, NOXTLS_HASH_SHA3_256, st_sha3_256_md);
    ST_HASH_STEP(rc, NOXTLS_HASH_SHA3_512, st_sha3_512_md);
    return rc;
}

noxtls_return_t noxtls_st_shake(void)
{
    noxtls_sha3_ctx_t ctx;
    uint8_t out[ST_MAX_DIGEST];
    noxtls_return_t rc;

    rc = noxtls_shake128_init(&ctx);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_shake128_update(&ctx, st_hash_msg, (uint32_t)sizeof(st_hash_msg));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_shake128_final(&ctx);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_shake128_squeeze(&ctx, out, (uint32_t)sizeof(st_shake128_out));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(out, st_shake128_out, sizeof(st_shake128_out));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_shake256_init(&ctx);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_shake256_update(&ctx, st_hash_msg, (uint32_t)sizeof(st_hash_msg));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_shake256_final(&ctx);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_shake256_squeeze(&ctx, out, (uint32_t)sizeof(st_shake256_out));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(out, st_shake256_out, sizeof(st_shake256_out));
    }
    return rc;
}
#endif

#if NOXTLS_FEATURE_MD4 || NOXTLS_FEATURE_MD5 || NOXTLS_FEATURE_RIPEMD160 || NOXTLS_FEATURE_BLAKE2
noxtls_return_t noxtls_st_other_hash(void)
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;
#if NOXTLS_FEATURE_MD4
    ST_HASH_STEP(rc, NOXTLS_HASH_MD4, st_md4_md);
#endif
#if NOXTLS_FEATURE_MD5
    ST_HASH_STEP(rc, NOXTLS_HASH_MD5, st_md5_md);
#endif
#if NOXTLS_FEATURE_RIPEMD160
    ST_HASH_STEP(rc, NOXTLS_HASH_RIPEMD160, st_ripemd160_md);
#endif
#if NOXTLS_FEATURE_BLAKE2
    ST_HASH_STEP(rc, NOXTLS_HASH_BLAKE2S_256, st_blake2s_md);
    ST_HASH_STEP(rc, NOXTLS_HASH_BLAKE2B_512, st_blake2b_md);
#endif
    return rc;
}
#endif

#if NOXTLS_FEATURE_HMAC
static NOXTLS_UNUSED_ATTR noxtls_return_t st_hmac_one(noxtls_hash_algos_t algo, const uint8_t *want, size_t want_len)
{
    uint8_t mac[ST_MAX_DIGEST];
    uint32_t mac_len = (uint32_t)sizeof(mac);
    noxtls_return_t rc;

    rc = noxtls_hmac_compute(algo, st_hmac_key, (uint32_t)sizeof(st_hmac_key),
                             st_hmac_data, (uint32_t)sizeof(st_hmac_data), mac, &mac_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = ((size_t)mac_len == want_len) ? noxtls_st_equal(mac, want, want_len) : NOXTLS_RETURN_FAILED;
    }
    return rc;
}

noxtls_return_t noxtls_st_hmac(void)
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;
#if NOXTLS_FEATURE_SHA1
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = st_hmac_one(NOXTLS_HASH_SHA1, st_hmac_sha1, sizeof(st_hmac_sha1));
    }
#endif
#if NOXTLS_FEATURE_SHA256
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = st_hmac_one(NOXTLS_HASH_SHA_256, st_hmac_sha256, sizeof(st_hmac_sha256));
    }
#endif
#if NOXTLS_FEATURE_SHA384
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = st_hmac_one(NOXTLS_HASH_SHA_384, st_hmac_sha384, sizeof(st_hmac_sha384));
    }
#endif
#if NOXTLS_FEATURE_SHA512
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = st_hmac_one(NOXTLS_HASH_SHA_512, st_hmac_sha512, sizeof(st_hmac_sha512));
    }
#endif
    return rc;
}
#endif

#if NOXTLS_FEATURE_HKDF && NOXTLS_FEATURE_SHA256
noxtls_return_t noxtls_st_hkdf(void)
{
    uint8_t prk[ST_MAX_DIGEST];
    uint8_t okm[sizeof(st_hkdf_okm)];
    uint32_t prk_len = (uint32_t)sizeof(prk);
    noxtls_return_t rc;

    rc = noxtls_hkdf_extract(NOXTLS_HASH_SHA_256, st_hkdf_salt, (uint32_t)sizeof(st_hkdf_salt),
                             st_hkdf_ikm, (uint32_t)sizeof(st_hkdf_ikm), prk, &prk_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hkdf_expand(NOXTLS_HASH_SHA_256, prk, prk_len, st_hkdf_info,
                                (uint32_t)sizeof(st_hkdf_info), okm, (uint32_t)sizeof(okm));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(okm, st_hkdf_okm, sizeof(okm));
    }
    noxtls_secure_zero(prk, sizeof(prk));
    noxtls_secure_zero(okm, sizeof(okm));
    return rc;
}
#endif

#if NOXTLS_FEATURE_DRBG && NOXTLS_FEATURE_CTR_DRBG
noxtls_return_t noxtls_st_ctr_drbg(void)
{
    drbg_state_t state;
    uint8_t out[sizeof(st_drbg_out)];
    noxtls_return_t rc;
    uint32_t i = 0U;
#if NOXTLS_FEATURE_AES_256
    const drbg_aes_type_t type = DRBG_AES256;
#else
    const drbg_aes_type_t type = DRBG_AES128;
#endif

    noxtls_secure_zero(&state, sizeof(state));
    rc = drbg_instantiate(&state, type, st_drbg_entropy, (uint32_t)sizeof(st_drbg_entropy),
                          st_drbg_nonce, (uint32_t)sizeof(st_drbg_nonce), NULL, 0U);
    /* SP 800-90A 11.3: compare the output of the second generate request. */
    for(i = 0U; (i < 2U) && (rc == NOXTLS_RETURN_SUCCESS); i += 1U) {
        rc = drbg_generate(&state, out, (uint32_t)sizeof(out) * 8U, NULL, 0U);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(out, st_drbg_out, sizeof(out));
    }
    (void)noxtls_drbg_uninstantiate(&state);
    noxtls_secure_zero(out, sizeof(out));
    return rc;
}
#endif

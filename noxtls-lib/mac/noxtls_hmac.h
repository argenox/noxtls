/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*****************************************************************************/

#ifndef NOXTLS_HMAC_H_
#define NOXTLS_HMAC_H_

#include <stdint.h>

#include "noxtls_common.h"
#include "mdigest/noxtls_hash.h"
#include "mdigest/noxtls_sha.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Largest HMAC chaining value kept in the context (32-bit words / 64-bit words). */
#define NOXTLS_HMAC_MIDSTATE_WORDS (8U)

/**
 * @brief Chaining value of the underlying hash after one key-pad block.
 */
typedef union
{
    uint32_t w32[NOXTLS_HMAC_MIDSTATE_WORDS];  /* MD5 / SHA-1 / SHA-256 */
#if (NOXTLS_FEATURE_SHA384 || NOXTLS_FEATURE_SHA512)
    uint64_t w64[NOXTLS_HMAC_MIDSTATE_WORDS];  /* SHA-384 / SHA-512 */
#endif
} noxtls_hmac_midstate_t;

/**
 * @brief HMAC context (RFC 2104), self-contained: no heap or shared state.
 *
 * noxtls_hmac_init() hashes the K^ipad and K^opad blocks once and keeps only
 * the two resulting chaining values; the key and the pads themselves are not
 * stored. Each MAC then costs no key-pad compressions, and
 * noxtls_hmac_reset() starts a new MAC under the same key without re-keying
 * (HKDF, PBKDF2, TLS PRF and DRBG loops).
 *
 * Fields are private to the implementation. The context holds key-derived
 * secrets until noxtls_hmac_free() wipes it.
 */
typedef struct
{
    noxtls_sha_ctx_t hash;            /* running inner hash (outer hash during final) */
    noxtls_hmac_midstate_t inner_mid; /* H state after K ^ ipad */
    noxtls_hmac_midstate_t outer_mid; /* H state after K ^ opad */
    noxtls_hash_algos_t hash_algo;
    uint8_t state;                    /* 0 unkeyed, 1 accepting data, 2 MAC produced */
} noxtls_hmac_context_t;

/* Backward-compatible type alias. */
typedef noxtls_hmac_context_t hmac_context_t;

/**
 * @brief Key an HMAC context (RFC 2104) and start the first MAC.
 *
 * @details Supported digests: MD5 (legacy, for the TLS 1.0/1.1 PRF), SHA-1, SHA-256,
 * SHA-384, SHA-512 (each when enabled in the build). The context is cleared first, so a
 * failed init is still safe to pass to noxtls_hmac_free(). The key is hashed into two
 * chaining values and is not stored. A key longer than the hash block size (64 bytes, or 128
 * bytes for SHA-384 and SHA-512) is hashed first, as RFC 2104 specifies.
 * @param[out] ctx Caller-allocated context. Previous contents are overwritten. Must not be NULL.
 * @param[in] hash_algo NOXTLS_HASH_MD5, NOXTLS_HASH_SHA1, NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_384 or NOXTLS_HASH_SHA_512.
 * @param[in] key Key bytes, key_len readable bytes. Not retained. Must not be NULL, even when key_len is 0.
 * @param[in] key_len Key length in bytes. Any length.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or key is NULL.
 * NOXTLS_RETURN_NOT_SUPPORTED if hash_algo is an HMAC digest that is disabled in this build.
 * NOXTLS_RETURN_INVALID_ALGORITHM for any other hash_algo. Otherwise the error of the underlying hash.
 */
noxtls_return_t noxtls_hmac_init(noxtls_hmac_context_t *ctx, noxtls_hash_algos_t hash_algo, const uint8_t *key, uint32_t key_len);
/**
 * @brief Absorb message bytes into the MAC in progress.
 *
 * @details May be called any number of times between noxtls_hmac_init or noxtls_hmac_reset and
 * noxtls_hmac_final.
 * @param[in,out] ctx Keyed context that is accepting data. Must not be NULL.
 * @param[in] data Message bytes, data_len readable bytes. Not retained. Must not be NULL, even when data_len is 0.
 * @param[in] data_len Number of bytes in data.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or data is NULL.
 * NOXTLS_RETURN_FAILED if the context is not keyed or the MAC was already produced. Otherwise the error of the underlying hash.
 */
noxtls_return_t noxtls_hmac_update(noxtls_hmac_context_t *ctx, const uint8_t *data, uint32_t data_len);
/**
 * @brief Produce the MAC. Afterwards update and final fail until noxtls_hmac_reset().
 *
 * @details If the value pointed to by mac_len is smaller than the digest size, it is set to the
 * digest size and NOXTLS_RETURN_FAILED is returned with the context unchanged, so the call
 * can be repeated with a larger buffer. If the underlying hash fails, the output and the whole
 * context are zeroed.
 * @param[in,out] ctx Keyed context that is accepting data. Must not be NULL.
 * @param[out] mac Receives the MAC: 16 bytes for MD5, 20 for SHA-1, 32 for SHA-256, 48 for SHA-384, 64 for SHA-512. Caller-allocated. Must not be NULL.
 * @param[in,out] mac_len On entry, the size of mac in bytes. On success, the number of bytes written. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a pointer is NULL.
 * NOXTLS_RETURN_FAILED if the buffer is too small, the context is not keyed or the MAC was already produced.
 * Otherwise the error of the underlying hash.
 */
noxtls_return_t noxtls_hmac_final(noxtls_hmac_context_t *ctx, uint8_t *mac, uint32_t *mac_len);
/**
 * @brief Discard any MAC in progress and start a new one under the same key.
 *
 * @details Valid after a successful noxtls_hmac_init(), in any later state (also after
 * noxtls_hmac_final()), until noxtls_hmac_free(). No key material is needed again: the
 * context restarts from the stored key-derived chaining value.
 * @param[in,out] ctx Keyed context. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.
 * NOXTLS_RETURN_FAILED if the context was never keyed or was freed. On an internal error the context is zeroed and that error is returned.
 */
noxtls_return_t noxtls_hmac_reset(noxtls_hmac_context_t *ctx);
/**
 * @brief Wipe the whole context (key-derived state included).
 *
 * @details The context holds no heap memory, so this call only zeroes it. Call it on every
 * context when the key is no longer needed.
 * @param[in,out] ctx Context to wipe. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.
 */
noxtls_return_t noxtls_hmac_free(noxtls_hmac_context_t *ctx);
/**
 * @brief Compute an HMAC over one buffer in a single call.
 *
 * @details Equivalent to noxtls_hmac_init, noxtls_hmac_update, noxtls_hmac_final and
 * noxtls_hmac_free on a context on the stack.
 * @param[in] hash_algo NOXTLS_HASH_MD5, NOXTLS_HASH_SHA1, NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_384 or NOXTLS_HASH_SHA_512.
 * @param[in] key Key bytes, key_len readable bytes. Must not be NULL.
 * @param[in] key_len Key length in bytes.
 * @param[in] data Message bytes, data_len readable bytes. May be NULL when data_len is 0 (empty message).
 * @param[in] data_len Number of bytes in data.
 * @param[out] mac Receives the MAC (digest size of hash_algo). Caller-allocated. Must not be NULL.
 * @param[in,out] mac_len On entry, the size of mac in bytes. On success, the number of bytes written. If too small, set to the required size. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, mac or mac_len is NULL.
 * NOXTLS_RETURN_FAILED if mac is too small. NOXTLS_RETURN_NOT_SUPPORTED or NOXTLS_RETURN_INVALID_ALGORITHM for an unusable hash_algo.
 */
noxtls_return_t noxtls_hmac_compute(noxtls_hash_algos_t hash_algo, const uint8_t *key, uint32_t key_len,
                                    const uint8_t *data, uint32_t data_len, uint8_t *mac, uint32_t *mac_len);

/* Backward-compatible function alias. */
/**
 * @brief Backward-compatible alias of noxtls_hmac_compute(). Use noxtls_hmac_compute() in new code.
 *
 * @details Equivalent to noxtls_hmac_init, noxtls_hmac_update, noxtls_hmac_final and
 * noxtls_hmac_free on a context on the stack.
 * @param[in] hash_algo NOXTLS_HASH_MD5, NOXTLS_HASH_SHA1, NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_384 or NOXTLS_HASH_SHA_512.
 * @param[in] key Key bytes, key_len readable bytes. Must not be NULL.
 * @param[in] key_len Key length in bytes.
 * @param[in] data Message bytes, data_len readable bytes. May be NULL when data_len is 0 (empty message).
 * @param[in] data_len Number of bytes in data.
 * @param[out] mac Receives the MAC (digest size of hash_algo). Caller-allocated. Must not be NULL.
 * @param[in,out] mac_len On entry, the size of mac in bytes. On success, the number of bytes written. If too small, set to the required size. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, mac or mac_len is NULL.
 * NOXTLS_RETURN_FAILED if mac is too small. NOXTLS_RETURN_NOT_SUPPORTED or NOXTLS_RETURN_INVALID_ALGORITHM for an unusable hash_algo.
 */
noxtls_return_t hmac_compute(noxtls_hash_algos_t hash_algo, const uint8_t *key, uint32_t key_len,
                             const uint8_t *data, uint32_t data_len, uint8_t *mac, uint32_t *mac_len);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_HMAC_H_ */

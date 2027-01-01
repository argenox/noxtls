/**
 * @file hqc.c
 * @brief High-level HQC-PKE API implementation
 */

#include "hqc.h"
#include <stdint.h>
#include <string.h>
#include "code.h"
#include "crypto_memset.h"
#include "gf2x.h"
#include "parameters.h"
#include "symmetric.h"
#include "vector.h"

/**
 * @brief Generates a key pair for the HQC public-key encryption (PKE) scheme.
 *
 * This function creates a public encryption key (`ek_pke`) and a private decryption key (`dk_pke`)
 * for use in the HQC PKE scheme. The key generation process is seeded with the given `seed` input.
 *
 * @param[out] ek_pke  Pointer to the buffer that will receive the encryption key.
 * @param[out] dk_pke  Pointer to the buffer that will receive the decryption key.
 * @param[in]  seed    Pointer to the seed used to deterministically generate the key pair.
 *
 */
static uint8_t hqc_pke_keygen(uint8_t *ek_pke, uint8_t *dk_pke, const uint8_t *seed, uint64_t *mul_scratch) {
    uint8_t keypair_seed[2 * SEED_BYTES] = {0};
    uint8_t *seed_dk = keypair_seed;
    uint8_t *seed_ek = keypair_seed + SEED_BYTES;
    shake256_xof_ctx dk_xof_ctx = {0};
    shake256_xof_ctx ek_xof_ctx = {0};

    uint64_t (*vectors)[VEC_N_SIZE_64] = (void *)&mul_scratch[HQC_MUL_WORDS];
    uint64_t *x = vectors[0];
    uint64_t *y = vectors[1];
    uint64_t *h = vectors[2];
    uint64_t *s = vectors[3];
    memset_zero(vectors, 4U * sizeof(*vectors));

    // Derive keypair seeds
    hash_i(keypair_seed, seed);

    // Compute decryption key
    xof_init(&dk_xof_ctx, seed_dk, SEED_BYTES);
    uint8_t failed = vect_sample_key_pair(&dk_xof_ctx, y, x);

    // Compute encryption key
    xof_init(&ek_xof_ctx, seed_ek, SEED_BYTES);
    vect_set_random(&ek_xof_ctx, h);
    vect_mul(s, y, h, mul_scratch);
    vect_add(s, x, s, VEC_N_SIZE_64);

    // Parse encryption key to string
    memcpy(ek_pke, seed_ek, SEED_BYTES);
    memcpy(ek_pke + SEED_BYTES, s, VEC_N_SIZE_BYTES);

    // Parse decryption key to string
    memcpy(dk_pke, seed_dk, SEED_BYTES);


    // Zeroize sensitive data
    memset_zero(keypair_seed, sizeof keypair_seed);
    memset_zero(vectors, 4U * sizeof(*vectors));
    memset_zero(&dk_xof_ctx, sizeof dk_xof_ctx);
    memset_zero(&ek_xof_ctx, sizeof ek_xof_ctx);
    return failed;
}

/**
 * @brief Encrypts a message using the HQC public-key encryption (PKE) scheme.
 *
 * This function performs encryption in the HQC PKE scheme. It uses the given encryption key (`ek_pke`)
 * and encryption randomness (`theta`) to encrypt the message `m`, producing ciphertext vectors `u` and `v`.
 *
 * @param[out] u         Pointer to the output ciphertext u vector.
 * @param[out] v         Pointer to the output ciphertext v vector.
 * @param[in]  ek_pke    Pointer to the encryption key.
 * @param[in]  m         Pointer to the message to be encrypted.
 * @param[in]  theta     Pointer to the encryption randomness used during encryption.
 *
 */
static void hqc_pke_encrypt(uint64_t *u, uint64_t *v, const uint8_t *ek_pke, const uint64_t *m, const uint8_t *theta, uint64_t *mul_scratch) {
    shake256_xof_ctx theta_xof_ctx = {0};
    uint64_t (*vectors)[VEC_N_SIZE_64] = (void *)&mul_scratch[HQC_MUL_WORDS];
    uint64_t *h = vectors[0];
    uint64_t *s = vectors[1];
    uint64_t *r1 = vectors[2];
    uint64_t *r2 = vectors[3];
    uint64_t *e = vectors[4];
    uint64_t *tmp = vectors[5];
    memset_zero(vectors, 6U * sizeof(*vectors));

    // Initialize Xof using theta
    xof_init(&theta_xof_ctx, theta, SEED_BYTES);

    // Retrieve h and s from public key
    hqc_ek_pke_from_string(h, s, ek_pke);

    // Generate re, e and r1
    vect_sample_fixed_weight2(&theta_xof_ctx, r2, PARAM_OMEGA_R);
    vect_sample_fixed_weight2(&theta_xof_ctx, e, PARAM_OMEGA_E);
    vect_sample_fixed_weight2(&theta_xof_ctx, r1, PARAM_OMEGA_R);

    // Compute u = r1 + r2.h
    vect_mul(u, r2, h, mul_scratch);
    vect_add(u, r1, u, VEC_N_SIZE_64);

    // Compute v = C.encode(m)
    code_encode(v, m);

    // Compute v = C.encode(m) + Truncate(s.r2 + e)
    vect_mul(tmp, r2, s, mul_scratch);
    vect_add(tmp, e, tmp, VEC_N_SIZE_64);
    vect_truncate(tmp);
    vect_add(v, v, tmp, VEC_N1N2_SIZE_64);


    // Zeroize sensitive data
    memset_zero(vectors, 6U * sizeof(*vectors));
    memset_zero(&theta_xof_ctx, sizeof theta_xof_ctx);
}

/**
 * @brief Decrypts a ciphertext using the HQC public-key encryption (PKE) scheme.
 *
 * This function performs decryption in the HQC PKE scheme. It uses the given decryption key (`dk_pke`)
 * to decrypt ciphertext vectors `u` and `v`, recovering the original message `m`.
 *
 * @param[out] m         Pointer to the output buffer where the decrypted message will be stored.
 * @param[in]  dk_pke    Pointer to the decryption key.
 * @param[in]  u         Pointer to the input ciphertext u vector.
 * @param[in]  v         Pointer to the input ciphertext v vector.
 *
 * @return Returns 0 on success.
 *
 */
static uint8_t hqc_pke_decrypt(uint64_t *m, const uint8_t *dk_pke, const uint64_t *u, const uint64_t *v, uint64_t *mul_scratch) {
    uint64_t (*vectors)[VEC_N_SIZE_64] = (void *)&mul_scratch[HQC_MUL_WORDS];
    uint64_t *y = vectors[0];
    uint64_t *tmp1 = vectors[1];
    uint64_t *tmp2 = vectors[2];
    memset_zero(vectors, 3U * sizeof(*vectors));

    // Parse decryption key dk_pke
    uint8_t failed = hqc_dk_pke_from_string(y, tmp1, dk_pke);

    // Compute u.y
    vect_mul(tmp1, y, u, mul_scratch);
    // Truncate(u.y)
    vect_truncate(tmp1);
    // Compute v - Truncate(u.y)
    vect_add(tmp2, v, tmp1, VEC_N1N2_SIZE_64);


    // Compute plaintext m
    code_decode(m, tmp2);

    // Zeroize sensitive data
    memset_zero(vectors, 3U * sizeof(*vectors));

    return failed;
}

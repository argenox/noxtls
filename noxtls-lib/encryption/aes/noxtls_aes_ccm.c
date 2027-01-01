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
* File:    noxtls_aes_ccm.c
* Summary: AES-CCM (Counter with CBC-MAC) - NIST SP 800-38C / RFC 3610
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */

#include <string.h>
#include "noxtls_aes_ccm.h"
#include "noxtls_aes_accel.h"
#include "noxtls_aes_internal.h"
#include "noxtls_common.h"
#include "common/noxtls_accel_port.h"
#include "common/noxtls_ct.h"
#include "noxtls_ct.h"

#if NOXTLS_FEATURE_AES_CCM

/**
 * @brief Compute the MAC
 *
 * @param actx is the prepared AES context
 * @param B0 is the B0 to use
 * @param aad is the AAD to use
 * @param aad_len is the length of the AAD
 * @param payload is the payload to use
 * @param payload_len is the length of the payload
 * @param mac_state is the MAC state to use
 *
 */
static noxtls_return_t ccm_compute_mac(const noxtls_aes_context_t *actx,
                            const uint8_t *B0,
                            const uint8_t *aad, uint32_t aad_len,
                            const uint8_t *payload, uint32_t payload_len,
                            uint8_t *mac_state);

/**
 * @brief Validate an AES-CCM authentication tag length.
 * @param tag_len Tag length in bytes.
 * @return 1 when tag_len is one of 4, 6, 8, 10, 12, 14, or 16; 0 otherwise.
 */
static uint8_t tag_len_valid(uint32_t tag_len) { return (uint8_t)(((tag_len >= 4U) && (tag_len <= 16U) && ((tag_len & 1U) == 0U)) ? 1U : 0U); }

/* Nonce length 7..13 -> L = 15 - nonce_len in 2..8 */
/**
 * @brief Validate the nonce length
 *
 * @param nonce_len is the length of the nonce
 *
 * @return 1 if the nonce length is valid, 0 otherwise
 */
static uint8_t nonce_len_valid(uint32_t nonce_len) { return (uint8_t)(((nonce_len >= 7U) && (nonce_len <= 13U)) ? 1U : 0U); }

/* Increment L-byte big-endian counter at the end of block (offset 16-L) */
/**
 * @brief Increment the counter
 *
 * @param block is the block to increment
 * @param L is the length of the block
 *
 * @return None.
 */
static void ccm_inc_counter(uint8_t *block, uint32_t L)
{
    uint32_t i = 15U;
    const uint32_t stop = 16U - L;
    uint32_t done = 0U;
    for (; (done == 0U) && (i >= stop) && (i <= 15U); i -= 1U) {
        block[i] = (uint8_t)(block[i] + 1U);
        if ((block[i] != 0U) || (i == 0U)) {
            done = 1U;
        }
    }
}

/* CBC-MAC one block: out = E(xor(block, state)); state updated in place */
/**
 * @brief CBC-MAC one block
 *
 * @param actx is the prepared AES context
 * @param block is the block to use
 * @param state is the state to use
 */
static noxtls_return_t ccm_cbc_mac_block(const noxtls_aes_context_t *actx,
                             const uint8_t *block, uint8_t *state)
{
    noxtls_aes_xor_block(state, state, block);
    NOXTLS_AES_CHECK(noxtls_aes_encrypt_block_ctx_nowipe_internal(actx, state, state),
        state, NOXTLS_AES_BLOCK, NULL, 0U);
    return NOXTLS_RETURN_SUCCESS;
}

#if (NOXTLS_FEATURE_AES_ACCEL_NI || NOXTLS_FEATURE_AES_ACCEL_APPLE)
#define CCM_CTR_BATCH_BLOCKS 8U
#else
#define CCM_CTR_BATCH_BLOCKS 4U
#endif

/**
 * @brief CTR-encrypt/decrypt @p len bytes in batches of up to CCM_CTR_BATCH_BLOCKS blocks.
 */
static noxtls_return_t ccm_ctr_crypt(const noxtls_aes_context_t *actx,
                                     uint8_t *ctr_block, uint32_t L,
                                     const uint8_t *in, uint8_t *out, uint32_t len)
{
    uint8_t stream[CCM_CTR_BATCH_BLOCKS * NOXTLS_AES_BLOCK];
    uint32_t offset = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    while ((rc == NOXTLS_RETURN_SUCCESS) && (offset < len)) {
        uint32_t remain = len - offset;
        uint32_t blocks = (remain + ((uint32_t)NOXTLS_AES_BLOCK - 1U)) / (uint32_t)NOXTLS_AES_BLOCK;
        uint32_t take = 0U;
        uint32_t b = 0U;
        uint32_t done = 0U;

        if (blocks > CCM_CTR_BATCH_BLOCKS) {
            blocks = CCM_CTR_BATCH_BLOCKS;
        }
        take = blocks * (uint32_t)NOXTLS_AES_BLOCK;
        if (take > remain) {
            take = remain;
        }
        for (b = 0U; b < blocks; b += 1U) {
            (void)memcpy(&stream[(size_t)b * NOXTLS_AES_BLOCK], ctr_block, (size_t)NOXTLS_AES_BLOCK);
            ccm_inc_counter(ctr_block, L);
        }
        rc = noxtls_aes_encrypt_blocks_ctx_nowipe_internal(actx, stream, stream, blocks);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            for (done = 0U; (done + (uint32_t)NOXTLS_AES_BLOCK) <= take; done += (uint32_t)NOXTLS_AES_BLOCK) {
                noxtls_aes_xor_block(&out[offset + done], &in[offset + done], &stream[done]);
            }
            for (; done < take; done += 1U) {
                out[offset + done] = (uint8_t)(in[offset + done] ^ stream[done]);
            }
            offset += take;
        }
    }

    noxtls_secure_zero(stream, sizeof(stream));
    return rc;
}

/** Largest AAD length whose CBC-MAC block count (6-byte length header plus
 *  rounding up to a block) fits in uint32_t. */
#define NOXTLS_CCM_MAX_AAD_LEN (UINT32_MAX - 6U - ((uint32_t)NOXTLS_AES_BLOCK - 1U))
/** Largest payload length whose block count and CTR byte cursor fit in uint32_t. */
#define NOXTLS_CCM_MAX_PAYLOAD_LEN (UINT32_MAX - ((uint32_t)NOXTLS_AES_BLOCK - 1U))

/**
 * @brief Check that AAD and payload lengths can be processed without wrap.
 *
 * Above these limits the CBC-MAC block counts wrap to 0 or 1 (so the AAD is
 * not authenticated) and the CTR loops never terminate.
 *
 * @param aad_len AAD length in bytes.
 * @param payload_len Plaintext or ciphertext length in bytes.
 * @return 1 when both lengths are supported, 0 otherwise.
 */
static uint32_t ccm_lengths_valid(uint32_t aad_len, uint32_t payload_len)
{
    return ((aad_len <= NOXTLS_CCM_MAX_AAD_LEN) && (payload_len <= NOXTLS_CCM_MAX_PAYLOAD_LEN)) ? 1U : 0U;
}

/**
 * @brief AES-CCM encrypt
 *
 * @param actx is the AES context prepared by the public wrapper
 * @param nonce is the nonce to use
 * @param nonce_len is the length of the nonce
 * @param aad is the AAD to use
 * @param aad_len is the length of the AAD
 * @param plaintext is the plaintext to use
 * @param plaintext_len is the length of the plaintext
 * @param ciphertext is the ciphertext to use
 * @param tag is the tag to use
 * @param tag_len is the length of the tag
 *
 * @return 0 on success, -1 on failure
 */
static noxtls_return_t ccm_encrypt_sw(const noxtls_aes_context_t *actx,
                                      const uint8_t *nonce, uint32_t nonce_len,
                                      const uint8_t *aad, uint32_t aad_len,
                                      const uint8_t *plaintext, uint32_t plaintext_len,
                                      uint8_t *ciphertext,
                                      uint8_t *tag, uint32_t tag_len)
{
    uint32_t L = (uint32_t)(15U - nonce_len);
    uint8_t B0[NOXTLS_AES_BLOCK];
    uint8_t mac_state[NOXTLS_AES_BLOCK];
    uint8_t ctr_block[NOXTLS_AES_BLOCK];
    uint8_t keystream[NOXTLS_AES_BLOCK];
    uint32_t i = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    noxtls_secure_zero(B0, sizeof(B0));
    noxtls_secure_zero(mac_state, sizeof(mac_state));
    noxtls_secure_zero(ctr_block, sizeof(ctr_block));
    noxtls_secure_zero(keystream, sizeof(keystream));

    /* B0: Flags | Nonce | Q */
    B0[0] = (uint8_t)(((aad_len > 0U) ? 0x40U : 0U) | ((((tag_len - 2U) >>1U) <<3U) | (L - 1U)));
    noxtls_copy_u8(&B0[1], sizeof(B0) - (size_t)(1), nonce, (size_t)(nonce_len));
    for (i = 0U; i < L; i += 1U) {
        uint32_t pos = (uint32_t)(L - 1U - i);
        uint8_t b = 0U;
        switch(pos) {
        case 0U: b = (uint8_t)(plaintext_len); break;
        case 1U: b = (uint8_t)((uint64_t)(uint32_t)plaintext_len >> 8U); break;
        case 2U: b = (uint8_t)((uint64_t)(uint32_t)plaintext_len >> 16U); break;
        case 3U: b = (uint8_t)((uint64_t)(uint32_t)plaintext_len >> 24U); break;
        case 4U: b = (uint8_t)((uint64_t)(uint32_t)plaintext_len >> 32U); break;
        case 5U: b = (uint8_t)((uint64_t)(uint32_t)plaintext_len >> 40U); break;
        case 6U: b = (uint8_t)((uint64_t)(uint32_t)plaintext_len >> 48U); break;
        case 7U: b = (uint8_t)((uint64_t)(uint32_t)plaintext_len >> 56U); break;
        default: b = 0U; break;
        }
        B0[nonce_len + 1U + i] = b;
    }

    rc = ccm_compute_mac(actx, B0, aad, aad_len, plaintext, plaintext_len, mac_state);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        goto cleanup;
    }

    /* CTR: counter block = [L-1] [nonce] [counter]; start at 0 for tag */
    ctr_block[0] = (uint8_t)(L - 1U);
    noxtls_copy_u8(&ctr_block[1], sizeof(ctr_block) - (size_t)(1), nonce, (size_t)(nonce_len));

    rc = noxtls_aes_encrypt_block_ctx_nowipe_internal(actx, ctr_block, keystream);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        goto cleanup;
    }
    for (i = 0U; i < tag_len; i += 1U) {
        tag[i] = (uint8_t)(mac_state[i] ^ keystream[i]);
    }

    /* CTR encrypt payload: counter 1, 2, ... */
    ccm_inc_counter(ctr_block, L);
    rc = ccm_ctr_crypt(actx, ctr_block, L, plaintext, ciphertext, plaintext_len);

cleanup:
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(ciphertext, (size_t)plaintext_len);
        noxtls_secure_zero(tag, (size_t)tag_len);
    }
    noxtls_secure_zero(B0, sizeof(B0));
    noxtls_secure_zero(ctr_block, sizeof(ctr_block));
    noxtls_secure_zero(keystream, sizeof(keystream));
    noxtls_secure_zero(mac_state, sizeof(mac_state));
    return rc;
}

noxtls_return_t noxtls_aes_ccm_encrypt(const uint8_t *key, noxtls_aes_type_t type,
                    const uint8_t *nonce, uint32_t nonce_len,
                    const uint8_t *aad, uint32_t aad_len,
                    const uint8_t *plaintext, uint32_t plaintext_len,
                    uint8_t *ciphertext,
                    uint8_t *tag, uint32_t tag_len)
{
    uint32_t L = (uint32_t)(15U - nonce_len);

    if ((key == NULL) || (nonce == NULL) || (plaintext == NULL) || (ciphertext == NULL) || (tag == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if ((aad_len != 0U) && (aad == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if ((nonce_len_valid(nonce_len) == 0U) || (tag_len_valid(tag_len) == 0U) ||
        (ccm_lengths_valid(aad_len, plaintext_len) == 0U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    {
        /* L in 2..8; bound plaintext length for L=2 (16-bit Q) and L=3 (24-bit Q). */
        if (L == 2U) {
            if (plaintext_len > 0xFFFFUL) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if (L == 3U) {
            if (plaintext_len > 0xFFFFFFUL) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else {
             /* MISRA 15.7: no remaining alternative */
         }
    }
#if NOXTLS_PORT_AES_CCM_ACCEL
    {
        noxtls_return_t port_rc = noxtls_aes_ccm_encrypt_accel_port(key, type, nonce, nonce_len, aad, aad_len,
                                                                     plaintext, plaintext_len, ciphertext,
                                                                     tag, tag_len);
        if(port_rc != NOXTLS_RETURN_NOT_SUPPORTED) {
            if(port_rc != NOXTLS_RETURN_SUCCESS) {
                noxtls_secure_zero(ciphertext, (size_t)plaintext_len);
                noxtls_secure_zero(tag, (size_t)tag_len);
            }
            return port_rc;
        }
    }
#endif

    {
        noxtls_aes_context_t actx;
        noxtls_return_t rc = noxtls_aes_prepare_context(&actx, key, type);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = ccm_encrypt_sw(&actx, nonce, nonce_len, aad, aad_len, plaintext, plaintext_len, ciphertext, tag, tag_len);
        } else {
            noxtls_secure_zero(ciphertext, (size_t)plaintext_len);
            noxtls_secure_zero(tag, (size_t)tag_len);
        }
        noxtls_aes_wipe_stack_internal();
        /* The expanded key schedule never outlives the call. */
        noxtls_secure_zero(&actx, sizeof(actx));
        return rc;
    }
}

/* Compute CCM CBC-MAC over B0, AAD, and payload (plaintext). Used by both encrypt and decrypt. */
/**
 * @brief Compute the MAC
 *
 * @param actx is the prepared AES context
 * @param B0 is the B0 to use
 * @param aad is the AAD to use
 * @param aad_len is the length of the AAD
 * @param payload is the payload to use
 * @param payload_len is the length of the payload
 * @param mac_state is the MAC state to use
 *
 */
/* NOLINTBEGIN(bugprone-easily-swappable-parameters) */
static noxtls_return_t ccm_compute_mac(const noxtls_aes_context_t *actx,
                            const uint8_t *B0,
                            const uint8_t *aad, uint32_t aad_len,
                            const uint8_t *payload, uint32_t payload_len,
                            uint8_t *mac_state)
/* NOLINTEND(bugprone-easily-swappable-parameters) */
{
    noxtls_secure_zero((mac_state), (size_t)(NOXTLS_AES_BLOCK));
    if (ccm_lengths_valid(aad_len, payload_len) == 0U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    NOXTLS_AES_CHECK(ccm_cbc_mac_block(actx, B0, mac_state), mac_state, NOXTLS_AES_BLOCK, NULL, 0U);

    if (aad_len > 0U) {
        uint32_t aad_enc_len = 0U;
        uint32_t aad_off = 0U;
        uint8_t block[NOXTLS_AES_BLOCK];

        noxtls_secure_zero(block, sizeof(block));
        if (aad_len < 0xFF00U) {
            block[0] = (uint8_t)(aad_len >> 8U);
            block[1] = (uint8_t)(aad_len & 0xffU);
            aad_enc_len = 2U;
        } else {
            block[0] = 0xffU;
            block[1] = 0xfeU;
            block[2] = (uint8_t)(aad_len >> 24U);
            block[3] = (uint8_t)(aad_len >> 16U);
            block[4] = (uint8_t)(aad_len >> 8U);
            block[5] = (uint8_t)(aad_len & 0xffU);
            aad_enc_len = 6U;
        }
        {
            uint32_t first_aad = (uint32_t)NOXTLS_AES_BLOCK - aad_enc_len;
            if (first_aad > aad_len) {
                first_aad = aad_len;
            }
            noxtls_copy_u8(&block[aad_enc_len], sizeof(block) - (size_t)aad_enc_len, aad, (size_t)first_aad);
            NOXTLS_AES_CHECK(ccm_cbc_mac_block(actx, block, mac_state), mac_state, NOXTLS_AES_BLOCK, block, sizeof(block));
            noxtls_secure_zero(block, sizeof(block));
            aad_off = first_aad;
        }
        while ((aad_len - aad_off) >= (uint32_t)NOXTLS_AES_BLOCK) {
            NOXTLS_AES_CHECK(ccm_cbc_mac_block(actx, &aad[aad_off], mac_state), mac_state, NOXTLS_AES_BLOCK, NULL, 0U);
            aad_off += (uint32_t)NOXTLS_AES_BLOCK;
        }
        if (aad_off < aad_len) {
            uint32_t rem = aad_len - aad_off;
            noxtls_copy_u8(block, sizeof(block), &aad[aad_off], (size_t)rem);
            NOXTLS_AES_CHECK(ccm_cbc_mac_block(actx, block, mac_state), mac_state, NOXTLS_AES_BLOCK, block, sizeof(block));
            noxtls_secure_zero(block, sizeof(block));
        }
    }

    {
        uint32_t off = 0U;

        while ((payload_len - off) >= (uint32_t)NOXTLS_AES_BLOCK) {
            NOXTLS_AES_CHECK(ccm_cbc_mac_block(actx, &payload[off], mac_state), mac_state, NOXTLS_AES_BLOCK, NULL, 0U);
            off += (uint32_t)NOXTLS_AES_BLOCK;
        }
        if (off < payload_len) {
            uint8_t block[NOXTLS_AES_BLOCK];
            uint32_t copy = payload_len - off;

            noxtls_secure_zero(block, sizeof(block));
            noxtls_copy_u8(block, sizeof(block), &payload[off], (size_t)copy);
            NOXTLS_AES_CHECK(ccm_cbc_mac_block(actx, block, mac_state), mac_state, NOXTLS_AES_BLOCK, block, sizeof(block));
            /* The payload is the plaintext (TLS CCM records): do not leave it here. */
            noxtls_secure_zero(block, sizeof(block));
        }
    }
    return NOXTLS_RETURN_SUCCESS;

}

/**
 * @brief AES-CCM decrypt
 *
 * @param actx is the AES context prepared by the public wrapper
 * @param nonce is the nonce to use
 * @param nonce_len is the length of the nonce
 * @param aad is the AAD to use
 * @param aad_len is the length of the AAD
 * @param ciphertext is the ciphertext to use
 * @param ciphertext_len is the length of the ciphertext
 * @param tag is the tag to use
 * @param tag_len is the length of the tag
 * @param plaintext is the plaintext to use
 *
 * @return 0 on success, -1 on failure
 */
static noxtls_return_t ccm_decrypt_sw(const noxtls_aes_context_t *actx,
                                      const uint8_t *nonce, uint32_t nonce_len,
                                      const uint8_t *aad, uint32_t aad_len,
                                      const uint8_t *ciphertext, uint32_t ciphertext_len,
                                      const uint8_t *tag, uint32_t tag_len,
                                      uint8_t *plaintext)
{
    uint32_t L = (uint32_t)(15U - nonce_len);
    uint8_t B0[NOXTLS_AES_BLOCK];
    uint8_t mac_state[NOXTLS_AES_BLOCK];
    uint8_t ctr_block[NOXTLS_AES_BLOCK];
    uint8_t s0[NOXTLS_AES_BLOCK];
    uint8_t expected_tag[NOXTLS_AES_BLOCK];
    uint32_t i = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    noxtls_secure_zero(B0, sizeof(B0));
    noxtls_secure_zero(mac_state, sizeof(mac_state));
    noxtls_secure_zero(ctr_block, sizeof(ctr_block));
    noxtls_secure_zero(s0, sizeof(s0));
    noxtls_secure_zero(expected_tag, sizeof(expected_tag));

    /* 1) Save S0 = E(CTR_0) once, then CTR decrypt payload (counter 1, 2, ...). */
    ctr_block[0] = (uint8_t)(L - 1U);
    noxtls_copy_u8(&ctr_block[1], sizeof(ctr_block) - (size_t)(1), nonce, (size_t)(nonce_len));

    rc = noxtls_aes_encrypt_block_ctx_nowipe_internal(actx, ctr_block, s0);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        goto cleanup;
    }
    ccm_inc_counter(ctr_block, L);

    rc = ccm_ctr_crypt(actx, ctr_block, L, ciphertext, plaintext, ciphertext_len);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        goto cleanup;
    }

    /* 2) B0 and compute MAC over B0, AAD, plaintext */
    B0[0] = (uint8_t)(((aad_len > 0U) ? 0x40U : 0U) | ((((tag_len - 2U) >>1U) <<3U) | (L - 1U)));
    noxtls_copy_u8(&B0[1], sizeof(B0) - (size_t)(1), nonce, (size_t)(nonce_len));
    for (i = 0U; i < L; i += 1U) {
        uint32_t pos = (uint32_t)(L - 1U - i);
        uint8_t b = 0U;
        switch(pos) {
        case 0U: b = (uint8_t)(ciphertext_len); break;
        case 1U: b = (uint8_t)((uint64_t)(uint32_t)ciphertext_len >> 8U); break;
        case 2U: b = (uint8_t)((uint64_t)(uint32_t)ciphertext_len >> 16U); break;
        case 3U: b = (uint8_t)((uint64_t)(uint32_t)ciphertext_len >> 24U); break;
        case 4U: b = (uint8_t)((uint64_t)(uint32_t)ciphertext_len >> 32U); break;
        case 5U: b = (uint8_t)((uint64_t)(uint32_t)ciphertext_len >> 40U); break;
        case 6U: b = (uint8_t)((uint64_t)(uint32_t)ciphertext_len >> 48U); break;
        case 7U: b = (uint8_t)((uint64_t)(uint32_t)ciphertext_len >> 56U); break;
        default: b = 0U; break;
        }
        B0[nonce_len + 1U + i] = b;
    }

    rc = ccm_compute_mac(actx, B0, aad, aad_len, plaintext, ciphertext_len, mac_state);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        goto cleanup;
    }

    /* 3) Tag = MAC XOR S0 (saved from step 1). */
    for (i = 0U; i < tag_len; i += 1U) {
        expected_tag[i] = (uint8_t)(mac_state[i] ^ s0[i]);
    }
    if (noxtls_secret_memcmp(expected_tag, tag, (size_t)tag_len) != 0) {
        rc = NOXTLS_RETURN_BAD_DATA;
    }

cleanup:
    if (rc != NOXTLS_RETURN_SUCCESS) {
        /* SECURITY (NX-06 / NX-B56): never expose unauthenticated plaintext to the caller. */
        noxtls_secure_zero(plaintext, (size_t)ciphertext_len);
    }
    noxtls_secure_zero(expected_tag, sizeof(expected_tag));
    noxtls_secure_zero(B0, sizeof(B0));
    noxtls_secure_zero(ctr_block, sizeof(ctr_block));
    noxtls_secure_zero(s0, sizeof(s0));
    noxtls_secure_zero(mac_state, sizeof(mac_state));
    return rc;
}

noxtls_return_t noxtls_aes_ccm_decrypt(const uint8_t *key, noxtls_aes_type_t type,
                    const uint8_t *nonce, uint32_t nonce_len,
                    const uint8_t *aad, uint32_t aad_len,
                    const uint8_t *ciphertext, uint32_t ciphertext_len,
                    const uint8_t *tag, uint32_t tag_len,
                    uint8_t *plaintext)
{
    uint32_t L = (uint32_t)(15U - nonce_len);

    if ((key == NULL) || (nonce == NULL) || (ciphertext == NULL) || (tag == NULL) || (plaintext == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if ((aad_len != 0U) && (aad == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if ((nonce_len_valid(nonce_len) == 0U) || (tag_len_valid(tag_len) == 0U) ||
        (ccm_lengths_valid(aad_len, ciphertext_len) == 0U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if (L == 2U) {
        if (ciphertext_len > 0xFFFFUL) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
    } else if (L == 3U) {
        if (ciphertext_len > 0xFFFFFFUL) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
    } else {
         /* MISRA 15.7: no remaining alternative */
     }
#if NOXTLS_PORT_AES_CCM_ACCEL
    {
        noxtls_return_t port_rc = noxtls_aes_ccm_decrypt_accel_port(key, type, nonce, nonce_len, aad, aad_len,
                                                                     ciphertext, ciphertext_len, tag, tag_len,
                                                                     plaintext);
        if(port_rc != NOXTLS_RETURN_NOT_SUPPORTED) {
            if(port_rc != NOXTLS_RETURN_SUCCESS) {
                noxtls_secure_zero(plaintext, (size_t)ciphertext_len);
            }
            return port_rc;
        }
    }
#endif

    {
        noxtls_aes_context_t actx;
        noxtls_return_t rc = noxtls_aes_prepare_context(&actx, key, type);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = ccm_decrypt_sw(&actx, nonce, nonce_len, aad, aad_len, ciphertext, ciphertext_len, tag, tag_len, plaintext);
        } else {
            noxtls_secure_zero(plaintext, (size_t)ciphertext_len);
        }
        noxtls_aes_wipe_stack_internal();
        /* The expanded key schedule never outlives the call. */
        noxtls_secure_zero(&actx, sizeof(actx));
        return rc;
    }
}

#endif /* NOXTLS_FEATURE_AES_CCM */

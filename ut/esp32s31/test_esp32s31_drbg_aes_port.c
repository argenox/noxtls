/*****************************************************************************
 * Copyright (c) [2019] - [2026], Argenox Technologies LLC
 * All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
 *
 * File:    test_esp32s31_drbg_aes_port.c
 * Summary: Host mock tests verifying ESP32-S31 HW AES port + CTR-DRBG ECB
 *          fast path (DRBG_CTR_WRITE routes through batched ECB instead of
 *          memset+CTR, exact byte-for-byte parity with software AES, counter
 *          wraparound, AES-192 fallback, and error-path output zeroization).
 *****************************************************************************/

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "noxtls_aes.h"
#include "noxtls_aes_internal.h"
#include "noxtls_drbg.h"
#include "vendor/espressif/esp32s31/noxtls_esp32s31_accel.h"
#include "esp32s31_aes.h"

static uint32_t g_ecb_calls = 0U;
static uint32_t g_ecb_bytes = 0U;
static uint32_t g_ctr_calls = 0U;
static uint32_t g_ctr_bytes = 0U;
static noxdrv_ret_t g_mock_ecb_rc = NOXDRV_SUCCESS;

noxdrv_ret_t esp32s31_aes_init(void)
{
    return NOXDRV_SUCCESS;
}

noxdrv_ret_t esp32s31_aes_deinit(void)
{
    return NOXDRV_SUCCESS;
}

static noxtls_aes_type_t aes_type_of(uint16_t key_len)
{
    return (key_len == ESP32S31_AES_KEY_128_BYTES) ? NOXTLS_AES_128_BIT : NOXTLS_AES_256_BIT;
}

noxdrv_ret_t esp32s31_aes_ecb(const uint8_t *key, uint16_t key_len, int encrypt,
                              const uint8_t *in, uint8_t *out, size_t len)
{
    noxtls_aes_context_t ctx;
    size_t off;

    g_ecb_calls++;
    g_ecb_bytes += (uint32_t)len;
    if (g_mock_ecb_rc != NOXDRV_SUCCESS) {
        return g_mock_ecb_rc;
    }
    if ((key == NULL) || (in == NULL) || (out == NULL) || ((len % 16U) != 0U) || (encrypt == 0)) {
        return NOXDRV_ERROR_BAD_PARAMS;
    }
    if (noxtls_aes_prepare_context(&ctx, key, aes_type_of(key_len)) != NOXTLS_RETURN_SUCCESS) {
        return NOXDRV_ERROR_FAILURE;
    }
    for (off = 0U; off < len; off += 16U) {
        if (noxtls_aes_encrypt_block_ctx_nowipe_internal(&ctx, &in[off], &out[off]) != NOXTLS_RETURN_SUCCESS) {
            return NOXDRV_ERROR_FAILURE;
        }
    }
    return NOXDRV_SUCCESS;
}

noxdrv_ret_t esp32s31_aes_cbc(const uint8_t *key, uint16_t key_len, int encrypt, uint8_t *iv,
                              const uint8_t *in, uint8_t *out, size_t len)
{
    (void)key;
    (void)key_len;
    (void)encrypt;
    (void)iv;
    (void)in;
    (void)out;
    (void)len;
    return NOXDRV_ERROR_BAD_PARAMS;
}

static void mock_ctr_inc(uint8_t *ctr)
{
    uint32_t i = 16U;
    while (i > 0U) {
        i--;
        ctr[i]++;
        if (ctr[i] != 0U) {
            break;
        }
    }
}

noxdrv_ret_t esp32s31_aes_ctr(const uint8_t *key, uint16_t key_len, uint8_t *counter,
                              const uint8_t *in, uint8_t *out, size_t len)
{
    noxtls_aes_context_t ctx;
    uint8_t ks[16];
    size_t off = 0U;

    g_ctr_calls++;
    g_ctr_bytes += (uint32_t)len;
    if ((key == NULL) || (counter == NULL) || (in == NULL) || (out == NULL)) {
        return NOXDRV_ERROR_BAD_PARAMS;
    }
    if (noxtls_aes_prepare_context(&ctx, key, aes_type_of(key_len)) != NOXTLS_RETURN_SUCCESS) {
        return NOXDRV_ERROR_FAILURE;
    }
    while (off < len) {
        size_t i;
        size_t n = ((len - off) < 16U) ? (len - off) : 16U;
        if (noxtls_aes_encrypt_block_ctx_nowipe_internal(&ctx, counter, ks) != NOXTLS_RETURN_SUCCESS) {
            return NOXDRV_ERROR_FAILURE;
        }
        for (i = 0U; i < n; i++) {
            out[off + i] = (uint8_t)(in[off + i] ^ ks[i]);
        }
        off += n;
        mock_ctr_inc(counter);
    }
    return NOXDRV_SUCCESS;
}

/* Independent software reference for CTR-DRBG generate (no-DF, no add-input) to verify parity. */
static int sw_ctr_drbg_generate_ref(const uint8_t *key, noxtls_aes_type_t aes_type,
                                    const uint8_t *v_init, uint8_t *out, uint32_t out_len)
{
    noxtls_aes_context_t ctx;
    uint8_t v[16];
    uint8_t blk[16];
    uint32_t pos = 0U;

    memcpy(v, v_init, 16U);
    if (noxtls_aes_prepare_context(&ctx, key, aes_type) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    while (pos < out_len) {
        uint32_t n = ((out_len - pos) < 16U) ? (out_len - pos) : 16U;
        mock_ctr_inc(v);
        if (noxtls_aes_encrypt_block_ctx_nowipe_internal(&ctx, v, blk) != NOXTLS_RETURN_SUCCESS) {
            return 1;
        }
        memcpy(&out[pos], blk, n);
        pos += n;
    }
    return 0;
}

static int test_4kb_generate_uses_batched_ecb_and_matches_sw(void)
{
    drbg_state_t st;
    uint8_t entropy[48];
    uint8_t out_hw[4096];
    uint8_t out_ref[4096];
    uint8_t saved_key[32];
    uint8_t saved_v[16];
    uint32_t i;

    for (i = 0U; i < sizeof(entropy); i++) {
        entropy[i] = (uint8_t)(0x11U + (i * 7U));
    }
    if (drbg_instantiate_ex(&st, DRBG_AES256, DRBG_FLAG_NO_DF, entropy, (uint32_t)sizeof(entropy),
                            NULL, 0U, NULL, 0U) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "FAIL: drbg_instantiate_ex AES-256 failed\n");
        return 1;
    }

    memcpy(saved_key, st.Key, 32U);
    memcpy(saved_v, st.V, 16U);
    if (sw_ctr_drbg_generate_ref(saved_key, NOXTLS_AES_256_BIT, saved_v, out_ref, 4096U) != 0) {
        fprintf(stderr, "FAIL: software ref failed\n");
        return 1;
    }

    g_ecb_calls = 0U;
    g_ecb_bytes = 0U;
    g_ctr_calls = 0U;
    g_ctr_bytes = 0U;
    if (drbg_generate(&st, out_hw, 4096U * 8U, NULL, 0U) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "FAIL: drbg_generate 4KB failed\n");
        return 1;
    }

    if (memcmp(out_hw, out_ref, 4096U) != 0) {
        fprintf(stderr, "FAIL: 4KB HW ECB CTR-DRBG output differs from software reference\n");
        return 1;
    }
    /* 4096 bytes = 16 batches of 16 blocks (256 bytes each) via ECB; only the 48B Update uses CTR. */
    if ((g_ecb_calls != 16U) || (g_ecb_bytes != 4096U)) {
        fprintf(stderr, "FAIL: expected 16 ECB calls / 4096 bytes for payload, got %u calls / %u bytes\n",
                (unsigned)g_ecb_calls, (unsigned)g_ecb_bytes);
        return 1;
    }
    if ((g_ctr_calls != 1U) || (g_ctr_bytes != 48U)) {
        fprintf(stderr, "FAIL: expected 1 CTR call / 48 bytes for Update, got %u calls / %u bytes\n",
                (unsigned)g_ctr_calls, (unsigned)g_ctr_bytes);
        return 1;
    }
    return 0;
}

static int test_counter_wrap_and_partial_lengths(void)
{
    static const uint32_t lens[] = { 1U, 15U, 16U, 17U, 33U, 255U, 257U, 529U };
    drbg_state_t st;
    uint8_t entropy[48];
    uint8_t out_hw[600];
    uint8_t out_ref[600];
    size_t idx;
    uint32_t i;

    for (i = 0U; i < sizeof(entropy); i++) {
        entropy[i] = (uint8_t)(0xA0U + i);
    }
    if (drbg_instantiate_ex(&st, DRBG_AES256, DRBG_FLAG_NO_DF, entropy, (uint32_t)sizeof(entropy),
                            NULL, 0U, NULL, 0U) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "FAIL: instantiate for wrap test failed\n");
        return 1;
    }

    /* Force low 32-bit counter wrap AND full 128-bit counter wrap inside a 16-block batch! */
    memset(st.V, 0xFF, 16U);
    st.V[15] = 0xFCU;

    for (idx = 0U; idx < (sizeof(lens) / sizeof(lens[0])); idx++) {
        uint32_t len = lens[idx];
        uint8_t saved_key[32];
        uint8_t saved_v[16];

        memcpy(saved_key, st.Key, 32U);
        memcpy(saved_v, st.V, 16U);
        if (sw_ctr_drbg_generate_ref(saved_key, NOXTLS_AES_256_BIT, saved_v, out_ref, len) != 0) {
            return 1;
        }
        if (drbg_generate(&st, out_hw, len * 8U, NULL, 0U) != NOXTLS_RETURN_SUCCESS) {
            fprintf(stderr, "FAIL: drbg_generate len=%u failed\n", (unsigned)len);
            return 1;
        }
        if (memcmp(out_hw, out_ref, len) != 0) {
            fprintf(stderr, "FAIL: output mismatch at len=%u\n", (unsigned)len);
            return 1;
        }
    }

    /* AES-192 must cleanly fall back to software (ESP32-S31 HW only serves AES-128/256). */
    if (drbg_instantiate_ex(&st, DRBG_AES192, DRBG_FLAG_NO_DF, entropy, 40U,
                            NULL, 0U, NULL, 0U) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "FAIL: AES-192 instantiate failed\n");
        return 1;
    }
    {
        uint8_t saved_key[24];
        uint8_t saved_v[16];
        memcpy(saved_key, st.Key, 24U);
        memcpy(saved_v, st.V, 16U);
        if (sw_ctr_drbg_generate_ref(saved_key, NOXTLS_AES_192_BIT, saved_v, out_ref, 128U) != 0) {
            return 1;
        }
        if (drbg_generate(&st, out_hw, 128U * 8U, NULL, 0U) != NOXTLS_RETURN_SUCCESS) {
            fprintf(stderr, "FAIL: AES-192 generate failed\n");
            return 1;
        }
        if (memcmp(out_hw, out_ref, 128U) != 0) {
            fprintf(stderr, "FAIL: AES-192 software fallback output mismatch\n");
            return 1;
        }
    }

    return 0;
}

static int test_hw_timeout_wipes_output(void)
{
    drbg_state_t st;
    uint8_t entropy[32];
    uint8_t out[64];
    uint32_t i;

    for (i = 0U; i < sizeof(entropy); i++) {
        entropy[i] = (uint8_t)(0x33U + i);
    }
    if (drbg_instantiate_ex(&st, DRBG_AES128, DRBG_FLAG_NO_DF, entropy, (uint32_t)sizeof(entropy),
                            NULL, 0U, NULL, 0U) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "FAIL: AES-128 instantiate failed\n");
        return 1;
    }
    memset(out, 0xCC, sizeof(out));
    g_mock_ecb_rc = NOXDRV_ERROR_TIMEOUT;
    if (drbg_generate(&st, out, 64U * 8U, NULL, 0U) != NOXTLS_RETURN_FAILED) {
        fprintf(stderr, "FAIL: expected FAILED on HW AES timeout\n");
        return 1;
    }
    for (i = 0U; i < sizeof(out); i++) {
        if (out[i] != 0U) {
            fprintf(stderr, "FAIL: output buffer not wiped on HW AES timeout\n");
            return 1;
        }
    }
    g_mock_ecb_rc = NOXDRV_SUCCESS;
    return 0;
}

int main(void)
{
    if (test_4kb_generate_uses_batched_ecb_and_matches_sw() != 0) {
        return 1;
    }
    if (test_counter_wrap_and_partial_lengths() != 0) {
        return 1;
    }
    if (test_hw_timeout_wipes_output() != 0) {
        return 1;
    }
    if (noxtls_esp32s31_aes_op_count() == 0U) {
        fprintf(stderr, "FAIL: expected non-zero esp32s31_aes_op_count\n");
        return 1;
    }
    printf("PASS: esp32s31 CTR-DRBG batched HW AES-ECB regression tests (ops=%u)\n",
           (unsigned)noxtls_esp32s31_aes_op_count());
    return 0;
}

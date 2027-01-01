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
* File:    noxtls_esp32_ecc_accel.c
* Summary: ESP-IDF ECC acceleration hook implementation (P-256 and P-384)
*
* Built only when ESP_PLATFORM is set in CMake (noxtls_pkc on ESP-IDF).
*
*
*****************************************************************************/

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "noxtls_ecc.h"
#include "noxtls_common.h"
#include "noxtls_ct.h"
#include "noxtls_esp_hw_accel.h"

#include "esp_log.h"
#include "soc/soc_caps.h"

static uint32_t s_noxtls_esp_ecc_operation_count;
static uint32_t s_noxtls_esp_ecc_fallback_count;
static int32_t s_noxtls_esp_ecc_last_rc = NOXTLS_RETURN_NOT_SUPPORTED;
static uint32_t s_noxtls_esp_ecc_last_status;
static uint32_t s_noxtls_esp_ecc_last_stage;

#if defined(SOC_ECC_SUPPORTED) && SOC_ECC_SUPPORTED && \
    (CONFIG_NOXTLS_ESP_HW_ECC || CONFIG_NOXTLS_ESP_HW_ECDSA)
#define ecc_point_t esp_idf_ecc_point_t
#include "ecc_impl.h"
#undef ecc_point_t

#if defined(SOC_ECC_SUPPORT_CURVE_P384) && SOC_ECC_SUPPORT_CURVE_P384 && \
    defined(P384_LEN) && NOXTLS_ECC_ENABLE_SECP384R1
#define NOXTLS_ESP_ECC_HAVE_P384  1
#define NOXTLS_ESP_ECC_MAX_BYTES  48U
#else
#define NOXTLS_ESP_ECC_HAVE_P384  0
#define NOXTLS_ESP_ECC_MAX_BYTES  32U
#endif
#endif

#if defined(SOC_ECC_SUPPORTED) && SOC_ECC_SUPPORTED && \
    (CONFIG_NOXTLS_ESP_HW_ECC || CONFIG_NOXTLS_ESP_HW_ECDSA)
/**
 * @brief Reverse-copy bytes between big-endian (NoxTLS) and little-endian (ESP HW).
 *
 * @param[out] dst Destination buffer.
 * @param[in]  src Source buffer.
 * @param[in]  len Length in bytes.
 */
static void noxtls_esp_reverse_copy(uint8_t *dst, const uint8_t *src, uint32_t len)
{
    uint32_t i;
    for(i = 0; i < len; i++) {
        dst[i] = src[len - 1U - i];
    }
}

/**
 * @brief Check if @p curve matches a specific reference curve of @p expected_len bytes.
 */
static int noxtls_esp_curve_matches(const ecc_curve_params_t *curve,
                                    ecc_curve_t curve_id,
                                    uint32_t expected_len)
{
    const ecc_curve_params_t *ref = noxtls_ecc_curve_get(curve_id);
    if(curve == NULL || ref == NULL || curve->size != expected_len ||
       (curve->n_size != 0U && curve->n_size != expected_len) ||
       curve->p == NULL || curve->a == NULL || curve->b == NULL || curve->n == NULL ||
       curve->G.size != expected_len) {
        return 0;
    }
    if(memcmp(curve->p, ref->p, (size_t)expected_len) != 0 ||
       memcmp(curve->a, ref->a, (size_t)expected_len) != 0 ||
       memcmp(curve->b, ref->b, (size_t)expected_len) != 0 ||
       memcmp(curve->n, ref->n, (size_t)expected_len) != 0 ||
       memcmp(curve->G.x, ref->G.x, (size_t)expected_len) != 0 ||
       memcmp(curve->G.y, ref->G.y, (size_t)expected_len) != 0) {
        return 0;
    }
    return 1;
}

/**
 * @brief Return the coordinate length in bytes if @p curve is hardware-supported, else 0.
 *
 * Supports NIST P-256 (32 bytes) on all SOC_ECC_SUPPORTED targets, and NIST P-384
 * (48 bytes) when SOC_ECC_SUPPORT_CURVE_P384 and IDF P-384 ecc_impl support are present.
 */
static uint32_t noxtls_esp_supported_curve_len(const ecc_curve_params_t *curve)
{
    if(curve == NULL) {
        return 0U;
    }
    if((curve->size == 32U) && noxtls_esp_curve_matches(curve, NOXTLS_ECC_SECP256R1, 32U)) {
        return 32U;
    }
#if NOXTLS_ESP_ECC_HAVE_P384
    if((curve->size == 48U) && noxtls_esp_curve_matches(curve, NOXTLS_ECC_SECP384R1, 48U)) {
        return 48U;
    }
#endif
    return 0U;
}
#endif

/**
 * @brief Check if the ESP hardware ECC is compiled in.
 *
 * @return 1 if the ESP hardware ECC is compiled in, 0 otherwise.
 */
int noxtls_esp_hw_ecc_compiled_in(void)
{
#if defined(SOC_ECC_SUPPORTED) && SOC_ECC_SUPPORTED && \
    (CONFIG_NOXTLS_ESP_HW_ECC || CONFIG_NOXTLS_ESP_HW_ECDSA)
    return 1;
#else
    return 0;
#endif
}

/**
 * @brief Get the status of the ESP hardware ECC.
 *
 * @param[out] buf    Destination string buffer.
 * @param[in]  buflen Buffer length in bytes.
 */
void noxtls_esp_hw_ecc_status_str(char *buf, unsigned int buflen)
{
    const char *msg;

    if(buf == NULL || buflen == 0U) {
        return;
    }
    if(noxtls_esp_hw_ecc_compiled_in()) {
        msg = "active";
    }
#if !defined(SOC_ECC_SUPPORTED) || !SOC_ECC_SUPPORTED
    else {
        msg = "N/A (no periph)";
    }
#else
    else {
        msg = "off (config)";
    }
#endif
    (void)snprintf(buf, (size_t)buflen, "%s", msg);
}

/**
 * @brief Ecc accel is ready.
 * @return Operation result or status value.
 */
int noxtls_ecc_accel_is_ready(void)
{
    return noxtls_esp_hw_ecc_compiled_in();
}

/**
 * @brief Ecc accel operation count.
 * @return Operation result or status value.
 */
uint32_t noxtls_ecc_accel_operation_count(void)
{
    return s_noxtls_esp_ecc_operation_count;
}

/**
 * @brief Ecc accel fallback count.
 * @return Operation result or status value.
 */
uint32_t noxtls_ecc_accel_fallback_count(void)
{
    return s_noxtls_esp_ecc_fallback_count;
}

/**
 * @brief Ecc accel note fallback.
 */
void noxtls_ecc_accel_note_fallback(void)
{
    ++s_noxtls_esp_ecc_fallback_count;
}

/**
 * @brief Ecc accel last rc.
 * @return Operation result or status value.
 */
int32_t noxtls_ecc_accel_last_rc(void)
{
    return s_noxtls_esp_ecc_last_rc;
}

/**
 * @brief Ecc accel last status.
 * @return Operation result or status value.
 */
uint32_t noxtls_ecc_accel_last_status(void)
{
    return s_noxtls_esp_ecc_last_status;
}

/**
 * @brief Ecc accel last stage.
 * @return Operation result or status value.
 */
uint32_t noxtls_ecc_accel_last_stage(void)
{
    return s_noxtls_esp_ecc_last_stage;
}

/**
 * @brief Ecc accel input echo ok.
 * @return Operation result or status value.
 */
int noxtls_ecc_accel_input_echo_ok(void)
{
    /* ESP-IDF's ECC API does not expose peripheral operand readback. */
    return 0;
}

/**
 * @brief Multiply the point by the scalar using the ESP hardware ECC accelerator.
 *
 * Supports P-256 (32-byte coordinates) and P-384 (48-byte coordinates when
 * SOC_ECC_SUPPORT_CURVE_P384 is available).
 *
 * @param[out] result The result of the point multiplication.
 * @param[in]  scalar The scalar to multiply the point by.
 * @param[in]  point  The point to multiply.
 * @param[in]  curve  The curve parameters.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NOT_SUPPORTED, or an error code.
 */
noxtls_return_t noxtls_ecc_point_multiply_accel_port(ecc_point_t *result,
                                                     const uint8_t *scalar,
                                                     const ecc_point_t *point,
                                                     const ecc_curve_params_t *curve)
{
#if defined(SOC_ECC_SUPPORTED) && SOC_ECC_SUPPORTED && \
    (CONFIG_NOXTLS_ESP_HW_ECC || CONFIG_NOXTLS_ESP_HW_ECDSA)
    esp_idf_ecc_point_t in_pt;
    esp_idf_ecc_point_t out_pt;
    uint8_t scalar_le[NOXTLS_ESP_ECC_MAX_BYTES];
    uint32_t coord_len;
    int verify_first = 1;
    int rc;
    noxtls_return_t ret;

    s_noxtls_esp_ecc_last_stage = 1U;
    s_noxtls_esp_ecc_last_status = 0U;
    if(result == NULL || scalar == NULL || point == NULL || curve == NULL) {
        s_noxtls_esp_ecc_last_rc = NOXTLS_RETURN_NULL;
        return NOXTLS_RETURN_NULL;
    }

    coord_len = noxtls_esp_supported_curve_len(curve);
    if(coord_len == 0U || point->size != coord_len || coord_len > sizeof(in_pt.x)) {
        s_noxtls_esp_ecc_last_rc = NOXTLS_RETURN_NOT_SUPPORTED;
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    noxtls_secure_zero(&in_pt, sizeof(in_pt));
    noxtls_secure_zero(&out_pt, sizeof(out_pt));
    noxtls_secure_zero(scalar_le, sizeof(scalar_le));

    noxtls_esp_reverse_copy(in_pt.x, point->x, coord_len);
    noxtls_esp_reverse_copy(in_pt.y, point->y, coord_len);
    noxtls_esp_reverse_copy(scalar_le, scalar, coord_len);
    in_pt.len = (unsigned)coord_len;
    ret = NOXTLS_RETURN_SUCCESS;

    /* Always request hardware on-curve verification for non-generator points
     * (no shared unsynchronized point cache across FreeRTOS tasks/cores). */
    if(point == &curve->G ||
       (memcmp(point->x, curve->G.x, (size_t)coord_len) == 0 &&
        memcmp(point->y, curve->G.y, (size_t)coord_len) == 0)) {
        verify_first = 0;
    } else {
        verify_first = 1;
    }

    if(ret == NOXTLS_RETURN_SUCCESS) {
        static const uint8_t s_zero_coord[NOXTLS_ESP_ECC_MAX_BYTES] = { 0U };

        s_noxtls_esp_ecc_last_stage = 3U;
        rc = esp_ecc_point_multiply(&in_pt, scalar_le, &out_pt, verify_first != 0);
        s_noxtls_esp_ecc_last_status = (uint32_t)rc;
        if(rc != 0 || out_pt.len != (unsigned)coord_len) {
            static int s_logged;
            if(!s_logged) {
                ESP_LOGW("noxtls_esp", "esp_ecc_point_multiply failed rc=%d len=%u (software fallback)",
                         rc, (unsigned)out_pt.len);
                s_logged = 1;
            }
            s_noxtls_esp_ecc_last_rc = NOXTLS_RETURN_FAILED;
            ret = NOXTLS_RETURN_FAILED;
        } else if(noxtls_ct_memcmp(out_pt.x, s_zero_coord, (size_t)coord_len) == 0 &&
                  noxtls_ct_memcmp(out_pt.y, s_zero_coord, (size_t)coord_len) == 0) {
            /* Reject point at infinity / all-zero hardware output. */
            s_noxtls_esp_ecc_last_rc = NOXTLS_RETURN_FAILED;
            ret = NOXTLS_RETURN_FAILED;
        }
    }

    if(ret == NOXTLS_RETURN_SUCCESS) {
        noxtls_esp_reverse_copy(result->x, out_pt.x, coord_len);
        noxtls_esp_reverse_copy(result->y, out_pt.y, coord_len);
        result->size = coord_len;
        ++s_noxtls_esp_ecc_operation_count;
        s_noxtls_esp_ecc_last_rc = NOXTLS_RETURN_SUCCESS;
        s_noxtls_esp_ecc_last_stage = 4U;
    } else {
        noxtls_secure_zero(result->x, (size_t)coord_len);
        noxtls_secure_zero(result->y, (size_t)coord_len);
    }

    /* The scalar is a private key or nonce, and the result can be a shared secret. */
    noxtls_secure_zero(scalar_le, sizeof(scalar_le));
    noxtls_secure_zero(&out_pt, sizeof(out_pt));
    noxtls_secure_zero(&in_pt, sizeof(in_pt));
    return ret;
#else
    (void)result;
    (void)scalar;
    (void)point;
    (void)curve;
    s_noxtls_esp_ecc_last_rc = NOXTLS_RETURN_NOT_SUPPORTED;
    s_noxtls_esp_ecc_last_status = 0U;
    s_noxtls_esp_ecc_last_stage = 0U;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

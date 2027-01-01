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
* File:    noxtls_esp32_ecdsa_accel.c
* Summary: ESP-IDF hardware ECDSA verification hook (software-key verify)
*
* Policy & hardware capability note:
* - This port intentionally avoids calling mbedTLS ECDSA software routines;
*   only hardware-backed peripheral acceleration is implemented here.
* - Signing (noxtls_ecdsa_sign_accel_port): the ESP32-H2/C5/C61/H21/P4 ECDSA
*   peripheral only accepts private signing keys provisioned in eFuse or the
*   Key Manager peripheral (it has no register interface for a software private
*   scalar key->d). Signing therefore returns NOXTLS_RETURN_NOT_SUPPORTED so
*   NoxTLS performs RFC 6979 / random-nonce ECDSA signing using hardware ECC
*   scalar multiplication via noxtls_esp32_ecc_accel.c.
* - Verification (noxtls_ecdsa_verify_accel_port): the ESP ECDSA peripheral
*   accepts software public keys (Qx, Qy), signature (r, s), and hash digest Z
*   directly via ecdsa_hal_verify_signature(). When SOC_ECDSA_SUPPORTED and
*   CONFIG_NOXTLS_ESP_HW_ECDSA are enabled, verification runs in hardware with
*   full stack-buffer zeroization and clean software fallback for unsupported
*   curves or chip revisions.
*
*
*****************************************************************************/

#include <stdint.h>
#include <string.h>

#include "noxtls_ecdsa_accel_port.h"
#include "noxtls_ct.h"

#if defined(ESP_PLATFORM)
#include "noxtls_esp_hw_accel.h"
#include "esp_idf_version.h"
#include "soc/soc_caps.h"

#if defined(SOC_ECDSA_SUPPORTED) && SOC_ECDSA_SUPPORTED && CONFIG_NOXTLS_ESP_HW_ECDSA
#include "esp_crypto_lock.h"
#include "esp_crypto_periph_clk.h"
#include "hal/ecdsa_types.h"
#include "hal/ecdsa_hal.h"

#if defined(__has_include)
#if __has_include(<hal/ecdsa_ll.h>)
#include "hal/ecdsa_ll.h"
#define NOXTLS_ESP_HAVE_ECDSA_LL 1
#else
#define NOXTLS_ESP_HAVE_ECDSA_LL 0
#endif
#else
#define NOXTLS_ESP_HAVE_ECDSA_LL 0
#endif

#if defined(SOC_ECDSA_SUPPORT_CURVE_P384) && SOC_ECDSA_SUPPORT_CURVE_P384 && \
    NOXTLS_ECC_ENABLE_SECP384R1
#define NOXTLS_ESP_ECDSA_HAVE_P384  1
#define NOXTLS_ESP_ECDSA_MAX_BYTES  48U
#else
#define NOXTLS_ESP_ECDSA_HAVE_P384  0
#define NOXTLS_ESP_ECDSA_MAX_BYTES  32U
#endif

/**
 * @brief Esp ecdsa reverse copy.
 * @internal
 * @param dst Parameter dst.
 * @param src Parameter src.
 * @param len Parameter len.
 */
static void noxtls_esp_ecdsa_reverse_copy(uint8_t *dst, const uint8_t *src, uint32_t len)
{
    uint32_t i;
    for(i = 0U; i < len; i++) {
        dst[i] = src[len - 1U - i];
    }
}

/**
 * @brief Esp ecdsa curve matches.
 * @internal
 * @param curve Parameter curve.
 * @param curve_id Parameter curve_id.
 * @param expected_len Parameter expected_len.
 * @return Operation result or status value.
 */
static int noxtls_esp_ecdsa_curve_matches(const ecc_curve_params_t *curve,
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
 * @brief Esp ecdsa select curve.
 * @internal
 * @param curve Parameter curve.
 * @param out_hw_curve Parameter out_hw_curve.
 * @return Operation result or status value.
 */
static uint32_t noxtls_esp_ecdsa_select_curve(const ecc_curve_params_t *curve,
                                              ecdsa_curve_t *out_hw_curve)
{
    if(curve == NULL || out_hw_curve == NULL) {
        return 0U;
    }
    if((curve->size == 32U) && noxtls_esp_ecdsa_curve_matches(curve, NOXTLS_ECC_SECP256R1, 32U)) {
        *out_hw_curve = ECDSA_CURVE_SECP256R1;
        return 32U;
    }
#if NOXTLS_ESP_ECDSA_HAVE_P384
    if((curve->size == 48U) && noxtls_esp_ecdsa_curve_matches(curve, NOXTLS_ECC_SECP384R1, 48U)) {
        *out_hw_curve = ECDSA_CURVE_SECP384R1;
        return 48U;
    }
#endif
#if NOXTLS_ECC_ENABLE_SECP192R1
    if((curve->size == 24U) && noxtls_esp_ecdsa_curve_matches(curve, NOXTLS_ECC_SECP192R1, 24U)) {
        *out_hw_curve = ECDSA_CURVE_SECP192R1;
        return 24U;
    }
#endif
    return 0U;
}

/**
 * @brief Esp ecdsa acquire hw.
 * @internal
 */
static void noxtls_esp_ecdsa_acquire_hw(void)
{
    esp_crypto_ecdsa_lock_acquire();
    esp_crypto_ecdsa_enable_periph_clk(true);
    esp_crypto_ecc_enable_periph_clk(true);
#if defined(SOC_KEY_MANAGER_ECDSA_KEY_DEPLOY) && SOC_KEY_MANAGER_ECDSA_KEY_DEPLOY
    esp_crypto_key_mgr_enable_periph_clk(true);
#endif
#if defined(SOC_ECDSA_USES_MPI) && SOC_ECDSA_USES_MPI
#if NOXTLS_ESP_HAVE_ECDSA_LL && defined(ESP_IDF_VERSION) && \
    (ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(6, 0, 0))
    if(ecdsa_ll_is_mpi_required()) {
        esp_crypto_mpi_enable_periph_clk(true);
    }
#else
    esp_crypto_mpi_enable_periph_clk(true);
#endif
#endif
}

/**
 * @brief Esp ecdsa release hw.
 * @internal
 */
static void noxtls_esp_ecdsa_release_hw(void)
{
    esp_crypto_ecdsa_enable_periph_clk(false);
    esp_crypto_ecc_enable_periph_clk(false);
#if defined(SOC_KEY_MANAGER_ECDSA_KEY_DEPLOY) && SOC_KEY_MANAGER_ECDSA_KEY_DEPLOY
    esp_crypto_key_mgr_enable_periph_clk(false);
#endif
#if defined(SOC_ECDSA_USES_MPI) && SOC_ECDSA_USES_MPI
#if NOXTLS_ESP_HAVE_ECDSA_LL && defined(ESP_IDF_VERSION) && \
    (ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(6, 0, 0))
    if(ecdsa_ll_is_mpi_required()) {
        esp_crypto_mpi_enable_periph_clk(false);
    }
#else
    esp_crypto_mpi_enable_periph_clk(false);
#endif
#endif
    esp_crypto_ecdsa_lock_release();
}
#endif /* SOC_ECDSA_SUPPORTED && CONFIG_NOXTLS_ESP_HW_ECDSA */
#endif /* ESP_PLATFORM */

/**
 * @brief Sign an ECDSA digest (not supported in ESP ECDSA HW for software keys).
 *
 * The ESP ECDSA peripheral only supports signing with eFuse / Key Manager keys.
 * Returning NOXTLS_RETURN_NOT_SUPPORTED delegates to NoxTLS signing, which
 * accelerates the base-point multiplication via noxtls_esp32_ecc_accel.c.
 */
noxtls_return_t noxtls_ecdsa_sign_accel_port(const ecc_key_t *key,
                                             const uint8_t *hash,
                                             uint32_t hash_len,
                                             ecdsa_signature_t *signature)
{
    (void)key;
    (void)hash;
    (void)hash_len;
    (void)signature;
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

/**
 * @brief Verify an ECDSA signature using the ESP hardware ECDSA peripheral.
 *
 * @param[in] key       Public key (validated on curve by caller).
 * @param[in] hash      Big-endian scalar digest (coord_len bytes).
 * @param[in] hash_len  Digest length in bytes.
 * @param[in] signature Big-endian (r, s) signature.
 * @return NOXTLS_RETURN_SUCCESS if valid, NOXTLS_RETURN_FAILED if invalid,
 *         or NOXTLS_RETURN_NOT_SUPPORTED to fall back to software verification.
 */
noxtls_return_t noxtls_ecdsa_verify_accel_port(const ecc_key_t *key,
                                               const uint8_t *hash,
                                               uint32_t hash_len,
                                               const ecdsa_signature_t *signature)
{
#if defined(ESP_PLATFORM) && defined(SOC_ECDSA_SUPPORTED) && SOC_ECDSA_SUPPORTED && \
    CONFIG_NOXTLS_ESP_HW_ECDSA
    uint8_t z_le[NOXTLS_ESP_ECDSA_MAX_BYTES];
    uint8_t r_le[NOXTLS_ESP_ECDSA_MAX_BYTES];
    uint8_t s_le[NOXTLS_ESP_ECDSA_MAX_BYTES];
    uint8_t qx_le[NOXTLS_ESP_ECDSA_MAX_BYTES];
    uint8_t qy_le[NOXTLS_ESP_ECDSA_MAX_BYTES];
    ecdsa_curve_t hw_curve = ECDSA_CURVE_SECP256R1;
    ecdsa_hal_config_t conf;
    uint32_t coord_len;
    int hw_rc;

    if(key == NULL || key->curve == NULL || hash == NULL || signature == NULL) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

#if NOXTLS_ESP_HAVE_ECDSA_LL && defined(ESP_IDF_VERSION) && \
    (ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(6, 0, 0))
    if(!ecdsa_ll_is_supported()) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
#endif

    coord_len = noxtls_esp_ecdsa_select_curve(key->curve, &hw_curve);
    if(coord_len == 0U ||
       hash_len != coord_len ||
       key->Q.size != coord_len ||
       (signature->size != 0U && signature->size != coord_len)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    noxtls_secure_zero(z_le, sizeof(z_le));
    noxtls_secure_zero(r_le, sizeof(r_le));
    noxtls_secure_zero(s_le, sizeof(s_le));
    noxtls_secure_zero(qx_le, sizeof(qx_le));
    noxtls_secure_zero(qy_le, sizeof(qy_le));

    noxtls_esp_ecdsa_reverse_copy(z_le, hash, coord_len);
    noxtls_esp_ecdsa_reverse_copy(r_le, signature->r, coord_len);
    noxtls_esp_ecdsa_reverse_copy(s_le, signature->s, coord_len);
    noxtls_esp_ecdsa_reverse_copy(qx_le, key->Q.x, coord_len);
    noxtls_esp_ecdsa_reverse_copy(qy_le, key->Q.y, coord_len);

    memset(&conf, 0, sizeof(conf));
    conf.mode = ECDSA_MODE_SIGN_VERIFY;
    conf.curve = hw_curve;
    conf.sha_mode = ECDSA_Z_USER_PROVIDED;

    noxtls_esp_ecdsa_acquire_hw();
    hw_rc = ecdsa_hal_verify_signature(&conf, z_le, r_le, s_le,
                                       qx_le, qy_le, (uint16_t)coord_len);
    noxtls_esp_ecdsa_release_hw();

    noxtls_secure_zero(z_le, sizeof(z_le));
    noxtls_secure_zero(r_le, sizeof(r_le));
    noxtls_secure_zero(s_le, sizeof(s_le));
    noxtls_secure_zero(qx_le, sizeof(qx_le));
    noxtls_secure_zero(qy_le, sizeof(qy_le));

    return (hw_rc == 0) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_FAILED;
#else
    (void)key;
    (void)hash;
    (void)hash_len;
    (void)signature;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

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
* File:    noxtls_esp32_bignum_mpi.c
* Summary: ESP-IDF hardware MPI for NoxTLS modular arithmetic (mod, mod_exp).
*
* Uses the ESP-IDF hardware MPI layer (esp_bignum / RSA-MPI peripheral) for
* modular math across ECC, RSA-1024/2048/3072/4096, and FFDHE sizes up to
* SOC_RSA_MAX_BIT_LEN. NoxTLS does not use mbedTLS for TLS or ECDSA logic.
*
* Compatible with both ESP-IDF v5.x (Mbed TLS 3.x) and ESP-IDF v6.x
* (Mbed TLS 4.x / TF-PSA-Crypto).
*
*
*****************************************************************************/

#include <stdint.h>
#include <string.h>

#include "noxtls_bn_platform.h"
#include "noxtls_common.h"
#include "noxtls_ct.h"

#include "noxtls_esp_hw_accel.h"

#if CONFIG_NOXTLS_ESP_HW_MPI

#include "esp_idf_version.h"
#include "soc/soc_caps.h"

#if defined(ESP_IDF_VERSION) && (ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(6, 0, 0))
#if defined(__has_include)
#if __has_include("mbedtls/bignum.h")
#include "mbedtls/bignum.h"
#else
#define MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#include "mbedtls/private/bignum.h"
#endif
#else
#include "mbedtls/bignum.h"
#endif
#else
#include "mbedtls/bignum.h"
#endif

#if defined(CONFIG_MBEDTLS_HARDWARE_MPI) && CONFIG_MBEDTLS_HARDWARE_MPI && \
    defined(SOC_RSA_MAX_BIT_LEN) && (SOC_RSA_MAX_BIT_LEN > 0)

#define NOXTLS_ESP_MPI_MAX_MOD_BYTES ((uint32_t)(SOC_RSA_MAX_BIT_LEN / 8U))

/*
 * Operands and results live in per-call mbedtls_mpi objects that are freed
 * (mbedtls_mpi_free zeroizes the limbs) on every exit. Nothing is shared
 * between calls or tasks, so no operand, reduction result or secret is
 * retained after the hook returns. ESP-IDF serializes the MPI peripheral
 * itself inside the mbedtls hardware MPI layer.
 */

/**
 * @brief Write an MPI into a fixed-length big-endian output buffer.
 *
 * @param[in]  mpi     The MPI value to serialize.
 * @param[out] out     Output buffer.
 * @param[in]  out_len Output length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code.
 */
static noxtls_return_t noxtls_esp_mpi_write_fixed(const mbedtls_mpi *mpi,
                                                  uint8_t *out,
                                                  uint32_t out_len)
{
    int rc;

    if(mpi == NULL || out == NULL || out_len == 0U) {
        return NOXTLS_RETURN_NULL;
    }

    if(mbedtls_mpi_size(mpi) > (size_t)out_len) {
        return NOXTLS_RETURN_FAILED;
    }

    memset(out, 0, (size_t)out_len);
    rc = mbedtls_mpi_write_binary(mpi, out, (size_t)out_len);
    if(rc != 0) {
        noxtls_secure_zero(out, (size_t)out_len);
        return NOXTLS_RETURN_FAILED;
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Hardware-accelerated modular reduction: result = a mod mod.
 *
 * Supports moduli up to SOC_RSA_MAX_BIT_LEN / 8 bytes and dividends up to
 * 2 * (SOC_RSA_MAX_BIT_LEN / 8) bytes; larger shapes decline to software.
 *
 * @param[out] result  Remainder buffer (mod_len bytes, big-endian).
 * @param[in]  a       Dividend (big-endian).
 * @param[in]  a_len   Dividend length in bytes.
 * @param[in]  mod     Modulus (big-endian).
 * @param[in]  mod_len Modulus length in bytes.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NOT_SUPPORTED, or an error code.
 */
static noxtls_return_t noxtls_esp_mpi_mod(uint8_t *result,
                                          const uint8_t *a,
                                          uint32_t a_len,
                                          const uint8_t *mod,
                                          uint32_t mod_len)
{
    mbedtls_mpi mpi_a;
    mbedtls_mpi mpi_m;
    mbedtls_mpi mpi_r;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(result == NULL || a == NULL || mod == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(mod_len == 0U || mod_len > NOXTLS_ESP_MPI_MAX_MOD_BYTES ||
       a_len == 0U || a_len > (NOXTLS_ESP_MPI_MAX_MOD_BYTES * 2U)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    mbedtls_mpi_init(&mpi_a);
    mbedtls_mpi_init(&mpi_m);
    mbedtls_mpi_init(&mpi_r);

    if((mbedtls_mpi_read_binary(&mpi_a, a, (size_t)a_len) == 0) &&
       (mbedtls_mpi_read_binary(&mpi_m, mod, (size_t)mod_len) == 0)) {
        if(mbedtls_mpi_cmp_int(&mpi_m, 0) <= 0) {
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
        } else if(mbedtls_mpi_mod_mpi(&mpi_r, &mpi_a, &mpi_m) == 0) {
            rc = noxtls_esp_mpi_write_fixed(&mpi_r, result, mod_len);
        }
    }

    mbedtls_mpi_free(&mpi_a);
    mbedtls_mpi_free(&mpi_m);
    mbedtls_mpi_free(&mpi_r);
    return rc;
}

/**
 * @brief Hardware-accelerated modular exponentiation: result = base^exp mod mod.
 *
 * Accelerates all odd moduli up to SOC_RSA_MAX_BIT_LEN bits (RSA-1024/2048/3072
 * on 3072-bit targets, up to RSA-4096 and FFDHE-4096 on 4096-bit targets such
 * as ESP32, ESP32-S2, ESP32-S3, ESP32-P4). Even moduli and oversized operands
 * return NOXTLS_RETURN_NOT_SUPPORTED so NoxTLS falls back to software.
 *
 * @param[out] result  Result buffer (mod_len bytes, big-endian).
 * @param[in]  base    Base (mod_len bytes, big-endian).
 * @param[in]  exp     Exponent (exp_len bytes, big-endian).
 * @param[in]  exp_len Exponent length in bytes.
 * @param[in]  mod     Modulus (mod_len bytes, big-endian).
 * @param[in]  mod_len Modulus length in bytes.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NOT_SUPPORTED, or an error code.
 */
static noxtls_return_t noxtls_esp_mpi_mod_exp(uint8_t *result,
                                              const uint8_t *base,
                                              const uint8_t *exp,
                                              uint32_t exp_len,
                                              const uint8_t *mod,
                                              uint32_t mod_len)
{
    mbedtls_mpi mpi_b;
    mbedtls_mpi mpi_e;
    mbedtls_mpi mpi_m;
    mbedtls_mpi mpi_r;
    int mrc;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(result == NULL || base == NULL || exp == NULL || mod == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(mod_len == 0U || exp_len == 0U || mod_len > NOXTLS_ESP_MPI_MAX_MOD_BYTES) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    /* ESP hardware MPI Montgomery exponentiation requires an odd modulus > 1. */
    if((mod[mod_len - 1U] & 1U) == 0U) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    mbedtls_mpi_init(&mpi_b);
    mbedtls_mpi_init(&mpi_e);
    mbedtls_mpi_init(&mpi_m);
    mbedtls_mpi_init(&mpi_r);

    if((mbedtls_mpi_read_binary(&mpi_b, base, (size_t)mod_len) == 0) &&
       (mbedtls_mpi_read_binary(&mpi_e, exp, (size_t)exp_len) == 0) &&
       (mbedtls_mpi_read_binary(&mpi_m, mod, (size_t)mod_len) == 0)) {
        if((mbedtls_mpi_cmp_int(&mpi_m, 1) <= 0) ||
           (mbedtls_mpi_bitlen(&mpi_e) > (size_t)SOC_RSA_MAX_BIT_LEN) ||
           (mbedtls_mpi_bitlen(&mpi_m) > (size_t)SOC_RSA_MAX_BIT_LEN)) {
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
        } else {
            mrc = 0;
            if(mbedtls_mpi_cmp_mpi(&mpi_b, &mpi_m) >= 0) {
                mrc = mbedtls_mpi_mod_mpi(&mpi_b, &mpi_b, &mpi_m);
            }
            if(mrc == 0) {
                mrc = mbedtls_mpi_exp_mod(&mpi_r, &mpi_b, &mpi_e, &mpi_m, NULL);
            }
            if(mrc == 0) {
                rc = noxtls_esp_mpi_write_fixed(&mpi_r, result, mod_len);
            } else if(mrc == MBEDTLS_ERR_MPI_NOT_ACCEPTABLE) {
                rc = NOXTLS_RETURN_NOT_SUPPORTED;
            }
        }
    }

    mbedtls_mpi_free(&mpi_b);
    mbedtls_mpi_free(&mpi_e);
    mbedtls_mpi_free(&mpi_m);
    mbedtls_mpi_free(&mpi_r);
    return rc;
}

/**
 * @brief The ESP hardware MPI operations table.
 */
static const noxtls_bn_platform_ops_t s_esp_bn_mpi_ops = {
    .mod = noxtls_esp_mpi_mod,
    .mod_exp = noxtls_esp_mpi_mod_exp,
};

/**
 * @brief Check if the ESP hardware MPI is compiled in.
 *
 * @return 1 if the ESP hardware MPI is compiled in, 0 otherwise.
 */
int noxtls_esp_hw_mpi_compiled_in(void)
{
    return 1;
}

/**
 * @brief Register the ESP hardware MPI hooks.
 */
void noxtls_esp_hw_mpi_register(void)
{
    noxtls_bn_platform_register(&s_esp_bn_mpi_ops);
}

#else /* !CONFIG_MBEDTLS_HARDWARE_MPI || !SOC_RSA_MAX_BIT_LEN */

/**
 * @brief Esp hw mpi compiled in.
 * @return Operation result or status value.
 */
int noxtls_esp_hw_mpi_compiled_in(void)
{
    return 0;
}

/**
 * @brief Esp hw mpi register.
 */
void noxtls_esp_hw_mpi_register(void)
{
    (void)0;
}

#endif /* CONFIG_MBEDTLS_HARDWARE_MPI && SOC_RSA_MAX_BIT_LEN */

#else /* !CONFIG_NOXTLS_ESP_HW_MPI */

/**
 * @brief Esp hw mpi compiled in.
 * @return Operation result or status value.
 */
int noxtls_esp_hw_mpi_compiled_in(void)
{
    return 0;
}

/**
 * @brief Esp hw mpi register.
 */
void noxtls_esp_hw_mpi_register(void)
{
    (void)0;
}

#endif

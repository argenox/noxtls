/* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial */
/* Minimal host mock of esp32s31_pka.h for unit-testing noxtls_esp32s31_port_ecc.c. */
#ifndef NOXTLS_UT_ESP32S31_PKA_H
#define NOXTLS_UT_ESP32S31_PKA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef int32_t noxdrv_ret_t;
#define NOXDRV_SUCCESS            ((noxdrv_ret_t)0)
#define NOXDRV_ERROR_FAILURE      ((noxdrv_ret_t)-1)
#define NOXDRV_ERROR_TIMEOUT      ((noxdrv_ret_t)-2)
#define NOXDRV_ERROR_BUSY         ((noxdrv_ret_t)-3)

#define ESP32S31_MPI_MAX_WORDS    128U

typedef enum
{
    ESP32S31_ECC_P192 = 0,
    ESP32S31_ECC_P256 = 1,
    ESP32S31_ECC_P384 = 2
} esp32s31_ecc_curve_t;

noxdrv_ret_t esp32s31_pka_init(void);
uint32_t esp32s31_ecc_curve_bytes(esp32s31_ecc_curve_t curve);
noxdrv_ret_t esp32s31_rsa_mod_exp(const uint8_t *x, const uint8_t *e, size_t e_len,
                                  const uint8_t *n, size_t n_len, uint8_t *out);
noxdrv_ret_t esp32s31_ecc_point_mul(esp32s31_ecc_curve_t curve, const uint8_t *scalar,
                                    const uint8_t *px, const uint8_t *py,
                                    uint8_t *rx, uint8_t *ry, bool verify);
noxdrv_ret_t esp32s31_ecdsa_sign(esp32s31_ecc_curve_t curve, const uint8_t *priv,
                                 const uint8_t *z, uint8_t *r, uint8_t *s, bool deterministic);
noxdrv_ret_t esp32s31_ecdsa_verify(esp32s31_ecc_curve_t curve, const uint8_t *z,
                                   const uint8_t *r, const uint8_t *s,
                                   const uint8_t *qx, const uint8_t *qy);

#endif /* NOXTLS_UT_ESP32S31_PKA_H */

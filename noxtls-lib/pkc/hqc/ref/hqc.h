/**
 * @file hqc.h
 * @brief Header file for hqc.c
 */

#ifndef HQC_HQC_H
#define HQC_HQC_H

#include <stdint.h>
#include "parameters.h"
#include "parsing.h"

static uint8_t hqc_pke_keygen(uint8_t *ek_pke, uint8_t *dk_pke, const uint8_t *seed, uint64_t *mul_scratch);
static void hqc_pke_encrypt(uint64_t *u, uint64_t *v, const uint8_t *ek_pke, const uint64_t *m, const uint8_t *theta, uint64_t *mul_scratch);
static uint8_t hqc_pke_decrypt(uint64_t *m, const uint8_t *dk_pke, const uint64_t *u, const uint64_t *v, uint64_t *mul_scratch);

#endif  // HQC_HQC_H

/**
 * @file parsing.h
 * @brief Header file for parsing.c
 */

#ifndef HQC_PARSING_H
#define HQC_PARSING_H

#include <stdint.h>
#include "parameters.h"

static uint8_t hqc_dk_pke_from_string(uint64_t *y, uint64_t *x, const uint8_t *dk_pke);
static void hqc_ek_pke_from_string(uint64_t *h, uint64_t *s, const uint8_t *ek_pke);

static void hqc_c_kem_to_string(uint8_t *ct, const uint64_t *u, const uint64_t *v, const uint8_t *salt);
static void hqc_c_kem_from_string(uint64_t *u, uint64_t *v, uint8_t *salt, const uint8_t *ct);

#endif  // HQC_PARSING_H

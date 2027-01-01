/**
 * @file vector.h
 * @brief Header file for vector.c
 */

#ifndef HQC_VECTOR_H
#define HQC_VECTOR_H

#include <stdint.h>
#include "symmetric.h"

static void vect_generate_random_support2(shake256_xof_ctx *ctx, uint32_t *support, uint16_t weight);
static void vect_write_support_to_vector(uint64_t *v, const uint32_t *support, uint16_t weight);
static uint8_t vect_sample_key_pair(shake256_xof_ctx *ctx, uint64_t *y, uint64_t *x);
static void vect_sample_fixed_weight2(shake256_xof_ctx *ctx, uint64_t *v, uint16_t weight);
static void vect_set_random(shake256_xof_ctx *ctx, uint64_t *v);

static void vect_add(uint64_t *o, const uint64_t *v1, const uint64_t *v2, uint32_t size);
static uint8_t vect_compare(const uint8_t *v1, const uint8_t *v2, uint32_t size);
static void vect_truncate(uint64_t *v);


#endif  // HQC_VECTOR_H

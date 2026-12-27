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
* File:    noxtls_ct.h
* Summary: Constant-time and secret-handling memory helpers
*
*****************************************************************************/

#ifndef NOXTLS_CT_H_
#define NOXTLS_CT_H_

#include <stddef.h>
#include <stdint.h>
#include "noxtls_config.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Compare two buffers in constant time.
 *
 * @details Every byte is read and the differences are accumulated, so the run time
 * depends on len only and not on where the buffers differ. The result carries no
 * ordering: do not use it to sort.
 * @param[in] a First buffer, len readable bytes. NULL makes the call return non-zero.
 * @param[in] b Second buffer, len readable bytes. NULL makes the call return non-zero.
 * @param[in] len Number of bytes to compare. Zero compares equal.
 * @return 0 when the buffers are equal over len bytes. Non-zero when they differ or
 *         when a or b is NULL.
 */
int noxtls_ct_memcmp(const void *a, const void *b, size_t len);

/**
 * @brief Test two buffers for equality in constant time.
 *
 * @param[in] a First buffer, len readable bytes.
 * @param[in] b Second buffer, len readable bytes.
 * @param[in] len Number of bytes to compare.
 * @return 1 when the buffers are equal over len bytes. 0 when they differ or when
 *         a or b is NULL.
 */
int noxtls_ct_equal(const void *a, const void *b, size_t len);

/**
 * @brief Compare two secret values (MACs, AEAD tags, Finished data, PSK binders).
 *
 * @details Always constant time: this function calls noxtls_ct_memcmp() in every
 * build, whatever side-channel profile is selected.
 * @param[in] a First buffer, len readable bytes.
 * @param[in] b Second buffer, len readable bytes.
 * @param[in] len Number of bytes to compare.
 * @return 0 when the buffers are equal over len bytes. Non-zero when they differ or
 *         when a or b is NULL.
 */
int noxtls_secret_memcmp(const void *a, const void *b, size_t len);

/**
 * @brief Overwrite a buffer with zeros in a way the compiler cannot remove.
 *
 * @details Use it to erase keys and other secrets before a buffer goes out of scope
 * or is freed. The bytes are written through a volatile pointer.
 * @param[out] ptr Buffer to clear, len writable bytes. NULL is a no-op.
 * @param[in] len Number of bytes to clear. Zero is a no-op.
 */
void noxtls_secure_zero(void *ptr, size_t len);

/**
 * @brief Copy bytes between two buffers that do not overlap, bounded by the destination capacity.
 *
 * @details Copies the smaller of n and dst_cap bytes. A destination that is too
 * small is truncated without an error, so check lengths first when truncation is
 * not acceptable. This is the string.h-free replacement for memcpy (MISRA C:2025
 * Rule 21.18). For overlapping buffers use noxtls_move_u8().
 * @param[out] dst Destination, dst_cap writable bytes. NULL is a no-op.
 * @param[in] dst_cap Capacity of dst in bytes. Zero is a no-op.
 * @param[in] src Source, at least the copied number of readable bytes. NULL is a no-op.
 * @param[in] n Number of bytes requested.
 */
void noxtls_copy_u8(uint8_t *dst, size_t dst_cap, const uint8_t *src, size_t n);

/**
 * @brief Fill a buffer with one byte value, bounded by the destination capacity.
 *
 * @details Writes fill_byte to the smaller of n and dst_cap bytes. This is the
 * string.h-free replacement for memset. To erase secrets use noxtls_secure_zero(),
 * which the compiler cannot remove.
 * @param[out] dst Destination, dst_cap writable bytes. NULL is a no-op.
 * @param[in] dst_cap Capacity of dst in bytes. Zero is a no-op.
 * @param[in] fill_byte Value written to each byte.
 * @param[in] n Number of bytes requested.
 */
void noxtls_fill_u8(uint8_t *dst, size_t dst_cap, uint8_t fill_byte, size_t n);

/**
 * @brief Move bytes between buffers that may overlap, bounded by the destination capacity.
 *
 * @details Moves the smaller of n and dst_cap bytes with memmove semantics: the copy
 * direction is chosen so an overlapping source is read before it is overwritten.
 * @param[out] dst Destination, dst_cap writable bytes. NULL is a no-op.
 * @param[in] dst_cap Capacity of dst in bytes. Zero is a no-op.
 * @param[in] src Source, at least the moved number of readable bytes. NULL is a no-op.
 * @param[in] n Number of bytes requested.
 */
void noxtls_move_u8(uint8_t *dst, size_t dst_cap, const uint8_t *src, size_t n);

/*
 * NUL-terminated uint8_t text helpers (avoid plain char / libc string APIs in MISRA TUs).
 */
/**
 * @brief Length of a NUL-terminated uint8_t string.
 *
 * @param[in] s NUL-terminated text. NULL is treated as an empty string.
 * @return Number of bytes before the terminating NUL. 0 when s is NULL.
 */
size_t noxtls_u8_strlen(const uint8_t *s);
/**
 * @brief Compare two NUL-terminated uint8_t strings (strcmp semantics, not constant time).
 *
 * @param[in] a First NUL-terminated string, or NULL.
 * @param[in] b Second NUL-terminated string, or NULL.
 * @return 0 when the strings are equal or a and b are the same pointer. A negative
 *         value when a sorts first or a is NULL. A positive value when b sorts first
 *         or b is NULL. Bytes compare as unsigned values.
 */
int noxtls_u8_strcmp(const uint8_t *a, const uint8_t *b);
/**
 * @brief Compare at most n bytes of two NUL-terminated uint8_t strings (strncmp semantics, not constant time).
 *
 * @param[in] a First NUL-terminated string, or NULL.
 * @param[in] b Second NUL-terminated string, or NULL.
 * @param[in] n Largest number of bytes to compare. Zero returns 0.
 * @return 0 when the first n bytes are equal, the strings are equal, or a and b are
 *         the same pointer. A negative value when a sorts first or a is NULL. A
 *         positive value when b sorts first or b is NULL.
 */
int noxtls_u8_strncmp(const uint8_t *a, const uint8_t *b, size_t n);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_CT_H_ */

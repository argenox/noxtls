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
* File:    asn1.h
* Summary: ASN1 DER parser and encoder definitions
*
*****************************************************************************/

/** @addtogroup noxtls_certs */
/** @{ */

#ifndef NOXTLS_ASN1_H
#define NOXTLS_ASN1_H

#include <stdint.h>
#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ASN1_TAG_EOC               0x00
#define ASN1_TAG_BOOLEAN           0x01
#define ASN1_TAG_INTEGER           0x02
#define ASN1_TAG_BITSTRING         0x03
#define ASN1_TAG_OCTET_STR         0x04
#define ASN1_TAG_NULL              0x05
#define ASN1_TAG_OBJ_IDENT         0x06
#define ASN1_TAG_OBJECT            0x07
#define ASN1_TAG_EXTERNAL          0x08
#define ASN1_TAG_REAL_FLOAT        0x09
#define ASN1_TAG_ENUMERATED        0x0A
#define ASN1_TAG_EMBEDDED          0x0B
#define ASN1_TAG_UTF8STRING        0x0C
#define ASN1_TAG_RELATIVE_OID      0x0D
#define ASN1_TAG_TIME              0x0E
#define ASN1_TAG_SEQUENCE          0x10
#define ASN1_TAG_SET               0x11
#define ASN1_TAG_IA5STRING         0x16
#define ASN1_TAG_PRINTABLESTRING   0x13
#define ASN1_TAG_BMPSTRING         0x1E

/* DER encoding: constructed SEQUENCE tag (0x30 = constructed | tag 16) */
#define ASN1_DER_TAG_SEQUENCE      0x30

/* Use bit-field extractors (also referenced so Rule 2.5 stays clean). */
#define GET_TAG_NUM(X)        ((X) & 0x1Fu)
#define GET_LENGTH(X)         ((X) & 0x7Fu)

/**
 * @brief Parse DER.
 *
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return Computed length or value, or 0 on error.
 */
uint32_t noxtls_parse_der(const uint8_t * data, uint32_t len);

/*
 * ASN.1 DER parse API.
 *
 * A cursor walks one level of a DER buffer. Every read checks the length against the end of the
 * cursor, accepts only definite minimal lengths and single-octet tags, and leaves the cursor
 * unchanged on failure. Returned pointers reference the caller's buffer; nothing is allocated.
 * Readers return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, or NOXTLS_RETURN_BAD_DATA.
 * Implemented in the X.509 module (noxtls_cert library).
 */
typedef struct
{
    const uint8_t *ptr;   /* next unread octet */
    const uint8_t *end;   /* one past the last octet of this level */
} noxtls_asn1_cursor_t;

/**
 * @brief Handle ASN.1 cursor Initialize.
 *
 * @param[in,out] cursor ASN.1 DER cursor.
 * @param[in] der Input data buffer.
 * @param[in] der_len Length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_asn1_cursor_init(noxtls_asn1_cursor_t *cursor, const uint8_t *der, uint32_t der_len);
/**
 * @brief Octets left at this level (0 when @p cursor is NULL or exhausted).
 *
 * @param[in] cursor ASN.1 DER cursor.
 * @return Computed length or value, or 0 on error.
 */
uint32_t noxtls_asn1_remaining(const noxtls_asn1_cursor_t *cursor);
/**
 * @brief Tag octet (class, constructed bit and number) of the next element, without consuming it.
 *
 * @param[in] cursor ASN.1 DER cursor.
 * @param[out] tag Tag.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_asn1_peek_tag(const noxtls_asn1_cursor_t *cursor, uint8_t *tag);
/**
 * @brief Next element of any tag; @p value / @p value_len are its contents.
 *
 * @param[in,out] cursor ASN.1 DER cursor.
 * @param[out] tag Tag.
 * @param[out] value Value.
 * @param[in,out] value_len Value length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_asn1_get_tlv(noxtls_asn1_cursor_t *cursor, uint8_t *tag,
                                    const uint8_t **value, uint32_t *value_len);
/**
 * @brief Next element, which must carry the tag octet @p expected_tag (e.g. 0xA0 for [0] EXPLICIT).
 *
 * @param[in,out] cursor ASN.1 DER cursor.
 * @param[in] expected_tag Expected tag.
 * @param[out] value Value.
 * @param[in,out] value_len Value length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_asn1_get_expected(noxtls_asn1_cursor_t *cursor, uint8_t expected_tag,
                                         const uint8_t **value, uint32_t *value_len);
/**
 * @brief Enter a SEQUENCE / SET: @p child covers its contents; iterate until noxtls_asn1_remaining() is 0.
 *
 * @param[in,out] cursor ASN.1 DER cursor.
 * @param[in,out] child Child ASN.1 DER cursor receiving nested contents.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_asn1_get_sequence(noxtls_asn1_cursor_t *cursor, noxtls_asn1_cursor_t *child);
/**
 * @brief Retrieve ASN.1 set.
 *
 * @param[in,out] cursor ASN.1 DER cursor.
 * @param[in,out] child Child ASN.1 DER cursor receiving nested contents.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_asn1_get_set(noxtls_asn1_cursor_t *cursor, noxtls_asn1_cursor_t *child);
/**
 * @brief INTEGER contents: big-endian two's complement, minimal (a positive value may start with 0x00).
 *
 * @param[in,out] cursor ASN.1 DER cursor.
 * @param[out] value Value.
 * @param[in,out] value_len Value length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_asn1_get_integer(noxtls_asn1_cursor_t *cursor, const uint8_t **value, uint32_t *value_len);
/**
 * @brief Non-negative INTEGER that fits 32 bits.
 *
 * @param[in,out] cursor ASN.1 DER cursor.
 * @param[in,out] value Value.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_asn1_get_uint32(noxtls_asn1_cursor_t *cursor, uint32_t *value);
/**
 * @brief Retrieve ASN.1 boolean.
 *
 * @param[in,out] cursor ASN.1 DER cursor.
 * @param[in,out] value Value.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_asn1_get_boolean(noxtls_asn1_cursor_t *cursor, int *value);
/**
 * @brief OBJECT IDENTIFIER contents (1..32 octets).
 *
 * @param[in,out] cursor ASN.1 DER cursor.
 * @param[out] oid OID.
 * @param[in,out] oid_len OID length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_asn1_get_oid(noxtls_asn1_cursor_t *cursor, const uint8_t **oid, uint32_t *oid_len);
/**
 * @brief BIT STRING: @p data excludes the unused-bits octet, whose value (0..7) goes to @p unused_bits.
 *
 * @param[in,out] cursor ASN.1 DER cursor.
 * @param[in,out] data Input data buffer.
 * @param[in,out] data_len Length of the buffer in bytes.
 * @param[in,out] unused_bits Unused bits.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_asn1_get_bit_string(noxtls_asn1_cursor_t *cursor, const uint8_t **data,
                                           uint32_t *data_len, uint8_t *unused_bits);
/**
 * @brief Retrieve ASN.1 octet string.
 *
 * @param[in,out] cursor ASN.1 DER cursor.
 * @param[in,out] data Input data buffer.
 * @param[in,out] data_len Length of the buffer in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_asn1_get_octet_string(noxtls_asn1_cursor_t *cursor, const uint8_t **data,
                                             uint32_t *data_len);
/**
 * @brief UTCTime or GeneralizedTime as seconds since the Unix epoch.
 *
 * @param[in,out] cursor ASN.1 DER cursor.
 * @param[in,out] epoch_seconds Epoch seconds.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_asn1_get_time(noxtls_asn1_cursor_t *cursor, int64_t *epoch_seconds);

/* ASN.1 DER encode API (for keys, certificates, etc.) */

/**
 * @brief Encode length in DER format into out. Returns bytes written (1 or 2-5), or 0 if length too large.
 *
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[in] len Length of the input data in bytes.
 * @return Computed length or value, or 0 on error.
 */
uint32_t noxtls_asn1_put_length(uint8_t *out, uint32_t out_max, uint32_t len);

/**
 * @brief Encode INTEGER from big-endian buffer. Skips leading zeros, adds 0x00 if high bit set. Returns bytes written, or 0 on error (buffer too small).
 *
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[in] int_be Int be.
 * @param[in] int_be_len Int be length.
 * @return Computed length or value, or 0 on error.
 */
uint32_t noxtls_asn1_put_integer(uint8_t *out, uint32_t out_max, const uint8_t *int_be, uint32_t int_be_len);

/**
 * @brief Encode SEQUENCE: write 0x30 + length + contents. Returns total bytes written, or 0 on error.
 *
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[in] contents Contents.
 * @param[in] contents_len Contents length.
 * @return Computed length or value, or 0 on error.
 */
uint32_t noxtls_asn1_put_sequence(uint8_t *out, uint32_t out_max, const uint8_t *contents, uint32_t contents_len);

/**
 * @brief Encode OBJECT IDENTIFIER from raw DER-encoded OID bytes. Returns bytes written, or 0 on error.
 *
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[in] oid_bytes OID bytes.
 * @param[in] oid_bytes_len OID bytes length.
 * @return Computed length or value, or 0 on error.
 */
uint32_t noxtls_asn1_put_oid_raw(uint8_t *out, uint32_t out_max, const uint8_t *oid_bytes, uint32_t oid_bytes_len);

/**
 * @brief Encode BIT STRING: tag 0x03, unused bits 0, then data. Returns bytes written, or 0 on error.
 *
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[in] data Input data buffer.
 * @param[in] data_len Length of the input data in bytes.
 * @return Computed length or value, or 0 on error.
 */
uint32_t noxtls_asn1_put_bit_string(uint8_t *out, uint32_t out_max, const uint8_t *data, uint32_t data_len);

/**
 * @brief Encode UTCTime (0x17): time_str must be "YYMMDDHHMMSSZ" (13 bytes). Returns bytes written, or 0 on error.
 *
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[in] time_str Time str.
 * @return Computed length or value, or 0 on error.
 */
uint32_t noxtls_asn1_put_utc_time(uint8_t *out, uint32_t out_max, const uint8_t *time_str);

/**
 * @brief Encode context-specific EXPLICIT tag [tag_no]: 0x80|0x20|tag_no, length, contents. Returns bytes written, or 0 on error.
 *
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[in] tag_no Tag no.
 * @param[in] contents Contents.
 * @param[in] contents_len Contents length.
 * @return Computed length or value, or 0 on error.
 */
uint32_t noxtls_asn1_put_explicit(uint8_t *out, uint32_t out_max, uint8_t tag_no, const uint8_t *contents, uint32_t contents_len);

/**
 * @brief Encode OCTET STRING (0x04): raw bytes. Returns bytes written, or 0 on error.
 *
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[in] data Input data buffer.
 * @param[in] data_len Length of the input data in bytes.
 * @return Computed length or value, or 0 on error.
 */
uint32_t noxtls_asn1_put_octet_string(uint8_t *out, uint32_t out_max, const uint8_t *data, uint32_t data_len);

/**
 * @brief Encode SET (0x31): same as SEQUENCE but tag 0x31. Returns bytes written, or 0 on error.
 *
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[in] contents Contents.
 * @param[in] contents_len Contents length.
 * @return Computed length or value, or 0 on error.
 */
uint32_t noxtls_asn1_put_set(uint8_t *out, uint32_t out_max, const uint8_t *contents, uint32_t contents_len);

/**
 * @brief Encode PrintableString (0x13): str is NUL-terminated. Returns bytes written, or 0 on error.
 *
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[in] str Str.
 * @return Computed length or value, or 0 on error.
 */
uint32_t noxtls_asn1_put_printable_string(uint8_t *out, uint32_t out_max, const uint8_t *str);

/**
 * @brief Encode IA5String (0x16): str is NUL-terminated. Returns bytes written, or 0 on error.
 *
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[in] str Str.
 * @return Computed length or value, or 0 on error.
 */
uint32_t noxtls_asn1_put_ia5_string(uint8_t *out, uint32_t out_max, const uint8_t *str);

#ifdef __cplusplus
}
#endif

#endif

/** @} */

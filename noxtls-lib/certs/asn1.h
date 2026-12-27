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
#define ASN1_TAG_EXTERNAL	       0x08
#define ASN1_TAG_REAL_FLOAT	       0x09
#define ASN1_TAG_ENUMERATED	       0x0A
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
 * @brief Walk a DER buffer and check that every TLV is well formed.
 *
 * @details Structural validation only: no value is decoded or returned. The pretty-printing of the
 *          decoded tree is compiled in only when NOXTLS_ASN1_DEBUG is enabled. Note that the return
 *          type is a plain integer status, not noxtls_return_t.
 *
 * @param[in] data DER bytes to check. Not modified and not retained.
 * @param[in] len Length of data in bytes.
 * @return 0 when every tag, length and nested value is consistent and the buffer is
 *         consumed exactly. 1 when data is NULL, len is 0, or a TLV is malformed or
 *         truncated.
 */
uint32_t noxtls_parse_der(const uint8_t * data, uint32_t len);

/* ASN.1 DER encode API (for keys, certificates, etc.) */

/**
 * @brief Encode a DER length field.
 *
 * @param[out] out Receives the length octets. Caller-allocated, out_max bytes; 5 bytes
 *         always suffice.
 * @param[in] out_max Capacity of out in bytes.
 * @param[in] len Length value to encode. Short form (1 byte) below 128, otherwise long form
 *         with 1 to 4 length octets.
 * @return Number of bytes written (1 to 5), or 0 when out is NULL or out_max is too small.
 */
uint32_t noxtls_asn1_put_length(uint8_t *out, uint32_t out_max, uint32_t len);

/**
 * @brief Encode a DER INTEGER (tag 0x02) from an unsigned big-endian value.
 *
 * @details Leading zero bytes are removed and a single 0x00 is prepended when the top bit of the
 *          first remaining byte is set, so the value always encodes as a non-negative minimal
 *          INTEGER. Worst-case output is int_be_len + 6 bytes.
 *
 * @param[out] out Output buffer, caller-allocated, out_max bytes.
 * @param[in] out_max Capacity of out in bytes.
 * @param[in] int_be Unsigned magnitude, big-endian, int_be_len bytes. Not retained.
 * @param[in] int_be_len Length of int_be in bytes. Must be 1 or more.
 * @return Number of bytes written to out, or 0 on error (NULL pointer, value too large or
 *         out_max too small). Nothing useful is in out when 0 is returned.
 */
uint32_t noxtls_asn1_put_integer(uint8_t *out, uint32_t out_max, const uint8_t *int_be, uint32_t int_be_len);

/**
 * @brief Wrap already-encoded contents in a DER SEQUENCE (tag 0x30).
 *
 * @details Output size is 1 tag byte, 1 to 5 length bytes and contents_len bytes.
 *
 * @param[out] out Output buffer, caller-allocated, out_max bytes. Must not overlap
 *         contents.
 * @param[in] out_max Capacity of out in bytes.
 * @param[in] contents Concatenated DER elements that form the SEQUENCE body. May be NULL
 *         only when contents_len is 0.
 * @param[in] contents_len Length of contents in bytes.
 * @return Number of bytes written to out, or 0 on error (NULL pointer, value too large or
 *         out_max too small). Nothing useful is in out when 0 is returned.
 */
uint32_t noxtls_asn1_put_sequence(uint8_t *out, uint32_t out_max, const uint8_t *contents, uint32_t contents_len);

/**
 * @brief Encode a DER OBJECT IDENTIFIER (tag 0x06) from its content octets.
 *
 * @param[out] out Output buffer, caller-allocated, out_max bytes.
 * @param[in] out_max Capacity of out in bytes.
 * @param[in] oid_bytes OID content octets (the base-128 encoded arcs, without tag and
 *         length), for example 2A 86 48 CE 3D 02 01 for id-ecPublicKey.
 * @param[in] oid_bytes_len Length of oid_bytes in bytes. Must be 1 or more.
 * @return Number of bytes written to out, or 0 on error (NULL pointer, value too large or
 *         out_max too small). Nothing useful is in out when 0 is returned.
 */
uint32_t noxtls_asn1_put_oid_raw(uint8_t *out, uint32_t out_max, const uint8_t *oid_bytes, uint32_t oid_bytes_len);

/**
 * @brief Encode a DER BIT STRING (tag 0x03) with zero unused bits.
 *
 * @details The encoder writes the unused-bits octet (0x00) followed by data. Output size is
 *          data_len + 1 plus the tag and length bytes.
 *
 * @param[out] out Output buffer, caller-allocated, out_max bytes.
 * @param[in] out_max Capacity of out in bytes.
 * @param[in] data Bit string payload, a whole number of bytes. May be NULL only when
 *         data_len is 0.
 * @param[in] data_len Length of data in bytes.
 * @return Number of bytes written to out, or 0 on error (NULL pointer, value too large or
 *         out_max too small). Nothing useful is in out when 0 is returned.
 */
uint32_t noxtls_asn1_put_bit_string(uint8_t *out, uint32_t out_max, const uint8_t *data, uint32_t data_len);

/**
 * @brief Encode a DER UTCTime (tag 0x17) from a text string.
 *
 * @param[out] out Output buffer, caller-allocated, out_max bytes.
 * @param[in] out_max Capacity of out in bytes.
 * @param[in] time_str NUL-terminated time text in the form YYMMDDHHMMSSZ (13 characters).
 *         The text is copied as is and is not validated; strings of 1 to 32 characters are
 *         accepted.
 * @return Number of bytes written to out, or 0 on error (NULL pointer, value too large or
 *         out_max too small). Nothing useful is in out when 0 is returned.
 */
uint32_t noxtls_asn1_put_utc_time(uint8_t *out, uint32_t out_max, const uint8_t *time_str);

/**
 * @brief Wrap contents in a context-specific constructed tag (EXPLICIT [tag_no]).
 *
 * @param[out] out Output buffer, caller-allocated, out_max bytes. Must not overlap
 *         contents.
 * @param[in] out_max Capacity of out in bytes.
 * @param[in] tag_no Context tag number, 0 to 30. The identifier octet written is 0xA0 plus
 *         tag_no.
 * @param[in] contents Encoded inner element. May be NULL only when contents_len is 0.
 * @param[in] contents_len Length of contents in bytes.
 * @return Number of bytes written to out, or 0 on error (NULL pointer, value too large or
 *         out_max too small). Nothing useful is in out when 0 is returned.
 */
uint32_t noxtls_asn1_put_explicit(uint8_t *out, uint32_t out_max, uint8_t tag_no, const uint8_t *contents, uint32_t contents_len);

/**
 * @brief Encode a DER OCTET STRING (tag 0x04).
 *
 * @param[out] out Output buffer, caller-allocated, out_max bytes.
 * @param[in] out_max Capacity of out in bytes.
 * @param[in] data Payload bytes. May be NULL only when data_len is 0.
 * @param[in] data_len Length of data in bytes.
 * @return Number of bytes written to out, or 0 on error (NULL pointer, value too large or
 *         out_max too small). Nothing useful is in out when 0 is returned.
 */
uint32_t noxtls_asn1_put_octet_string(uint8_t *out, uint32_t out_max, const uint8_t *data, uint32_t data_len);

/**
 * @brief Wrap already-encoded contents in a DER SET (tag 0x31).
 *
 * @param[out] out Output buffer, caller-allocated, out_max bytes. Must not overlap
 *         contents.
 * @param[in] out_max Capacity of out in bytes.
 * @param[in] contents Concatenated DER elements. The caller is responsible for DER SET
 *         ordering. May be NULL only when contents_len is 0.
 * @param[in] contents_len Length of contents in bytes.
 * @return Number of bytes written to out, or 0 on error (NULL pointer, value too large or
 *         out_max too small). Nothing useful is in out when 0 is returned.
 */
uint32_t noxtls_asn1_put_set(uint8_t *out, uint32_t out_max, const uint8_t *contents, uint32_t contents_len);

/**
 * @brief Encode a DER PrintableString (tag 0x13) from a C string.
 *
 * @param[out] out Output buffer, caller-allocated, out_max bytes.
 * @param[in] out_max Capacity of out in bytes.
 * @param[in] str NUL-terminated text, at most 65535 bytes. The character set is not
 *         checked: pass only PrintableString characters (letters, digits, space and ' ( ) +
 *         , - . / : = ?).
 * @return Number of bytes written to out, or 0 on error (NULL pointer, value too large or
 *         out_max too small). Nothing useful is in out when 0 is returned.
 */
uint32_t noxtls_asn1_put_printable_string(uint8_t *out, uint32_t out_max, const uint8_t *str);

/**
 * @brief Encode a DER IA5String (tag 0x16) from a C string.
 *
 * @param[out] out Output buffer, caller-allocated, out_max bytes.
 * @param[in] out_max Capacity of out in bytes.
 * @param[in] str NUL-terminated 7-bit ASCII text, at most 65535 bytes. The character set is
 *         not checked.
 * @return Number of bytes written to out, or 0 on error (NULL pointer, value too large or
 *         out_max too small). Nothing useful is in out when 0 is returned.
 */
uint32_t noxtls_asn1_put_ia5_string(uint8_t *out, uint32_t out_max, const uint8_t *str);

#ifdef __cplusplus
}
#endif

#endif

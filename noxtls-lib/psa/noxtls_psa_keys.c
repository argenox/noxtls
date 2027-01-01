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
* File:    noxtls_psa_keys.c
* Summary: PSA frontend: key formats, import, export, generate, copy, agreement
*
*****************************************************************************/

#include <stddef.h>
#include <stdint.h>

#include "noxtls_psa_internal.h"
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ECC && NOXTLS_FEATURE_ECDH
#include "pkc/ecdh/noxtls_ecdh.h"
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_X25519
#include "pkc/x25519/noxtls_x25519.h"
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_X448
#include "pkc/x448/noxtls_x448.h"
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ED25519
#include "pkc/ed25519/noxtls_ed25519.h"
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ED448
#include "pkc/ed448/noxtls_ed448.h"
#endif

/* ---- Curves ---------------------------------------------------------------- */

#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ECC
typedef struct
{
    psa_ecc_family_t family;
    uint16_t bits;
    uint8_t coord;
    ecc_curve_t curve;
} psa_i_curve_t;

static const psa_i_curve_t psa_i_curves[] = {
#if NOXTLS_ECC_ENABLE_SECP192R1
    { PSA_ECC_FAMILY_SECP_R1, 192U, 24U, NOXTLS_ECC_SECP192R1 },
#endif
#if NOXTLS_ECC_ENABLE_SECP224R1
    { PSA_ECC_FAMILY_SECP_R1, 224U, 28U, NOXTLS_ECC_SECP224R1 },
#endif
#if NOXTLS_ECC_ENABLE_SECP256R1
    { PSA_ECC_FAMILY_SECP_R1, 256U, 32U, NOXTLS_ECC_SECP256R1 },
#endif
#if NOXTLS_ECC_ENABLE_SECP384R1
    { PSA_ECC_FAMILY_SECP_R1, 384U, 48U, NOXTLS_ECC_SECP384R1 },
#endif
#if NOXTLS_ECC_ENABLE_SECP521R1
    { PSA_ECC_FAMILY_SECP_R1, 521U, 66U, NOXTLS_ECC_SECP521R1 },
#endif
#if NOXTLS_ECC_ENABLE_SECP192K1
    { PSA_ECC_FAMILY_SECP_K1, 192U, 24U, NOXTLS_ECC_SECP192K1 },
#endif
#if NOXTLS_ECC_ENABLE_SECP256K1
    { PSA_ECC_FAMILY_SECP_K1, 256U, 32U, NOXTLS_ECC_SECP256K1 },
#endif
#if NOXTLS_ECC_ENABLE_BP256R1
    { PSA_ECC_FAMILY_BRAINPOOL_P_R1, 256U, 32U, NOXTLS_ECC_BP256R1 },
#endif
#if NOXTLS_ECC_ENABLE_BP384R1
    { PSA_ECC_FAMILY_BRAINPOOL_P_R1, 384U, 48U, NOXTLS_ECC_BP384R1 },
#endif
#if NOXTLS_ECC_ENABLE_BP512R1
    { PSA_ECC_FAMILY_BRAINPOOL_P_R1, 512U, 64U, NOXTLS_ECC_BP512R1 },
#endif
    { 0U, 0U, 0U, NOXTLS_ECC_SECP256R1 }
};

int psa_i_curve(psa_ecc_family_t family, size_t bits, ecc_curve_t *curve, size_t *coord)
{
    int found = 0;
    size_t i = 0U;

    for(i = 0U; psa_i_curves[i].bits != 0U; i += 1U) {
        if((psa_i_curves[i].family == family) && ((size_t)psa_i_curves[i].bits == bits)) {
            *curve = psa_i_curves[i].curve;
            *coord = psa_i_curves[i].coord;
            found = 1;
        }
    }
    return found;
}

psa_status_t psa_i_ecc_load(const psa_i_slot_t *slot, ecc_key_t *key)
{
    ecc_curve_t curve = NOXTLS_ECC_SECP256R1;
    size_t coord = 0U;
    noxtls_return_t rc;

    noxtls_secure_zero(key, sizeof(*key));
    if(psa_i_curve(PSA_KEY_TYPE_ECC_GET_FAMILY(slot->attr.type), slot->attr.bits, &curve, &coord) == 0) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if(PSA_KEY_TYPE_IS_ECC_KEY_PAIR(slot->attr.type)) {
        rc = noxtls_ecc_key_import_private(key, curve, slot->data, (uint32_t)slot->data_length);
    } else {
        rc = noxtls_ecc_key_init(key, curve);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            noxtls_copy_u8(key->Q.x, sizeof(key->Q.x), &slot->data[1], coord);
            noxtls_copy_u8(key->Q.y, sizeof(key->Q.y), &slot->data[1U + coord], coord);
            rc = noxtls_ecc_point_validate_public(&key->Q, key->curve);
        }
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_ecc_key_free(key);
    }
    return psa_i_status(rc);
}
#endif /* NOXTLS_FEATURE_ECC */

/* Sizes of the Montgomery and twisted Edwards keys that are compiled in; 0 if not. */
static size_t psa_i_raw_curve_length(psa_ecc_family_t family, size_t bits)
{
    size_t length = 0U;

#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_X25519
    if((family == PSA_ECC_FAMILY_MONTGOMERY) && (bits == 255U)) {
        length = 32U;
    }
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_X448
    if((family == PSA_ECC_FAMILY_MONTGOMERY) && (bits == 448U)) {
        length = 56U;
    }
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ED25519
    if((family == PSA_ECC_FAMILY_TWISTED_EDWARDS) && (bits == 255U)) {
        length = 32U;
    }
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ED448
    if((family == PSA_ECC_FAMILY_TWISTED_EDWARDS) && (bits == 448U)) {
        length = 57U;
    }
#endif
    (void)family;
    (void)bits;
    return length;
}

/* ---- RSA: DER RSAPublicKey / RSAPrivateKey (RFC 8017 A.1) ------------------ */

#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_RSA
typedef struct
{
    const uint8_t *value; /* magnitude without leading zeros */
    size_t length;
} psa_i_int_t;

/* Read one DER tag-length header; *pos advances to the content. */
static int psa_i_der_header(const uint8_t *der, size_t der_length, size_t *pos, uint8_t tag,
                            size_t *length)
{
    size_t p = *pos;
    size_t len = 0U;

    if((p >= der_length) || (der[p] != tag) || ((der_length - p) < 2U)) {
        return 0;
    }
    p += 1U;
    if(der[p] < 0x80U) {
        len = der[p];
        p += 1U;
    } else if((der[p] == 0x81U) && ((der_length - p) >= 2U) && (der[p + 1U] >= 0x80U)) {
        len = der[p + 1U];
        p += 2U;
    } else if((der[p] == 0x82U) && ((der_length - p) >= 3U) && (der[p + 1U] != 0U)) {
        len = ((size_t)der[p + 1U] << 8) | der[p + 2U];
        p += 3U;
    } else {
        /* indefinite, non-minimal or longer than any supported key */
        return 0;
    }
    if(len > (der_length - p)) {
        return 0;
    }
    *pos = p;
    *length = len;
    return 1;
}

/* Read a non-negative, minimally encoded INTEGER. */
static int psa_i_der_int(const uint8_t *der, size_t der_length, size_t *pos, psa_i_int_t *out)
{
    size_t length = 0U;
    const uint8_t *value;

    if((psa_i_der_header(der, der_length, pos, 0x02U, &length) == 0) || (length == 0U)) {
        return 0;
    }
    value = &der[*pos];
    if((value[0] & 0x80U) != 0U) {
        return 0;
    }
    *pos += length;
    if((value[0] == 0U) && (length > 1U)) {
        if((value[1] & 0x80U) == 0U) {
            return 0;
        }
        value = &value[1];
        length -= 1U;
    }
    out->value = value;
    out->length = length;
    return 1;
}

/* Parse the INTEGER sequence; count is 2 (public) or 9 (private, with version 0). */
static int psa_i_rsa_parse(const uint8_t *data, size_t data_length, psa_i_int_t *ints, size_t count)
{
    size_t pos = 0U;
    size_t length = 0U;
    size_t i = 0U;

    if((psa_i_der_header(data, data_length, &pos, 0x30U, &length) == 0) ||
       ((pos + length) != data_length)) {
        return 0;
    }
    for(i = 0U; i < count; i += 1U) {
        if(psa_i_der_int(data, data_length, &pos, &ints[i]) == 0) {
            return 0;
        }
    }
    return (pos == data_length) ? 1 : 0;
}

/* Right-align an integer into a fixed-size big-endian buffer. */
static void psa_i_pad(uint8_t *out, size_t out_length, const psa_i_int_t *in)
{
    noxtls_secure_zero(out, out_length);
    noxtls_copy_u8(&out[out_length - in->length], in->length, in->value, in->length);
}

psa_status_t psa_i_rsa_load(psa_key_type_t type, const uint8_t *data, size_t data_length,
                            rsa_key_t *key)
{
    psa_i_int_t ints[9];
    const psa_i_int_t *n;
    const psa_i_int_t *e;
    const int is_private = (type == PSA_KEY_TYPE_RSA_KEY_PAIR) ? 1 : 0;
    size_t key_bytes;
    size_t i = 0U;
    noxtls_return_t rc;

    noxtls_secure_zero(key, sizeof(*key));
    if(psa_i_rsa_parse(data, data_length, ints, (is_private != 0) ? 9U : 2U) == 0) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if((is_private != 0) && ((ints[0].length != 1U) || (ints[0].value[0] != 0U))) {
        return PSA_ERROR_NOT_SUPPORTED; /* multi-prime keys */
    }
    n = &ints[(is_private != 0) ? 1 : 0];
    e = &ints[(is_private != 0) ? 2 : 1];
    key_bytes = n->length;
    /* noxtls_rsa supports modulus sizes that are a multiple of 16 bits. */
    if((key_bytes < (RSA_MIN_KEY_SIZE / 8U)) || (key_bytes > (RSA_MAX_KEY_SIZE / 8U)) ||
       ((key_bytes % 2U) != 0U) || ((n->value[0] & 0x80U) == 0U)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if((e->length > NOXTLS_RSA_MAX_PUBEXP_BYTES) || ((e->value[e->length - 1U] & 1U) == 0U) ||
       ((e->length == 1U) && (e->value[0] < 3U)) || ((n->value[key_bytes - 1U] & 1U) == 0U)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if(is_private == 0) {
        rc = noxtls_rsa_key_init_public(key, (rsa_key_size_t)(key_bytes * 8U), n->value,
                                        (uint32_t)n->length, e->value, (uint32_t)e->length);
        return psa_i_status(rc);
    }

    if(ints[3].length > key_bytes) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    for(i = 4U; i < 9U; i += 1U) {
        if(ints[i].length > (key_bytes / 2U)) {
            return PSA_ERROR_NOT_SUPPORTED; /* unbalanced primes */
        }
    }
    rc = noxtls_rsa_key_init(key, (rsa_key_size_t)(key_bytes * 8U));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return psa_i_status(rc);
    }
    psa_i_pad(key->n, key_bytes, n);
    psa_i_pad(key->e, key_bytes, e);
    psa_i_pad(key->d, key_bytes, &ints[3]);
    psa_i_pad(key->p, key_bytes / 2U, &ints[4]);
    psa_i_pad(key->q, key_bytes / 2U, &ints[5]);
    psa_i_pad(key->dp, key_bytes / 2U, &ints[6]);
    psa_i_pad(key->dq, key_bytes / 2U, &ints[7]);
    psa_i_pad(key->qi, key_bytes / 2U, &ints[8]);
    return PSA_SUCCESS;
}

/* Append an INTEGER at *pos when out is not NULL; returns the encoded size. */
static size_t psa_i_der_put_int(uint8_t *out, size_t *pos, const uint8_t *value, size_t length)
{
    size_t skip = 0U;
    size_t content;
    size_t header;
    size_t pad;

    while((skip < (length - 1U)) && (value[skip] == 0U)) {
        skip += 1U;
    }
    pad = ((value[skip] & 0x80U) != 0U) ? 1U : 0U;
    content = (length - skip) + pad;
    header = (content < 0x80U) ? 2U : ((content <= 0xFFU) ? 3U : 4U);
    if(out != NULL) {
        size_t p = *pos;

        out[p] = 0x02U;
        p += 1U;
        if(content >= 0x80U) {
            out[p] = (content <= 0xFFU) ? 0x81U : 0x82U;
            p += 1U;
            if(content > 0xFFU) {
                out[p] = (uint8_t)(content >> 8);
                p += 1U;
            }
        }
        out[p] = (uint8_t)content;
        p += 1U;
        if(pad != 0U) {
            out[p] = 0U;
            p += 1U;
        }
        noxtls_copy_u8(&out[p], length - skip, &value[skip], length - skip);
        *pos = p + (length - skip);
    }
    return header + content;
}

static psa_status_t psa_i_rsa_write(const uint8_t *const *values, const size_t *lengths,
                                    size_t count, uint8_t *data, size_t data_size,
                                    size_t *data_length)
{
    size_t body = 0U;
    size_t total;
    size_t header;
    size_t pos = 0U;
    size_t i = 0U;

    for(i = 0U; i < count; i += 1U) {
        body += psa_i_der_put_int(NULL, NULL, values[i], lengths[i]);
    }
    header = (body < 0x80U) ? 2U : ((body <= 0xFFU) ? 3U : 4U);
    total = header + body;
    if(total > data_size) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }
    data[pos] = 0x30U;
    pos += 1U;
    if(body >= 0x80U) {
        data[pos] = (body <= 0xFFU) ? 0x81U : 0x82U;
        pos += 1U;
        if(body > 0xFFU) {
            data[pos] = (uint8_t)(body >> 8);
            pos += 1U;
        }
    }
    data[pos] = (uint8_t)body;
    pos += 1U;
    for(i = 0U; i < count; i += 1U) {
        (void)psa_i_der_put_int(data, &pos, values[i], lengths[i]);
    }
    *data_length = total;
    return PSA_SUCCESS;
}

psa_status_t psa_i_rsa_write_public(const rsa_key_t *key, uint8_t *data, size_t data_size,
                                    size_t *data_length)
{
    const uint8_t *values[2];
    size_t lengths[2];

    values[0] = key->n;
    lengths[0] = key->key_bytes;
    values[1] = key->e;
    lengths[1] = ((key->e_len != 0U) && (key->e_len <= key->key_bytes)) ? key->e_len : key->key_bytes;
    return psa_i_rsa_write(values, lengths, 2U, data, data_size, data_length);
}

psa_status_t psa_i_rsa_write_private(const rsa_key_t *key, uint8_t *data, size_t data_size,
                                     size_t *data_length)
{
    static const uint8_t version[1] = { 0U };
    const size_t half = key->key_bytes / 2U;
    const uint8_t *values[9];
    size_t lengths[9];

    values[0] = version; lengths[0] = 1U;
    values[1] = key->n;  lengths[1] = key->key_bytes;
    values[2] = key->e;
    lengths[2] = ((key->e_len != 0U) && (key->e_len <= key->key_bytes)) ? key->e_len : key->key_bytes;
    values[3] = key->d;  lengths[3] = key->key_bytes;
    values[4] = key->p;  lengths[4] = half;
    values[5] = key->q;  lengths[5] = half;
    values[6] = key->dp; lengths[6] = half;
    values[7] = key->dq; lengths[7] = half;
    values[8] = key->qi; lengths[8] = half;
    return psa_i_rsa_write(values, lengths, 9U, data, data_size, data_length);
}
#endif /* NOXTLS_FEATURE_RSA */

/* ---- Import ---------------------------------------------------------------- */

static psa_status_t psa_i_check_unstructured(psa_key_type_t type, size_t data_length)
{
    psa_status_t status = PSA_SUCCESS;

    if((data_length == 0U) || (data_length > PSA_I_MAX_KEY_DATA)) {
        return (data_length == 0U) ? PSA_ERROR_INVALID_ARGUMENT : PSA_ERROR_NOT_SUPPORTED;
    }
    switch(type) {
        case PSA_KEY_TYPE_RAW_DATA:
        case PSA_KEY_TYPE_HMAC:
        case PSA_KEY_TYPE_DERIVE:
        case PSA_KEY_TYPE_PASSWORD:
        case PSA_KEY_TYPE_PASSWORD_HASH:
        case PSA_KEY_TYPE_PEPPER:
            break;
#if NOXTLS_FEATURE_ARIA
        case PSA_KEY_TYPE_ARIA:
#endif
#if NOXTLS_FEATURE_CAMELLIA
        case PSA_KEY_TYPE_CAMELLIA:
#endif
        case PSA_KEY_TYPE_AES:
            if((data_length != 16U) && (data_length != 24U) && (data_length != 32U)) {
                status = PSA_ERROR_INVALID_ARGUMENT;
            }
            break;
        case PSA_KEY_TYPE_CHACHA20:
            if(data_length != 32U) {
                status = PSA_ERROR_INVALID_ARGUMENT;
            }
            break;
        default:
            status = PSA_ERROR_NOT_SUPPORTED;
            break;
    }
    return status;
}

psa_status_t psa_i_check_key(psa_key_attributes_t *attributes, const uint8_t *data,
                             size_t data_length)
{
    const psa_key_type_t type = attributes->type;
    size_t bits = 0U;
    psa_status_t status = PSA_ERROR_NOT_SUPPORTED;

    if(PSA_KEY_TYPE_IS_UNSTRUCTURED(type)) {
        status = psa_i_check_unstructured(type, data_length);
        bits = PSA_BYTES_TO_BITS(data_length);
    }
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_RSA
    else if((type == PSA_KEY_TYPE_RSA_KEY_PAIR) || (type == PSA_KEY_TYPE_RSA_PUBLIC_KEY)) {
        rsa_key_t key;

        status = psa_i_rsa_load(type, data, data_length, &key);
        if(status == PSA_SUCCESS) {
            bits = key.key_size;
            (void)noxtls_rsa_key_free(&key);
        }
    }
#endif
    else if(PSA_KEY_TYPE_IS_ECC(type)) {
        const psa_ecc_family_t family = PSA_KEY_TYPE_ECC_GET_FAMILY(type);

        if((family == PSA_ECC_FAMILY_MONTGOMERY) || (family == PSA_ECC_FAMILY_TWISTED_EDWARDS)) {
            /* The length names the curve; private and public keys are raw strings. */
            if(family == PSA_ECC_FAMILY_MONTGOMERY) {
                bits = (data_length == 32U) ? 255U : ((data_length == 56U) ? 448U : 0U);
            } else {
                bits = (data_length == 32U) ? 255U : ((data_length == 57U) ? 448U : 0U);
            }
            if(bits == 0U) {
                status = PSA_ERROR_INVALID_ARGUMENT;
            } else if(psa_i_raw_curve_length(family, bits) != data_length) {
                status = PSA_ERROR_NOT_SUPPORTED;
            } else {
                status = PSA_SUCCESS;
            }
        }
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ECC
        else {
            ecc_curve_t curve = NOXTLS_ECC_SECP256R1;
            size_t coord = 0U;
            psa_i_slot_t probe;

            /* bits may be 0: derive it from the length of the encoding. */
            bits = attributes->bits;
            if(bits == 0U) {
                coord = PSA_KEY_TYPE_IS_PUBLIC_KEY(type) ? ((data_length - 1U) / 2U) : data_length;
                bits = (coord == 66U) ? 521U : (coord * 8U);
            }
            if(psa_i_curve(family, bits, &curve, &coord) == 0) {
                status = PSA_ERROR_NOT_SUPPORTED;
            } else if(PSA_KEY_TYPE_IS_PUBLIC_KEY(type) ?
                      ((data_length != ((2U * coord) + 1U)) || (data[0] != 0x04U)) :
                      (data_length != coord)) {
                status = PSA_ERROR_INVALID_ARGUMENT;
            } else {
                ecc_key_t key;

                /* Range check of the scalar, or on-curve check of the point. */
                probe.attr = *attributes;
                probe.attr.bits = bits;
                probe.data = (uint8_t *)NOXTLS_CALLOC(data_length, 1U);
                probe.data_length = data_length;
                if(probe.data == NULL) {
                    status = PSA_ERROR_INSUFFICIENT_MEMORY;
                } else {
                    noxtls_copy_u8(probe.data, data_length, data, data_length);
                    status = psa_i_ecc_load(&probe, &key);
                    if(status == PSA_SUCCESS) {
                        (void)noxtls_ecc_key_free(&key);
                    } else if(status != PSA_ERROR_INSUFFICIENT_MEMORY) {
                        status = PSA_ERROR_INVALID_ARGUMENT;
                    } else {
                        /* keep the memory error */
                    }
                    noxtls_secure_zero(probe.data, data_length);
                    noxtls_free(probe.data);
                }
            }
        }
#endif
    } else {
        status = PSA_ERROR_NOT_SUPPORTED;
    }

    if((status == PSA_SUCCESS) && (attributes->bits != 0U) && (attributes->bits != bits)) {
        status = PSA_ERROR_INVALID_ARGUMENT;
    }
    if(status == PSA_SUCCESS) {
        attributes->bits = bits;
    }
    return status;
}

psa_status_t psa_import_key(const psa_key_attributes_t *attributes,
                            const uint8_t *data, size_t data_length, psa_key_id_t *key)
{
    psa_key_attributes_t attr;
    psa_status_t status;

    if(key == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *key = PSA_KEY_ID_NULL;
    status = psa_i_ready();
    if(status != PSA_SUCCESS) {
        return status;
    }
    if((attributes == NULL) || (data == NULL) || (data_length == 0U)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    attr = *attributes;
    status = psa_i_check_key(&attr, data, data_length);
    if(status == PSA_SUCCESS) {
        status = psa_i_store(&attr, data, data_length, key);
    }
    return status;
}

/* ---- Generate -------------------------------------------------------------- */

static psa_status_t psa_i_generate_data(const psa_key_attributes_t *attributes, uint8_t *data,
                                        size_t *data_length)
{
    const psa_key_type_t type = attributes->type;
    const size_t bits = attributes->bits;
    psa_status_t status = PSA_ERROR_NOT_SUPPORTED;

    if(PSA_KEY_TYPE_IS_UNSTRUCTURED(type)) {
        if((bits == 0U) || ((bits % 8U) != 0U) || (bits > (PSA_I_MAX_KEY_DATA * 8U))) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        *data_length = bits / 8U;
        status = psa_i_check_unstructured(type, *data_length);
        if(status == PSA_SUCCESS) {
            status = psa_i_random(data, *data_length);
        }
    }
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_RSA
    else if(type == PSA_KEY_TYPE_RSA_KEY_PAIR) {
        rsa_key_t key;

        if((bits < RSA_MIN_KEY_SIZE) || (bits > RSA_MAX_KEY_SIZE) || ((bits % 16U) != 0U)) {
            return PSA_ERROR_NOT_SUPPORTED;
        }
        noxtls_secure_zero(&key, sizeof(key));
        status = psa_i_status(noxtls_rsa_key_generate(&key, (rsa_key_size_t)bits));
        if(status == PSA_SUCCESS) {
            status = psa_i_rsa_write_private(&key, data, PSA_I_MAX_KEY_DATA, data_length);
        }
        (void)noxtls_rsa_key_free(&key);
    }
#endif
    else if(PSA_KEY_TYPE_IS_ECC_KEY_PAIR(type)) {
        const psa_ecc_family_t family = PSA_KEY_TYPE_ECC_GET_FAMILY(type);
        const size_t raw_length = psa_i_raw_curve_length(family, bits);

        if(raw_length != 0U) {
            uint8_t public_key[57];
            noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_X25519
            if((family == PSA_ECC_FAMILY_MONTGOMERY) && (raw_length == 32U)) {
                rc = noxtls_x25519_generate_key(data, public_key);
            }
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_X448
            if((family == PSA_ECC_FAMILY_MONTGOMERY) && (raw_length == 56U)) {
                rc = noxtls_x448_generate_key(data, public_key);
            }
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ED25519
            if((family == PSA_ECC_FAMILY_TWISTED_EDWARDS) && (raw_length == 32U)) {
                rc = noxtls_ed25519_generate_key(data, public_key);
            }
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ED448
            if((family == PSA_ECC_FAMILY_TWISTED_EDWARDS) && (raw_length == 57U)) {
                rc = noxtls_ed448_generate_key(data, public_key);
            }
#endif
            *data_length = raw_length;
            (void)public_key;
            status = psa_i_status(rc);
        }
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ECC
        else {
            ecc_curve_t curve = NOXTLS_ECC_SECP256R1;
            size_t coord = 0U;

            if(psa_i_curve(family, bits, &curve, &coord) != 0) {
                ecc_key_t key;

                noxtls_secure_zero(&key, sizeof(key));
                status = psa_i_status(noxtls_ecc_key_generate(&key, curve));
                if(status == PSA_SUCCESS) {
                    noxtls_copy_u8(data, PSA_I_MAX_KEY_DATA, key.d, coord);
                    *data_length = coord;
                }
                (void)noxtls_ecc_key_free(&key);
            }
        }
#endif
    } else if(PSA_KEY_TYPE_IS_PUBLIC_KEY(type)) {
        status = PSA_ERROR_INVALID_ARGUMENT;
    } else {
        status = PSA_ERROR_NOT_SUPPORTED;
    }
    return status;
}

psa_status_t psa_generate_key(const psa_key_attributes_t *attributes, psa_key_id_t *key)
{
    uint8_t *data;
    size_t data_length = 0U;
    psa_status_t status;

    if(key == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *key = PSA_KEY_ID_NULL;
    status = psa_i_ready();
    if(status != PSA_SUCCESS) {
        return status;
    }
    if(attributes == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    data = (uint8_t *)NOXTLS_CALLOC(PSA_I_MAX_KEY_DATA, 1U);
    if(data == NULL) {
        return PSA_ERROR_INSUFFICIENT_MEMORY;
    }
    status = psa_i_generate_data(attributes, data, &data_length);
    if(status == PSA_SUCCESS) {
        status = psa_i_store(attributes, data, data_length, key);
    }
    noxtls_secure_zero(data, PSA_I_MAX_KEY_DATA);
    noxtls_free(data);
    return status;
}

/* ---- Copy and export ------------------------------------------------------- */

/* Intersection of two algorithm policies; PSA_ALG_NONE when incompatible. */
static psa_algorithm_t psa_i_intersect(psa_algorithm_t a, psa_algorithm_t b, psa_key_type_t type)
{
    psa_algorithm_t result = PSA_ALG_NONE;

    if(a == b) {
        result = a;
    } else if(psa_i_policy_permits(a, type, b) != 0) {
        result = b;
    } else if(psa_i_policy_permits(b, type, a) != 0) {
        result = a;
    } else {
        /* PSA_ALG_NONE when the policies are incompatible */
        result = psa_i_stricter_minimum(a, b, type);
    }
    return result;
}

psa_status_t psa_copy_key(psa_key_id_t source_key, const psa_key_attributes_t *attributes,
                          psa_key_id_t *target_key)
{
    const psa_i_slot_t *source = NULL;
    psa_key_attributes_t attr;
    uint8_t *data;
    size_t data_length;
    psa_status_t status;

    if(target_key == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *target_key = PSA_KEY_ID_NULL;
    if(attributes == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    status = psa_i_get_key(source_key, PSA_KEY_USAGE_COPY, PSA_ALG_NONE, &source);
    if(status != PSA_SUCCESS) {
        return status;
    }
    if(((attributes->type != PSA_KEY_TYPE_NONE) && (attributes->type != source->attr.type)) ||
       ((attributes->bits != 0U) && (attributes->bits != source->attr.bits))) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    attr = *attributes;
    attr.type = source->attr.type;
    attr.bits = source->attr.bits;
    attr.usage = attributes->usage & source->attr.usage;
    attr.alg = psa_i_intersect(attributes->alg, source->attr.alg, source->attr.type);
    if((attr.alg == PSA_ALG_NONE) && (attributes->alg != PSA_ALG_NONE) &&
       (source->attr.alg != PSA_ALG_NONE)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    /* Copy the material first: storing may evict the source slot. */
    data_length = source->data_length;
    data = (uint8_t *)NOXTLS_CALLOC(data_length, 1U);
    if(data == NULL) {
        return PSA_ERROR_INSUFFICIENT_MEMORY;
    }
    noxtls_copy_u8(data, data_length, source->data, data_length);
    status = psa_i_store(&attr, data, data_length, target_key);
    noxtls_secure_zero(data, data_length);
    noxtls_free(data);
    return status;
}

psa_status_t psa_export_key(psa_key_id_t key, uint8_t *data, size_t data_size, size_t *data_length)
{
    const psa_i_slot_t *slot = NULL;
    psa_status_t status;
    psa_key_attributes_t attr;

    if(data_length == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *data_length = 0U;
    status = psa_get_key_attributes(key, &attr);
    if(status != PSA_SUCCESS) {
        return status;
    }
    /* Public keys can always be exported. */
    status = psa_i_get_key(key, PSA_KEY_TYPE_IS_PUBLIC_KEY(attr.type) ? 0U : PSA_KEY_USAGE_EXPORT,
                           PSA_ALG_NONE, &slot);
    if(status != PSA_SUCCESS) {
        return status;
    }
    if((data == NULL) || (slot->data_length > data_size)) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }
    noxtls_copy_u8(data, data_size, slot->data, slot->data_length);
    *data_length = slot->data_length;
    return PSA_SUCCESS;
}

psa_status_t psa_export_public_key(psa_key_id_t key, uint8_t *data, size_t data_size,
                                   size_t *data_length)
{
    const psa_i_slot_t *slot = NULL;
    psa_status_t status;

    if(data_length == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *data_length = 0U;
    status = psa_i_get_key(key, 0U, PSA_ALG_NONE, &slot);
    if(status != PSA_SUCCESS) {
        return status;
    }
    if(!PSA_KEY_TYPE_IS_ASYMMETRIC(slot->attr.type)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if(data == NULL) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }
    if(PSA_KEY_TYPE_IS_PUBLIC_KEY(slot->attr.type)) {
        if(slot->data_length > data_size) {
            return PSA_ERROR_BUFFER_TOO_SMALL;
        }
        noxtls_copy_u8(data, data_size, slot->data, slot->data_length);
        *data_length = slot->data_length;
        return PSA_SUCCESS;
    }

    status = PSA_ERROR_NOT_SUPPORTED;
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_RSA
    if(slot->attr.type == PSA_KEY_TYPE_RSA_KEY_PAIR) {
        rsa_key_t rsa;

        status = psa_i_rsa_load(slot->attr.type, slot->data, slot->data_length, &rsa);
        if(status == PSA_SUCCESS) {
            status = psa_i_rsa_write_public(&rsa, data, data_size, data_length);
            (void)noxtls_rsa_key_free(&rsa);
        }
    }
#endif
    if(PSA_KEY_TYPE_IS_ECC_KEY_PAIR(slot->attr.type)) {
        const psa_ecc_family_t family = PSA_KEY_TYPE_ECC_GET_FAMILY(slot->attr.type);
        const size_t raw_length = psa_i_raw_curve_length(family, slot->attr.bits);

        if(raw_length != 0U) {
            noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

            if(raw_length > data_size) {
                return PSA_ERROR_BUFFER_TOO_SMALL;
            }
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_X25519
            if((family == PSA_ECC_FAMILY_MONTGOMERY) && (raw_length == 32U)) {
                rc = noxtls_x25519_public_key(slot->data, data);
            }
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_X448
            if((family == PSA_ECC_FAMILY_MONTGOMERY) && (raw_length == 56U)) {
                rc = noxtls_x448_public_key(slot->data, data);
            }
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ED25519
            if((family == PSA_ECC_FAMILY_TWISTED_EDWARDS) && (raw_length == 32U)) {
                rc = noxtls_ed25519_public_key(slot->data, data);
            }
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ED448
            if((family == PSA_ECC_FAMILY_TWISTED_EDWARDS) && (raw_length == 57U)) {
                rc = noxtls_ed448_public_key(slot->data, data);
            }
#endif
            if(rc == NOXTLS_RETURN_SUCCESS) {
                *data_length = raw_length;
            }
            status = psa_i_status(rc);
        }
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ECC
        else {
            ecc_key_t ecc;

            status = psa_i_ecc_load(slot, &ecc);
            if(status == PSA_SUCCESS) {
                const size_t coord = ecc.curve->size;

                if(((2U * coord) + 1U) > data_size) {
                    status = PSA_ERROR_BUFFER_TOO_SMALL;
                } else {
                    data[0] = 0x04U;
                    noxtls_copy_u8(&data[1], coord, ecc.Q.x, coord);
                    noxtls_copy_u8(&data[1U + coord], coord, ecc.Q.y, coord);
                    *data_length = (2U * coord) + 1U;
                }
                (void)noxtls_ecc_key_free(&ecc);
            }
        }
#endif
    }
    return status;
}

/* ---- Raw key agreement ----------------------------------------------------- */

psa_status_t psa_i_agree(const psa_i_slot_t *slot, const uint8_t *peer_key, size_t peer_key_length,
                         uint8_t *output, size_t output_size, size_t *output_length)
{
    psa_ecc_family_t family;
    size_t raw_length;
    psa_status_t status = PSA_ERROR_NOT_SUPPORTED;

    *output_length = 0U;
    if(!PSA_KEY_TYPE_IS_ECC_KEY_PAIR(slot->attr.type)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if((peer_key == NULL) || (output == NULL)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    family = PSA_KEY_TYPE_ECC_GET_FAMILY(slot->attr.type);
    if(family == PSA_ECC_FAMILY_TWISTED_EDWARDS) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    raw_length = psa_i_raw_curve_length(family, slot->attr.bits);
    if(raw_length != 0U) {
        noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

        if(peer_key_length != raw_length) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        if(output_size < raw_length) {
            return PSA_ERROR_BUFFER_TOO_SMALL;
        }
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_X25519
        if(raw_length == 32U) {
            rc = noxtls_x25519_shared_secret(slot->data, peer_key, output);
        }
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_X448
        if(raw_length == 56U) {
            rc = noxtls_x448_shared_secret(slot->data, peer_key, output);
        }
#endif
        if(rc == NOXTLS_RETURN_SUCCESS) {
            *output_length = raw_length;
        }
        return psa_i_status(rc);
    }
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ECC && NOXTLS_FEATURE_ECDH
    {
        ecc_key_t key;
        ecc_point_t peer;

        status = psa_i_ecc_load(slot, &key);
        if(status != PSA_SUCCESS) {
            return status;
        }
        {
            const size_t coord = key.curve->size;
            uint32_t secret_length = (uint32_t)coord;

            if((peer_key_length != ((2U * coord) + 1U)) || (peer_key[0] != 0x04U)) {
                status = PSA_ERROR_INVALID_ARGUMENT;
            } else if(output_size < coord) {
                status = PSA_ERROR_BUFFER_TOO_SMALL;
            } else {
                (void)noxtls_ecc_point_init(&peer, (uint32_t)coord);
                noxtls_copy_u8(peer.x, sizeof(peer.x), &peer_key[1], coord);
                noxtls_copy_u8(peer.y, sizeof(peer.y), &peer_key[1U + coord], coord);
                int reject = (noxtls_ecc_point_validate_public(&peer, key.curve) != NOXTLS_RETURN_SUCCESS) ? 1 : 0;
                if(reject == 0) {
                    reject = (noxtls_ecdh_compute_shared_secret(&key, &peer, output, &secret_length) !=
                              NOXTLS_RETURN_SUCCESS) ? 1 : 0;
                }
                if(reject != 0) {
                    noxtls_secure_zero(output, coord);
                    status = PSA_ERROR_INVALID_ARGUMENT;
                } else {
                    *output_length = secret_length;
                }
            }
        }
        (void)noxtls_ecc_key_free(&key);
    }
#endif
    return status;
}

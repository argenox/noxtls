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
* File:    ca_commands.h
* Summary: certgen ca/crl commands and shared X.509 extension/serial helpers
*
*****************************************************************************/

#ifndef CERTGEN_CA_COMMANDS_H_
#define CERTGEN_CA_COMMANDS_H_

#include <stdint.h>
#include "noxtls_config.h"
#include "noxtls-lib/certs/noxtls_x509.h"

/** "certgen ca": sign a PKCS#10 request. Returns the process exit code. */
int certgen_cmd_ca(int argc, uint8_t **argv);
/** "certgen crl": write a CRL. Returns the process exit code. */
int certgen_cmd_crl(int argc, uint8_t **argv);

/**
 * Generate a 16-byte positive canonical CSPRNG serial number via noxtls_drbg_get_entropy().
 * Returns 16 on success, 0 on failure.
 */
uint32_t certgen_serial_random(uint8_t out[20]);

/**
 * Parse a serial number from text into big-endian bytes suitable for DER INTEGER (1..20 octets,
 * positive, RFC 5280 compliant). When @p force_hex is non-zero, input is parsed as hex (optional
 * 0x prefix). Otherwise 0x-prefixed or a-f/A-F strings are parsed as hex and pure decimal strings
 * are parsed as unsigned decimal. Returns byte length (1..20) or 0 on error.
 */
uint32_t certgen_serial_parse(const char *text, int force_hex, uint8_t out[20]);

#if NOXTLS_HAVE_CERT_WRITE

#define CERTGEN_EXT_SAN_MAX      32U
#define CERTGEN_EXT_SAN_BUF_MAX  256U

/** Caller-owned storage for building noxtls_x509_extensions_t from CLI flags. */
typedef struct
{
    noxtls_x509_extensions_t ext;
    noxtls_x509_general_name_t san_entries[CERTGEN_EXT_SAN_MAX];
    uint8_t san_storage[CERTGEN_EXT_SAN_MAX][CERTGEN_EXT_SAN_BUF_MAX];
    int has_any;
    int has_basic_constraints;
    int has_key_usage;
    int has_ext_key_usage;
    int has_san;
} certgen_ext_builder_t;

void certgen_ext_builder_init(certgen_ext_builder_t *b);
int certgen_ext_add_addext(certgen_ext_builder_t *b, const char *spec);
int certgen_ext_add_san(certgen_ext_builder_t *b, const char *val, int allow_bare);
int certgen_ext_set_ca(certgen_ext_builder_t *b, int is_ca);
int certgen_ext_set_pathlen(certgen_ext_builder_t *b, long pathlen);
int certgen_ext_add_ku(certgen_ext_builder_t *b, const char *val);
int certgen_ext_add_eku(certgen_ext_builder_t *b, const char *val);
int certgen_ext_add_dns_san(certgen_ext_builder_t *b, const uint8_t *dns, uint32_t dns_len);

#endif /* NOXTLS_HAVE_CERT_WRITE */

#endif /* CERTGEN_CA_COMMANDS_H_ */

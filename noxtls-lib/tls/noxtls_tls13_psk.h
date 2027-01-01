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
* File:    noxtls_tls13_psk.h
* Summary: TLS 1.3 PSK and ECDHE-PSK key exchange
*
* This module provides TLS 1.3 Pre-Shared Key (PSK) and ECDHE-PSK
* functionality: binder computation, ticket store, and resumption PSK derivation.
*
*****************************************************************************/

#ifndef NOXTLS_TLS13_PSK_H_
#define NOXTLS_TLS13_PSK_H_

#include <stdint.h>
#include "noxtls_common.h"
#include "noxtls_tls_common.h"
#include "noxtls_tls13.h"
#include "mdigest/noxtls_hash.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Ticket/session store constants */
#define TLS13_PSK_TICKET_ID_LEN    16U
/** Bound the process-global cache to the application's actual session budget
 * (NOXTLS_TLS13_PSK_TICKET_STORE_MAX; server role only, 0 = no store).
 * Every provider/consumer must use the same build-wide configuration. */
#ifndef TLS13_PSK_TICKET_STORE_MAX
#if NOXTLS_FEATURE_TLS_SERVER
#define TLS13_PSK_TICKET_STORE_MAX NOXTLS_TLS13_PSK_TICKET_STORE_MAX
#else
#define TLS13_PSK_TICKET_STORE_MAX 0U
#endif
#endif
#if TLS13_PSK_TICKET_STORE_MAX > 64U
#error "TLS13 PSK ticket store supports 0..64 entries"
#endif
#define TLS13_PSK_TICKET_NONCE_MAX 32U
/** Nonce length of the tickets this server issues. */
#define TLS13_PSK_SERVER_NONCE_LEN 16U
/** Largest resumption PSK (SHA-384 hash length). */
#define TLS13_PSK_RESUMPTION_PSK_MAX 48U
/** Length of the server-configuration binding digest stored with each ticket (SHA-256). */
#define TLS13_PSK_TICKET_BINDING_LEN 32U
/** RFC 8446 4.6.1: servers MUST NOT use a ticket lifetime above seven days. */
#define TLS13_PSK_TICKET_LIFETIME_MAX 604800U

/**
 * Maximum number of PSK identities accepted in one ClientHello. Keeping this
 * small bounds pre-authentication parsing and the per-connection view table.
 * Applications may override it in noxtls_config.h or with a compiler define.
 */
#ifndef NOXTLS_TLS13_PSK_MAX_IDENTITIES
#define NOXTLS_TLS13_PSK_MAX_IDENTITIES 8U
#endif
#if (NOXTLS_TLS13_PSK_MAX_IDENTITIES < 1U) || (NOXTLS_TLS13_PSK_MAX_IDENTITIES > 64U)
#error "TLS 1.3 ClientHello PSK identity limit must be in the range 1..64"
#endif

/* Ticket store (server-side session cache for resumption) */
typedef struct
{
    uint8_t ticket_id[TLS13_PSK_TICKET_ID_LEN];
    uint8_t resumption_psk[TLS13_PSK_RESUMPTION_PSK_MAX];
    uint8_t resumption_psk_len;
    uint8_t ticket_nonce[TLS13_PSK_SERVER_NONCE_LEN];
    uint8_t ticket_nonce_len;
    uint32_t ticket_age_add;
    uint16_t cipher_suite;
    /** Server configuration, SNI and ALPN the ticket was issued under (see tls13 binding). */
    uint8_t binding[TLS13_PSK_TICKET_BINDING_LEN];
    /** Advertised ticket_lifetime in seconds (capped at TLS13_PSK_TICKET_LIFETIME_MAX). */
    uint32_t lifetime;
    /** Unix seconds at issuance, or -1 when no clock was available (ticket is then single-use). */
    int64_t issued_at;
    /** Even: entry stable; odd: being rewritten (readers discard what they copied). */
    volatile uint32_t generation;
} psk_ticket_entry_t;

#if TLS13_PSK_TICKET_STORE_MAX > 0U
typedef struct
{
    psk_ticket_entry_t entries[TLS13_PSK_TICKET_STORE_MAX];
    uint32_t next_index;
} psk_ticket_store_t;
#endif

/** Copy of a validated ticket store entry, owned by the caller (wipe after use). */
typedef struct
{
    uint8_t resumption_psk[TLS13_PSK_RESUMPTION_PSK_MAX];
    uint8_t resumption_psk_len;
    uint8_t ticket_nonce[TLS13_PSK_SERVER_NONCE_LEN];
    uint8_t ticket_nonce_len;
    uint32_t ticket_age_add;
    uint16_t cipher_suite;
    /** Non-zero when the ticket must be removed once used (no clock at issuance or now). */
    uint8_t single_use;
} tls13_psk_ticket_t;

/**
 * @brief Check if a PSK key exchange mode is present in the extension data.
 *
 * @param[in] data PSK_KEY_EXCHANGE_MODES extension payload (length byte + list)
 * @param[in] len Length of data
 * @param[in] mode TLS13_PSK_KE_MODE_PSK_KE (0) or TLS13_PSK_KE_MODE_PSK_DHE_KE (1)
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int noxtls_tls13_psk_mode_offered(const uint8_t *data, uint16_t len, uint8_t mode);

/** Validated offsets for one identity and its corresponding binder. */
typedef struct
{
    uint32_t identity_offset;
    uint32_t binder_offset;
    uint16_t identity_len;
    uint16_t binder_len;
} tls13_psk_clienthello_entry_t;

/** Bounded, validated view of a ClientHello pre_shared_key extension. */
typedef struct
{
    tls13_psk_clienthello_entry_t entries[NOXTLS_TLS13_PSK_MAX_IDENTITIES];
    uint16_t count;
} tls13_psk_clienthello_t;

/**
 * @brief Parse and validate a ClientHello pre_shared_key extension once.
 *
 * @param[in] client_hello Full ClientHello handshake message
 * @param[in] client_hello_len Length of client_hello
 * @param[in,out] parsed Output identity/binder pairs
 * @return SUCCESS on a valid extension, BAD_DATA on malformed or over-limit input, FAILED when the extension is absent, or NULL for bad pointers
 */
noxtls_return_t tls13_psk_parse_clienthello(const uint8_t *client_hello,
                                            uint32_t client_hello_len,
                                            tls13_psk_clienthello_t *parsed);

/**
 * @brief Find pre_shared_key extension and return binder offset/length for an identity index.
 *
 * @param[in] client_hello Full ClientHello (including record if applicable)
 * @param[in] client_hello_len Length of client_hello
 * @param[in] identity_index Which identity (0 = first)
 * @param[in,out] binder_offset Output: offset of binder in client_hello
 * @param[in,out] binder_len Output: length of binder
 * @param[in,out] selected_identity Output: set to identity_index on success
 * @param[out] identity_out Optional: buffer to copy identity; may be NULL
 * @param[in,out] identity_out_len Optional: in/out identity length
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_psk_find_clienthello_binder(const uint8_t *client_hello,
                                                  uint32_t client_hello_len,
                                                  uint16_t identity_index,
                                                  uint32_t *binder_offset,
                                                  uint16_t *binder_len,
                                                  uint16_t *selected_identity,
                                                  uint8_t *identity_out,
                                                  uint16_t *identity_out_len);

/*
 * The KDF calls below take @p dtls: 0 uses the TLS 1.3 HKDF label prefix "tls13 ", 1 the
 * DTLS 1.3 prefix "dtls13" (RFC 9147 Section 5.9, which applies to every
 * HKDF-Expand-Label of DTLS 1.3, binders and resumption included).
 */

/**
 * @brief Compute resumption binder (RFC 8446 4.2.11.2). early_secret = HKDF-Extract(0, resumption_psk); binder_key = Derive-Secret(early_secret, "res binder", "")
 *
 * @param[in] hash_algo Hash algorithm identifier.
 * @param[in] dtls DTLS.
 * @param[in] resumption_psk Resumption PSK.
 * @param[in] psk_len PSK length.
 * @param[in] ticket_nonce Ticket nonce.
 * @param[in] ticket_nonce_len Ticket nonce length.
 * @param[in] client_hello Client hello.
 * @param[in] client_hello_len Client hello length.
 * @param[in] binder_offset Binder offset.
 * @param[in] binder_len Binder length.
 * @param[out] out_binder Out binder.
 * @param[in] transcript_prefix Transcript prefix.
 * @param[in] transcript_prefix_len Transcript prefix length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_psk_compute_resumption_binder(noxtls_hash_algos_t hash_algo,
                                                    uint8_t dtls,
                                                    const uint8_t *resumption_psk,
                                                    uint8_t psk_len,
                                                    const uint8_t *ticket_nonce,
                                                    uint8_t ticket_nonce_len,
                                                    const uint8_t *client_hello,
                                                    uint32_t client_hello_len,
                                                    uint32_t binder_offset,
                                                    uint16_t binder_len,
                                                    uint8_t *out_binder,
                                                    const uint8_t *transcript_prefix,
                                                    uint32_t transcript_prefix_len);

/**
 * @brief Compute external PSK binder (label "ext binder").
 *
 * @param[in] hash_algo Hash algorithm identifier.
 * @param[in] dtls DTLS.
 * @param[in] psk PSK.
 * @param[in] psk_len PSK length.
 * @param[in] client_hello Client hello.
 * @param[in] client_hello_len Client hello length.
 * @param[in] binder_offset Binder offset.
 * @param[in] binder_len Binder length.
 * @param[out] out_binder Out binder.
 * @param[in] transcript_prefix Transcript prefix.
 * @param[in] transcript_prefix_len Transcript prefix length.
 * @param[in,out] fail_step_out Fail step out.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_psk_compute_external_binder(noxtls_hash_algos_t hash_algo,
                                                  uint8_t dtls,
                                                  const uint8_t *psk,
                                                  uint16_t psk_len,
                                                  const uint8_t *client_hello,
                                                  uint32_t client_hello_len,
                                                  uint32_t binder_offset,
                                                  uint16_t binder_len,
                                                  uint8_t *out_binder,
                                                  const uint8_t *transcript_prefix,
                                                  uint32_t transcript_prefix_len,
                                                  const uint8_t **fail_step_out);

/**
 * @brief Add a session ticket to the server-side store (for lookup when client resumes). Expired entries are swept first; a free or expired slot is preferred, else the oldest is overwritten. @p binding is the issuing server's configuration digest (TLS13_PSK_TICKET_BINDING_LEN bytes) and @p lifetime the advertised ticket_lifetime.
 *
 * @param[in] ticket_id Ticket id.
 * @param[in] id_len Id length.
 * @param[in] resumption_psk Resumption PSK.
 * @param[in] psk_len PSK length.
 * @param[in] ticket_nonce Ticket nonce.
 * @param[in] nonce_len Nonce length.
 * @param[in] ticket_age_add Ticket age add.
 * @param[in] cipher_suite TLS cipher suite identifier.
 * @param[in] binding Binding.
 * @param[in] lifetime Lifetime.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_psk_ticket_store_add(const uint8_t *ticket_id,
                                           uint8_t id_len,
                                           const uint8_t *resumption_psk,
                                           uint8_t psk_len,
                                           const uint8_t *ticket_nonce,
                                           uint8_t nonce_len,
                                           uint32_t ticket_age_add,
                                           uint16_t cipher_suite,
                                           const uint8_t *binding,
                                           uint32_t lifetime);

/**
 * @brief Look up a ticket by ID and copy it out in one step.
 *
 * Succeeds only when the entry exists, was not being rewritten while it was copied, carries a
 * non-empty PSK, was issued under @p binding, and is within its lifetime (expired entries are
 * wiped). On failure @p out is wiped.
 *
 * @param[in] ticket_id Ticket id.
 * @param[in] id_len Id length.
 * @param[in] binding Binding.
 * @param[out] out Output buffer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_psk_ticket_store_get(const uint8_t *ticket_id,
                                           uint32_t id_len,
                                           const uint8_t *binding,
                                           tls13_psk_ticket_t *out);

/**
 * @brief Remove (wipe) a ticket by ID, for example after a single-use ticket has been accepted.
 *
 * @param[in] ticket_id Ticket id.
 * @param[in] id_len Id length.
 */
void tls13_psk_ticket_store_remove(const uint8_t *ticket_id, uint32_t id_len);

/**
 * @brief Derive resumption_psk from master_secret and ticket_nonce (RFC 8446 4.6.1).
 *
 * @param[in] hash_algo Hash algorithm identifier.
 * @param[in] dtls DTLS.
 * @param[in] hash_len Hash length.
 * @param[in] master_secret Master secret.
 * @param[in] handshake_transcript Handshake transcript.
 * @param[in] handshake_transcript_len Handshake transcript length.
 * @param[in] ticket_nonce Ticket nonce.
 * @param[in] ticket_nonce_len Ticket nonce length.
 * @param[in,out] resumption_psk Resumption PSK.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_psk_derive_resumption_psk(noxtls_hash_algos_t hash_algo,
                                                uint8_t dtls,
                                                uint32_t hash_len,
                                                const uint8_t *master_secret,
                                                const uint8_t *handshake_transcript,
                                                uint32_t handshake_transcript_len,
                                                const uint8_t *ticket_nonce,
                                                uint32_t ticket_nonce_len,
                                                uint8_t *resumption_psk);

/**
 * @brief Derive resumption_psk from resumption_master_secret and ticket_nonce (RFC 8446 4.6.1): HKDF-Expand-Label(resumption_master_secret, "resumption", ticket_nonce, Hash.length).
 *
 * @param[in] hash_algo Hash algorithm identifier.
 * @param[in] dtls DTLS.
 * @param[in] hash_len Hash length.
 * @param[in] resumption_master_secret Resumption master secret.
 * @param[in] ticket_nonce Ticket nonce.
 * @param[in] ticket_nonce_len Ticket nonce length.
 * @param[in,out] resumption_psk Resumption PSK.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_psk_derive_resumption_psk_from_rms(noxtls_hash_algos_t hash_algo,
                                                         uint8_t dtls,
                                                         uint32_t hash_len,
                                                         const uint8_t *resumption_master_secret,
                                                         const uint8_t *ticket_nonce,
                                                         uint32_t ticket_nonce_len,
                                                         uint8_t *resumption_psk);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_TLS13_PSK_H_ */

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
* File:    noxtls_tls_ticket.h
* Summary: TLS server session tickets, ticket keys and session cache callbacks
*
*****************************************************************************/

/**
 * @defgroup noxtls_tls_ticket TLS server session state
 * @brief Stateless session tickets (RFC 5077 section 4 format) with key rotation, and
 *        application session cache callbacks, for TLS 1.2 and TLS 1.3 servers.
 */

#ifndef NOXTLS_TLS_TICKET_H_
#define NOXTLS_TLS_TICKET_H_

#include <stdint.h>

#include "noxtls_common.h"
#include "noxtls_config.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Encoded server session state: fixed layout, see noxtls_tls_ticket.c. */
#define NOXTLS_TLS_SERVER_STATE_LEN      185U
/** AEAD envelope added around a sealed buffer: nonce and tag. */
#define NOXTLS_TLS_SEAL_OVERHEAD         28U
#define NOXTLS_TLS_TICKET_KEY_NAME_LEN   16U
#define NOXTLS_TLS_TICKET_KEY_LEN        32U
/** Length of a stateless ticket: key name, nonce, encrypted state and tag. */
#define NOXTLS_TLS_STATELESS_TICKET_LEN  (NOXTLS_TLS_TICKET_KEY_NAME_LEN + NOXTLS_TLS_SERVER_STATE_LEN + \
                                          NOXTLS_TLS_SEAL_OVERHEAD)

#if NOXTLS_FEATURE_TLS_STATELESS_TICKETS
/** A ticket protection key. The name is sent in clear in every ticket and selects the key. */
typedef struct
{
    uint8_t name[NOXTLS_TLS_TICKET_KEY_NAME_LEN];
    uint8_t key[NOXTLS_TLS_TICKET_KEY_LEN]; /* Secret: use a random key, never a password. */
} noxtls_tls_ticket_key_t;

/**
 * @brief Application supplier of the ticket keys.
 *
 * Called for every ticket issued or opened, from any thread that runs a server handshake.
 *
 * The limits of noxtls_tls_ticket_set_key_limits() apply to these keys. The library counts
 * the tickets and the age of the current key from the first time this process sees its name;
 * once a limit is reached it issues no ticket until the callback returns a new current key
 * (handshakes go on, with a stored session or none). Return a new name and key each time you
 * rotate, never an earlier one. The previous key is accepted for
 * NOXTLS_TLS_TICKET_PREVIOUS_KEY_GRACE_S after the new current key is first seen.
 *
 * @param[in] user_data Value given to noxtls_tls_ticket_set_key_callback().
 * @param[out] current Key that protects new tickets.
 * @param[out] previous Key still accepted for older tickets.
 * @param[out] has_previous Set non-zero when @p previous was filled.
 * @return NOXTLS_RETURN_SUCCESS; anything else issues and accepts no ticket.
 */
typedef noxtls_return_t (*noxtls_tls_ticket_key_cb_t)(void *user_data, noxtls_tls_ticket_key_t *current,
                                                      noxtls_tls_ticket_key_t *previous, int *has_previous);

/**
 * @brief Supply ticket keys from the application (shared by several servers, for example).
 *
 * Call before the first handshake. NULL restores the built-in keys: a random key generated
 * on first use and rotated by noxtls_tls_ticket_rotate_key().
 *
 * @param[in] callback Callback.
 * @param[in,out] user_data User data.
 */
void noxtls_tls_ticket_set_key_callback(noxtls_tls_ticket_key_cb_t callback, void *user_data);

/**
 * @brief Rotate the built-in ticket key: the current key becomes the previous one.
 *
 * Tickets of the replaced key stay valid until the next rotation, and at most
 * NOXTLS_TLS_TICKET_PREVIOUS_KEY_GRACE_S after it stopped issuing.
 *
 * A random key (NULL) belongs to the library, which also rotates it when it reaches the
 * ticket count or age limit. A key given here is rotated only by the application: once it
 * reaches a limit no ticket is issued with it. Giving the current key again changes nothing.
 *
 * @param[in] new_key The new key, or NULL to generate a random one.
 * @return NOXTLS_RETURN_SUCCESS or NOXTLS_RETURN_FAILED (random generation).
 */
noxtls_return_t noxtls_tls_ticket_rotate_key(const noxtls_tls_ticket_key_t *new_key);

/**
 * @brief Limit the use of each ticket key.
 *
 * The count is per process: servers that share a key add up, so divide the limit among them.
 *
 * @param[in] max_tickets Tickets sealed with one key, at most 2^30; 0 for NOXTLS_TLS_TICKET_KEY_MAX_TICKETS.
 * @param[in] max_age_s Seconds during which a key protects new tickets; 0 for NOXTLS_TLS_TICKET_KEY_MAX_AGE_S.
 * @return NOXTLS_RETURN_SUCCESS or NOXTLS_RETURN_INVALID_PARAM.
 */
noxtls_return_t noxtls_tls_ticket_set_key_limits(uint32_t max_tickets, uint32_t max_age_s);

/**
 * @brief Wipe the built-in ticket keys: every ticket issued with them falls back to a full handshake.
 */
void noxtls_tls_ticket_keys_clear(void);
#endif /* NOXTLS_FEATURE_TLS_STATELESS_TICKETS */

#if NOXTLS_FEATURE_TLS_SESSION_CACHE_CALLBACKS
/** What a session cache entry holds. */
typedef uint32_t noxtls_tls_cache_type_t;
#define NOXTLS_TLS_CACHE_TLS12_SESSION_ID ((noxtls_tls_cache_type_t)1U)
#define NOXTLS_TLS_CACHE_TLS12_TICKET     ((noxtls_tls_cache_type_t)2U) /**< Stateful RFC 5077 ticket. */
/** Stateful TLS 1.3 ticket: entries are used once. */
#define NOXTLS_TLS_CACHE_TLS13_PSK        ((noxtls_tls_cache_type_t)3U)

/** Largest value a session cache is asked to store. */
#define NOXTLS_TLS_SESSION_CACHE_VALUE_MAX NOXTLS_TLS_SERVER_STATE_LEN

/**
 * @brief Application session cache.
 *
 * Values hold the session secret in clear: protect and wipe them like keys. The callbacks
 * run on any thread that runs a server handshake; the application provides its own locking.
 * The library checks expiry and the server configuration of every value it reads back.
 */
typedef struct
{
    /** Store @p value under (@p type, @p id) for at most @p lifetime_s seconds. */
    noxtls_return_t (*put)(void *user_data, noxtls_tls_cache_type_t type, const uint8_t *id, uint32_t id_len,
                           const uint8_t *value, uint32_t value_len, uint32_t lifetime_s);
    /** Copy the value into @p value (capacity @p value_cap); SUCCESS only when found. */
    noxtls_return_t (*get)(void *user_data, noxtls_tls_cache_type_t type, const uint8_t *id, uint32_t id_len,
                           uint8_t *value, uint32_t value_cap, uint32_t *value_len);
    /** Delete an entry. TLS 1.3 entries are deleted when used: make this effective at once. */
    void (*remove)(void *user_data, noxtls_tls_cache_type_t type, const uint8_t *id, uint32_t id_len);
} noxtls_tls_session_cache_t;

/**
 * @brief Replace the built-in server session tables by an application cache.
 *
 * Call before the first handshake. @p cache is borrowed; NULL restores the built-in tables.
 *
 * @param[in] cache Cache.
 * @param[in,out] user_data User data.
 * @return NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_INVALID_PARAM when a callback is missing.
 */
noxtls_return_t noxtls_tls_set_session_cache(const noxtls_tls_session_cache_t *cache, void *user_data);
#endif /* NOXTLS_FEATURE_TLS_SESSION_CACHE_CALLBACKS */

/* ---- Library internal -------------------------------------------------- */

#define NOXTLS_TLS_STATE_TLS12 1U
#define NOXTLS_TLS_STATE_TLS13 2U

/* noxtls_tls_ticket.c is built only when one of these features is enabled. */
#if NOXTLS_FEATURE_TLS_STATELESS_TICKETS || NOXTLS_FEATURE_TLS_SESSION_CACHE_CALLBACKS || \
    NOXTLS_FEATURE_TLS_CONTEXT_SERIALIZATION
/** Server-side resumption state carried by a ticket or a cache value. */
typedef struct
{
    int64_t issued_at;          /* Unix seconds */
    uint32_t lifetime;          /* seconds */
    uint32_t age_add;           /* TLS 1.3 */
    uint16_t cipher_suite;
    uint8_t kind;               /* NOXTLS_TLS_STATE_TLS12 / _TLS13 */
    uint8_t secret_len;
    uint8_t secret[48];         /* master secret or resumption PSK */
    uint8_t extended_master_secret;
    uint8_t sni_present;
    uint8_t sni_digest[32];
    uint8_t alpn_present;
    uint8_t alpn_digest[32];
    uint8_t binding[32];        /* server configuration fingerprint */
    uint8_t nonce_len;          /* TLS 1.3 ticket_nonce */
    uint8_t nonce[16];
} noxtls_tls_server_state_t;

/**
 * @brief 1 when @p state can be checked against the clock and is within its lifetime.
 *
 * @param[in] state State.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int noxtls_tls_server_state_live(const noxtls_tls_server_state_t *state);

/**
 * @brief Encrypt and authenticate: @p out receives nonce, ciphertext and tag (@p len + NOXTLS_TLS_SEAL_OVERHEAD).
 *
 * @param[in] key Key.
 * @param[in] aad Aad.
 * @param[in] aad_len Aad length.
 * @param[in] in Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @param[out] out Output buffer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_seal(const uint8_t *key, const uint8_t *aad, uint32_t aad_len,
                                const uint8_t *in, uint32_t len, uint8_t *out);
/**
 * @brief Open a noxtls_tls_seal() buffer of @p len bytes into @p out (@p len - NOXTLS_TLS_SEAL_OVERHEAD).
 *
 * @param[in] key Key.
 * @param[in] aad Aad.
 * @param[in] aad_len Aad length.
 * @param[in] in Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @param[out] out Output buffer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_open(const uint8_t *key, const uint8_t *aad, uint32_t aad_len,
                                const uint8_t *in, uint32_t len, uint8_t *out);
#endif

#if NOXTLS_FEATURE_TLS_STATELESS_TICKETS
/**
 * @brief Seal @p state into a ticket of NOXTLS_TLS_STATELESS_TICKET_LEN bytes. NOXTLS_RETURN_BAD_STATE when an application key has reached its ticket count or age limit.
 *
 * @param[in] state State.
 * @param[in,out] ticket Ticket.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_ticket_seal(const noxtls_tls_server_state_t *state, uint8_t *ticket);
/**
 * @brief 1 when @p ticket opens under a known key, is of @p kind and is live.
 *
 * @param[in] ticket Ticket.
 * @param[in] len Length of the input data in bytes.
 * @param[in] kind Kind.
 * @param[in,out] state State.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int noxtls_tls_ticket_open(const uint8_t *ticket, uint32_t len, uint8_t kind, noxtls_tls_server_state_t *state);
#endif

#if NOXTLS_FEATURE_TLS_SESSION_CACHE_CALLBACKS
/**
 * @brief 1 when an application cache is installed.
 *
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int noxtls_tls_cache_active(void);
/**
 * @brief Encode @p state and hand it to the application cache.
 *
 * @param[in] type Type.
 * @param[in] id Id.
 * @param[in] id_len Id length.
 * @param[in] state State.
 */
void noxtls_tls_cache_put(noxtls_tls_cache_type_t type, const uint8_t *id, uint32_t id_len,
                          const noxtls_tls_server_state_t *state);
/**
 * @brief 1 when the cache returned a well-formed, live state of @p kind.
 *
 * @param[in] type Type.
 * @param[in] id Id.
 * @param[in] id_len Id length.
 * @param[in] kind Kind.
 * @param[in,out] state State.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int noxtls_tls_cache_get(noxtls_tls_cache_type_t type, const uint8_t *id, uint32_t id_len, uint8_t kind,
                         noxtls_tls_server_state_t *state);
/**
 * @brief Handle TLS cache remove.
 *
 * @param[in] type Type.
 * @param[in] id Id.
 * @param[in] id_len Id length.
 */
void noxtls_tls_cache_remove(noxtls_tls_cache_type_t type, const uint8_t *id, uint32_t id_len);
#endif

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_TLS_TICKET_H_ */

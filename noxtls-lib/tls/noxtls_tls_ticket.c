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
* File:    noxtls_tls_ticket.c
* Summary: Sealed blobs, stateless session tickets and session cache callbacks
*
*****************************************************************************/

#include <stddef.h>

#include "noxtls_tls_ticket.h"
#include "common/noxtls_ct.h"
#include "common/noxtls_memory.h"
#include "common/noxtls_memory_compat.h"
#include "common/noxtls_threading.h"
#include "common/noxtls_time.h"
#include "drbg/noxtls_drbg.h"
#if NOXTLS_FEATURE_AES_GCM
#include "encryption/aes/noxtls_aes_gcm.h"
#else
#include "encryption/chacha20/noxtls_chacha20_poly1305.h"
#endif

#define TLS_SEAL_IV_LEN   12U
#define TLS_SEAL_TAG_LEN  16U
/** Format version of the encoded server state. */
#define TLS_STATE_FORMAT  1U

/**
 * @brief Fill @p out from a freshly seeded DRBG.
 * @internal
 *
 * @param[out] out Output buffer.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls_ticket_random(uint8_t *out, uint32_t len)
{
    drbg_state_t drbg;
    noxtls_return_t rc = drbg_instantiate(&drbg, DRBG_AES256, NULL, 0, NULL, 0, NULL, 0U);

    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = drbg_generate(&drbg, out, len * 8U, NULL, 0U);
    }
    (void)noxtls_drbg_uninstantiate(&drbg);
    return (rc == NOXTLS_RETURN_SUCCESS) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_FAILED;
}

/* Encrypt under the nonce already written to the first TLS_SEAL_IV_LEN bytes of @p out. */
/**
 * @brief Seal TLS with nonce.
 * @internal
 *
 * @param[in] key Key.
 * @param[in] aad Aad.
 * @param[in] aad_len Aad length.
 * @param[in] in Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @param[out] out Output buffer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls_seal_with_nonce(const uint8_t *key, const uint8_t *aad, uint32_t aad_len,
                                           const uint8_t *in, uint32_t len, uint8_t *out)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

#if NOXTLS_FEATURE_AES_GCM
    rc = noxtls_aes_gcm_encrypt(key, NOXTLS_AES_256_BIT, out, aad, aad_len, in, len,
                                &out[TLS_SEAL_IV_LEN], &out[TLS_SEAL_IV_LEN + len]);
#else
    rc = noxtls_chacha20_poly1305_encrypt(key, out, aad, aad_len, in, len,
                                          &out[TLS_SEAL_IV_LEN], &out[TLS_SEAL_IV_LEN + len]);
#endif
    return rc;
}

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
                                const uint8_t *in, uint32_t len, uint8_t *out)
{
    if((key == NULL) || (in == NULL) || (out == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(tls_ticket_random(out, TLS_SEAL_IV_LEN) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    return tls_seal_with_nonce(key, aad, aad_len, in, len, out);
}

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
                                const uint8_t *in, uint32_t len, uint8_t *out)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint32_t body = 0U;

    if((key == NULL) || (in == NULL) || (out == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(len <= NOXTLS_TLS_SEAL_OVERHEAD) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    body = len - NOXTLS_TLS_SEAL_OVERHEAD;
#if NOXTLS_FEATURE_AES_GCM
    rc = noxtls_aes_gcm_decrypt(key, NOXTLS_AES_256_BIT, in, aad, aad_len, &in[TLS_SEAL_IV_LEN], body,
                                &in[TLS_SEAL_IV_LEN + body], out);
#else
    rc = noxtls_chacha20_poly1305_decrypt(key, in, aad, aad_len, &in[TLS_SEAL_IV_LEN], body,
                                          &in[TLS_SEAL_IV_LEN + body], out);
#endif
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(out, (size_t)body);
        rc = NOXTLS_RETURN_BAD_DATA;
    }
    return rc;
}

/**
 * @brief 1 when @p state can be checked against the clock and is within its lifetime.
 *
 * @param[in] state State.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int noxtls_tls_server_state_live(const noxtls_tls_server_state_t *state)
{
    int64_t now = (int64_t)noxtls_time_unix_seconds();

    /* Without a clock the lifetime cannot be checked: fail closed. */
    return ((state != NULL) && (now >= 0) && (state->issued_at >= 0) && (now >= state->issued_at) &&
            ((now - state->issued_at) <= (int64_t)state->lifetime)) ? 1 : 0;
}

#if NOXTLS_FEATURE_TLS_STATELESS_TICKETS || NOXTLS_FEATURE_TLS_SESSION_CACHE_CALLBACKS
/**
 * @brief Encode and write TLS be.
 * @internal
 *
 * @param[out] out Output buffer.
 * @param[in,out] pos Pos.
 * @param[in] value Value.
 * @param[in] bytes Bytes.
 */
static void tls_put_be(uint8_t *out, uint32_t *pos, uint64_t value, uint32_t bytes)
{
    uint32_t i = 0U;

    for(i = 0U; i < bytes; i += 1U) {
        out[*pos] = (uint8_t)((value >> (8U * ((bytes - 1U) - i))) & 0xFFU);
        *pos += 1U;
    }
}

/**
 * @brief Retrieve TLS be.
 * @internal
 *
 * @param[in] in Input data buffer.
 * @param[in,out] pos Pos.
 * @param[in] bytes Bytes.
 * @return Computed value.
 */
static uint64_t tls_get_be(const uint8_t *in, uint32_t *pos, uint32_t bytes)
{
    uint64_t value = 0U;
    uint32_t i = 0U;

    for(i = 0U; i < bytes; i += 1U) {
        value = (value << 8U) | (uint64_t)in[*pos];
        *pos += 1U;
    }
    return value;
}

/**
 * @brief Encode and write TLS bytes.
 * @internal
 *
 * @param[out] out Output buffer.
 * @param[in,out] pos Pos.
 * @param[in] in Input data buffer.
 * @param[in] len Length of the input data in bytes.
 */
static void tls_put_bytes(uint8_t *out, uint32_t *pos, const uint8_t *in, uint32_t len)
{
    noxtls_copy_u8(&out[*pos], (size_t)len, in, (size_t)len);
    *pos += len;
}

/**
 * @brief Retrieve TLS bytes.
 * @internal
 *
 * @param[in] in Input data buffer.
 * @param[in,out] pos Pos.
 * @param[out] out Output buffer.
 * @param[in] len Length of the input data in bytes.
 */
static void tls_get_bytes(const uint8_t *in, uint32_t *pos, uint8_t *out, uint32_t len)
{
    noxtls_copy_u8(out, (size_t)len, &in[*pos], (size_t)len);
    *pos += len;
}

/**
 * @brief Handle TLS server state encode.
 * @internal
 *
 * @param[in] s S.
 * @param[out] out Output buffer.
 */
static void tls_server_state_encode(const noxtls_tls_server_state_t *s, uint8_t *out)
{
    uint32_t pos = 0U;

    tls_put_be(out, &pos, (uint64_t)TLS_STATE_FORMAT, 1U);
    tls_put_be(out, &pos, (uint64_t)s->kind, 1U);
    tls_put_be(out, &pos, (uint64_t)s->cipher_suite, 2U);
    tls_put_be(out, &pos, (uint64_t)s->issued_at, 8U);
    tls_put_be(out, &pos, (uint64_t)s->lifetime, 4U);
    tls_put_be(out, &pos, (uint64_t)s->secret_len, 1U);
    tls_put_bytes(out, &pos, s->secret, 48U);
    tls_put_be(out, &pos, (uint64_t)s->extended_master_secret, 1U);
    tls_put_be(out, &pos, (uint64_t)s->sni_present, 1U);
    tls_put_bytes(out, &pos, s->sni_digest, 32U);
    tls_put_be(out, &pos, (uint64_t)s->alpn_present, 1U);
    tls_put_bytes(out, &pos, s->alpn_digest, 32U);
    tls_put_bytes(out, &pos, s->binding, 32U);
    tls_put_be(out, &pos, (uint64_t)s->nonce_len, 1U);
    tls_put_bytes(out, &pos, s->nonce, 16U);
    tls_put_be(out, &pos, (uint64_t)s->age_add, 4U);
}

/**
 * @brief 1 when @p in is a well-formed, live state of @p kind.
 * @internal
 *
 * @param[in] in Input data buffer.
 * @param[in] kind Kind.
 * @param[in,out] s S.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls_server_state_decode(const uint8_t *in, uint8_t kind, noxtls_tls_server_state_t *s)
{
    uint32_t pos = 0U;
    uint64_t format = tls_get_be(in, &pos, 1U);
    int ok = 0;

    s->kind = (uint8_t)tls_get_be(in, &pos, 1U);
    s->cipher_suite = (uint16_t)tls_get_be(in, &pos, 2U);
    s->issued_at = (int64_t)tls_get_be(in, &pos, 8U);
    s->lifetime = (uint32_t)tls_get_be(in, &pos, 4U);
    s->secret_len = (uint8_t)tls_get_be(in, &pos, 1U);
    tls_get_bytes(in, &pos, s->secret, 48U);
    s->extended_master_secret = (uint8_t)tls_get_be(in, &pos, 1U);
    s->sni_present = (uint8_t)tls_get_be(in, &pos, 1U);
    tls_get_bytes(in, &pos, s->sni_digest, 32U);
    s->alpn_present = (uint8_t)tls_get_be(in, &pos, 1U);
    tls_get_bytes(in, &pos, s->alpn_digest, 32U);
    tls_get_bytes(in, &pos, s->binding, 32U);
    s->nonce_len = (uint8_t)tls_get_be(in, &pos, 1U);
    tls_get_bytes(in, &pos, s->nonce, 16U);
    s->age_add = (uint32_t)tls_get_be(in, &pos, 4U);

    if((format == (uint64_t)TLS_STATE_FORMAT) && (s->kind == kind) && (s->secret_len > 0U) &&
       (s->secret_len <= 48U) && (s->nonce_len <= 16U)) {
        ok = noxtls_tls_server_state_live(s);
    }
    if(ok == 0) {
        noxtls_secure_zero(s, sizeof(*s));
    }
    return ok;
}
#endif

#if NOXTLS_FEATURE_TLS_STATELESS_TICKETS
/* Largest ticket count per key that can be configured: far below the 2^32 of the counter. */
#define TLS_TICKET_COUNT_LIMIT 0x40000000U
#if (NOXTLS_TLS_TICKET_KEY_MAX_TICKETS < 1U) || (NOXTLS_TLS_TICKET_KEY_MAX_TICKETS > 0x40000000U)
#error "NOXTLS_TLS_TICKET_KEY_MAX_TICKETS must be 1 to 2^30"
#endif
/** Counter bytes at the start of a ticket nonce; the rest is random. */
#define TLS_TICKET_COUNTER_LEN 4U

/** Use of one ticket key in this process. */
typedef struct
{
    int64_t since;   /* Unix seconds of the first use; negative while no clock was seen. */
    uint32_t issued; /* Tickets sealed. */
} tls_ticket_use_t;

/* Built-in keys, their limits and the application callback; guarded by NOXTLS_LOCK_TLS12_CACHE. */
static noxtls_tls_ticket_key_t g_ticket_key_current;
static noxtls_tls_ticket_key_t g_ticket_key_previous;
static tls_ticket_use_t g_ticket_use;
static int64_t g_ticket_previous_until = -1;  /* Last second the previous key is accepted. */
static uint8_t g_ticket_current_app = 0U;     /* The application supplied the current key. */
static uint8_t g_ticket_have_current = 0U;
static uint8_t g_ticket_have_previous = 0U;
static uint32_t g_ticket_max_tickets = NOXTLS_TLS_TICKET_KEY_MAX_TICKETS;
static uint32_t g_ticket_max_age = NOXTLS_TLS_TICKET_KEY_MAX_AGE_S;
static noxtls_tls_ticket_key_cb_t g_ticket_key_cb = NULL;
static void *g_ticket_key_cb_user = NULL;
/* The current key last returned by the callback. */
static uint8_t g_ticket_cb_name[NOXTLS_TLS_TICKET_KEY_NAME_LEN];
static tls_ticket_use_t g_ticket_cb_use;
static uint8_t g_ticket_cb_seen = 0U;

/**
 * @brief Supply ticket keys from the application (shared by several servers, for example).
 *
 * Call before the first handshake. NULL restores the built-in keys: a random key generated
 * on first use and rotated by noxtls_tls_ticket_rotate_key().
 *
 * @param[in] callback Callback.
 * @param[in,out] user_data User data.
 */
void noxtls_tls_ticket_set_key_callback(noxtls_tls_ticket_key_cb_t callback, void *user_data)
{
    NOXTLS_GLOBAL_LOCK(NOXTLS_LOCK_TLS12_CACHE);
    g_ticket_key_cb = callback;
    g_ticket_key_cb_user = user_data;
    NOXTLS_GLOBAL_UNLOCK(NOXTLS_LOCK_TLS12_CACHE);
}

/**
 * @brief Limit the use of each ticket key.
 *
 * The count is per process: servers that share a key add up, so divide the limit among them.
 *
 * @param[in] max_tickets Tickets sealed with one key, at most 2^30; 0 for NOXTLS_TLS_TICKET_KEY_MAX_TICKETS.
 * @param[in] max_age_s Seconds during which a key protects new tickets; 0 for NOXTLS_TLS_TICKET_KEY_MAX_AGE_S.
 * @return NOXTLS_RETURN_SUCCESS or NOXTLS_RETURN_INVALID_PARAM.
 */
noxtls_return_t noxtls_tls_ticket_set_key_limits(uint32_t max_tickets, uint32_t max_age_s)
{
    if(max_tickets > TLS_TICKET_COUNT_LIMIT) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    NOXTLS_GLOBAL_LOCK(NOXTLS_LOCK_TLS12_CACHE);
    g_ticket_max_tickets = (max_tickets != 0U) ? max_tickets : NOXTLS_TLS_TICKET_KEY_MAX_TICKETS;
    g_ticket_max_age = (max_age_s != 0U) ? max_age_s : NOXTLS_TLS_TICKET_KEY_MAX_AGE_S;
    NOXTLS_GLOBAL_UNLOCK(NOXTLS_LOCK_TLS12_CACHE);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Handle TLS ticket key copy.
 * @internal
 *
 * @param[out] dst Output buffer.
 * @param[in] src Input data buffer.
 */
static void tls_ticket_key_copy(noxtls_tls_ticket_key_t *dst, const noxtls_tls_ticket_key_t *src)
{
    noxtls_copy_u8(dst->name, sizeof(dst->name), src->name, sizeof(src->name));
    noxtls_copy_u8(dst->key, sizeof(dst->key), src->key, sizeof(src->key));
}

/* 1 when @p limit seconds have passed since the first use. Without a clock no ticket can be
 * checked or issued, so the age is left unknown. */
/**
 * @brief Handle TLS ticket older.
 * @internal
 *
 * @param[in,out] use Use.
 * @param[in] now Now.
 * @param[in] limit Limit.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls_ticket_older(tls_ticket_use_t *use, int64_t now, uint64_t limit)
{
    int older = 0;

    if(use->since < 0) {
        use->since = now;
    }
    if((now >= 0) && (use->since >= 0) && (now >= use->since)) {
        const uint64_t age = (uint64_t)now - (uint64_t)use->since;

        older = (age >= limit) ? 1 : 0;
    }
    return older;
}

/* Make @p next the current key; the old one stays readable for the grace period, counted from
 * the end of its issuing life. Call with the lock held. */
/**
 * @brief Handle TLS ticket install.
 * @internal
 *
 * @param[in] next Next.
 * @param[in] now Now.
 * @param[in] from_app From app.
 */
static void tls_ticket_install(const noxtls_tls_ticket_key_t *next, int64_t now, uint8_t from_app)
{
    if(g_ticket_have_current != 0U) {
        int64_t retired = now;

        if((now >= 0) && (g_ticket_use.since >= 0) && ((now - g_ticket_use.since) > (int64_t)g_ticket_max_age)) {
            retired = g_ticket_use.since + (int64_t)g_ticket_max_age;
        }
        tls_ticket_key_copy(&g_ticket_key_previous, &g_ticket_key_current);
        g_ticket_previous_until = (now >= 0) ?
            (retired + (int64_t)NOXTLS_TLS_TICKET_PREVIOUS_KEY_GRACE_S) : -1;
        g_ticket_have_previous = 1U;
    }
    tls_ticket_key_copy(&g_ticket_key_current, next);
    g_ticket_use.since = now;
    g_ticket_use.issued = 0U;
    g_ticket_current_app = from_app;
    g_ticket_have_current = 1U;
}

/* 1 when both keys have the same name and secret. */
/**
 * @brief Handle TLS ticket key equal.
 * @internal
 *
 * @param[in] a A.
 * @param[in] b B.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls_ticket_key_equal(const noxtls_tls_ticket_key_t *a, const noxtls_tls_ticket_key_t *b)
{
    int equal = (noxtls_ct_memcmp(a->name, b->name, sizeof(a->name)) == 0) ? 1 : 0;

    if(equal != 0) {
        equal = (noxtls_ct_memcmp(a->key, b->key, sizeof(a->key)) == 0) ? 1 : 0;
    }
    return equal;
}

/**
 * @brief Handle TLS ticket key generate.
 * @internal
 *
 * @param[in,out] next Next.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls_ticket_key_generate(noxtls_tls_ticket_key_t *next)
{
    int failed = (tls_ticket_random(next->name, (uint32_t)sizeof(next->name)) != NOXTLS_RETURN_SUCCESS) ? 1 : 0;

    if(failed == 0) {
        failed = (tls_ticket_random(next->key, (uint32_t)sizeof(next->key)) != NOXTLS_RETURN_SUCCESS) ? 1 : 0;
    }
    if(failed != 0) {
        noxtls_secure_zero(next, sizeof(*next));
        return NOXTLS_RETURN_FAILED;
    }
    return NOXTLS_RETURN_SUCCESS;
}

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
noxtls_return_t noxtls_tls_ticket_rotate_key(const noxtls_tls_ticket_key_t *new_key)
{
    noxtls_tls_ticket_key_t next;
    int same = 0;

    if(new_key != NULL) {
        tls_ticket_key_copy(&next, new_key);
    } else if(tls_ticket_key_generate(&next) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    } else {
        /* MISRA 15.7: generated */
    }
    NOXTLS_GLOBAL_LOCK(NOXTLS_LOCK_TLS12_CACHE);
    /* Supplying the current key again must not restart its ticket count or age. */
    if(g_ticket_have_current != 0U) {
        same = tls_ticket_key_equal(&next, &g_ticket_key_current);
    }
    if(same == 0) {
        tls_ticket_install(&next, (int64_t)noxtls_time_unix_seconds(), (new_key != NULL) ? 1U : 0U);
    }
    NOXTLS_GLOBAL_UNLOCK(NOXTLS_LOCK_TLS12_CACHE);
    noxtls_secure_zero(&next, sizeof(next));
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Wipe the built-in ticket keys: every ticket issued with them falls back to a full handshake.
 */
void noxtls_tls_ticket_keys_clear(void)
{
    NOXTLS_GLOBAL_LOCK(NOXTLS_LOCK_TLS12_CACHE);
    noxtls_secure_zero(&g_ticket_key_current, sizeof(g_ticket_key_current));
    noxtls_secure_zero(&g_ticket_key_previous, sizeof(g_ticket_key_previous));
    g_ticket_have_current = 0U;
    g_ticket_have_previous = 0U;
    g_ticket_previous_until = -1;
    g_ticket_cb_seen = 0U;
    NOXTLS_GLOBAL_UNLOCK(NOXTLS_LOCK_TLS12_CACHE);
}

/* 1 when the library owns the current key and must replace it. Call with the lock held. */
/**
 * @brief Handle TLS ticket rotation due.
 * @internal
 *
 * @param[in] now Now.
 * @param[in] issuing Issuing.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls_ticket_rotation_due(int64_t now, int issuing)
{
    int due = 0;

    if(g_ticket_have_current == 0U) {
        due = 1;
    } else if(g_ticket_current_app == 0U) {
        due = tls_ticket_older(&g_ticket_use, now, (uint64_t)g_ticket_max_age);
        if((issuing != 0) && (g_ticket_use.issued >= g_ticket_max_tickets)) {
            due = 1;
        }
    } else {
        /* MISRA 15.7: the application rotates its own keys */
    }
    return due;
}

/** Keys of one ticket operation. */
typedef struct
{
    noxtls_tls_ticket_key_t current;
    noxtls_tls_ticket_key_t previous;
    uint32_t counter;  /* Issuing: number of this ticket under @p current. */
    int has_current;
    int has_previous;
} tls_ticket_keys_t;

/* Keys from the application callback, held to the count, age and grace limits. */
/* 1 when @p have is set and @p ticket starts with the name of @p key. */
/**
 * @brief Handle TLS ticket names.
 * @internal
 *
 * @param[in] ticket Ticket.
 * @param[in] key Key.
 * @param[in] have Have.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls_ticket_names(const uint8_t *ticket, const noxtls_tls_ticket_key_t *key, int have)
{
    int match = 0;

    if(have != 0) {
        match = (noxtls_ct_memcmp(ticket, key->name, sizeof(key->name)) == 0) ? 1 : 0;
    }
    return match;
}

/**
 * @brief Handle TLS ticket callback keys.
 * @internal
 *
 * @param[in] callback Callback.
 * @param[in,out] user User.
 * @param[in] issuing Issuing.
 * @param[in,out] keys Keys.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls_ticket_callback_keys(noxtls_tls_ticket_key_cb_t callback, void *user, int issuing,
                                                tls_ticket_keys_t *keys)
{
    int has_previous = 0;
    int64_t now = 0;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if(callback(user, &keys->current, &keys->previous, &has_previous) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    NOXTLS_GLOBAL_LOCK(NOXTLS_LOCK_TLS12_CACHE);
    now = (int64_t)noxtls_time_unix_seconds();
    int name_changed = 1;

    if(g_ticket_cb_seen != 0U) {
        name_changed = (noxtls_ct_memcmp(keys->current.name, g_ticket_cb_name, sizeof(g_ticket_cb_name)) != 0) ? 1 : 0;
    }
    if(name_changed != 0) {
        noxtls_copy_u8(g_ticket_cb_name, sizeof(g_ticket_cb_name), keys->current.name, sizeof(keys->current.name));
        g_ticket_cb_use.since = now;
        g_ticket_cb_use.issued = 0U;
        g_ticket_cb_seen = 1U;
    }
    if(issuing != 0) {
        if((tls_ticket_older(&g_ticket_cb_use, now, (uint64_t)g_ticket_max_age) != 0) ||
           (g_ticket_cb_use.issued >= g_ticket_max_tickets)) {
            rc = NOXTLS_RETURN_BAD_STATE;
        } else {
            keys->counter = g_ticket_cb_use.issued;
            g_ticket_cb_use.issued += 1U;
        }
    } else {
        keys->has_current = (tls_ticket_older(&g_ticket_cb_use, now, (uint64_t)g_ticket_max_age +
                             (uint64_t)NOXTLS_TLS_TICKET_PREVIOUS_KEY_GRACE_S) == 0) ? 1 : 0;
        if(has_previous != 0) {
            keys->has_previous = (tls_ticket_older(&g_ticket_cb_use, now,
                                  (uint64_t)NOXTLS_TLS_TICKET_PREVIOUS_KEY_GRACE_S) == 0) ? 1 : 0;
        }
    }
    NOXTLS_GLOBAL_UNLOCK(NOXTLS_LOCK_TLS12_CACHE);
    return rc;
}

/**
 * @brief Copy the keys in use into caller storage; @p issuing reserves a ticket number.
 * @internal
 *
 * @param[in] issuing Issuing.
 * @param[in,out] keys Keys.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls_ticket_keys_get(int issuing, tls_ticket_keys_t *keys)
{
    noxtls_tls_ticket_key_cb_t callback = NULL;
    void *user = NULL;
    int due = 0;
    int64_t now = 0;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    noxtls_secure_zero(keys, sizeof(*keys));
    NOXTLS_GLOBAL_LOCK(NOXTLS_LOCK_TLS12_CACHE);
    callback = g_ticket_key_cb;
    user = g_ticket_key_cb_user;
    due = tls_ticket_rotation_due((int64_t)noxtls_time_unix_seconds(), issuing);
    NOXTLS_GLOBAL_UNLOCK(NOXTLS_LOCK_TLS12_CACHE);
    if(callback != NULL) {
        return tls_ticket_callback_keys(callback, user, issuing, keys);
    }
    if(due != 0) {
        noxtls_tls_ticket_key_t next;

        if(tls_ticket_key_generate(&next) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_FAILED;
        }
        NOXTLS_GLOBAL_LOCK(NOXTLS_LOCK_TLS12_CACHE);
        now = (int64_t)noxtls_time_unix_seconds();
        /* Another thread may have rotated meanwhile. */
        if(tls_ticket_rotation_due(now, issuing) != 0) {
            tls_ticket_install(&next, now, 0U);
        }
        NOXTLS_GLOBAL_UNLOCK(NOXTLS_LOCK_TLS12_CACHE);
        noxtls_secure_zero(&next, sizeof(next));
    }
    NOXTLS_GLOBAL_LOCK(NOXTLS_LOCK_TLS12_CACHE);
    now = (int64_t)noxtls_time_unix_seconds();
    if(g_ticket_have_current == 0U) {
        rc = NOXTLS_RETURN_FAILED;
    } else if(issuing != 0) {
        if((tls_ticket_older(&g_ticket_use, now, (uint64_t)g_ticket_max_age) != 0) ||
           (g_ticket_use.issued >= g_ticket_max_tickets)) {
            rc = NOXTLS_RETURN_BAD_STATE;
        } else {
            tls_ticket_key_copy(&keys->current, &g_ticket_key_current);
            keys->counter = g_ticket_use.issued;
            g_ticket_use.issued += 1U;
        }
    } else {
        tls_ticket_key_copy(&keys->current, &g_ticket_key_current);
        tls_ticket_key_copy(&keys->previous, &g_ticket_key_previous);
        keys->has_current = (tls_ticket_older(&g_ticket_use, now, (uint64_t)g_ticket_max_age +
                             (uint64_t)NOXTLS_TLS_TICKET_PREVIOUS_KEY_GRACE_S) == 0) ? 1 : 0;
        keys->has_previous = ((g_ticket_have_previous != 0U) && (now >= 0) &&
                              (now <= g_ticket_previous_until)) ? 1 : 0;
    }
    NOXTLS_GLOBAL_UNLOCK(NOXTLS_LOCK_TLS12_CACHE);
    return rc;
}

/**
 * @brief Seal @p state into a ticket of NOXTLS_TLS_STATELESS_TICKET_LEN bytes. NOXTLS_RETURN_BAD_STATE when an application key has reached its ticket count or age limit.
 *
 * @param[in] state State.
 * @param[in,out] ticket Ticket.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_ticket_seal(const noxtls_tls_server_state_t *state, uint8_t *ticket)
{
    tls_ticket_keys_t keys;
    uint8_t plain[NOXTLS_TLS_SERVER_STATE_LEN];
    uint8_t *sealed = NULL;
    uint32_t pos = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((state == NULL) || (ticket == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    rc = tls_ticket_keys_get(1, &keys);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_copy_u8(ticket, (size_t)NOXTLS_TLS_TICKET_KEY_NAME_LEN, keys.current.name,
                       sizeof(keys.current.name));
        /* Nonce: the per-key ticket number, so that one process never repeats it, then random
         * bytes that separate processes and restarts sharing a key. */
        sealed = &ticket[NOXTLS_TLS_TICKET_KEY_NAME_LEN];
        tls_put_be(sealed, &pos, (uint64_t)keys.counter, TLS_TICKET_COUNTER_LEN);
        rc = tls_ticket_random(&sealed[TLS_TICKET_COUNTER_LEN], TLS_SEAL_IV_LEN - TLS_TICKET_COUNTER_LEN);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        tls_server_state_encode(state, plain);
        rc = tls_seal_with_nonce(keys.current.key, ticket, NOXTLS_TLS_TICKET_KEY_NAME_LEN, plain,
                                 NOXTLS_TLS_SERVER_STATE_LEN, sealed);
        noxtls_secure_zero(plain, sizeof(plain));
    }
    noxtls_secure_zero(&keys, sizeof(keys));
    return rc;
}

/**
 * @brief 1 when @p ticket opens under a known key, is of @p kind and is live.
 *
 * @param[in] ticket Ticket.
 * @param[in] len Length of the input data in bytes.
 * @param[in] kind Kind.
 * @param[in,out] state State.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int noxtls_tls_ticket_open(const uint8_t *ticket, uint32_t len, uint8_t kind, noxtls_tls_server_state_t *state)
{
    tls_ticket_keys_t keys;
    const noxtls_tls_ticket_key_t *use = NULL;
    uint8_t plain[NOXTLS_TLS_SERVER_STATE_LEN];
    int ok = 0;

    if((ticket == NULL) || (state == NULL) || (len != NOXTLS_TLS_STATELESS_TICKET_LEN)) {
        return 0;
    }
    if(tls_ticket_keys_get(0, &keys) == NOXTLS_RETURN_SUCCESS) {
        if(tls_ticket_names(ticket, &keys.current, keys.has_current) != 0) {
            use = &keys.current;
        } else if(tls_ticket_names(ticket, &keys.previous, keys.has_previous) != 0) {
            use = &keys.previous;
        } else {
            /* MISRA 15.7: unknown or retired key name */
        }
    }
    if(use != NULL) {
        if(noxtls_tls_open(use->key, ticket, NOXTLS_TLS_TICKET_KEY_NAME_LEN,
                           &ticket[NOXTLS_TLS_TICKET_KEY_NAME_LEN], len - NOXTLS_TLS_TICKET_KEY_NAME_LEN,
                           plain) == NOXTLS_RETURN_SUCCESS) {
            ok = tls_server_state_decode(plain, kind, state);
        }
        noxtls_secure_zero(plain, sizeof(plain));
    }
    noxtls_secure_zero(&keys, sizeof(keys));
    return ok;
}
#endif /* NOXTLS_FEATURE_TLS_STATELESS_TICKETS */

#if NOXTLS_FEATURE_TLS_SESSION_CACHE_CALLBACKS
static const noxtls_tls_session_cache_t *g_session_cache = NULL;
static void *g_session_cache_user = NULL;

/**
 * @brief Replace the built-in server session tables by an application cache.
 *
 * Call before the first handshake. @p cache is borrowed; NULL restores the built-in tables.
 *
 * @param[in] cache Cache.
 * @param[in,out] user_data User data.
 * @return NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_INVALID_PARAM when a callback is missing.
 */
noxtls_return_t noxtls_tls_set_session_cache(const noxtls_tls_session_cache_t *cache, void *user_data)
{
    if((cache != NULL) && ((cache->put == NULL) || (cache->get == NULL) || (cache->remove == NULL))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    NOXTLS_GLOBAL_LOCK(NOXTLS_LOCK_TLS12_CACHE);
    g_session_cache = cache;
    g_session_cache_user = user_data;
    NOXTLS_GLOBAL_UNLOCK(NOXTLS_LOCK_TLS12_CACHE);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Handle TLS session cache.
 * @internal
 *
 * @param[in,out] user_data User data.
 * @return Pointer to the result on success, or NULL on failure.
 */
static const noxtls_tls_session_cache_t *tls_session_cache(void **user_data)
{
    const noxtls_tls_session_cache_t *cache = NULL;

    NOXTLS_GLOBAL_LOCK(NOXTLS_LOCK_TLS12_CACHE);
    cache = g_session_cache;
    *user_data = g_session_cache_user;
    NOXTLS_GLOBAL_UNLOCK(NOXTLS_LOCK_TLS12_CACHE);
    return cache;
}

/**
 * @brief 1 when an application cache is installed.
 *
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int noxtls_tls_cache_active(void)
{
    void *user = NULL;

    return (tls_session_cache(&user) != NULL) ? 1 : 0;
}

/**
 * @brief Encode @p state and hand it to the application cache.
 *
 * @param[in] type Type.
 * @param[in] id Id.
 * @param[in] id_len Id length.
 * @param[in] state State.
 */
void noxtls_tls_cache_put(noxtls_tls_cache_type_t type, const uint8_t *id, uint32_t id_len,
                          const noxtls_tls_server_state_t *state)
{
    void *user = NULL;
    const noxtls_tls_session_cache_t *cache = tls_session_cache(&user);
    uint8_t value[NOXTLS_TLS_SERVER_STATE_LEN];

    if((cache == NULL) || (id == NULL) || (id_len == 0U) || (state == NULL) || (state->issued_at < 0)) {
        return;
    }
    tls_server_state_encode(state, value);
    (void)cache->put(user, type, id, id_len, value, NOXTLS_TLS_SERVER_STATE_LEN, state->lifetime);
    noxtls_secure_zero(value, sizeof(value));
}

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
                         noxtls_tls_server_state_t *state)
{
    void *user = NULL;
    const noxtls_tls_session_cache_t *cache = tls_session_cache(&user);
    uint8_t value[NOXTLS_TLS_SERVER_STATE_LEN];
    uint32_t value_len = 0U;
    int ok = 0;

    if((cache == NULL) || (id == NULL) || (id_len == 0U) || (state == NULL)) {
        return 0;
    }
    if((cache->get(user, type, id, id_len, value, (uint32_t)sizeof(value), &value_len) ==
        NOXTLS_RETURN_SUCCESS) && (value_len == NOXTLS_TLS_SERVER_STATE_LEN)) {
        ok = tls_server_state_decode(value, kind, state);
        if(ok == 0) {
            /* Expired or malformed: drop it. */
            cache->remove(user, type, id, id_len);
        }
    }
    noxtls_secure_zero(value, sizeof(value));
    return ok;
}

/**
 * @brief Handle TLS cache remove.
 *
 * @param[in] type Type.
 * @param[in] id Id.
 * @param[in] id_len Id length.
 */
void noxtls_tls_cache_remove(noxtls_tls_cache_type_t type, const uint8_t *id, uint32_t id_len)
{
    void *user = NULL;
    const noxtls_tls_session_cache_t *cache = tls_session_cache(&user);

    if((cache != NULL) && (id != NULL) && (id_len > 0U)) {
        cache->remove(user, type, id, id_len);
    }
}
#endif /* NOXTLS_FEATURE_TLS_SESSION_CACHE_CALLBACKS */

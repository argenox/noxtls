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
* File:    noxtls_ecdh.c
* Summary: Elliptic Curve Diffie-Hellman (ECDH) Key Exchange Implementation
*
*
*****************************************************************************/

#include <stdint.h>
#include "common/noxtls_ct.h"
#if NOXTLS_FEATURE_ATECC608
#include "pkc/ecc/noxtls_ecc_opaque.h"
#endif
#include <stdlib.h>
#include <string.h>

#include "common/noxtls_memory.h"
#include "noxtls_ecdh.h"

#if NOXTLS_FEATURE_ECDH



/**
 * @internal
 * @brief ECDH Compute Shared Secret
 *
 * Computes the shared secret from our private key and peer's public key.
 * Shared secret = d * Q_peer, where d is our private key and Q_peer is peer's public point.
 *
 * @param diagnostic Diagnostic parameter.
 * @param stage Stage parameter.
 * @param internal_rc Internal rc parameter.
 */
static void noxtls_ecdh_set_diagnostic(
    noxtls_ecdh_diagnostic_t *diagnostic,
    noxtls_ecdh_diagnostic_stage_t stage,
    noxtls_return_t internal_rc)
{
    if(diagnostic != NULL) {
        diagnostic->stage = stage;
        diagnostic->internal_rc = internal_rc;
    }
}

/**
 * @brief ECDH compute shared secret ex.
 * @param private_key Private key buffer.
 * @param peer_public_key Peer public key buffer.
 * @param shared_secret Shared secret output buffer.
 * @param shared_secret_len Shared secret length in bytes.
 * @param diagnostic Diagnostic parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecdh_compute_shared_secret_ex(
    ecc_key_t *private_key,
    const ecc_point_t *peer_public_key,
    uint8_t *shared_secret,
    uint32_t *shared_secret_len,
    noxtls_ecdh_diagnostic_t *diagnostic)
{
    uint32_t required_len;
    noxtls_return_t rc;
    uint32_t i;
    uint8_t is_infinity = 1U;

    noxtls_ecdh_set_diagnostic(diagnostic, NOXTLS_ECDH_DIAGNOSTIC_NONE,
                               NOXTLS_RETURN_SUCCESS);

    if((private_key == NULL) || (peer_public_key == NULL) || (shared_secret == NULL) || (shared_secret_len == NULL)) {
        noxtls_ecdh_set_diagnostic(diagnostic, NOXTLS_ECDH_DIAGNOSTIC_ARGUMENT,
                                   NOXTLS_RETURN_NULL);
        return NOXTLS_RETURN_NULL;
    }

#if NOXTLS_FEATURE_ATECC608
    /* Private key held by a crypto provider (secure element). */
    if(noxtls_ecc_opaque_is_bound(private_key) != 0) {
        rc = noxtls_ecc_opaque_ecdh(private_key, peer_public_key, shared_secret, shared_secret_len);
        noxtls_ecdh_set_diagnostic(diagnostic,
                                   (rc == NOXTLS_RETURN_SUCCESS) ? NOXTLS_ECDH_DIAGNOSTIC_NONE : NOXTLS_ECDH_DIAGNOSTIC_SCALAR_MULTIPLY,
                                   rc);
        return rc;
    }
#endif
    
    if(private_key->curve == NULL) {
        noxtls_ecdh_set_diagnostic(diagnostic, NOXTLS_ECDH_DIAGNOSTIC_PRIVATE_KEY,
                                   NOXTLS_RETURN_ECDH_PRIVATE_KEY_INVALID);
        return NOXTLS_RETURN_ECDH_PRIVATE_KEY_INVALID;
    }
    
    required_len = private_key->curve->size;
    
    if(*shared_secret_len < required_len) {
        noxtls_ecdh_set_diagnostic(diagnostic, NOXTLS_ECDH_DIAGNOSTIC_OUTPUT_BUFFER,
                                   NOXTLS_RETURN_ECDH_OUTPUT_TOO_SMALL);
        return NOXTLS_RETURN_ECDH_OUTPUT_TOO_SMALL;
    }
    
    /* Reject infinity and off-curve peer points before secret-scalar multiply. */
    rc = noxtls_ecc_point_validate_public(peer_public_key, private_key->curve);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_ecdh_set_diagnostic(diagnostic, NOXTLS_ECDH_DIAGNOSTIC_PEER_PUBLIC_KEY,
                                   rc);
        return NOXTLS_RETURN_ECDH_PEER_PUBLIC_KEY_INVALID;
    }

    rc = noxtls_ecdh_compute_shared_secret_accel_port(
        private_key, peer_public_key, shared_secret, shared_secret_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    /* A disabled, busy, or failed accelerator is never allowed to make ECDH
     * unavailable. Continue through the portable scalar-multiply path. */
    
    /* Compute shared secret = d * Q_peer using scalar multiplication */
    /* This uses the same scalar multiplication as ECC */
    ecc_point_t shared_point;
    (void)noxtls_ecc_point_init(&shared_point, private_key->curve->size);
    
    rc = noxtls_ecc_point_multiply(&shared_point, private_key->d, peer_public_key, private_key->curve);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(&shared_point, sizeof(shared_point));
        noxtls_ecdh_set_diagnostic(diagnostic, NOXTLS_ECDH_DIAGNOSTIC_SCALAR_MULTIPLY,
                                   rc);
        return NOXTLS_RETURN_ECDH_SCALAR_MULTIPLY_FAILED;
    }
    
    /* Verify shared point is not at infinity (full-buffer scan, no early exit) */
    {
        uint32_t acc = 0U;
        for(i = 0U; i < required_len; i += 1U) {
            acc |= (uint32_t)shared_point.x[i] | (uint32_t)shared_point.y[i];
        }
        is_infinity = (acc == 0U) ? 1U : 0U;
    }
    if(is_infinity != 0U) {
        noxtls_ecdh_set_diagnostic(diagnostic,
                                   NOXTLS_ECDH_DIAGNOSTIC_SHARED_POINT_INFINITY,
                                   NOXTLS_RETURN_ECDH_SHARED_POINT_INFINITY);
        return NOXTLS_RETURN_ECDH_SHARED_POINT_INFINITY;
    }
    
    /* Extract x-coordinate as shared secret */
    noxtls_copy_u8(shared_secret, (size_t)required_len, shared_point.x, (size_t)required_len);
    *shared_secret_len = required_len;
    noxtls_secure_zero(&shared_point, sizeof(shared_point));
    
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief ECDH compute shared secret.
 * @param private_key Private key buffer.
 * @param peer_public_key Peer public key buffer.
 * @param shared_secret Shared secret output buffer.
 * @param shared_secret_len Shared secret length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecdh_compute_shared_secret(
    ecc_key_t *private_key,
    const ecc_point_t *peer_public_key,
    uint8_t *shared_secret,
    uint32_t *shared_secret_len)
{
    return noxtls_ecdh_compute_shared_secret_ex(private_key, peer_public_key,
                                                shared_secret, shared_secret_len,
                                                NULL);
}

#if NOXTLS_FEATURE_ECC_RESTARTABLE
/**
 * @brief ECDH compute shared secret restartable.
 * @param ctx Operation context.
 * @param private_key Private key buffer.
 * @param peer_public_key Peer public key buffer.
 * @param shared_secret Shared secret output buffer.
 * @param shared_secret_len Shared secret length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecdh_compute_shared_secret_restartable(
    noxtls_ecc_restart_t *ctx,
    const ecc_key_t *private_key,
    const ecc_point_t *peer_public_key,
    uint8_t *shared_secret,
    uint32_t *shared_secret_len)
{
    uint32_t budget;
    uint32_t size;
    noxtls_return_t rc;

    if((ctx == NULL) || (private_key == NULL) || (peer_public_key == NULL) ||
       (shared_secret == NULL) || (shared_secret_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((private_key->curve == NULL) || (private_key->d == NULL)) {
        return NOXTLS_RETURN_ECDH_PRIVATE_KEY_INVALID;
    }
    size = private_key->curve->size;
    if(*shared_secret_len < size) {
        return NOXTLS_RETURN_ECDH_OUTPUT_TOO_SMALL;
    }
    if(ctx->op == NOXTLS_ECC_RESTART_IDLE) {
#if NOXTLS_FEATURE_ATECC608
        if(noxtls_ecc_opaque_is_bound(private_key) != 0) {
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
#endif
        if(noxtls_ecc_point_validate_public(peer_public_key, private_key->curve) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_ECDH_PEER_PUBLIC_KEY_INVALID;
        }
        rc = noxtls_ecc_restart_mul_start(&ctx->mul, private_key->d, peer_public_key, private_key->curve, 1U);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        ctx->op = NOXTLS_ECC_RESTART_ECDH;
    } else if((ctx->op != NOXTLS_ECC_RESTART_ECDH) || (ctx->mul.curve != private_key->curve)) {
        return NOXTLS_RETURN_BAD_STATE;
    } else {
        /* MISRA 15.7: resume */
    }

    budget = (ctx->max_ops == 0U) ? UINT32_MAX : ctx->max_ops;
    rc = noxtls_ecc_restart_mul_step(&ctx->mul, &ctx->point, &budget);
    if(rc == NOXTLS_RETURN_IN_PROGRESS) {
        return rc;
    }
    /* (0, 0) is the identity: a zero private key. */
    if(rc == NOXTLS_RETURN_SUCCESS) {
        if(noxtls_ecc_point_validate_public(&ctx->point, private_key->curve) != NOXTLS_RETURN_SUCCESS) {
            rc = NOXTLS_RETURN_ECDH_SHARED_POINT_INFINITY;
        }
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_copy_u8(shared_secret, (size_t)size, ctx->point.x, (size_t)size);
        *shared_secret_len = size;
    }
    noxtls_ecc_restart_free(ctx);
    return rc;
}
#endif /* NOXTLS_FEATURE_ECC_RESTARTABLE */

#endif /* NOXTLS_FEATURE_ECDH */

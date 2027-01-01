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
* File:    noxtls_dtls_common.c
* Summary: DTLS Common Implementation
*
*
*****************************************************************************/

#include <stdint.h>
#include <string.h>
#include "common/noxtls_memory.h"
#include "common/noxtls_debug_printf.h"
#include "noxtls_dtls_common.h"
#include "noxtls_tls_common.h"
#if NOXTLS_FEATURE_TLS13
#include "noxtls_tls13.h"
#endif
#include "noxtls_connection_memory.h"
#include "common/noxtls_ct.h"
#include "drbg/noxtls_drbg.h"
#include "mac/noxtls_hmac.h"
#include "mdigest/sha256/noxtls_sha256.h"
#include "noxtls_ct.h"

/* DTLS builds only; noxtls_dtls_stub.c provides the API without DTLS (sources may be compiled
 * unconditionally by globbing build systems). */
#if NOXTLS_FEATURE_DTLS

static const uint64_t dtls_s_u64_bit[64] = {
    0x0000000000000001ULL,
    0x0000000000000002ULL,
    0x0000000000000004ULL,
    0x0000000000000008ULL,
    0x0000000000000010ULL,
    0x0000000000000020ULL,
    0x0000000000000040ULL,
    0x0000000000000080ULL,
    0x0000000000000100ULL,
    0x0000000000000200ULL,
    0x0000000000000400ULL,
    0x0000000000000800ULL,
    0x0000000000001000ULL,
    0x0000000000002000ULL,
    0x0000000000004000ULL,
    0x0000000000008000ULL,
    0x0000000000010000ULL,
    0x0000000000020000ULL,
    0x0000000000040000ULL,
    0x0000000000080000ULL,
    0x0000000000100000ULL,
    0x0000000000200000ULL,
    0x0000000000400000ULL,
    0x0000000000800000ULL,
    0x0000000001000000ULL,
    0x0000000002000000ULL,
    0x0000000004000000ULL,
    0x0000000008000000ULL,
    0x0000000010000000ULL,
    0x0000000020000000ULL,
    0x0000000040000000ULL,
    0x0000000080000000ULL,
    0x0000000100000000ULL,
    0x0000000200000000ULL,
    0x0000000400000000ULL,
    0x0000000800000000ULL,
    0x0000001000000000ULL,
    0x0000002000000000ULL,
    0x0000004000000000ULL,
    0x0000008000000000ULL,
    0x0000010000000000ULL,
    0x0000020000000000ULL,
    0x0000040000000000ULL,
    0x0000080000000000ULL,
    0x0000100000000000ULL,
    0x0000200000000000ULL,
    0x0000400000000000ULL,
    0x0000800000000000ULL,
    0x0001000000000000ULL,
    0x0002000000000000ULL,
    0x0004000000000000ULL,
    0x0008000000000000ULL,
    0x0010000000000000ULL,
    0x0020000000000000ULL,
    0x0040000000000000ULL,
    0x0080000000000000ULL,
    0x0100000000000000ULL,
    0x0200000000000000ULL,
    0x0400000000000000ULL,
    0x0800000000000000ULL,
    0x1000000000000000ULL,
    0x2000000000000000ULL,
    0x4000000000000000ULL,
    0x8000000000000000ULL
};


/* RFC 9147 5.8.2: the backed-off timer is capped; NoxTLS uses 60 seconds. */
#define DTLS_RETRANSMIT_TIMEOUT_MAX_MS  60000U

/* RFC 9147 5.8.2: initial timer value used when no base timeout is configured. */
#define DTLS_RETRANSMIT_TIMEOUT_DEFAULT_MS  1000U

/* Per-mille scale of retransmit_backoff_ms (2000 doubles the timer). */
#define DTLS_RETRANSMIT_BACKOFF_SCALE  1000U

/**
 * @brief Base retransmission timeout of the current flight.
 * @internal
 *
 * @param[in] ctx The context value.
 * @return The configured base timeout, or the RFC 9147 5.8.2 default of 1000 ms.
 */
static uint32_t dtls_retransmit_base_ms(const dtls_context_t *ctx)
{
    return (ctx->retransmit_base_timeout_ms == 0U) ? DTLS_RETRANSMIT_TIMEOUT_DEFAULT_MS :
        ctx->retransmit_base_timeout_ms;
}

/**
 * @brief Back off the retransmission timer after a retransmission.
 * @internal
 *
 * RFC 9147 5.8.2: the timer value is doubled (here multiplied by the configured
 * backoff) at each retransmission, up to the 60 second ceiling.
 *
 * @param[in,out] ctx The context value.
 */
static void dtls_flight_timer_backoff(dtls_context_t *ctx)
{
    ctx->retransmit_timeout_ms =
        (uint32_t)(((uint64_t)ctx->retransmit_timeout_ms * ctx->retransmit_backoff_ms) /
                   DTLS_RETRANSMIT_BACKOFF_SCALE);
    if(ctx->retransmit_timeout_ms == 0U) {
        ctx->retransmit_timeout_ms = 1U;
    }

    if(ctx->retransmit_timeout_ms > DTLS_RETRANSMIT_TIMEOUT_MAX_MS) {
        ctx->retransmit_timeout_ms = DTLS_RETRANSMIT_TIMEOUT_MAX_MS;
    }
}

/**
 * @brief Restore the retransmission timer and attempt budget for a new flight.
 * @internal
 *
 * RFC 9147 5.8: the timer backs off after every retransmission of a flight and
 * the implementation gives up after a bounded number of them. Only the start of
 * a new flight restores the base value, never a received datagram: duplicates of
 * the peer's previous flight would otherwise hold the timer at its base value.
 * The rate limit of retransmissions answering a repeated peer flight (RFC 9147
 * 5.8.1) starts at the flight's first transmission: a repeat that arrives sooner
 * most likely crossed that transmission.
 *
 * @param[in,out] ctx The context value.
 */
static void dtls_flight_timer_restart(dtls_context_t *ctx)
{
    ctx->retransmit_attempts = 0U;
    ctx->retransmit_exhausted = 0U;
    ctx->peer_retransmits = 0U;
    ctx->peer_retransmit_ms = 0U;
    if(ctx->base.time_callback != NULL) {
        ctx->peer_retransmit_ms = ctx->base.time_callback(ctx->base.user_data);
    }

    ctx->retransmit_timeout_ms = dtls_retransmit_base_ms(ctx);
}

/**
 * @brief Clear the flight buffer.
 * @internal
 *
 * @param[in] ctx The context value.
 */
static void dtls_flight_clear(dtls_context_t *ctx)
{
    if(ctx == NULL) {
        return;
    }

    ctx->flight_buffer_len = 0U;
    dtls_flight_timer_restart(ctx);
}

/** Flight buffer growth granularity (power of two). */
#define DTLS_FLIGHT_GROW_STEP 256U

/** Bytes of a received-bitmap covering len message bytes. */
#define DTLS_RX_MAP_BYTES(len) (((((len) == 0U) ? 1U : (len)) + 7U) / 8U)

/**
 * @brief Test whether byte idx is marked received in a bitmap.
 * @internal
 *
 * @param[in] map Map.
 * @param[in] idx Idx.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t dtls_rx_map_test(const uint8_t *map, uint32_t idx)
{
    return (uint32_t)(((uint32_t)map[idx >> 3U] >> (idx & 7U)) & 1U);
}

/**
 * @brief Mark byte idx received in a bitmap.
 * @internal
 *
 * @param[in,out] map Map.
 * @param[in] idx Idx.
 */
static void dtls_rx_map_set(uint8_t *map, uint32_t idx)
{
    map[idx >> 3U] = (uint8_t)(map[idx >> 3U] | (uint8_t)(1U << (idx & 7U)));
}

/**
 * @brief Bytes held for reassembly (in-progress message + queued future messages).
 * @internal
 *
 * @param[in] ctx DTLS connection context.
 * @param[in] skip Skip.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t dtls_reassembly_bytes_held(const dtls_context_t *ctx, const dtls_reassembly_slot_t *skip)
{
    uint32_t total = 0U;

    if(ctx->handshake_buffer != NULL) {
        total += ctx->handshake_buffer_capacity;
    }
    if(ctx->handshake_received != NULL) {
        total += ctx->handshake_received_len;
    }
    for(uint32_t i = 0U; i < DTLS_REASSEMBLY_QUEUE_SIZE; i += 1U) {
        const dtls_reassembly_slot_t *s = &ctx->reassembly_queue[i];
        if((s != skip) && (s->active != 0U)) {
            total += s->capacity + DTLS_RX_MAP_BYTES(s->capacity);
        }
    }
    return total;
}

/**
 * @brief Handle DTLS flight reserve.
 * @internal
 *
 * @param[in,out] ctx DTLS connection context.
 * @param[in] needed Needed.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t dtls_flight_reserve(dtls_context_t *ctx, uint32_t needed)
{
    uint8_t *new_buf = NULL;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    if((ctx->flight_buffer != NULL) && (needed <= ctx->flight_buffer_capacity)) {
        return NOXTLS_RETURN_SUCCESS;
    }

    if(ctx->flight_buffer_storage != NULL) {
        if(needed > ctx->flight_buffer_storage_capacity) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        if((ctx->flight_buffer != NULL) && (ctx->flight_buffer != ctx->flight_buffer_storage)) {
            (void)noxtls_free(ctx->flight_buffer);
        }
        ctx->flight_buffer = ctx->flight_buffer_storage;
        ctx->flight_buffer_capacity = ctx->flight_buffer_storage_capacity;
        return NOXTLS_RETURN_SUCCESS;
    }

    {
        /* Grow to the bytes needed rounded up to DTLS_FLIGHT_GROW_STEP (not to the next power
         * of two, which wastes up to half the buffer for a large Certificate flight). */
        uint32_t new_capacity;

        if(needed > (UINT32_MAX - DTLS_FLIGHT_GROW_STEP)) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        new_capacity = (needed + (DTLS_FLIGHT_GROW_STEP - 1U)) & ~(DTLS_FLIGHT_GROW_STEP - 1U);
        if(new_capacity < 1024U) {
            new_capacity = 1024U;
        }
        new_buf = (uint8_t*)NOXTLS_REALLOC(ctx->flight_buffer, new_capacity);
        if(new_buf == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        ctx->flight_buffer = new_buf;
        ctx->flight_buffer_capacity = new_capacity;
    }

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Clear the reassembly slot.
 * @internal
 *
 * @param[in] slot The slot value.
 */
static void dtls_reassembly_slot_clear(dtls_reassembly_slot_t *slot)
{
    if(slot == NULL) {
        return;
    }
    if(slot->buffer != NULL) {
        noxtls_secure_zero(slot->buffer, (size_t)((slot->capacity == 0U) ? 1U : slot->capacity));
        (void)noxtls_free(slot->buffer);
    }
    if(slot->received != NULL) {
        (void)noxtls_free(slot->received);
    }
    noxtls_secure_zero((slot), sizeof(*(slot)));
}

/**
 * @brief Clear the reassembly queue.
 * @internal
 *
 * @param[in] ctx The context value.
 */
static void dtls_reassembly_queue_clear(dtls_context_t *ctx)
{
    if(ctx == NULL) {
        return;
    }
    for(uint32_t i = 0U; i < DTLS_REASSEMBLY_QUEUE_SIZE; i += 1U) {
        dtls_reassembly_slot_clear(&ctx->reassembly_queue[i]);
    }
}

/**
 * @brief Find the reassembly slot.
 * @internal
 *
 * @param[in] ctx The context value.
 * @param[in] message_seq The message sequence value.
 * @return The reassembly slot value.
 */
static dtls_reassembly_slot_t *dtls_reassembly_slot_find(dtls_context_t *ctx, uint16_t message_seq)
{
    if(ctx == NULL) {
        return NULL;
    }
    for(uint32_t i = 0U; i < DTLS_REASSEMBLY_QUEUE_SIZE; i += 1U) {
        if((ctx->reassembly_queue[i].active != 0U) && (ctx->reassembly_queue[i].message_seq == message_seq)) {
            return &ctx->reassembly_queue[i];
        }
    }
    return NULL;
}

/**
 * @brief Allocate the reassembly slot.
 * @internal
 *
 * @param[in] ctx The context value.
 * @param[in] incoming_seq Incoming sequence number.
 * @return The reassembly slot value.
 */
static dtls_reassembly_slot_t *dtls_reassembly_slot_alloc(dtls_context_t *ctx, uint16_t incoming_seq)
{
    dtls_reassembly_slot_t *farthest = NULL;
    if(ctx == NULL) {
        return NULL;
    }
    for(uint32_t i = 0U; i < DTLS_REASSEMBLY_QUEUE_SIZE; i += 1U) {
        if(ctx->reassembly_queue[i].active == 0U) {
            return &ctx->reassembly_queue[i];
        }
        if((farthest == NULL) || (ctx->reassembly_queue[i].message_seq > farthest->message_seq)) {
            farthest = &ctx->reassembly_queue[i];
        }
    }
    /* Do not evict a closer future message in favor of a farther-out one. */
    if((farthest != NULL) && (incoming_seq < farthest->message_seq)) {
        dtls_reassembly_slot_clear(farthest);
        return farthest;
    }
    return NULL;
}

/**
 * @brief Store the reassembly slot.
 * @internal
 *
 * @param[in] slot The slot value.
 * @param[in] fragment The fragment value.
 * @return The return value.
 */
static noxtls_return_t dtls_reassembly_slot_reset(dtls_reassembly_slot_t *slot,
                                                   const dtls_handshake_fragment_t *fragment)
{
    uint32_t alloc_len = (uint32_t)((fragment->length == 0U) ? 1U : fragment->length);
    uint32_t map_len = DTLS_RX_MAP_BYTES(fragment->length);

    dtls_reassembly_slot_clear(slot);
    slot->buffer = (uint8_t*)NOXTLS_MALLOC(alloc_len);
    slot->received = (uint8_t*)NOXTLS_MALLOC(map_len);
    if((slot->buffer == NULL) || (slot->received == NULL)) {
        dtls_reassembly_slot_clear(slot);
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    noxtls_secure_zero((slot->buffer), (size_t)(alloc_len));
    noxtls_secure_zero((slot->received), (size_t)(map_len));
    slot->active = 1U;
    slot->msg_type = fragment->msg_type;
    slot->message_seq = fragment->message_seq;
    slot->length = fragment->length;
    slot->capacity = fragment->length;
    slot->received_count = 0U;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Handle DTLS reassembly slot apply bytes.
 * @internal
 *
 * @param[in,out] slot Slot.
 * @param[in] fragment Fragment.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t dtls_reassembly_slot_apply_bytes(dtls_reassembly_slot_t *slot,
                                                         const dtls_handshake_fragment_t *fragment)
{
    uint32_t i = 0U;
    for(i = 0U; i < fragment->fragment_length; i += 1U) {
        uint32_t idx = (uint32_t)(fragment->fragment_offset + i);
        if(dtls_rx_map_test(slot->received, idx) != 0U) {
            if(slot->buffer[idx] != fragment->data[i]) {
                return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
            }
        } else {
            slot->buffer[idx] = fragment->data[i];
            dtls_rx_map_set(slot->received, idx);
            slot->received_count += 1U;
        }
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Handle DTLS reassembly slot store.
 * @internal
 *
 * @param[in] cap_ctx Capacity context.
 * @param[in,out] slot Slot.
 * @param[in] fragment Fragment.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t dtls_reassembly_slot_store(const dtls_context_t *cap_ctx,
                                                   dtls_reassembly_slot_t *slot,
                                                   const dtls_handshake_fragment_t *fragment)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((slot == NULL) || (fragment == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((fragment->length > DTLS_MAX_HANDSHAKE_SIZE) ||
       (fragment->fragment_offset > fragment->length) ||
       (fragment->fragment_length > (fragment->length - fragment->fragment_offset))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((fragment->fragment_length > 0U) && (fragment->data == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((slot->active == 0U) || (slot->message_seq != fragment->message_seq)) {
        if(cap_ctx != NULL) {
            uint32_t held = dtls_reassembly_bytes_held(cap_ctx, slot);
            uint32_t want = fragment->length + DTLS_RX_MAP_BYTES(fragment->length);
            if((held > (uint32_t)NOXTLS_DTLS_REASSEMBLY_MAX_BYTES) ||
               (want > ((uint32_t)NOXTLS_DTLS_REASSEMBLY_MAX_BYTES - held))) {
                /* Over the reassembly budget: drop this future message; the peer
                 * retransmits it once it is the next expected one. */
                dtls_reassembly_slot_clear(slot);
                return NOXTLS_RETURN_SUCCESS;
            }
        }
        rc = dtls_reassembly_slot_reset(slot, fragment);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }
    if((slot->msg_type != fragment->msg_type) || (slot->length != fragment->length)) {
        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }
    return dtls_reassembly_slot_apply_bytes(slot, fragment);
}

/**
 * @brief Take the complete message.
 * @internal
 *
 * @param[in] ctx The context value.
 * @param[in,out] msg_type Message type.
 * @param[in] complete_msg The complete message value.
 * @param[in] complete_len The complete length value.
 * @return The return value.
 */
static noxtls_return_t dtls_reassembly_slot_take_complete(dtls_context_t *ctx,
                                                           uint8_t *msg_type,
                                                           uint8_t **complete_msg,
                                                           uint32_t *complete_len)
{
    dtls_reassembly_slot_t *slot;
    if((ctx == NULL) || (complete_msg == NULL) || (complete_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    slot = dtls_reassembly_slot_find(ctx, ctx->expected_message_seq);
    if((slot == NULL) || (slot->received_count != slot->length)) {
        return NOXTLS_RETURN_TIMEOUT;
    }
    if(msg_type != NULL) {
        *msg_type = slot->msg_type;
    }
    *complete_msg = (uint8_t*)NOXTLS_MALLOC((slot->length == 0U) ? 1U : slot->length);
    if(*complete_msg == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    if(slot->length > 0U) {
        noxtls_copy_u8(*complete_msg, (size_t)slot->length, slot->buffer, (size_t)slot->length);
    }
    *complete_len = slot->length;
    ctx->expected_message_seq += 1U;
    dtls_reassembly_slot_clear(slot);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Add the ACK range.
 * @internal
 *
 * @param[in,out] ctx The context value.
 * @param[in] epoch The epoch value.
 * @param[in] seq The sequence value.
 */
/* NOLINT(bugprone-easily-swappable-parameters): ACK tuple is (epoch,sequence). */
static void dtls_ack_range_add(dtls_context_t *ctx, uint16_t epoch, 
                               uint64_t seq)
{
    if(ctx == NULL) {
        return;
    }

    if((ctx->ack_ranges_min == NULL) || (ctx->ack_ranges_max == NULL) || (ctx->ack_range_capacity == 0U)) {
        uint8_t limit = (uint8_t)((ctx->ack_range_limit == 0U) ? DTLS_MAX_ACK_RANGES : ctx->ack_range_limit);
        ctx->ack_range_capacity = (uint8_t)((limit < 4U) ? limit : 4U);
        ctx->ack_ranges_min = (uint64_t*)NOXTLS_MALLOC(sizeof(uint64_t) * ctx->ack_range_capacity);
        ctx->ack_ranges_max = (uint64_t*)NOXTLS_MALLOC(sizeof(uint64_t) * ctx->ack_range_capacity);
        if((ctx->ack_ranges_min == NULL) || (ctx->ack_ranges_max == NULL)) {
            if(ctx->ack_ranges_min != NULL) {
                (void)noxtls_free(ctx->ack_ranges_min);
            }
            if(ctx->ack_ranges_max != NULL) {
                (void)noxtls_free(ctx->ack_ranges_max);
            }
            ctx->ack_ranges_min = NULL;
            ctx->ack_ranges_max = NULL;
            ctx->ack_range_capacity = 0U;
            ctx->ack_range_count = 0U;
            ctx->ack_range_valid = 0U;
            return;
        }
    }

    if((ctx->ack_pending == 0U) || (ctx->ack_range_valid == 0U) || ((uint16_t)ctx->ack_epoch != epoch) ||
       (ctx->ack_range_count == 0U)) {
        ctx->ack_epoch = epoch;
        ctx->ack_ranges_min[0] = seq;
        ctx->ack_ranges_max[0] = seq;
        ctx->ack_range_count = 1U;
        ctx->ack_range_valid = 1U;
    } else {
        uint8_t merged = 0U;
        for(uint8_t i = 0U; i < ctx->ack_range_count; i += 1U) {
            uint64_t minv = (uint64_t)(ctx->ack_ranges_min[i]);
            uint64_t maxv = (uint64_t)(ctx->ack_ranges_max[i]);
            if(((seq + 1U) >= minv) && (seq <= (maxv + 1U))) {
                if(seq < minv) {
                    ctx->ack_ranges_min[i] = seq;
                }
                if(seq > maxv) {
                    ctx->ack_ranges_max[i] = seq;
                }
                merged = 1U;
                break;
            }
        }
        if(merged == 0U) {
            if(ctx->ack_range_count >= ctx->ack_range_capacity) {
                uint8_t limit = (uint8_t)((ctx->ack_range_limit == 0U) ? DTLS_MAX_ACK_RANGES : ctx->ack_range_limit);
                if(ctx->ack_range_capacity >= limit) {
                    for(uint8_t k = 0U; (k + 1U) < ctx->ack_range_count; k += 1U) {
                        ctx->ack_ranges_min[k] = ctx->ack_ranges_min[k + 1U];
                        ctx->ack_ranges_max[k] = ctx->ack_ranges_max[k + 1U];
                    }
                    if(ctx->ack_range_count > 0U) {
                        ctx->ack_range_count--;
                    }
                } else {
                    uint8_t new_capacity = (uint8_t)(ctx->ack_range_capacity << 1U);
                    if(new_capacity > limit) {
                        new_capacity = limit;
                    }
                    {
                        size_t new_bytes = sizeof(uint64_t) * new_capacity;
                        size_t copy_bytes = sizeof(uint64_t) * ctx->ack_range_count;
                        uint64_t *new_min = (uint64_t*)NOXTLS_MALLOC(new_bytes);
                        uint64_t *new_max = (uint64_t*)NOXTLS_MALLOC(new_bytes);
                        if((new_min == NULL) || (new_max == NULL)) {
                            if(new_min != NULL) {
                                (void)noxtls_free(new_min);
                            }
                            if(new_max != NULL) {
                                (void)noxtls_free(new_max);
                            }
                            return;
                        }
                        noxtls_copy_u8((uint8_t *)(void *)new_min, (size_t)copy_bytes, (const uint8_t *)(const void *)ctx->ack_ranges_min, (size_t)copy_bytes);
                        noxtls_copy_u8((uint8_t *)(void *)new_max, (size_t)copy_bytes, (const uint8_t *)(const void *)ctx->ack_ranges_max, (size_t)copy_bytes);
                        (void)noxtls_free(ctx->ack_ranges_min);
                        (void)noxtls_free(ctx->ack_ranges_max);
                        ctx->ack_ranges_min = new_min;
                        ctx->ack_ranges_max = new_max;
                        ctx->ack_range_capacity = new_capacity;
                    }
                }
            }
            if(ctx->ack_range_count < ctx->ack_range_capacity) {
                uint8_t idx = (uint8_t)(ctx->ack_range_count);
                ctx->ack_ranges_min[idx] = seq;
                ctx->ack_ranges_max[idx] = seq;
                ctx->ack_range_count += 1U;
                merged = 1U;
                (void)merged;
            } else {
                /* MISRA 15.7: final else path */
                return;
            }
        }

        for(uint8_t i = 0U; i < ctx->ack_range_count; i += 1U) {
            for(uint8_t j = (uint8_t)(i + 1U); j < ctx->ack_range_count; ) {
                uint64_t imin = (uint64_t)(ctx->ack_ranges_min[i]);
                uint64_t imax = (uint64_t)(ctx->ack_ranges_max[i]);
                uint64_t jmin = (uint64_t)(ctx->ack_ranges_min[j]);
                uint64_t jmax = (uint64_t)(ctx->ack_ranges_max[j]);
                if((jmin <= (imax + 1U)) && ((jmax + 1U) >= imin)) {
                    if(jmin < imin) {
                        ctx->ack_ranges_min[i] = jmin;
                    }
                    if(jmax > imax) {
                        ctx->ack_ranges_max[i] = jmax;
                    }
                    for(uint8_t k = j; (k + 1U) < ctx->ack_range_count; k += 1U) {
                        ctx->ack_ranges_min[k] = ctx->ack_ranges_min[k + 1U];
                        ctx->ack_ranges_max[k] = ctx->ack_ranges_max[k + 1U];
                    }
                    ctx->ack_range_count--;
                } else {
                    j += 1U;
                }
            }
        }
    }

    ctx->ack_range_min = ctx->ack_ranges_min[0];
    ctx->ack_range_max = ctx->ack_ranges_max[0];
    for(uint8_t i = 1U; i < ctx->ack_range_count; i += 1U) {
        if(ctx->ack_ranges_min[i] < ctx->ack_range_min) {
            ctx->ack_range_min = ctx->ack_ranges_min[i];
        }
        if(ctx->ack_ranges_max[i] > ctx->ack_range_max) {
            ctx->ack_range_max = ctx->ack_ranges_max[i];
        }
    }
    ctx->ack_seq = ctx->ack_range_max;
}

static int dtls_parse_record_epoch_seq(const uint8_t *record, uint16_t record_len,
                                       uint16_t *epoch, uint64_t *seq);

/**
 * @brief Check the anti-amplification limit for @p len more bytes to an unvalidated peer.
 *
 * RFC 9147 section 5.1 / RFC 6347 section 4.2.1: until the peer's address is validated a server
 * sends at most anti_amp_factor times the bytes it received, retransmissions included.
 *
 * @param[in] ctx The context value.
 * @param[in] len Bytes about to be sent.
 * @return 1 when the bytes may be sent, 0 otherwise.
 */
int noxtls_dtls_anti_amp_allows(const dtls_context_t *ctx, uint32_t len)
{
    if(ctx == NULL) {
        return 0;
    }
    if((ctx->base.role != TLS_ROLE_SERVER) || (ctx->validated != 0U) || (ctx->anti_amp_factor == 0U)) {
        return 1;
    }
    if(ctx->bytes_received == 0U) {
        return 0;
    }
    return ((ctx->bytes_sent + (uint64_t)len) <= (ctx->bytes_received * (uint64_t)ctx->anti_amp_factor)) ? 1 : 0;
}

/**
 * @brief Handle DTLS anti amp allows.
 * @internal
 *
 * @param[in] ctx DTLS connection context.
 * @param[in] len Length of the input data in bytes.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int dtls_anti_amp_allows(const dtls_context_t *ctx, uint32_t len)
{
    return noxtls_dtls_anti_amp_allows(ctx, len);
}

/**
 * @brief Restart the retransmission budget when the peer made progress.
 * @internal
 *
 * The budget (retransmit_max_attempts) covers all retransmissions of one flight, timer driven
 * and peer triggered, across receive calls. It restarts when a new flight is buffered or when
 * the next expected handshake message changed (the peer's flight advanced).
 *
 * @param[in,out] ctx The context value.
 */
static void dtls_retransmit_note_progress(dtls_context_t *ctx)
{
    if(ctx->expected_message_seq != ctx->retransmit_progress_seq) {
        ctx->retransmit_progress_seq = ctx->expected_message_seq;
        ctx->retransmit_count = 0U;
    }
}

/* Flight buffer entry: [flags:1 bit | length:15 bits][record header:13][record body]. */
#define DTLS_FLIGHT_ENTRY_HEADER_SIZE   2U
#define DTLS_FLIGHT_ENTRY_FLAG_BIT      0x8000U
#define DTLS_FLIGHT_ENTRY_LEN_MASK      0x7FFFU
/* Written over the version byte of a flight record the peer acknowledged: it is not sent again. */
#define DTLS_FLIGHT_ACKED               0xACU

/**
 * @brief Append one record (header and body given separately) to the flight buffer.
 * @internal
 *
 * @param[in] ctx The context value.
 * @param[in] flags DTLS_FLIGHT_ENTRY_* flags of the entry.
 * @param[in] header The record header (or the whole record when @p body is NULL).
 * @param[in] header_len The header length.
 * @param[in] body Optional record body.
 * @param[in] body_len The body length.
 * @return The return value.
 */
static noxtls_return_t dtls_flight_append(dtls_context_t *ctx, uint8_t flags,
                                          const uint8_t *header, uint32_t header_len,
                                          const uint8_t *body, uint32_t body_len)
{
    uint32_t needed = 0U;
    uint32_t record_len = 0U;
    noxtls_return_t reserve_rc = NOXTLS_RETURN_FAILED;

    if((ctx == NULL) || (header == NULL) || (header_len == 0U) || ((body == NULL) && (body_len > 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    if((header_len > DTLS_FLIGHT_ENTRY_LEN_MASK) || (body_len > (DTLS_FLIGHT_ENTRY_LEN_MASK - header_len))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    record_len = header_len + body_len;
    if(record_len > ((UINT32_MAX - ctx->flight_buffer_len) - DTLS_FLIGHT_ENTRY_HEADER_SIZE)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    needed = ctx->flight_buffer_len + DTLS_FLIGHT_ENTRY_HEADER_SIZE + record_len;
    reserve_rc = dtls_flight_reserve(ctx, needed);
    if(reserve_rc != NOXTLS_RETURN_SUCCESS) {
        return reserve_rc;
    }
    if(ctx->flight_buffer_len == 0U) {
        /* First record of a new flight (the previous one was cleared or ACKed): fresh
         * retransmission budget and timer. */
        ctx->retransmit_count = 0U;
        ctx->retransmit_progress_seq = ctx->expected_message_seq;
        dtls_flight_timer_restart(ctx);
    }
    /* The peer answers this flight starting with the message we expect next. */
    ctx->peer_flight_start_seq = ctx->expected_message_seq;

    {
        uint32_t word = record_len;
        if((flags & DTLS_FLIGHT_ENTRY_PROTECT) != 0U) {
            word |= DTLS_FLIGHT_ENTRY_FLAG_BIT;
        }
        ctx->flight_buffer[ctx->flight_buffer_len] = (uint8_t)((word >> 8U) & 0xFFU);
        ctx->flight_buffer[ctx->flight_buffer_len + 1U] = (uint8_t)(word & 0xFFU);
    }
    noxtls_copy_u8(&ctx->flight_buffer[ctx->flight_buffer_len + DTLS_FLIGHT_ENTRY_HEADER_SIZE], (size_t)header_len,
                   header, (size_t)header_len);
    if(body_len > 0U) {
        noxtls_copy_u8(&ctx->flight_buffer[ctx->flight_buffer_len + DTLS_FLIGHT_ENTRY_HEADER_SIZE + header_len],
                       (size_t)body_len, body, (size_t)body_len);
    }
    ctx->flight_buffer_len += DTLS_FLIGHT_ENTRY_HEADER_SIZE + record_len;

    return NOXTLS_RETURN_SUCCESS;
}

static void dtls_write_uint16(uint8_t *buf, uint16_t value);
static uint32_t dtls12_cid_tx_len(const dtls_context_t *ctx, uint16_t epoch);
static uint32_t dtls12_cid_apply(const dtls_context_t *ctx, uint8_t *record, uint32_t record_len,
                                 uint32_t capacity);
static void dtls_write_uint48(uint8_t *buf, uint64_t value);
static void dtls_flight_begin_if_answered(dtls_context_t *ctx);
static uint16_t dtls_read_uint16(const uint8_t *buf);

/**
 * @brief Check whether a version uses the DTLS 1.2 record layer (DTLS 1.0 / 1.2).
 * @internal
 *
 * @param[in] version The context version.
 * @return 1 for DTLS 1.0 / 1.2, 0 otherwise.
 */
static int dtls_is_v12_record_layer(uint16_t version)
{
    return ((version == DTLS_VERSION_1_2) || (version == DTLS_VERSION_1_0)) ? 1 : 0;
}

/**
 * @brief Hand a datagram to the transport and add it to the record dump.
 * @internal
 *
 * @param[in] ctx The context value.
 * @param[in] data The datagram.
 * @param[in] len Its length.
 * @return The send callback result.
 */
static int32_t dtls_send_datagram(dtls_context_t *ctx, const uint8_t *data, uint32_t len)
{
    noxtls_tls_record_dump(1U, data, len);
    return ctx->base.send_callback(ctx->base.user_data, data, len);
}

/**
 * @brief DTLS 1.2: resend one buffered record with a fresh record sequence number.
 * @internal
 *
 * RFC 6347 4.2.4: retransmitted messages are sent in new records. Records of the previous
 * write epoch (ClientKeyExchange / ChangeCipherSpec before the Finished) use that epoch's
 * sequence counter; protected records are re-protected under the current write epoch.
 *
 * @param[in,out] ctx The context value.
 * @param[in] flags The entry flags.
 * @param[in,out] rec The buffered record (its sequence number field is rewritten).
 * @param[in] rec_len The buffered record length.
 * @return NOXTLS_RETURN_SUCCESS when sent, NOXTLS_RETURN_NOT_SUPPORTED when the record cannot be resent (stale epoch) and is skipped, an error otherwise.
 */
static noxtls_return_t dtls12_flight_resend_record(dtls_context_t *ctx, uint8_t flags,
                                                   uint8_t *rec, uint32_t rec_len)
{
    uint16_t rec_epoch = 0U;
    uint64_t *seq_counter = NULL;
    int32_t sent = 0;

    if(rec_len < DTLS_RECORD_HEADER_SIZE) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    /* Retransmissions count against the anti-amplification limit like the first send. */
    if(dtls_anti_amp_allows(ctx, rec_len) == 0) {
        return NOXTLS_RETURN_TIMEOUT;
    }
    rec_epoch = dtls_read_uint16(&rec[DTLS_RECORD_EPOCH_OFFSET]);
    if(((flags & DTLS_FLIGHT_ENTRY_PROTECT) == 0U) && (rec_epoch != (uint16_t)DTLS_EPOCH_UNENCRYPTED)) {
        /* Already protected by the caller: the MAC binds the sequence number, resend verbatim. */
        sent = dtls_send_datagram(ctx, rec, rec_len);
        if(sent < 0) {
            return NOXTLS_RETURN_FAILED;
        }
        ctx->bytes_sent += (uint64_t)(uint32_t)sent;
        return NOXTLS_RETURN_SUCCESS;
    }
    if(rec_epoch == ctx->epoch) {
        seq_counter = &ctx->write_seq_num;
    } else if(((uint32_t)rec_epoch + 1U) == (uint32_t)ctx->epoch) {
        seq_counter = &ctx->prev_write_seq_num;
    } else {
        /* MISRA 15.7: keys for any other epoch are not retained */
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if(*seq_counter >= DTLS_SEQ_NUM_MASK) {
        return NOXTLS_RETURN_FAILED;
    }

    if((flags & DTLS_FLIGHT_ENTRY_PROTECT) != 0U) {
        uint8_t *out = noxtls_tls_record_tx_buffer(&ctx->base, NULL);
        uint32_t out_len = noxtls_tls_record_tx_buffer_size(&ctx->base) - DTLS_RECORD_HEADER_SIZE;
        noxtls_return_t rc = NOXTLS_RETURN_FAILED;
        if((rec_epoch != ctx->epoch) || (ctx->protect_record == NULL) || (out == NULL)) {
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
        rc = ctx->protect_record(ctx, rec[DTLS_RECORD_TYPE_OFFSET], &rec[DTLS_RECORD_DATA_OFFSET],
                                 rec_len - DTLS_RECORD_HEADER_SIZE, &out[DTLS_RECORD_DATA_OFFSET], &out_len);
        if((rc != NOXTLS_RETURN_SUCCESS) || (out_len > 0xFFFFU)) {
            return NOXTLS_RETURN_FAILED;
        }
        noxtls_copy_u8(out, (size_t)DTLS_RECORD_HEADER_SIZE, rec, (size_t)DTLS_RECORD_HEADER_SIZE);
        dtls_write_uint48(&out[DTLS_RECORD_SEQUENCE_OFFSET], *seq_counter);
        dtls_write_uint16(&out[DTLS_RECORD_LENGTH_OFFSET], (uint16_t)out_len);
        /* The sequence number (AEAD nonce) is consumed by the seal, whatever the transport
         * reports: a failed or short send may still have emitted the record. */
        *seq_counter += 1U;
        sent = dtls_send_datagram(ctx, out,
                                       dtls12_cid_apply(ctx, out, DTLS_RECORD_HEADER_SIZE + out_len,
                                                        noxtls_tls_record_tx_buffer_size(&ctx->base)));
        if(sent < 0) {
            return NOXTLS_RETURN_FAILED;
        }
    } else {
        dtls_write_uint48(&rec[DTLS_RECORD_SEQUENCE_OFFSET], *seq_counter);
        *seq_counter += 1U;
        sent = dtls_send_datagram(ctx, rec, rec_len);
        if(sent < 0) {
            return NOXTLS_RETURN_FAILED;
        }
    }
    ctx->bytes_sent += (uint64_t)(uint32_t)sent;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Bytes a record of @p epoch grows by when it is sent in the RFC 9146 format (0: it is not).
 * @internal
 *
 * @param[in] ctx DTLS connection context.
 * @param[in] epoch Epoch.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t dtls12_cid_tx_len(const dtls_context_t *ctx, uint16_t epoch)
{
#if NOXTLS_FEATURE_DTLS12_CID
    if((ctx->base.version == DTLS_VERSION_1_2) && (ctx->cid12_negotiated != 0U) &&
       (epoch != (uint16_t)DTLS_EPOCH_UNENCRYPTED)) {
        return (uint32_t)ctx->peer_connection_id_len;
    }
#else
    (void)ctx;
    (void)epoch;
#endif
    return 0U;
}

/**
 * @brief Turn a built DTLS 1.2 record with a protected body into a tls12_cid record.
 * @internal
 *
 * Inserts the peer's Connection ID in front of the length field and sets the content type.
 * A record that does not use a Connection ID is left unchanged.
 *
 * @param[in] ctx DTLS connection context.
 * @param[in,out] record Input data buffer.
 * @param[in] record_len Length of the input data in bytes.
 * @param[in] capacity Maximum capacity of the output buffer in bytes.
 * @return The new record length (unchanged without a Connection ID or without room).
 */
static uint32_t dtls12_cid_apply(const dtls_context_t *ctx, uint8_t *record, uint32_t record_len,
                                 uint32_t capacity)
{
#if NOXTLS_FEATURE_DTLS12_CID
    uint32_t cid_len = dtls12_cid_tx_len(ctx, dtls_read_uint16(&record[DTLS_RECORD_EPOCH_OFFSET]));

    if((cid_len != 0U) && (record_len >= DTLS_RECORD_HEADER_SIZE) && ((record_len + cid_len) <= capacity)) {
        noxtls_move_u8(&record[(uint32_t)DTLS_RECORD_LENGTH_OFFSET + cid_len],
                       (size_t)(capacity - (uint32_t)DTLS_RECORD_LENGTH_OFFSET - cid_len),
                       &record[DTLS_RECORD_LENGTH_OFFSET],
                       (size_t)(record_len - (uint32_t)DTLS_RECORD_LENGTH_OFFSET));
        noxtls_copy_u8(&record[DTLS_RECORD_LENGTH_OFFSET], (size_t)cid_len, ctx->peer_connection_id,
                       (size_t)cid_len);
        record[DTLS_RECORD_TYPE_OFFSET] = TLS_RECORD_TLS12_CID;
        return record_len + cid_len;
    }
#else
    (void)ctx;
    (void)record;
    (void)capacity;
#endif
    return record_len;
}

/**
 * @brief One flight entry.
 * @internal
 *
 * @param[in] ctx The context value.
 * @param[in] offset Offset of the entry in the flight buffer.
 * @param[out] rec_offset Offset of the entry's record header.
 * @param[out] rec_len Length of the record header and body.
 * @return 1 when @p offset holds a whole entry, 0 otherwise.
 */
static int dtls_flight_entry(const dtls_context_t *ctx, uint32_t offset, uint32_t *rec_offset, uint16_t *rec_len)
{
    uint16_t word;

    if((ctx->flight_buffer == NULL) || ((offset + DTLS_FLIGHT_ENTRY_HEADER_SIZE) > ctx->flight_buffer_len)) {
        return 0;
    }
    word = (uint16_t)(((uint16_t)ctx->flight_buffer[offset] << 8U) | (uint16_t)ctx->flight_buffer[offset + 1U]);
    *rec_len = (uint16_t)(word & DTLS_FLIGHT_ENTRY_LEN_MASK);
    *rec_offset = offset + DTLS_FLIGHT_ENTRY_HEADER_SIZE;
    return ((*rec_len >= DTLS_RECORD_HEADER_SIZE) && ((*rec_offset + *rec_len) <= ctx->flight_buffer_len)) ? 1 : 0;
}

/**
 * @brief DTLS 1.3: mark the flight record sent as (@p epoch, @p seq) acknowledged (RFC 9147 7). Returns 1 when the record was buffered and not yet marked; @p msg_type (may be NULL) then receives the handshake type of a protected record.
 *
 * @param[in,out] ctx DTLS connection context.
 * @param[in] epoch Epoch.
 * @param[in] seq Sequence number.
 * @param[in,out] msg_type Message type.
 * @return Computed value.
 */
uint8_t noxtls_dtls_flight_ack_record(dtls_context_t *ctx, uint16_t epoch, uint64_t seq, uint8_t *msg_type)
{
    uint32_t offset = 0U;
    uint32_t rec_offset = 0U;
    uint16_t rec_len = 0U;

    if((ctx == NULL) || (dtls_is_v12_record_layer(ctx->base.version) != 0)) {
        return 0U;
    }
    while(dtls_flight_entry(ctx, offset, &rec_offset, &rec_len) != 0) {
        uint8_t *record = &ctx->flight_buffer[rec_offset];
        uint16_t rec_epoch = 0U;
        uint64_t rec_seq = 0U;

        if((dtls_parse_record_epoch_seq(record, rec_len, &rec_epoch, &rec_seq) != 0) &&
           (rec_epoch == epoch) && (rec_seq == seq) && (record[DTLS_RECORD_VERSION_OFFSET] != DTLS_FLIGHT_ACKED)) {
            record[DTLS_RECORD_VERSION_OFFSET] = DTLS_FLIGHT_ACKED;
            if((msg_type != NULL) && (rec_len > DTLS_RECORD_HEADER_SIZE)) {
                *msg_type = record[DTLS_RECORD_HEADER_SIZE];
            }
            return 1U;
        }
        offset = rec_offset + rec_len;
    }
    return 0U;
}

/**
 * @brief DTLS 1.3: mark every buffered record of @p epoch acknowledged (implicit acknowledgement).
 *
 * @param[in,out] ctx DTLS connection context.
 * @param[in] epoch Epoch.
 */
void noxtls_dtls_flight_ack_epoch(dtls_context_t *ctx, uint16_t epoch)
{
    uint32_t offset = 0U;
    uint32_t rec_offset = 0U;
    uint16_t rec_len = 0U;

    if((ctx == NULL) || (dtls_is_v12_record_layer(ctx->base.version) != 0)) {
        return;
    }
    while(dtls_flight_entry(ctx, offset, &rec_offset, &rec_len) != 0) {
        uint16_t rec_epoch = 0U;
        uint64_t rec_seq = 0U;

        if((dtls_parse_record_epoch_seq(&ctx->flight_buffer[rec_offset], rec_len, &rec_epoch, &rec_seq) != 0) &&
           (rec_epoch == epoch)) {
            ctx->flight_buffer[rec_offset + (uint32_t)DTLS_RECORD_VERSION_OFFSET] = DTLS_FLIGHT_ACKED;
        }
        offset = rec_offset + rec_len;
    }
}

/**
 * @brief Check whether ACKs cover the whole buffered flight.
 *
 * RFC 9147 7.1: an ACK for a complete flight cancels its retransmission.
 *
 * @param[in] ctx The context value.
 * @return 1U when every record of the DTLS 1.3 flight was acknowledged, 0U otherwise.
 */
uint8_t noxtls_dtls_flight_acked(const dtls_context_t *ctx)
{
    uint32_t offset = 0U;
    uint32_t rec_offset = 0U;
    uint16_t rec_len = 0U;
    uint32_t record_count = 0U;

    if((ctx == NULL) || (dtls_is_v12_record_layer(ctx->base.version) != 0)) {
        return 0U;
    }
    while(dtls_flight_entry(ctx, offset, &rec_offset, &rec_len) != 0) {
        if(ctx->flight_buffer[rec_offset + (uint32_t)DTLS_RECORD_VERSION_OFFSET] != DTLS_FLIGHT_ACKED) {
            return 0U;
        }
        record_count += 1U;
        offset = rec_offset + rec_len;
    }

    return ((record_count > 0U) && (offset == ctx->flight_buffer_len)) ? 1U : 0U;
}

/**
 * @brief Handle DTLS flight acked.
 * @internal
 *
 * @param[in] ctx DTLS connection context.
 * @return Computed value.
 */
static uint8_t dtls_flight_acked(const dtls_context_t *ctx)
{
    return noxtls_dtls_flight_acked(ctx);
}

/**
 * @brief DTLS 1.3: give a buffered unprotected record a new record number before it is resent.
 * @internal
 *
 * RFC 9147 4.2: record numbers are not repeated; each transmission of a handshake message is a
 * new record. A peer that saw (or was made to see) the earlier number would drop a verbatim copy.
 *
 * @param[in,out] ctx The context value.
 * @param[in,out] rec The buffered record; protected epochs are left unchanged.
 */
static void dtls13_renumber_plaintext(dtls_context_t *ctx, uint8_t *rec)
{
    uint64_t sequence = ctx->plaintext_write_seq_num;

    if((dtls_read_uint16(&rec[DTLS_RECORD_EPOCH_OFFSET]) != (uint16_t)DTLS_EPOCH_UNENCRYPTED) ||
       (sequence >= DTLS_SEQ_NUM_MASK)) {
        return;
    }
    dtls_write_uint48(&rec[DTLS_RECORD_SEQUENCE_OFFSET], sequence);
    ctx->plaintext_write_seq_num = sequence + 1U;
    if(ctx->epoch == (uint16_t)DTLS_EPOCH_UNENCRYPTED) {
        ctx->write_seq_num = ctx->plaintext_write_seq_num;
    }
    if((ctx->flight_has_range != 0U) && (ctx->flight_epoch == (uint64_t)DTLS_EPOCH_UNENCRYPTED) &&
       (sequence > ctx->flight_max_seq)) {
        ctx->flight_max_seq = sequence;
    }
}

/**
 * @brief Retransmit the flight buffer.
 * @internal
 *
 * @param[in] ctx The context value.
 * @return The return value.
 */
static noxtls_return_t dtls_flight_retransmit(dtls_context_t *ctx)
{
    uint32_t offset = 0U;
    uint32_t sent_records = 0U;
    uint8_t protected_range_started = 0U;
    int v12 = 0;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    if((ctx->flight_buffer_len == 0U) || (ctx->base.send_callback == NULL)) {
        return NOXTLS_RETURN_FAILED;
    }
    v12 = dtls_is_v12_record_layer(ctx->base.version);

    if(dtls_flight_acked(ctx) != 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }

    /* DTLS 1.2 has no ACKs: the whole flight is resent (RFC 6347 4.2.4). */
    while(((offset + DTLS_FLIGHT_ENTRY_HEADER_SIZE) <= ctx->flight_buffer_len) &&
          ((v12 != 0) || (sent_records < DTLS_RETRANSMIT_RECORD_BURST))) {
        uint16_t rec_word = (uint16_t)((uint16_t)(((uint16_t)ctx->flight_buffer[offset] << 8U) | (uint16_t)ctx->flight_buffer[offset + 1U]));
        uint16_t rec_len = (uint16_t)(rec_word & DTLS_FLIGHT_ENTRY_LEN_MASK);
        uint8_t rec_flags = (uint8_t)(((rec_word & DTLS_FLIGHT_ENTRY_FLAG_BIT) != 0U) ? DTLS_FLIGHT_ENTRY_PROTECT : 0U);
        uint32_t rec_offset = (uint32_t)(offset + DTLS_FLIGHT_ENTRY_HEADER_SIZE);
        uint16_t rec_epoch = 0U;
        uint64_t rec_seq = 0U;
        if((rec_offset + rec_len) > ctx->flight_buffer_len) {
            return NOXTLS_RETURN_FAILED;
        }

        if(v12 != 0) {
            noxtls_return_t rc = dtls12_flight_resend_record(ctx, rec_flags, &ctx->flight_buffer[rec_offset], rec_len);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                sent_records += 1U;
            } else if(rc != NOXTLS_RETURN_NOT_SUPPORTED) {
                return rc;
            } else {
                /* Stale epoch: the record cannot be resent any more; skip it. */
            }
        } else if(dtls_anti_amp_allows(ctx, rec_len) == 0) {
            /* Unvalidated peer: retransmissions are bounded by the anti-amplification limit. */
            return NOXTLS_RETURN_TIMEOUT;
        } else if((rec_flags & DTLS_FLIGHT_ENTRY_PROTECT) != 0U) {
            if((rec_len < DTLS_RECORD_HEADER_SIZE) || (ctx->retransmit_handshake == NULL)) {
                return NOXTLS_RETURN_FAILED;
            }

            if(ctx->flight_buffer[rec_offset + (uint32_t)DTLS_RECORD_VERSION_OFFSET] == DTLS_FLIGHT_ACKED) {
                /* Already acknowledged by peer: skip retransmitting this record. */
            } else {
                rec_epoch = dtls_read_uint16(&ctx->flight_buffer[rec_offset + (uint32_t)DTLS_RECORD_EPOCH_OFFSET]);
                noxtls_return_t rc = ctx->retransmit_handshake(ctx, rec_epoch,
                    &ctx->flight_buffer[rec_offset + DTLS_RECORD_HEADER_SIZE],
                    (uint32_t)rec_len - DTLS_RECORD_HEADER_SIZE, &rec_seq);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }

                dtls_write_uint48(&ctx->flight_buffer[rec_offset + (uint32_t)DTLS_RECORD_SEQUENCE_OFFSET], rec_seq);
                if((ctx->flight_epoch != rec_epoch) || (protected_range_started == 0U)) {
                    ctx->flight_epoch = rec_epoch;
                    ctx->flight_min_seq = rec_seq;
                    ctx->flight_max_seq = rec_seq;
                } else {
                    if(rec_seq < ctx->flight_min_seq) {
                        ctx->flight_min_seq = rec_seq;
                    }
                    if(rec_seq > ctx->flight_max_seq) {
                        ctx->flight_max_seq = rec_seq;
                    }
                }

                ctx->flight_has_range = 1U;
                protected_range_started = 1U;
                sent_records += 1U;
            }
        } else if(ctx->flight_buffer[rec_offset + (uint32_t)DTLS_RECORD_VERSION_OFFSET] != DTLS_FLIGHT_ACKED) {
            if(rec_len >= DTLS_RECORD_HEADER_SIZE) {
                dtls13_renumber_plaintext(ctx, &ctx->flight_buffer[rec_offset]);
            }
            if(dtls_send_datagram(ctx, &ctx->flight_buffer[rec_offset],
                                       rec_len) < 0) {
                return NOXTLS_RETURN_FAILED;
            }
            ctx->bytes_sent += (uint64_t)rec_len;
            sent_records += 1U;
        } else {
            /* MISRA 15.7: acknowledged record, not resent */
        }

        offset = rec_offset + rec_len;
    }

    if((ctx->base.time_callback != NULL) && (sent_records > 0U)) {
        ctx->last_flight_sent_ms = ctx->base.time_callback(ctx->base.user_data);
    }

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Write the uint16_t to the buffer.
 * @internal
 *
 * @param[in] buf The buffer value.
 * @param[in] value The value value.
 */
static void dtls_write_uint16(uint8_t *buf, uint16_t value)
{
    buf[0] = (uint8_t)(((uint32_t)(uint32_t)value >> 8U) & 0xFFU);
    buf[1] = (uint8_t)(value & 0xFFU);
}

/**
 * @brief Compute the max fragment for the version.
 * @internal
 *
 * @param[in] mtu The mtu value.
 * @param[in] version The version value.
 * @return The max fragment value.
 */
static uint32_t dtls_compute_max_fragment_for_version(uint16_t mtu, uint16_t version)
{
    uint32_t usable = 0U;
    uint32_t record_overhead = DTLS_RECORD_HEADER_SIZE;
    if(version == DTLS_VERSION_1_3) {
        record_overhead = DTLS13_UNIFIED_HEADER_WITH_LEN + DTLS13_RECORD_NUMBER_ENC_LEN;
    }
    if(mtu <= (record_overhead + DTLS_HANDSHAKE_HEADER_SIZE)) {
        return DTLS_MIN_FRAGMENT_SIZE;
    }
    usable = (uint32_t)mtu - record_overhead - DTLS_HANDSHAKE_HEADER_SIZE;
    if(usable > DTLS_MAX_FRAGMENT_SIZE) {
        usable = DTLS_MAX_FRAGMENT_SIZE;
    }
    if(usable < DTLS_MIN_FRAGMENT_SIZE) {
        usable = DTLS_MIN_FRAGMENT_SIZE;
    }
    return usable;
}


/**
 * @brief Write the uint24_t to the buffer.
 * @internal
 *
 * @param[in] buf The buffer value.
 * @param[in] value The value value.
 */
static void dtls_write_uint24(uint8_t *buf, uint32_t value)
{
    buf[0] = (uint8_t)((value >> 16U) & 0xFFU);
    buf[1] = (uint8_t)((value >> 8U) & 0xFFU);
    buf[2] = (uint8_t)(value & 0xFFU);
}

/**
 * @brief Write the uint48_t to the buffer.
 * @internal
 *
 * @param[in] buf The buffer value.
 * @param[in] value The value value.
 */
static void dtls_write_uint48(uint8_t *buf, uint64_t value)
{
    buf[0] = (uint8_t)((value >> 40U) & 0xFFU);
    buf[1] = (uint8_t)((value >> 32U) & 0xFFU);
    buf[2] = (uint8_t)((value >> 24U) & 0xFFU);
    buf[3] = (uint8_t)((value >> 16U) & 0xFFU);
    buf[4] = (uint8_t)((value >> 8U) & 0xFFU);
    buf[5] = (uint8_t)(value & 0xFFU);
}

/**
 * @brief Read the uint16_t from the buffer.
 * @internal
 *
 * @param[in] buf The buffer value.
 * @return The uint16_t value.
 */
static uint16_t dtls_read_uint16(const uint8_t *buf)
{
    return (uint16_t)((uint16_t)(((uint16_t)buf[0] << 8U) | (uint16_t)buf[1]));
}

/**
 * @brief Read the uint24_t from the buffer.
 * @internal
 *
 * @param[in] buf The buffer value.
 * @return The uint24_t value.
 */
static uint32_t dtls_read_uint24(const uint8_t *buf)
{
    return (uint32_t)((uint32_t)(((uint32_t)buf[0] << 16U) | ((uint32_t)buf[1] << 8U) | (uint32_t)buf[2]));
}

/**
 * @brief Read the uint48_t from the buffer.
 * @internal
 *
 * @param[in] buf The buffer value.
 * @return The uint48_t value.
 */
static uint64_t dtls_read_uint48(const uint8_t *buf)
{
    return ((uint64_t)buf[0] << 40U) |
           ((uint64_t)buf[1] << 32U) |
           ((uint64_t)buf[2] << 24U) |
           ((uint64_t)buf[3] << 16U) |
           ((uint64_t)buf[4] << 8U) |
           (uint64_t)buf[5];
}

/**
 * @brief Parse the record epoch and sequence.
 * @internal
 *
 * @param[in] record The record value.
 * @param[in] record_len The record length value.
 * @param[out] epoch The epoch value.
 * @param[out] seq The sequence value.
 * @return The return value.
 */
static int dtls_parse_record_epoch_seq(const uint8_t *record, uint16_t record_len,
                                       uint16_t *epoch, uint64_t *seq)
{
    if((record == NULL) || (epoch == NULL) || (seq == NULL) || (record_len < DTLS_RECORD_HEADER_SIZE)) {
        return 0;
    }
    if((record[0] & 0xE0U) == DTLS13_UNIFIED_FIXED_BITS) {
        /* DTLS 1.3 ciphertext: the record number is encrypted, so it cannot be matched
         * against ACK ranges here; report it as unknown so it is retransmitted. */
        uint8_t epoch_bits = (uint8_t)(record[0] & DTLS13_UNIFIED_EPOCH_MASK);
        *epoch = (uint16_t)epoch_bits;
        *seq = 0;
        return 0;
    }
    *epoch = dtls_read_uint16(&record[DTLS_RECORD_EPOCH_OFFSET]);
    *seq = dtls_read_uint48(&record[DTLS_RECORD_SEQUENCE_OFFSET]);
    return 1;
}

/**
 * @brief Initialize the DTLS context.
 *
 * @param[in] ctx The context value.
 * @param[in] role The role value.
 * @param[in] version The version value.
 * @return The return value.
 */
noxtls_return_t noxtls_dtls_context_init(dtls_context_t *ctx, tls_role_t role, uint16_t version)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    noxtls_secure_zero((ctx), sizeof(dtls_context_t));
    {
        /* Keep the base error (e.g. NOT_SUPPORTED for a role compiled out). */
        noxtls_return_t base_rc = noxtls_tls_context_init(&ctx->base, role, version);
        if(base_rc != NOXTLS_RETURN_SUCCESS) {
            return base_rc;
        }
    }

    ctx->epoch = DTLS_EPOCH_UNENCRYPTED;
    ctx->read_epoch = DTLS_EPOCH_UNENCRYPTED;
    ctx->read_seq_num = 0U;
    ctx->write_seq_num = 0U;
    ctx->prev_write_seq_num = 0U;
    ctx->plaintext_write_seq_num = 0U;
    ctx->protect_record = NULL;
    ctx->last_rx_message_seq = 0U;
    ctx->flight_final = 0U;
    ctx->rx_datagram = NULL;
    ctx->rx_datagram_len = 0U;
    ctx->send_message_seq = 0U;
    ctx->mtu = DTLS_MAX_FRAGMENT_SIZE;
    ctx->max_fragment = dtls_compute_max_fragment_for_version(ctx->mtu, version);
    ctx->anti_amp_factor = 3;
    ctx->replay_window.window_bitmap = 0U;
    ctx->replay_window.last_seq = 0U;
    for(uint32_t i = 0U; i < 4U; i += 1U) {
        ctx->replay_windows[i].window_bitmap = 0U;
        ctx->replay_windows[i].last_seq = 0U;
        ctx->highest_recv_seq[i] = 0;
        ctx->highest_recv_seq_valid[i] = 0;
    }
    ctx->connection_epoch = 0U;
    ctx->read_connection_epoch = 0U;
    ctx->handshake_buffer = NULL;
    ctx->handshake_buffer_len = 0U;
    ctx->handshake_buffer_capacity = 0U;
    ctx->expected_message_seq = 0U;
    ctx->expected_fragment_offset = 0U;
    ctx->handshake_received = NULL;
    ctx->handshake_received_len = 0U;
    ctx->handshake_received_count = 0U;
    for(uint32_t i = 0U; i < DTLS_REASSEMBLY_QUEUE_SIZE; i += 1U) {
        noxtls_secure_zero((&ctx->reassembly_queue[i]), (sizeof(ctx->reassembly_queue[i])));
    }
    ctx->flight_buffer = NULL;
    ctx->flight_buffer_len = 0U;
    ctx->flight_buffer_capacity = 0U;
    ctx->flight_buffer_storage = NULL;
    ctx->flight_buffer_storage_capacity = 0U;
    ctx->retransmit_max_attempts = 4;
    ctx->retransmit_count = 0U;
    ctx->retransmit_progress_seq = 0U;
    ctx->peer_flight_start_seq = 0U;
    ctx->retransmit_attempts = 0U;
    ctx->retransmit_exhausted = 0U;
    ctx->bytes_received = 0U;
    ctx->bytes_sent = 0U;
    ctx->validated = 0U;
    ctx->ack_epoch = 0U;
    ctx->ack_seq = 0U;
    ctx->ack_pending = 0U;
    ctx->ack_range_min = 0U;
    ctx->ack_range_max = 0U;
    ctx->ack_range_valid = 0U;
    ctx->ack_range_count = 0U;
    ctx->ack_range_capacity = 0U;
    ctx->ack_range_limit = DTLS_MAX_ACK_RANGES;
    ctx->ack_ranges_min = NULL;
    ctx->ack_ranges_max = NULL;
    ctx->flight_epoch = 0U;
    ctx->flight_min_seq = 0U;
    ctx->flight_max_seq = 0U;
    ctx->flight_has_range = 0U;
    ctx->retransmit_timeout_ms = 1000;
    ctx->retransmit_base_timeout_ms = 1000;
    ctx->retransmit_backoff_ms = 2000;
    ctx->smoothed_rtt_ms = 0U;
    ctx->rttvar_ms = 0U;
    ctx->rtt_estimator_valid = 0U;
    ctx->last_flight_sent_ms = 0U;
    ctx->final_ack_active = 0U;
    ctx->final_ack_until_ms = 0U;
    ctx->final_ack_len = 0U;
    ctx->cookie_len = 0U;
    if(noxtls_drbg_get_entropy(ctx->cookie_secret, (uint32_t)sizeof(ctx->cookie_secret)) != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_tls_context_free(&ctx->base);
        return NOXTLS_RETURN_FAILED;
    }
    ctx->cookie_secret_valid = 1U;
    ctx->peer_identity_len = 0U;
    ctx->cookie_identity_len = 0U;
    ctx->hrr_cookie = NULL;
    ctx->hrr_cookie_len = 0U;
    /* The record TX buffer is allocated on first send (noxtls_tls_record_tx_buffer). */

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Free the DTLS context.
 *
 * @param[in] ctx The context value.
 * @return The return value.
 */
noxtls_return_t noxtls_dtls_context_free(dtls_context_t *ctx)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    /* Reassembled handshake messages and the retransmission flight hold handshake plaintext
     * (DTLS 1.3: the encrypted flight's inner plaintext): wipe before freeing. */
    if(ctx->handshake_buffer != NULL) {
        noxtls_secure_zero(ctx->handshake_buffer, (size_t)ctx->handshake_buffer_capacity);
        (void)noxtls_free(ctx->handshake_buffer);
        ctx->handshake_buffer = NULL;
    }
    if(ctx->handshake_received != NULL) {
        (void)noxtls_free(ctx->handshake_received);
        ctx->handshake_received = NULL;
    }
    dtls_reassembly_queue_clear(ctx);
    if(ctx->flight_buffer != NULL) {
        noxtls_secure_zero(ctx->flight_buffer, (size_t)ctx->flight_buffer_capacity);
    }
    if((ctx->flight_buffer != NULL) && (ctx->flight_buffer != ctx->flight_buffer_storage)) {
        (void)noxtls_free(ctx->flight_buffer);
    }
    ctx->flight_buffer = NULL;
    ctx->flight_buffer_storage = NULL;
    ctx->flight_buffer_storage_capacity = 0U;
    if(ctx->ack_ranges_min != NULL) {
        (void)noxtls_free(ctx->ack_ranges_min);
        ctx->ack_ranges_min = NULL;
    }
    if(ctx->ack_ranges_max != NULL) {
        (void)noxtls_free(ctx->ack_ranges_max);
        ctx->ack_ranges_max = NULL;
    }
    if(ctx->hrr_cookie != NULL) {
        (void)noxtls_free(ctx->hrr_cookie);
        ctx->hrr_cookie = NULL;
    }
    ctx->hrr_cookie_len = 0U;
    if(ctx->rx_datagram != NULL) {
        (void)noxtls_free(ctx->rx_datagram);
        ctx->rx_datagram = NULL;
    }
    ctx->rx_datagram_len = 0U;

    (void)noxtls_tls_context_free(&ctx->base);
    noxtls_secure_zero((ctx), sizeof(dtls_context_t));

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Set the MTU.
 *
 * @param[in] ctx The context value.
 * @param[in] mtu The mtu value.
 * @return The return value.
 */
noxtls_return_t noxtls_dtls_set_mtu(dtls_context_t *ctx, uint16_t mtu)
{
    if((ctx == NULL) || (mtu == 0U)) {
        return NOXTLS_RETURN_NULL;
    }
    ctx->mtu = mtu;
    ctx->max_fragment = dtls_compute_max_fragment_for_version(mtu, ctx->base.version);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Configure DTLS flight buffer.
 *
 * @param[in,out] ctx DTLS connection context.
 * @param[in,out] buffer Buffer.
 * @param[in] capacity Maximum capacity of the output buffer in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_dtls_set_flight_buffer(dtls_context_t *ctx, uint8_t *buffer, uint32_t capacity)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(((buffer == NULL) && (capacity != 0U)) || ((buffer != NULL) && (capacity == 0U))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((ctx->flight_buffer != NULL) && (ctx->flight_buffer != ctx->flight_buffer_storage)) {
        (void)noxtls_free(ctx->flight_buffer);
    }
    ctx->flight_buffer_storage = buffer;
    ctx->flight_buffer_storage_capacity = capacity;
    ctx->flight_buffer = buffer;
    ctx->flight_buffer_capacity = capacity;
    ctx->flight_buffer_len = 0U;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Set the retransmit.
 *
 * @param[in] ctx The context value.
 * @param[in] timeout_ms The timeout value.
 * @param[in] backoff_ms The backoff value.
 * @param[in] max_attempts The max attempts value.
 * @return The return value.
 */
noxtls_return_t dtls_set_retransmit(dtls_context_t *ctx, uint32_t timeout_ms,
                                    uint32_t backoff_ms, uint32_t max_attempts)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if((timeout_ms == 0U) || (backoff_ms == 0U) || (max_attempts == 0U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    ctx->retransmit_timeout_ms = timeout_ms;
    ctx->retransmit_base_timeout_ms = timeout_ms;
    ctx->smoothed_rtt_ms = 0U;
    ctx->rttvar_ms = 0U;
    ctx->rtt_estimator_valid = 0U;
    ctx->retransmit_backoff_ms = backoff_ms;
    ctx->retransmit_max_attempts = max_attempts;
    ctx->retransmit_attempts = 0U;
    ctx->retransmit_exhausted = 0U;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Set the anti-amplification limit.
 *
 * @param[in] ctx The context value.
 * @param[in] factor The factor value.
 * @return The return value.
 */
noxtls_return_t noxtls_dtls_set_anti_amplification_limit(dtls_context_t *ctx, uint8_t factor)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    ctx->anti_amp_factor = factor;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Set the ACK range limit.
 * @internal
 *
 * @param[in] ctx The context value.
 * @param[in] max_ranges The max ranges value.
 */
static void dtls_shrink_ack_ranges(dtls_context_t *ctx, uint8_t max_ranges)
{
    size_t new_bytes = 0U;
    uint8_t keep_count = 0U;
    size_t copy_bytes = 0U;
    uint64_t *new_min = NULL;
    uint64_t *new_max = NULL;

    if((ctx->ack_ranges_min == NULL) || (ctx->ack_ranges_max == NULL)) {
        return;
    }
    if(ctx->ack_range_capacity <= max_ranges) {
        return;
    }
#if NOXTLS_CONN_MEMORY
    if(noxtls_conn_mem_of(&ctx->base) != NULL) {
        /* Static memory: the ranges are fixed slots; use fewer of them. */
        ctx->ack_range_capacity = max_ranges;
        if(ctx->ack_range_count > max_ranges) {
            ctx->ack_range_count = max_ranges;
        }
        return;
    }
#endif

    new_bytes = sizeof(uint64_t) * max_ranges;
    keep_count = (ctx->ack_range_count > max_ranges) ? max_ranges : ctx->ack_range_count;
    copy_bytes = sizeof(uint64_t) * keep_count;
    new_min = (uint64_t*)NOXTLS_MALLOC(new_bytes);
    new_max = (uint64_t*)NOXTLS_MALLOC(new_bytes);
    if((new_min == NULL) || (new_max == NULL)) {
        if(new_min != NULL) {
            (void)noxtls_free(new_min);
        }
        if(new_max != NULL) {
            (void)noxtls_free(new_max);
        }
        return;
    }
    noxtls_copy_u8((uint8_t *)(void *)new_min, (size_t)copy_bytes, (const uint8_t *)(const void *)ctx->ack_ranges_min, (size_t)copy_bytes);
    noxtls_copy_u8((uint8_t *)(void *)new_max, (size_t)copy_bytes, (const uint8_t *)(const void *)ctx->ack_ranges_max, (size_t)copy_bytes);
    (void)noxtls_free(ctx->ack_ranges_min);
    (void)noxtls_free(ctx->ack_ranges_max);
    ctx->ack_ranges_min = new_min;
    ctx->ack_ranges_max = new_max;
    ctx->ack_range_capacity = max_ranges;
    if(ctx->ack_range_count > max_ranges) {
        ctx->ack_range_count = max_ranges;
    }
}

/**
 * @brief Configure DTLS ACK range limit.
 *
 * @param[in,out] ctx DTLS connection context.
 * @param[in] max_ranges Max ranges.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_dtls_set_ack_range_limit(dtls_context_t *ctx, uint8_t max_ranges)
{
    uint8_t limit = max_ranges;
    if((ctx == NULL) || (limit == 0U)) {
        return NOXTLS_RETURN_NULL;
    }
    if(limit > DTLS_MAX_ACK_RANGES) {
        limit = DTLS_MAX_ACK_RANGES;
    }
#if NOXTLS_CONN_MEMORY
    if(noxtls_conn_mem_of(&ctx->base) != NULL) {
        /* Static memory: the ranges are fixed slots of NOXTLS_STATIC_DTLS_ACK_RANGES. */
        if(limit > (uint8_t)NOXTLS_STATIC_DTLS_ACK_RANGES) {
            limit = (uint8_t)NOXTLS_STATIC_DTLS_ACK_RANGES;
        }
        ctx->ack_range_limit = limit;
        ctx->ack_range_capacity = limit;
        if(ctx->ack_range_count > limit) {
            ctx->ack_range_count = limit;
        }
        return NOXTLS_RETURN_SUCCESS;
    }
#endif
    ctx->ack_range_limit = limit;
    dtls_shrink_ack_ranges(ctx, limit);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Send the record.
 * @internal
 *
 * @param[in] ctx The context value.
 * @param[in] seq Sequence number.
 */
static void dtls_flight_note_handshake_seq(dtls_context_t *ctx, uint64_t seq)
{
    if(ctx->flight_has_range == 0U) {
        ctx->flight_epoch = ctx->epoch;
        ctx->flight_min_seq = seq;
        ctx->flight_max_seq = seq;
        ctx->flight_has_range = 1U;
        return;
    }
    if(seq < ctx->flight_min_seq) {
        ctx->flight_min_seq = seq;
    }
    if(seq > ctx->flight_max_seq) {
        ctx->flight_max_seq = seq;
    }
}

/**
 * @brief Retain a DTLS 1.3 encrypted handshake inner plaintext in the existing flight.
 *
 * @param[in,out] ctx Owning DTLS 1.3 context, current write epoch/sequence.
 * @param[in] inner DTLSInnerPlaintext before encryption.
 * @param[in] length Inner plaintext bytes.
 * @return SUCCESS or a binding, length or allocation failure.
 */
noxtls_return_t noxtls_dtls_buffer_handshake(dtls_context_t *ctx,
    const uint8_t *inner, uint32_t length)
{
    uint8_t header[DTLS_RECORD_HEADER_SIZE] = {0U};
    if(ctx == NULL || inner == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    if(ctx->base.version != DTLS_VERSION_1_3 || ctx->retransmit_handshake == NULL ||
       length == 0U || length > DTLS_FLIGHT_ENTRY_LEN_MASK - DTLS_RECORD_HEADER_SIZE) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    dtls_flight_begin_if_answered(ctx);
    header[DTLS_RECORD_TYPE_OFFSET] = TLS_RECORD_HANDSHAKE;
    dtls_write_uint16(&header[DTLS_RECORD_EPOCH_OFFSET], ctx->epoch);
    dtls_write_uint48(&header[DTLS_RECORD_SEQUENCE_OFFSET], ctx->write_seq_num);
    noxtls_return_t rc = dtls_flight_append(ctx, DTLS_FLIGHT_ENTRY_PROTECT,
        header, sizeof(header), inner, length);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        if(ctx->flight_epoch != ctx->epoch) {
            ctx->flight_has_range = 0U;
        }
        dtls_flight_note_handshake_seq(ctx, ctx->write_seq_num);
    }

    return rc;
}

/**
 * @brief DTLS Record Layer
 *
 * @param[in,out] ctx DTLS connection context.
 * @param[in] type Type.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_dtls_send_record(dtls_context_t *ctx, uint8_t type, const uint8_t *data, uint32_t len)
{
    uint8_t *record = NULL;
    uint32_t record_len = 0U;
    int32_t sent = 0;

    if((ctx == NULL) || ((data == NULL) && (len > 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    if(len > DTLS_MAX_HANDSHAKE_SIZE) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    if(ctx->base.send_callback == NULL) {
        return NOXTLS_RETURN_FAILED;
    }

    if(len > noxtls_tls_record_max(&ctx->base)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    /* RFC 6347 4.1: the 48-bit sequence number must not wrap within an epoch. */
    if((dtls_is_v12_record_layer(ctx->base.version) != 0) && (ctx->write_seq_num >= DTLS_SEQ_NUM_MASK)) {
        return NOXTLS_RETURN_FAILED;
    }

    record_len = DTLS_RECORD_HEADER_SIZE + len + dtls12_cid_tx_len(ctx, ctx->epoch);
    if(dtls_anti_amp_allows(ctx, record_len) == 0) {
        return NOXTLS_RETURN_TIMEOUT;
    }
    record = noxtls_tls_record_tx_buffer(&ctx->base, NULL);
    if((record == NULL) || (record_len > noxtls_tls_record_tx_buffer_size(&ctx->base))) {
        record = (uint8_t*)NOXTLS_MALLOC(record_len);
        if(record == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
    }

    record[DTLS_RECORD_TYPE_OFFSET] = type;
    /* RFC 9147: DTLS 1.3 uses legacy_record_version 0xFEFD in record header (0xFEFF allowed for initial ClientHello only) */
    if(ctx->base.version == DTLS_VERSION_1_3) {
        dtls_write_uint16(&record[DTLS_RECORD_VERSION_OFFSET], DTLS_1_3_LEGACY_RECORD_VERSION);
    } else {
        dtls_write_uint16(&record[DTLS_RECORD_VERSION_OFFSET], ctx->base.version);
    }
    dtls_write_uint16(&record[DTLS_RECORD_EPOCH_OFFSET], ctx->epoch);
    dtls_write_uint48(&record[DTLS_RECORD_SEQUENCE_OFFSET], ctx->write_seq_num);
    dtls_write_uint16(&record[DTLS_RECORD_LENGTH_OFFSET], (uint16_t)len);

    if(len > 0U) {
        noxtls_copy_u8(&record[DTLS_RECORD_DATA_OFFSET], (size_t)len, data, (size_t)len);
    }
    (void)dtls12_cid_apply(ctx, record, DTLS_RECORD_HEADER_SIZE + len, record_len);

    /*
     * Handshake records form the retransmission flight. In DTLS 1.2 the ChangeCipherSpec is
     * part of the flight too (RFC 6347 4.2.4: the whole flight, CCS included, is resent).
     */
    if((type == TLS_RECORD_HANDSHAKE) ||
       ((type == TLS_RECORD_CHANGE_CIPHER_SPEC) && (dtls_is_v12_record_layer(ctx->base.version) != 0))) {
        noxtls_return_t append_rc = NOXTLS_RETURN_FAILED;
        dtls_flight_begin_if_answered(ctx);
        append_rc = dtls_flight_append(ctx, 0U, record, record_len, NULL, 0U);
        if(append_rc == NOXTLS_RETURN_SUCCESS) {
            /* Record the flight range only once the record is actually buffered for retransmission. */
            if(type == TLS_RECORD_HANDSHAKE) {
                dtls_flight_note_handshake_seq(ctx, ctx->write_seq_num);
            }
            if((type == TLS_RECORD_HANDSHAKE) && (ctx->base.role == TLS_ROLE_SERVER) &&
               (dtls_is_v12_record_layer(ctx->base.version) != 0) && (len > 0U) &&
               (data[DTLS_HANDSHAKE_TYPE_OFFSET] == (uint8_t)DTLS_HANDSHAKE_HELLO_VERIFY_REQUEST)) {
                /* RFC 6347 4.2.1: HelloVerifyRequest is stateless and not retransmitted on a
                 * timer; it is resent only when the client repeats its ClientHello. */
                ctx->flight_final = 1U;
            }
        } else {
            (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] dtls_send_record: flight_append rc=%d len=%lu need=%lu cap=%lu\n",
                                (int)append_rc,
                                (unsigned long)record_len,
                                (unsigned long)ctx->flight_buffer_len + 2UL + (unsigned long)record_len,
                                (unsigned long)ctx->flight_buffer_capacity);
            if(record != ctx->base.record_send_buf) {
                (void)noxtls_free(record);
            }
            return append_rc;
        }
    }

    sent = dtls_send_datagram(ctx, record, record_len);
    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] dtls_send_record: send_callback sent=%ld need=%lu type=%u\n",
                        (long)sent,
                        (unsigned long)record_len,
                        (uint32_t)type);
    if(record != ctx->base.record_send_buf) {
        (void)noxtls_free(record);
    }
    /*
     * The record (sealed by the caller under write_seq_num when protected) was handed to the
     * transport: its sequence number is used up even when the send failed or was short, since
     * bytes may have left the device. Reusing it would repeat the AEAD nonce with new data.
     */
    ctx->write_seq_num += 1U;
    if(ctx->epoch == (uint16_t)DTLS_EPOCH_UNENCRYPTED) {
        ctx->plaintext_write_seq_num = ctx->write_seq_num;
    }
    ctx->bytes_sent += record_len;
    if((sent < 0) || ((uint32_t)sent != record_len)) {
        return NOXTLS_RETURN_FAILED;
    }

    if((type == TLS_RECORD_HANDSHAKE) && (ctx->base.time_callback != NULL)) {
        ctx->last_flight_sent_ms = ctx->base.time_callback(ctx->base.user_data);
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief DTLS 1.2 64-bit record sequence number used as MAC / AEAD input.
 *
 * RFC 6347 4.1.2.1: the TLS seq_num is replaced by the concatenation of the epoch and the
 * 48-bit record sequence number (also used in the AEAD additional data and nonce).
 *
 * @param[in] epoch The record epoch.
 * @param[in] sequence_number The 48-bit record sequence number.
 * @return epoch(16) || sequence_number(48).
 */
uint64_t noxtls_dtls_record_seq64(uint16_t epoch, uint64_t sequence_number)
{
    return (((uint64_t)epoch) << 48U) | (sequence_number & DTLS_SEQ_NUM_MASK);
}

/**
 * @brief DTLS 1.2: ChangeCipherSpec was sent, switch the write state to the next epoch.
 *
 * The sequence counter of the previous epoch is kept so records of that epoch that belong to
 * the current flight (e.g. ClientKeyExchange, ChangeCipherSpec) are retransmitted with fresh
 * sequence numbers of their own epoch.
 *
 * @param[in,out] ctx The context value.
 */
void noxtls_dtls_next_write_epoch(dtls_context_t *ctx)
{
    if(ctx == NULL) {
        return;
    }
    ctx->prev_write_seq_num = ctx->write_seq_num;
    ctx->epoch = (uint16_t)(ctx->epoch + 1U);
    ctx->write_seq_num = 0U;
}

/**
 * @brief DTLS 1.2: ChangeCipherSpec was received, accept records of the next epoch only.
 *
 * Sequence numbers restart at zero in the new epoch, so the replay window is reset.
 *
 * @param[in,out] ctx The context value.
 */
void noxtls_dtls_next_read_epoch(dtls_context_t *ctx)
{
    if(ctx == NULL) {
        return;
    }
    ctx->read_epoch = (uint16_t)(ctx->read_epoch + 1U);
    ctx->read_seq_num = 0U;
    ctx->replay_window.window_bitmap = 0U;
    ctx->replay_window.last_seq = 0U;
}

/**
 * @brief Forget the buffered flight (the peer's next flight has arrived).
 *
 * @param[in,out] ctx The context value.
 */
void noxtls_dtls_flight_reset(dtls_context_t *ctx)
{
    if(ctx == NULL) {
        return;
    }
    dtls_flight_clear(ctx);
    ctx->flight_has_range = 0U;
    ctx->flight_final = 0U;
    ctx->flight_peer_next = 0U;
}

/**
 * @brief A message of the peer's next flight was received.
 *
 * RFC 6347 4.2.4: while the peer's flight is incomplete the retransmission timer keeps running
 * (part of that flight may have been lost, and the peer only resends it when it sees our flight
 * again). The buffered flight is therefore kept and released only when we start sending our
 * next flight (or when the handshake completes).
 *
 * @param[in,out] ctx The context value.
 */
void noxtls_dtls_flight_peer_progress(dtls_context_t *ctx)
{
    if(ctx == NULL) {
        return;
    }
    ctx->flight_peer_next = 1U;
}

/**
 * @brief Start a new flight when the previous one was answered by the peer.
 * @internal
 *
 * @param[in,out] ctx The context value.
 */
static void dtls_flight_begin_if_answered(dtls_context_t *ctx)
{
    if(ctx->flight_peer_next != 0U) {
        noxtls_dtls_flight_reset(ctx);
    }
}

/**
 * @brief Retransmit the buffered flight now.
 * @internal
 *
 * Used when the peer retransmits its previous flight (RFC 6347 4.2.4), which shows that our
 * flight was lost. Nothing is sent when no flight is buffered.
 *
 * Peer-triggered retransmissions share the per-flight budget (retransmit_max_attempts) with
 * the timer: once it is used up without the peer making progress, nothing more is sent and
 * NOXTLS_RETURN_TIMEOUT is returned, so two endpoints that keep losing the same datagram
 * cannot drive each other into an endless exchange.
 *
 * @param[in,out] ctx The context value.
 * @return The return value.
 */
static noxtls_return_t dtls_retransmit_flight_body(dtls_context_t *ctx)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->flight_buffer_len == 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }
    dtls_retransmit_note_progress(ctx);
    if(ctx->retransmit_count >= ctx->retransmit_max_attempts) {
        return NOXTLS_RETURN_TIMEOUT;
    }
    ctx->retransmit_count += 1U;
    rc = dtls_flight_retransmit(ctx);
    if((rc == NOXTLS_RETURN_SUCCESS) && (ctx->base.time_callback != NULL)) {
        ctx->last_flight_sent_ms = ctx->base.time_callback(ctx->base.user_data);
    }
    return rc;
}

/**
 * @brief Retransmit the buffered flight now (peer retransmitted its previous flight).
 *
 * @param[in,out] ctx DTLS connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_dtls_retransmit_flight(dtls_context_t *ctx)
{
    noxtls_return_t rc;
    NOXTLS_CONN_SCOPE_BEGIN(((ctx != NULL) ? &ctx->base : NULL));
    rc = dtls_retransmit_flight_body(ctx);
    NOXTLS_CONN_SCOPE_END(((ctx != NULL) ? &ctx->base : NULL));
    return rc;
}

/**
 * @brief DTLS 1.3: answer a retransmission of the peer's previous flight.
 * @internal
 *
 * RFC 9147 (April 2022) 5.8.1, WAITING state exit 3: reading a retransmitted flight from
 * the peer while none of the messages sent in response to it were acknowledged means part
 * of our flight was probably lost. The flight is retransmitted at once and the timer is
 * adjusted (backed off as in 5.8.2) and re-armed.
 *
 * - At most one such retransmission happens per base timeout, counted from the flight's
 * first transmission or the previous one, so a burst of repeats (or repeats that crossed
 * our transmission) sends the flight once. Without a clock every repeat is answered, as
 * the timer cannot run either.
 * - It is solicited by a live peer and clocked by the peer's own backed-off timer, so it
 * does not use the retransmit_max_attempts budget, which bounds unsolicited timer
 * retransmissions toward a silent peer. An exhausted flight is still resent but its timer
 * stays parked. The owner's handshake deadline bounds the exchange.
 * - Nothing is sent when no flight is pending or a DTLS 1.3 ACK covered all of it.
 *
 * @param[in,out] ctx The context value.
 * @return NOXTLS_RETURN_SUCCESS when the flight was resent or nothing had to be sent, NOXTLS_RETURN_NULL for a NULL context, or the retransmission failure.
 */
static noxtls_return_t dtls_answer_repeated_flight_body(dtls_context_t *ctx)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint64_t now = 0U;
    uint8_t clocked = 0U;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    if(ctx->flight_buffer_len == 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if(dtls_flight_acked(ctx) != 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }

    if(ctx->base.time_callback != NULL) {
        now = ctx->base.time_callback(ctx->base.user_data);
        clocked = 1U;
        if((now >= ctx->peer_retransmit_ms) &&
           ((now - ctx->peer_retransmit_ms) < (uint64_t)dtls_retransmit_base_ms(ctx))) {
            return NOXTLS_RETURN_SUCCESS;
        }
        if(ctx->peer_retransmits >= DTLS_MAX_PEER_RETRANSMITS) {
            return NOXTLS_RETURN_SUCCESS;
        }
    } else {
        uint32_t unclocked_cap = (ctx->retransmit_max_attempts > 0U) ? ctx->retransmit_max_attempts : DTLS_MAX_PEER_RETRANSMITS_UNCLOCKED;
        if(unclocked_cap > DTLS_MAX_PEER_RETRANSMITS_UNCLOCKED) {
            unclocked_cap = DTLS_MAX_PEER_RETRANSMITS_UNCLOCKED;
        }
        if(ctx->peer_retransmits >= unclocked_cap) {
            return NOXTLS_RETURN_SUCCESS;
        }
    }

    rc = dtls_flight_retransmit(ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    if(ctx->peer_retransmits != UINT32_MAX) {
        ctx->peer_retransmits += 1U;
    }

    if(clocked != 0U) {
        ctx->peer_retransmit_ms = now;
        ctx->last_flight_sent_ms = now;
    }

    if(ctx->retransmit_exhausted == 0U) {
        dtls_flight_timer_backoff(ctx);
    }

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief DTLS 1.3: answer a retransmission of the peer's previous flight (RFC 9147 5.8.1).
 *
 * Resends the pending flight at most once per base timeout, backs off and re-arms its timer,
 * and does not use the timer's attempt budget.
 *
 * @param[in,out] ctx The context value.
 * @return NOXTLS_RETURN_SUCCESS when resent or nothing had to be sent, or a failure.
 */
noxtls_return_t noxtls_dtls_answer_repeated_flight(dtls_context_t *ctx)
{
    noxtls_return_t rc;
    NOXTLS_CONN_SCOPE_BEGIN(((ctx != NULL) ? &ctx->base : NULL));
    rc = dtls_answer_repeated_flight_body(ctx);
    NOXTLS_CONN_SCOPE_END(((ctx != NULL) ? &ctx->base : NULL));
    return rc;
}

/**
 * @brief DTLS 1.2: protect a record under the current write epoch and send it.
 *
 * The record is protected with ctx->protect_record (sequence number ctx->write_seq_num of
 * epoch ctx->epoch). Handshake / ChangeCipherSpec plaintext is kept in the flight buffer so a
 * retransmission is protected again with a new record sequence number.
 *
 * @param[in,out] ctx The context value.
 * @param[in] type The record content type.
 * @param[in] plaintext The record plaintext.
 * @param[in] len The plaintext length.
 * @return The return value.
 */
noxtls_return_t noxtls_dtls_send_protected_record(dtls_context_t *ctx, uint8_t type,
                                                  const uint8_t *plaintext, uint32_t len)
{
    uint8_t *record = NULL;
    uint32_t out_len = 0U;
    uint32_t record_len = 0U;
    int32_t sent = 0;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((ctx == NULL) || ((plaintext == NULL) && (len > 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    out_len = noxtls_tls_record_tx_buffer_size(&ctx->base) - DTLS_RECORD_HEADER_SIZE;
    if((ctx->protect_record == NULL) || (ctx->base.send_callback == NULL)) {
        return NOXTLS_RETURN_FAILED;
    }
    if(noxtls_tls_record_tx_buffer(&ctx->base, NULL) == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    if(len > noxtls_tls_record_max(&ctx->base)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(ctx->write_seq_num >= DTLS_SEQ_NUM_MASK) {
        return NOXTLS_RETURN_FAILED;
    }
    record = ctx->base.record_send_buf;
    rc = ctx->protect_record(ctx, type, plaintext, len, &record[DTLS_RECORD_DATA_OFFSET], &out_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    if(out_len > TLS_MAX_PROTECTED_RECORD_FRAGMENT) {
        return NOXTLS_RETURN_FAILED;
    }
    record_len = DTLS_RECORD_HEADER_SIZE + out_len;
    if(dtls_anti_amp_allows(ctx, record_len + dtls12_cid_tx_len(ctx, ctx->epoch)) == 0) {
        /* Nothing was emitted: the sequence number sealed above is not exposed. */
        return NOXTLS_RETURN_TIMEOUT;
    }
    record[DTLS_RECORD_TYPE_OFFSET] = type;
    dtls_write_uint16(&record[DTLS_RECORD_VERSION_OFFSET], ctx->base.version);
    dtls_write_uint16(&record[DTLS_RECORD_EPOCH_OFFSET], ctx->epoch);
    dtls_write_uint48(&record[DTLS_RECORD_SEQUENCE_OFFSET], ctx->write_seq_num);
    dtls_write_uint16(&record[DTLS_RECORD_LENGTH_OFFSET], (uint16_t)out_len);

    if((type == TLS_RECORD_HANDSHAKE) || (type == TLS_RECORD_CHANGE_CIPHER_SPEC)) {
        uint8_t plain_header[DTLS_RECORD_HEADER_SIZE];
        noxtls_copy_u8(plain_header, sizeof(plain_header), record, (size_t)DTLS_RECORD_HEADER_SIZE);
        dtls_write_uint16(&plain_header[DTLS_RECORD_LENGTH_OFFSET], (uint16_t)len);
        dtls_flight_begin_if_answered(ctx);
        rc = dtls_flight_append(ctx, DTLS_FLIGHT_ENTRY_PROTECT, plain_header, DTLS_RECORD_HEADER_SIZE,
                                plaintext, len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }

    record_len = dtls12_cid_apply(ctx, record, record_len, noxtls_tls_record_tx_buffer_size(&ctx->base));
    sent = dtls_send_datagram(ctx, record, record_len);
    /* The sealed sequence number is used up once the record reached the transport (see
     * noxtls_dtls_send_record): a failed or short send must not lead to nonce reuse. */
    ctx->write_seq_num += 1U;
    ctx->bytes_sent += record_len;
    if((sent < 0) || ((uint32_t)sent != record_len)) {
        return NOXTLS_RETURN_FAILED;
    }
    if(ctx->base.time_callback != NULL) {
        ctx->last_flight_sent_ms = ctx->base.time_callback(ctx->base.user_data);
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief DTLS 1.2: keep the records that follow the current one in a datagram.
 * @internal
 *
 * RFC 6347 4.1.1: several records may be placed in one datagram (most implementations pack a
 * whole flight). The remainder is consumed by the next noxtls_dtls_recv_record() calls.
 *
 * @param[in,out] ctx The context value.
 * @param[in] rest The bytes that follow the current record.
 * @param[in] rest_len Their length.
 */
static void dtls_rx_stash_remainder(dtls_context_t *ctx, const uint8_t *rest, uint32_t rest_len)
{
    if(ctx->rx_datagram != NULL) {
        (void)noxtls_free(ctx->rx_datagram);
        ctx->rx_datagram = NULL;
    }
    ctx->rx_datagram_len = 0U;
    /* Trailing bytes shorter than a record header cannot form a record: discard them. */
    if(rest_len < DTLS_RECORD_HEADER_SIZE) {
        return;
    }
#if NOXTLS_CONN_MEMORY
    {
        /* Static memory: the stash is a fixed slot of one datagram. */
        uint32_t capacity = 0U;
        uint8_t *slot = noxtls_conn_mem_rx_stash(&ctx->base, &capacity);
        if(slot != NULL) {
            if(rest_len <= capacity) {
                noxtls_copy_u8(slot, (size_t)capacity, rest, (size_t)rest_len);
                ctx->rx_datagram = slot;
                ctx->rx_datagram_len = rest_len;
            }
            return;
        }
    }
#endif
    ctx->rx_datagram = (uint8_t*)NOXTLS_MALLOC(rest_len);
    if(ctx->rx_datagram == NULL) {
        return; /* Out of memory: the remaining records are lost (the peer retransmits). */
    }
    noxtls_copy_u8(ctx->rx_datagram, (size_t)rest_len, rest, (size_t)rest_len);
    ctx->rx_datagram_len = rest_len;
}

/**
 * @brief Largest datagram @p ctx reads: its record budget plus DTLS_MAX_RECORD_EXPANSION (DTLS_MAX_RECORD_DATAGRAM without a budget).
 *
 * @param[in] ctx DTLS connection context.
 * @return Computed length or value, or 0 on error.
 */
uint32_t noxtls_dtls_datagram_max(const dtls_context_t *ctx)
{
    return noxtls_tls_record_max((ctx != NULL) ? &ctx->base : NULL) + (uint32_t)DTLS_MAX_RECORD_EXPANSION;
}

/**
 * @brief Queue a datagram that the application already received, to be read before the transport.
 *
 * Used to hand the record layer a datagram the application inspected first (a second
 * ClientHello after a stateless HelloRetryRequest). It is read by the next receive exactly
 * as if the transport had returned it.
 *
 * @param[in,out] ctx The context value.
 * @param[in] dgram The datagram.
 * @param[in] len Its length (at most noxtls_dtls_datagram_max()).
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_NULL; NOXTLS_RETURN_INVALID_PARAM for a length out of range; NOXTLS_RETURN_BAD_STATE when unread datagram bytes are pending; NOXTLS_RETURN_NOT_ENOUGH_MEMORY when the datagram cannot be kept.
 */
noxtls_return_t noxtls_dtls_inject_datagram(dtls_context_t *ctx, const uint8_t *dgram, uint32_t len)
{
    if((ctx == NULL) || (dgram == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((len < DTLS_RECORD_HEADER_SIZE) || (len > noxtls_dtls_datagram_max(ctx))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(ctx->rx_datagram != NULL) {
        return NOXTLS_RETURN_BAD_STATE;
    }
    dtls_rx_stash_remainder(ctx, dgram, len);
    return (ctx->rx_datagram != NULL) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
}

/**
 * @brief Read the next datagram (or the unread rest of the last one) into @p packet.
 * @internal
 *
 * Handles the retransmission timer while the transport has no data.
 *
 * @param[in,out] ctx The context value.
 * @param[out] packet The packet buffer.
 * @param[in] packet_capacity The packet buffer capacity.
 * @param[out] received The number of bytes read.
 * @param[out] from_stash 1 when the bytes are the rest of the previous datagram.
 * @return The return value.
 */
static noxtls_return_t dtls_read_datagram(dtls_context_t *ctx, uint8_t *packet, uint32_t packet_capacity,
                                          int32_t *received, int *from_stash)
{
    uint32_t short_discards = 0U;

    *from_stash = 0;
    if(ctx->rx_datagram != NULL) {
        uint32_t n = ctx->rx_datagram_len;
        if(n > packet_capacity) {
            n = packet_capacity;
        }
        noxtls_copy_u8(packet, (size_t)packet_capacity, ctx->rx_datagram, (size_t)n);
        (void)noxtls_free(ctx->rx_datagram);
        ctx->rx_datagram = NULL;
        ctx->rx_datagram_len = 0U;
        *received = (int32_t)n;
        *from_stash = 1;
        return NOXTLS_RETURN_SUCCESS;
    }

    for (;;) {
        *received = ctx->base.recv_callback(ctx->base.user_data, packet, packet_capacity);
        (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] dtls_recv_record: recv returned %ld\n", (long)*received);
        if((*received > 0) && ((uint32_t)*received <= packet_capacity)) {
            /* One line per datagram; it may hold several records. */
            noxtls_tls_record_dump(0U, packet, (uint32_t)*received);
        }
        if(*received == 0) {
            /*
             * The last flight of a DTLS 1.2 handshake is never retransmitted on a timer: it is
             * resent only when the peer retransmits its previous flight (RFC 6347 4.2.4).
             * The attempt budget is kept in the context: it covers the flight across receive
             * calls and restarts only when the peer makes progress.
             */
            dtls_retransmit_note_progress(ctx);
            if((ctx->flight_buffer_len > 0U) && (ctx->flight_final == 0U)) {
                uint64_t now = 0U;
                if(ctx->base.time_callback != NULL) {
                    now = (uint64_t)(ctx->base.time_callback(ctx->base.user_data));
                    if(ctx->last_flight_sent_ms == 0U) {
                        ctx->last_flight_sent_ms = now;
                    }
                    if((now - ctx->last_flight_sent_ms) < ctx->retransmit_timeout_ms) {
                        return NOXTLS_RETURN_TIMEOUT;
                    }
                }
                if((ctx->retransmit_attempts >= ctx->retransmit_max_attempts) ||
                   (ctx->retransmit_count >= ctx->retransmit_max_attempts)) {
                    /*
                     * RFC 9147 5.8: the flight was retransmitted the allowed number of times and
                     * the last timeout expired unanswered. Stop retransmitting. The timer is
                     * parked at the ceiling so a deadline-driven owner is not woken continuously;
                     * the owner's own handshake deadline ends the association.
                     */
                    ctx->retransmit_exhausted = 1U;
                    ctx->retransmit_timeout_ms = DTLS_RETRANSMIT_TIMEOUT_MAX_MS;
                    if(ctx->base.time_callback != NULL) {
                        ctx->last_flight_sent_ms = now;
                    }
                    return NOXTLS_RETURN_TIMEOUT;
                }
                (void)dtls_flight_retransmit(ctx);
                ctx->retransmit_attempts += 1U;
                ctx->retransmit_count += 1U;
                /* RFC 9147 5.8.2: timer value SHOULD be backed off after each retransmission. */
                dtls_flight_timer_backoff(ctx);
                continue;
            }
            return NOXTLS_RETURN_TIMEOUT;
        }
        if(*received < 0) {
            return NOXTLS_RETURN_FAILED;
        }
        if(*received < (int32_t)DTLS_RECORD_HEADER_SIZE) {
            /* RFC 9147 4.5.2 / RFC 6347 4.1.2.7: an invalid datagram is discarded, not fatal. */
            (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] dtls_recv_record: short packet len=%ld (<%u) discarded\n",
                                (long)*received, (uint32_t)DTLS_RECORD_HEADER_SIZE);
            short_discards += 1U;
            if(short_discards >= DTLS12_MAX_RECORDS_PER_READ) {
                return NOXTLS_RETURN_TIMEOUT;
            }
            continue;
        }
        break;
    }
    /* RFC 9147 5.8: a received datagram does not restore the timer; only a new flight does. */
    ctx->bytes_received += (uint64_t)*received;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Receive the record.
 *
 * DTLS 1.2 (RFC 6347 4.1): every record of a datagram is processed; records of an epoch other
 * than the current read epoch and replayed records are silently discarded.
 *
 * @param[in] ctx The context value.
 * @param[out] record The record value.
 * @return The return value.
 */
noxtls_return_t noxtls_dtls_recv_record(dtls_context_t *ctx, dtls_record_t *record)
{
    uint8_t *packet = NULL;
    int32_t received = 0;
    uint32_t packet_capacity = 0U;
    uint16_t length = 0U;
    uint32_t payload_offset = DTLS_RECORD_DATA_OFFSET;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    int v12 = 0;
    uint32_t loops = 0U;

    if((ctx == NULL) || (record == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    if(ctx->base.recv_callback == NULL) {
        return NOXTLS_RETURN_FAILED;
    }
    v12 = dtls_is_v12_record_layer(ctx->base.version);

    noxtls_secure_zero((record), sizeof(dtls_record_t));
#if NOXTLS_FEATURE_DTLS12_CID
    ctx->cid12_opened_data = NULL;
    ctx->cid12_last_newest = 0U;
#endif

    /* The datagram buffer follows the context's record budget (a larger datagram than a
     * peer within its record_size_limit sends is discarded by the transport read). */
    packet_capacity = noxtls_dtls_datagram_max(ctx);
    packet = (uint8_t*)NOXTLS_MALLOC(packet_capacity);
    if(packet == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }

    for (;;) {
    int from_stash = 0;
    uint32_t need = 0U;

    /* Bound the work spent on discarded records in one call (a broken or hostile transport). */
    if(loops >= DTLS12_MAX_RECORDS_PER_READ) {
        (void)noxtls_free(packet);
        return NOXTLS_RETURN_TIMEOUT;
    }
    loops += 1U;
    rc = dtls_read_datagram(ctx, packet, packet_capacity, &received, &from_stash);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_free(packet);
        return rc;
    }

    /* RFC 9147: DTLSCiphertext has first byte in 0x20-0x3F (unified header); pass to TLS 1.3 for decrypt */
    if((ctx->base.version == DTLS_VERSION_1_3) && (received >= 4) && ((packet[0] & 0xE0U) == 0x20U)) {
#if NOXTLS_FEATURE_TLS13
        if(ctx->read_connection_epoch == DTLS_EPOCH_UNENCRYPTED) {
            /* RFC 9147 sections 4.2.1/5.8: ciphertext can overtake
             * ServerHello before its receive keys exist. Discard without
             * ACK, replay or flight updates; retransmission recovers it.
             * Preserve any following record in this datagram. The existing
             * per-read limit bounds work on an untrusted datagram stream. */
            uint32_t consumed = noxtls_tls13_dtls13_record_size(packet,
                (uint32_t)received, ctx->own_connection_id_len);
            if((consumed != 0U) && ((uint32_t)received > consumed)) {
                dtls_rx_stash_remainder(ctx, &packet[consumed], (uint32_t)received - consumed);
            }
            continue;
        }
#endif
        (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] dtls_recv_record: dtls13 unified packet len=%ld first=0x%02X\n",
                            (long)received, packet[0]);
        record->type = packet[0];
        record->version = DTLS_VERSION_1_3;
        {
            uint8_t ep = (uint8_t)(packet[0] & 0x03U);
            record->epoch = (uint16_t)ep;
        }
        record->sequence_number = 0U;
#if NOXTLS_FEATURE_TLS13
        {
            /* Return one record and preserve any following ciphertext for the
             * next receive. A discarded replay must not consume fresh data. */
            uint32_t consumed = noxtls_tls13_dtls13_record_size(packet,
                (uint32_t)received, ctx->own_connection_id_len);
            if((consumed != 0U) && (consumed < (uint32_t)received)) {
                dtls_rx_stash_remainder(ctx, &packet[consumed], (uint32_t)received - consumed);
                received = (int32_t)consumed;
            }
        }
#endif
        record->length = (uint16_t)(uint32_t)received;
        record->data = (uint8_t*)NOXTLS_MALLOC((uint32_t)received);
        if(record->data == NULL) {
            (void)noxtls_free(packet);
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        noxtls_copy_u8(record->data, (size_t)((uint32_t)received), packet, (size_t)((uint32_t)received));
        (void)noxtls_free(packet);
        return NOXTLS_RETURN_SUCCESS;
    }

    if(received < (int32_t)DTLS_RECORD_HEADER_SIZE) {
        /* Only reachable for a stashed remainder: not a record, nothing more to read from it. */
        continue;
    }

    record->type = packet[DTLS_RECORD_TYPE_OFFSET];
    record->version = dtls_read_uint16(&packet[DTLS_RECORD_VERSION_OFFSET]);
    /* RFC 9147: DTLS 1.3 sends 0xFEFD (or 0xFEFF for initial ClientHello); normalize so upper layer sees DTLS_VERSION_1_3 */
    if((ctx->base.version == DTLS_VERSION_1_3) &&
       ((record->version == DTLS_1_3_LEGACY_RECORD_VERSION) || (record->version == 0xFEFFU))) {
        record->version = DTLS_VERSION_1_3;
    }
    record->epoch = dtls_read_uint16(&packet[DTLS_RECORD_EPOCH_OFFSET]);
    record->sequence_number = dtls_read_uint48(&packet[DTLS_RECORD_SEQUENCE_OFFSET]);
    length = dtls_read_uint16(&packet[DTLS_RECORD_LENGTH_OFFSET]);
    payload_offset = DTLS_RECORD_DATA_OFFSET;
#if NOXTLS_FEATURE_DTLS12_CID
    if((v12 != 0) && (record->type == TLS_RECORD_TLS12_CID)) {
        uint32_t cid_len = (uint32_t)ctx->own_connection_id_len;

        /* RFC 9146 3: only with a negotiated, non-empty CID that matches ours. The rest of
         * the datagram cannot be delimited otherwise and is dropped with it. */
        int reject = ((ctx->cid12_negotiated == 0U) ||
                      (cid_len == 0U) ||
                      ((uint32_t)received < (DTLS_RECORD_HEADER_SIZE + cid_len))) ? 1 : 0;
        if(reject == 0) {
            reject = (noxtls_ct_memcmp(&packet[DTLS_RECORD_LENGTH_OFFSET], ctx->own_connection_id, (size_t)cid_len) != 0) ? 1 : 0;
        }
        if(reject != 0) {
            continue;
        }
        length = dtls_read_uint16(&packet[(uint32_t)DTLS_RECORD_LENGTH_OFFSET + cid_len]);
        payload_offset = DTLS_RECORD_HEADER_SIZE + cid_len;
    }
#endif
    need = (uint32_t)payload_offset + (uint32_t)length;

    if(v12 != 0) {
        /*
         * RFC 6347 4.1: records of another epoch than the current read epoch (a retransmission of
         * an older flight, or records that overtook the ChangeCipherSpec) are discarded, as are
         * records whose length overruns the datagram. Keep whatever follows in the datagram.
         */
        if((length > TLS_MAX_PROTECTED_RECORD_FRAGMENT) || (need > (uint32_t)received)) {
            (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] dtls_recv_record: bad record length %u (datagram %ld)\n",
                                (uint32_t)length, (long)received);
            /* A datagram transport never splits a record: a header-only datagram is
             * discarded rather than consuming the next datagram as its body. */
            continue;
        }
        if((uint32_t)received > need) {
            dtls_rx_stash_remainder(ctx, &packet[need], (uint32_t)received - need);
        }
        if(record->epoch != ctx->read_epoch) {
            (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] dtls_recv_record: discard epoch %u record (read epoch %u) type=0x%02X\n",
                                (uint32_t)record->epoch, (uint32_t)ctx->read_epoch, record->type);
            continue;
        }
        if(noxtls_dtls_check_replay(ctx, record->sequence_number) != NOXTLS_RETURN_SUCCESS) {
            /* Duplicate (network duplicate or replay): silently discarded (RFC 6347 4.1.2.6). */
            continue;
        }
        if((record->epoch == (uint16_t)DTLS_EPOCH_UNENCRYPTED) && (length > TLS_MAX_RECORD_SIZE)) {
            /* RFC 6347 4.1.2.7: oversized plaintext record is discarded, never fatal. */
            continue;
        }
        ctx->read_seq_num = record->sequence_number;
        record->length = length;
        if(length > 0U) {
            record->data = (uint8_t*)NOXTLS_MALLOC(length);
            if(record->data == NULL) {
                (void)noxtls_free(packet);
                return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            }
            noxtls_copy_u8(record->data, (size_t)length, &packet[payload_offset], (size_t)length);
        }
#if NOXTLS_FEATURE_DTLS12_CID
        if(record->type == TLS_RECORD_TLS12_CID) {
            uint8_t inner_type = 0U;
            uint32_t content_off = 0U;
            uint32_t content_len = 0U;
            uint64_t seq64 = noxtls_dtls_record_seq64(record->epoch, record->sequence_number);

            /* Opened here because the content type is inside: the upper layers branch on it.
             * A record that does not authenticate is discarded (RFC 6347 4.1.2.7). */
            int discard = ((record->data == NULL) || (record->epoch == (uint16_t)DTLS_EPOCH_UNENCRYPTED) ||
                           (ctx->open_cid_record == NULL)) ? 1 : 0;
            if(discard == 0) {
                discard = (ctx->open_cid_record(ctx, record->data, record->length, &inner_type, &content_off,
                                                &content_len) != NOXTLS_RETURN_SUCCESS) ? 1 : 0;
            }
            if(discard != 0) {
                (void)noxtls_free(record->data);
                record->data = NULL;
                continue;
            }
            noxtls_move_u8(record->data, (size_t)record->length, &record->data[content_off], (size_t)content_len);
            record->type = inner_type;
            record->length = (uint16_t)content_len;
            ctx->cid12_opened_data = record->data;
            ctx->cid12_opened_len = content_len;
            ctx->cid12_opened_type = inner_type;
            if((ctx->cid12_newest_valid == 0U) || (seq64 > ctx->cid12_newest_seq)) {
                ctx->cid12_newest_seq = seq64;
                ctx->cid12_newest_valid = 1U;
                ctx->cid12_last_newest = 1U;
            }
        } else if((ctx->cid12_negotiated != 0U) && (ctx->own_connection_id_len != 0U) &&
                  (record->epoch != (uint16_t)DTLS_EPOCH_UNENCRYPTED)) {
            /* RFC 9146 4: protected records must carry our CID once it was negotiated. */
            (void)noxtls_free(record->data);
            record->data = NULL;
            continue;
        } else {
            /* MISRA 15.7: a record of the classic format */
        }
#endif
        /*
         * RFC 6347 4.1.2.6: the window is updated only once the record is authenticated.
         * Epoch 0 records carry no protection; validate basic framing and bound sequence
         * jumps so a single forged packet with seq=2^48-1 cannot poison the epoch-0 window.
         */
        if(record->epoch == (uint16_t)DTLS_EPOCH_UNENCRYPTED) {
            uint8_t epoch0_ok = 0U;
            if((record->type == TLS_RECORD_HANDSHAKE) && (record->length >= DTLS_HANDSHAKE_HEADER_SIZE) && (record->data != NULL)) {
                uint32_t mlen = dtls_read_uint24(&record->data[DTLS_HANDSHAKE_LENGTH_OFFSET]);
                uint32_t foff = dtls_read_uint24(&record->data[DTLS_HANDSHAKE_FRAGMENT_OFFSET]);
                uint32_t flen = dtls_read_uint24(&record->data[DTLS_HANDSHAKE_FRAGMENT_LEN_OFFSET]);
                if((mlen <= DTLS_MAX_HANDSHAKE_SIZE) && (foff <= mlen) && (flen <= (mlen - foff)) &&
                   ((DTLS_HANDSHAKE_HEADER_SIZE + flen) == (uint32_t)record->length)) {
                    epoch0_ok = 1U;
                }
            } else if((record->type == TLS_RECORD_CHANGE_CIPHER_SPEC) && (record->length == 1U) && (record->data != NULL) && (record->data[0] == 1U)) {
                epoch0_ok = 1U;
            } else if((record->type == TLS_RECORD_ALERT) && (record->length == 2U)) {
                epoch0_ok = 1U;
            } else {
                /* MISRA 15.7: other records do not advance the epoch-0 window */
            }
            if((epoch0_ok != 0U) &&
               ((record->sequence_number <= ctx->replay_window.last_seq) ||
                ((record->sequence_number - ctx->replay_window.last_seq) <= DTLS_REPLAY_WINDOW_SIZE))) {
                (void)noxtls_dtls_update_replay_window(ctx, record->sequence_number);
            }
        }
        (void)noxtls_free(packet);
        return NOXTLS_RETURN_SUCCESS;
    }

    if((ctx->base.version == DTLS_VERSION_1_3) && (ctx->read_connection_epoch != DTLS_EPOCH_UNENCRYPTED) &&
       ((ctx->base.state != TLS_STATE_HANDSHAKING) ||
        (record->type == TLS_RECORD_ACK) || (record->type == TLS_RECORD_HANDSHAKE))) {
        /*
         * RFC 9147 4.5.2: once protected read keys exist the peer protects its ACKs and
         * handshake messages, and after the handshake every record. A DTLSPlaintext record
         * cannot be authenticated and is discarded silently, so it can neither end the
         * connection, cancel a retransmission, nor inject bytes into the handshake message
         * stream. (While handshaking, a plaintext alert or CCS from a peer that has no keys
         * yet is still processed.)
         */
        if((record->type == TLS_RECORD_HANDSHAKE) && ((uint64_t)record->epoch < ctx->read_connection_epoch)) {
            /* RFC 9147 sections 4.5.1/5.8.1: an old plaintext flight retransmitted after
             * the receiver installed encrypted keys is discarded, and answered with our
             * pending flight (WAITING exit 3), rate limited. A failed send is a lost
             * retransmission, as for the timer. */
            (void)noxtls_dtls_answer_repeated_flight(ctx);
        }
        (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] dtls_recv_record: discard plaintext type=0x%02X after read keys\n",
                            record->type);
        if((uint32_t)received > need) {
            dtls_rx_stash_remainder(ctx, &packet[need], (uint32_t)received - need);
        }
        continue;
    }

    ctx->read_seq_num = record->sequence_number;

    if(record->epoch != ctx->epoch) {
        if((ctx->base.version == DTLS_VERSION_1_3) &&
           (record->type == TLS_RECORD_HANDSHAKE) &&
           ((uint64_t)record->epoch < ctx->read_connection_epoch)) {
            /* RFC 9147 sections 4.5.1/5.8: an old plaintext flight can be
             * retransmitted after the receiver installed encrypted keys. It is
             * discarded, and RFC 9147 5.8.1 (WAITING exit 3) answers it with our
             * pending flight, rate limited. A failed send is a lost
             * retransmission, as for the timer. */
            (void)noxtls_dtls_answer_repeated_flight(ctx);
            continue;
        } else if((ctx->base.version == DTLS_VERSION_1_3) &&
           (record->type == TLS_RECORD_CHANGE_CIPHER_SPEC) &&
           (record->epoch == DTLS_EPOCH_UNENCRYPTED)) {
            (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] dtls_recv_record: allowing DTLS1.3 compat CCS at epoch 0 while ctx epoch=%u\n",
                                ctx->epoch);
        } else if((ctx->base.version == DTLS_VERSION_1_3) &&
                  (record->type == TLS_RECORD_ACK) &&
                  (record->epoch == (uint16_t)DTLS_EPOCH_UNENCRYPTED) &&
                  (ctx->read_connection_epoch == DTLS_EPOCH_UNENCRYPTED) &&
                  (ctx->epoch == (uint16_t)DTLS_EPOCH_UNENCRYPTED)) {
            /* RFC 9147 Section 7.1: plaintext ACKs are only valid for epoch 0 before encryption. */
            (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] dtls_recv_record: accepting DTLS1.3 plaintext ACK at epoch 0\n");
        } else {
            /*
             * RFC 9147 4.5.2: a DTLSPlaintext record of an unexpected epoch is an invalid
             * record (a corrupted or forged datagram): discard it and keep the association.
             */
            (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] dtls_recv_record: discard epoch mismatch record=%u ctx=%u type=0x%02X version=0x%04X\n",
                                record->epoch, ctx->epoch, record->type, record->version);
            if((uint32_t)received > need) {
                dtls_rx_stash_remainder(ctx, &packet[need], (uint32_t)received - need);
            }
            continue;
        }
    }

    if(length > TLS_MAX_RECORD_SIZE) {
        /* RFC 9147 4.5.2: an invalid length is discarded, not fatal. */
        continue;
    }

    {
        if(received < (int32_t)need) {
            /* Truncated record (including a header-only datagram): discard, never read the
             * next datagram as its body. */
            continue;
        }
        /* RFC 9147 Section 4: preserve any coalesced records following this DTLSPlaintext
         * (e.g., encrypted handshake flight coalesced behind ServerHello). */
        if((uint32_t)received > need) {
            dtls_rx_stash_remainder(ctx, &packet[need], (uint32_t)received - need);
        }
    }

    /* Reject plaintext ACKs once encryption keys exist or for protected epochs. */
    if((ctx->base.version == DTLS_VERSION_1_3) && (record->type == TLS_RECORD_ACK) &&
       ((record->epoch != (uint16_t)DTLS_EPOCH_UNENCRYPTED) ||
        (ctx->read_connection_epoch != DTLS_EPOCH_UNENCRYPTED) ||
        (ctx->epoch != (uint16_t)DTLS_EPOCH_UNENCRYPTED))) {
        continue;
    }

    /* Only a record that passed the epoch and length checks updates the read state. */
    ctx->read_seq_num = record->sequence_number;

    if((ctx->base.version == DTLS_VERSION_1_3) && (record->type == TLS_RECORD_ACK)) {
        /* ACK records are idempotent and use per-epoch sequence numbers: no replay window. */
        rc = NOXTLS_RETURN_SUCCESS;
    } else {
        rc = noxtls_dtls_check_replay(ctx, record->sequence_number);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        /*
         * DTLS handshakes legitimately retransmit whole flights, so duplicates are expected on
         * a healthy link. Treat replay-window rejects here as ignorable noise and keep waiting
         * for the next fresh record instead of turning normal retransmission into a fatal error.
         * A plaintext handshake record is resent verbatim, record number included, so in DTLS
         * 1.3 a repeated one is the peer's retransmitted flight (e.g. a first ClientHello whose
         * HelloRetryRequest was lost): RFC 9147 5.8.1 (WAITING exit 3) answers it, rate limited.
         */
        (void)noxtls_free(packet);
        if((ctx->base.version == DTLS_VERSION_1_3) && (record->type == TLS_RECORD_HANDSHAKE)) {
            (void)noxtls_dtls_answer_repeated_flight(ctx);
        }

        if(rc == NOXTLS_RETURN_FAILED) {
            return NOXTLS_RETURN_TIMEOUT;
        }
        return rc;
    }

    record->length = length;
    if(length > 0U) {
        record->data = (uint8_t*)NOXTLS_MALLOC(length);
        if(record->data == NULL) {
            (void)noxtls_free(packet);
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        noxtls_copy_u8(record->data, (size_t)length, &packet[payload_offset], (size_t)length);
    }

    {
        uint8_t hs_framed = 0U;
        uint16_t hs_msg_seq = 0U;
        if((record->type == TLS_RECORD_HANDSHAKE) && (record->length >= DTLS_HANDSHAKE_HEADER_SIZE) && (record->data != NULL)) {
            uint32_t mlen = dtls_read_uint24(&record->data[DTLS_HANDSHAKE_LENGTH_OFFSET]);
            uint32_t foff = dtls_read_uint24(&record->data[DTLS_HANDSHAKE_FRAGMENT_OFFSET]);
            uint32_t flen = dtls_read_uint24(&record->data[DTLS_HANDSHAKE_FRAGMENT_LEN_OFFSET]);
            hs_msg_seq = dtls_read_uint16(&record->data[DTLS_HANDSHAKE_MESSAGE_SEQ_OFFSET]);
            if((mlen <= DTLS_MAX_HANDSHAKE_SIZE) && (foff <= mlen) && (flen <= (mlen - foff)) &&
               ((DTLS_HANDSHAKE_HEADER_SIZE + flen) == (uint32_t)record->length)) {
                hs_framed = 1U;
            }
        }
        if((ctx->base.version != DTLS_VERSION_1_3) || (record->type != TLS_RECORD_ACK)) {
            uint8_t allow_replay_upd = 0U;
            if(hs_framed != 0U) {
                allow_replay_upd = 1U;
            } else if((record->type == TLS_RECORD_CHANGE_CIPHER_SPEC) && (record->length == 1U) &&
                      (record->data != NULL) && (record->data[0] == 1U)) {
                allow_replay_upd = 1U;
            } else if((record->type == TLS_RECORD_ALERT) && (record->length == 2U)) {
                allow_replay_upd = 1U;
            } else {
                /* MISRA 15.7: other records do not advance the epoch-0 window */
            }
            /* Prevent unauthenticated seq=2^48-1 packets from poisoning epoch-0 replay window. */
            if((allow_replay_upd != 0U) &&
               ((record->sequence_number <= ctx->replay_window.last_seq) ||
                ((record->sequence_number - ctx->replay_window.last_seq) <= DTLS_REPLAY_WINDOW_SIZE))) {
                (void)noxtls_dtls_update_replay_window(ctx, record->sequence_number);
            }
        }
        if((record->type == TLS_RECORD_HANDSHAKE) && (hs_framed != 0U)) {
            /* Do not wipe our flight buffer on unvalidated server packets or old message_seq. */
            if(((ctx->base.role != TLS_ROLE_SERVER) || (ctx->validated != 0U)) &&
               (hs_msg_seq >= ctx->expected_message_seq)) {
                dtls_flight_clear(ctx);
                ctx->flight_has_range = 0U;
            }
            /* ACKs have their own record content type (RFC 9147 7); no handshake type is one. */
            dtls_ack_range_add(ctx, record->epoch, record->sequence_number);
            ctx->ack_pending = 1U;
        }
    }

    (void)noxtls_free(packet);
    return NOXTLS_RETURN_SUCCESS;
    }
}

/**
 * @brief Send the handshake fragment.
 *
 * @param[in] ctx The context value.
 * @param[in] msg_type The message type value.
 * @param[in] data The data value.
 * @param[in] len The length value.
 * @param[in] message_seq The message sequence value.
 * @return The return value.
 */
noxtls_return_t dtls_send_handshake_fragment(dtls_context_t *ctx,
                                             uint8_t msg_type,
                                             const uint8_t *data,
                                             uint32_t len, /* NOLINT(bugprone-easily-swappable-parameters): DTLS fragment fields keep RFC header ordering. */
                                             uint16_t message_seq)
{
    uint32_t offset = 0U;
    uint32_t max_fragment = DTLS_MAX_FRAGMENT_SIZE;
    uint32_t buffer_len = 0U;
    uint8_t *buffer = NULL;
    uint8_t *allocated_buffer = NULL;

    if((ctx == NULL) || ((data == NULL) && (len > 0U))) {
        return NOXTLS_RETURN_NULL;
    }

    if(ctx->max_fragment > 0U) {
        max_fragment = ctx->max_fragment;
    }
    if(max_fragment < DTLS_MIN_FRAGMENT_SIZE) {
        max_fragment = DTLS_MIN_FRAGMENT_SIZE;
    }
    /* A record budget bounds the record that carries the fragment. */
    if((DTLS_HANDSHAKE_HEADER_SIZE + max_fragment) > noxtls_tls_record_max(&ctx->base)) {
        max_fragment = noxtls_tls_record_max(&ctx->base) - DTLS_HANDSHAKE_HEADER_SIZE;
    }
    buffer_len = DTLS_HANDSHAKE_HEADER_SIZE + max_fragment;
    if((noxtls_tls_record_tx_buffer(&ctx->base, NULL) != NULL) &&
       (((uint32_t)DTLS_RECORD_DATA_OFFSET + buffer_len) <= noxtls_tls_record_tx_buffer_size(&ctx->base))) {
        buffer = &ctx->base.record_send_buf[DTLS_RECORD_DATA_OFFSET];
    } else {
        /* MISRA 15.7: final else path */
        allocated_buffer = (uint8_t*)NOXTLS_MALLOC(buffer_len);
        if(allocated_buffer == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        buffer = allocated_buffer;
    }

    /*
     * RFC 6347 4.2.3: a zero-length handshake message (e.g. ServerHelloDone) is sent as a
     * single fragment with fragment_offset 0 and fragment_length 0, so the loop body runs
     * at least once.
     */
    do {
        noxtls_return_t rc = NOXTLS_RETURN_FAILED;
        uint32_t fragment_len = (uint32_t)(len - offset);
        if(fragment_len > max_fragment) {
            fragment_len = max_fragment;
        }

        buffer[DTLS_HANDSHAKE_TYPE_OFFSET] = msg_type;
        dtls_write_uint24(&buffer[DTLS_HANDSHAKE_LENGTH_OFFSET], len);
        dtls_write_uint16(&buffer[DTLS_HANDSHAKE_MESSAGE_SEQ_OFFSET], message_seq);
        dtls_write_uint24(&buffer[DTLS_HANDSHAKE_FRAGMENT_OFFSET], offset);
        dtls_write_uint24(&buffer[DTLS_HANDSHAKE_FRAGMENT_LEN_OFFSET], fragment_len);

        if(fragment_len > 0U) {
            noxtls_copy_u8(&buffer[DTLS_HANDSHAKE_BODY_OFFSET], (size_t)fragment_len, &data[offset], (size_t)fragment_len);
        }

        rc = noxtls_dtls_send_record(ctx, TLS_RECORD_HANDSHAKE, buffer,
                              DTLS_HANDSHAKE_HEADER_SIZE + fragment_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            if(allocated_buffer != NULL) {
                (void)noxtls_free(allocated_buffer);
            }
            return rc;
        }

        offset += fragment_len;
    } while(offset < len);

    if(allocated_buffer != NULL) {
        (void)noxtls_free(allocated_buffer);
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Receive the handshake fragment.
 *
 * @param[in] ctx The context value.
 * @param[out] fragment The fragment value.
 * @return The return value.
 */
noxtls_return_t noxtls_dtls_recv_handshake_fragment(dtls_context_t *ctx, dtls_handshake_fragment_t *fragment)
{
    dtls_record_t record;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint32_t fragment_len = 0U;

    if((ctx == NULL) || (fragment == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    noxtls_secure_zero((fragment), sizeof(dtls_handshake_fragment_t));

    rc = noxtls_dtls_recv_record(ctx, &record);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    if((record.type != TLS_RECORD_HANDSHAKE) || (record.length < DTLS_HANDSHAKE_HEADER_SIZE)) {
        if(record.data != NULL) {
            (void)noxtls_free(record.data);
        }
        return NOXTLS_RETURN_FAILED;
    }

    fragment->msg_type = record.data[DTLS_HANDSHAKE_TYPE_OFFSET];
    fragment->length = dtls_read_uint24(&record.data[DTLS_HANDSHAKE_LENGTH_OFFSET]);
    fragment->message_seq = dtls_read_uint16(&record.data[DTLS_HANDSHAKE_MESSAGE_SEQ_OFFSET]);
    fragment->fragment_offset = dtls_read_uint24(&record.data[DTLS_HANDSHAKE_FRAGMENT_OFFSET]);
    fragment->fragment_length = dtls_read_uint24(&record.data[DTLS_HANDSHAKE_FRAGMENT_LEN_OFFSET]);

    if(fragment->length > DTLS_MAX_HANDSHAKE_SIZE) {
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    fragment_len = fragment->fragment_length;
    if(fragment_len > ((uint32_t)record.length - DTLS_HANDSHAKE_HEADER_SIZE)) {
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    if(fragment_len > 0U) {
        fragment->data = (uint8_t*)NOXTLS_MALLOC(fragment_len);
        if(fragment->data == NULL) {
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        noxtls_copy_u8(fragment->data, (size_t)fragment_len, &record.data[DTLS_HANDSHAKE_BODY_OFFSET], (size_t)fragment_len);
    }

    (void)noxtls_free(record.data);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Deliver a complete handshake message that arrived ahead of order.
 *
 * Messages with a message_seq above the expected one are kept in the reassembly queue; once
 * the expected message has been delivered the next one may already be complete there and must
 * be delivered without waiting for another record (the peer may have nothing more to send).
 *
 * @param[in,out] ctx The context value.
 * @param[out] msg_type The handshake type of the delivered message.
 * @param[out] complete_msg The message body (allocated, caller frees).
 * @param[out] complete_len The body length.
 * @return NOXTLS_RETURN_SUCCESS when a message was delivered, NOXTLS_RETURN_TIMEOUT when none is ready.
 */
noxtls_return_t noxtls_dtls_take_queued_handshake(dtls_context_t *ctx, uint8_t *msg_type,
                                                  uint8_t **complete_msg, uint32_t *complete_len)
{
    if((ctx == NULL) || (msg_type == NULL) || (complete_msg == NULL) || (complete_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *complete_msg = NULL;
    *complete_len = 0U;
    return dtls_reassembly_slot_take_complete(ctx, msg_type, complete_msg, complete_len);
}

/**
 * @brief Drop queued and partially reassembled handshake fragments.
 *
 * DTLS 1.3 calls this when it installs its first read keys: fragments that arrived in
 * plaintext records must not be completed by (or substituted for) protected fragments.
 *
 * @param[in,out] ctx The context value.
 */
void noxtls_dtls_reassembly_discard(dtls_context_t *ctx)
{
    if(ctx == NULL) {
        return;
    }
    dtls_reassembly_queue_clear(ctx);
    if(ctx->handshake_buffer != NULL) {
        noxtls_secure_zero(ctx->handshake_buffer, (size_t)ctx->handshake_buffer_capacity);
    }
    ctx->handshake_buffer_len = 0U;
    ctx->handshake_received_count = 0U;
    ctx->expected_fragment_offset = 0U;
}

/**
 * @brief Make room within NOXTLS_DTLS_REASSEMBLY_MAX_BYTES for the in-progress message.
 * @internal
 *
 * The in-progress buffers are counted at their grown size; queued future messages are
 * evicted (highest message_seq first) until the in-progress message fits.
 *
 * @param[in,out] ctx The context.
 * @param[in] alloc_len Message buffer bytes needed.
 * @param[in] map_len Received-bitmap bytes needed.
 * @return SUCCESS, or NOT_ENOUGH_MEMORY when the message alone exceeds the budget.
 */
static noxtls_return_t dtls_reassembly_make_room(dtls_context_t *ctx, uint32_t alloc_len, uint32_t map_len)
{
    for(;;) {
        uint32_t buf_cap = (ctx->handshake_buffer_capacity > alloc_len) ? ctx->handshake_buffer_capacity : alloc_len;
        uint32_t map_cap = (ctx->handshake_received_len > map_len) ? ctx->handshake_received_len : map_len;
        uint32_t queued = 0U;
        dtls_reassembly_slot_t *victim = NULL;

        for(uint32_t i = 0U; i < DTLS_REASSEMBLY_QUEUE_SIZE; i += 1U) {
            dtls_reassembly_slot_t *s = &ctx->reassembly_queue[i];
            if(s->active != 0U) {
                queued += s->capacity + DTLS_RX_MAP_BYTES(s->capacity);
                if((victim == NULL) || (s->message_seq > victim->message_seq)) {
                    victim = s;
                }
            }
        }
        if(((uint64_t)buf_cap + (uint64_t)map_cap + (uint64_t)queued) <= (uint64_t)NOXTLS_DTLS_REASSEMBLY_MAX_BYTES) {
            return NOXTLS_RETURN_SUCCESS;
        }
        if(victim == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        dtls_reassembly_slot_clear(victim);
    }
}

/**
 * @brief Whether a fragmented message claims more memory than an unauthenticated peer may hold.
 * @internal
 *
 * @param[in] ctx DTLS connection context.
 * @param[in] fragment Fragment.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int dtls_hello_phase_oversized(const dtls_context_t *ctx,
                                      const dtls_handshake_fragment_t *fragment)
{
    int unauthenticated = 0;

    if(ctx->read_connection_epoch != 0U) {
        return 0; /* DTLS 1.3 protected epoch: the fragment was authenticated. */
    }
    unauthenticated = ((fragment->msg_type == TLS_HANDSHAKE_CLIENT_HELLO) ||
                       (fragment->msg_type == TLS_HANDSHAKE_SERVER_HELLO) ||
                       (fragment->msg_type == DTLS_HANDSHAKE_HELLO_VERIFY_REQUEST) ||
                       (ctx->expected_message_seq == 0U) ||
                       ((ctx->base.role == TLS_ROLE_SERVER) && (ctx->validated == 0U))) ? 1 : 0;
    return ((unauthenticated != 0) &&
            (fragment->length > (uint32_t)NOXTLS_DTLS_HELLO_REASSEMBLY_MAX_BYTES)) ? 1 : 0;
}

/**
 * @brief Reassemble the handshake.
 *
 * @param[in] ctx The context value.
 * @param[in] fragment The fragment value.
 * @param[out] complete_msg The complete message value.
 * @param[out] complete_len The complete length value.
 * @return The return value.
 */
noxtls_return_t noxtls_dtls_reassemble_handshake(dtls_context_t *ctx,
                                          dtls_handshake_fragment_t *fragment,
                                          uint8_t **complete_msg,
                                          uint32_t *complete_len)
{
    uint32_t total_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((ctx == NULL) || (fragment == NULL) || (complete_msg == NULL) || (complete_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    *complete_msg = NULL;
    *complete_len = 0U;

    rc = dtls_reassembly_slot_take_complete(ctx, NULL, complete_msg, complete_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    total_len = fragment->length;
    if(total_len > DTLS_MAX_HANDSHAKE_SIZE) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((fragment->fragment_offset > total_len) ||
       (fragment->fragment_length > (total_len - fragment->fragment_offset))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((fragment->fragment_length > 0U) && (fragment->data == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    if(fragment->message_seq < ctx->expected_message_seq) {
        /* RFC 9147 5.2: an already processed message is a retransmission and is discarded.
         * RFC 9147 5.8.1 (WAITING exit 3): it is answered with our pending flight, rate
         * limited. A failed send is a lost retransmission, as for the timer. */
        (void)noxtls_dtls_answer_repeated_flight(ctx);
        return NOXTLS_RETURN_TIMEOUT;
    }

    if(fragment->message_seq > ctx->expected_message_seq) {
        if(dtls_hello_phase_oversized(ctx, fragment) != 0) {
            return NOXTLS_RETURN_SUCCESS; /* Dropped before anything is reserved. */
        }
        dtls_reassembly_slot_t *slot = dtls_reassembly_slot_find(ctx, fragment->message_seq);
        if(slot == NULL) {
            slot = dtls_reassembly_slot_alloc(ctx, fragment->message_seq);
            if(slot == NULL) {
                /* All slots hold closer future messages; drop far-future fragment cleanly. */
                return NOXTLS_RETURN_SUCCESS;
            }
        }
        return dtls_reassembly_slot_store(ctx, slot, fragment);
    }

    if((fragment->fragment_offset == 0U) && (fragment->fragment_length == total_len)) {
        *complete_msg = (uint8_t*)NOXTLS_MALLOC((total_len == 0U) ? 1U : total_len);
        if(*complete_msg == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        if(total_len > 0U) {
            noxtls_copy_u8(*complete_msg, (size_t)total_len, fragment->data, (size_t)total_len);
        }
        *complete_len = total_len;
        /* Drop any partial reassembly of this message (e.g. an unfragmented retransmission). */
        ctx->handshake_received_count = 0U;
        ctx->handshake_buffer_len = 0U;
        ctx->expected_message_seq += 1U;
        return NOXTLS_RETURN_SUCCESS;
    }

    if(dtls_hello_phase_oversized(ctx, fragment) != 0) {
        return NOXTLS_RETURN_SUCCESS; /* Dropped before anything is reserved. */
    }

    if((ctx->handshake_buffer != NULL) && (ctx->handshake_received != NULL) &&
       (ctx->handshake_buffer_len != 0U)) {
        if((ctx->handshake_buffer_len != total_len) ||
           (ctx->handshake_msg_type != fragment->msg_type)) {
            return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
        }
    }

    if((ctx->handshake_buffer == NULL) || (ctx->handshake_received == NULL) ||
       (ctx->handshake_buffer_len != total_len)) {
        uint32_t alloc_len = (total_len == 0U) ? 1U : total_len;
        uint32_t map_len = DTLS_RX_MAP_BYTES(total_len);
        /*
         * Invalidate the in-progress reassembly first, then (re)allocate. The new message
         * length is committed only once both the buffer and the received map are large
         * enough, so a failed allocation can never leave a "message in progress" whose
         * received map is NULL or shorter than handshake_buffer_len.
         */
        ctx->handshake_buffer_len = 0U;
        ctx->handshake_received_count = 0U;
        ctx->expected_fragment_offset = 0U;
        rc = dtls_reassembly_make_room(ctx, alloc_len, map_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        if((ctx->handshake_buffer == NULL) || (ctx->handshake_buffer_capacity < alloc_len)) {
            uint8_t *new_buf = (uint8_t*)NOXTLS_REALLOC(ctx->handshake_buffer, alloc_len);
            if(new_buf == NULL) {
                return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            }
            ctx->handshake_buffer = new_buf;
            ctx->handshake_buffer_capacity = alloc_len;
        }
        if((ctx->handshake_received == NULL) || (ctx->handshake_received_len < map_len)) {
            uint8_t *new_map = (uint8_t*)NOXTLS_REALLOC(ctx->handshake_received, map_len);
            if(new_map == NULL) {
                return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            }
            ctx->handshake_received = new_map;
            ctx->handshake_received_len = map_len;
        }
        noxtls_secure_zero((ctx->handshake_buffer), (size_t)(alloc_len));
        noxtls_secure_zero((ctx->handshake_received), (size_t)(map_len));
        ctx->handshake_buffer_len = total_len;
        ctx->handshake_msg_type = fragment->msg_type;
    }

    if(fragment->fragment_length > 0U) {
        for(uint32_t i = 0U; i < fragment->fragment_length; i += 1U) {
            uint32_t idx = (uint32_t)(fragment->fragment_offset + i);
            if(dtls_rx_map_test(ctx->handshake_received, idx) != 0U) {
                if(ctx->handshake_buffer[idx] != fragment->data[i]) {
                    return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
                }
            } else {
                ctx->handshake_buffer[idx] = fragment->data[i];
                dtls_rx_map_set(ctx->handshake_received, idx);
                ctx->handshake_received_count += 1U;
            }
        }
    }

    if(ctx->handshake_received_count == total_len) {
        *complete_msg = (uint8_t*)NOXTLS_MALLOC((total_len == 0U) ? 1U : total_len);
        if(*complete_msg == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        if(total_len > 0U) {
            noxtls_copy_u8(*complete_msg, (size_t)total_len, ctx->handshake_buffer, (size_t)total_len);
        }
        *complete_len = total_len;
        /*
         * Message delivered: retire the reassembly state so the next message (even one of
         * the same length) starts from an empty received map.
         */
        ctx->handshake_received_count = 0U;
        ctx->handshake_buffer_len = 0U;
        ctx->expected_message_seq += 1U;
    }

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Check the replay.
 *
 * @param[in] ctx The context value.
 * @param[in] sequence_number The sequence number value.
 * @return The return value.
 */
noxtls_return_t noxtls_dtls_check_replay(const dtls_context_t *ctx, uint64_t sequence_number)
{
    uint64_t last_seq = 0U;
    uint64_t diff = 0U;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    last_seq = ctx->replay_window.last_seq;
    if(sequence_number > last_seq) {
        return NOXTLS_RETURN_SUCCESS;
    }

    diff = last_seq - sequence_number;
    if(diff >= DTLS_REPLAY_WINDOW_SIZE) {
        return NOXTLS_RETURN_FAILED;
    }

    if((ctx->replay_window.window_bitmap & dtls_s_u64_bit[diff & 63U]) != 0U) {
        return NOXTLS_RETURN_FAILED;
    }

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Update the replay window.
 *
 * @param[in] ctx The context value.
 * @param[in] sequence_number The sequence number value.
 * @return The return value.
 */
noxtls_return_t noxtls_dtls_update_replay_window(dtls_context_t *ctx, uint64_t sequence_number)
{
    uint64_t last_seq = 0U;
    uint64_t diff = 0U;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    last_seq = ctx->replay_window.last_seq;
    if(sequence_number > last_seq) {
        diff = sequence_number - last_seq;
        if(diff >= DTLS_REPLAY_WINDOW_SIZE) {
            ctx->replay_window.window_bitmap = 1U;
        } else {
            ctx->replay_window.window_bitmap <<= diff;
            ctx->replay_window.window_bitmap |= 1U;
        }
        ctx->replay_window.last_seq = sequence_number;
        return NOXTLS_RETURN_SUCCESS;
    }

    diff = last_seq - sequence_number;
    if(diff < DTLS_REPLAY_WINDOW_SIZE) {
        ctx->replay_window.window_bitmap |= dtls_s_u64_bit[diff & 63U];
    }

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Generate the cookie.
 *
 * @param[in] ctx The context value.
 * @param[in] client_hello The client hello value.
 * @param[in] client_hello_len The client hello length value.
 * @param[out] cookie The cookie value.
 * @param[out] cookie_len The cookie length value.
 * @return The return value.
 */
noxtls_return_t noxtls_dtls_generate_cookie(dtls_context_t *ctx,
                                     const uint8_t *client_hello,
                                     uint32_t client_hello_len,
                                     uint8_t *cookie,
                                     uint32_t *cookie_len)
{
    uint8_t digest[HASH_SHA256_OUT_LEN];
    uint32_t digest_len = (uint32_t)sizeof(digest);
    hmac_context_t hmac;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((ctx == NULL) || (client_hello == NULL) || (cookie == NULL) || (cookie_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    if(*cookie_len < HASH_SHA256_OUT_LEN) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    if(ctx->cookie_secret_valid == 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    /* Rotate cookie secret if a previously issued cookie has expired. */
    if((ctx->cookie_has_time != 0U) && (ctx->base.time_callback != NULL)) {
        uint32_t now32 = (uint32_t)ctx->base.time_callback(ctx->base.user_data);
        if((uint32_t)(now32 - ctx->cookie_issued_ms) > DTLS_COOKIE_LIFETIME_MS) {
            if(noxtls_drbg_get_entropy(ctx->cookie_secret, (uint32_t)sizeof(ctx->cookie_secret)) != NOXTLS_RETURN_SUCCESS) {
                return NOXTLS_RETURN_FAILED;
            }
        }
    }

    /* cookie = HMAC(secret, identity_len || peer identity || ClientHello) (RFC 6347 4.2.1). */
    rc = noxtls_hmac_init(&hmac, NOXTLS_HASH_SHA_256, ctx->cookie_secret, (uint32_t)sizeof(ctx->cookie_secret));
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hmac_update(&hmac, &ctx->peer_identity_len, 1U);
    }
    if((rc == NOXTLS_RETURN_SUCCESS) && (ctx->peer_identity_len > 0U)) {
        rc = noxtls_hmac_update(&hmac, ctx->peer_identity, (uint32_t)ctx->peer_identity_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hmac_update(&hmac, client_hello, client_hello_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hmac_final(&hmac, digest, &digest_len);
    }
    (void)noxtls_hmac_free(&hmac);
    if((rc != NOXTLS_RETURN_SUCCESS) || (digest_len != HASH_SHA256_OUT_LEN)) {
        noxtls_secure_zero(digest, sizeof(digest));
        return NOXTLS_RETURN_FAILED;
    }

    noxtls_copy_u8(cookie, (size_t)HASH_SHA256_OUT_LEN, digest, (size_t)HASH_SHA256_OUT_LEN);
    noxtls_copy_u8(ctx->cookie, sizeof(ctx->cookie), digest, (size_t)HASH_SHA256_OUT_LEN);
    noxtls_secure_zero(digest, sizeof(digest));
    ctx->cookie_len = HASH_SHA256_OUT_LEN;
    /* Remember whom this cookie was issued to: verification requires the same peer. */
    if(ctx->peer_identity_len > 0U) {
        noxtls_copy_u8(ctx->cookie_identity, sizeof(ctx->cookie_identity),
                       ctx->peer_identity, (size_t)ctx->peer_identity_len);
    }
    ctx->cookie_identity_len = ctx->peer_identity_len;
    if(ctx->base.time_callback != NULL) {
        ctx->cookie_issued_ms = (uint32_t)ctx->base.time_callback(ctx->base.user_data);
        ctx->cookie_has_time = 1U;
    } else {
        ctx->cookie_has_time = 0U;
    }
    *cookie_len = HASH_SHA256_OUT_LEN;

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Bind the server's stateless cookie to the transport address of the current peer.
 *
 * RFC 6347 section 4.2.1 / RFC 9147 section 5.1: the cookie must prove that the client can
 * receive at the address it sends from. The record layer only sees bytes, so the integrator
 * supplies the peer's transport identity (for example its IP address and UDP port in a fixed
 * encoding) before the datagrams of that peer are processed, and updates it whenever the
 * context is fed datagrams from another source. The identity is mixed into each cookie issued,
 * and a cookie is accepted only while the identity equals the one it was issued to, so a
 * cookie obtained from one address cannot validate a ClientHello spoofed from another.
 *
 * Without an identity (the default, or @p identity_len 0) the cookie is not address-bound and
 * one context must serve exactly one peer address (a connected socket or a per-peer context).
 *
 * @param[in,out] ctx DTLS context (server).
 * @param[in] identity Peer identity bytes, or NULL with @p identity_len 0 to clear it.
 * @param[in] identity_len 0 to DTLS_PEER_IDENTITY_MAX_LEN bytes.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, or NOXTLS_RETURN_INVALID_PARAM when @p identity_len is too long.
 */
noxtls_return_t noxtls_dtls_set_peer_identity(dtls_context_t *ctx, const uint8_t *identity,
                                              uint32_t identity_len)
{
    if((ctx == NULL) || ((identity == NULL) && (identity_len > 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    if(identity_len > DTLS_PEER_IDENTITY_MAX_LEN) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    noxtls_secure_zero(ctx->peer_identity, sizeof(ctx->peer_identity));
    if(identity_len > 0U) {
        noxtls_copy_u8(ctx->peer_identity, sizeof(ctx->peer_identity), identity, (size_t)identity_len);
    }
    ctx->peer_identity_len = (uint8_t)identity_len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Verify the cookie.
 *
 * @param[in] ctx The context value.
 * @param[in] cookie The cookie value.
 * @param[in] cookie_len The cookie length value.
 * @return The return value.
 */
noxtls_return_t noxtls_dtls_verify_cookie(const dtls_context_t *ctx,
                                   const uint8_t *cookie,
                                   uint32_t cookie_len)
{
    if((ctx == NULL) || (cookie == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    if((cookie_len != ctx->cookie_len) || (ctx->cookie_len == 0U)) {
        return NOXTLS_RETURN_FAILED;
    }

    if((ctx->cookie_has_time != 0U) && (ctx->base.time_callback != NULL)) {
        uint32_t now32 = (uint32_t)ctx->base.time_callback(ctx->base.user_data);
        if((uint32_t)(now32 - ctx->cookie_issued_ms) > DTLS_COOKIE_LIFETIME_MS) {
            return NOXTLS_RETURN_FAILED;
        }
    }

    /* The cookie proves reachability only of the peer identity it was issued to. */
    int identity_mismatch = (ctx->peer_identity_len != ctx->cookie_identity_len) ? 1 : 0;
    if((identity_mismatch == 0) && (ctx->peer_identity_len > 0U)) {
        identity_mismatch = (noxtls_ct_memcmp(ctx->peer_identity, ctx->cookie_identity, (size_t)ctx->peer_identity_len) != 0) ? 1 : 0;
    }
    if(identity_mismatch != 0) {
        return NOXTLS_RETURN_FAILED;
    }

    if(noxtls_secret_memcmp(cookie, ctx->cookie, (size_t)(cookie_len)) != 0) {
        return NOXTLS_RETURN_FAILED;
    }

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Internal: call before reading a ClientHello. Alerts are not sent while the peer is unverified.
 *
 * @param[in,out] ctx DTLS connection context.
 * @param[in,out] guard Guard.
 */
void noxtls_dtls_hello_guard_begin(dtls_context_t *ctx, noxtls_dtls_hello_guard_t *guard)
{
    noxtls_secure_zero(guard, sizeof(*guard));
    if((ctx->base.role != TLS_ROLE_SERVER) || (ctx->validated != 0U)) {
        return;
    }
    guard->active = 1U;
    guard->expected_message_seq = ctx->expected_message_seq;
    guard->send_message_seq = ctx->send_message_seq;
    guard->state = ctx->base.state;
    guard->bytes_received = ctx->bytes_received;
    guard->replay_window = ctx->replay_window;
    guard->last_alert_sent = ctx->base.last_alert_sent;
    ctx->base.suppress_alerts = 1U;
}

/**
 * @brief Internal: returns 1 when the failed ClientHello was discarded and the server keeps waiting.
 *
 * @param[in,out] ctx DTLS connection context.
 * @param[in] guard Guard.
 * @param[in] rc Rc.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int noxtls_dtls_hello_guard_end(dtls_context_t *ctx, const noxtls_dtls_hello_guard_t *guard,
                                noxtls_return_t rc)
{
    if(guard->active == 0U) {
        return 0;
    }
    ctx->base.suppress_alerts = 0U;
    if((ctx->validated != 0U) || (rc == NOXTLS_RETURN_SUCCESS) || (rc == NOXTLS_RETURN_TIMEOUT) ||
       (rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE) ||
       (rc == NOXTLS_RETURN_NOT_ENOUGH_MEMORY) || (ctx->bytes_received == guard->bytes_received)) {
        /* Unverified input that did not move the handshake forward leaves no trace in the
         * anti-replay window: a forged record number must not shut the real client out. */
        if((ctx->validated == 0U) && (ctx->expected_message_seq == guard->expected_message_seq) &&
           (ctx->send_message_seq == guard->send_message_seq)) {
            ctx->replay_window = guard->replay_window;
        }
        return 0; /* Progress, a local condition, or nothing was received. */
    }
    ctx->replay_window = guard->replay_window; /* a dropped ClientHello, window included */
    ctx->expected_message_seq = guard->expected_message_seq;
    ctx->send_message_seq = guard->send_message_seq;
    ctx->base.state = guard->state;
    ctx->base.last_alert_sent = guard->last_alert_sent; /* the alert was suppressed */
    noxtls_dtls_reassembly_discard(ctx);
    return 1;
}

/**
 * @brief Mark the peer as validated.
 *
 * @param[in] ctx The context value.
 */
void noxtls_dtls_mark_validated(dtls_context_t *ctx)
{
    if(ctx == NULL) {
        return;
    }
    ctx->validated = 1U;
}
#endif /* NOXTLS_FEATURE_DTLS */

/* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial */
#ifndef NOXTLS_HQC_SHA3_H_
#define NOXTLS_HQC_SHA3_H_

#include "mdigest/sha3/noxtls_sha3.h"
#include "crypto_memset.h"

typedef noxtls_sha3_ctx_t shake256incctx;
typedef noxtls_sha3_ctx_t sha3_256incctx;
typedef noxtls_sha3_ctx_t sha3_512incctx;

/* All calls come from HQC with initialized contexts, fixed bounded lengths,
 * and non-null buffers. The NoxTLS SHA-3 implementation is software-only. */
#define shake256_inc_init(ctx) ((void)noxtls_shake256_init(ctx))
#define shake256_inc_absorb(ctx, data, len) ((void)noxtls_shake256_update((ctx), (data), (len)))
#define shake256_inc_finalize(ctx) ((void)noxtls_shake256_final(ctx))
#define shake256_inc_squeeze(out, len, ctx) ((void)noxtls_shake256_squeeze((ctx), (out), (len)))
#define sha3_256_inc_init(ctx) ((void)noxtls_sha3_256_init(ctx))
#define sha3_512_inc_init(ctx) ((void)noxtls_sha3_512_init(ctx))
#define sha3_256_inc_absorb(ctx, data, len) ((void)noxtls_sha3_update((ctx), (data), (len)))
#define sha3_512_inc_absorb(ctx, data, len) ((void)noxtls_sha3_update((ctx), (data), (len)))

static void hqc_finish_sha3(uint8_t *out, noxtls_sha3_ctx_t *ctx)
{
    (void)noxtls_sha3_finish(ctx, out);
    memset_zero(ctx, sizeof(*ctx));
}

#define sha3_256_inc_finalize hqc_finish_sha3
#define sha3_512_inc_finalize hqc_finish_sha3
#endif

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
* File:    noxtls_xmss_internal.h
* Summary: XMSS / XMSS^MT internals shared by the module's translation units
*          (parameters, hash address, tweakable hashes, WOTS+, trees, BDS).
*
*****************************************************************************/

#ifndef NOXTLS_XMSS_INTERNAL_H_
#define NOXTLS_XMSS_INTERNAL_H_

#include <stdint.h>
#include "noxtls_xmss.h"

#if NOXTLS_FEATURE_XMSS

#ifdef __cplusplus
extern "C" {
#endif

#define XMSS_W 16U
#define XMSS_LOG_W 4U
#define XMSS_LEN2 3U                 /* checksum chains for n = 24 / 32 / 64 and w = 16 */
#define XMSS_ADRS_LEN 32U
#define XMSS_MAX_LEN ((8U * NOXTLS_XMSS_MAX_N / XMSS_LOG_W) + XMSS_LEN2)
#define XMSS_MAX_TREE_HEIGHT 20U     /* largest h / d over all RFC 8391 sets */
#define XMSS_MAX_LAYERS 12U
/* L-tree accumulator depth: floor(log2(len)) + 1 entries (len <= 131). */
#define XMSS_LTREE_STACK 8U

/* Hash address types (RFC 8391 Section 2.5). */
#define XMSS_ADRS_TYPE_OTS 0U
#define XMSS_ADRS_TYPE_LTREE 1U
#define XMSS_ADRS_TYPE_HASHTREE 2U

/* toByte(X, pad) domain separators (RFC 8391 Section 5.1). */
#define XMSS_PAD_F 0U
#define XMSS_PAD_H 1U
#define XMSS_PAD_HASH 2U
#define XMSS_PAD_PRF 3U
#define XMSS_PAD_PRF_KEYGEN 4U

/** Resolved parameter set. */
typedef struct
{
    noxtls_xmss_param_t id;
    uint32_t oid;
    uint32_t sig_len;
    uint32_t pk_len;
    uint32_t sk_len;
    uint8_t is_mt;
    uint8_t hash;        /* NOXTLS_XMSS_HASH_* */
    uint8_t n;
    uint8_t pad;         /* toByte() padding length: n, or 4 for n = 24 (SP 800-208) */
    uint8_t h;
    uint8_t d;
    uint8_t th;          /* tree height h / d */
    uint8_t len1;
    uint8_t len;
    uint8_t idx_bytes;
    uint8_t sp800_208;
} xmss_params_t;

/**
 * @brief Look up an enabled parameter set; returns NULL when unsupported.
 * @param param Algorithm parameter set identifier.
 * @param out Output buffer or value.
 * @return Pointer to the resulting object, or NULL on failure.
 */
const xmss_params_t *xmss_params_get(noxtls_xmss_param_t param, xmss_params_t *out);

/* ---- hash address (32 bytes, big-endian words) ------------------------- */
/**
 * @brief XMSS hash address set word.
 * @param adrs 32-byte hash address structure.
 * @param word Word parameter.
 * @param value Value parameter.
 */
void xmss_adrs_set_word(uint8_t adrs[XMSS_ADRS_LEN], uint32_t word, uint32_t value);
/**
 * @brief XMSS hash address set tree.
 * @param adrs 32-byte hash address structure.
 * @param tree Tree parameter.
 */
void xmss_adrs_set_tree(uint8_t adrs[XMSS_ADRS_LEN], uint64_t tree);
/**
 * @brief Set layer/tree/type and clear words 4..7.
 * @param adrs 32-byte hash address structure.
 * @param layer Layer parameter.
 * @param tree Tree parameter.
 * @param type Type parameter.
 */
void xmss_adrs_init(uint8_t adrs[XMSS_ADRS_LEN], uint32_t layer, uint64_t tree, uint32_t type);

#define XMSS_ADRS_W_LAYER 0U
#define XMSS_ADRS_W_TYPE 3U
#define XMSS_ADRS_W_OTS 4U          /* OTS address / L-tree address */
#define XMSS_ADRS_W_CHAIN 5U        /* chain address / tree height */
#define XMSS_ADRS_W_HASH 6U         /* hash address / tree index */
#define XMSS_ADRS_W_KEYMASK 7U

/* ---- tweakable hash functions ----------------------------------------- */

/**
 * Hash context of one key: PUB_SEED (and SK_SEED for signing) plus SHA-2
 * midstates of the constant first block of PRF(PUB_SEED, .) and
 * PRF_keygen(SK_SEED, .) when pad + n equals the hash block size.
 */
typedef struct
{
    const xmss_params_t *p;
    const uint8_t *pub_seed;
    const uint8_t *sk_seed;
#if NOXTLS_XMSS_HAVE_SHA512
    uint64_t prf_mid[8];
    uint64_t kg_mid[8];
#else
    uint32_t prf_mid[8];
    uint32_t kg_mid[8];
#endif
    uint8_t prf_mid_ok;
    uint8_t kg_mid_ok;
} xmss_hctx_t;

/**
 * @brief XMSS hctx init.
 * @param hc Hc parameter.
 * @param p P input.
 * @param pub_seed Pub seed input.
 * @param sk_seed Sk seed input.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t xmss_hctx_init(xmss_hctx_t *hc, const xmss_params_t *p, const uint8_t *pub_seed, const uint8_t *sk_seed);
/**
 * @brief XMSS hctx wipe.
 * @param hc Hc parameter.
 */
void xmss_hctx_wipe(xmss_hctx_t *hc);

/**
 * @brief out = F(PUB_SEED, ADRS, in) (thash_f, Algorithm 2 inner step). adrs is modified (keyAndMask).
 * @param hc Hc input.
 * @param adrs 32-byte hash address structure.
 * @param in Input buffer or value.
 * @param out Output buffer or value.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t xmss_thash_f(const xmss_hctx_t *hc, uint8_t adrs[XMSS_ADRS_LEN], const uint8_t *in, uint8_t *out);
/**
 * @brief out = RAND_HASH(left, right, PUB_SEED, ADRS) (Algorithm 7). out may alias left or right.
 * @param hc Hc input.
 * @param adrs 32-byte hash address structure.
 * @param left Left input.
 * @param right Right input.
 * @param out Output buffer or value.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t xmss_thash_h(const xmss_hctx_t *hc, uint8_t adrs[XMSS_ADRS_LEN],
                             const uint8_t *left, const uint8_t *right, uint8_t *out);
/**
 * @brief out = PRF_keygen(SK_SEED, PUB_SEED || ADRS) (SP 800-208 WOTS+ secret key element).
 * @param hc Hc input.
 * @param adrs 32-byte hash address structure.
 * @param out Output buffer or value.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t xmss_prf_keygen(const xmss_hctx_t *hc, const uint8_t adrs[XMSS_ADRS_LEN], uint8_t *out);
/**
 * @brief out = PRF(key, toByte(idx, 32)) (randomizer r).
 * @param p P input.
 * @param key Cryptographic key structure.
 * @param idx Idx parameter.
 * @param out Output buffer or value.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t xmss_prf_idx(const xmss_params_t *p, const uint8_t *key, uint64_t idx, uint8_t *out);

/**
 * @brief Start H_msg(r || root || toByte(idx, n), M) (RFC 8391 Section 5.1).
 * @param hs Hs parameter.
 * @param p P input.
 * @param r R input.
 * @param root Root input.
 * @param idx Idx parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t xmss_hmsg_init(noxtls_xmss_hash_state_t *hs, const xmss_params_t *p,
                               const uint8_t *r, const uint8_t *root, uint64_t idx);
/**
 * @brief XMSS hmsg update.
 * @param hs Hs parameter.
 * @param data Data input.
 * @param len Length in bytes or elements.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t xmss_hmsg_update(noxtls_xmss_hash_state_t *hs, const uint8_t *data, uint32_t len);
/**
 * @brief XMSS hmsg final.
 * @param hs Hs parameter.
 * @param p P input.
 * @param out Output buffer or value.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t xmss_hmsg_final(noxtls_xmss_hash_state_t *hs, const xmss_params_t *p, uint8_t *out);

/* ---- WOTS+ and trees --------------------------------------------------- */

/** Streaming L-tree (Algorithm 8) over the len WOTS+ public key elements. */
typedef struct
{
    uint8_t node[XMSS_LTREE_STACK][NOXTLS_XMSS_MAX_N];
    uint8_t level[XMSS_LTREE_STACK];
    uint8_t index[XMSS_LTREE_STACK];
    uint8_t top;
    uint8_t count;
} xmss_ltree_t;

/**
 * @brief Message digits (base_w of msg || checksum) for chain i.
 * @param p P input.
 * @param msg Input message buffer.
 * @param csum Csum parameter.
 * @param i I parameter.
 * @return Computed result or status value.
 */
uint32_t xmss_wots_digit(const xmss_params_t *p, const uint8_t *msg, uint32_t csum, uint32_t i);
/**
 * @brief WOTS+ checksum of msg.
 * @param p P input.
 * @param msg Input message buffer.
 * @return Computed result or status value.
 */
uint32_t xmss_wots_checksum(const xmss_params_t *p, const uint8_t *msg);

/**
 * @brief Compute the leaf (L-tree root of the WOTS+ public key) of key pair `leaf`.
 * @param hc Hc input.
 * @param layer Layer parameter.
 * @param tree Tree parameter.
 * @param leaf Leaf parameter.
 * @param out Output buffer or value.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t xmss_gen_leaf(const xmss_hctx_t *hc, uint32_t layer, uint64_t tree, uint32_t leaf, uint8_t *out);
/**
 * @brief WOTS+ signature of an n-byte message with key pair `leaf`, written to sig (len * n bytes).
 * @param hc Hc input.
 * @param layer Layer parameter.
 * @param tree Tree parameter.
 * @param leaf Leaf parameter.
 * @param msg Input message buffer.
 * @param sig Signature buffer or structure.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t xmss_wots_sign(const xmss_hctx_t *hc, uint32_t layer, uint64_t tree, uint32_t leaf,
                               const uint8_t *msg, uint8_t *sig);
/**
 * @brief Root of a subtree from a WOTS+ signature on msg and its authentication path
 * (Algorithm 13).  sig points at sig_ots || auth.
 * @param hc Hc input.
 * @param layer Layer parameter.
 * @param tree Tree parameter.
 * @param leaf Leaf parameter.
 * @param msg Input message buffer.
 * @param sig Signature buffer or structure.
 * @param root Root parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t xmss_root_from_sig(const xmss_hctx_t *hc, uint32_t layer, uint64_t tree, uint32_t leaf,
                                   const uint8_t *msg, const uint8_t *sig, uint8_t *root);

#if NOXTLS_XMSS_ENABLE_SIGN

/**
 * Optional node capture during a full subtree pass: auth path of leaf s and,
 * for the BDS state, the canonical keep / treehash / retain nodes.
 */
typedef struct
{
    uint32_t s;
    uint8_t *auth;            /* th nodes, or NULL */
    uint8_t *keep;            /* (th / 2) nodes, or NULL */
    uint8_t *th_node;         /* (th - k) nodes, or NULL */
    uint8_t *retain;          /* (2^k - k - 1) nodes, or NULL */
    uint32_t k;
} xmss_capture_t;

/**
 * @brief Treehash over all 2^th leaves of subtree (layer, tree) with a bounded stack
 * ((th + 1) nodes), returning the root and capturing nodes per cap.
 * @param hc Hc input.
 * @param layer Layer parameter.
 * @param tree Tree parameter.
 * @param cap Cap input.
 * @param root Root parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t xmss_tree_pass(const xmss_hctx_t *hc, uint32_t layer, uint64_t tree,
                               const xmss_capture_t *cap, uint8_t *root);

/* ---- BDS traversal state ----------------------------------------------- */
/**
 * @brief XMSS BDS traversal state len.
 * @param p P input.
 * @param k K parameter.
 * @return Computed result or status value.
 */
uint32_t xmss_bds_state_len(const xmss_params_t *p, uint32_t k);
/**
 * @brief XMSS BDS traversal init.
 * @param hc Hc input.
 * @param buf Buf parameter.
 * @param buf_len Buf len in bytes.
 * @param k K parameter.
 * @param idx Idx parameter.
 * @param top_root Top root parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t xmss_bds_init(const xmss_hctx_t *hc, uint8_t *buf, uint32_t buf_len, uint32_t k, uint64_t idx,
                              uint8_t *top_root);
/**
 * @brief Copy the auth path of layer `layer` (th nodes) and, for layer < d-1, its tree root.
 * @param hc Hc input.
 * @param buf Buf parameter.
 * @param buf_len Buf len in bytes.
 * @param expected_k Expected k parameter.
 * @param layer Layer parameter.
 * @param idx Idx parameter.
 * @param auth Auth parameter.
 * @param root Root parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t xmss_bds_get(const xmss_hctx_t *hc, uint8_t *buf, uint32_t buf_len, uint32_t expected_k,
                             uint32_t layer, uint64_t idx, uint8_t *auth, uint8_t *root);
/**
 * @brief Advance the traversal after signing index idx.
 * @param hc Hc input.
 * @param buf Buf parameter.
 * @param buf_len Buf len in bytes.
 * @param expected_k Expected k parameter.
 * @param idx Idx parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t xmss_bds_advance(const xmss_hctx_t *hc, uint8_t *buf, uint32_t buf_len, uint32_t expected_k,
                                 uint64_t idx);

#endif /* NOXTLS_XMSS_ENABLE_SIGN */

/* ---- small helpers ----------------------------------------------------- */
/**
 * @brief XMSS load big-endian.
 * @param in Input buffer or value.
 * @param len Length in bytes or elements.
 * @return Computed result or status value.
 */
uint64_t xmss_load_be(const uint8_t *in, uint32_t len);
/**
 * @brief XMSS store big-endian.
 * @param out Output buffer or value.
 * @param len Length in bytes or elements.
 * @param v V parameter.
 */
void xmss_store_be(uint8_t *out, uint32_t len, uint64_t v);
/**
 * @brief XMSS copy.
 * @param dst Dst output buffer.
 * @param src Src input.
 * @param len Length in bytes or elements.
 */
void xmss_copy(uint8_t *dst, const uint8_t *src, uint32_t len);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_FEATURE_XMSS */

#endif /* NOXTLS_XMSS_INTERNAL_H_ */

/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    pake_standalone_test.c
* Summary: Plain-C standalone tests for SPAKE2+ (RFC 9383 & Matter), Matter
*          PASE, EC-JPAKE (RFC 8236), and DTLS 1.2 EC-JPAKE (Thread MeshCoP).
*****************************************************************************/

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "noxtls_common.h"
#if NOXTLS_FEATURE_SPAKE2P
#include "pake/noxtls_spake2p.h"
#endif
#if NOXTLS_FEATURE_MATTER_PASE
#include "pake/noxtls_matter_pase.h"
#endif
#if NOXTLS_FEATURE_ECJPAKE
#include "pake/noxtls_ecjpake.h"
#endif
#if NOXTLS_FEATURE_DTLS_ECJPAKE && NOXTLS_FEATURE_TLS12 && NOXTLS_FEATURE_DTLS
#include "tls/noxtls_tls12.h"
#include "tls/noxtls_tls12_ecjpake.h"
#include "tls/noxtls_dtls_common.h"
#endif

static int g_fails = 0;

#define CHK(cond, msg) do { \
    if (!(cond)) { \
        (void)fprintf(stderr, "FAIL: %s (line %d)\n", (msg), __LINE__); \
        g_fails += 1; \
    } \
} while (0)

#if NOXTLS_FEATURE_SPAKE2P
static void test_spake2p_profile(noxtls_spake2p_profile_t profile, const char *label)
{
    static noxtls_spake2p_ctx_t prover, verifier;
    uint8_t ws[NOXTLS_SPAKE2P_WS_SIZE];
    uint8_t w0[NOXTLS_SPAKE2P_SCALAR_SIZE], w1[NOXTLS_SPAKE2P_SCALAR_SIZE];
    uint8_t L[NOXTLS_SPAKE2P_POINT_SIZE];
    uint8_t shareP[NOXTLS_SPAKE2P_POINT_SIZE], shareV[NOXTLS_SPAKE2P_POINT_SIZE];
    uint8_t confP[NOXTLS_SPAKE2P_CONFIRMATION_SIZE], confV[NOXTLS_SPAKE2P_CONFIRMATION_SIZE];
    uint8_t keyP[NOXTLS_SPAKE2P_MAX_SHARED_KEY_SIZE], keyV[NOXTLS_SPAKE2P_MAX_SHARED_KEY_SIZE];
    uint32_t lenP, lenV, clenP, clenV, klenP, klenV, i;
    static const uint8_t ctx_str[] = "NoxTLS-SPAKE2P-Test-Context";
    static const uint8_t idP[] = "prover@noxtls";
    static const uint8_t idV[] = "verifier@noxtls";
    noxtls_spake2p_params_t params = { ctx_str, (uint32_t)sizeof(ctx_str) - 1U,
                                       idP, (uint32_t)sizeof(idP) - 1U,
                                       idV, (uint32_t)sizeof(idV) - 1U };
    uint8_t det_x[32], det_y[32];

    for (i = 0U; i < sizeof(ws); i += 1U) {
        ws[i] = (uint8_t)(0x11U + i * 7U);
    }
    CHK(noxtls_spake2p_p256_M() != NULL && noxtls_spake2p_p256_M()[0] == 0x04U, "spake2p M");
    CHK(noxtls_spake2p_p256_N() != NULL && noxtls_spake2p_p256_N()[0] == 0x04U, "spake2p N");

    CHK(noxtls_spake2p_derive_w0_w1(ws, sizeof(ws), w0, w1) == NOXTLS_RETURN_SUCCESS, label);
    CHK(noxtls_spake2p_compute_L(w1, L) == NOXTLS_RETURN_SUCCESS, label);

    /* Full random-scalar exchange. */
    CHK(noxtls_spake2p_prover_init(&prover, profile, &params, w0, w1) == NOXTLS_RETURN_SUCCESS, label);
    CHK(noxtls_spake2p_verifier_init(&verifier, profile, &params, w0, L) == NOXTLS_RETURN_SUCCESS, label);

    lenP = sizeof(shareP);
    lenV = sizeof(shareV);
    CHK(noxtls_spake2p_generate_share(&prover, shareP, &lenP) == NOXTLS_RETURN_SUCCESS, label);
    CHK(noxtls_spake2p_generate_share(&verifier, shareV, &lenV) == NOXTLS_RETURN_SUCCESS, label);
    CHK(lenP == NOXTLS_SPAKE2P_POINT_SIZE && lenV == NOXTLS_SPAKE2P_POINT_SIZE, label);

    CHK(noxtls_spake2p_process_peer_share(&prover, shareV, lenV) == NOXTLS_RETURN_SUCCESS, label);
    CHK(noxtls_spake2p_process_peer_share(&verifier, shareP, lenP) == NOXTLS_RETURN_SUCCESS, label);

    /* Shared key cannot be exported before peer confirmation. */
    klenP = sizeof(keyP);
    CHK(noxtls_spake2p_get_shared_key(&prover, keyP, &klenP) != NOXTLS_RETURN_SUCCESS, label);

    clenP = sizeof(confP);
    clenV = sizeof(confV);
    CHK(noxtls_spake2p_get_confirmation(&prover, confP, &clenP) == NOXTLS_RETURN_SUCCESS, label);
    CHK(noxtls_spake2p_get_confirmation(&verifier, confV, &clenV) == NOXTLS_RETURN_SUCCESS, label);
    CHK(noxtls_spake2p_verify_peer_confirmation(&prover, confV, clenV) == NOXTLS_RETURN_SUCCESS, label);
    CHK(noxtls_spake2p_verify_peer_confirmation(&verifier, confP, clenP) == NOXTLS_RETURN_SUCCESS, label);

    klenP = sizeof(keyP);
    klenV = sizeof(keyV);
    CHK(noxtls_spake2p_get_shared_key(&prover, keyP, &klenP) == NOXTLS_RETURN_SUCCESS, label);
    CHK(noxtls_spake2p_get_shared_key(&verifier, keyV, &klenV) == NOXTLS_RETURN_SUCCESS, label);
    CHK(klenP == klenV && memcmp(keyP, keyV, klenP) == 0, label);
    CHK(noxtls_spake2p_free(&prover) == NOXTLS_RETURN_SUCCESS, label);
    CHK(noxtls_spake2p_free(&verifier) == NOXTLS_RETURN_SUCCESS, label);

    /* Deterministic scalar exchange + empty identities. */
    (void)memset(det_x, 0x22, sizeof(det_x));
    (void)memset(det_y, 0x33, sizeof(det_y));
    params.id_prover = NULL;
    params.id_prover_len = 0U;
    params.id_verifier = NULL;
    params.id_verifier_len = 0U;
    CHK(noxtls_spake2p_prover_init(&prover, profile, &params, w0, w1) == NOXTLS_RETURN_SUCCESS, label);
    CHK(noxtls_spake2p_verifier_init(&verifier, profile, &params, w0, L) == NOXTLS_RETURN_SUCCESS, label);
    lenP = sizeof(shareP);
    lenV = sizeof(shareV);
    CHK(noxtls_spake2p_generate_share_with_scalar(&prover, det_x, shareP, &lenP) == NOXTLS_RETURN_SUCCESS, label);
    CHK(noxtls_spake2p_generate_share_with_scalar(&verifier, det_y, shareV, &lenV) == NOXTLS_RETURN_SUCCESS, label);
    CHK(noxtls_spake2p_process_peer_share(&prover, shareV, lenV) == NOXTLS_RETURN_SUCCESS, label);
    CHK(noxtls_spake2p_process_peer_share(&verifier, shareP, lenP) == NOXTLS_RETURN_SUCCESS, label);

    /* Tampered confirmation aborts context. */
    clenV = sizeof(confV);
    CHK(noxtls_spake2p_get_confirmation(&verifier, confV, &clenV) == NOXTLS_RETURN_SUCCESS, label);
    confV[0] ^= 0x80U;
    CHK(noxtls_spake2p_verify_peer_confirmation(&prover, confV, clenV) != NOXTLS_RETURN_SUCCESS, label);
    CHK(prover.state == NOXTLS_SPAKE2P_STATE_FAILED, label);
    (void)noxtls_spake2p_free(&prover);
    (void)noxtls_spake2p_free(&verifier);

    /* Negative & error paths: bad share, bad L, zero scalar, NULLs, small buffers. */
    {
        uint8_t zero[65];
        uint8_t bad_pt[65];
        uint8_t tmp0[NOXTLS_SPAKE2P_SCALAR_SIZE], tmp1[NOXTLS_SPAKE2P_SCALAR_SIZE];
        uint32_t small = 4U;
        (void)memset(zero, 0, sizeof(zero));
        (void)memset(bad_pt, 0x55, sizeof(bad_pt));
        bad_pt[0] = 0x04U;

        CHK(noxtls_spake2p_derive_w0_w1(NULL, 80U, tmp0, tmp1) == NOXTLS_RETURN_NULL, "spake2p derive NULL");
        CHK(noxtls_spake2p_derive_w0_w1(ws, 40U, tmp0, tmp1) == NOXTLS_RETURN_INVALID_PARAM, "spake2p derive len");
        CHK(noxtls_spake2p_compute_L(NULL, L) == NOXTLS_RETURN_NULL, "spake2p compute_L NULL");
        CHK(noxtls_spake2p_compute_L(zero, L) == NOXTLS_RETURN_INVALID_PARAM, "spake2p compute_L zero");
        CHK(noxtls_spake2p_prover_init(NULL, profile, &params, w0, w1) == NOXTLS_RETURN_NULL, "prover NULL");
        CHK(noxtls_spake2p_prover_init(&prover, profile, &params, zero, w1) == NOXTLS_RETURN_INVALID_PARAM, "prover w0=0");
        CHK(noxtls_spake2p_prover_init(&prover, profile, &params, w0, zero) == NOXTLS_RETURN_INVALID_PARAM, "prover w1=0");
        CHK(noxtls_spake2p_verifier_init(&verifier, profile, &params, w0, bad_pt) != NOXTLS_RETURN_SUCCESS, "verifier bad L");
        CHK(noxtls_spake2p_free(NULL) == NOXTLS_RETURN_NULL, "spake2p free NULL");

        CHK(noxtls_spake2p_prover_init(&prover, profile, &params, w0, w1) == NOXTLS_RETURN_SUCCESS, "prover neg init");
        CHK(noxtls_spake2p_generate_share_with_scalar(&prover, zero, shareP, &lenP) == NOXTLS_RETURN_INVALID_PARAM, "zero x");
        CHK(noxtls_spake2p_generate_share(&prover, shareP, &small) == NOXTLS_RETURN_INVALID_PARAM, "small share buf");
        lenP = sizeof(shareP);
        CHK(noxtls_spake2p_generate_share(&prover, shareP, &lenP) == NOXTLS_RETURN_SUCCESS, "prover neg share");
        CHK(noxtls_spake2p_process_peer_share(&prover, bad_pt, sizeof(bad_pt)) != NOXTLS_RETURN_SUCCESS, "bad peer share");
        CHK(prover.state == NOXTLS_SPAKE2P_STATE_FAILED, "failed after bad share");
        (void)noxtls_spake2p_free(&prover);
    }
}
#endif

#if NOXTLS_FEATURE_MATTER_PASE
static void test_matter_pase(void)
{
    static noxtls_spake2p_ctx_t init_ctx, resp_ctx;
    static const uint8_t salt[16] = {
        0x53,0x50,0x41,0x4b,0x45,0x32,0x50,0x20,0x4b,0x65,0x79,0x20,0x53,0x61,0x6c,0x74
    };
    static const uint8_t req[] = { 0x15, 0x30, 0x01, 0x02, 0x03, 0x18 };
    static const uint8_t rsp[] = { 0x15, 0x30, 0x04, 0x05, 0x06, 0x18 };
    uint8_t w0[32], w1[32], w0_p[32], L[65], verifier[NOXTLS_MATTER_PASE_VERIFIER_SIZE];
    uint8_t context[NOXTLS_MATTER_PASE_CONTEXT_SIZE];
    uint8_t pA[65], pB[65], cA[32], cB[32];
    uint8_t i2r_a[16], r2i_a[16], ac_a[16], i2r_b[16], r2i_b[16], ac_b[16];
    uint32_t lA = sizeof(pA), lB = sizeof(pB), lcA = sizeof(cA), lcB = sizeof(cB);

    /* Passcode validation per Matter Core §5.1.7.1. */
    CHK(noxtls_matter_pase_passcode_is_valid(20202021U) == 1, "pase valid passcode");
    CHK(noxtls_matter_pase_passcode_is_valid(0U) == 0, "pase passcode 0");
    CHK(noxtls_matter_pase_passcode_is_valid(99999999U) == 0, "pase passcode 99999999");
    CHK(noxtls_matter_pase_passcode_is_valid(11111111U) == 0, "pase passcode 11111111");
    CHK(noxtls_matter_pase_passcode_is_valid(12345678U) == 0, "pase passcode 12345678");
    CHK(noxtls_matter_pase_passcode_is_valid(87654321U) == 0, "pase passcode 87654321");

    CHK(noxtls_matter_pase_compute_w0_w1(20202021U, salt, sizeof(salt), 1000U, w0, w1) == NOXTLS_RETURN_SUCCESS,
        "pase compute w0/w1");
    CHK(noxtls_matter_pase_compute_verifier(20202021U, salt, sizeof(salt), 1000U, verifier) == NOXTLS_RETURN_SUCCESS,
        "pase compute verifier");
    CHK(noxtls_matter_pase_parse_verifier(verifier, sizeof(verifier), w0_p, L) == NOXTLS_RETURN_SUCCESS,
        "pase parse verifier");
    CHK(memcmp(w0, w0_p, 32U) == 0, "pase w0 matches parsed verifier");

    CHK(noxtls_matter_pase_compute_context(req, sizeof(req), rsp, sizeof(rsp), context) == NOXTLS_RETURN_SUCCESS,
        "pase compute context");
    CHK(noxtls_matter_pase_initiator_init(&init_ctx, context, w0, w1) == NOXTLS_RETURN_SUCCESS, "pase init");
    CHK(noxtls_matter_pase_responder_init(&resp_ctx, context, w0_p, L) == NOXTLS_RETURN_SUCCESS, "pase resp");

    CHK(noxtls_spake2p_generate_share(&init_ctx, pA, &lA) == NOXTLS_RETURN_SUCCESS, "pase pA");
    CHK(noxtls_spake2p_generate_share(&resp_ctx, pB, &lB) == NOXTLS_RETURN_SUCCESS, "pase pB");
    CHK(noxtls_spake2p_process_peer_share(&init_ctx, pB, lB) == NOXTLS_RETURN_SUCCESS, "pase init peer");
    CHK(noxtls_spake2p_process_peer_share(&resp_ctx, pA, lA) == NOXTLS_RETURN_SUCCESS, "pase resp peer");
    CHK(noxtls_spake2p_get_confirmation(&init_ctx, cA, &lcA) == NOXTLS_RETURN_SUCCESS, "pase cA");
    CHK(noxtls_spake2p_get_confirmation(&resp_ctx, cB, &lcB) == NOXTLS_RETURN_SUCCESS, "pase cB");
    CHK(noxtls_spake2p_verify_peer_confirmation(&init_ctx, cB, lcB) == NOXTLS_RETURN_SUCCESS, "pase verify cB");
    CHK(noxtls_spake2p_verify_peer_confirmation(&resp_ctx, cA, lcA) == NOXTLS_RETURN_SUCCESS, "pase verify cA");

    CHK(noxtls_matter_pase_derive_session_keys(&init_ctx, i2r_a, r2i_a, ac_a) == NOXTLS_RETURN_SUCCESS, "pase keys A");
    CHK(noxtls_matter_pase_derive_session_keys(&resp_ctx, i2r_b, r2i_b, ac_b) == NOXTLS_RETURN_SUCCESS, "pase keys B");
    CHK(memcmp(i2r_a, i2r_b, 16U) == 0 && memcmp(r2i_a, r2i_b, 16U) == 0 && memcmp(ac_a, ac_b, 16U) == 0,
        "pase derived session keys match");

    /* Negative Matter PASE checks. */
    CHK(noxtls_matter_pase_compute_w0_w1(12345678U, salt, sizeof(salt), 1000U, w0, w1) == NOXTLS_RETURN_INVALID_PARAM,
        "pase bad passcode");
    CHK(noxtls_matter_pase_compute_w0_w1(20202021U, salt, 8U, 1000U, w0, w1) == NOXTLS_RETURN_INVALID_PARAM,
        "pase short salt");
    CHK(noxtls_matter_pase_compute_w0_w1(20202021U, salt, sizeof(salt), 500U, w0, w1) == NOXTLS_RETURN_INVALID_PARAM,
        "pase low iter");
    CHK(noxtls_matter_pase_compute_verifier(20202021U, NULL, 16U, 1000U, verifier) == NOXTLS_RETURN_NULL,
        "pase verifier NULL");
    CHK(noxtls_matter_pase_parse_verifier(verifier, 10U, w0_p, L) == NOXTLS_RETURN_INVALID_PARAM,
        "pase parse short");
    CHK(noxtls_matter_pase_compute_context(NULL, 4U, rsp, sizeof(rsp), context) == NOXTLS_RETURN_NULL,
        "pase ctx NULL");
    CHK(noxtls_matter_pase_compute_context(req, 0U, rsp, sizeof(rsp), context) == NOXTLS_RETURN_INVALID_PARAM,
        "pase ctx empty");
    CHK(noxtls_matter_pase_derive_session_keys(NULL, i2r_a, r2i_a, ac_a) == NOXTLS_RETURN_NULL,
        "pase derive NULL");

    (void)noxtls_spake2p_free(&init_ctx);
    (void)noxtls_spake2p_free(&resp_ctx);
}
#endif

#if NOXTLS_FEATURE_ECJPAKE
static void test_ecjpake(void)
{
    static noxtls_ecjpake_ctx_t cli, srv;
    static const uint8_t pw[] = "ThreadMeshCoP-PSKd-12345";
    static const uint8_t bad_pw[] = "WrongPassword-99999";
    uint8_t r1_c[NOXTLS_ECJPAKE_ROUND_ONE_MAX_SIZE], r1_c2[NOXTLS_ECJPAKE_ROUND_ONE_MAX_SIZE];
    uint8_t r1_s[NOXTLS_ECJPAKE_ROUND_ONE_MAX_SIZE];
    uint8_t r2_c[NOXTLS_ECJPAKE_ROUND_TWO_MAX_SIZE], r2_s[NOXTLS_ECJPAKE_ROUND_TWO_MAX_SIZE];
    uint8_t pms_c[NOXTLS_ECJPAKE_PREMASTER_SIZE], pms_s[NOXTLS_ECJPAKE_PREMASTER_SIZE];
    uint32_t l_r1c = 0U, l_r1c2 = 0U, l_r1s = 0U, l_r2c = 0U, l_r2s = 0U, l_pc = 0U, l_ps = 0U;

    CHK(noxtls_ecjpake_get_state(NULL) == NOXTLS_ECJPAKE_STATE_EMPTY, "ecjpake NULL state");
    CHK(noxtls_ecjpake_init(&cli, NOXTLS_ECJPAKE_ROLE_CLIENT, pw, (uint32_t)sizeof(pw) - 1U) == NOXTLS_RETURN_SUCCESS,
        "ecjpake cli init");
    CHK(noxtls_ecjpake_init(&srv, NOXTLS_ECJPAKE_ROLE_SERVER, pw, (uint32_t)sizeof(pw) - 1U) == NOXTLS_RETURN_SUCCESS,
        "ecjpake srv init");
    CHK(noxtls_ecjpake_get_state(&cli) == NOXTLS_ECJPAKE_STATE_ACTIVE, "ecjpake active");

    /* Round 1 + idempotence check (for DTLS HVR retransmit). */
    CHK(noxtls_ecjpake_write_round_one(&cli, r1_c, sizeof(r1_c), &l_r1c) == NOXTLS_RETURN_SUCCESS, "cli w r1");
    CHK(noxtls_ecjpake_write_round_one(&cli, r1_c2, sizeof(r1_c2), &l_r1c2) == NOXTLS_RETURN_SUCCESS, "cli w r1 repeat");
    CHK(l_r1c == l_r1c2 && memcmp(r1_c, r1_c2, l_r1c) == 0, "ecjpake r1 idempotent");
    CHK(noxtls_ecjpake_read_round_one(&srv, r1_c, l_r1c) == NOXTLS_RETURN_SUCCESS, "srv r r1");
    CHK(noxtls_ecjpake_write_round_one(&srv, r1_s, sizeof(r1_s), &l_r1s) == NOXTLS_RETURN_SUCCESS, "srv w r1");
    CHK(noxtls_ecjpake_read_round_one(&cli, r1_s, l_r1s) == NOXTLS_RETURN_SUCCESS, "cli r r1");

    /* Round 2. */
    CHK(noxtls_ecjpake_write_round_two(&srv, r2_s, sizeof(r2_s), &l_r2s) == NOXTLS_RETURN_SUCCESS, "srv w r2");
    CHK(noxtls_ecjpake_read_round_two(&cli, r2_s, l_r2s) == NOXTLS_RETURN_SUCCESS, "cli r r2");
    CHK(noxtls_ecjpake_write_round_two(&cli, r2_c, sizeof(r2_c), &l_r2c) == NOXTLS_RETURN_SUCCESS, "cli w r2");
    CHK(noxtls_ecjpake_read_round_two(&srv, r2_c, l_r2c) == NOXTLS_RETURN_SUCCESS, "srv r r2");

    /* Premaster secret derivation matches. */
    CHK(noxtls_ecjpake_derive_premaster(&cli, pms_c, sizeof(pms_c), &l_pc) == NOXTLS_RETURN_SUCCESS, "cli pms");
    CHK(noxtls_ecjpake_derive_premaster(&srv, pms_s, sizeof(pms_s), &l_ps) == NOXTLS_RETURN_SUCCESS, "srv pms");
    CHK(l_pc == NOXTLS_ECJPAKE_PREMASTER_SIZE && l_ps == l_pc && memcmp(pms_c, pms_s, l_pc) == 0,
        "ecjpake premaster match");
    CHK(noxtls_ecjpake_get_state(&cli) == NOXTLS_ECJPAKE_STATE_DONE, "ecjpake done");
    noxtls_ecjpake_free(&cli);
    noxtls_ecjpake_free(&srv);

    /* Wrong password: both succeed through round 2 but derive different premaster secrets. */
    CHK(noxtls_ecjpake_init(&cli, NOXTLS_ECJPAKE_ROLE_CLIENT, pw, (uint32_t)sizeof(pw) - 1U) == NOXTLS_RETURN_SUCCESS, "wp cli");
    CHK(noxtls_ecjpake_init(&srv, NOXTLS_ECJPAKE_ROLE_SERVER, bad_pw, (uint32_t)sizeof(bad_pw) - 1U) == NOXTLS_RETURN_SUCCESS, "wp srv");
    CHK(noxtls_ecjpake_write_round_one(&cli, r1_c, sizeof(r1_c), &l_r1c) == NOXTLS_RETURN_SUCCESS, "wp r1c");
    CHK(noxtls_ecjpake_read_round_one(&srv, r1_c, l_r1c) == NOXTLS_RETURN_SUCCESS, "wp sr1");
    CHK(noxtls_ecjpake_write_round_one(&srv, r1_s, sizeof(r1_s), &l_r1s) == NOXTLS_RETURN_SUCCESS, "wp r1s");
    CHK(noxtls_ecjpake_read_round_one(&cli, r1_s, l_r1s) == NOXTLS_RETURN_SUCCESS, "wp cr1");
    CHK(noxtls_ecjpake_write_round_two(&srv, r2_s, sizeof(r2_s), &l_r2s) == NOXTLS_RETURN_SUCCESS, "wp r2s");
    CHK(noxtls_ecjpake_read_round_two(&cli, r2_s, l_r2s) == NOXTLS_RETURN_SUCCESS, "wp cr2");
    CHK(noxtls_ecjpake_write_round_two(&cli, r2_c, sizeof(r2_c), &l_r2c) == NOXTLS_RETURN_SUCCESS, "wp r2c");
    CHK(noxtls_ecjpake_read_round_two(&srv, r2_c, l_r2c) == NOXTLS_RETURN_SUCCESS, "wp sr2");
    CHK(noxtls_ecjpake_derive_premaster(&cli, pms_c, sizeof(pms_c), &l_pc) == NOXTLS_RETURN_SUCCESS, "wp pms c");
    CHK(noxtls_ecjpake_derive_premaster(&srv, pms_s, sizeof(pms_s), &l_ps) == NOXTLS_RETURN_SUCCESS, "wp pms s");
    CHK(memcmp(pms_c, pms_s, NOXTLS_ECJPAKE_PREMASTER_SIZE) != 0, "ecjpake wrong pw differs");
    noxtls_ecjpake_free(&cli);
    noxtls_ecjpake_free(&srv);

    /* Reflection attack (client feeds own round-one back to itself -> ZKP fails due to ID mismatch). */
    CHK(noxtls_ecjpake_init(&cli, NOXTLS_ECJPAKE_ROLE_CLIENT, pw, (uint32_t)sizeof(pw) - 1U) == NOXTLS_RETURN_SUCCESS, "refl init");
    CHK(noxtls_ecjpake_write_round_one(&cli, r1_c, sizeof(r1_c), &l_r1c) == NOXTLS_RETURN_SUCCESS, "refl w1");
    CHK(noxtls_ecjpake_read_round_one(&cli, r1_c, l_r1c) == NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER, "refl rejected");
    CHK(noxtls_ecjpake_get_state(&cli) == NOXTLS_ECJPAKE_STATE_FAILED, "refl failed state");
    noxtls_ecjpake_free(&cli);

    /* Truncated / corrupted messages & argument errors. */
    {
        uint8_t zero_pw[1] = { 0U };
        CHK(noxtls_ecjpake_init(NULL, NOXTLS_ECJPAKE_ROLE_CLIENT, pw, 4U) == NOXTLS_RETURN_NULL, "init NULL");
        CHK(noxtls_ecjpake_init(&cli, (noxtls_ecjpake_role_t)9U, pw, 4U) == NOXTLS_RETURN_INVALID_PARAM, "init bad role");
        CHK(noxtls_ecjpake_init(&cli, NOXTLS_ECJPAKE_ROLE_CLIENT, pw, 0U) == NOXTLS_RETURN_INVALID_PARAM, "init len 0");
        CHK(noxtls_ecjpake_init(&cli, NOXTLS_ECJPAKE_ROLE_CLIENT, zero_pw, 1U) == NOXTLS_RETURN_INVALID_PARAM, "init pw=0");

        CHK(noxtls_ecjpake_init(&cli, NOXTLS_ECJPAKE_ROLE_CLIENT, pw, 6U) == NOXTLS_RETURN_SUCCESS, "trunc init");
        CHK(noxtls_ecjpake_write_round_one(&cli, r1_c, 10U, &l_r1c) == NOXTLS_RETURN_INVALID_PARAM, "small r1 buf");
        CHK(noxtls_ecjpake_write_round_two(&cli, r2_c, sizeof(r2_c), &l_r2c) == NOXTLS_RETURN_NOT_INITIALIZED, "r2 before r1");
        CHK(noxtls_ecjpake_read_round_one(&cli, r1_c, 5U) == NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR, "trunc r1");
        noxtls_ecjpake_free(&cli);
        noxtls_ecjpake_free(NULL);
    }
}
#endif

#if NOXTLS_FEATURE_DTLS_ECJPAKE && NOXTLS_FEATURE_TLS12 && NOXTLS_FEATURE_DTLS
typedef struct {
    uint8_t data[16][2048];
    uint32_t len[16];
    uint32_t head;
    uint32_t tail;
} dgram_q_t;

static dgram_q_t g_q[2];
static uint64_t g_ms = 1000U;

static int32_t dgram_send(void *u, const uint8_t *buf, uint32_t len)
{
    uint32_t dir = *(const uint32_t *)u;
    dgram_q_t *q = &g_q[dir];
    if (((q->tail - q->head) >= 16U) || (len > 2048U)) {
        return TLS_IO_WOULD_BLOCK;
    }
    (void)memcpy(q->data[q->tail % 16U], buf, len);
    q->len[q->tail % 16U] = len;
    q->tail += 1U;
    return (int32_t)len;
}

static int32_t dgram_recv(void *u, uint8_t *buf, uint32_t len)
{
    uint32_t dir = 1U - *(const uint32_t *)u;
    dgram_q_t *q = &g_q[dir];
    uint32_t n;
    if (q->head == q->tail) {
        return 0;
    }
    n = q->len[q->head % 16U];
    if (n > len) {
        n = len;
    }
    (void)memcpy(buf, q->data[q->head % 16U], n);
    q->head += 1U;
    return (int32_t)n;
}

static uint64_t dgram_now(void *u)
{
    (void)u;
    return g_ms;
}

static void test_dtls_ecjpake(int wrong_pw)
{
    static tls12_context_t cli, srv;
    static const uint32_t tag_c = 0U, tag_s = 1U;
    static const uint8_t pw_c[] = "MeshCoP-Key-42";
    static const uint8_t pw_s_bad[] = "MeshCoP-Bad-99";
    noxtls_return_t rc_c = NOXTLS_RETURN_WANT_READ, rc_s = NOXTLS_RETURN_WANT_READ;
    int done_c = 0, done_s = 0, iter;

    (void)memset(g_q, 0, sizeof(g_q));
    g_ms = 1000U;

    CHK(noxtls_dtls12_context_init(&cli, TLS_ROLE_CLIENT) == NOXTLS_RETURN_SUCCESS, "dtls ecjpake cli init");
    CHK(noxtls_dtls12_context_init(&srv, TLS_ROLE_SERVER) == NOXTLS_RETURN_SUCCESS, "dtls ecjpake srv init");
    noxtls_tls_set_io_callbacks(&cli.base.base, dgram_send, dgram_recv, (void *)&tag_c);
    noxtls_tls_set_io_callbacks(&srv.base.base, dgram_send, dgram_recv, (void *)&tag_s);
    noxtls_tls_set_time_callback(&cli.base.base, dgram_now);
    noxtls_tls_set_time_callback(&srv.base.base, dgram_now);
    cli.base.base.io_mode = TLS_IO_MODE_NON_BLOCKING;
    srv.base.base.io_mode = TLS_IO_MODE_NON_BLOCKING;

    CHK(noxtls_tls12_set_ecjpake_password(&cli, pw_c, (uint32_t)sizeof(pw_c) - 1U) == NOXTLS_RETURN_SUCCESS,
        "dtls ecjpake set cli pw");
    CHK(noxtls_tls12_set_ecjpake_password(&srv, wrong_pw ? pw_s_bad : pw_c,
                                          (uint32_t)(wrong_pw ? sizeof(pw_s_bad) : sizeof(pw_c)) - 1U) ==
        NOXTLS_RETURN_SUCCESS, "dtls ecjpake set srv pw");

    for (iter = 0; (iter < 120) && (!done_c || !done_s); iter += 1) {
        if (!done_c) {
            rc_c = noxtls_tls12_connect_poll(&cli);
            if ((rc_c != NOXTLS_RETURN_WANT_READ) && (rc_c != NOXTLS_RETURN_WANT_WRITE)) {
                done_c = 1;
            }
        }
        if (!done_s) {
            rc_s = noxtls_tls12_accept_poll(&srv);
            if ((rc_s != NOXTLS_RETURN_WANT_READ) && (rc_s != NOXTLS_RETURN_WANT_WRITE)) {
                done_s = 1;
            }
        }
        g_ms += 50U;
    }

    if (wrong_pw == 0) {
        uint8_t kb_c[NOXTLS_TLS12_ECJPAKE_KEY_BLOCK_SIZE], kb_s[NOXTLS_TLS12_ECJPAKE_KEY_BLOCK_SIZE];
        uint32_t l_c = 0U, l_s = 0U;
        uint8_t rx[64];
        uint32_t rx_len = sizeof(rx);
        static const uint8_t msg[] = "Hello Thread DTLS EC-JPAKE!";

        CHK(done_c && done_s && rc_c == NOXTLS_RETURN_SUCCESS && rc_s == NOXTLS_RETURN_SUCCESS,
            "dtls ecjpake handshake ok");
        CHK(noxtls_tls12_ecjpake_negotiated(&cli) == 1 && noxtls_tls12_ecjpake_negotiated(&srv) == 1,
            "dtls ecjpake negotiated");
        CHK(noxtls_tls12_ecjpake_export_key_block(&cli, kb_c, sizeof(kb_c), &l_c) == NOXTLS_RETURN_SUCCESS,
            "dtls ecjpake export cli");
        CHK(noxtls_tls12_ecjpake_export_key_block(&srv, kb_s, sizeof(kb_s), &l_s) == NOXTLS_RETURN_SUCCESS,
            "dtls ecjpake export srv");
        CHK(l_c == NOXTLS_TLS12_ECJPAKE_KEY_BLOCK_SIZE && memcmp(kb_c, kb_s, l_c) == 0,
            "dtls ecjpake key blocks match");

        /* Exchange encrypted application data. */
        CHK(noxtls_tls12_send(&cli, msg, (uint32_t)sizeof(msg) - 1U) == NOXTLS_RETURN_SUCCESS, "dtls ecjpake send");
        CHK(noxtls_tls12_recv(&srv, rx, &rx_len) == NOXTLS_RETURN_SUCCESS, "dtls ecjpake recv");
        CHK(rx_len == (uint32_t)sizeof(msg) - 1U && memcmp(rx, msg, rx_len) == 0, "dtls ecjpake data match");

        /* Error checks on exported API. */
        CHK(noxtls_tls12_ecjpake_negotiated(NULL) == 0, "ecjpake negotiated NULL");
        CHK(noxtls_tls12_ecjpake_export_key_block(NULL, kb_c, sizeof(kb_c), &l_c) == NOXTLS_RETURN_NULL, "export NULL");
        CHK(noxtls_tls12_ecjpake_export_key_block(&cli, kb_c, 8U, &l_c) == NOXTLS_RETURN_INVALID_PARAM, "export small");
        CHK(noxtls_tls12_set_ecjpake_password(NULL, pw_c, 4U) == NOXTLS_RETURN_NULL, "set pw NULL");
        CHK(noxtls_tls12_set_ecjpake_password(&cli, pw_c, 4U) != NOXTLS_RETURN_SUCCESS, "set pw after handshake");
    } else {
        CHK((rc_c != NOXTLS_RETURN_SUCCESS) || (rc_s != NOXTLS_RETURN_SUCCESS), "dtls ecjpake wrong pw fails");
    }

    (void)noxtls_tls12_context_free(&cli);
    (void)noxtls_tls12_context_free(&srv);
}
#endif

int main(void)
{
#if NOXTLS_FEATURE_SPAKE2P
#if NOXTLS_FEATURE_SPAKE2P_RFC9383
    test_spake2p_profile(NOXTLS_SPAKE2P_PROFILE_RFC9383, "SPAKE2+ RFC9383");
#endif
#if NOXTLS_FEATURE_SPAKE2P_MATTER
    test_spake2p_profile(NOXTLS_SPAKE2P_PROFILE_MATTER, "SPAKE2+ Matter");
#endif
#endif
#if NOXTLS_FEATURE_MATTER_PASE
    test_matter_pase();
#endif
#if NOXTLS_FEATURE_ECJPAKE
    test_ecjpake();
#endif
#if NOXTLS_FEATURE_DTLS_ECJPAKE && NOXTLS_FEATURE_TLS12 && NOXTLS_FEATURE_DTLS
    test_dtls_ecjpake(0);
    test_dtls_ecjpake(1);
#endif
    if (g_fails != 0) {
        (void)printf("pake_standalone_test: %d FAILED\n", g_fails);
        return 1;
    }
    (void)printf("pake_standalone_test: PASS\n");
    return 0;
}

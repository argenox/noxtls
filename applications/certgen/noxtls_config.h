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
* File:    noxtls_config.h
* Summary: NoxTLS Configuration Header
*
* This header file defines configuration options that control which modules
* and features are enabled in the NoxTLS library. These can be overridden
* by defining them before including this header, or via compiler defines.
*
*
*****************************************************************************/

#ifndef NOXTLS_CONFIG_H_
#define NOXTLS_CONFIG_H_

/* ============================================================================
 * Application-local configuration for: certgen
 * Workload: Key and certificate generation (RSA / ECC / EdDSA / PQC)
 * ============================================================================
 *
 * This file is a SELF-CONTAINED copy of the NoxTLS configuration. Per project
 * policy, application code MUST NOT include the top-level noxtls_config.h --
 * each application owns its own configuration so it can be tuned and built
 * independently. The library libraries (.lib / .a) are still produced from
 * the top-level config; this file controls what application translation
 * units see when they include "noxtls_config.h".
 *
 * Everything after this block is generated from the top-level
 * noxtls_config.h by tools/app_config_sync/sync_app_configs.py (ctest
 * app_config_sync_check fails when a copy is stale). The library archives
 * are built from the top-level config, so settings that change structure
 * layouts (features, size limits, table modes) must match it exactly.
 * Put app-only tuning in this block; do NOT edit the generated part and
 * do NOT add a `#include "../../noxtls_config.h"` line.
 */

/* Size of the application-private static workspace (bump arena) declared in
 * the app's main translation unit. Replaces heap allocations for the app's
 * own working buffers. Sized per app for its worst-case workload. */
#ifndef NOXTLS_APP_STATIC_BUFFER_SIZE
#define NOXTLS_APP_STATIC_BUFFER_SIZE (1U * 1024U * 1024U)
#endif

/* NOXTLS_BUILD_CONFIG
 *
 * Defined to 1 by the NoxTLS CMake library targets for every consumer outside the
 * NoxTLS source tree (cmake/noxtls_build_config.cmake). noxtls_build_config.h, generated
 * in the build tree, repeats the NOXTLS_* settings the library is built with and
 * replaces the consumer's own, so the consumer compiles these headers with the
 * library's configuration.
 */
#if defined(NOXTLS_BUILD_CONFIG) && (NOXTLS_BUILD_CONFIG != 0)
#include "noxtls_build_config.h"
#endif

/* NOXTLS_STATIC_MEMORY_PROFILE
 *
 * Optional header (quoted path, for example
 * -DNOXTLS_STATIC_MEMORY_PROFILE="profiles/static_memory/noxtls_static_profile_node.h")
 * included before every other setting. The static-memory profiles under
 * profiles/static_memory/ set feature switches and size limits for one device
 * role; every value they define can still be overridden with -D.
 */
#ifdef NOXTLS_STATIC_MEMORY_PROFILE
#include NOXTLS_STATIC_MEMORY_PROFILE
#endif

/* ============================================================================
 * Profile selection
 * ============================================================================
 *
 * Select one profile by defining one of:
 *   NOXTLS_PROFILE_MINIMAL_TLS_CLIENT
 *   NOXTLS_PROFILE_TLS_SERVER_PKI
 *   NOXTLS_PROFILE_CRYPTO_ONLY
 *   NOXTLS_PROFILE_FIPS_LIKE
 *   NOXTLS_PROFILE_CNSA2_TLS13
 *   NOXTLS_PROFILE_UT_ALL_FEATURES
 *
 * If none is defined, the build uses per-feature defaults below.
 */

#if (defined(NOXTLS_PROFILE_MINIMAL_TLS_CLIENT) + \
     defined(NOXTLS_PROFILE_TLS_SERVER_PKI) + \
     defined(NOXTLS_PROFILE_CRYPTO_ONLY) + \
     defined(NOXTLS_PROFILE_FIPS_LIKE) + \
     defined(NOXTLS_PROFILE_CNSA2_TLS13) + \
     defined(NOXTLS_PROFILE_UT_ALL_FEATURES)) > 1
#error "Only one NOXTLS_PROFILE_* may be defined at a time."
#endif

/* The CNSA TLS profile applies to all TLS 1.3 contexts in this build. */
#if defined(NOXTLS_PROFILE_CNSA2_TLS13)
#if defined(NOXTLS_CNSA2_TLS13) && (NOXTLS_CNSA2_TLS13 != 1)
#error "NOXTLS_PROFILE_CNSA2_TLS13 requires NOXTLS_CNSA2_TLS13=1."
#endif
#ifndef NOXTLS_CNSA2_TLS13
#define NOXTLS_CNSA2_TLS13 1
#endif
#ifndef NOXTLS_FEATURE_TLS10
#define NOXTLS_FEATURE_TLS10 0
#endif
#ifndef NOXTLS_FEATURE_TLS11
#define NOXTLS_FEATURE_TLS11 0
#endif
#ifndef NOXTLS_FEATURE_TLS12
#define NOXTLS_FEATURE_TLS12 0
#endif
#ifndef NOXTLS_FEATURE_DTLS_ECJPAKE
#define NOXTLS_FEATURE_DTLS_ECJPAKE 0
#endif
#ifndef NOXTLS_FEATURE_SLH_DSA
#define NOXTLS_FEATURE_SLH_DSA 0
#endif
#ifndef NOXTLS_FEATURE_FALCON
#define NOXTLS_FEATURE_FALCON 0
#endif
#ifndef NOXTLS_FEATURE_SHA1
#define NOXTLS_FEATURE_SHA1 0
#endif
#ifndef NOXTLS_FEATURE_MD4
#define NOXTLS_FEATURE_MD4 0
#endif
#ifndef NOXTLS_FEATURE_MD5
#define NOXTLS_FEATURE_MD5 0
#endif
#ifndef NOXTLS_FEATURE_ML_KEM
#define NOXTLS_FEATURE_ML_KEM 1
#endif
#ifndef NOXTLS_FEATURE_ML_DSA
#define NOXTLS_FEATURE_ML_DSA 1
#endif
#endif

/* Require the CNSA 2.0 TLS profile for each TLS 1.3 context. */
#ifndef NOXTLS_CNSA2_TLS13
#define NOXTLS_CNSA2_TLS13 0
#endif

/* Side-channel profile selection
 *
 * Select one side-channel profile by defining one of:
 *   NOXTLS_SIDECHANNEL_PROFILE_PERFORMANCE
 *   NOXTLS_SIDECHANNEL_PROFILE_BALANCED
 *   NOXTLS_SIDECHANNEL_PROFILE_CONSTANT_TIME_STRICT
 *
 * If none is defined, BALANCED is selected by default.
 */
#if (defined(NOXTLS_SIDECHANNEL_PROFILE_PERFORMANCE) + \
     defined(NOXTLS_SIDECHANNEL_PROFILE_BALANCED) + \
     defined(NOXTLS_SIDECHANNEL_PROFILE_CONSTANT_TIME_STRICT)) > 1
#error "Only one NOXTLS_SIDECHANNEL_PROFILE_* may be defined at a time."
#endif

#if !defined(NOXTLS_SIDECHANNEL_PROFILE_PERFORMANCE) && \
    !defined(NOXTLS_SIDECHANNEL_PROFILE_BALANCED) && \
    !defined(NOXTLS_SIDECHANNEL_PROFILE_CONSTANT_TIME_STRICT)
#define NOXTLS_SIDECHANNEL_PROFILE_BALANCED 1
#endif

/* Enable constant-time secret compare in balanced/strict profiles. */
#ifndef NOXTLS_CT_COMPARE
#if defined(NOXTLS_SIDECHANNEL_PROFILE_PERFORMANCE)
#define NOXTLS_CT_COMPARE 0
#else
#define NOXTLS_CT_COMPARE 1
#endif
#endif

/* ============================================================================
 * Profile presets (applied before the per-feature defaults below)
 * ============================================================================
 * Notes:
 * - A profile only supplies values for settings that are not already defined.
 *   A -D compiler option or a #define placed before this header always wins,
 *   so a profile can be used as a base and adjusted per setting (for example
 *   -DNOXTLS_PROFILE_MINIMAL_TLS_CLIENT -DNOXTLS_FEATURE_RSA=1).
 * - CMake builds pass every NOXTLS_FEATURE_* explicitly (from the NOXTLS_CFG_*
 *   options and the NOXTLS_PROFILE tables in CMakeLists.txt), so for those
 *   settings the CMake values are the effective ones.
 * - For behavior, prerequisites, and security notes, refer to the feature
 *   documentation above at the primary NOXTLS_FEATURE_* definitions.
 */

#if defined(NOXTLS_PROFILE_MINIMAL_TLS_CLIENT)
#ifndef NOXTLS_FEATURE_HASH
#define NOXTLS_FEATURE_HASH 1
#endif
#ifndef NOXTLS_FEATURE_HMAC
#define NOXTLS_FEATURE_HMAC 1
#endif
#ifndef NOXTLS_FEATURE_HKDF
#define NOXTLS_FEATURE_HKDF 1
#endif
#ifndef NOXTLS_FEATURE_ENCRYPTION
#define NOXTLS_FEATURE_ENCRYPTION 1
#endif
#ifndef NOXTLS_FEATURE_DRBG
#define NOXTLS_FEATURE_DRBG 1
#endif
#ifndef NOXTLS_FEATURE_PKC
#define NOXTLS_FEATURE_PKC 1
#endif
#ifndef NOXTLS_FEATURE_CERT
#define NOXTLS_FEATURE_CERT 1
#endif
#ifndef NOXTLS_FEATURE_TLS
#define NOXTLS_FEATURE_TLS 1
#endif

#ifndef NOXTLS_FEATURE_TLS10
#define NOXTLS_FEATURE_TLS10 0
#endif
#ifndef NOXTLS_FEATURE_TLS11
#define NOXTLS_FEATURE_TLS11 0
#endif
#ifndef NOXTLS_FEATURE_MD4
#define NOXTLS_FEATURE_MD4 0
#endif
#ifndef NOXTLS_FEATURE_MD5
#define NOXTLS_FEATURE_MD5 0
#endif
#ifndef NOXTLS_FEATURE_SHA1
#define NOXTLS_FEATURE_SHA1 0
#endif
#ifndef NOXTLS_FEATURE_SHA224
#define NOXTLS_FEATURE_SHA224 1
#endif
#ifndef NOXTLS_FEATURE_SHA256
#define NOXTLS_FEATURE_SHA256 1
#endif
#ifndef NOXTLS_FEATURE_SHA384
#define NOXTLS_FEATURE_SHA384 0
#endif
#ifndef NOXTLS_FEATURE_SHA512
#define NOXTLS_FEATURE_SHA512 0
#endif
#ifndef NOXTLS_FEATURE_SHA3
#define NOXTLS_FEATURE_SHA3 0
#endif
#ifndef NOXTLS_FEATURE_RIPEMD160
#define NOXTLS_FEATURE_RIPEMD160 0
#endif
#ifndef NOXTLS_FEATURE_BLAKE2
#define NOXTLS_FEATURE_BLAKE2 0
#endif

#ifndef NOXTLS_FEATURE_AES
#define NOXTLS_FEATURE_AES 1
#endif
#ifndef NOXTLS_FEATURE_AES_128
#define NOXTLS_FEATURE_AES_128 1
#endif
#ifndef NOXTLS_FEATURE_AES_192
#define NOXTLS_FEATURE_AES_192 1
#endif
#ifndef NOXTLS_FEATURE_AES_256
#define NOXTLS_FEATURE_AES_256 1
#endif
#ifndef NOXTLS_FEATURE_AES_ECB
#define NOXTLS_FEATURE_AES_ECB 1
#endif
#ifndef NOXTLS_FEATURE_AES_CBC
#define NOXTLS_FEATURE_AES_CBC 1
#endif
#ifndef NOXTLS_FEATURE_AES_CTR
#define NOXTLS_FEATURE_AES_CTR 1
#endif
#ifndef NOXTLS_FEATURE_AES_CFB
#define NOXTLS_FEATURE_AES_CFB 1
#endif
#ifndef NOXTLS_FEATURE_AES_OFB
#define NOXTLS_FEATURE_AES_OFB 1
#endif
#ifndef NOXTLS_FEATURE_AES_XTS
#define NOXTLS_FEATURE_AES_XTS 0
#endif
#ifndef NOXTLS_FEATURE_AES_GCM
#define NOXTLS_FEATURE_AES_GCM 1
#endif
#ifndef NOXTLS_FEATURE_AES_CCM
#define NOXTLS_FEATURE_AES_CCM 0
#endif
#ifndef NOXTLS_FEATURE_AES_CMAC
#define NOXTLS_FEATURE_AES_CMAC 0
#endif
#ifndef NOXTLS_FEATURE_ARIA
#define NOXTLS_FEATURE_ARIA 0
#endif
#ifndef NOXTLS_FEATURE_CAMELLIA
#define NOXTLS_FEATURE_CAMELLIA 0
#endif
#ifndef NOXTLS_FEATURE_CHACHA20_POLY1305
#define NOXTLS_FEATURE_CHACHA20_POLY1305 0
#endif
#ifndef NOXTLS_FEATURE_DES
#define NOXTLS_FEATURE_DES 0
#endif
#ifndef NOXTLS_FEATURE_RC4
#define NOXTLS_FEATURE_RC4 0
#endif

#ifndef NOXTLS_FEATURE_RSA
#define NOXTLS_FEATURE_RSA 0
#endif
#ifndef NOXTLS_FEATURE_ECC
#define NOXTLS_FEATURE_ECC 1
#endif
#ifndef NOXTLS_FEATURE_ECDSA
#define NOXTLS_FEATURE_ECDSA 1
#endif
#ifndef NOXTLS_FEATURE_ECDH
#define NOXTLS_FEATURE_ECDH 1
#endif
#ifndef NOXTLS_FEATURE_DH
#define NOXTLS_FEATURE_DH 0
#endif
#ifndef NOXTLS_FEATURE_X25519
#define NOXTLS_FEATURE_X25519 1
#endif
#ifndef NOXTLS_FEATURE_X448
#define NOXTLS_FEATURE_X448 0
#endif
#ifndef NOXTLS_FEATURE_ED25519
#define NOXTLS_FEATURE_ED25519 0
#endif
#ifndef NOXTLS_FEATURE_ED448
#define NOXTLS_FEATURE_ED448 0
#endif
#ifndef NOXTLS_FEATURE_DSA
#define NOXTLS_FEATURE_DSA 0
#endif
#ifndef NOXTLS_FEATURE_ML_KEM
#define NOXTLS_FEATURE_ML_KEM 0
#endif
#ifndef NOXTLS_FEATURE_ML_DSA
#define NOXTLS_FEATURE_ML_DSA 0
#endif
#ifndef NOXTLS_FEATURE_SLH_DSA
#define NOXTLS_FEATURE_SLH_DSA 0
#endif
#ifndef NOXTLS_FEATURE_FALCON
#define NOXTLS_FEATURE_FALCON 0
#endif
#ifndef NOXTLS_FEATURE_LMS_HSS
#define NOXTLS_FEATURE_LMS_HSS 0
#endif
#ifndef NOXTLS_FEATURE_XMSS
#define NOXTLS_FEATURE_XMSS 0
#endif

#ifndef NOXTLS_FEATURE_TLS12
#define NOXTLS_FEATURE_TLS12 1
#endif
#ifndef NOXTLS_FEATURE_TLS13
#define NOXTLS_FEATURE_TLS13 1
#endif
#ifndef NOXTLS_FEATURE_DTLS
#define NOXTLS_FEATURE_DTLS 0
#endif
#ifndef NOXTLS_HAVE_CERT_WRITE
#define NOXTLS_HAVE_CERT_WRITE 0
#endif

/* Minimal client: ECDSA P-256 server authentication only (enable more curves,
 * RSA or SHA-384 with -D for chains that need them), client role only, no
 * stdio and no detailed certificate failure strings. */
#ifndef NOXTLS_FEATURE_TLS_SERVER
#define NOXTLS_FEATURE_TLS_SERVER 0
#endif
#ifndef NOXTLS_HAVE_FILE_IO
#define NOXTLS_HAVE_FILE_IO 0
#endif
#ifndef NOXTLS_X509_FAIL_INFO
#define NOXTLS_X509_FAIL_INFO 0
#endif
#ifndef NOXTLS_ECC_ENABLE_SECP192R1
#define NOXTLS_ECC_ENABLE_SECP192R1 0
#endif
#ifndef NOXTLS_ECC_ENABLE_SECP224R1
#define NOXTLS_ECC_ENABLE_SECP224R1 0
#endif
#ifndef NOXTLS_ECC_ENABLE_SECP384R1
#define NOXTLS_ECC_ENABLE_SECP384R1 0
#endif
#ifndef NOXTLS_ECC_ENABLE_SECP521R1
#define NOXTLS_ECC_ENABLE_SECP521R1 0
#endif
#ifndef NOXTLS_ECC_ENABLE_SECP192K1
#define NOXTLS_ECC_ENABLE_SECP192K1 0
#endif
#ifndef NOXTLS_ECC_ENABLE_SECP224K1
#define NOXTLS_ECC_ENABLE_SECP224K1 0
#endif
#ifndef NOXTLS_ECC_ENABLE_SECP256K1
#define NOXTLS_ECC_ENABLE_SECP256K1 0
#endif
#ifndef NOXTLS_ECC_ENABLE_BP256R1
#define NOXTLS_ECC_ENABLE_BP256R1 0
#endif
#ifndef NOXTLS_ECC_ENABLE_BP384R1
#define NOXTLS_ECC_ENABLE_BP384R1 0
#endif
#ifndef NOXTLS_ECC_ENABLE_BP512R1
#define NOXTLS_ECC_ENABLE_BP512R1 0
#endif
#endif

#if defined(NOXTLS_PROFILE_TLS_SERVER_PKI)
#ifndef NOXTLS_FEATURE_HASH
#define NOXTLS_FEATURE_HASH 1
#endif
#ifndef NOXTLS_FEATURE_HMAC
#define NOXTLS_FEATURE_HMAC 1
#endif
#ifndef NOXTLS_FEATURE_HKDF
#define NOXTLS_FEATURE_HKDF 1
#endif
#ifndef NOXTLS_FEATURE_ENCRYPTION
#define NOXTLS_FEATURE_ENCRYPTION 1
#endif
#ifndef NOXTLS_FEATURE_DRBG
#define NOXTLS_FEATURE_DRBG 1
#endif
#ifndef NOXTLS_FEATURE_PKC
#define NOXTLS_FEATURE_PKC 1
#endif
#ifndef NOXTLS_FEATURE_CERT
#define NOXTLS_FEATURE_CERT 1
#endif
#ifndef NOXTLS_FEATURE_TLS
#define NOXTLS_FEATURE_TLS 1
#endif

#ifndef NOXTLS_FEATURE_TLS10
#define NOXTLS_FEATURE_TLS10 0
#endif
#ifndef NOXTLS_FEATURE_TLS11
#define NOXTLS_FEATURE_TLS11 0
#endif
#ifndef NOXTLS_FEATURE_MD4
#define NOXTLS_FEATURE_MD4 0
#endif
#ifndef NOXTLS_FEATURE_MD5
#define NOXTLS_FEATURE_MD5 0
#endif
#ifndef NOXTLS_FEATURE_SHA1
#define NOXTLS_FEATURE_SHA1 0
#endif
#ifndef NOXTLS_FEATURE_SHA224
#define NOXTLS_FEATURE_SHA224 1
#endif
#ifndef NOXTLS_FEATURE_SHA256
#define NOXTLS_FEATURE_SHA256 1
#endif
#ifndef NOXTLS_FEATURE_SHA384
#define NOXTLS_FEATURE_SHA384 1
#endif
#ifndef NOXTLS_FEATURE_SHA512
#define NOXTLS_FEATURE_SHA512 1
#endif
#ifndef NOXTLS_FEATURE_SHA3
#define NOXTLS_FEATURE_SHA3 0
#endif
#ifndef NOXTLS_FEATURE_RIPEMD160
#define NOXTLS_FEATURE_RIPEMD160 0
#endif
#ifndef NOXTLS_FEATURE_BLAKE2
#define NOXTLS_FEATURE_BLAKE2 0
#endif

#ifndef NOXTLS_FEATURE_AES
#define NOXTLS_FEATURE_AES 1
#endif
#ifndef NOXTLS_FEATURE_AES_128
#define NOXTLS_FEATURE_AES_128 1
#endif
#ifndef NOXTLS_FEATURE_AES_192
#define NOXTLS_FEATURE_AES_192 1
#endif
#ifndef NOXTLS_FEATURE_AES_256
#define NOXTLS_FEATURE_AES_256 1
#endif
#ifndef NOXTLS_FEATURE_AES_ECB
#define NOXTLS_FEATURE_AES_ECB 1
#endif
#ifndef NOXTLS_FEATURE_AES_CBC
#define NOXTLS_FEATURE_AES_CBC 1
#endif
#ifndef NOXTLS_FEATURE_AES_CTR
#define NOXTLS_FEATURE_AES_CTR 1
#endif
#ifndef NOXTLS_FEATURE_AES_CFB
#define NOXTLS_FEATURE_AES_CFB 1
#endif
#ifndef NOXTLS_FEATURE_AES_OFB
#define NOXTLS_FEATURE_AES_OFB 1
#endif
#ifndef NOXTLS_FEATURE_AES_XTS
#define NOXTLS_FEATURE_AES_XTS 0
#endif
#ifndef NOXTLS_FEATURE_AES_GCM
#define NOXTLS_FEATURE_AES_GCM 1
#endif
#ifndef NOXTLS_FEATURE_AES_CCM
#define NOXTLS_FEATURE_AES_CCM 0
#endif
#ifndef NOXTLS_FEATURE_ARIA
#define NOXTLS_FEATURE_ARIA 0
#endif
#ifndef NOXTLS_FEATURE_CAMELLIA
#define NOXTLS_FEATURE_CAMELLIA 0
#endif
#ifndef NOXTLS_FEATURE_CHACHA20_POLY1305
#define NOXTLS_FEATURE_CHACHA20_POLY1305 1
#endif
#ifndef NOXTLS_FEATURE_DES
#define NOXTLS_FEATURE_DES 0
#endif
#ifndef NOXTLS_FEATURE_RC4
#define NOXTLS_FEATURE_RC4 0
#endif

#ifndef NOXTLS_FEATURE_RSA
#define NOXTLS_FEATURE_RSA 1
#endif
#ifndef NOXTLS_FEATURE_ECC
#define NOXTLS_FEATURE_ECC 1
#endif
#ifndef NOXTLS_FEATURE_ECDSA
#define NOXTLS_FEATURE_ECDSA 1
#endif
#ifndef NOXTLS_FEATURE_ECDH
#define NOXTLS_FEATURE_ECDH 1
#endif
#ifndef NOXTLS_FEATURE_DH
#define NOXTLS_FEATURE_DH 0
#endif
#ifndef NOXTLS_FEATURE_X25519
#define NOXTLS_FEATURE_X25519 1
#endif
#ifndef NOXTLS_FEATURE_X448
#define NOXTLS_FEATURE_X448 1
#endif
#ifndef NOXTLS_FEATURE_ED25519
#define NOXTLS_FEATURE_ED25519 1
#endif
#ifndef NOXTLS_FEATURE_ED448
#define NOXTLS_FEATURE_ED448 0
#endif
#ifndef NOXTLS_FEATURE_DSA
#define NOXTLS_FEATURE_DSA 1
#endif
#ifndef NOXTLS_FEATURE_ML_KEM
#define NOXTLS_FEATURE_ML_KEM 0
#endif
#ifndef NOXTLS_FEATURE_ML_DSA
#define NOXTLS_FEATURE_ML_DSA 0
#endif
#ifndef NOXTLS_FEATURE_SLH_DSA
#define NOXTLS_FEATURE_SLH_DSA 0
#endif
#ifndef NOXTLS_FEATURE_FALCON
#define NOXTLS_FEATURE_FALCON 0
#endif
#ifndef NOXTLS_FEATURE_LMS_HSS
#define NOXTLS_FEATURE_LMS_HSS 0
#endif
#ifndef NOXTLS_FEATURE_XMSS
#define NOXTLS_FEATURE_XMSS 0
#endif

#ifndef NOXTLS_FEATURE_TLS12
#define NOXTLS_FEATURE_TLS12 1
#endif
#ifndef NOXTLS_FEATURE_TLS13
#define NOXTLS_FEATURE_TLS13 1
#endif
#ifndef NOXTLS_FEATURE_DTLS
#define NOXTLS_FEATURE_DTLS 1
#endif
#ifndef NOXTLS_HAVE_CERT_WRITE
#define NOXTLS_HAVE_CERT_WRITE 1
#endif
#endif

#if defined(NOXTLS_PROFILE_CRYPTO_ONLY)
#ifndef NOXTLS_FEATURE_HASH
#define NOXTLS_FEATURE_HASH 1
#endif
#ifndef NOXTLS_FEATURE_HMAC
#define NOXTLS_FEATURE_HMAC 1
#endif
#ifndef NOXTLS_FEATURE_HKDF
#define NOXTLS_FEATURE_HKDF 1
#endif
#ifndef NOXTLS_FEATURE_ENCRYPTION
#define NOXTLS_FEATURE_ENCRYPTION 1
#endif
#ifndef NOXTLS_FEATURE_DRBG
#define NOXTLS_FEATURE_DRBG 1
#endif
#ifndef NOXTLS_FEATURE_PKC
#define NOXTLS_FEATURE_PKC 1
#endif
#ifndef NOXTLS_FEATURE_CERT
#define NOXTLS_FEATURE_CERT 0
#endif
#ifndef NOXTLS_FEATURE_TLS
#define NOXTLS_FEATURE_TLS 0
#endif

#ifndef NOXTLS_FEATURE_FALCON
#define NOXTLS_FEATURE_FALCON 0
#endif
#ifndef NOXTLS_FEATURE_LMS_HSS
#define NOXTLS_FEATURE_LMS_HSS 0
#endif
#ifndef NOXTLS_FEATURE_XMSS
#define NOXTLS_FEATURE_XMSS 0
#endif

#ifndef NOXTLS_FEATURE_TLS10
#define NOXTLS_FEATURE_TLS10 0
#endif
#ifndef NOXTLS_FEATURE_TLS11
#define NOXTLS_FEATURE_TLS11 0
#endif
#ifndef NOXTLS_FEATURE_MD4
#define NOXTLS_FEATURE_MD4 0
#endif
#ifndef NOXTLS_FEATURE_TLS12
#define NOXTLS_FEATURE_TLS12 0
#endif
#ifndef NOXTLS_FEATURE_TLS13
#define NOXTLS_FEATURE_TLS13 0
#endif
#ifndef NOXTLS_FEATURE_DTLS
#define NOXTLS_FEATURE_DTLS 0
#endif
#ifndef NOXTLS_HAVE_CERT_WRITE
#define NOXTLS_HAVE_CERT_WRITE 0
#endif
#ifndef NOXTLS_FEATURE_AES_XTS
#define NOXTLS_FEATURE_AES_XTS 0
#endif
#ifndef NOXTLS_FEATURE_ML_KEM
#define NOXTLS_FEATURE_ML_KEM 0
#endif
#ifndef NOXTLS_FEATURE_ML_DSA
#define NOXTLS_FEATURE_ML_DSA 0
#endif
#ifndef NOXTLS_FEATURE_SLH_DSA
#define NOXTLS_FEATURE_SLH_DSA 0
#endif
#endif

#if defined(NOXTLS_PROFILE_FIPS_LIKE)
#ifndef NOXTLS_FEATURE_HASH
#define NOXTLS_FEATURE_HASH 1
#endif
#ifndef NOXTLS_FEATURE_HMAC
#define NOXTLS_FEATURE_HMAC 1
#endif
#ifndef NOXTLS_FEATURE_HKDF
#define NOXTLS_FEATURE_HKDF 1
#endif
#ifndef NOXTLS_FEATURE_ENCRYPTION
#define NOXTLS_FEATURE_ENCRYPTION 1
#endif
#ifndef NOXTLS_FEATURE_DRBG
#define NOXTLS_FEATURE_DRBG 1
#endif
#ifndef NOXTLS_FEATURE_PKC
#define NOXTLS_FEATURE_PKC 1
#endif
#ifndef NOXTLS_FEATURE_CERT
#define NOXTLS_FEATURE_CERT 1
#endif
#ifndef NOXTLS_FEATURE_TLS
#define NOXTLS_FEATURE_TLS 1
#endif

#ifndef NOXTLS_FEATURE_TLS10
#define NOXTLS_FEATURE_TLS10 0
#endif
#ifndef NOXTLS_FEATURE_TLS11
#define NOXTLS_FEATURE_TLS11 0
#endif
#ifndef NOXTLS_FEATURE_MD4
#define NOXTLS_FEATURE_MD4 0
#endif
#ifndef NOXTLS_FEATURE_MD5
#define NOXTLS_FEATURE_MD5 0
#endif
#ifndef NOXTLS_FEATURE_SHA1
#define NOXTLS_FEATURE_SHA1 0
#endif
#ifndef NOXTLS_FEATURE_SHA224
#define NOXTLS_FEATURE_SHA224 1
#endif
#ifndef NOXTLS_FEATURE_SHA256
#define NOXTLS_FEATURE_SHA256 1
#endif
#ifndef NOXTLS_FEATURE_SHA384
#define NOXTLS_FEATURE_SHA384 1
#endif
#ifndef NOXTLS_FEATURE_SHA512
#define NOXTLS_FEATURE_SHA512 1
#endif
#ifndef NOXTLS_FEATURE_SHA3
#define NOXTLS_FEATURE_SHA3 0
#endif
#ifndef NOXTLS_FEATURE_RIPEMD160
#define NOXTLS_FEATURE_RIPEMD160 0
#endif
#ifndef NOXTLS_FEATURE_BLAKE2
#define NOXTLS_FEATURE_BLAKE2 0
#endif

#ifndef NOXTLS_FEATURE_AES
#define NOXTLS_FEATURE_AES 1
#endif
#ifndef NOXTLS_FEATURE_AES_128
#define NOXTLS_FEATURE_AES_128 1
#endif
#ifndef NOXTLS_FEATURE_AES_192
#define NOXTLS_FEATURE_AES_192 1
#endif
#ifndef NOXTLS_FEATURE_AES_256
#define NOXTLS_FEATURE_AES_256 1
#endif
#ifndef NOXTLS_FEATURE_AES_ECB
#define NOXTLS_FEATURE_AES_ECB 1
#endif
#ifndef NOXTLS_FEATURE_AES_CBC
#define NOXTLS_FEATURE_AES_CBC 1
#endif
#ifndef NOXTLS_FEATURE_AES_CTR
#define NOXTLS_FEATURE_AES_CTR 1
#endif
#ifndef NOXTLS_FEATURE_AES_CFB
#define NOXTLS_FEATURE_AES_CFB 1
#endif
#ifndef NOXTLS_FEATURE_AES_OFB
#define NOXTLS_FEATURE_AES_OFB 1
#endif
#ifndef NOXTLS_FEATURE_AES_XTS
#define NOXTLS_FEATURE_AES_XTS 0
#endif
#ifndef NOXTLS_FEATURE_AES_GCM
#define NOXTLS_FEATURE_AES_GCM 1
#endif
#ifndef NOXTLS_FEATURE_AES_CCM
#define NOXTLS_FEATURE_AES_CCM 0
#endif
#ifndef NOXTLS_FEATURE_AES_CMAC
#define NOXTLS_FEATURE_AES_CMAC 0
#endif
#ifndef NOXTLS_FEATURE_ARIA
#define NOXTLS_FEATURE_ARIA 0
#endif
#ifndef NOXTLS_FEATURE_CAMELLIA
#define NOXTLS_FEATURE_CAMELLIA 0
#endif
#ifndef NOXTLS_FEATURE_CHACHA20_POLY1305
#define NOXTLS_FEATURE_CHACHA20_POLY1305 0
#endif
#ifndef NOXTLS_FEATURE_DES
#define NOXTLS_FEATURE_DES 0
#endif
#ifndef NOXTLS_FEATURE_RC4
#define NOXTLS_FEATURE_RC4 0
#endif

#ifndef NOXTLS_FEATURE_RSA
#define NOXTLS_FEATURE_RSA 1
#endif
#ifndef NOXTLS_FEATURE_ECC
#define NOXTLS_FEATURE_ECC 1
#endif
#ifndef NOXTLS_FEATURE_ECDSA
#define NOXTLS_FEATURE_ECDSA 1
#endif
#ifndef NOXTLS_FEATURE_ECDH
#define NOXTLS_FEATURE_ECDH 1
#endif
#ifndef NOXTLS_FEATURE_DH
#define NOXTLS_FEATURE_DH 0
#endif
#ifndef NOXTLS_FEATURE_X25519
#define NOXTLS_FEATURE_X25519 0
#endif
#ifndef NOXTLS_FEATURE_X448
#define NOXTLS_FEATURE_X448 0
#endif
#ifndef NOXTLS_FEATURE_ED25519
#define NOXTLS_FEATURE_ED25519 0
#endif
#ifndef NOXTLS_FEATURE_ED448
#define NOXTLS_FEATURE_ED448 0
#endif
#ifndef NOXTLS_FEATURE_DSA
#define NOXTLS_FEATURE_DSA 1
#endif
#ifndef NOXTLS_FEATURE_ML_KEM
#define NOXTLS_FEATURE_ML_KEM 0
#endif
#ifndef NOXTLS_FEATURE_ML_DSA
#define NOXTLS_FEATURE_ML_DSA 0
#endif
#ifndef NOXTLS_FEATURE_SLH_DSA
#define NOXTLS_FEATURE_SLH_DSA 0
#endif
#ifndef NOXTLS_FEATURE_FALCON
#define NOXTLS_FEATURE_FALCON 0
#endif
#ifndef NOXTLS_FEATURE_LMS_HSS
#define NOXTLS_FEATURE_LMS_HSS 0
#endif
#ifndef NOXTLS_FEATURE_XMSS
#define NOXTLS_FEATURE_XMSS 0
#endif

#ifndef NOXTLS_FEATURE_TLS12
#define NOXTLS_FEATURE_TLS12 1
#endif
#ifndef NOXTLS_FEATURE_TLS13
#define NOXTLS_FEATURE_TLS13 1
#endif
#ifndef NOXTLS_FEATURE_DTLS
#define NOXTLS_FEATURE_DTLS 0
#endif
#ifndef NOXTLS_HAVE_CERT_WRITE
#define NOXTLS_HAVE_CERT_WRITE 0
#endif
#endif

#if defined(NOXTLS_PROFILE_UT_ALL_FEATURES)
#ifndef NOXTLS_FEATURE_HASH
#define NOXTLS_FEATURE_HASH 1
#endif
#ifndef NOXTLS_FEATURE_HMAC
#define NOXTLS_FEATURE_HMAC 1
#endif
#ifndef NOXTLS_FEATURE_HKDF
#define NOXTLS_FEATURE_HKDF 1
#endif
#ifndef NOXTLS_FEATURE_ENCRYPTION
#define NOXTLS_FEATURE_ENCRYPTION 1
#endif
#ifndef NOXTLS_FEATURE_DRBG
#define NOXTLS_FEATURE_DRBG 1
#endif
#ifndef NOXTLS_FEATURE_PKC
#define NOXTLS_FEATURE_PKC 1
#endif
#ifndef NOXTLS_FEATURE_CERT
#define NOXTLS_FEATURE_CERT 1
#endif
#ifndef NOXTLS_FEATURE_TLS
#define NOXTLS_FEATURE_TLS 1
#endif

#ifndef NOXTLS_FEATURE_MD4
#define NOXTLS_FEATURE_MD4 1
#endif
#ifndef NOXTLS_FEATURE_MD5
#define NOXTLS_FEATURE_MD5 1
#endif
#ifndef NOXTLS_FEATURE_SHA1
#define NOXTLS_FEATURE_SHA1 1
#endif
#ifndef NOXTLS_FEATURE_SHA224
#define NOXTLS_FEATURE_SHA224 1
#endif
#ifndef NOXTLS_FEATURE_SHA256
#define NOXTLS_FEATURE_SHA256 1
#endif
#ifndef NOXTLS_FEATURE_SHA384
#define NOXTLS_FEATURE_SHA384 1
#endif
#ifndef NOXTLS_FEATURE_SHA512
#define NOXTLS_FEATURE_SHA512 1
#endif
#ifndef NOXTLS_FEATURE_SHA3
#define NOXTLS_FEATURE_SHA3 1
#endif
#ifndef NOXTLS_FEATURE_RIPEMD160
#define NOXTLS_FEATURE_RIPEMD160 1
#endif
#ifndef NOXTLS_FEATURE_BLAKE2
#define NOXTLS_FEATURE_BLAKE2 1
#endif

#ifndef NOXTLS_FEATURE_AES
#define NOXTLS_FEATURE_AES 1
#endif
#ifndef NOXTLS_FEATURE_AES_128
#define NOXTLS_FEATURE_AES_128 1
#endif
#ifndef NOXTLS_FEATURE_AES_192
#define NOXTLS_FEATURE_AES_192 1
#endif
#ifndef NOXTLS_FEATURE_AES_256
#define NOXTLS_FEATURE_AES_256 1
#endif
#ifndef NOXTLS_FEATURE_AES_ECB
#define NOXTLS_FEATURE_AES_ECB 1
#endif
#ifndef NOXTLS_FEATURE_AES_CBC
#define NOXTLS_FEATURE_AES_CBC 1
#endif
#ifndef NOXTLS_FEATURE_AES_CTR
#define NOXTLS_FEATURE_AES_CTR 1
#endif
#ifndef NOXTLS_FEATURE_AES_CFB
#define NOXTLS_FEATURE_AES_CFB 1
#endif
#ifndef NOXTLS_FEATURE_AES_OFB
#define NOXTLS_FEATURE_AES_OFB 1
#endif
#ifndef NOXTLS_FEATURE_AES_XTS
#define NOXTLS_FEATURE_AES_XTS 1
#endif
#ifndef NOXTLS_FEATURE_AES_GCM
#define NOXTLS_FEATURE_AES_GCM 1
#endif
#ifndef NOXTLS_FEATURE_AES_CCM
#define NOXTLS_FEATURE_AES_CCM 1
#endif
#ifndef NOXTLS_FEATURE_AES_CMAC
#define NOXTLS_FEATURE_AES_CMAC 1
#endif
#ifndef NOXTLS_FEATURE_ARIA
#define NOXTLS_FEATURE_ARIA 1
#endif
#ifndef NOXTLS_FEATURE_CAMELLIA
#define NOXTLS_FEATURE_CAMELLIA 1
#endif
#ifndef NOXTLS_FEATURE_CHACHA20_POLY1305
#define NOXTLS_FEATURE_CHACHA20_POLY1305 1
#endif
#ifndef NOXTLS_FEATURE_DES
#define NOXTLS_FEATURE_DES 1
#endif
#ifndef NOXTLS_FEATURE_RC4
#define NOXTLS_FEATURE_RC4 1
#endif

#ifndef NOXTLS_FEATURE_RSA
#define NOXTLS_FEATURE_RSA 1
#endif
#ifndef NOXTLS_FEATURE_ECC
#define NOXTLS_FEATURE_ECC 1
#endif
#ifndef NOXTLS_FEATURE_ECDSA
#define NOXTLS_FEATURE_ECDSA 1
#endif
#ifndef NOXTLS_FEATURE_ECDH
#define NOXTLS_FEATURE_ECDH 1
#endif
#ifndef NOXTLS_FEATURE_DH
#define NOXTLS_FEATURE_DH 1
#endif
#ifndef NOXTLS_FEATURE_X25519
#define NOXTLS_FEATURE_X25519 1
#endif
#ifndef NOXTLS_FEATURE_X448
#define NOXTLS_FEATURE_X448 1
#endif
#ifndef NOXTLS_FEATURE_ED25519
#define NOXTLS_FEATURE_ED25519 1
#endif
#ifndef NOXTLS_FEATURE_ED448
#define NOXTLS_FEATURE_ED448 1
#endif
#ifndef NOXTLS_FEATURE_DSA
#define NOXTLS_FEATURE_DSA 1
#endif
#ifndef NOXTLS_FEATURE_ML_KEM
#define NOXTLS_FEATURE_ML_KEM 0
#endif
#ifndef NOXTLS_FEATURE_ML_DSA
#define NOXTLS_FEATURE_ML_DSA 0
#endif
#ifndef NOXTLS_FEATURE_SLH_DSA
#define NOXTLS_FEATURE_SLH_DSA 0
#endif

#ifndef NOXTLS_FEATURE_TLS10
#define NOXTLS_FEATURE_TLS10 1
#endif
#ifndef NOXTLS_FEATURE_TLS11
#define NOXTLS_FEATURE_TLS11 1
#endif
#ifndef NOXTLS_FEATURE_TLS12
#define NOXTLS_FEATURE_TLS12 1
#endif
#ifndef NOXTLS_FEATURE_TLS13
#define NOXTLS_FEATURE_TLS13 1
#endif
#ifndef NOXTLS_FEATURE_DTLS
#define NOXTLS_FEATURE_DTLS 1
#endif
#ifndef NOXTLS_HAVE_CERT_WRITE
#define NOXTLS_HAVE_CERT_WRITE 1
#endif
#ifndef NOXTLS_HAVE_TIME
#define NOXTLS_HAVE_TIME 0
#endif
#endif

/* ============================================================================
 * Feature Configuration (defaults)
 * ============================================================================
 */

/* Core modules */
/* Enables hash framework and hash algorithm implementations.
 * Prereq: none.
 * Required by: certificates and TLS stacks.
 */
#ifndef NOXTLS_FEATURE_HASH
#define NOXTLS_FEATURE_HASH 1
#endif

/* Enables generic HMAC primitive.
 * Prereq: NOXTLS_FEATURE_HASH=1.
 * Required by: HKDF and TLS transcript/finished MACs.
 */
#ifndef NOXTLS_FEATURE_HMAC
#define NOXTLS_FEATURE_HMAC 1
#endif

/* Enables generic HKDF (RFC 5869) primitive.
 * Prereq: NOXTLS_FEATURE_HMAC=1.
 * Required by: TLS 1.3 key schedule.
 */
#ifndef NOXTLS_FEATURE_HKDF
#define NOXTLS_FEATURE_HKDF 1
#endif

/* Enables PBKDF2 (RFC 8018 section 5.2) password-based key derivation over HMAC.
 * Prereq: NOXTLS_FEATURE_HMAC=1.
 * Required by: NOXTLS_FEATURE_MATTER_PASE (Matter passcode verifier).
 * Also used by: PKCS#8 PBES2 key decryption (falls back to a private
 * PBKDF2-HMAC-SHA1 when disabled) and IEEE 802.11 PSK-to-PMK mapping.
 * Build knob: NOXTLS_CFG_FEATURE_PBKDF2. Default OFF.
 */
#ifndef NOXTLS_FEATURE_PBKDF2
#define NOXTLS_FEATURE_PBKDF2 0
#endif

/* Enables HMAC over SHA3-224/256/384/512 (and HKDF/PBKDF2 over them). Enlarges
 * noxtls_hmac_context_t by about 270 bytes.
 * Prereq: NOXTLS_FEATURE_HMAC=1, NOXTLS_FEATURE_SHA3=1.
 */
#ifndef NOXTLS_FEATURE_HMAC_SHA3
#define NOXTLS_FEATURE_HMAC_SHA3 0
#endif

/* Enables NIST SP 800-108r1 KBKDF, counter and feedback modes (HMAC and, with
 * NOXTLS_FEATURE_AES_CMAC, AES-CMAC).
 * Prereq: NOXTLS_FEATURE_HMAC=1.
 */
#ifndef NOXTLS_FEATURE_SP800_108
#define NOXTLS_FEATURE_SP800_108 0
#endif

/* Enables NIST SP 800-56C Rev. 2 one-step and two-step KDFs.
 * Prereq: NOXTLS_FEATURE_HMAC=1, NOXTLS_FEATURE_SP800_108=1.
 */
#ifndef NOXTLS_FEATURE_SP800_56C
#define NOXTLS_FEATURE_SP800_56C 0
#endif

/* Enables ANSI X9.63 KDF.
 * Prereq: NOXTLS_FEATURE_HASH=1.
 */
#ifndef NOXTLS_FEATURE_X963KDF
#define NOXTLS_FEATURE_X963KDF 0
#endif

/* Enables cSHAKE, KMAC, KMACXOF and TupleHash (NIST SP 800-185).
 * Prereq: NOXTLS_FEATURE_SHA3=1.
 */
#ifndef NOXTLS_FEATURE_SP800_185
#define NOXTLS_FEATURE_SP800_185 0
#endif

/* Enables SipHash-2-4.
 */
#ifndef NOXTLS_FEATURE_SIPHASH
#define NOXTLS_FEATURE_SIPHASH 0
#endif

/* Enables Ascon-AEAD128, Ascon-Hash256, Ascon-XOF128/CXOF128 (NIST SP 800-232).
 * Prereq: NOXTLS_FEATURE_ENCRYPTION=1.
 */
#ifndef NOXTLS_FEATURE_ASCON
#define NOXTLS_FEATURE_ASCON 0
#endif

/* Enables scrypt (RFC 7914).
 * Prereq: NOXTLS_FEATURE_PBKDF2=1, NOXTLS_FEATURE_SHA256=1.
 */
#ifndef NOXTLS_FEATURE_SCRYPT
#define NOXTLS_FEATURE_SCRYPT 0
#endif

/* Enables Argon2id (RFC 9106).
 * Prereq: NOXTLS_FEATURE_BLAKE2=1.
 */
#ifndef NOXTLS_FEATURE_ARGON2
#define NOXTLS_FEATURE_ARGON2 0
#endif

/** scrypt and Argon2id: most working memory, in bytes, that noxtls_scrypt() and
 *  noxtls_argon2id() accept, whether they allocate it or the caller supplies it. The
 *  size compared is noxtls_scrypt_work_size() or noxtls_argon2id_work_size().
 *  Default: 33619968 (32 MiB plus 64 KiB, so that a 32 MiB cost setting and its
 *  scratch blocks fit). The _with_limit functions take the limit as an argument. */
#ifndef NOXTLS_KDF_MAX_MEMORY_BYTES
#define NOXTLS_KDF_MAX_MEMORY_BYTES 33619968U
#endif

/** scrypt and Argon2id: most work noxtls_scrypt() and noxtls_argon2id() accept, in
 *  1 KiB block operations, including the hashing that the input and output
 *  lengths cost. Argon2id counts passes * memory blocks, plus output length / 256
 *  (rounded up) for outputs over 64 bytes, plus the whole KiB of password, salt,
 *  secret and associated data. scrypt counts 128 * r * N * p bytes of mixing
 *  (rounded up to KiB), plus the PBKDF2 hashing (rounded up to KiB): 4 * r * p
 *  times (password length + salt length + 128) bytes, and 128 * r * p + 128 bytes
 *  for every 32 output bytes. Default: 262144 (256 MiB). The _with_limit
 *  functions take the limit as an argument. */
#ifndef NOXTLS_KDF_MAX_WORK_BLOCKS
#define NOXTLS_KDF_MAX_WORK_BLOCKS 262144U
#endif

/* Enables HPKE (RFC 9180) base, PSK, Auth and AuthPSK modes.
 * Prereq: NOXTLS_FEATURE_HKDF=1, NOXTLS_FEATURE_PKC=1, NOXTLS_FEATURE_DRBG=1, NOXTLS_FEATURE_SHA256=1, NOXTLS_FEATURE_ENCRYPTION=1.
 */
#ifndef NOXTLS_FEATURE_HPKE
#define NOXTLS_FEATURE_HPKE 0
#endif

/* Enables ECIES public-key encryption for X25519 and P-256 (ECIES-KEM with HKDF-SHA256 and AES-GCM).
 * Prereq: NOXTLS_FEATURE_HKDF=1, NOXTLS_FEATURE_PKC=1, NOXTLS_FEATURE_DRBG=1, NOXTLS_FEATURE_SHA256=1, NOXTLS_FEATURE_ENCRYPTION=1, NOXTLS_FEATURE_AES=1, NOXTLS_FEATURE_AES_GCM=1.
 */
#ifndef NOXTLS_FEATURE_ECIES
#define NOXTLS_FEATURE_ECIES 0
#endif

/* Enables process-wide runtime hooks for AES, AES-GCM, SHA-2 and random numbers (noxtls_crypto_set_hooks()), for a secure element or HSM.
 * Prereq: NOXTLS_FEATURE_HASH=1.
 */
#ifndef NOXTLS_FEATURE_CRYPTO_HOOKS
#define NOXTLS_FEATURE_CRYPTO_HOOKS 0
#endif

/* Enables asynchronous private-key operations: a crypto provider sign or decrypt callback may return
 * NOXTLS_RETURN_WANT_ASYNC, and the TLS 1.2 / TLS 1.3 handshake returns it until a later call completes.
 */
#ifndef NOXTLS_FEATURE_ASYNC_PRIVATE_KEY
#define NOXTLS_FEATURE_ASYNC_PRIVATE_KEY 0
#endif

/* Enables SM3 hash (GB/T 32905).
 * Prereq: NOXTLS_FEATURE_HASH=1.
 */
#ifndef NOXTLS_FEATURE_SM3
#define NOXTLS_FEATURE_SM3 0
#endif

/* Enables BLAKE3 hash, keyed hash and key derivation.
 * Prereq: NOXTLS_FEATURE_HASH=1.
 */
#ifndef NOXTLS_FEATURE_BLAKE3
#define NOXTLS_FEATURE_BLAKE3 0
#endif

/* Enables symmetric encryption module family (AES/ARIA/Camellia/ChaCha/DES).
 * Prereq: none.
 * Required by: DRBG and TLS record protection.
 */
#ifndef NOXTLS_FEATURE_ENCRYPTION
#define NOXTLS_FEATURE_ENCRYPTION 1
#endif

/* Enables the deterministic random bit generator.
 * Prereq: NOXTLS_FEATURE_ENCRYPTION=1 and at least one DRBG mechanism below.
 */
#ifndef NOXTLS_FEATURE_DRBG
#define NOXTLS_FEATURE_DRBG 1
#endif

/* DRBG mechanisms (NIST SP 800-90A Rev.1), values of NOXTLS_DRBG_DEFAULT_MECHANISM. */
#define NOXTLS_DRBG_MECHANISM_CTR  0U
#define NOXTLS_DRBG_MECHANISM_HMAC 1U
#define NOXTLS_DRBG_MECHANISM_HASH 2U

/* AES CTR_DRBG. 0 builds the DRBG without AES: drbg_*() is then served by
 * NOXTLS_DRBG_DEFAULT_MECHANISM.
 * Prereq: NOXTLS_FEATURE_AES=1. Default: NOXTLS_FEATURE_AES.
 */
#ifndef NOXTLS_FEATURE_CTR_DRBG
#define NOXTLS_FEATURE_CTR_DRBG NOXTLS_FEATURE_AES
#endif

/* HMAC_DRBG with SHA-256/384/512; also the generator of deterministic and hedged
 * ECDSA nonces (RFC 6979).
 * Prereq: NOXTLS_FEATURE_DRBG=1 and NOXTLS_FEATURE_HMAC=1. Default: NOXTLS_FEATURE_HMAC.
 */
#ifndef NOXTLS_FEATURE_HMAC_DRBG
#define NOXTLS_FEATURE_HMAC_DRBG NOXTLS_FEATURE_HMAC
#endif

/* Hash_DRBG with SHA-256/384/512.
 * Prereq: NOXTLS_FEATURE_DRBG=1. Default: 0.
 */
#ifndef NOXTLS_FEATURE_HASH_DRBG
#define NOXTLS_FEATURE_HASH_DRBG 0
#endif

/* Mechanism of the library's shared public-key DRBG (SHA-256 for HMAC / Hash),
 * and of drbg_*() when CTR_DRBG is compiled out: NOXTLS_DRBG_MECHANISM_CTR,
 * _HMAC or _HASH. The selected mechanism must be enabled.
 * Default: CTR, else HMAC, else Hash.
 */
#ifndef NOXTLS_DRBG_DEFAULT_MECHANISM
#define NOXTLS_DRBG_DEFAULT_MECHANISM (NOXTLS_FEATURE_CTR_DRBG ? NOXTLS_DRBG_MECHANISM_CTR : \
    (NOXTLS_FEATURE_HMAC_DRBG ? NOXTLS_DRBG_MECHANISM_HMAC : NOXTLS_DRBG_MECHANISM_HASH))
#endif

/* Entropy framework (noxtls_entropy.h): several sources, SHA-256 conditioning,
 * SP 800-90B health tests, latched failure state and an optional NV seed behind
 * noxtls_drbg_get_entropy().
 * Prereq: NOXTLS_FEATURE_DRBG=1 and NOXTLS_FEATURE_SHA256=1. Default: 0.
 */
#ifndef NOXTLS_FEATURE_ENTROPY_FRAMEWORK
#define NOXTLS_FEATURE_ENTROPY_FRAMEWORK 0
#endif

/* Enables public-key cryptography module family (RSA/ECC/curve algorithms).
 * Prereq: none.
 * Required by: certificates and most TLS key exchange/signature flows.
 */
#ifndef NOXTLS_FEATURE_PKC
#define NOXTLS_FEATURE_PKC 1
#endif

/* Enables X.509 certificate parsing/verification/generation support.
 * Prereq: NOXTLS_FEATURE_HASH=1 and NOXTLS_FEATURE_PKC=1.
 * Required by: certificate-authenticated TLS.
 */
#ifndef NOXTLS_FEATURE_CERT
#define NOXTLS_FEATURE_CERT 1
#endif

/* Hostname verification policy for certificate matching.
 * When 1, SAN/CN entries with left-most wildcard ("*.example.com") are accepted.
 * When 0, only exact SAN/CN DNS matches are accepted.
 * Runtime may override this default through noxtls_x509_set_hostname_wildcard_matching().
 */
#ifndef NOXTLS_X509_HOSTNAME_ALLOW_WILDCARD
#define NOXTLS_X509_HOSTNAME_ALLOW_WILDCARD 1
#endif

/* Detailed certificate failure information (noxtls_cert_verify_failure_get()).
 * When 1, the last failure keeps the subject DN, expected hostname and validity
 * strings (one static noxtls_cert_verify_failure_info_t, 556 bytes on Cortex-M4).
 * When 0, only return_code, cert_index and populated are kept (12 bytes of .bss);
 * the text fields read back empty. Size-constrained profiles may set 0.
 */
#ifndef NOXTLS_X509_FAIL_INFO
#define NOXTLS_X509_FAIL_INFO 1
#endif

/* Enables TLS protocol implementation.
 * Prereq: NOXTLS_FEATURE_HASH=1, NOXTLS_FEATURE_ENCRYPTION=1,
 *         NOXTLS_FEATURE_DRBG=1, NOXTLS_FEATURE_PKC=1, NOXTLS_FEATURE_CERT=1.
 */
#ifndef NOXTLS_FEATURE_TLS
#define NOXTLS_FEATURE_TLS 1
#endif

/* Hash primitives */
/* Enables MD4 hashing algorithm.
 * Prereq: NOXTLS_FEATURE_HASH=1.
 * Security note: legacy algorithm; generally disable for modern deployments.
 */
#ifndef NOXTLS_FEATURE_MD4
#define NOXTLS_FEATURE_MD4 0
#endif

/* Enables MD5 hashing algorithm.
 * Prereq: NOXTLS_FEATURE_HASH=1.
 * Security note: legacy algorithm; generally disable for modern deployments.
 */
#ifndef NOXTLS_FEATURE_MD5
#define NOXTLS_FEATURE_MD5 1
#endif

/* Enables SHA-1 hashing algorithm.
 * Prereq: NOXTLS_FEATURE_HASH=1.
 * Security note: legacy algorithm; generally disable for modern deployments.
 */
#ifndef NOXTLS_FEATURE_SHA1
#define NOXTLS_FEATURE_SHA1 1
#endif

/* Enables SHA-224 hashing algorithm (same implementation as SHA-256).
 * Prereq: NOXTLS_FEATURE_HASH=1.
 * Build: sha256.c is compiled when NOXTLS_FEATURE_SHA224 or NOXTLS_FEATURE_SHA256 is 1.
 */
#ifndef NOXTLS_FEATURE_SHA224
#define NOXTLS_FEATURE_SHA224 1
#endif

/* Enables SHA-256 hashing algorithm.
 * Prereq: NOXTLS_FEATURE_HASH=1.
 * Required by: TLS and certificate verification flows.
 * Build: sha256.c is compiled when NOXTLS_FEATURE_SHA224 or NOXTLS_FEATURE_SHA256 is 1.
 */
#ifndef NOXTLS_FEATURE_SHA256
#define NOXTLS_FEATURE_SHA256 1
#endif

/* Enables the Cortex-M7 tuned software SHA-256 block compressor.
 * This is CPU-only and does not use STM32 HASH/CRYP peripherals.
 */
#ifndef NOXTLS_FEATURE_SHA256_CORTEXM7
#define NOXTLS_FEATURE_SHA256_CORTEXM7 0
#endif

/* Enables the 8-round unrolled portable C SHA-256 compressor path. */
#ifndef NOXTLS_SHA256_UNROLL_8
#define NOXTLS_SHA256_UNROLL_8 1
#endif

/* Enables the Thumb-2 assembly SHA-256 block compressor on little-endian Armv7-M /
 * Armv8-M Mainline targets built with GCC or Clang (keeps all 8 working variables in
 * registers for all 64 rounds). Other targets, and 0, use the C compressor.
 * Alignment note: the Thumb-2 compressor performs unaligned 32-bit word loads on
 * unaligned input blocks; on cores configured with CCR.UNALIGN_TRP=1 (unaligned access
 * trapping), set NOXTLS_SHA256_ASM=0 or ensure 4-byte-aligned input buffers.
 * Prereq: NOXTLS_FEATURE_HASH=1.
 */
#ifndef NOXTLS_SHA256_ASM
#define NOXTLS_SHA256_ASM 1
#endif

/* Enables SHA-384 hashing algorithm (same implementation as SHA-512).
 * Prereq: NOXTLS_FEATURE_HASH=1.
 * Build: sha512.c is compiled when NOXTLS_FEATURE_SHA384 or NOXTLS_FEATURE_SHA512 is 1.
 */
#ifndef NOXTLS_FEATURE_SHA384
#define NOXTLS_FEATURE_SHA384 1
#endif

/* Enables SHA-512 and truncated variants (SHA-512/224, SHA-512/256).
 * Prereq: NOXTLS_FEATURE_HASH=1.
 * Build: sha512.c is compiled when NOXTLS_FEATURE_SHA384 or NOXTLS_FEATURE_SHA512 is 1.
 */
#ifndef NOXTLS_FEATURE_SHA512
#define NOXTLS_FEATURE_SHA512 1
#endif

/* Enables the Thumb-2 assembly SHA-512 block compressor on little-endian Armv7-M /
 * Armv8-M Mainline targets built with GCC or Clang (712-byte stack frame). Other
 * targets, and 0, use the C compressor.
 * Prereq: NOXTLS_FEATURE_HASH=1.
 */
#ifndef NOXTLS_SHA512_ASM
#define NOXTLS_SHA512_ASM 1
#endif

/* Enables SHA-3 hashing algorithms.
 * Prereq: NOXTLS_FEATURE_HASH=1.
 */
#ifndef NOXTLS_FEATURE_SHA3
#define NOXTLS_FEATURE_SHA3 1
#endif

/* Enables the hand-scheduled Thumb-2 assembly Keccak-f[1600] permutation on
 * little-endian Armv7-M / Armv8-M Mainline targets built with GCC or Clang. Other
 * targets, and 0, use the C permutation.
 * Prereq: NOXTLS_FEATURE_SHA3=1.
 */
#ifndef NOXTLS_SHA3_KECCAK_ASM
#define NOXTLS_SHA3_KECCAK_ASM 1
#endif

/* Enables RIPEMD-160 hashing algorithm.
 * Prereq: NOXTLS_FEATURE_HASH=1.
 */
#ifndef NOXTLS_FEATURE_RIPEMD160
#define NOXTLS_FEATURE_RIPEMD160 1
#endif

/* Enables BLAKE2 hash family.
 * Prereq: NOXTLS_FEATURE_HASH=1.
 */
#ifndef NOXTLS_FEATURE_BLAKE2
#define NOXTLS_FEATURE_BLAKE2 1
#endif

/* Symmetric primitives */
/* Enables AES cipher family.
 * Prereq: NOXTLS_FEATURE_ENCRYPTION=1.
 * Constraint: at least one NOXTLS_FEATURE_AES_* mode and one NOXTLS_FEATURE_AES_* key size must be enabled.
 */
#ifndef NOXTLS_FEATURE_AES
#define NOXTLS_FEATURE_AES 1
#endif

/* Enables AES-128 key schedule/path.
 * Prereq: NOXTLS_FEATURE_AES=1.
 */
#ifndef NOXTLS_FEATURE_AES_128
#define NOXTLS_FEATURE_AES_128 1
#endif

/* Enables AES-192 key schedule/path.
 * Prereq: NOXTLS_FEATURE_AES=1.
 */
#ifndef NOXTLS_FEATURE_AES_192
#define NOXTLS_FEATURE_AES_192 1
#endif

/* Enables AES-256 key schedule/path.
 * Prereq: NOXTLS_FEATURE_AES=1.
 */
#ifndef NOXTLS_FEATURE_AES_256
#define NOXTLS_FEATURE_AES_256 1
#endif

/* Enables AES-ECB mode.
 * Prereq: NOXTLS_FEATURE_AES=1.
 * Security note: ECB is usually not suitable for bulk data confidentiality.
 */
#ifndef NOXTLS_FEATURE_AES_ECB
#define NOXTLS_FEATURE_AES_ECB 1
#endif

/* Enables AES-CBC mode.
 * Prereq: NOXTLS_FEATURE_AES=1.
 */
#ifndef NOXTLS_FEATURE_AES_CBC
#define NOXTLS_FEATURE_AES_CBC 1
#endif

/* Enables AES-CTR mode.
 * Prereq: NOXTLS_FEATURE_AES=1.
 */
#ifndef NOXTLS_FEATURE_AES_CTR
#define NOXTLS_FEATURE_AES_CTR 1
#endif

/* Enables AES-CFB mode.
 * Prereq: NOXTLS_FEATURE_AES=1.
 */
#ifndef NOXTLS_FEATURE_AES_CFB
#define NOXTLS_FEATURE_AES_CFB 1
#endif

/* Enables AES-OFB mode.
 * Prereq: NOXTLS_FEATURE_AES=1.
 */
#ifndef NOXTLS_FEATURE_AES_OFB
#define NOXTLS_FEATURE_AES_OFB 1
#endif

/* Enables AES-XTS mode.
 * Prereq: NOXTLS_FEATURE_AES=1.
 * Typical use case: storage encryption.
 */
#ifndef NOXTLS_FEATURE_AES_XTS
#define NOXTLS_FEATURE_AES_XTS 1
#endif

/* Enables AES-GCM AEAD mode.
 * Prereq: NOXTLS_FEATURE_AES=1.
 * Required by: TLS if ChaCha20-Poly1305 is disabled.
 */
#ifndef NOXTLS_FEATURE_AES_GCM
#define NOXTLS_FEATURE_AES_GCM 1
#endif

/* Software GHASH multiplier for AES-GCM.
 * 4 (default outside CONSTANT_TIME_STRICT): Shoup 4-bit table, 256 B built on the
 *              stack per GCM call and wiped on return (no static cache; reentrant).
 *              The table is indexed with secret-dependent nibbles of the GHASH
 *              accumulator.
 * 0 (default under NOXTLS_SIDECHANNEL_PROFILE_CONSTANT_TIME_STRICT):
 *    constant-time bit-serial multiply, no table (16 B key, ~8x slower GHASH);
 *    for the smallest stacks or when table-lookup timing is a concern (CPUs with
 *    a data cache shared with an attacker).
 * Prereq: NOXTLS_FEATURE_AES_GCM=1.
 */
#ifndef NOXTLS_GCM_TABLE_BITS
#if defined(NOXTLS_SIDECHANNEL_PROFILE_CONSTANT_TIME_STRICT)
#define NOXTLS_GCM_TABLE_BITS 0
#else
#define NOXTLS_GCM_TABLE_BITS 4
#endif
#endif

/* With NOXTLS_GCM_TABLE_BITS=4: 1 (default) keeps a second 16-entry GHASH table
 * (table[i] * x^4, +256 B, 512 B total) so each state byte uses one 8-bit shift and
 * two table reads (~2x faster GHASH). 0 keeps a single 256 B table.
 * Prereq: NOXTLS_FEATURE_AES_GCM=1.
 */
#ifndef NOXTLS_GCM_TABLE_BYTE_STEP
#define NOXTLS_GCM_TABLE_BYTE_STEP 1
#endif

/* Enables AES-CCM AEAD mode.
 * Prereq: NOXTLS_FEATURE_AES=1.
 */
#ifndef NOXTLS_FEATURE_AES_CCM
#define NOXTLS_FEATURE_AES_CCM 1
#endif

/* Enables AES-CMAC (RFC 4493) for message authentication (e.g. BLE Signed Write).
 * Prereq: NOXTLS_FEATURE_AES=1.
 */
#ifndef NOXTLS_FEATURE_AES_CMAC
#define NOXTLS_FEATURE_AES_CMAC 1
#endif

/* Incremental AEAD (AES-GCM, AES-CCM, ChaCha20-Poly1305), GCM with any IV and tag length, GMAC and CCM*. Each part is built when its base algorithm is enabled.
 * Prereq: NOXTLS_FEATURE_ENCRYPTION=1.
 */
#ifndef NOXTLS_FEATURE_AEAD_STREAMING
#define NOXTLS_FEATURE_AEAD_STREAMING 1
#endif

/* AES Key Wrap with Padding (RFC 5649). Built with NOXTLS_FEATURE_AES_ECB.
 * Prereq: NOXTLS_FEATURE_AES=1 and NOXTLS_FEATURE_AES_ECB=1.
 */
#ifndef NOXTLS_FEATURE_AES_KWP
#define NOXTLS_FEATURE_AES_KWP 1
#endif

/* AES-CBC with PKCS#7 padding. Built with NOXTLS_FEATURE_AES_CBC. Opt-in (default 0):
 * CBC with PKCS#7 padding is prone to padding-oracle attacks, so pair it with
 * encrypt-then-MAC (verify the MAC before decrypting).
 * Prereq: NOXTLS_FEATURE_AES=1 and NOXTLS_FEATURE_AES_CBC=1.
 */
#ifndef NOXTLS_FEATURE_AES_CBC_PKCS7
#define NOXTLS_FEATURE_AES_CBC_PKCS7 0
#endif

/* AES-CFB8 and AES-CFB1. Built with NOXTLS_FEATURE_AES_CFB. Opt-in (default 0):
 * legacy modes, for interoperability with existing protocols only.
 * Prereq: NOXTLS_FEATURE_AES=1 and NOXTLS_FEATURE_AES_CFB=1.
 */
#ifndef NOXTLS_FEATURE_AES_CFB_SEGMENT
#define NOXTLS_FEATURE_AES_CFB_SEGMENT 0
#endif

/* XChaCha20-Poly1305 and HChaCha20 (draft-irtf-cfrg-xchacha).
 * Prereq: NOXTLS_FEATURE_CHACHA20_POLY1305=1.
 */
#ifndef NOXTLS_FEATURE_XCHACHA20_POLY1305
#define NOXTLS_FEATURE_XCHACHA20_POLY1305 0
#endif

/* SM4 block cipher (GB/T 32907) with ECB, CBC, CTR, GCM and CCM.
 * Prereq: NOXTLS_FEATURE_ENCRYPTION=1.
 */
#ifndef NOXTLS_FEATURE_SM4
#define NOXTLS_FEATURE_SM4 0
#endif

/* GCM and CCM over ARIA and Camellia (for the enabled cipher families).
 * Prereq: NOXTLS_FEATURE_ENCRYPTION=1.
 */
#ifndef NOXTLS_FEATURE_ARIA_CAMELLIA_AEAD
#define NOXTLS_FEATURE_ARIA_CAMELLIA_AEAD 0
#endif

/* AES-SIV (RFC 5297).
 * Prereq: NOXTLS_FEATURE_AES=1.
 */
#ifndef NOXTLS_FEATURE_AES_SIV
#define NOXTLS_FEATURE_AES_SIV 0
#endif

/* AES-EAX.
 * Prereq: NOXTLS_FEATURE_AES=1.
 */
#ifndef NOXTLS_FEATURE_AES_EAX
#define NOXTLS_FEATURE_AES_EAX 0
#endif

/* AES-GCM-SIV (RFC 8452).
 * Prereq: NOXTLS_FEATURE_AES=1.
 */
#ifndef NOXTLS_FEATURE_AES_GCM_SIV
#define NOXTLS_FEATURE_AES_GCM_SIV 0
#endif

/* AES-OCB3 (RFC 7253).
 * Prereq: NOXTLS_FEATURE_AES=1.
 */
#ifndef NOXTLS_FEATURE_AES_OCB
#define NOXTLS_FEATURE_AES_OCB 0
#endif

/* Algorithm-independent AEAD interface (noxtls_aead.h). Requires NOXTLS_FEATURE_AEAD_STREAMING=1.
 * Prereq: NOXTLS_FEATURE_AEAD_STREAMING=1.
 */
#ifndef NOXTLS_FEATURE_AEAD_API
#define NOXTLS_FEATURE_AEAD_API 0
#endif

/* Software AES core.
 * 0 (default outside CONSTANT_TIME_STRICT): T-table core.
 *    Encryption with Te0..Te3 (or Te0 alone, NOXTLS_AES_COMPACT_TABLES),
 *    decryption with Td0 (equivalent inverse cipher), key schedule with the
 *    S-box table. Table indices are state and key bytes: on a CPU with a data
 *    cache that an attacker can observe this leaks through cache timing.
 *    NOXTLS_AES_ROM_TABLES and NOXTLS_AES_COMPACT_TABLES apply only here.
 * 1 (default under NOXTLS_SIDECHANNEL_PROFILE_CONSTANT_TIME_STRICT):
 *    table-free constant-time core. SubBytes is a bitsliced Boyar-Peralta
 *    circuit and MixColumns uses masked packed arithmetic, so no memory index
 *    or branch depends on the key or the data, including in the key expansion.
 *    Several times slower than the T-tables (see docs, Side-channel profiles)
 *    and needs no tables (about 5 KB less flash).
 * Hardware block backends (ports, AES-NI, ARMv8) are used first when they are
 * compiled in.
 * Prereq: NOXTLS_FEATURE_AES=1.
 */
#ifndef NOXTLS_AES_CONSTANT_TIME
#if defined(NOXTLS_SIDECHANNEL_PROFILE_CONSTANT_TIME_STRICT)
#define NOXTLS_AES_CONSTANT_TIME 1
#else
#define NOXTLS_AES_CONSTANT_TIME 0
#endif
#endif

/* Constant-time table access for the legacy table ciphers ARIA, Camellia and
 * RC4: each S-box (or RC4 state) access reads the whole 256-entry table and
 * keeps the wanted entry with a mask, so no address depends on the key or the
 * data. Roughly 100x slower for these ciphers. DES/3DES are always table-scan
 * and branch-free and are not affected by this setting.
 * Default: 0 with NOXTLS_SIDECHANNEL_PROFILE_PERFORMANCE, 1 otherwise.
 */
#ifndef NOXTLS_LEGACY_CIPHER_CONSTANT_TIME
#if defined(NOXTLS_SIDECHANNEL_PROFILE_PERFORMANCE)
#define NOXTLS_LEGACY_CIPHER_CONSTANT_TIME 0
#else
#define NOXTLS_LEGACY_CIPHER_CONSTANT_TIME 1
#endif
#endif

/* Enables the Thumb-2 assembly AES encryption core for the table AES path on
 * little-endian Armv7-M / Armv8-M Mainline targets built with GCC or Clang (reads Te0
 * only and keeps AES state in registers). Other targets, decryption, constant-time AES,
 * and 0 use the C core.
 * Prereq: NOXTLS_FEATURE_AES=1.
 */
#ifndef NOXTLS_AES_ASM
#define NOXTLS_AES_ASM 1
#endif

/* Placement of the software AES T-tables (Te0..Te3 and Td0).
 * 1: const tables in flash/ROM (+5 KB .rodata, 0 B RAM, no runtime init).
 * 0: tables built in RAM on first use (5 KB .bss + 1 B flag, ~5 KB less flash; 2 KB with
 *    the Thumb-2 core or NOXTLS_AES_COMPACT_TABLES, which read Te0 and Td0 only).
 * Default: 0 on Arm Thumb-2 targets (Cortex-M: data reads from flash are slower than from
 * RAM; nRF5340 at 128 MHz: AES-CTR 59.6 cycles/byte with flash tables, 49.6 with RAM tables),
 * 1 elsewhere. Set 1 on parts where RAM is scarcer than speed matters.
 * Prereq: NOXTLS_FEATURE_AES=1 (software AES path).
 */
#ifndef NOXTLS_AES_ROM_TABLES
#if defined(__arm__) && defined(__thumb2__)
#define NOXTLS_AES_ROM_TABLES 0
#else
#define NOXTLS_AES_ROM_TABLES 1
#endif
#endif

/* Keep a copy of the raw AES key in noxtls_aes_context_t (32 B per context).
 * Needed by block backends that take key bytes: platform accelerator ports
 * (including ports linked in through the noxtls_aes_accel_port_* hooks),
 * AES-NI and ARMv8 Apple. Builds that use only the software AES core may set
 * 0 to save 32 B in every AES context (and in GCM/CCM/XTS/CTR... call frames);
 * the port hooks are then not consulted for context-based operations.
 * Prereq: NOXTLS_FEATURE_AES=1.
 */
#ifndef NOXTLS_AES_CTX_RAW_KEY
#define NOXTLS_AES_CTX_RAW_KEY 1
#endif

/* Compact software AES encryption tables: keep only Te0 (1 KB) and derive
 * Te1..Te3 by 8/16/24-bit rotations at lookup time. Cuts the table footprint
 * from 4 KB to 1 KB (flash with NOXTLS_AES_ROM_TABLES=1, RAM otherwise) at a
 * small per-round cost (three extra rotates per column).
 * Prereq: NOXTLS_FEATURE_AES=1.
 */
#ifndef NOXTLS_AES_COMPACT_TABLES
#define NOXTLS_AES_COMPACT_TABLES 0
#endif

/* Enables AES-NI accelerated AES block path on x86/x64 builds that compile with AES intrinsics.
 * Prereq: NOXTLS_FEATURE_AES=1.
 * Build knob: NOXTLS_CFG_FEATURE_AES_ACCEL_NI.
 */
#ifndef NOXTLS_FEATURE_AES_ACCEL_NI
#define NOXTLS_FEATURE_AES_ACCEL_NI 0
#endif

/* Enables Apple Silicon ARMv8 AES accelerated block path on arm64 Apple builds.
 * Prereq: NOXTLS_FEATURE_AES=1.
 * Build knob: NOXTLS_CFG_FEATURE_AES_ACCEL_APPLE.
 */
#ifndef NOXTLS_FEATURE_AES_ACCEL_APPLE
#define NOXTLS_FEATURE_AES_ACCEL_APPLE 0
#endif

/* Bounded NoxV CCM: AES-128, nonce 13, AAD 1, MIC 4, payload 0..16.
 * Explicit opt-in; larger/different requests retain the generic CCM path. */
#ifndef NOXTLS_FEATURE_NOXV_CCM_ACCEL
#define NOXTLS_FEATURE_NOXV_CCM_ACCEL 0
#endif

/* Enables nRF52 ECB peripheral accelerated AES-128 block encrypt path.
 * Prereq: NOXTLS_FEATURE_AES=1.
 * Build knob: NOXTLS_CFG_FEATURE_NRF52_HW_ACCEL.
 */
#ifndef NOXTLS_FEATURE_NRF52_HW_ACCEL
#define NOXTLS_FEATURE_NRF52_HW_ACCEL 0
#endif

/* Umbrella for the original injected CC13xx accelerator callbacks: when 1, enables
 * both NOXTLS_FEATURE_CC13XX_AES_ACCEL and NOXTLS_FEATURE_CC13XX_P256_ACCEL.
 * No vendor SDK or OS dependency. Disabled by default.
 * Build knob: NOXTLS_CFG_FEATURE_CC13XX_HW_ACCEL.
 */
#ifndef NOXTLS_FEATURE_CC13XX_HW_ACCEL
#define NOXTLS_FEATURE_CC13XX_HW_ACCEL 0
#endif

/* Injected CC13xx AES engine callback port (AES block and bounded batch); a busy or
 * unbound engine falls back to software AES. Also enabled by NOXTLS_FEATURE_CC13XX_HW_ACCEL.
 * Prereq: NOXTLS_FEATURE_AES=1.
 * Build knob: NOXTLS_CFG_FEATURE_CC13XX_AES_ACCEL.
 */
#ifndef NOXTLS_FEATURE_CC13XX_AES_ACCEL
#define NOXTLS_FEATURE_CC13XX_AES_ACCEL 0
#endif

/* Injected CC13xx PKA callback port for secp256r1 point multiplication; a busy or
 * unbound PKA falls back to software ECC. Also enabled by NOXTLS_FEATURE_CC13XX_HW_ACCEL.
 * Prereq: NOXTLS_FEATURE_ECC=1.
 * Build knob: NOXTLS_CFG_FEATURE_CC13XX_P256_ACCEL.
 */
/** @brief Optional in-house CC13xx X25519 callback; disabled by default. */
#ifndef NOXTLS_FEATURE_CC13XX_X25519_ACCEL
#define NOXTLS_FEATURE_CC13XX_X25519_ACCEL 0
#endif

#ifndef NOXTLS_FEATURE_CC13XX_P256_ACCEL
#define NOXTLS_FEATURE_CC13XX_P256_ACCEL 0
#endif

/* When enabled, require nRF52 hardware AES support and disable software AES fallback.
 * Prereq: NOXTLS_FEATURE_NRF52_HW_ACCEL=1.
 * Build knob: NOXTLS_CFG_FEATURE_NRF52_HW_AES_ONLY.
 */
#ifndef NOXTLS_FEATURE_NRF52_HW_AES_ONLY
#define NOXTLS_FEATURE_NRF52_HW_AES_ONLY 0
#endif

/* Enables the nRF54L (nRF54LM20 / nRF54L15) CRACEN backend: AES block, ECB/CBC/CTR, GCM and CCM,
 * SHA-224/256/384/512, TRNG entropy for the DRBG, P-256 point multiply, ECDSA P-256 and Ed25519 verify,
 * with software fallback (noxtls-lib/vendor/nordic/nrf54x).
 * Prereq: NOXTLS_FEATURE_AES=1.
 * Build knob: NOXTLS_CFG_FEATURE_NRF54_HW_ACCEL.
 */
#ifndef NOXTLS_FEATURE_NRF54_HW_ACCEL
#define NOXTLS_FEATURE_NRF54_HW_ACCEL 0
#endif

/* Enables the Silicon Labs EFR32xG2x (Series 2; EFR32MG26 and relatives) backend: AES block, ECB/CBC/CTR
 * and CCM on the RADIOAES engine, SHA-224/256/384/512 block compression, TRNG entropy for the DRBG,
 * P-256 / P-384 point multiply, ECDH and ECDSA on the Secure Engine, with software fallback
 * (noxtls-lib/vendor/silabs/efr32xg2x). AES-GCM, X25519 and Ed25519 stay in software.
 * Prereq: NOXTLS_FEATURE_AES=1.
 * Build knob: NOXTLS_CFG_FEATURE_EFR32XG2X_HW_ACCEL.
 */
#ifndef NOXTLS_FEATURE_EFR32XG2X_HW_ACCEL
#define NOXTLS_FEATURE_EFR32XG2X_HW_ACCEL 0
#endif

/* Enables the Microchip ATECC608B/ATECC608C secure element provider: ECDSA P-256 signing with keys that never leave
 * the chip (TLS client and server authentication) and TLS ECDHE with chip-generated ephemeral keys, through the
 * crypto provider interface (noxtls-lib/vendor/microchip/atecc608). Software remains the default path.
 * Prereq: NOXTLS_FEATURE_ECC=1, NOXTLS_FEATURE_ECDSA=1, NOXTLS_FEATURE_ECDH=1.
 * Build knob: NOXTLS_CFG_FEATURE_ATECC608.
 */
#ifndef NOXTLS_FEATURE_ATECC608
#define NOXTLS_FEATURE_ATECC608 0
#endif

/* Uses the ATECC608 random number generator as DRBG entropy input (noxtls_drbg_entropy_accel_port); the CTR-DRBG
 * stays on top. Exclusive with the nRF54 entropy port.
 * Prereq: NOXTLS_FEATURE_ATECC608=1.
 * Build knob: NOXTLS_CFG_FEATURE_ATECC608_ENTROPY.
 */
#ifndef NOXTLS_FEATURE_ATECC608_ENTROPY
#define NOXTLS_FEATURE_ATECC608_ENTROPY 0
#endif

/* Enables the STM32WB5x (STM32WB50 / WB55 / WB5M, CPU1) hardware backend: AES1 block, ECB/CBC/CTR,
 * GCM/GMAC and CCM, RNG entropy for the DRBG, PKA P-256 point multiply (also used by ECDH), ECDSA P-256
 * sign/verify and modular exponentiation, with HSEM locking against the CPU2 wireless stack and software
 * fallback (noxtls-lib/vendor/st/stm32wb). SHA stays in software (no HASH peripheral).
 * Prereq: NOXTLS_FEATURE_AES=1.
 * Build knob: NOXTLS_CFG_FEATURE_STM32WB_HW_ACCEL.
 */
#ifndef NOXTLS_FEATURE_STM32WB_HW_ACCEL
#define NOXTLS_FEATURE_STM32WB_HW_ACCEL 0
#endif

/* Enables the ESP32-S31 hardware backend: AES-128/256 ECB/CBC/CTR, SHA-256/384/512 block hooks,
 * P-192/256/384 point multiply and ECDSA sign/verify, with software fallback
 * (noxtls-lib/vendor/espressif/esp32s31; drivers come from nox-driver-lib).
 * Build knob: NOXTLS_CFG_FEATURE_ESP32S31_HW_ACCEL.
 */
#ifndef NOXTLS_FEATURE_ESP32S31_HW_ACCEL
#define NOXTLS_FEATURE_ESP32S31_HW_ACCEL 0
#endif

/* Enables ARIA cipher family.
 * Prereq: NOXTLS_FEATURE_ENCRYPTION=1.
 */
#ifndef NOXTLS_FEATURE_ARIA
#define NOXTLS_FEATURE_ARIA 1
#endif

/* Enables Camellia cipher family.
 * Prereq: NOXTLS_FEATURE_ENCRYPTION=1.
 */
#ifndef NOXTLS_FEATURE_CAMELLIA
#define NOXTLS_FEATURE_CAMELLIA 1
#endif

/* Enables ChaCha20-Poly1305 AEAD.
 * Prereq: NOXTLS_FEATURE_ENCRYPTION=1.
 * Alternative TLS AEAD when AES-GCM is disabled or less preferred.
 */
#ifndef NOXTLS_FEATURE_CHACHA20_POLY1305
#define NOXTLS_FEATURE_CHACHA20_POLY1305 1
#endif

/* Enables DES/3DES-related implementation units.
 * Prereq: NOXTLS_FEATURE_ENCRYPTION=1.
 * Security note: legacy; generally disable for modern deployments.
 */
#ifndef NOXTLS_FEATURE_DES
#define NOXTLS_FEATURE_DES 1
#endif

/* Enables RC4 stream cipher.
 * Prereq: NOXTLS_FEATURE_ENCRYPTION=1.
 * Security note: RC4 is deprecated and weak; use only for legacy compatibility.
 */
#ifndef NOXTLS_FEATURE_RC4
#define NOXTLS_FEATURE_RC4 1
#endif

/* PKC primitives */
/* Enables RSA (and bignum backend used by RSA paths).
 * Prereq: NOXTLS_FEATURE_PKC=1.
 */
#ifndef NOXTLS_FEATURE_RSA
#define NOXTLS_FEATURE_RSA 1
#endif

/* RSA and key encoding extensions. All default OFF.
 * Build knobs: NOXTLS_CFG_FEATURE_<name> with the same suffix.
 */
/* RSAES-OAEP encrypt/decrypt (noxtls_rsa_oaep_*). Prereq: NOXTLS_FEATURE_RSA=1. */
#ifndef NOXTLS_FEATURE_RSA_OAEP
#define NOXTLS_FEATURE_RSA_OAEP 0
#endif
/* Verify RSASSA-PSS signed certificates, CRLs, CSRs and OCSP responses, and sign certificates,
 * CSRs and CRLs with RSASSA-PSS. Prereq: NOXTLS_FEATURE_RSA=1. */
#ifndef NOXTLS_FEATURE_X509_RSASSA_PSS
#define NOXTLS_FEATURE_X509_RSASSA_PSS 0
#endif
/* Key writers (PKCS#1, SEC1, PKCS#8, SPKI, PEM). Encrypted PKCS#8 also needs
 * NOXTLS_FEATURE_PBKDF2=1 and NOXTLS_FEATURE_AES_CBC=1.
 */
#ifndef NOXTLS_FEATURE_KEY_WRITE
#define NOXTLS_FEATURE_KEY_WRITE 0
#endif
/* Decrypt legacy OpenSSL "Proc-Type/DEK-Info" PEM keys (AES-CBC, MD5 key derivation; weak,
 * for migration only). Prereq: NOXTLS_FEATURE_MD5=1 and NOXTLS_FEATURE_AES_CBC=1.
 */
#ifndef NOXTLS_FEATURE_PEM_LEGACY_ENCRYPTION
#define NOXTLS_FEATURE_PEM_LEGACY_ENCRYPTION 0
#endif

/* Enables ECC core (short Weierstrass curve arithmetic).
 * Prereq: NOXTLS_FEATURE_PKC=1.
 * Required by: ECDSA and ECDH.
 */
#ifndef NOXTLS_FEATURE_ECC
#define NOXTLS_FEATURE_ECC 1
#endif

/* Enables ECDSA signatures.
 * Prereq: NOXTLS_FEATURE_PKC=1 and NOXTLS_FEATURE_ECC=1.
 */
#ifndef NOXTLS_FEATURE_ECDSA
#define NOXTLS_FEATURE_ECDSA 1
#endif

/* Enables ECDH key agreement.
 * Prereq: NOXTLS_FEATURE_PKC=1 and NOXTLS_FEATURE_ECC=1.
 */
#ifndef NOXTLS_FEATURE_ECDH
#define NOXTLS_FEATURE_ECDH 1
#endif

/* Enables finite-field Diffie-Hellman (FFDHE) support.
 * Prereq: NOXTLS_FEATURE_PKC=1.
 */
#ifndef NOXTLS_FEATURE_DH
#define NOXTLS_FEATURE_DH 1
#endif

/* Enables X25519 key agreement.
 * Prereq: NOXTLS_FEATURE_PKC=1.
 */
#ifndef NOXTLS_FEATURE_X25519
#define NOXTLS_FEATURE_X25519 1
#endif

/* Enables X448 key agreement.
 * Prereq: NOXTLS_FEATURE_PKC=1.
 */
#ifndef NOXTLS_FEATURE_X448
#define NOXTLS_FEATURE_X448 1
#endif

/* Enables Ed25519 signatures.
 * Prereq: NOXTLS_FEATURE_PKC=1.
 */
#ifndef NOXTLS_FEATURE_ED25519
#define NOXTLS_FEATURE_ED25519 1
#endif

/* Enables Ed448 signatures (RFC 8032). Requires NOXTLS_FEATURE_SHA3=1 for SHAKE256.
 * Prereq: NOXTLS_FEATURE_PKC=1. Default OFF; set NOXTLS_CFG_FEATURE_ED448=ON in CMake to enable.
 */
#ifndef NOXTLS_FEATURE_ED448
#define NOXTLS_FEATURE_ED448 0
#endif

/* Enables DSA (Digital Signature Algorithm) per FIPS 186-4.
 * Prereq: NOXTLS_FEATURE_PKC=1 (and bignum via RSA or DSA).
 */
#ifndef NOXTLS_FEATURE_DSA
#define NOXTLS_FEATURE_DSA 1
#endif
/* Enables ML-KEM (FIPS 203) KEM APIs and TLS PQ keyshare support. */
#ifndef NOXTLS_FEATURE_ML_KEM
#define NOXTLS_FEATURE_ML_KEM 0
#endif
/* Enables HQC v5.1.0 key encapsulation APIs (pre-standard). */
#ifndef NOXTLS_FEATURE_HQC
#define NOXTLS_FEATURE_HQC 0
#endif
/* Enables ML-DSA (FIPS 204) signature APIs and TLS PQ signature support. */
#ifndef NOXTLS_FEATURE_ML_DSA
#define NOXTLS_FEATURE_ML_DSA 0
#endif

/* ML-DSA signing workspace cache level when signing allocates its own workspace
 * (ws == NULL; falls back to lower levels on allocation failure):
 * 0 (default): minimum memory (7,168 / 9,216 / 11,264 B for ML-DSA-44 / -65 / -87).
 * 1: cache expanded public matrix A (27,648 / 45,056 / 75,776 B).
 * 2: also cache NTT(s1), NTT(s2), NTT(t0) (39,936 / 62,464 / 99,328 B).
 * Prereq: NOXTLS_FEATURE_ML_DSA=1.
 */
#ifndef NOXTLS_MLDSA_SIGN_CACHE
#define NOXTLS_MLDSA_SIGN_CACHE 0
#endif
/* Enables SLH-DSA (FIPS 205) signature APIs and TLS/X.509 PQ signature support. */
#ifndef NOXTLS_FEATURE_SLH_DSA
#define NOXTLS_FEATURE_SLH_DSA 0
#endif
/* Enables FALCON signature APIs (NIST PQC finalist). */
#ifndef NOXTLS_FEATURE_FALCON
#define NOXTLS_FEATURE_FALCON 0
#endif
/* Enables LMS/HSS hash-based signature APIs (RFC 8554). */
#ifndef NOXTLS_FEATURE_LMS_HSS
#define NOXTLS_FEATURE_LMS_HSS 0
#endif
/* Enables XMSS/XMSS^MT hash-based signature APIs (RFC 8391). */
#ifndef NOXTLS_FEATURE_XMSS
#define NOXTLS_FEATURE_XMSS 0
#endif
/** XMSS/XMSS^MT: SHA-256 parameter sets (RFC 8391 n = 32 and SP 800-208 SHA-256/192).
 *  Default: 1. */
#ifndef NOXTLS_XMSS_ENABLE_SHA2
#define NOXTLS_XMSS_ENABLE_SHA2 1
#endif
/** XMSS/XMSS^MT: SHAKE parameter sets (SP 800-208 SHAKE256/256 and SHAKE256/192, RFC 8391
 *  SHAKE128 n = 32). Effective only with NOXTLS_FEATURE_SHA3. Default: 1. */
#ifndef NOXTLS_XMSS_ENABLE_SHAKE
#define NOXTLS_XMSS_ENABLE_SHAKE 1
#endif
/** XMSS/XMSS^MT: RFC 8391 n = 64 sets (SHA2_*_512 only with NOXTLS_FEATURE_SHA512, SHAKE_*_512).
 *  Not SP 800-208 approved; doubles node buffers (verify stack, traversal state).
 *  Default: 0. */
#ifndef NOXTLS_XMSS_ENABLE_N64
#define NOXTLS_XMSS_ENABLE_N64 0
#endif
/** XMSS/XMSS^MT: largest total tree height h accepted (10..60); sets above it are refused and
 *  NOXTLS_XMSS_MAX_SIGNATURE_LEN shrinks (h <= 20: 9251 bytes). Default: 60. */
#ifndef NOXTLS_XMSS_MAX_HEIGHT
#define NOXTLS_XMSS_MAX_HEIGHT 60
#endif
/** XMSS/XMSS^MT: key generation and stateful signing. 0 builds a verification-only module
 *  (firmware verifiers). Default: 1. */
#ifndef NOXTLS_XMSS_ENABLE_SIGN
#define NOXTLS_XMSS_ENABLE_SIGN 1
#endif
/** XMSS/XMSS^MT: verify every signature before it is released (fault countermeasure for
 *  reused XMSS^MT upper-layer one-time keys; about one verification per signature).
 *  Default: 1. */
#ifndef NOXTLS_XMSS_SIGN_SELF_CHECK
#define NOXTLS_XMSS_SIGN_SELF_CHECK 1
#endif

/* Enables SPAKE2+ augmented PAKE over P-256 with SHA-256, HKDF-SHA256 and HMAC-SHA256.
 * Prereq: NOXTLS_FEATURE_PKC=1 and NOXTLS_FEATURE_ECC=1 and NOXTLS_FEATURE_SHA256=1 and NOXTLS_FEATURE_HMAC=1 and NOXTLS_FEATURE_HKDF=1 and NOXTLS_FEATURE_DRBG=1.
 * Constraint: at least one of NOXTLS_FEATURE_SPAKE2P_RFC9383 / NOXTLS_FEATURE_SPAKE2P_MATTER.
 * Build knob: NOXTLS_CFG_FEATURE_SPAKE2P. Default OFF.
 */
#ifndef NOXTLS_FEATURE_SPAKE2P
#define NOXTLS_FEATURE_SPAKE2P 0
#endif

/* Includes the standard RFC 9383 SPAKE2+ key schedule (NOXTLS_SPAKE2P_PROFILE_RFC9383).
 * Effective only when NOXTLS_FEATURE_SPAKE2P=1; this is the default profile.
 * Build knob: NOXTLS_CFG_FEATURE_SPAKE2P_RFC9383. Default ON.
 */
#ifndef NOXTLS_FEATURE_SPAKE2P_RFC9383
#define NOXTLS_FEATURE_SPAKE2P_RFC9383 1
#endif

/* Includes the draft-bar-cfrg-spake2plus-01 key schedule used by Matter PASE
 * (NOXTLS_SPAKE2P_PROFILE_MATTER). Not RFC 9383; for Matter interoperability only.
 * Effective only when NOXTLS_FEATURE_SPAKE2P=1.
 * Build knob: NOXTLS_CFG_FEATURE_SPAKE2P_MATTER. Default OFF.
 */
#ifndef NOXTLS_FEATURE_SPAKE2P_MATTER
#define NOXTLS_FEATURE_SPAKE2P_MATTER 0
#endif

/* Enables Matter PASE cryptographic helpers (passcode verifier, PASE context, session keys).
 * Prereq: NOXTLS_FEATURE_SPAKE2P=1 and NOXTLS_FEATURE_SPAKE2P_MATTER=1 and NOXTLS_FEATURE_PBKDF2=1.
 * Build knob: NOXTLS_CFG_FEATURE_MATTER_PASE. Default OFF.
 */
#ifndef NOXTLS_FEATURE_MATTER_PASE
#define NOXTLS_FEATURE_MATTER_PASE 0
#endif

/* Enables EC-JPAKE over P-256 with SHA-256 Schnorr NIZK proofs (RFC 8236 section 3,
 * RFC 8235 section 3, draft-cragie-tls-ecjpake-01 section 8).
 * Prereq: NOXTLS_FEATURE_PKC=1 and NOXTLS_FEATURE_ECC=1 and NOXTLS_FEATURE_SHA256=1 and NOXTLS_FEATURE_DRBG=1.
 * Build knob: NOXTLS_CFG_FEATURE_ECJPAKE. Default OFF.
 */
#ifndef NOXTLS_FEATURE_ECJPAKE
#define NOXTLS_FEATURE_ECJPAKE 0
#endif

/* Enables TLS_ECJPAKE_WITH_AES_128_CCM_8 (0xC0FF) and the ecjpake_key_kp_pair extension (256)
 * in the TLS 1.2 / DTLS 1.2 engine (draft-cragie-tls-ecjpake-01; Thread MeshCoP commissioning).
 * Prereq: NOXTLS_FEATURE_ECJPAKE=1 and NOXTLS_FEATURE_TLS=1 and NOXTLS_FEATURE_TLS12=1 and
 * NOXTLS_FEATURE_DTLS=1 and NOXTLS_FEATURE_AES_CCM=1.
 * Build knob: NOXTLS_CFG_FEATURE_DTLS_ECJPAKE. Default OFF.
 */
#ifndef NOXTLS_FEATURE_DTLS_ECJPAKE
#define NOXTLS_FEATURE_DTLS_ECJPAKE 0
#endif

/* Enables application callbacks for TLS 1.2 / 1.3 and DTLS (noxtls_tls_app_hooks_t): certificate
 * verify callback, on-demand CA lookup, SPKI pin policy, server certificate selection (SNI) and
 * server ALPN selection. Client ALPN and the TLS 1.2 client verify policy do not need it.
 * Prereq: NOXTLS_FEATURE_TLS=1 and NOXTLS_FEATURE_CERT=1.
 * Security note: a verify callback can accept certificates the library rejects. Default OFF.
 * Build knob: NOXTLS_CFG_FEATURE_TLS_APP_CALLBACKS.
 */
#ifndef NOXTLS_FEATURE_TLS_APP_CALLBACKS
#define NOXTLS_FEATURE_TLS_APP_CALLBACKS 0
#endif

/* TLS server: stateless session tickets (RFC 5077 section 4 format) for TLS 1.2 and TLS 1.3,
 * sealed with AES-256-GCM (ChaCha20-Poly1305 without AES-GCM) under a rotating ticket key
 * (noxtls_tls_ticket.h). A TLS 1.3 server that accepts 0-RTT keeps issuing stored tickets.
 * Prereq: NOXTLS_FEATURE_TLS_SERVER=1 and AES-GCM or ChaCha20-Poly1305.
 * Security note: whoever holds a ticket key can read the sessions of its tickets; rotate keys.
 * Build knob: NOXTLS_CFG_FEATURE_TLS_STATELESS_TICKETS. Default OFF.
 */
#ifndef NOXTLS_FEATURE_TLS_STATELESS_TICKETS
#define NOXTLS_FEATURE_TLS_STATELESS_TICKETS 0
#endif

/* Limits of a stateless ticket key (noxtls_tls_ticket_set_key_limits() changes the first two
 * at run time).
 * NOXTLS_TLS_TICKET_KEY_MAX_TICKETS: tickets one process seals with one key, 1 to 2^30.
 * NOXTLS_TLS_TICKET_KEY_MAX_AGE_S: seconds during which a key protects new tickets.
 * NOXTLS_TLS_TICKET_PREVIOUS_KEY_GRACE_S: seconds the previous key still opens tickets; set it
 * to the ticket lifetime (86400 for the tickets of this library).
 */
#ifndef NOXTLS_TLS_TICKET_KEY_MAX_TICKETS
#define NOXTLS_TLS_TICKET_KEY_MAX_TICKETS 16777216U
#endif
#ifndef NOXTLS_TLS_TICKET_KEY_MAX_AGE_S
#define NOXTLS_TLS_TICKET_KEY_MAX_AGE_S 86400U
#endif
#ifndef NOXTLS_TLS_TICKET_PREVIOUS_KEY_GRACE_S
#define NOXTLS_TLS_TICKET_PREVIOUS_KEY_GRACE_S 86400U
#endif

/* TLS server: application get/put/remove callbacks that replace the built-in session ID,
 * TLS 1.2 ticket and TLS 1.3 PSK tables (noxtls_tls_set_session_cache()).
 * Prereq: NOXTLS_FEATURE_TLS_SERVER=1.
 * Build knob: NOXTLS_CFG_FEATURE_TLS_SESSION_CACHE_CALLBACKS. Default OFF.
 */
#ifndef NOXTLS_FEATURE_TLS_SESSION_CACHE_CALLBACKS
#define NOXTLS_FEATURE_TLS_SESSION_CACHE_CALLBACKS 0
#endif

/* Save an established TLS 1.2 / DTLS 1.2 AEAD connection to an encrypted blob and load it
 * into another context (noxtls_tls12_context_save() / _load()).
 * Prereq: NOXTLS_FEATURE_TLS12=1 and AES-GCM or ChaCha20-Poly1305.
 * Security note: loading one blob twice repeats AEAD nonces. Load each blob at most once.
 * Build knob: NOXTLS_CFG_FEATURE_TLS_CONTEXT_SERIALIZATION. Default OFF.
 */
#ifndef NOXTLS_FEATURE_TLS_CONTEXT_SERIALIZATION
#define NOXTLS_FEATURE_TLS_CONTEXT_SERIALIZATION 0
#endif

/* DTLS 1.2 Connection ID (RFC 9146), AEAD cipher suites (noxtls_dtls12_set_connection_id()).
 * Prereq: NOXTLS_FEATURE_DTLS=1 and NOXTLS_FEATURE_TLS12=1.
 * Build knob: NOXTLS_CFG_FEATURE_DTLS12_CID. Default OFF.
 */
#ifndef NOXTLS_FEATURE_DTLS12_CID
#define NOXTLS_FEATURE_DTLS12_CID 0
#endif

/* Longest DTLS 1.2 Connection ID this build uses or accepts from a peer. 1..255. Default: 32. */
#ifndef NOXTLS_DTLS12_CID_MAX_LEN
#define NOXTLS_DTLS12_CID_MAX_LEN 32U
#endif

/* Enables the unified known-answer self-test API (noxtls-lib/selftest, noxtls_selftest_run()).
 * Build knob: NOXTLS_CFG_FEATURE_SELFTEST. Default OFF.
 */
#ifndef NOXTLS_FEATURE_SELFTEST
#define NOXTLS_FEATURE_SELFTEST 0
#endif

/* Runs the power-on self-test from psa_crypto_init() before the PSA API accepts requests.
 * Prereq: NOXTLS_FEATURE_SELFTEST=1 and NOXTLS_FEATURE_PSA_CRYPTO=1.
 * Build knob: NOXTLS_CFG_SELFTEST_POWER_ON. Default OFF.
 */
#ifndef NOXTLS_SELFTEST_POWER_ON
#define NOXTLS_SELFTEST_POWER_ON 0
#endif

/* Runs a pairwise consistency test after RSA, EC, Ed25519, Ed448, ML-KEM and ML-DSA key
 * generation; a failure fails the call and enters the sticky module error state.
 * Prereq: NOXTLS_FEATURE_PKC=1. Build knob: NOXTLS_CFG_FEATURE_KEYGEN_PCT. Default OFF.
 */
#ifndef NOXTLS_FEATURE_KEYGEN_PCT
#define NOXTLS_FEATURE_KEYGEN_PCT 0
#endif

/* Enables the PSA Certified Crypto API 1.2 frontend (noxtls-lib/psa, <psa/crypto.h>).
 * Prereq: NOXTLS_FEATURE_HASH=1 and NOXTLS_FEATURE_DRBG=1 and NOXTLS_FEATURE_HMAC=1 and
 * NOXTLS_FEATURE_AES=1.
 * Build knob: NOXTLS_CFG_FEATURE_PSA_CRYPTO. Default OFF.
 */
#ifndef NOXTLS_FEATURE_PSA_CRYPTO
#define NOXTLS_FEATURE_PSA_CRYPTO 0
#endif

/* Number of key slots (volatile and cached persistent keys) of the PSA key store. */
#ifndef NOXTLS_PSA_KEY_SLOT_COUNT
#define NOXTLS_PSA_KEY_SLOT_COUNT 16
#endif

/* TLS/cert granularity */
/* Enables TLS 1.0 protocol implementation.
 * Prereq: NOXTLS_FEATURE_TLS=1.
 * Security note: legacy protocol; disabled by default.
 */
#ifndef NOXTLS_FEATURE_TLS10
#define NOXTLS_FEATURE_TLS10 0
#endif

/* Enables TLS 1.1 protocol implementation.
 * Prereq: NOXTLS_FEATURE_TLS=1.
 * Security note: legacy protocol; disabled by default.
 */
#ifndef NOXTLS_FEATURE_TLS11
#define NOXTLS_FEATURE_TLS11 0
#endif

/* Enables TLS 1.2 protocol implementation.
 * Prereq: NOXTLS_FEATURE_TLS=1.
 */
#ifndef NOXTLS_FEATURE_TLS12
#define NOXTLS_FEATURE_TLS12 1
#endif

/* Enables TLS 1.3 protocol implementation.
 * Prereq: NOXTLS_FEATURE_TLS=1.
 */
#ifndef NOXTLS_FEATURE_TLS13
#define NOXTLS_FEATURE_TLS13 1
#endif

/* TLS roles built into the library. A client-only build (NOXTLS_FEATURE_TLS_SERVER=0) drops
 * the server handshakes, the server session/ticket caches and server-only context fields;
 * a server-only build (NOXTLS_FEATURE_TLS_CLIENT=0) drops the client handshakes and the
 * client session store. At least one must be 1. Default: both 1.
 */
#ifndef NOXTLS_FEATURE_TLS_CLIENT
#define NOXTLS_FEATURE_TLS_CLIENT 1
#endif
#ifndef NOXTLS_FEATURE_TLS_SERVER
#define NOXTLS_FEATURE_TLS_SERVER 1
#endif

/*
 * TLS 1.3 (RFC 8446): RSA PKCS#1 v1.5 CertificateVerify schemes (e.g. rsa_pkcs1_sha256,
 * wire 0x0401) are deprecated for TLS 1.3 handshake signatures. NoxTLS does not implement
 * signing those for CertificateVerify; keep 0. When 0, client offers consisting only of
 * such schemes fail algorithm selection (fatal handshake_failure). Do not set to 1 without
 * a reviewed implementation and test plan.
 */
#ifndef NOXTLS_CFG_TLS13_ALLOW_RSA_PKCS1_CERTVERIFY
#define NOXTLS_CFG_TLS13_ALLOW_RSA_PKCS1_CERTVERIFY 0
#endif

/*
 * TLS 1.3 / DTLS 1.3 certificate-based peer authentication.
 * 1 (default): full RFC 8446 Section 4.4.2 Certificate and 4.4.3 CertificateVerify
 * receive paths. 0: PSK-only profile. A client aborts with handshake_failure when the
 * server did not select its PSK (before any Certificate is read), a server never sends
 * CertificateRequest, and the peer Certificate/CertificateVerify receivers are not
 * built. Set 0 only when every TLS 1.3 context authenticates with an external PSK.
 * Also settable with the CMake option NOXTLS_TLS13_PEER_CERTIFICATES=OFF.
 */
#ifndef NOXTLS_TLS13_PEER_CERTIFICATES
#define NOXTLS_TLS13_PEER_CERTIFICATES 1
#endif

/*
 * Prefer secp256r1 over X25519 in TLS 1.3 group ordering.
 * Default keeps the standard X25519-first preference. Platforms where
 * X25519 is materially slower than P-256 can set this to 1.
 */
#ifndef NOXTLS_CFG_TLS13_PREFER_SECP256R1_OVER_X25519
#define NOXTLS_CFG_TLS13_PREFER_SECP256R1_OVER_X25519 0
#endif

/* Enables DTLS support.
 * Prereq: NOXTLS_FEATURE_TLS=1.
 * When built via CMake/Kconfig, NOXTLS_FEATURE_DTLS is set on the command line; do not override here.
 */
#ifndef NOXTLS_FEATURE_DTLS
#define NOXTLS_FEATURE_DTLS 1
#endif

/* Enables legacy TLS 1.2 / DTLS 1.2 cipher suites: every CBC-mode suite (AES-CBC, ARIA-CBC
 * and 3DES; 3DES additionally needs NOXTLS_FEATURE_DES=1) and every static-RSA key exchange
 * suite (TLS_RSA_WITH_*, including the AES-GCM and AES-CCM ones). When 0, TLS 1.2
 * offers and negotiates only forward-secret AEAD suites (ECDHE-ECDSA, ECDHE-RSA, DHE-RSA with
 * AES-GCM, ChaCha20-Poly1305, AES-CCM, AES-CCM_8). TLS 1.0 / 1.1 connections
 * (NOXTLS_FEATURE_TLS10 / NOXTLS_FEATURE_TLS11) always use their CBC suites.
 * Security note: CBC suites need careful padding-oracle / timing handling and static RSA has
 * no forward secrecy; keep disabled unless strict backwards compatibility is required.
 */
#ifndef NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES
#define NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES 0
#endif

/* Enables SHA-1 signatures in TLS 1.2 / DTLS 1.2 handshakes (rsa_pkcs1_sha1 0x0201,
 * ecdsa_sha1 0x0203): the client offers them in signature_algorithms and accepts them in
 * ServerKeyExchange, and the server signs ServerKeyExchange with SHA-1 when the client asks
 * for it or omits signature_algorithms (RFC 5246 7.4.1.4.1 implicit SHA-1 default). When 0, a
 * server facing a client without signature_algorithms fails with handshake_failure.
 * MD5 signatures are never negotiated. TLS 1.0 / 1.1 use their fixed MD5 / SHA-1 signatures.
 * Prereq: NOXTLS_FEATURE_SHA1=1 (no effect without it).
 * Security note: SHA-1 signatures are deprecated (RFC 9155); keep disabled unless a peer
 * cannot sign with SHA-256 or better.
 */
#ifndef NOXTLS_TLS12_ENABLE_SHA1_SIGNATURES
#define NOXTLS_TLS12_ENABLE_SHA1_SIGNATURES 0
#endif

/* Enables pre-shared key cipher suites for TLS 1.2 / DTLS 1.2: PSK, DHE_PSK and ECDHE_PSK
 * (RFC 4279, 5487, 5489, 6655, 7905, 8442). CBC PSK suites also need
 * NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES.
 * Prereq: NOXTLS_FEATURE_TLS12=1.
 * Security note: PSK (without (EC)DHE) has no forward secrecy; use random keys of at
 * least 128 bits, never passwords.
 */
#ifndef NOXTLS_FEATURE_TLS12_PSK
#define NOXTLS_FEATURE_TLS12_PSK 0
#endif

/* Enables the RSA_PSK key exchange (RFC 4279 section 4) for TLS 1.2 / DTLS 1.2.
 * Prereq: NOXTLS_FEATURE_TLS12_PSK=1 and NOXTLS_FEATURE_RSA=1.
 * Security note: RSA key transport has no forward secrecy; keep disabled unless a peer
 * requires it.
 */
#ifndef NOXTLS_FEATURE_TLS12_RSA_PSK
#define NOXTLS_FEATURE_TLS12_RSA_PSK 0
#endif

/* Enables noxtls_tls13_set_psk_server_callback(): a TLS 1.3 / DTLS 1.3 server looks up
 * external PSKs by identity and can serve many clients from one configuration.
 * Prereq: NOXTLS_FEATURE_TLS13=1.
 */
#ifndef NOXTLS_FEATURE_TLS13_PSK_CALLBACK
#define NOXTLS_FEATURE_TLS13_PSK_CALLBACK 0
#endif

/* Largest finite-field Diffie-Hellman group, in bits, that a TLS 1.2 / DTLS 1.2 client accepts
 * in ServerKeyExchange (DHE_RSA and DHE_PSK): 2048, 3072, 4096, 6144 or 8192. Larger groups
 * cost the client much more CPU time. Change per connection with
 * noxtls_tls12_set_client_max_dhe_bits().
 */
#ifndef NOXTLS_TLS12_CLIENT_MAX_DHE_BITS
#define NOXTLS_TLS12_CLIENT_MAX_DHE_BITS 3072U
#endif

/* Longest TLS 1.2 PSK identity and identity hint in bytes (RFC 4279 section 5.3: at least 128). */
#ifndef NOXTLS_TLS_PSK_MAX_IDENTITY_LEN
#define NOXTLS_TLS_PSK_MAX_IDENTITY_LEN 128U
#endif

/* Longest TLS 1.2 pre-shared key in bytes (RFC 4279 section 5.3: at least 64). */
#ifndef NOXTLS_TLS_PSK_MAX_KEY_LEN
#define NOXTLS_TLS_PSK_MAX_KEY_LEN 64U
#endif

/* Enables the hybrid key exchange groups SecP256r1MLKEM768 (0x11EB) and
 * SecP384r1MLKEM1024 (0x11ED) of draft-ietf-tls-ecdhe-mlkem for TLS 1.3 / DTLS 1.3.
 * Prereq: NOXTLS_FEATURE_TLS13=1, NOXTLS_FEATURE_ML_KEM=1.
 * Build knob: NOXTLS_CFG_FEATURE_TLS13_ECDHE_MLKEM. Default OFF.
 */
#ifndef NOXTLS_FEATURE_TLS13_ECDHE_MLKEM
#define NOXTLS_FEATURE_TLS13_ECDHE_MLKEM 0
#endif

/* Enables the read-side pending and peek APIs for TLS 1.2, TLS 1.3, DTLS and the unified
 * connection.
 * Prereq: NOXTLS_FEATURE_TLS=1.
 * Build knob: NOXTLS_CFG_FEATURE_TLS_PEEK. Default OFF.
 */
#ifndef NOXTLS_FEATURE_TLS_PEEK
#define NOXTLS_FEATURE_TLS_PEEK 0
#endif

/* Enables OCSP stapling (status_request) in TLS 1.3 and DTLS 1.3, client and server.
 * Prereq: NOXTLS_FEATURE_TLS13=1, NOXTLS_FEATURE_CERT=1.
 * Build knob: NOXTLS_CFG_FEATURE_TLS13_OCSP_STAPLING. Default OFF.
 */
#ifndef NOXTLS_FEATURE_TLS13_OCSP_STAPLING
#define NOXTLS_FEATURE_TLS13_OCSP_STAPLING 0
#endif

/* Enables the max_fragment_length extension (RFC 6066) in TLS 1.3 and DTLS 1.3.
 * Prereq: NOXTLS_FEATURE_TLS13=1.
 * Build knob: NOXTLS_CFG_FEATURE_TLS13_MAX_FRAGMENT_LENGTH. Default OFF.
 */
#ifndef NOXTLS_FEATURE_TLS13_MAX_FRAGMENT_LENGTH
#define NOXTLS_FEATURE_TLS13_MAX_FRAGMENT_LENGTH 0
#endif

/* Enables the record_size_limit extension (RFC 8449) in TLS 1.2 and DTLS 1.2.
 * Prereq: NOXTLS_FEATURE_TLS12=1.
 * Build knob: NOXTLS_CFG_FEATURE_TLS12_RECORD_SIZE_LIMIT. Default OFF.
 */
#ifndef NOXTLS_FEATURE_TLS12_RECORD_SIZE_LIMIT
#define NOXTLS_FEATURE_TLS12_RECORD_SIZE_LIMIT 0
#endif

/* Enables noxtls_tls12_connect_poll() and noxtls_tls12_accept_poll() on DTLS 1.2
 * contexts of every cipher suite (certificate and PSK); without it DTLS 1.2 polling is
 * limited to EC-JPAKE contexts.
 * Prereq: NOXTLS_FEATURE_DTLS=1, NOXTLS_FEATURE_TLS12=1.
 * Build knob: NOXTLS_CFG_FEATURE_DTLS12_NONBLOCKING. Default OFF.
 */
#ifndef NOXTLS_FEATURE_DTLS12_NONBLOCKING
#define NOXTLS_FEATURE_DTLS12_NONBLOCKING 0
#endif

/* Enables DTLS 1.2 and DTLS 1.3 connections in the unified connection API
 * (noxtls_dtls_connection_init()).
 * Prereq: NOXTLS_FEATURE_DTLS=1, NOXTLS_FEATURE_TLS13=1.
 * Build knob: NOXTLS_CFG_FEATURE_TLS_UNIFIED_DTLS. Default OFF.
 */
#ifndef NOXTLS_FEATURE_TLS_UNIFIED_DTLS
#define NOXTLS_FEATURE_TLS_UNIFIED_DTLS 0
#endif

/* Enables a second, RSA server identity in TLS 1.3 and DTLS 1.3 next to the ECDSA (or
 * EdDSA / ML-DSA) one, selected by the client's signature_algorithms.
 * Prereq: NOXTLS_FEATURE_TLS13=1, NOXTLS_FEATURE_RSA=1.
 * Build knob: NOXTLS_CFG_FEATURE_TLS13_DUAL_IDENTITY. Default OFF.
 */
#ifndef NOXTLS_FEATURE_TLS13_DUAL_IDENTITY
#define NOXTLS_FEATURE_TLS13_DUAL_IDENTITY 0
#endif

/* Enables RFC 7250 raw public keys in TLS 1.3 and DTLS 1.3, accepted only against an
 * application-pinned SubjectPublicKeyInfo.
 * Prereq: NOXTLS_FEATURE_TLS13=1, NOXTLS_FEATURE_CERT=1.
 * Build knob: NOXTLS_CFG_FEATURE_TLS13_RAW_PUBLIC_KEY. Default OFF.
 */
#ifndef NOXTLS_FEATURE_TLS13_RAW_PUBLIC_KEY
#define NOXTLS_FEATURE_TLS13_RAW_PUBLIC_KEY 0
#endif

/* Enables the compress_certificate extension (RFC 8879) in TLS 1.3 with application-
 * supplied compression and decompression callbacks; the library contains no codec.
 * Prereq: NOXTLS_FEATURE_TLS13=1, NOXTLS_FEATURE_CERT=1.
 * Build knob: NOXTLS_CFG_FEATURE_TLS13_CERT_COMPRESSION. Default OFF.
 */
#ifndef NOXTLS_FEATURE_TLS13_CERT_COMPRESSION
#define NOXTLS_FEATURE_TLS13_CERT_COMPRESSION 0
#endif

/* Enables Brainpool (EC)DHE named groups: brainpoolP256r1tls13, P384r1tls13 and P512r1tls13 in
 * TLS 1.3 and DTLS 1.3 (RFC 8734), brainpoolP256r1, P384r1 and P512r1 in TLS 1.2 and DTLS 1.2
 * (RFC 7027). Each group also needs its NOXTLS_ECC_ENABLE_BPxxxR1 curve.
 * Prereq: NOXTLS_FEATURE_ECC=1, NOXTLS_FEATURE_ECDH=1.
 * Build knob: NOXTLS_CFG_FEATURE_TLS_ECDHE_BRAINPOOL. Default OFF.
 */
#ifndef NOXTLS_FEATURE_TLS_ECDHE_BRAINPOOL
#define NOXTLS_FEATURE_TLS_ECDHE_BRAINPOOL 0
#endif

/* Enables CA name lists for certificate selection: certificate_authorities and oid_filters in
 * TLS 1.3 and DTLS 1.3 (RFC 8446 4.2.4, 4.2.5) and the certificate_authorities of the TLS 1.2
 * CertificateRequest.
 * Prereq: NOXTLS_FEATURE_CERT=1.
 * Build knob: NOXTLS_CFG_FEATURE_TLS_CERTIFICATE_AUTHORITIES. Default OFF.
 */
#ifndef NOXTLS_FEATURE_TLS_CERTIFICATE_AUTHORITIES
#define NOXTLS_FEATURE_TLS_CERTIFICATE_AUTHORITIES 0
#endif

/* Enables post-handshake client authentication (RFC 8446 4.6.2) in TLS 1.3 and DTLS 1.3.
 * Prereq: NOXTLS_FEATURE_TLS13=1, NOXTLS_FEATURE_CERT=1.
 * Build knob: NOXTLS_CFG_FEATURE_TLS13_POST_HANDSHAKE_AUTH. Default OFF.
 */
#ifndef NOXTLS_FEATURE_TLS13_POST_HANDSHAKE_AUTH
#define NOXTLS_FEATURE_TLS13_POST_HANDSHAKE_AUTH 0
#endif

/* Enables DTLS-SRTP (RFC 5764) for DTLS 1.2 and DTLS 1.3: use_srtp negotiation and SRTP
 * keying material export.
 * Prereq: NOXTLS_FEATURE_DTLS=1.
 * Build knob: NOXTLS_CFG_FEATURE_DTLS_SRTP. Default OFF.
 */
#ifndef NOXTLS_FEATURE_DTLS_SRTP
#define NOXTLS_FEATURE_DTLS_SRTP 0
#endif

/* Enables the NSS key log (SSLKEYLOGFILE format) writer for TLS 1.3 traffic secrets
 * (noxtls_tls13_set_keylog_file() / SSLKEYLOGFILE environment variable).
 * Prereq: NOXTLS_HAVE_FILE_IO=1.
 * Security note: writes handshake secrets to a file; debugging aid only. When 0 the
 * setter is a no-op and no getenv/fopen code or path buffer is linked.
 */
#ifndef NOXTLS_FEATURE_KEYLOG
#define NOXTLS_FEATURE_KEYLOG 0
#endif

/* Enables X.509 certificate writing/generation helpers.
 * Prereq: NOXTLS_FEATURE_CERT=1 and NOXTLS_FEATURE_PKC=1.
 *
 * Default: ON. Required by the certgen application (req -new -x509) and by any
 * embedded code path that needs to mint X.509 certificates at runtime. Disable
 * explicitly to shave a few KB of flash on parse-only deployments.
 */
#ifndef NOXTLS_HAVE_CERT_WRITE
#define NOXTLS_HAVE_CERT_WRITE 1
#endif

/* Enables the public OCSP client APIs: noxtls_ocsp_build_request(), response nonce checking
 * and the noxtls_x509_certificate_get_aia_uri() accessor. Response verification itself
 * (noxtls_ocsp_verify_response(), used by TLS 1.2 stapling) is always part of the X.509 module.
 * Prereq: NOXTLS_FEATURE_CERT=1.
 * Build knob: NOXTLS_CFG_FEATURE_OCSP. Default OFF.
 */
#ifndef NOXTLS_FEATURE_OCSP
#define NOXTLS_FEATURE_OCSP 0
#endif

/* Enables the certificate authority APIs (noxtls_x509_ca.h): PKCS#10 request parsing and
 * verification, certificate issuance from a request, and CRL generation.
 * Prereq: NOXTLS_HAVE_CERT_WRITE=1.
 * Build knob: NOXTLS_CFG_FEATURE_X509_CA. Default OFF.
 */
#ifndef NOXTLS_FEATURE_X509_CA
#define NOXTLS_FEATURE_X509_CA 0
#endif

/* Enables CMS (RFC 5652) SignedData signing and verification (noxtls_cms.h), for example for
 * firmware images.
 * Prereq: NOXTLS_FEATURE_CERT=1.
 * Build knob: NOXTLS_CFG_FEATURE_CMS. Default OFF.
 */
#ifndef NOXTLS_FEATURE_CMS
#define NOXTLS_FEATURE_CMS 0
#endif

/* Enables COSE_Sign1 (RFC 9052) signing and verification with a minimal CBOR codec
 * (noxtls_cose.h), for example for SUIT manifests.
 * Prereq: NOXTLS_FEATURE_CERT=1.
 * Build knob: NOXTLS_CFG_FEATURE_COSE. Default OFF.
 */
#ifndef NOXTLS_FEATURE_COSE
#define NOXTLS_FEATURE_COSE 0
#endif

/* Enables PKCS#12 (RFC 7292) import and export (noxtls_pkcs12.h). Import also reads the legacy
 * SHA-1 / 3DES protection when NOXTLS_FEATURE_DES=1 and NOXTLS_FEATURE_SHA1=1.
 * Prereq: NOXTLS_FEATURE_CERT=1, NOXTLS_FEATURE_PBKDF2=1, NOXTLS_FEATURE_AES_CBC=1.
 * Build knob: NOXTLS_CFG_FEATURE_PKCS12. Default OFF.
 */
#ifndef NOXTLS_FEATURE_PKCS12
#define NOXTLS_FEATURE_PKCS12 0
#endif

/* NOXTLS_HAVE_TIME
 * 
 * Define this to 1 if the system has time support (time.h, time(), etc.)
 * Define this to 0 if the system does not have time support (e.g. embedded
 * systems without an RTC or time source).
 * 
 * When disabled, the library has no clock of its own:
 * - Checks against the current clock (certificate validity, CRL and OCSP
 *   freshness) use the function installed with noxtls_platform_set_time().
 *   With none installed they are skipped and reported
 *   (NOXTLS_X509_VERIFY_FLAG_TIME_NOT_CHECKED,
 *   noxtls_time_source_configured()).
 * - Checks at a time the caller supplies are made as usual:
 *   noxtls_x509_certificate_check_validity_at(), the explicit and deferred
 *   verification policy modes and OCSP use_verify_time.
 * - Session and ticket lifetimes need the installed clock too; without one
 *   TLS 1.2 sessions are not resumed.
 * 
 * For embedded builds without time, add -DNOXTLS_HAVE_TIME=0 (or #define
 * before including noxtls headers).
 * 
 * Default: 1 (enabled) - assumes standard systems have time support
 */
#ifndef NOXTLS_HAVE_TIME
#if defined(NOXTLS_PROFILE_UT_ALL_FEATURES)
#define NOXTLS_HAVE_TIME 0
#else
#define NOXTLS_HAVE_TIME 1
#endif
#endif

/* NOXTLS_HAVE_FILE_IO
 *
 * Define to 1 when stdio file helpers (fopen/fread/load_file) are available.
 * Define to 0 for embedded/MISRA scan profiles that must not pull in stdio.
 *
 * File-load APIs return NOXTLS_RETURN_FAILED when disabled.
 */
#ifndef NOXTLS_HAVE_FILE_IO
#define NOXTLS_HAVE_FILE_IO 1
#endif

/* ============================================================================
 * Memory Management Configuration
 * ============================================================================
 */

/* NOXTLS_HMAC_SHA256_SHARED_STATE
 * Deprecated, no effect (kept so existing configurations still build).
 * noxtls_hmac_context_t now embeds its hash state and the precomputed
 * key-pad chaining values, so HMAC never allocates and never uses a shared
 * static slot; independent live contexts are always permitted.
 */
#ifndef NOXTLS_HMAC_SHA256_SHARED_STATE
#define NOXTLS_HMAC_SHA256_SHARED_STATE 0
#endif

/* NOXTLS_ECC_SHARED_SCRATCH
 * Move ECC inversion and the P-256 bignum inversion fast-path scratch from
 * the call stack to fixed shared storage. Callers MUST serialize operations
 * that use this scratch, including interrupts; this mode is not reentrant.
 * Default: 0 (private per-call scratch).
 */
#ifndef NOXTLS_ECC_SHARED_SCRATCH
#define NOXTLS_ECC_SHARED_SCRATCH 0
#endif

/* NOXTLS_PKC_SHARED_DRBG
 * When 1, ECC key generation, ECDSA nonces, RSA (keygen, padding, blinding),
 * X25519/X448 and Ed25519/Ed448 key generation draw from ONE internal
 * CTR-DRBG state instead of seven per-module static drbg_state_t (saves
 * about 6 x sizeof(drbg_state_t) of .bss). The state is reseeded every
 * NOXTLS_PKC_RNG_RESEED_INTERVAL requests; a generate that invalidates the
 * state (AES failure) fails that call and the next call re-instantiates from
 * fresh entropy. The state is not locked: callers
 * that generate PKC randomness from several threads must serialize those
 * calls (with 0, only calls into the same module need serializing).
 * Default: 1 (shared state).
 */
#ifndef NOXTLS_PKC_SHARED_DRBG
#define NOXTLS_PKC_SHARED_DRBG 1
#endif

/* NOXTLS_PKC_RNG_RESEED_INTERVAL
 * Number of generate requests after which the long-lived PKC CTR-DRBG (see
 * NOXTLS_PKC_SHARED_DRBG) reseeds from the entropy source before the next
 * request, so that a compromise of its state exposes at most that many future
 * outputs. 0 = reseed only at the SP 800-90A limit (DRBG_RESEED_INTERVAL,
 * 2^48 requests). Each reseed reads security-strength bits (32 bytes for
 * AES-256) from the entropy source. If the reseed cannot get entropy the
 * request fails and the next request retries.
 * Default: 1024.
 */
#ifndef NOXTLS_PKC_RNG_RESEED_INTERVAL
#define NOXTLS_PKC_RNG_RESEED_INTERVAL 1024
#endif

/* NOXTLS_CONFIG_STATIC_MEMORY
 *
 * 1: every byte NoxTLS uses is sized at build time and nothing reaches malloc()
 * or a general-purpose heap. NOXTLS_MALLOC/CALLOC/REALLOC resolve to a region
 * allocator over storage that is either supplied by the caller per connection
 * (noxtls_tls13_context_init_static / noxtls_dtls13_context_init_static) or
 * reserved statically by the library (global pool, connection pool). A full
 * region returns a deterministic NOXTLS_RETURN_NOT_ENOUGH_MEMORY; there is no
 * fallback. Handshake-only storage is wiped and released when the handshake
 * completes. Sizing macros and profiles: noxtls-lib/common/noxtls_static_memory.h
 * and docs/static-memory.md. Mutually exclusive with NOXTLS_USE_STATIC_BUFFERS.
 *
 * Default: 0 (allocation through noxtls_malloc() and the system allocator).
 */
#ifndef NOXTLS_CONFIG_STATIC_MEMORY
#define NOXTLS_CONFIG_STATIC_MEMORY 0
#endif

/* NOXTLS_USE_STATIC_BUFFERS
 * 
 * Define this to 1 to use static buffer allocation instead of system malloc.
 * When enabled, all memory allocations will use a pre-allocated static buffer
 * pool managed by the library's internal memory allocator.
 * 
 * When disabled (default), the library uses standard system malloc/free.
 * 
 * Default: 0 (disabled) - uses system malloc/free
 * 
 * Recommended: Call noxtls_mem_init() early with a caller-supplied buffer
 *              for deterministic RAM usage.
 *
 * Behavior without explicit init: The allocator lazily initializes on first
 * allocation by calling noxtls_mem_init(NULL, 0), which uses
 * NOXTLS_STATIC_BUFFER_SIZE for the pool size.
 */
#ifndef NOXTLS_USE_STATIC_BUFFERS
#define NOXTLS_USE_STATIC_BUFFERS 0
#endif

/* NOXTLS_STATIC_BUFFER_SIZE
 * 
 * Default size for static buffer pool (in bytes) when NOXTLS_USE_STATIC_BUFFERS is enabled.
 * This is only used if noxtls_mem_init() is called without a buffer (uses internal allocation).
 * 
 * Default: 64KB (65536 bytes)
 */
#ifndef NOXTLS_STATIC_BUFFER_SIZE
#define NOXTLS_STATIC_BUFFER_SIZE (64 * 1024)
#endif

/* NOXTLS_STATIC_ALLOCATOR_MODE
 * Selects the allocator used when NOXTLS_USE_STATIC_BUFFERS is enabled.
 * LEGACY preserves the original first-fit fallback allocator.
 * BUCKETS uses only fixed-size bucket pools.
 * HYBRID uses bucket pools first and a fallback pool for oversized or exhausted bucket allocations.
 */
#ifndef NOXTLS_STATIC_ALLOCATOR_MODE_LEGACY
#define NOXTLS_STATIC_ALLOCATOR_MODE_LEGACY 0
#endif
#ifndef NOXTLS_STATIC_ALLOCATOR_MODE_BUCKETS
#define NOXTLS_STATIC_ALLOCATOR_MODE_BUCKETS 1
#endif
#ifndef NOXTLS_STATIC_ALLOCATOR_MODE_HYBRID
#define NOXTLS_STATIC_ALLOCATOR_MODE_HYBRID 2
#endif
#ifndef NOXTLS_STATIC_ALLOCATOR_MODE
#define NOXTLS_STATIC_ALLOCATOR_MODE NOXTLS_STATIC_ALLOCATOR_MODE_HYBRID
#endif

#ifndef NOXTLS_MEM_BUCKET_COUNT
#define NOXTLS_MEM_BUCKET_COUNT 9U
#endif

#ifndef NOXTLS_MEM_BUCKET_SIZES
#define NOXTLS_MEM_BUCKET_SIZES 32U, 64U, 128U, 256U, 512U, 1024U, 2048U, 4096U, 8192U
#endif

#ifndef NOXTLS_MEM_BUCKET_COUNTS
#define NOXTLS_MEM_BUCKET_COUNTS 16U, 16U, 12U, 10U, 8U, 6U, 4U, 2U, 1U
#endif

#ifndef NOXTLS_MEM_BUCKET_ALIGNMENT
#define NOXTLS_MEM_BUCKET_ALIGNMENT 8U
#endif

/* ============================================================================
 * TLS size limits (stack / buffer sizing)
 * ============================================================================
 *
 * Reduce these in noxtls_config.h (or via compiler -D) to lower RAM/stack
 * usage on embedded systems.
 *
 * Relationship to certificate size:
 * - The Certificate handshake message carries the full certificate chain
 *   (each cert is length-prefixed). Its size is the sum of all certificate
 *   DER lengths plus a few bytes of list framing.
 * - Each TLS record carries at most TLS_MAX_RECORD_SIZE bytes of payload.
 *   The largest single handshake message (including Certificate) must fit
 *   within one record. Set NOXTLS_TLS_MAX_RECORD_SIZE to at least the size
 *   of your largest expected Certificate message. If the chain is larger
 *   than the record limit, the handshake will fail.
 *
 * When reducing below the TLS default (16384): both peers must agree on
 * smaller fragments (e.g. max_fragment_length extension) or the
 * connection may fail.
 */

/** Maximum TLS record payload size (bytes). TLS default 16384.
 *  Must be >= size of largest handshake message (usually the Certificate
 *  message). This value drives large stack buffers in record send/recv;
 *  reduce it for constrained stack. Ensure peer supports smaller fragment
 *  size if below 16384. */
#ifndef NOXTLS_TLS_MAX_RECORD_SIZE
#define NOXTLS_TLS_MAX_RECORD_SIZE 16384U
#endif

/** Maximum TLS record-layer fragment length from the 2-byte length field (encrypted payload).
 *  RFC 5246 plaintext is at most 2^14 bytes; ciphertext is larger. Interop tests (e.g. tlsfuzzer
 *  SetMaxRecordSize) may send fragments up to 2^16-1. Must be >= NOXTLS_TLS_MAX_RECORD_SIZE. */
#ifndef NOXTLS_TLS_MAX_WIRE_RECORD_LENGTH
#define NOXTLS_TLS_MAX_WIRE_RECORD_LENGTH 65535
#endif

/** Maximum handshake message size (bytes). Used only as a bounds check:
 *  handshake messages that claim a length above this are rejected. No buffer
 *  of this size is allocatedâ€”DTLS reassembly allocates only the actual
 *  message length (from the wire). So this can be set to a small value
 *  (e.g. 16384 or 8192) on embedded without reserving 64KB. It must be
 *  >= the largest handshake message you need (typically Certificate =
 *  chain size). Default 65536 for compatibility; set to NOXTLS_TLS_MAX_RECORD_SIZE
 *  or your max cert chain size to avoid accepting oversized messages. */
#ifndef NOXTLS_TLS_MAX_HANDSHAKE_SIZE
#define NOXTLS_TLS_MAX_HANDSHAKE_SIZE 65536U
#endif

/** DTLS: most bytes held for handshake reassembly per connection (the in-progress message
 *  plus the out-of-order future messages, buffers and received bitmaps). A future message that
 *  does not fit is dropped (the peer retransmits it); the in-progress message evicts future
 *  messages first and is rejected (NOT_ENOUGH_MEMORY) if it still does not fit. Must be
 *  >= NOXTLS_TLS_MAX_HANDSHAKE_SIZE plus 1/8 of it for the bitmap to accept every message.
 *  Default: 2 * NOXTLS_TLS_MAX_HANDSHAKE_SIZE. */
#ifndef NOXTLS_DTLS_REASSEMBLY_MAX_BYTES
#define NOXTLS_DTLS_REASSEMBLY_MAX_BYTES (2U * NOXTLS_TLS_MAX_HANDSHAKE_SIZE)
#endif

/** DTLS: largest handshake message reassembled from fragments while the peer is not yet
 *  authenticated (ClientHello, ServerHello, HelloVerifyRequest, and everything a server
 *  receives before the cookie exchange). A larger claimed length is dropped before any
 *  memory is reserved. Default: 8192, or 20480 with NOXTLS_FEATURE_HQC (HQC key shares). */
#ifndef NOXTLS_DTLS_HELLO_REASSEMBLY_MAX_BYTES
#if NOXTLS_FEATURE_HQC
#define NOXTLS_DTLS_HELLO_REASSEMBLY_MAX_BYTES 20480U
#else
#define NOXTLS_DTLS_HELLO_REASSEMBLY_MAX_BYTES 8192U
#endif
#endif

/** TLS 1.3 server: most 0-RTT (early data) plaintext bytes buffered for the application
 *  before the handshake completes; more is rejected with unexpected_message
 *  (RFC 8446 4.2.10). Default: 16384. */
#ifndef NOXTLS_TLS13_SERVER_MAX_EARLY_DATA
#define NOXTLS_TLS13_SERVER_MAX_EARLY_DATA 16384U
#endif

/** TLS 1.2 server: entries of the process-global session-ID resumption cache (about 150 B
 *  each, server role only). 0 compiles the cache out (no session-ID resumption).
 *  Default: 16. */
#ifndef NOXTLS_TLS12_SESSION_CACHE_SIZE
#define NOXTLS_TLS12_SESSION_CACHE_SIZE 16U
#endif

/** TLS 1.2 server: entries of the process-global session-ticket cache (about 210 B each,
 *  server role only). 0 compiles the cache out: the server neither accepts nor issues
 *  RFC 5077 tickets. Default: 32. */
#ifndef NOXTLS_TLS12_TICKET_CACHE_SIZE
#define NOXTLS_TLS12_TICKET_CACHE_SIZE 32U
#endif

/** TLS 1.2 client: largest NewSessionTicket ticket stored for resumption (larger tickets
 *  are ignored, the next connection does a full handshake). Default: 256. */
#ifndef NOXTLS_TLS12_TICKET_MAX_LEN
#define NOXTLS_TLS12_TICKET_MAX_LEN 256U
#endif

/** TLS 1.3 / DTLS 1.3 client: largest NewSessionTicket ticket stored for resumption, and the
 *  size of noxtls_tls13_session_t::ticket_identity. A context holds only the bytes of the
 *  ticket it received. OpenSSL tickets are about 200 to 250 bytes without client
 *  authentication and grow with the client certificate. Larger tickets are ignored (the next
 *  connection does a full handshake). 32..16384. Default: 1024. */
#ifndef NOXTLS_TLS13_TICKET_MAX_LEN
#define NOXTLS_TLS13_TICKET_MAX_LEN 1024U
#endif

/** TLS 1.3 server: entries of the process-global resumption ticket store (about 120 B
 *  each, server role only), 0..64. 0 compiles the store out: no NewSessionTicket is sent
 *  and resumption PSKs are not accepted. Default: 64. */
#ifndef NOXTLS_TLS13_PSK_TICKET_STORE_MAX
#define NOXTLS_TLS13_PSK_TICKET_STORE_MAX 64U
#endif

/** TLS 1.3 server diagnostics: record a per-step timing breakdown of every accept in
 *  tls13_context_t::last_accept_timing (232 bytes per context, monotonic clock reads).
 *  Default: 0 (field and clock reads compiled out). */
#ifndef NOXTLS_TLS13_ACCEPT_TIMING
#define NOXTLS_TLS13_ACCEPT_TIMING 0
#endif

/** Maximum single certificate size in bytes accepted by X.509 parse APIs.
 *  Default: 16384.
 */
#ifndef NOXTLS_MAX_CERT_SIZE
#if NOXTLS_FEATURE_SLH_DSA
/* SLH-DSA signatures are large (up to ~50 KB). Allow 64 KB certs by default
 * when SLH-DSA is enabled so the cert+TBS+signature comfortably fits. */
#define NOXTLS_MAX_CERT_SIZE 65536U
#elif NOXTLS_FEATURE_ML_DSA
/* ML-DSA-87 signatures are ~4.6 KB; combined with public-key (~2.6 KB) and TBS
 * fields, 32 KB headroom is plenty. */
#define NOXTLS_MAX_CERT_SIZE 32768U
#else
#define NOXTLS_MAX_CERT_SIZE 16384U
#endif
#endif

/** Maximum certificate-chain traversal depth for trust verification.
 *  Used by X.509 trust-chain walking to cap issuer hops and prevent
 *  unbounded loops in malformed or adversarial chains.
 *  Default: 16.
 */
#ifndef NOXTLS_MAX_CERT_CHAIN_DEPTH
#define NOXTLS_MAX_CERT_CHAIN_DEPTH 16
#endif

/** Certificate slots added per chain growth step. A chain allocates nothing at
 * init; the first add allocates this many slots and later adds grow the slot
 * array linearly by the same step (each slot is sizeof(x509_certificate_t),
 * ~152 bytes on Cortex-M4; certificate DER is allocated separately). Use
 * noxtls_x509_certificate_chain_reserve() for a known count. This does not
 * limit verification depth.
 */
#ifndef NOXTLS_X509_CHAIN_INITIAL_CAPACITY
#define NOXTLS_X509_CHAIN_INITIAL_CAPACITY 1U
#endif

/** Keep the parsed peer certificate (x509_certificate_t) for the whole connection.
 *  0 (default): the parsed view of the peer leaf is released as soon as the
 *    handshake no longer needs it (TLS 1.3 client: after CertificateVerify and the
 *    hostname check; TLS 1.2 client: after ClientKeyExchange; TLS 1.2/1.3 server:
 *    after the client CertificateVerify). The peer DER stays available
 *    (noxtls_tls_connection_get_peer_certificate(), tls-server-end-point channel
 *    binding); noxtls_tls12_get_client_certificate() returns
 *    NOXTLS_RETURN_NOT_SUPPORTED (DER still returned) when the parsed certificate
 *    is requested - parse the DER with noxtls_x509_certificate_parse_der_nocopy().
 *  1: retain the parsed certificate until the context is freed (previous behaviour).
 */
#ifndef NOXTLS_TLS_RETAIN_PEER_CERT
#define NOXTLS_TLS_RETAIN_PEER_CERT 0
#endif

/* ============================================================================
 * RSA Key Generation Configuration
 * ============================================================================
 */

/* NOXTLS_RSA_MAX_PRIME_ATTEMPTS
 * 
 * Maximum number of attempts to generate a prime number before giving up.
 * 
 * With aggressive filtering (wheel + large small-prime table), the search
 * space is reduced but candidate density can still vary significantly.
 * Use a higher limit to avoid spurious failures on unlucky sequences.
 * 
 * Default: 50000 attempts
 */
#ifndef NOXTLS_RSA_MAX_PRIME_ATTEMPTS
#define NOXTLS_RSA_MAX_PRIME_ATTEMPTS 50000U
#endif

/* NOXTLS_RSA_MILLER_RABIN_ITERATIONS_SMALL
 * 
 * Number of Miller-Rabin test iterations for "small" primes (<= 512 bits).
 * 
 * Security: 40 random-witness rounds (FIPS 186-5 Table B.1 compliant, <= 2^-80
 * worst-case and < 2^-112 for random 512-bit candidates).
 * 
 * Default: 40 iterations
 */
#ifndef NOXTLS_RSA_MILLER_RABIN_ITERATIONS_SMALL
#define NOXTLS_RSA_MILLER_RABIN_ITERATIONS_SMALL 40U
#endif

/* NOXTLS_RSA_MILLER_RABIN_ITERATIONS_LARGE
 * 
 * Number of Miller-Rabin test iterations for "large" primes (> 512 bits).
 * 
 * Security: 40 random-witness rounds (FIPS 186-5 Table B.1 compliant, < 2^-150
 * for random >= 1024-bit candidates).
 * 
 * Default: 40 iterations
 */
#ifndef NOXTLS_RSA_MILLER_RABIN_ITERATIONS_LARGE
#define NOXTLS_RSA_MILLER_RABIN_ITERATIONS_LARGE 40U
#endif

/* NOXTLS_RSA_MILLER_RABIN_SMALL_THRESHOLD_BITS
 * 
 * Prime size threshold (in bits) for determining "small" vs "large" primes.
 * Primes <= this size use NOXTLS_RSA_MILLER_RABIN_ITERATIONS_SMALL.
 * Primes > this size use NOXTLS_RSA_MILLER_RABIN_ITERATIONS_LARGE.
 * 
 * Default: 512 bits
 */
#ifndef NOXTLS_RSA_MILLER_RABIN_SMALL_THRESHOLD_BITS
#define NOXTLS_RSA_MILLER_RABIN_SMALL_THRESHOLD_BITS 512U
#endif

/* NOXTLS_RSA_ENABLE_QUICK_DIVISIBILITY_TEST
 * 
 * Enable/disable quick divisibility test before expensive Miller-Rabin test.
 * When enabled, candidates are first tested for divisibility by small primes
 * (3, 5, 7, 11, 13, 17, 19, 23, 29, 31) to quickly filter out composites.
 * 
 * This significantly speeds up prime generation by avoiding expensive
 * Miller-Rabin tests on obviously composite numbers.
 * 
 * Default: 1 (enabled)
 */
#ifndef NOXTLS_RSA_ENABLE_QUICK_DIVISIBILITY_TEST
#define NOXTLS_RSA_ENABLE_QUICK_DIVISIBILITY_TEST 1
#endif

/* NOXTLS_RSA_DEBUG_PROGRESS_INTERVAL
 * 
 * Interval (in attempts) for printing progress messages during prime generation.
 * Set to 0 to disable progress messages.
 * 
 * Default: 100 (print every 100 attempts)
 */
#ifndef NOXTLS_RSA_DEBUG_PROGRESS_INTERVAL
#define NOXTLS_RSA_DEBUG_PROGRESS_INTERVAL 100U
#endif

/* NOXTLS_RSA_DEBUG_PRIMALITY_CHECK_INTERVAL
 * 
 * Interval (in attempts) for printing messages when checking primality
 * (after quick divisibility test passes).
 * Set to 0 to disable these messages.
 * 
 * Default: 50 (print every 50 attempts)
 */
#ifndef NOXTLS_RSA_DEBUG_PRIMALITY_CHECK_INTERVAL
#define NOXTLS_RSA_DEBUG_PRIMALITY_CHECK_INTERVAL 50U
#endif

/* NOXTLS_RSA_DEBUG_REJECTED_CANDIDATE_INTERVAL
 * 
 * Interval (in attempts) for printing debug info about rejected candidates.
 * Only prints for the first 500 attempts to avoid spam.
 * Set to 0 to disable rejected candidate debug output.
 * 
 * Default: 100 (print every 100 attempts, up to 500 attempts)
 */
#ifndef NOXTLS_RSA_DEBUG_REJECTED_CANDIDATE_INTERVAL
#define NOXTLS_RSA_DEBUG_REJECTED_CANDIDATE_INTERVAL 100U
#endif

/* NOXTLS_RSA_DEBUG_REJECTED_CANDIDATE_MAX_ATTEMPTS
 * 
 * Maximum number of attempts for which to print rejected candidate debug info.
 * After this many attempts, rejected candidate debug output is disabled.
 * 
 * Default: 500 attempts
 */
#ifndef NOXTLS_RSA_DEBUG_REJECTED_CANDIDATE_MAX_ATTEMPTS
#define NOXTLS_RSA_DEBUG_REJECTED_CANDIDATE_MAX_ATTEMPTS 500U
#endif

/* NOXTLS_BN_MONT_WINDOW_BITS
 *
 * Window width W (bits) of the constant-time Montgomery exponentiation used for
 * secret exponents (RSA private key / CRT halves, DH, DSA signing). Its table
 * holds 2^W residues of the modulus size: 2^W * 128 B for an RSA-2048 CRT half,
 * 2^W * 256 B for DH-2048 or non-CRT RSA-2048. Smaller W saves RAM, larger W
 * saves multiplications (1024-bit exponent: W=2 +19%, W=3 +6%, W=5 -3% vs W=4).
 * Public exponents (RSA e) use a table-free path and are not affected.
 * Range: 1..6.
 *
 * Default: 4 (16-entry table)
 */
#ifndef NOXTLS_BN_MONT_WINDOW_BITS
#define NOXTLS_BN_MONT_WINDOW_BITS 4U
#endif

/* ============================================================================
 * ECC Point Multiplication Configuration
 * ============================================================================
 */

/* NOXTLS_FEATURE_THREADING
 *
 * Library-wide locking of process-global state (session and ticket caches, trust
 * store, ECC caches, opaque keys, shared DRBG, static allocators) through the
 * operations installed with noxtls_threading_set_ops(); see
 * noxtls-lib/common/noxtls_threading.h.
 *
 * NOXTLS_THREADING_PTHREAD / NOXTLS_THREADING_WIN32 build the POSIX threads or
 * Win32 adapter. NOXTLS_THREADING_TRUST_STORE_SLOTS is the number of global
 * trust store verifications that may run in parallel.
 *
 * Default: 0 (no locks, no code added)
 */
#ifndef NOXTLS_FEATURE_THREADING
#define NOXTLS_FEATURE_THREADING 0
#endif
#ifndef NOXTLS_THREADING_PTHREAD
#define NOXTLS_THREADING_PTHREAD 0
#endif
#ifndef NOXTLS_THREADING_WIN32
#define NOXTLS_THREADING_WIN32 0
#endif
#ifndef NOXTLS_THREADING_TRUST_STORE_SLOTS
#define NOXTLS_THREADING_TRUST_STORE_SLOTS 4U
#endif

/* NOXTLS_TIME_NO_LIBC
 *
 * When 1, the library never calls time() or clock(); wall-clock time comes only
 * from the function installed with noxtls_platform_set_time() and is unavailable
 * (certificate validity checks fail) until one is installed. Use with
 * NOXTLS_HAVE_TIME=1 on targets that have a clock but no usable libc time().
 *
 * Default: 0 (libc time() when NOXTLS_HAVE_TIME is 1)
 */
#ifndef NOXTLS_TIME_NO_LIBC
#define NOXTLS_TIME_NO_LIBC 0
#endif

/* NOXTLS_ECC_POINT_MUL_WINDOW_SIZE
 *
 * Log2 of the precomputation table size for windowed scalar multiplication.
 * Table has 2^W Jacobian points; larger W = fewer point ops, more RAM.
 * Uses 4 for P-256 (good tradeoff). Use 0 to disable windowing (Montgomery ladder only).
 *
 * Default: 4 (table of 16 points)
 */
#ifndef NOXTLS_ECC_POINT_MUL_WINDOW_SIZE
#define NOXTLS_ECC_POINT_MUL_WINDOW_SIZE 4
#endif

/* NOXTLS_ECC_FIXED_POINT_OPTIM
 *
 * When 1, cache precomputed multiples of the curve generator G and reuse for
 * repeated k*G (ECDSA sign, key gen, ECDHE). Speeds up fixed-base multiplications.
 *
 * Default: 1 (enabled)
 */
#ifndef NOXTLS_ECC_FIXED_POINT_OPTIM
#define NOXTLS_ECC_FIXED_POINT_OPTIM 1
#endif

/* NOXTLS_ECC_GLOBAL_PRECOMPUTE_CACHE
 *
 * When 1, keep a process-global precompute table for repeated fixed-base ECC
 * scalar multiplication (generator G of curves without a read-only table) and
 * the last P-256 joint verification table, keyed by curve id. This speeds up
 * repeated operations at the cost of retained heap.
 *
 * Tradeoffs:
 * - Retains allocator-backed tables (1-4 KB per curve) after first use.
 * - Shared mutable cache state is locked only with NOXTLS_FEATURE_THREADING
 *   (ECC operations that use the cache then run one at a time); otherwise
 *   multi-threaded users must serialize ECC use externally.
 *
 * Default: 0 (no retained tables; P-256 uses NOXTLS_ECC_P256_FLASH_PRECOMPUTE)
 */
#ifndef NOXTLS_ECC_GLOBAL_PRECOMPUTE_CACHE
#define NOXTLS_ECC_GLOBAL_PRECOMPUTE_CACHE 0
#endif

/* NOXTLS_ECC_P256_FLASH_PRECOMPUTE
 *
 * When 1, use a compact, compile-time P-256 generator comb table from
 * read-only storage instead of building the fixed-base table on the heap.
 * Embedded linkers normally place the const table in flash/ROM. This adds
 * approximately 2 KiB of read-only data, removes the per-operation table
 * build and its heap, and is as fast as or faster than the heap table.
 *
 * Default: 1 (read-only generator table)
 */
#ifndef NOXTLS_ECC_P256_FLASH_PRECOMPUTE
#define NOXTLS_ECC_P256_FLASH_PRECOMPUTE 1
#endif

/* NOXTLS_ECC_P256_LOW_RAM_VERIFY
 *
 * When 1, P-256 two-scalar multiplication with G as one point uses the
 * flash generator table plus a compact 8-entry runtime table for the public
 * point instead of the 64-entry joint verification table. Requires
 * NOXTLS_ECC_P256_FLASH_PRECOMPUTE.
 *
 * Default: NOXTLS_ECC_P256_FLASH_PRECOMPUTE (1: low-RAM verification, measured
 * as fast as the joint table)
 */
#ifndef NOXTLS_ECC_P256_LOW_RAM_VERIFY
#define NOXTLS_ECC_P256_LOW_RAM_VERIFY NOXTLS_ECC_P256_FLASH_PRECOMPUTE
#endif

/* NOXTLS_ECC_P256_FAST
 *
 * When 1, secp256r1 scalar multiplication (key generation, ECDH, ECDSA) runs
 * on dedicated 32-bit limb arithmetic, like NOXTLS_ECC_P384_FAST: constant-time
 * signed 5-bit windows for secret scalars, a fixed-base comb over a read-only
 * generator table (NOXTLS_ECC_P256_FLASH_PRECOMPUTE, NOXTLS_ECC_P256_COMB_WIDTH)
 * and an interleaved wNAF double multiplication for signature verification
 * (public inputs). Uses about 3 KiB of stack per operation and no heap. 0 keeps
 * the previous byte-oriented code.
 *
 * Default: 1
 */
#ifndef NOXTLS_ECC_P256_FAST
#define NOXTLS_ECC_P256_FAST 1
#endif

/* NOXTLS_ECC_P256_COMB_WIDTH
 *
 * Width of the secp256r1 generator comb table of NOXTLS_ECC_P256_FAST: 6
 * (63 points, 4032 bytes, 43 columns), 5 (31 points, 1984 bytes, 52 columns)
 * or 4 (15 points, 960 bytes, 64 columns). One doubling and one addition per
 * column in a fixed-base multiplication. Key generation on a Cortex-M33 is
 * 6 % faster with 6 and 12 % slower with 4 than with 5.
 *
 * Default: 5
 */
#ifndef NOXTLS_ECC_P256_COMB_WIDTH
#define NOXTLS_ECC_P256_COMB_WIDTH 5
#endif

/* NOXTLS_ECC_P256_ASM
 *
 * As NOXTLS_ECC_P384_ASM, for the secp256r1 limb arithmetic.
 *
 * Default: 1
 */
#ifndef NOXTLS_ECC_P256_ASM
#define NOXTLS_ECC_P256_ASM 1
#endif

/* NOXTLS_ECC_P384_FAST
 *
 * When 1, secp384r1 scalar multiplication (key generation, ECDH, ECDSA) runs
 * on dedicated 32-bit limb arithmetic: constant-time signed 5-bit windows for
 * secret scalars and an interleaved wNAF double multiplication for signature
 * verification (public inputs). Uses about 4 KiB of stack per operation and
 * no heap. 0 keeps the generic windowed code (several times slower).
 *
 * Default: 1
 */
#ifndef NOXTLS_ECC_P384_FAST
#define NOXTLS_ECC_P384_FAST 1
#endif

/* NOXTLS_ECC_P384_FLASH_PRECOMPUTE
 *
 * When 1 (with NOXTLS_ECC_P384_FAST), multiples of the secp384r1 generator
 * come from a compile-time comb table in read-only storage (flash/ROM on
 * embedded targets): key generation and ECDSA signing take about a third of
 * a variable-base multiplication, and verification needs no table for G.
 * Size: see NOXTLS_ECC_P384_COMB_WIDTH. 0 saves the table.
 *
 * Default: 1 (read-only generator table)
 */
#ifndef NOXTLS_ECC_P384_FLASH_PRECOMPUTE
#define NOXTLS_ECC_P384_FLASH_PRECOMPUTE 1
#endif

/* NOXTLS_ECC_P384_COMB_WIDTH
 *
 * Width of the secp384r1 generator comb table: 6 (63 points, 6048 bytes,
 * 64 doublings and additions per fixed-base multiplication) or 4 (15 points,
 * 1440 bytes, 96 doublings and additions).
 *
 * Default: 6
 */
#ifndef NOXTLS_ECC_P384_COMB_WIDTH
#define NOXTLS_ECC_P384_COMB_WIDTH 6
#endif

/* NOXTLS_ECC_P384_ASM
 *
 * When 1, the secp384r1 limb multiplication uses the UMAAL instruction where
 * the compiler targets a core that has it (GCC/Clang, 32-bit Arm with the DSP
 * extension: Cortex-M4/M7/M33/M55 and the A/R profiles). Other targets always
 * use the portable C code. 0 forces the portable code.
 *
 * Default: 1
 */
#ifndef NOXTLS_ECC_P384_ASM
#define NOXTLS_ECC_P384_ASM 1
#endif

/* NOXTLS_ECC_ENABLE_<curve>
 *
 * Per-curve enables for the short Weierstrass curves (ECC, ECDSA, ECDH).
 * A disabled curve is rejected by noxtls_ecc_curve_init()/noxtls_ecc_key_init()
 * (NOXTLS_RETURN_FAILED) and its constants are not linked. ECC_MAX_KEY_SIZE,
 * the coordinate array size of ecc_point_t / ecc_jpoint_t / ecdsa_signature_t,
 * is derived from the largest enabled curve: 66 with P-521, 64 with
 * brainpoolP512r1, 48 with P-384/brainpoolP384r1, 32 for 256-bit curves only.
 * A P-256-only build (all others 0) shrinks ecc_point_t 136 -> 68 bytes and
 * the ECC stack/heap accordingly. All translation units must see the same
 * values (set them here or with -D for the whole build).
 *
 * Default: 1 for every curve (unchanged curve support)
 */
#ifndef NOXTLS_ECC_ENABLE_SECP192R1
#define NOXTLS_ECC_ENABLE_SECP192R1 1
#endif
#ifndef NOXTLS_ECC_ENABLE_SECP224R1
#define NOXTLS_ECC_ENABLE_SECP224R1 1
#endif
#ifndef NOXTLS_ECC_ENABLE_SECP256R1
#define NOXTLS_ECC_ENABLE_SECP256R1 1
#endif
#ifndef NOXTLS_ECC_ENABLE_SECP384R1
#define NOXTLS_ECC_ENABLE_SECP384R1 1
#endif
#ifndef NOXTLS_ECC_ENABLE_SECP521R1
#define NOXTLS_ECC_ENABLE_SECP521R1 1
#endif
#ifndef NOXTLS_ECC_ENABLE_BP256R1
#define NOXTLS_ECC_ENABLE_BP256R1 1
#endif
#ifndef NOXTLS_ECC_ENABLE_BP384R1
#define NOXTLS_ECC_ENABLE_BP384R1 1
#endif
#ifndef NOXTLS_ECC_ENABLE_BP512R1
#define NOXTLS_ECC_ENABLE_BP512R1 1
#endif
#ifndef NOXTLS_ECC_ENABLE_SECP192K1
#define NOXTLS_ECC_ENABLE_SECP192K1 1
#endif
#ifndef NOXTLS_ECC_ENABLE_SECP224K1
#define NOXTLS_ECC_ENABLE_SECP224K1 1
#endif
#ifndef NOXTLS_ECC_ENABLE_SECP256K1
#define NOXTLS_ECC_ENABLE_SECP256K1 1
#endif

/* NOXTLS_ECC_STATUS_WORDS
 *
 * When 1, ECC key generation/initialization and ECDSA signing record their last
 * return code and stage in the volatile PTS status words
 * (noxtls_ecc_keygen_last_*, noxtls_ecc_keyinit_last_*, noxtls_ecdsa_sign_last_*;
 * control flow only, never key material). 0 removes the words (36 bytes of
 * RAM); code that reads them must then not be built.
 *
 * Default: 1 (status words kept for existing integrations)
 */
#ifndef NOXTLS_ECC_STATUS_WORDS
#define NOXTLS_ECC_STATUS_WORDS 1
#endif

/* NOXTLS_ECDSA_NONCE_MODE
 *
 * Nonce used by noxtls_ecdsa_sign() / noxtls_ecdsa_sign_digest() in software:
 * NOXTLS_ECDSA_NONCE_RANDOM (DRBG output only), NOXTLS_ECDSA_NONCE_DETERMINISTIC
 * (RFC 6979) or NOXTLS_ECDSA_NONCE_HEDGED (RFC 6979 with fresh random bytes mixed
 * in, draft-irtf-cfrg-det-sigs-with-noise). Hedged is the recommended setting: a
 * weak or repeating RNG cannot repeat a nonce across messages, and the added
 * randomness keeps the fault and side-channel resistance that a purely
 * deterministic nonce gives up. Hardware signers keep their own nonce source.
 * DETERMINISTIC and HEDGED require NOXTLS_FEATURE_HMAC_DRBG=1.
 * Default: HEDGED when NOXTLS_FEATURE_HMAC_DRBG=1, else RANDOM.
 */
#define NOXTLS_ECDSA_NONCE_RANDOM        0U
#define NOXTLS_ECDSA_NONCE_DETERMINISTIC 1U
#define NOXTLS_ECDSA_NONCE_HEDGED        2U
#ifndef NOXTLS_ECDSA_NONCE_MODE
#if NOXTLS_FEATURE_HMAC_DRBG
#define NOXTLS_ECDSA_NONCE_MODE NOXTLS_ECDSA_NONCE_HEDGED
#else
#define NOXTLS_ECDSA_NONCE_MODE NOXTLS_ECDSA_NONCE_RANDOM
#endif
#endif

/* NOXTLS_ECC_RANDOMIZE_COORDINATES
 *
 * When 1, software scalar multiplication with a secret scalar starts from a
 * randomized Jacobian representation (Coron's third countermeasure), so the
 * intermediate field values differ between executions with the same scalar and
 * point. Each such multiplication draws one field element from the PKC DRBG and
 * fails when the DRBG fails. Multiplications in signature verification are not
 * affected.
 * Default: 0 with NOXTLS_SIDECHANNEL_PROFILE_PERFORMANCE, 1 otherwise;
 * NOXTLS_SIDECHANNEL_PROFILE_CONSTANT_TIME_STRICT requires 1.
 */
#ifndef NOXTLS_ECC_RANDOMIZE_COORDINATES
#if defined(NOXTLS_SIDECHANNEL_PROFILE_PERFORMANCE)
#define NOXTLS_ECC_RANDOMIZE_COORDINATES 0
#else
#define NOXTLS_ECC_RANDOMIZE_COORDINATES 1
#endif
#endif

/* NOXTLS_FEATURE_ECC_POINT_COMPRESSION
 *
 * When 1, noxtls_ecc_point_decode() / noxtls_ecc_key_import_public() accept SEC1
 * compressed points (0x02 / 0x03) and noxtls_ecc_point_encode() can produce them.
 * Prereq: NOXTLS_FEATURE_ECC=1. Default: 0.
 */
#ifndef NOXTLS_FEATURE_ECC_POINT_COMPRESSION
#define NOXTLS_FEATURE_ECC_POINT_COMPRESSION 0
#endif

/* NOXTLS_FEATURE_ECC_RESTARTABLE
 *
 * When 1, adds noxtls_ecdsa_sign_restartable(), noxtls_ecdsa_verify_restartable()
 * and noxtls_ecdh_compute_shared_secret_restartable(), which return
 * NOXTLS_RETURN_IN_PROGRESS after a caller-chosen number of ladder steps.
 * Prereq: NOXTLS_FEATURE_ECC=1. Default: 0.
 */
#ifndef NOXTLS_FEATURE_ECC_RESTARTABLE
#define NOXTLS_FEATURE_ECC_RESTARTABLE 0
#endif

/* NOXTLS_ECDSA_SIGN_SELF_VERIFY
 *
 * When 1, ECDSA signing immediately verifies the produced signature before
 * returning it. This hardens signing against local fault/glitch attacks but
 * materially reduces signing throughput.
 *
 * Default: 0 (disabled)
 */
#ifndef NOXTLS_ECDSA_SIGN_SELF_VERIFY
#define NOXTLS_ECDSA_SIGN_SELF_VERIFY 0
#endif

/* ============================================================================
 * Observability integration
 * ============================================================================
 */

/* Optional NoxSight integration for structured TLS diagnostics.
 * Default is disabled so existing builds are unchanged unless explicitly enabled.
 */
#ifndef NOXTLS_CFG_ENABLE_NOXSIGHT
#define NOXTLS_CFG_ENABLE_NOXSIGHT 0
#endif

#endif /* NOXTLS_CONFIG_H_ */

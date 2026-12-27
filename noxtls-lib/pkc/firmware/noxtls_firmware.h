/****************************************************************************
 * CNSA 2.0 firmware manifest verification and boot authorization.
 *
 * The API deliberately covers verification only. Firmware key provisioning,
 * update staging, monotonic storage and transfer of control are platform
 * responsibilities; see applications/firmware_secure_boot/README.md.
 ****************************************************************************/

#ifndef NOXTLS_FIRMWARE_H_
#define NOXTLS_FIRMWARE_H_

#include <stdint.h>
#include "noxtls_common.h"
#include "mdigest/sha512/noxtls_sha512.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NOXTLS_FW_ID_LEN                 16U
#define NOXTLS_FW_MANIFEST_LEN           112U
#define NOXTLS_FW_IMAGE_DIGEST_LEN       48U
#define NOXTLS_FW_MLDSA_WORKSPACE_LEN    11264U

/* These codes are part of the signed manifest format.  The named unsupported
 * algorithms are reserved so policy failures are explicit and testable. */
#define NOXTLS_FW_ALG_ML_DSA_87          1U
#define NOXTLS_FW_ALG_LMS                2U
#define NOXTLS_FW_ALG_XMSS                3U
#define NOXTLS_FW_ALG_HSS                 4U /* rejected: multi-tree */
#define NOXTLS_FW_ALG_XMSS_MT             5U /* rejected: multi-tree */
#define NOXTLS_FW_ALG_SLH_DSA             6U /* not in this firmware policy */

typedef struct
{
    uint8_t algorithm;
    uint32_t parameter;
    uint32_t parameter2; /* LM-OTS type for LMS; zero for ML-DSA and XMSS. */
    uint8_t product_id[NOXTLS_FW_ID_LEN];
    uint8_t component_id[NOXTLS_FW_ID_LEN];
    uint64_t security_version;
    uint32_t image_length;
    uint8_t image_sha384[NOXTLS_FW_IMAGE_DIGEST_LEN];
} noxtls_firmware_manifest_t;

typedef uint32_t noxtls_firmware_verify_state_t;
#define NOXTLS_FW_STATE_EMPTY             ((noxtls_firmware_verify_state_t)0U)
#define NOXTLS_FW_STATE_RECEIVING         ((noxtls_firmware_verify_state_t)1U)
#define NOXTLS_FW_STATE_IMAGE_VERIFIED    ((noxtls_firmware_verify_state_t)2U)
#define NOXTLS_FW_STATE_BOOT_AUTHORIZED   ((noxtls_firmware_verify_state_t)3U)
#define NOXTLS_FW_STATE_FAILED            ((noxtls_firmware_verify_state_t)4U)

typedef struct
{
    noxtls_sha512_ctx_t image_hash;
    noxtls_firmware_manifest_t manifest;
    uint64_t bytes_received;
    noxtls_firmware_verify_state_t state;
} noxtls_firmware_verify_ctx_t;

/* The first callback returns the secure monotonic floor. The second callback
 * must atomically compare the durable value with expected_floor, then commit
 * desired_floor if it is larger (or succeed without a write if equal). A
 * compare mismatch, torn write, unavailable counter, or storage error fails
 * closed. The callback must return SUCCESS only after durable commitment. */
typedef noxtls_return_t (*noxtls_firmware_svn_read_fn)(void *user,
                                                       uint64_t *floor_out);
typedef noxtls_return_t (*noxtls_firmware_svn_compare_advance_fn)(void *user,
                                                                 uint64_t expected_floor,
                                                                 uint64_t desired_floor);

/**
 * @brief Encode a manifest into its fixed, big-endian 112-byte canonical signed form.
 *
 * @details The encoded bytes are what the firmware signature covers. The layout is a wire format,
 * not a C structure dump.
 * @param[in] manifest Manifest to encode. image_length must be non-zero and product_id and
 *            component_id must not be all zero.
 * @param[out] wire Receives NOXTLS_FW_MANIFEST_LEN (112) bytes. Caller-allocated.
 * @param[in] wire_cap Capacity of wire in bytes, at least NOXTLS_FW_MANIFEST_LEN.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers.
 *         NOXTLS_RETURN_INVALID_PARAM if wire_cap is too small or the manifest has a zero image
 *         length or an all-zero identifier.
 */
noxtls_return_t noxtls_firmware_manifest_encode(const noxtls_firmware_manifest_t *manifest,
                                                uint8_t *wire,
                                                uint32_t wire_cap);

/**
 * @brief Decode exactly one canonical signed manifest.
 *
 * @details Rejects a wrong domain tag, an unknown format version and non-zero reserved bytes.
 * Decoding does not authenticate anything: pass the result to noxtls_firmware_verify_init().
 * @param[out] manifest Receives the decoded fields. Caller-allocated.
 * @param[in] wire Encoded manifest.
 * @param[in] wire_len Length of wire in bytes. Must equal NOXTLS_FW_MANIFEST_LEN (112).
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers.
 *         NOXTLS_RETURN_INVALID_PARAM for a wrong length. NOXTLS_RETURN_BAD_DATA for a malformed
 *         manifest.
 */
noxtls_return_t noxtls_firmware_manifest_decode(noxtls_firmware_manifest_t *manifest,
                                                const uint8_t *wire,
                                                uint32_t wire_len);

/**
 * @brief Check a manifest against the local CNSA firmware allow-list before expensive verification.
 *
 * @details Accepts NOXTLS_FW_ALG_ML_DSA_87, and bare (single-tree) NOXTLS_FW_ALG_LMS and
 * NOXTLS_FW_ALG_XMSS with SP 800-208 parameter sets, each only when the matching algorithm is
 * enabled in the build. Key and signature sizes must match the parameter set exactly. HSS,
 * XMSS-MT and SLH-DSA are rejected.
 * @param[in] manifest Decoded manifest.
 * @param[in] public_key Trusted verification key in the encoding of the algorithm.
 * @param[in] public_key_len Length of public_key in bytes.
 * @param[in] signature_len Length of the manifest signature in bytes.
 * @return NOXTLS_RETURN_SUCCESS if the package is acceptable. NOXTLS_RETURN_NULL for NULL
 *         pointers. NOXTLS_RETURN_INVALID_PARAM for a zero image length, signature length or key
 *         length. NOXTLS_RETURN_NOT_SUPPORTED for an algorithm, parameter set or size outside the
 *         policy or not built in.
 */
noxtls_return_t noxtls_firmware_policy_check(const noxtls_firmware_manifest_t *manifest,
                                             const uint8_t *public_key,
                                             uint32_t public_key_len,
                                             uint32_t signature_len);

/**
 * @brief Verify the manifest signature and start streaming verification of the image.
 *
 * @details Compares the manifest identities with the expected ones, runs
 * noxtls_firmware_policy_check(), verifies the signature over the canonical manifest encoding,
 * and starts the SHA-384 computation of the image. On success the context state is
 * NOXTLS_FW_STATE_RECEIVING. On any failure it is NOXTLS_FW_STATE_FAILED.
 * @param[out] ctx Verification context. Caller-allocated. Any previous content is overwritten.
 * @param[in] manifest Decoded manifest. Copied into the context.
 * @param[in] expected_product_id Product identity from trusted platform configuration,
 *            NOXTLS_FW_ID_LEN (16) bytes. Must not come from the package.
 * @param[in] expected_component_id Component identity from trusted platform configuration,
 *            NOXTLS_FW_ID_LEN (16) bytes.
 * @param[in] public_key Trusted verification key. Not retained.
 * @param[in] public_key_len Length of public_key in bytes.
 * @param[in] signature Signature over the 112-byte canonical manifest. Not retained.
 * @param[in] signature_len Length of signature in bytes.
 * @param[in] mldsa_workspace Scratch memory for ML-DSA-87: NOXTLS_FW_MLDSA_WORKSPACE_LEN (11264)
 *            bytes, 4-byte aligned, caller-owned. May be NULL for LMS and XMSS.
 * @param[in] mldsa_workspace_len Size of mldsa_workspace in bytes.
 * @return NOXTLS_RETURN_SUCCESS if the manifest is authentic and acceptable. NOXTLS_RETURN_NULL
 *         for NULL pointers. NOXTLS_RETURN_FAILED for an identity mismatch or an invalid
 *         signature. Otherwise the encode, policy or signature verification error.
 */
noxtls_return_t noxtls_firmware_verify_init(noxtls_firmware_verify_ctx_t *ctx,
                                            const noxtls_firmware_manifest_t *manifest,
                                            const uint8_t expected_product_id[NOXTLS_FW_ID_LEN],
                                            const uint8_t expected_component_id[NOXTLS_FW_ID_LEN],
                                            const uint8_t *public_key,
                                            uint32_t public_key_len,
                                            const uint8_t *signature,
                                            uint32_t signature_len,
                                            void *mldsa_workspace,
                                            uint32_t mldsa_workspace_len);

/**
 * @brief Feed the next image bytes, in order, to the image digest.
 *
 * @details The image can be read directly from staging flash in chunks of any size. Feeding more
 * bytes than manifest.image_length fails and moves the context to NOXTLS_FW_STATE_FAILED.
 * @param[in,out] ctx Context in state NOXTLS_FW_STATE_RECEIVING.
 * @param[in] data Image bytes. May be NULL only if data_len is 0.
 * @param[in] data_len Number of bytes. 0 is allowed and does nothing.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL or data is NULL with
 *         a non-zero length. NOXTLS_RETURN_FAILED if the context is not receiving.
 *         NOXTLS_RETURN_INVALID_PARAM if the image would exceed the manifest length. Otherwise
 *         the hash error.
 */
noxtls_return_t noxtls_firmware_verify_update(noxtls_firmware_verify_ctx_t *ctx,
                                              const uint8_t *data,
                                              uint32_t data_len);

/**
 * @brief Finish the image digest and compare it with the manifest in constant time.
 *
 * @details Success means only that the image is authentic (state NOXTLS_FW_STATE_IMAGE_VERIFIED).
 * Call noxtls_firmware_authorize_boot() before booting it.
 * @param[in,out] ctx Context that has received the whole image.
 * @return NOXTLS_RETURN_SUCCESS if the image matches. NOXTLS_RETURN_NULL if ctx is NULL.
 *         NOXTLS_RETURN_BAD_DATA if fewer bytes than manifest.image_length were fed.
 *         NOXTLS_RETURN_FAILED if the context is not receiving or the digest does not match.
 */
noxtls_return_t noxtls_firmware_verify_finish(noxtls_firmware_verify_ctx_t *ctx);

/**
 * @brief Enforce the anti-rollback floor and atomically advance it to the image security version.
 *
 * @details Reads the secure monotonic floor, rejects a manifest whose security_version is below
 * it, then asks the platform to compare-and-advance the floor to security_version. An equal
 * version is allowed so the active image can reboot. Boot only after this function returns
 * NOXTLS_RETURN_SUCCESS (state NOXTLS_FW_STATE_BOOT_AUTHORIZED).
 * @param[in,out] ctx Context in state NOXTLS_FW_STATE_IMAGE_VERIFIED.
 * @param[in] read_floor Callback that returns the durable floor. Must not be NULL.
 * @param[in] compare_advance Callback that atomically checks the stored value still equals
 *            expected_floor and durably commits desired_floor. It must return success only after
 *            the commit is durable. Must not be NULL.
 * @param[in] counter_user Opaque pointer passed to both callbacks. May be NULL.
 * @return NOXTLS_RETURN_SUCCESS if boot is authorized. NOXTLS_RETURN_NULL for NULL ctx or
 *         callbacks. NOXTLS_RETURN_FAILED if the image is not verified or its security version is
 *         below the floor. Otherwise the callback error.
 */
noxtls_return_t noxtls_firmware_authorize_boot(noxtls_firmware_verify_ctx_t *ctx,
                                               noxtls_firmware_svn_read_fn read_floor,
                                               noxtls_firmware_svn_compare_advance_fn compare_advance,
                                               void *counter_user);

/**
 * @brief Wipe a verification context after use.
 *
 * @param[in,out] ctx Context to wipe. May be NULL.
 */
void noxtls_firmware_verify_clear(noxtls_firmware_verify_ctx_t *ctx);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_FIRMWARE_H_ */

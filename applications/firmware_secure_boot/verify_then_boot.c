/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* This file is part of the NoxTLS Library.
*
* Alternatively, this file may be used under the terms of a
* commercial license from Argenox Technologies LLC.
*
* See the LICENSE file in the project root for full details.
* CONTACT: info@argenox.com
*
* File:    verify_then_boot.c
* Summary: Firmware verify-then-boot reference implementation.
*
*****************************************************************************/

#include "noxtls_config.h"
#include "verify_then_boot.h"

#include "common/noxtls_ct.h"

#define FW_BOOT_IO_CHUNK 512U

noxtls_return_t noxtls_fw_verify_then_boot(const noxtls_firmware_manifest_t *manifest,
                                           const uint8_t expected_product_id[NOXTLS_FW_ID_LEN],
                                           const uint8_t expected_component_id[NOXTLS_FW_ID_LEN],
                                           const uint8_t *public_key,
                                           uint32_t public_key_len,
                                           const uint8_t *signature,
                                           uint32_t signature_len,
                                           void *mldsa_workspace,
                                           uint32_t mldsa_workspace_len,
                                           noxtls_fw_image_read_fn read_image,
                                           void *image_user,
                                           noxtls_firmware_svn_read_fn read_floor,
                                           noxtls_firmware_svn_compare_advance_fn compare_advance,
                                           void *counter_user,
                                           noxtls_fw_boot_fn boot,
                                           void *boot_user)
{
    noxtls_firmware_verify_ctx_t verify;
    uint8_t chunk[FW_BOOT_IO_CHUNK];
    uint32_t offset = 0U;
    noxtls_return_t rc;

    if((manifest == NULL) || (read_image == NULL) || (read_floor == NULL) ||
       (compare_advance == NULL) || (boot == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    noxtls_secure_zero(&verify, sizeof(verify));
    rc = noxtls_firmware_verify_init(&verify, manifest,
                                     expected_product_id, expected_component_id,
                                     public_key, public_key_len, signature, signature_len,
                                     mldsa_workspace, mldsa_workspace_len);
    while((rc == NOXTLS_RETURN_SUCCESS) && (offset < manifest->image_length)) {
        uint32_t request_len = manifest->image_length - offset;
        uint32_t received = 0U;
        if(request_len > (uint32_t)sizeof(chunk)) {
            request_len = (uint32_t)sizeof(chunk);
        }
        rc = read_image(image_user, offset, chunk, request_len, &received);
        if((rc == NOXTLS_RETURN_SUCCESS) && ((received == 0U) || (received > request_len))) {
            rc = NOXTLS_RETURN_BAD_DATA;
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_firmware_verify_update(&verify, chunk, received);
            offset += received;
        }
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_firmware_verify_finish(&verify);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_firmware_authorize_boot(&verify, read_floor, compare_advance, counter_user);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = boot(boot_user, &verify.manifest);
    }
    noxtls_secure_zero(chunk, sizeof(chunk));
    noxtls_firmware_verify_clear(&verify);
    return rc;
}

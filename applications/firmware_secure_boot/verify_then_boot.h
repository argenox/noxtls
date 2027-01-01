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
* File:    verify_then_boot.h
* Summary: Firmware verify-then-boot reference interface.
*
*****************************************************************************/

#ifndef NOXTLS_FW_VERIFY_THEN_BOOT_H_
#define NOXTLS_FW_VERIFY_THEN_BOOT_H_

#include "pkc/firmware/noxtls_firmware.h"

/* A staged image reader must return an immutable view of the exact bytes that
 * will be booted. Return SUCCESS and 1..capacity bytes, or an error. */
typedef noxtls_return_t (*noxtls_fw_image_read_fn)(void *user,
                                                    uint32_t offset,
                                                    uint8_t *out,
                                                    uint32_t capacity,
                                                    uint32_t *read_len);

/* The platform handoff should not return on success on a real boot target. */
typedef noxtls_return_t (*noxtls_fw_boot_fn)(void *user,
                                             const noxtls_firmware_manifest_t *manifest);

/** Complete verify -> anti-rollback authorization -> boot handoff sequence. */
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
                                           void *boot_user);

#endif /* NOXTLS_FW_VERIFY_THEN_BOOT_H_ */

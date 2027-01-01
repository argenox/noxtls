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
* File:    noxtls_aead_common.c
* Summary: Helpers shared by the incremental AEAD modes
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */

#include <stddef.h>
#include "noxtls_aead_common.h"
#include "common/noxtls_ct.h"

noxtls_return_t noxtls_aead_sink_add(noxtls_aead_sink_t *sink, noxtls_aead_dir_t dir,
                                     uint8_t *out, uint32_t len)
{
    if ((sink == NULL) || (out == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if ((dir != NOXTLS_AEAD_DECRYPT) || (len == 0U)) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if (len > (UINT32_MAX - sink->len)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if (sink->base == NULL) {
        sink->base = out;
    } else if (out != &sink->base[sink->len]) {
        return NOXTLS_RETURN_INVALID_PARAM;
    } else {
        /* Contiguous with the previous output. */
    }
    sink->len += len;
    return NOXTLS_RETURN_SUCCESS;
}

void noxtls_aead_sink_wipe(noxtls_aead_sink_t *sink)
{
    if ((sink != NULL) && (sink->base != NULL)) {
        noxtls_secure_zero(sink->base, (size_t)sink->len);
        sink->base = NULL;
        sink->len = 0U;
    }
}

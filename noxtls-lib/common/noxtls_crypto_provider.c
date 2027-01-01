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
* File:    noxtls_crypto_provider.c
* Summary: Runtime hooks for symmetric operations, hashing and random numbers
*
*****************************************************************************/

#include <stddef.h>

#include "noxtls_crypto_provider.h"
#include "noxtls_config.h"

#if NOXTLS_FEATURE_CRYPTO_HOOKS

/* Written only by noxtls_crypto_set_hooks() during start-up (see the header). */
static noxtls_crypto_hooks_t s_crypto_hooks;

noxtls_return_t noxtls_crypto_set_hooks(const noxtls_crypto_hooks_t *hooks)
{
    static const noxtls_crypto_hooks_t none = { NULL, NULL, NULL, NULL, NULL, NULL, NULL };

    s_crypto_hooks = (hooks != NULL) ? *hooks : none;
    return NOXTLS_RETURN_SUCCESS;
}

const noxtls_crypto_hooks_t *noxtls_crypto_get_hooks(void)
{
    return &s_crypto_hooks;
}

#endif /* NOXTLS_FEATURE_CRYPTO_HOOKS */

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
* File:    noxtls_hqc192.c
* Summary: HQC-192 parameter-set backend instantiation.
*
*
*****************************************************************************/
#include "noxtls_config.h"

#if NOXTLS_FEATURE_HQC
#define NOXTLS_HQC_REF_LEVEL 192
#define NOXTLS_HQC_BACKEND noxtls_hqc192_backend
#include "noxtls_hqc_backend.inc"
#endif

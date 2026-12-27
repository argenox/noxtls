/* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial */
#ifndef HQC_CRYPTO_MEMSET_H
#define HQC_CRYPTO_MEMSET_H

#include "common/noxtls_ct.h"

#define memset_zero(ptr, len) noxtls_secure_zero((ptr), (len))
#endif

/* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial */
#include "noxtls_config.h"

#if NOXTLS_FEATURE_HQC
#define NOXTLS_HQC_REF_LEVEL 128
#define NOXTLS_HQC_BACKEND noxtls_hqc128_backend
#include "noxtls_hqc_backend.inc"
#endif

/* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial */
#ifndef NOXTLS_HQC_REF_PARAMETERS_H_
#define NOXTLS_HQC_REF_PARAMETERS_H_

#if NOXTLS_HQC_REF_LEVEL == 128
#include "hqc-1/parameters.h"
#elif NOXTLS_HQC_REF_LEVEL == 192
#include "hqc-3/parameters.h"
#elif NOXTLS_HQC_REF_LEVEL == 256
#include "hqc-5/parameters.h"
#else
#error Select an HQC parameter set before compiling the reference implementation.
#endif

#endif /* NOXTLS_HQC_REF_PARAMETERS_H_ */

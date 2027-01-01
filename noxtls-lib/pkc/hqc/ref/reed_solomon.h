/* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial */
#ifndef NOXTLS_HQC_REF_REED_SOLOMON_H_
#define NOXTLS_HQC_REF_REED_SOLOMON_H_

#if NOXTLS_HQC_REF_LEVEL == 128
#include "hqc-1/reed_solomon.h"
#elif NOXTLS_HQC_REF_LEVEL == 192
#include "hqc-3/reed_solomon.h"
#elif NOXTLS_HQC_REF_LEVEL == 256
#include "hqc-5/reed_solomon.h"
#endif

#endif /* NOXTLS_HQC_REF_REED_SOLOMON_H_ */

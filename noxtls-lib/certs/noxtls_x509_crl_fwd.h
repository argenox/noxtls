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
* File:    noxtls_x509_crl_fwd.h
* Summary: Forward declaration for X.509 CRL structure
*
*****************************************************************************/

#ifndef NOXTLS_X509_CRL_FWD_H_
#define NOXTLS_X509_CRL_FWD_H_

#ifdef __cplusplus
extern "C" {
#endif

struct noxtls_x509_crl;
#ifndef NOXTLS_X509_CRL_T_DEFINED
#define NOXTLS_X509_CRL_T_DEFINED
/** @brief Opaque X.509 Certificate Revocation List handle. */
typedef struct noxtls_x509_crl noxtls_x509_crl_t;
#endif

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_X509_CRL_FWD_H_ */

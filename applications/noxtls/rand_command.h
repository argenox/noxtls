/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
*
* This file is part of the NoxTLS Library.
*
* File:    rand_command.h
* Summary: NoxTLS CSPRNG random byte generator CLI command
*
*****************************************************************************/

#ifndef RAND_COMMAND_H_
#define RAND_COMMAND_H_

#include <stdint.h>

int noxtls_rand_command(int argc, uint8_t **argv);
void print_rand_usage(void);

#endif /* RAND_COMMAND_H_ */

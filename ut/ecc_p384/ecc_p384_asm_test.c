/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    ecc_p384_asm_test.c
* Summary: the secp384r1 limb assembly sees the caller's earlier stores
*
* p384f_lt_p() reads its operand through assembly. Without a memory clobber the
* compiler may treat stores to a local operand as dead and drop them, so the
* comparison reads whatever was on the stack. noxtls_ecc.c is compiled into this
* test to reach the static function. On hosts without the Arm assembly the same
* checks run on the portable code.
*****************************************************************************/

#include <stdint.h>
#include <stdio.h>

#include "noxtls_ecc.c"

/* ECC_P384_USE_FAST (noxtls_ecc.c) is 0 when the profile leaves secp384r1 out. */
#if NOXTLS_FEATURE_ECC && defined(ECC_P384_USE_FAST) && ECC_P384_USE_FAST
#if defined(__GNUC__) && !defined(__clang__)
#define ASM_TEST_NOINLINE __attribute__((noipa))
#elif defined(__GNUC__)
#define ASM_TEST_NOINLINE __attribute__((noinline))
#else
#define ASM_TEST_NOINLINE
#endif

/* The operand lives only in this frame and only the comparison reads it. */
static ASM_TEST_NOINLINE uint32_t lt_p_of_local(const uint32_t *in)
{
    uint32_t r[P384F_LIMBS];
    uint32_t i;

    for(i = 0U; i < P384F_LIMBS; i += 1U) {
        r[i] = in[i];
    }
    return p384f_lt_p(r);
}

int main(void)
{
    static uint32_t zero[P384F_LIMBS];
    static uint32_t ones[P384F_LIMBS];
    uint32_t i;
    int failed = 0;

    for(i = 0U; i < P384F_LIMBS; i += 1U) {
        ones[i] = 0xFFFFFFFFU;
    }
    /* Both answers from the same frame: stale stack words cannot give both. */
    if(lt_p_of_local(zero) != 0xFFFFFFFFU) {
        (void)printf("FAIL: 0 < p was not reported\n");
        failed = 1;
    }
    if(lt_p_of_local(ones) != 0U) {
        (void)printf("FAIL: 2^384 - 1 was reported below p\n");
        failed = 1;
    }
    if(failed == 0) {
        (void)printf("ecc_p384_asm: passed\n");
    }
    return failed;
}
#else
int main(void)
{
    (void)printf("ecc_p384_asm: no dedicated secp384r1 code in this build\n");
    return 0;
}
#endif

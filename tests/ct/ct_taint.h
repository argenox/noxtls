/*
 * Constant-time taint instrumentation helpers (TIMECOP / ctgrind pattern).
 *
 * When built with Valgrind headers (NOXTLS_CT_HAS_VALGRIND=1), CT_POISON marks
 * secret buffers as undefined via VALGRIND_MAKE_MEM_UNDEFINED so Valgrind's
 * memcheck engine detects any secret-dependent branch, conditional move, or
 * secret-indexed memory access. CT_UNPOISON restores definedness before
 * verifying outputs or freeing buffers.
 *
 * When Valgrind headers are unavailable (e.g., macOS / Windows host builds),
 * the macros degrade cleanly to compiler barriers / no-ops so the functional
 * harness still compiles and runs under sanitizers (ASan/UBSan).
 */

#ifndef NOXTLS_CT_TAINT_H_
#define NOXTLS_CT_TAINT_H_

#include <stddef.h>

#if defined(NOXTLS_CT_HAS_VALGRIND) && (NOXTLS_CT_HAS_VALGRIND != 0)
#include <valgrind/memcheck.h>

#define CT_POISON(ptr, len) \
    do { \
        (void)VALGRIND_MAKE_MEM_UNDEFINED((ptr), (size_t)(len)); \
    } while (0)

#define CT_UNPOISON(ptr, len) \
    do { \
        (void)VALGRIND_MAKE_MEM_DEFINED((ptr), (size_t)(len)); \
    } while (0)

#define CT_UNPOISON_VAL(var) \
    do { \
        (void)VALGRIND_MAKE_MEM_DEFINED(&(var), sizeof(var)); \
    } while (0)

#define CT_RUNNING_ON_VALGRIND() (RUNNING_ON_VALGRIND != 0)

#else

#if defined(__GNUC__) || defined(__clang__)
#define CT_COMPILER_BARRIER(ptr) __asm__ volatile("" : : "r"(ptr) : "memory")
#else
#define CT_COMPILER_BARRIER(ptr) ((void)(ptr))
#endif

#define CT_POISON(ptr, len) \
    do { \
        CT_COMPILER_BARRIER(ptr); \
        (void)(len); \
    } while (0)

#define CT_UNPOISON(ptr, len) \
    do { \
        CT_COMPILER_BARRIER(ptr); \
        (void)(len); \
    } while (0)

#define CT_UNPOISON_VAL(var) \
    do { \
        CT_COMPILER_BARRIER(&(var)); \
    } while (0)

#define CT_RUNNING_ON_VALGRIND() (0)

#endif /* NOXTLS_CT_HAS_VALGRIND */

#endif /* NOXTLS_CT_TAINT_H_ */

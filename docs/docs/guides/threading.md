---
title: Threading
description: "What NoxTLS shares between threads, how to install the DRBG lock on POSIX, FreeRTOS and Zephyr, and which state you must serialize yourself."
---

# Threading

NoxTLS creates no threads and has no built-in mutex. This page states what is safe without a lock, what one lock fixes, and what you must serialize yourself.

## The rules in brief

| Situation | What to do |
|---|---|
| One thread uses the library | Nothing |
| Several threads, each with its own connections, and the lock installed | Safe for handshakes and public-key operations, with the exceptions in [State the lock does not cover](#state-the-lock-does-not-cover) |
| Several threads and no lock | Serialize every handshake and every public-key operation that draws random bits |
| Two threads use the same connection object | Not supported. Give each connection one owner at a time. |

Per-connection objects (TLS and DTLS contexts, keys, hash and cipher contexts, PAKE contexts) hold no hidden shared state. Each one is safe as long as one thread uses it at a time.

## Why a lock is needed

One piece of state is global to the process: the CTR-DRBG behind the public-key layer (`NOXTLS_PKC_SHARED_DRBG=1`, the default). It supplies ECDSA nonces, key generation for EC, X25519, X448, Ed25519 and Ed448, and RSA blinding.

Two handshakes that draw from it at the same moment, with no lock, can receive the same output or output from a state that is still being seeded. A repeated ECDSA nonce reveals the signing key. This is the reason to install the lock, not a theoretical concern.

## Install the lock

Call `noxtls_drbg_set_lock_callbacks()` once at start-up, before the first thread that uses the library starts. Do not change it while any library call is in progress.

```c
noxtls_return_t noxtls_drbg_set_lock_callbacks(noxtls_drbg_lock_cb_t lock_cb,
                                               noxtls_drbg_lock_cb_t unlock_cb,
                                               void *lock_user);
```

Both callbacks have the type `void (*)(void *lock_user)`. The lock callback blocks until the lock is held. The function returns `NOXTLS_RETURN_INVALID_PARAM` when exactly one callback is `NULL`, and the previous lock stays installed. Passing `NULL` for both removes the lock.

The lock does not need to be recursive. The library never takes it twice on one thread.

### POSIX threads

Complete file:

```c
#include <pthread.h>

#include "noxtls_common.h"
#include "noxtls_drbg.h"

static pthread_mutex_t s_noxtls_mutex = PTHREAD_MUTEX_INITIALIZER;

static void app_lock(void *user)
{
    (void)pthread_mutex_lock((pthread_mutex_t *)user);
}

static void app_unlock(void *user)
{
    (void)pthread_mutex_unlock((pthread_mutex_t *)user);
}

/* Call once, before the first thread that uses NoxTLS starts. */
noxtls_return_t app_noxtls_locking_init(void)
{
    return noxtls_drbg_set_lock_callbacks(app_lock, app_unlock, &s_noxtls_mutex);
}
```

### FreeRTOS

Complete file for a FreeRTOS project:

```c
#include "FreeRTOS.h"
#include "semphr.h"

#include "noxtls_common.h"
#include "noxtls_drbg.h"

static SemaphoreHandle_t s_noxtls_mutex;

static void app_lock(void *user)
{
    (void)user;
    (void)xSemaphoreTake(s_noxtls_mutex, portMAX_DELAY);
}

static void app_unlock(void *user)
{
    (void)user;
    (void)xSemaphoreGive(s_noxtls_mutex);
}

/* Call from main() before the scheduler starts the tasks that use NoxTLS. */
noxtls_return_t app_noxtls_locking_init(void)
{
    s_noxtls_mutex = xSemaphoreCreateMutex();
    if (s_noxtls_mutex == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    return noxtls_drbg_set_lock_callbacks(app_lock, app_unlock, NULL);
}
```

Use a mutex, not a binary semaphore, so that priority inheritance applies. Do not call NoxTLS functions that draw random bits from an interrupt handler.

### Zephyr

Complete file for a Zephyr application:

```c
#include <zephyr/kernel.h>

#include "noxtls_common.h"
#include "noxtls_drbg.h"

K_MUTEX_DEFINE(s_noxtls_mutex);

static void app_lock(void *user)
{
    (void)k_mutex_lock((struct k_mutex *)user, K_FOREVER);
}

static void app_unlock(void *user)
{
    (void)k_mutex_unlock((struct k_mutex *)user);
}

/* Call from main() or a SYS_INIT hook before the threads that use NoxTLS run. */
noxtls_return_t app_noxtls_locking_init(void)
{
    return noxtls_drbg_set_lock_callbacks(app_lock, app_unlock, &s_noxtls_mutex);
}
```

## What the lock covers

- The shared public-key DRBG: first-use instantiation, every reseed and every generate request. A new DRBG state is seeded privately and published only when it is complete.
- The process-global TLS 1.3 server ticket store: add, lookup, remove and `noxtls_tls13_psk_ticket_store_clear()`. A resuming handshake cannot read a ticket while another thread rewrites it.

Your entropy callback runs while the lock is held. It must not call back into the public-key layer. See [Entropy and RNG](./entropy.md).

These need no lock at all, because they use a DRBG that belongs to the call: EC-JPAKE, ML-KEM, ML-DSA and finite-field DH.

## State the lock does not cover

Serialize these yourself when more than one thread can reach them.

| Shared state | When it matters | What to do |
|---|---|---|
| TLS 1.2 server session caches (session ID and ticket) | TLS 1.2 servers that resume sessions on several threads | Serialize the TLS 1.2 server handshakes that can resume a session |
| Global trust store | `noxtls_x509_trust_store_set()` or `noxtls_x509_trust_store_clear()` while another thread verifies a certificate | Set the store once at start-up. For anchors that change at run time, pass them per connection with a verify policy. See [Certificate verification](./certificate-verification.md). |
| Static pool allocator (`NOXTLS_USE_STATIC_BUFFERS=1`) | Any two threads that allocate | Define `NOXTLS_MEM_LOCK()` and `NOXTLS_MEM_UNLOCK()` (see below) |
| Allocator and certificate failure records (`noxtls_mem_get_last_error()`, `noxtls_cert_verify_failure_get()`) | You want to match a failure to one thread | Read the record under your own lock, right after the failing call |
| `NOXTLS_ECC_SHARED_SCRATCH=1` (default 0) | Any concurrent ECC or P-256 inversion, including from interrupts | Leave it at 0 for concurrent handshakes |
| `NOXTLS_ECC_GLOBAL_PRECOMPUTE_CACHE=1` (default 0) | Concurrent ECC with a retained per-curve cache | Leave it at 0, or serialize ECC callers |
| Hardware accelerators | Two threads start an operation on one peripheral | Follow the locking section of the backend page: [CC13xx](../cc13xx-accelerator.md), [EFR32xG2x](../efr32xg2x-accelerator.md), [STM32WB](../stm32wb-accelerator.md), [ATECC608](../atecc608-secure-element.md) |
| Debug level, key log file and record dump file | Set from one thread while another runs a handshake | Set them once at start-up |

### Static pool allocator lock

The static pool keeps global free lists. Define two macros for the whole build, for example in your `noxtls_config.h`:

```c
/* Fragment: board_heap_lock() and board_heap_unlock() are your functions. */
void board_heap_lock(void);
void board_heap_unlock(void);
#define NOXTLS_MEM_LOCK()   board_heap_lock()
#define NOXTLS_MEM_UNLOCK() board_heap_unlock()
```

Both default to no-ops. When you use the C library heap instead, its own thread safety applies.

## Blocking inside callbacks

The send and receive callbacks of a connection run on the thread that called the TLS function. No library lock is held while they run, so a blocking socket read in one connection does not stop another connection on another thread.

## Common mistakes

- Installing the lock after worker threads have started. The first handshake on each thread can then race on DRBG instantiation.
- Sharing one connection between a reader thread and a writer thread. A connection is not internally synchronized. Use one owner thread, or one lock per connection around every call.
- Calling `noxtls_x509_trust_store_set()` from a certificate-update task while handshakes are running.
- Enabling `NOXTLS_ECC_SHARED_SCRATCH` to save stack and then running two handshakes at once.

## Related

- [Porting reference](../porting-guide.md)
- [Memory usage](../memory-usage.md#concurrent-crypto-scratch-storage)
- [Session resumption](./session-resumption.md)

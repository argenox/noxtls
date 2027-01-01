/* lwIP compiler port for the NO_SYS host test. */
#ifndef LWIP_PORT_ARCH_CC_H_
#define LWIP_PORT_ARCH_CC_H_

#include <stdio.h>
#include <stdlib.h>

#define LWIP_PLATFORM_DIAG(x)   do { printf x; } while(0)
#define LWIP_PLATFORM_ASSERT(x) do { printf("lwIP assert: %s (%s:%d)\n", x, __FILE__, __LINE__); abort(); } while(0)
#define LWIP_RAND()             ((u32_t)rand())

#endif

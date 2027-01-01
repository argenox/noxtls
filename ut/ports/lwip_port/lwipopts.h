/* lwIP options for the altcp_tls host test: NO_SYS over the loopback netif. */
#ifndef LWIPOPTS_H_
#define LWIPOPTS_H_

#define NO_SYS                  1
#define SYS_LIGHTWEIGHT_PROT    0
#define LWIP_SOCKET             0
#define LWIP_NETCONN            0
#define LWIP_STATS              0

#define LWIP_IPV4               1
#define LWIP_TCP                1
#define LWIP_HAVE_LOOPIF        1
#define LWIP_NETIF_LOOPBACK     1

#define LWIP_ALTCP              1
#define LWIP_ALTCP_TLS          1
#define LWIP_ALTCP_TLS_MBEDTLS  0

#define MEM_ALIGNMENT           8
#define MEM_SIZE                (1024 * 1024)
#define PBUF_POOL_SIZE          128
#define TCP_MSS                 1460
/* A window smaller than one TLS record exercises the early acknowledgment path. */
#define TCP_WND                 (4 * TCP_MSS)
#define TCP_SND_BUF             (4 * TCP_MSS)
#define TCP_SND_QUEUELEN        32
#define MEMP_NUM_TCP_SEG        64
#define MEMP_NUM_TCP_PCB        8
#define MEMP_NUM_ALTCP_PCB      12
#define MEMP_NUM_SYS_TIMEOUT    16
#define TCP_LISTEN_BACKLOG      1
#define MQTT_OUTPUT_RINGBUF_SIZE 1024

#endif

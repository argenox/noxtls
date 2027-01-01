# Source lists of the clean-room Nordic CryptoCell-310 / 312 bulk DMA backend.
#
# Drivers:
#   NOXTLS_CC31X_DMA_SOURCES        CC310/CC312 bulk DMA AES & SHA-256 core
# NoxTLS accelerator ports (compiled into the matching algorithm library):
#   NOXTLS_CC31X_PORT_AES_SOURCES   noxtls_aes_accel.h hooks (ECB/CBC/CTR/CMAC/CCM/GCM)
#   NOXTLS_CC31X_PORT_HASH_SOURCES  SHA-224/256 bulk block hook
set(NOXTLS_CC31X_SRC_DIR "${CMAKE_CURRENT_LIST_DIR}")
set(NOXTLS_CC31X_DMA_SOURCES ${NOXTLS_CC31X_SRC_DIR}/noxtls_cc31x_dma.c)
set(NOXTLS_CC31X_PORT_AES_SOURCES ${NOXTLS_CC31X_SRC_DIR}/noxtls_cc31x_port_aes.c)
set(NOXTLS_CC31X_PORT_HASH_SOURCES ${NOXTLS_CC31X_SRC_DIR}/noxtls_cc31x_port_hash.c)

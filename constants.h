#ifndef CONSTANTS_H
#define CONSTANTS_H

#define DEV_NAME "tnet%d"
#define CRYPT_NONCE_LEN 12
#define CRYPT_TAG_LEN 16
#define MTU (1472 - CRYPT_NONCE_LEN - CRYPT_TAG_LEN)
#define RING_SIZE 4096
#define BATCH 32
#define FWMARK 0x6e74

#ifdef CRYPT_USE_SIMD
#define CRYPT_CIPHER "rfc7539(chacha20-simd,poly1305-simd)"
#else
#define CRYPT_CIPHER "rfc7539(chacha20,poly1305)"
#endif

#endif

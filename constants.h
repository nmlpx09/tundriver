#ifndef CONSTANTS_H
#define CONSTANTS_H

#define DEV_NAME "tnet%d"
#define CRYPT_NONCE_LEN 12
#define CRYPT_TAG_LEN 16
#define MTU (1472 - CRYPT_NONCE_LEN - CRYPT_TAG_LEN)
#define RING_SIZE 4096
#define BATCH 32
#define FWMARK 0x6e74

#endif

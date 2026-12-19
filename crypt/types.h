/* SPDX-License-Identifier: GPL-2.0 */
#ifndef CRYPT_TYPES_H
#define CRYPT_TYPES_H

#include <linux/types.h>

struct crypto_aead;
struct aead_request;

struct crypt_ctx {
    struct crypto_aead* aead;
    struct aead_request __percpu* crypt_req_encrypt;
    struct aead_request __percpu* crypt_req_decrypt;
};

#endif

/* SPDX-License-Identifier: GPL-2.0 */
#ifndef CRYPT_TYPES_H
#define CRYPT_TYPES_H

#include <linux/types.h>

struct crypto_aead;
struct aead_request;

struct cpu_requests {
    struct aead_request* encrypt;
    struct aead_request* decrypt;
};

struct crypt_ctx {
    struct crypto_aead* aead;
    struct cpu_requests __percpu* requests;
};

#endif

/* SPDX-License-Identifier: GPL-2.0 */
#ifndef CRYPT_TYPES_H
#define CRYPT_TYPES_H

#include <linux/types.h>

struct crypto_shash;

struct crypt_ctx {
    struct crypto_shash* tfm;
};

#endif

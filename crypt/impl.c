// SPDX-License-Identifier: GPL-2.0
/*
 * tnet - encrypt/decrypt
 *
 * Copyright (c) 2026 nlmpx09 <nmlpx09@duck.com>
 */

#include <linux/random.h>
#include <linux/string.h>
#include <linux/skbuff.h>
#include <linux/unaligned.h>
#include <crypto/sha2.h>

#include "impl.h"

static u64 hash64(const u8* data, size_t len)
{
    u8 digest[SHA256_DIGEST_SIZE];
    u64 r;

    sha256(data, len, digest);
    memcpy(&r, digest, sizeof(r));
    memzero_explicit(digest, sizeof(digest));
    return r;
}

static inline void swap_u8(u8* a, u8* b)
{
    u8 tmp = *a;
    *a = *b;
    *b = tmp;
}

static void gen_prga(u8* prga, size_t lprga, u64 iv) {
    u8 i = 0, j = 0;
    u8 s[256];

    do {
        s[i] = i;
    } while (++i);

    size_t liv = sizeof(iv);
    const u8* iv8 = (const u8*)&iv;

    do {
        j += s[i] + iv8[i % liv];
        swap_u8(&s[i], &s[j]);
    } while (++i);

    i = 0;
    j = 0;

    for (size_t k = 0; k < 3072; k++) {
        i = i + 1;
        j = j + s[i];

        swap_u8(&s[i], &s[j]);
    }

    for (size_t k = 0; k < lprga; k++) {
        i = i + 1;
        j = j + s[i];

        swap_u8(&s[i], &s[j]);
        prga[k] = s[(s[i] + s[j]) & 0xFF];
    }
}

static int crypt(struct sk_buff* skb, u64 iv)
{
    u8* data = skb->data;
    const size_t len = skb_headlen(skb);

    u8* prga = kmalloc(len, GFP_KERNEL);

    if (unlikely(!prga)) {
        return -ENOMEM;
    }

    gen_prga(prga, len, iv);

    for (size_t i = 0; i < len; ++i) {
        data[i] ^= prga[i];
    }

    kfree_sensitive(prga);

    return 0;

}

int encrypt(struct crypt_ctx* ctx, struct sk_buff* skb)
{
    if (unlikely(!skb || !ctx)) {
        return -EINVAL;
    }

    const u64 iv = get_random_u64();
    const int res = crypt(skb, iv);

    if (unlikely(res < 0)) {
        return res;
    }

    put_unaligned_be64(iv ^ ctx->rskey, skb_push(skb, sizeof(__be64)));
    return 0;
}

int decrypt(struct crypt_ctx* ctx, struct sk_buff* skb)
{
    if (unlikely(!skb || !ctx)) {
        return -EINVAL;
    }

    if (unlikely(skb->len < sizeof(__be64))) {
        return -EINVAL;
    }

    u64 iv = get_unaligned_be64(skb->data) ^ ctx->rskey;
    skb_pull(skb, sizeof(__be64));

    const int res = crypt(skb, iv);

    if (unlikely(res < 0)) {
        return res;
    }

    return 0;
}

struct crypt_ctx* crypt_init(const char* key)
{
    if (!key || !*key) {
        return ERR_PTR(-EINVAL);
    }

    struct crypt_ctx* ctx = kmalloc(sizeof(*ctx), GFP_KERNEL);

    if (!ctx) {
        return ERR_PTR(-ENOMEM);
    }

    ctx->rskey = hash64((const u8*)key, strlen(key));

    return ctx;
}

void crypt_close(struct crypt_ctx* ctx)
{
    if (ctx) {
        ctx->rskey = 0;
        kfree(ctx);
    }
}

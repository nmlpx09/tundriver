// SPDX-License-Identifier: GPL-2.0
/*
 * tnet - encrypt/decrypt
 *
 * Copyright (c) 2026 nlmpx09 <nmlpx09@duck.com>
 */

#include <linux/random.h>
#include <linux/string.h>
#include <linux/skbuff.h>
#include <crypto/hash.h>

#include "impl.h"

static int hmac_sha256(struct crypt_ctx* ctx, const u8* data, size_t datalen, u8* out)
{
    struct crypto_shash* tfm = READ_ONCE(ctx->tfm);
    SHASH_DESC_ON_STACK(desc, tfm);

    desc->tfm = tfm;

    int err = crypto_shash_init(desc);
    if (unlikely(err)) {
        goto out;
    }

    err = crypto_shash_update(desc, data, datalen);
    if (unlikely(err)) {
        goto out;
    }

    err = crypto_shash_final(desc, out);

out:
    shash_desc_zero(desc);
    return err;
}

static inline void swap_u8(u8* a, u8* b)
{
    u8 tmp = *a;
    *a = *b;
    *b = tmp;
}

static void gen_prga(u8* prga, size_t lprga, u8* key, size_t lkey) {
    u8 i = 0, j = 0;
    u8 s[256];

    do {
        s[i] = i;
    } while (++i);

    do {
        j += s[i] + key[i % lkey];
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

    memzero_explicit(s, sizeof(s));
}

static int crypt(struct sk_buff* skb, u8* key, size_t lkey)
{
    u8* data = skb->data;
    const size_t len = skb_headlen(skb);

    if (unlikely(len == 0)) {
        return -EINVAL;
    }

    u8* prga = kmalloc(len, GFP_KERNEL);

    if (unlikely(!prga)) {
        return -ENOMEM;
    }

    gen_prga(prga, len, key, lkey);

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

    u8 salt[CRYPT_SALT_LEN];
    get_random_bytes(salt, sizeof(salt));

    u8 key[32];
    int res = hmac_sha256(ctx, salt, sizeof(salt), key);

    if (unlikely(res)) {
        goto out;
    }

    res = crypt(skb, key, sizeof(key));

    if (unlikely(res)) {
        goto out;
    }

    memcpy(skb_push(skb, CRYPT_SALT_LEN), salt, CRYPT_SALT_LEN);

out:
    memzero_explicit(key, sizeof(key));
    return res;
}

int decrypt(struct crypt_ctx* ctx, struct sk_buff* skb)
{
    if (unlikely(!skb || !ctx)) {
        return -EINVAL;
    }

    if (unlikely(skb->len < CRYPT_SALT_LEN)) {
        return -EINVAL;
    }

    u8 salt[CRYPT_SALT_LEN];
    memcpy(salt, skb->data, CRYPT_SALT_LEN);

    u8 key[32];
    int res = hmac_sha256(ctx, salt, sizeof(salt), key);

    if (unlikely(res)) {
        goto out;
    }

    skb_pull(skb, CRYPT_SALT_LEN);

    res = crypt(skb, key, sizeof(key));

out:
    memzero_explicit(key, sizeof(key));
    return res;
}

struct crypt_ctx* crypt_init(const char* key)
{
    struct crypt_ctx* ctx;
    struct crypto_shash* tfm;
    int err;

    if (!key || !*key) {
        return ERR_PTR(-EINVAL);
    }

    ctx = kmalloc(sizeof(*ctx), GFP_KERNEL);
    if (!ctx) {
        return ERR_PTR(-ENOMEM);
    }

    tfm = crypto_alloc_shash("hmac(sha256)", 0, 0);
    if (IS_ERR(tfm)) {
        err = PTR_ERR(tfm);
        goto err_ctx;
    }

    err = crypto_shash_setkey(tfm, (const u8*)key, strlen(key));
    if (err) {
        goto err_tfm;
    }

    WRITE_ONCE(ctx->tfm, tfm);
    return ctx;

err_tfm:
    crypto_free_shash(tfm);
err_ctx:
    kfree(ctx);
    return ERR_PTR(err);
}

void crypt_close(struct crypt_ctx* ctx)
{
    if (ctx) {
        if (ctx->tfm) {
            crypto_free_shash(ctx->tfm);
            WRITE_ONCE(ctx->tfm, NULL);
        }
        kfree(ctx);
    }
}

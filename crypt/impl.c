// SPDX-License-Identifier: GPL-2.0
/*
 * tnet - encrypt/decrypt
 *
 * Copyright (c) 2026 nlmpx09 <nmlpx09@duck.com>
 */

#include <linux/random.h>
#include <linux/string.h>
#include <linux/skbuff.h>
#include <linux/percpu.h>
#include <crypto/algapi.h>
#include <crypto/hash.h>

#include "constants.h"
#include "impl.h"

static int hmac_sha256(struct crypt_ctx* ctx, const u8* data, size_t datalen, u8* out)
{
    struct crypto_shash* tfm = READ_ONCE(ctx->tfm);
    SHASH_DESC_ON_STACK(desc, tfm);

    desc->tfm = tfm;

    int err = crypto_shash_digest(desc, data, datalen, out);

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

static int crypt(u8* data, size_t ldata, u8* key, size_t lkey, u8* prga)
{
    if (unlikely(ldata == 0 || ldata > MTU)) {
        return -EINVAL;
    }

    gen_prga(prga, ldata, key, lkey);

    for (size_t i = 0; i < ldata; ++i) {
        data[i] ^= prga[i];
    }

    memzero_explicit(prga, ldata);

    return 0;
}

int encrypt(struct crypt_ctx* ctx, struct sk_buff* skb)
{
    u8 salt[CRYPT_SALT_LEN];
    u8 key[32];
    u8 tag[32];
    int res;

    if (unlikely(!skb || !ctx || !ctx->encrypt_prga)) {
        return -EINVAL;
    }

    res = skb_cow_head(skb, CRYPT_SALT_LEN + CRYPT_TAG_LEN);
    if (unlikely(res)) {
        return res;
    }

    get_random_bytes(salt, sizeof(salt));

    res = hmac_sha256(ctx, salt, sizeof(salt), key);
    if (unlikely(res)) {
        goto out;
    }

    u8* data = skb->data;
    const size_t ldata = skb_headlen(skb);

    u8* prga = get_cpu_ptr(ctx->encrypt_prga);

    res = crypt(data, ldata, key, sizeof(key), prga);

    put_cpu_ptr(ctx->encrypt_prga);

    if (unlikely(res)) {
        goto out;
    }

    memcpy(skb_push(skb, CRYPT_SALT_LEN), salt, CRYPT_SALT_LEN);

    res = hmac_sha256(ctx, skb->data, skb->len, tag);
    if (unlikely(res)) {
        goto out;
    }

    memcpy(skb_push(skb, CRYPT_TAG_LEN), tag, CRYPT_TAG_LEN);

out:
    memzero_explicit(key, sizeof(key));
    memzero_explicit(tag, sizeof(tag));
    return res;
}

int decrypt(struct crypt_ctx* ctx, struct sk_buff* skb)
{
    u8 salt[CRYPT_SALT_LEN];
    u8 key[32];
    u8 tag[32];
    int res;

    if (unlikely(!skb || !ctx || !ctx->decrypt_prga)) {
        return -EINVAL;
    }

    if (unlikely(skb->len < CRYPT_SALT_LEN + CRYPT_TAG_LEN)) {
        return -EINVAL;
    }

    res = hmac_sha256(ctx, skb->data + CRYPT_TAG_LEN, skb->len - CRYPT_TAG_LEN, tag);
    if (unlikely(res)) {
        goto out;
    }

    if (unlikely(crypto_memneq(tag, skb->data, CRYPT_TAG_LEN))) {
        res = -EBADMSG;
        goto out;
    }

    skb_pull(skb, CRYPT_TAG_LEN);

    memcpy(salt, skb->data, CRYPT_SALT_LEN);

    res = hmac_sha256(ctx, salt, sizeof(salt), key);
    if (unlikely(res)) {
        goto out;
    }

    skb_pull(skb, CRYPT_SALT_LEN);

    u8* prga = get_cpu_ptr(ctx->decrypt_prga);

    res = crypt(skb->data, skb_headlen(skb), key, sizeof(key), prga);

    put_cpu_ptr(ctx->decrypt_prga);

out:
    memzero_explicit(key, sizeof(key));
    memzero_explicit(tag, sizeof(tag));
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

    ctx->encrypt_prga = __alloc_percpu(MTU, 1);
    if (!ctx->encrypt_prga) {
        err = -ENOMEM;
        goto err_tfm;
    }

    ctx->decrypt_prga = __alloc_percpu(MTU, 1);
    if (!ctx->decrypt_prga) {
        err = -ENOMEM;
        goto err_alloc;
    }

    WRITE_ONCE(ctx->tfm, tfm);
    return ctx;

err_alloc:
    free_percpu(ctx->encrypt_prga);
err_tfm:
    crypto_free_shash(tfm);
err_ctx:
    kfree(ctx);
    return ERR_PTR(err);
}

void crypt_close(struct crypt_ctx* ctx)
{
    if (ctx) {
        if (ctx->encrypt_prga) {
            free_percpu(ctx->encrypt_prga);
            WRITE_ONCE(ctx->encrypt_prga, NULL);
        }
        if (ctx->decrypt_prga) {
            free_percpu(ctx->decrypt_prga);
            WRITE_ONCE(ctx->decrypt_prga, NULL);
        }
        if (ctx->tfm) {
            crypto_free_shash(ctx->tfm);
            WRITE_ONCE(ctx->tfm, NULL);
        }
        kfree(ctx);
    }
}

// SPDX-License-Identifier: GPL-2.0
/*
 * tnet - encrypt/decrypt
 *
 * Copyright (c) 2026 nlmpx09 <nmlpx09@duck.com>
 */

#include <linux/crypto.h>
#include <linux/random.h>
#include <linux/scatterlist.h>
#include <linux/skbuff.h>
#include <crypto/aead.h>
#include <crypto/hash.h>

#include "constants.h"
#include "impl.h"

int encrypt(struct crypt_ctx* ctx, struct sk_buff* skb)
{
    if (unlikely(!ctx || !skb)) {
        return -EINVAL;
    }

    struct crypto_aead* aead = READ_ONCE(ctx->aead);
    if (unlikely(!aead)) {
        return -EINVAL;
    }

    int res = skb_cow_head(skb, CRYPT_NONCE_LEN + CRYPT_TAG_LEN);
    if (unlikely(res)) {
        return res;
    }

    u8 nonce[CRYPT_NONCE_LEN];

    get_random_bytes(nonce, sizeof(nonce));

    struct aead_request* req = aead_request_alloc(aead, GFP_KERNEL);
    if (unlikely(!req)) {
        return -ENOMEM;
    }

    skb_push(skb, CRYPT_NONCE_LEN + CRYPT_TAG_LEN);

    struct scatterlist sg[2];
    sg_init_table(sg, 2);
    sg_set_buf(&sg[0], skb->data + CRYPT_NONCE_LEN + CRYPT_TAG_LEN, skb->len - CRYPT_NONCE_LEN - CRYPT_TAG_LEN);
    sg_set_buf(&sg[1], skb->data + CRYPT_NONCE_LEN, CRYPT_TAG_LEN);

    DECLARE_CRYPTO_WAIT(wait);
    aead_request_set_crypt(req, sg, sg, skb->len - CRYPT_NONCE_LEN - CRYPT_TAG_LEN, nonce);
    aead_request_set_ad(req, 0);
    aead_request_set_callback(req, CRYPTO_TFM_REQ_MAY_BACKLOG, crypto_req_done, &wait);

    res = crypto_wait_req(crypto_aead_encrypt(req), &wait);

    aead_request_free(req);

    if (unlikely(res)) {
        return res;
    }

    memcpy(skb->data, nonce, CRYPT_NONCE_LEN);

    return 0;
}

int decrypt(struct crypt_ctx* ctx, struct sk_buff* skb)
{
    if (unlikely(!ctx || !skb)) {
        return -EINVAL;
    }

    struct crypto_aead* aead = READ_ONCE(ctx->aead);
    if (unlikely(!aead)) {
        return -EINVAL;
    }

    if (unlikely(skb->len < CRYPT_NONCE_LEN + CRYPT_TAG_LEN)) {
        return -EINVAL;
    }

    u8 nonce[CRYPT_NONCE_LEN];

    memcpy(nonce, skb->data, CRYPT_NONCE_LEN);

    struct aead_request* req = aead_request_alloc(aead, GFP_KERNEL);
    if (unlikely(!req)) {
        return -ENOMEM;
    }

    struct scatterlist sg[2];
    sg_init_table(sg, 2);
    sg_set_buf(&sg[0], skb->data + CRYPT_NONCE_LEN + CRYPT_TAG_LEN, skb->len - CRYPT_NONCE_LEN - CRYPT_TAG_LEN);
    sg_set_buf(&sg[1], skb->data + CRYPT_NONCE_LEN, CRYPT_TAG_LEN);

    DECLARE_CRYPTO_WAIT(wait);
    aead_request_set_crypt(req, sg, sg, skb->len - CRYPT_NONCE_LEN, nonce);
    aead_request_set_ad(req, 0);
    aead_request_set_callback(req, CRYPTO_TFM_REQ_MAY_BACKLOG, crypto_req_done, &wait);

    int res = crypto_wait_req(crypto_aead_decrypt(req), &wait);

    aead_request_free(req);

    if (unlikely(res)) {
        return res;
    }

    skb_pull(skb, CRYPT_NONCE_LEN + CRYPT_TAG_LEN);

    return 0;
}

struct crypt_ctx* crypt_init(const char* key)
{
    if (!key || !*key) {
        return ERR_PTR(-EINVAL);
    }

    struct crypto_shash* kdf = crypto_alloc_shash("sha256", 0, 0);
    if (IS_ERR(kdf)) {
        return ERR_CAST(kdf);
    }

    u8 derived[32];

    SHASH_DESC_ON_STACK(desc, kdf);
    desc->tfm = kdf;
    int err = crypto_shash_digest(desc, (const u8*)key, strlen(key), derived);
    shash_desc_zero(desc);

    crypto_free_shash(kdf);

    if (err) {
        memzero_explicit(derived, sizeof(derived));
        return ERR_PTR(err);
    }

    u8 aes_key[16];

    memcpy(aes_key, derived, sizeof(aes_key));
    memzero_explicit(derived, sizeof(derived));

    struct crypt_ctx* ctx = kmalloc(sizeof(*ctx), GFP_KERNEL);
    if (!ctx) {
        memzero_explicit(aes_key, sizeof(aes_key));
        return ERR_PTR(-ENOMEM);
    }

    struct crypto_aead* aead = crypto_alloc_aead("gcm(aes)", 0, 0);

    if (IS_ERR(aead)) {
        err = PTR_ERR(aead);
        goto err_ctx;
    }

    err = crypto_aead_setkey(aead, aes_key, sizeof(aes_key));
    memzero_explicit(aes_key, sizeof(aes_key));
    if (err) {
        goto err_aead;
    }

    err = crypto_aead_setauthsize(aead, CRYPT_TAG_LEN);
    if (err) {
        goto err_aead;
    }

    WRITE_ONCE(ctx->aead, aead);
    return ctx;

err_aead:
    crypto_free_aead(aead);
err_ctx:
    kfree(ctx);
    return ERR_PTR(err);
}

void crypt_close(struct crypt_ctx* ctx)
{
    if (ctx) {
        struct crypto_aead* aead = READ_ONCE(ctx->aead);
        if (aead) {
            crypto_free_aead(aead);
            WRITE_ONCE(ctx->aead, NULL);
        }
        kfree(ctx);
    }
}

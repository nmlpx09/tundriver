// SPDX-License-Identifier: GPL-2.0
/*
 * tnet - encrypt/decrypt (AES-128-GCM AEAD)
 *
 * Copyright (c) 2026 nlmpx09 <nmlpx09@duck.com>
 */

#include <linux/crypto.h>
#include <linux/kmod.h>
#include <linux/random.h>
#include <linux/scatterlist.h>
#include <linux/skbuff.h>
#include <linux/string.h>
#include <crypto/aead.h>
#include <crypto/hash.h>

#include "constants.h"
#include "impl.h"

int encrypt(struct crypt_ctx* ctx, struct sk_buff* skb)
{
    struct crypto_aead* aead = READ_ONCE(ctx->aead);
    struct aead_request* req;
    struct scatterlist sg_src, sg_dst;
    DECLARE_CRYPTO_WAIT(wait);
    u8 nonce[CRYPT_NONCE_LEN];
    u8* src;
    u8* dst;
    int res;

    if (unlikely(!skb || !ctx || !aead)) {
        return -EINVAL;
    }

    const int plen = skb->len;

    /* allocate contiguous buffers (kmalloc guarantees single-page) */
    src = kmalloc(plen, GFP_ATOMIC);
    if (unlikely(!src)) {
        return -ENOMEM;
    }
    dst = kmalloc(plen + CRYPT_TAG_LEN, GFP_ATOMIC);
    if (unlikely(!dst)) {
        kfree(src);
        return -ENOMEM;
    }

    memcpy(src, skb->data, plen);
    get_random_bytes(nonce, sizeof(nonce));

    req = aead_request_alloc(aead, GFP_ATOMIC);
    if (unlikely(!req)) {
        kfree(src);
        kfree(dst);
        return -ENOMEM;
    }

    sg_init_one(&sg_src, src, plen);
    sg_init_one(&sg_dst, dst, plen + CRYPT_TAG_LEN);
    aead_request_set_crypt(req, &sg_src, &sg_dst, plen, nonce);
    aead_request_set_ad(req, 0);
    aead_request_set_callback(req, CRYPTO_TFM_REQ_MAY_BACKLOG,
                              crypto_req_done, &wait);

    res = crypto_wait_req(crypto_aead_encrypt(req), &wait);

    aead_request_free(req);

    if (unlikely(res)) {
        pr_err("tnet: encrypt failed: %d\n", res);
        goto out_free;
    }

    /* ensure headroom for nonce, tailroom for tag */
    res = skb_cow_head(skb, CRYPT_NONCE_LEN);
    if (unlikely(res)) {
        goto out_free;
    }

    if (unlikely(skb_tailroom(skb) < CRYPT_TAG_LEN)) {
        res = pskb_expand_head(skb, CRYPT_NONCE_LEN,
                               CRYPT_TAG_LEN - skb_tailroom(skb), GFP_ATOMIC);
        if (unlikely(res)) {
            goto out_free;
        }
    }

    /* copy ciphertext + tag into skb, prepend nonce */
    skb_put(skb, CRYPT_TAG_LEN);
    memcpy(skb->data, dst, plen + CRYPT_TAG_LEN);
    memcpy(skb_push(skb, CRYPT_NONCE_LEN), nonce, CRYPT_NONCE_LEN);

out_free:
    memzero_explicit(src, plen);
    memzero_explicit(dst, plen + CRYPT_TAG_LEN);
    kfree(src);
    kfree(dst);
    return res;
}

int decrypt(struct crypt_ctx* ctx, struct sk_buff* skb)
{
    struct crypto_aead* aead = READ_ONCE(ctx->aead);
    struct aead_request* req;
    struct scatterlist sg_src, sg_dst;
    DECLARE_CRYPTO_WAIT(wait);
    u8 nonce[CRYPT_NONCE_LEN];
    u8* src;
    u8* dst;
    int res;

    if (unlikely(!skb || !ctx || !aead)) {
        return -EINVAL;
    }

    if (unlikely(skb->len < CRYPT_NONCE_LEN + CRYPT_TAG_LEN)) {
        return -EINVAL;
    }

    memcpy(nonce, skb->data, CRYPT_NONCE_LEN);
    skb_pull(skb, CRYPT_NONCE_LEN);

    const int clen = skb->len - CRYPT_TAG_LEN;

    src = kmalloc(skb->len, GFP_ATOMIC);
    if (unlikely(!src)) {
        return -ENOMEM;
    }
    dst = kmalloc(clen, GFP_ATOMIC);
    if (unlikely(!dst)) {
        kfree(src);
        return -ENOMEM;
    }

    memcpy(src, skb->data, skb->len);

    req = aead_request_alloc(aead, GFP_ATOMIC);
    if (unlikely(!req)) {
        kfree(src);
        kfree(dst);
        return -ENOMEM;
    }

    sg_init_one(&sg_src, src, skb->len);
    sg_init_one(&sg_dst, dst, clen);
    aead_request_set_crypt(req, &sg_src, &sg_dst, skb->len, nonce);
    aead_request_set_ad(req, 0);
    aead_request_set_callback(req, CRYPTO_TFM_REQ_MAY_BACKLOG,
                              crypto_req_done, &wait);

    res = crypto_wait_req(crypto_aead_decrypt(req), &wait);

    aead_request_free(req);

    if (unlikely(res)) {
        pr_err("tnet: decrypt failed: %d\n", res);
        goto out_free;
    }

    /* copy plaintext back into skb, strip tag */
    memcpy(skb->data, dst, clen);
    skb_trim(skb, clen);

out_free:
    memzero_explicit(src, skb->len);
    memzero_explicit(dst, clen);
    kfree(src);
    kfree(dst);
    return res;
}

struct crypt_ctx* crypt_init(const char* key)
{
    struct crypt_ctx* ctx;
    struct crypto_aead* aead;
    struct crypto_shash* kdf;
    u8 derived[32];
    u8 aes_key[16];
    int err;

    if (!key || !*key) {
        return ERR_PTR(-EINVAL);
    }

    kdf = crypto_alloc_shash("sha256", 0, 0);
    if (IS_ERR(kdf)) {
        return ERR_CAST(kdf);
    }

    {
        SHASH_DESC_ON_STACK(desc, kdf);
        desc->tfm = kdf;
        err = crypto_shash_digest(desc, (const u8*)key, strlen(key), derived);
        shash_desc_zero(desc);
    }

    crypto_free_shash(kdf);

    if (err) {
        return ERR_PTR(err);
    }

    memcpy(aes_key, derived, sizeof(aes_key));
    memzero_explicit(derived, sizeof(derived));

    ctx = kmalloc(sizeof(*ctx), GFP_KERNEL);
    if (!ctx) {
        memzero_explicit(aes_key, sizeof(aes_key));
        return ERR_PTR(-ENOMEM);
    }

    aead = crypto_alloc_aead("gcm(aes)", 0, 0);
    if (IS_ERR(aead)) {
        /* gcm/ghash may be modular (=m) and not auto-loaded.
         * Explicitly request the modules, then retry. */
        request_module("gcm");
        request_module("ghash");

        aead = crypto_alloc_aead("gcm(aes)", 0, 0);
    }
    if (IS_ERR(aead)) {
        err = PTR_ERR(aead);
        pr_err("tnet: failed to allocate gcm(aes): %d\n", err);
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
        if (ctx->aead) {
            crypto_free_aead(READ_ONCE(ctx->aead));
            WRITE_ONCE(ctx->aead, NULL);
        }
        kfree(ctx);
    }
}

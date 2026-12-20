// SPDX-License-Identifier: GPL-2.0
/*
 * tnet - encrypt/decrypt
 *
 * Copyright (c) 2026 nlmpx09 <nmlpx09@duck.com>
 */

#include <linux/crypto.h>
#include <linux/cpumask.h>
#include <linux/percpu.h>
#include <linux/preempt.h>
#include <linux/random.h>
#include <linux/scatterlist.h>
#include <linux/skbuff.h>
#include <crypto/aead.h>
#include <crypto/hash.h>

#include "constants.h"
#include "impl.h"

static void crypt_requests_free(struct cpu_requests __percpu* requests)
{
    int cpu;

    if (!requests) {
        return;
    }

    for_each_possible_cpu(cpu) {
        struct cpu_requests* req = per_cpu_ptr(requests, cpu);

        if (req->encrypt) {
            aead_request_free(req->encrypt);
        }
        if (req->decrypt) {
            aead_request_free(req->decrypt);
        }
    }

    free_percpu(requests);
}

int encrypt(struct crypt_ctx* ctx, struct sk_buff* skb)
{
    if (unlikely(!ctx || !skb)) {
        return -EINVAL;
    }

    if (unlikely(!ctx->requests)) {
        return -EINVAL;
    }

    int res = skb_cow_head(skb, CRYPT_NONCE_LEN + CRYPT_TAG_LEN);
    if (unlikely(res)) {
        return res;
    }

    skb_push(skb, CRYPT_NONCE_LEN + CRYPT_TAG_LEN);

    u8* data = skb->data;
    unsigned int clen = skb->len - CRYPT_NONCE_LEN - CRYPT_TAG_LEN;
    u8* cipher = data + CRYPT_NONCE_LEN + CRYPT_TAG_LEN;
    u8* tag = data + CRYPT_NONCE_LEN;

    get_random_bytes(data, CRYPT_NONCE_LEN);

    preempt_disable();
    struct aead_request* req = this_cpu_ptr(ctx->requests)->encrypt;
    preempt_enable();

    struct scatterlist sg[2];
    sg_init_table(sg, 2);
    sg_set_buf(&sg[0], cipher, clen);
    sg_set_buf(&sg[1], tag, CRYPT_TAG_LEN);

    DECLARE_CRYPTO_WAIT(wait);
    aead_request_set_crypt(req, sg, sg, clen, data);
    aead_request_set_ad(req, 0);
    aead_request_set_callback(req, CRYPTO_TFM_REQ_MAY_BACKLOG, crypto_req_done, &wait);

    res = crypto_wait_req(crypto_aead_encrypt(req), &wait);

    if (unlikely(res)) {
        skb_pull(skb, CRYPT_NONCE_LEN + CRYPT_TAG_LEN);
        return res;
    }

    return 0;
}

int decrypt(struct crypt_ctx* ctx, struct sk_buff* skb)
{
    if (unlikely(!ctx || !skb)) {
        return -EINVAL;
    }

    if (unlikely(!ctx->requests)) {
        return -EINVAL;
    }

    if (unlikely(skb->len <= CRYPT_NONCE_LEN + CRYPT_TAG_LEN)) {
        return -EINVAL;
    }

    u8* data = skb->data;
    unsigned int clen = skb->len - CRYPT_NONCE_LEN - CRYPT_TAG_LEN;
    u8* cipher = data + CRYPT_NONCE_LEN + CRYPT_TAG_LEN;
    u8* tag = data + CRYPT_NONCE_LEN;

    preempt_disable();
    struct aead_request* req = this_cpu_ptr(ctx->requests)->decrypt;
    preempt_enable();

    struct scatterlist sg[2];
    sg_init_table(sg, 2);
    sg_set_buf(&sg[0], cipher, clen);
    sg_set_buf(&sg[1], tag, CRYPT_TAG_LEN);

    DECLARE_CRYPTO_WAIT(wait);
    aead_request_set_crypt(req, sg, sg, clen + CRYPT_TAG_LEN, data);
    aead_request_set_ad(req, 0);
    aead_request_set_callback(req, CRYPTO_TFM_REQ_MAY_BACKLOG, crypto_req_done, &wait);

    int res = crypto_wait_req(crypto_aead_decrypt(req), &wait);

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

    ctx->requests = alloc_percpu(struct cpu_requests);
    if (!ctx->requests) {
        err = -ENOMEM;
        goto err_aead;
    }

    int cpu;
    for_each_possible_cpu(cpu) {
        struct cpu_requests* req = per_cpu_ptr(ctx->requests, cpu);

        req->encrypt = aead_request_alloc(aead, GFP_KERNEL);
        if (!req->encrypt) {
            err = -ENOMEM;
            goto err_requests;
        }

        req->decrypt = aead_request_alloc(aead, GFP_KERNEL);
        if (!req->decrypt) {
            err = -ENOMEM;
            goto err_requests;
        }
    }

    WRITE_ONCE(ctx->aead, aead);
    return ctx;

err_requests:
    crypt_requests_free(ctx->requests);
err_aead:
    crypto_free_aead(aead);
err_ctx:
    kfree(ctx);
    return ERR_PTR(err);
}

void crypt_close(struct crypt_ctx* ctx)
{
    if (ctx) {
        crypt_requests_free(ctx->requests);
        ctx->requests = NULL;
        struct crypto_aead* aead = READ_ONCE(ctx->aead);
        if (aead) {
            crypto_free_aead(aead);
            WRITE_ONCE(ctx->aead, NULL);
        }
        kfree(ctx);
    }
}

// SPDX-License-Identifier: GPL-2.0-only
/*
 * sha256_crypto.c
 *
 * Exposes SHA-256 keyed hash as a BPF kfunc via the Kernel Crypto API.
 *
 * The Crypto API selects the highest-priority registered backend at
 * crypto_alloc_shash() time.  On x86-64 this will be sha256-avx2 or
 * sha256-ssse3 (SIMD-accelerated), on aarch64 sha256-ce (ARMv8 CE), etc.
 * No explicit SIMD management is required here.
 *
 * Per-CPU shash_desc descriptors are pre-allocated in module init so the
 * hot path (bpf_sha256_keyed_hash) performs zero dynamic allocation.
 *
 * kfunc signature visible to BPF programs:
 *
 *   int bpf_sha256_keyed_hash(const __u8 *key,  __u32 key_len,
 *                             const __u8 *data, __u32 data_len,
 *                             __u8 *hash);
 *
 *   Concatenates key||data, computes SHA-256, writes 32 bytes to hash[].
 *   key_len  <= 64, data_len <= 20 (fixed eBPF stack-safe limits).
 *   Returns 0 on success, -EINVAL on bad args, negative errno from crypto.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/version.h>
#include <linux/bpf.h>
#include <linux/btf.h>

/* KF_TRUSTED_ARGS was removed in Linux 6.18+ (trusted args are now the default). */
#ifndef KF_TRUSTED_ARGS
#define KF_TRUSTED_ARGS 0
#endif
#include <linux/btf_ids.h>
#include <crypto/hash.h>

/* ------------------------------------------------------------------
 * Compat: __bpf_kfunc_start/end_defs added in 6.4
 * ------------------------------------------------------------------ */
#ifndef __bpf_kfunc_start_defs
# ifdef __diag_push
#  define __bpf_kfunc_start_defs() \
     __diag_push(); \
     __diag_ignore_all("-Wmissing-prototypes", "kfunc definitions")
#  define __bpf_kfunc_end_defs()   __diag_pop()
# else
#  define __bpf_kfunc_start_defs()
#  define __bpf_kfunc_end_defs()
# endif
#endif

/* SHA-256 produces 32-byte digests */
#define SHA256_DIGEST_SIZE  32u
/* Maximum combined input we'll stack-allocate (64 key + 20 data) */
#define SHA256_MAX_KEY      64u
#define SHA256_MAX_DATA     20u
#define SHA256_MAX_COMBINED (SHA256_MAX_KEY + SHA256_MAX_DATA)  /* 84 */

/*************************** MODULE STATE ***************************/
static struct crypto_shash *sha256_tfm;
static DEFINE_PER_CPU(struct shash_desc *, sha256_desc);

/*************************** KFUNC ***************************/
__bpf_kfunc_start_defs();

/**
 * bpf_sha256_keyed_hash - compute SHA-256(data || key)
 * @key:      pointer to key bytes (BPF-trusted)
 * @key_len:  length of key, must be <= 64
 * @data:     pointer to data bytes (BPF-trusted)
 * @data_len: length of data, must be <= 20
 * @hash:     output buffer, must be exactly 32 bytes (BPF-trusted)
 *
 * This is a keyed hash by concatenation, NOT HMAC.  Use the HMAC module
 * (hmac_kfunc.ko) for a proper PRF.
 */
__bpf_kfunc int bpf_sha256_keyed_hash(const __u8 *key,  __u32 key_len,
                                       const __u8 *data, __u32 data_len,
                                       __u8 *hash)
{
    struct shash_desc *desc;
    u8 combined[SHA256_MAX_COMBINED];
    int ret;

    if (!key || !data || !hash)
        return -EINVAL;
    if (key_len > SHA256_MAX_KEY || data_len > SHA256_MAX_DATA)
        return -EINVAL;

    /* Data first, key last. */
    memcpy(combined, data, data_len);
    memcpy(combined + data_len, key, key_len);

    desc = get_cpu_var(sha256_desc);
    ret = crypto_shash_digest(desc, combined, key_len + data_len, hash);
    put_cpu_var(sha256_desc);

    return ret;
}

__bpf_kfunc_end_defs();

EXPORT_SYMBOL_GPL(bpf_sha256_keyed_hash);

/*************************** BTF REGISTRATION ***************************/
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 10, 0)
BTF_KFUNCS_START(sha256_crypto_ids)
BTF_ID_FLAGS(func, bpf_sha256_keyed_hash, KF_TRUSTED_ARGS)
BTF_KFUNCS_END(sha256_crypto_ids)
#else
BTF_SET8_START(sha256_crypto_ids)
BTF_ID_FLAGS(func, bpf_sha256_keyed_hash, KF_TRUSTED_ARGS)
BTF_SET8_END(sha256_crypto_ids)
#endif

static const struct btf_kfunc_id_set sha256_crypto_set = {
    .owner = THIS_MODULE,
    .set   = &sha256_crypto_ids,
};

/*************************** MODULE INIT / EXIT ***************************/
static int __init sha256_crypto_init(void)
{
    int cpu, ret;

    sha256_tfm = crypto_alloc_shash("sha256", 0, 0);
    if (IS_ERR(sha256_tfm)) {
        pr_err("sha256_crypto: failed to allocate shash transform: %ld\n",
               PTR_ERR(sha256_tfm));
        return PTR_ERR(sha256_tfm);
    }

    for_each_possible_cpu(cpu) {
        struct shash_desc *desc = kmalloc_node(
            sizeof(*desc) + crypto_shash_descsize(sha256_tfm),
            GFP_KERNEL, cpu_to_node(cpu));
        if (!desc) {
            pr_err("sha256_crypto: failed to allocate shash_desc for CPU %d\n", cpu);
            /* Clean up all CPUs allocated so far */
            for_each_possible_cpu(cpu) {
                kfree(per_cpu(sha256_desc, cpu));
                per_cpu(sha256_desc, cpu) = NULL;
            }
            crypto_free_shash(sha256_tfm);
            return -ENOMEM;
        }
        desc->tfm = sha256_tfm;
        per_cpu(sha256_desc, cpu) = desc;
    }

    ret = register_btf_kfunc_id_set(BPF_PROG_TYPE_XDP, &sha256_crypto_set);
    if (ret) {
        pr_err("sha256_crypto: XDP registration failed (%d)\n", ret);
        goto err_free;
    }

    ret = register_btf_kfunc_id_set(BPF_PROG_TYPE_SCHED_CLS, &sha256_crypto_set);
    if (ret)
        pr_warn("sha256_crypto: SCHED_CLS registration failed (%d), continuing\n", ret);

    ret = register_btf_kfunc_id_set(BPF_PROG_TYPE_SYSCALL, &sha256_crypto_set);
    if (ret)
        pr_warn("sha256_crypto: SYSCALL registration failed (%d), continuing\n", ret);

    pr_info("sha256_crypto: loaded — bpf_sha256_keyed_hash() ready (driver: %s)\n",
            crypto_shash_driver_name(sha256_tfm));
    return 0;

err_free:
    for_each_possible_cpu(cpu) {
        kfree(per_cpu(sha256_desc, cpu));
        per_cpu(sha256_desc, cpu) = NULL;
    }
    crypto_free_shash(sha256_tfm);
    return ret;
}

static void __exit sha256_crypto_exit(void)
{
    int cpu;

    for_each_possible_cpu(cpu) {
        kfree(per_cpu(sha256_desc, cpu));
        per_cpu(sha256_desc, cpu) = NULL;
    }
    crypto_free_shash(sha256_tfm);
    pr_info("sha256_crypto: unloaded\n");
}

module_init(sha256_crypto_init);
module_exit(sha256_crypto_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Research Module");
MODULE_DESCRIPTION("SHA-256 keyed hash kfunc for eBPF (Crypto API, SIMD-accelerated)");
MODULE_VERSION("1.0");

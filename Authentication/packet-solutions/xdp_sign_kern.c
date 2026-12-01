/*
 * xdp_sign_kern.c - LiHA sender at XDP for host-originated traffic.
 *
 * XDP only runs on receive, so the application sends through a veth pair
 * (app end in a netns, host end in the root ns). These programs run on the
 * host end's receive path, i.e. on every packet the application sends:
 *
 *   liha_xdp_sign  UDP/IPv4 with a key for its source address: compute the
 *                  same MAC as tc_prog_kern_02.c (liha_mac_input + the
 *                  use_kfunc selected hash), grow the head by IP_OPT_HASH_LEN
 *                  with bpf_xdp_adjust_head, write the option, set the MACs
 *                  from the next-hop cache (bpf_fib_lookup on a miss) and redirect to the NIC (devmap slot 0).
 *   liha_xdp_fwd   the same path without the MAC and option: the veth
 *                  baseline, so the cost of the veth hop is reported apart.
 *   liha_xdp_pass  XDP_PASS, for the NIC: mlx5 transmits redirected frames
 *                  only while an XDP program is attached to it.
 *
 * Packets that are not UDP/IPv4 without options go to the host stack
 * (XDP_PASS). A UDP packet with a key but no resolved neighbour is dropped
 * and counted: passing it would let the stack forward it unsigned.
 */
#include "sha256.h"

#ifndef AF_INET
#define AF_INET 2
#endif

struct {
    __uint(type, BPF_MAP_TYPE_DEVMAP);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} liha_tx_port SEC(".maps");

enum {
    XS_SIGNED, XS_FORWARDED, XS_PASS_OTHER, XS_PASS_NOKEY,
    XS_DROP_NOFIB, XS_DROP_HASH, XS_DROP_ADJUST, XS_MAX
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, XS_MAX);
    __type(key, __u32);
    __type(value, __u64);
} liha_xs_stats SEC(".maps");

static __always_inline void xs_count(__u32 k)
{
    __u64 *v = bpf_map_lookup_elem(&liha_xs_stats, &k);
    if (v)
        (*v)++;
}

/* Next-hop MACs per destination, filled from bpf_fib_lookup on the first
 * packet to that destination and reused after. Entries are not refreshed:
 * a neighbour change needs the map cleared (fine for a benchmark, not for
 * production, where a userspace agent or a timeout would refresh them). */
struct nh_entry {
    __u8 dmac[ETH_ALEN];
    __u8 smac[ETH_ALEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, struct nh_entry);
} liha_nh_cache SEC(".maps");

/* Next hop for the packet's destination, as the host would route it. */
static __always_inline int xs_fib(struct xdp_md *ctx, const struct iphdr *ip,
                                  struct bpf_fib_lookup *f)
{
    __builtin_memset(f, 0, sizeof(*f));
    f->family = AF_INET;
    f->tos = ip->tos;
    f->l4_protocol = ip->protocol;
    f->tot_len = bpf_ntohs(ip->tot_len) + IP_OPT_HASH_LEN;
    f->ipv4_src = ip->saddr;
    f->ipv4_dst = ip->daddr;
    f->ifindex = ctx->ingress_ifindex;
    return bpf_fib_lookup(ctx, f, sizeof(*f), 0);   /* as the host would forward it from veth1 */
}

/* Cached next hop; falls back to (and fills from) the FIB on a miss. */
static __always_inline int xs_nexthop(struct xdp_md *ctx, const struct iphdr *ip,
                                      struct nh_entry *nh)
{
    struct bpf_fib_lookup f;
    __u32 dst = ip->daddr;
    struct nh_entry *c = bpf_map_lookup_elem(&liha_nh_cache, &dst);

    if (c) {
        *nh = *c;
        return 0;
    }
    if (xs_fib(ctx, ip, &f) != BPF_FIB_LKUP_RET_SUCCESS)
        return -1;
    __builtin_memcpy(nh->dmac, f.dmac, ETH_ALEN);
    __builtin_memcpy(nh->smac, f.smac, ETH_ALEN);
    bpf_map_update_elem(&liha_nh_cache, &dst, nh, BPF_ANY);
    return 0;
}

/* Parse Ethernet + IPv4 (no options) + UDP. Returns the IP header or NULL. */
static __always_inline struct iphdr *xs_udp4(void *data, void *data_end)
{
    struct ethhdr *eth = data;
    struct iphdr *ip = (struct iphdr *)(eth + 1);

    if ((void *)(ip + 1) > data_end)
        return NULL;
    if (eth->h_proto != bpf_htons(ETH_P_IP) || ip->ihl != 5 || ip->protocol != IPPROTO_UDP)
        return NULL;
    return ip;
}

SEC("xdp.frags")
int liha_xdp_sign(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct nh_entry nh;
    BYTE hash[SHA256_BLOCK_SIZE];
    struct ethhdr eth_saved;
    struct iphdr ip_saved, mac_hdr;
    __u32 k0 = 0;
    int i, ret;

    struct iphdr *ip = xs_udp4(data, data_end);
    if (!ip) {
        xs_count(XS_PASS_OTHER);
        return XDP_PASS;
    }
    struct ip_auth_data *auth = lookup_auth_key(ip->saddr);
    if (!auth) {
        xs_count(XS_PASS_NOKEY);
        return XDP_PASS;
    }
    struct { __u8 use_kfunc; } *cfg = bpf_map_lookup_elem(&config_map, &k0);
    if (!cfg) {
        xs_count(XS_DROP_HASH);
        return XDP_DROP;
    }

    /* MAC over a copy of the header, exactly as the TC signer does. */
    ip_saved = *ip;
    mac_hdr = *ip;
    mac_hdr.check = 0;
    liha_mac_input(&mac_hdr, 0);
    __builtin_memset(hash, 0, sizeof(hash));
    if (cfg->use_kfunc == 2)
        ret = bpf_sha256_keyed_hash(auth->key, 64, (BYTE *)&mac_hdr, sizeof(mac_hdr), hash);
    else if (cfg->use_kfunc == 1)
        ret = bpf_sha256_hash(auth->key, 64, (BYTE *)&mac_hdr, sizeof(mac_hdr), hash);
    else if (cfg->use_kfunc == 0)
        ret = compute_keyed_hash_from_map_dynamic((BYTE *)&mac_hdr, sizeof(mac_hdr), hash, auth->key);
    else
        ret = -1;
    if (ret != 0) {
        xs_count(XS_DROP_HASH);
        return XDP_DROP;
    }

    if (xs_nexthop(ctx, &ip_saved, &nh)) {
        xs_count(XS_DROP_NOFIB);
        return XDP_DROP;
    }
    eth_saved = *(struct ethhdr *)data;
    __builtin_memcpy(eth_saved.h_dest, nh.dmac, ETH_ALEN);
    __builtin_memcpy(eth_saved.h_source, nh.smac, ETH_ALEN);

    /* Grow the head: the frame already has XDP headroom, so this moves a pointer. */
    if (bpf_xdp_adjust_head(ctx, -(int)IP_OPT_HASH_LEN)) {
        xs_count(XS_DROP_ADJUST);
        return XDP_DROP;
    }
    data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    struct iphdr *nip = (struct iphdr *)(eth + 1);
    __u8 *opt = (__u8 *)(nip + 1);
    if ((void *)(opt + IP_OPT_HASH_LEN) > data_end) {
        xs_count(XS_DROP_ADJUST);
        return XDP_DROP;
    }
    *eth = eth_saved;
    *nip = ip_saved;
    nip->ihl = (sizeof(struct iphdr) + IP_OPT_HASH_LEN) / 4;
    nip->tot_len = bpf_htons(bpf_ntohs(ip_saved.tot_len) + IP_OPT_HASH_LEN);
    nip->check = 0;
    opt[0] = IP_OPT_HASH_ID;
    opt[1] = IP_OPT_HASH_LEN;
    opt[2] = 0x12;
    opt[3] = 0x34;
#pragma unroll
    for (i = 0; i < 32; i++)
        opt[4 + i] = hash[i];
    nip->check = calculate_ip_checksum(nip, sizeof(struct iphdr) + IP_OPT_HASH_LEN);

    xs_count(XS_SIGNED);
    return bpf_redirect_map(&liha_tx_port, 0, 0);
}

SEC("xdp.frags")
int liha_xdp_fwd(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct nh_entry nh;

    struct iphdr *ip = xs_udp4(data, data_end);
    if (!ip) {
        xs_count(XS_PASS_OTHER);
        return XDP_PASS;
    }
    if (xs_nexthop(ctx, ip, &nh)) {
        xs_count(XS_DROP_NOFIB);
        return XDP_DROP;
    }
    struct ethhdr *eth = data;
    __builtin_memcpy(eth->h_dest, nh.dmac, ETH_ALEN);
    __builtin_memcpy(eth->h_source, nh.smac, ETH_ALEN);
    xs_count(XS_FORWARDED);
    return bpf_redirect_map(&liha_tx_port, 0, 0);
}

SEC("xdp.frags")
int liha_xdp_pass(struct xdp_md *ctx)
{
    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";

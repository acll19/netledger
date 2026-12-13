//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

char __license[] SEC("license") = "Dual MIT/GPL";

#ifndef IPPROTO_TCP
#define IPPROTO_TCP 6
#endif

#ifndef IPPROTO_UDP
#define IPPROTO_UDP 17
#endif

#define ETH_P_IP 0x0800

#define EGRESS 0
#define INGRESS 1

struct conn_tuple
{
    __u32 src_ip;
    __u32 dst_ip;
    __u16 src_port;
    __u16 dst_port;
    __u8 proto;
};

struct conn_stats_key
{
    struct conn_tuple tuple;
    __u8 conn_direction;
    __u64 cgroup_id;
};

struct conn_stats_value
{
    __u64 generation;
    __u64 bytes;
};

struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 262144);
    __type(key, struct conn_stats_key);
    __type(value, struct conn_stats_value);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} conn_stats SEC(".maps");

/* Parse an IPv4 TCP/UDP packet and fill its 5-tuple. */
static __always_inline int
parse_ipv4_tuple(struct __sk_buff *skb, struct conn_tuple *pkt)
{
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    void *cursor = data;

    struct ethhdr *eth = cursor;
    if ((void *)eth + sizeof(*eth) <= data_end &&
        eth->h_proto == bpf_htons(ETH_P_IP))
        cursor += sizeof(*eth);

    struct iphdr *iph = cursor;
    if ((void *)iph + sizeof(*iph) > data_end ||
        iph->version != 4 ||
        iph->ihl < 5)
        return -1;

    pkt->src_ip = iph->saddr;
    pkt->dst_ip = iph->daddr;
    pkt->proto = iph->protocol;

    cursor += iph->ihl * 4;
    if (cursor > data_end)
        return -1;

    if (iph->protocol == IPPROTO_TCP)
    {
        struct tcphdr *th = cursor;
        if ((void *)th + sizeof(*th) > data_end)
            return -1;

        pkt->src_port = bpf_ntohs(th->source);
        pkt->dst_port = bpf_ntohs(th->dest);
        return 0;
    }

    if (iph->protocol == IPPROTO_UDP)
    {
        struct udphdr *uh = cursor;
        if ((void *)uh + sizeof(*uh) > data_end)
            return -1;

        pkt->src_port = bpf_ntohs(uh->source);
        pkt->dst_port = bpf_ntohs(uh->dest);
        return 0;
    }

    return -1;
}

static __always_inline int
account_packet(struct __sk_buff *skb, __u8 direction)
{
    struct conn_tuple tuple = {};
    if (parse_ipv4_tuple(skb, &tuple) < 0)
        return 1;

    struct conn_stats_key key = {
        .tuple = tuple,
        .conn_direction = direction,
        .cgroup_id = bpf_get_current_cgroup_id(),
    };

    struct conn_stats_value initial_stats = {
        .generation = bpf_ktime_get_ns(),
    };
    bpf_map_update_elem(&conn_stats, &key, &initial_stats, BPF_NOEXIST);

    struct conn_stats_value *stats = bpf_map_lookup_elem(&conn_stats, &key);
    if (stats)
        __sync_fetch_and_add(&stats->bytes, skb->len);

    return 1;
}

SEC("cgroup_skb/ingress")
int cg_ingress(struct __sk_buff *skb)
{
    return account_packet(skb, INGRESS);
}

SEC("cgroup_skb/egress")
int cg_egress(struct __sk_buff *skb)
{
    return account_packet(skb, EGRESS);
}

// p3_ssh_map.bpf.c - socket filter that COUNTS packets into a BPF map.
//   map[IDX_IP]  = every IPv4 packet seen
//   map[IDX_SSH] = TCP packets on the SSH port (22)
// Always returns DROP_PACKET: we don't queue packets, userspace reads the map.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/in.h>
#include <stddef.h>

#define SSH_PORT     22
#define DROP_PACKET  0
#define IP_IHL_MASK  0x0f
#define IDX_IP       0
#define IDX_SSH      1
#define COUNT_BY     1

unsigned long long load_byte(void *skb, unsigned long long off) asm("llvm.bpf.load.byte");
unsigned long long load_half(void *skb, unsigned long long off) asm("llvm.bpf.load.half");

// bpf_map_lookup_elem is helper BPF_FUNC_map_lookup_elem; returns a pointer to
// the value for the given key, or NULL.
static void *(*bpf_map_lookup_elem)(void *map, const void *key) =
        (void *)BPF_FUNC_map_lookup_elem;

// Old-style map definition; the loader creates the map and patches its fd in.
struct bpf_map_def {
        unsigned int type, key_size, value_size, max_entries, map_flags;
};
struct bpf_map_def __attribute__((section("maps"), used)) counters = {
        .type        = BPF_MAP_TYPE_ARRAY,
        .key_size    = sizeof(__u32),
        .value_size  = sizeof(__u64),
        .max_entries = 2,
};

static void bump(__u32 idx)
{
        __u64 *v = bpf_map_lookup_elem(&counters, &idx);
        if (v)
                __sync_fetch_and_add(v, COUNT_BY);
}

__attribute__((section("socket"), used))
int count_ssh(void *skb)
{
        if (load_half(skb, offsetof(struct ethhdr, h_proto)) != ETH_P_IP)
                return DROP_PACKET;
        bump(IDX_IP);

        if (load_byte(skb, ETH_HLEN + offsetof(struct iphdr, protocol)) != IPPROTO_TCP)
                return DROP_PACKET;

        unsigned long long ihl = (load_byte(skb, ETH_HLEN) & IP_IHL_MASK) * 4;
        unsigned long long sport = load_half(skb, ETH_HLEN + ihl + offsetof(struct tcphdr, source));
        unsigned long long dport = load_half(skb, ETH_HLEN + ihl + offsetof(struct tcphdr, dest));
        if (sport == SSH_PORT || dport == SSH_PORT)
                bump(IDX_SSH);

        return DROP_PACKET;
}

char _license[] __attribute__((section("license"), used)) = "GPL";

// p2_ssh.bpf.c - socket filter: keep ONLY TCP packets on the SSH port (22).
// Return value = bytes of the packet to give our socket: -1 keeps all, 0 drops.
#include <linux/bpf.h>
#include <linux/if_ether.h>   // struct ethhdr, ETH_P_IP, ETH_HLEN
#include <linux/ip.h>         // struct iphdr
#include <linux/tcp.h>        // struct tcphdr
#include <linux/in.h>         // IPPROTO_TCP
#include <stddef.h>           // offsetof

#define SSH_PORT     22       // well-known SSH port (see /etc/services)
#define KEEP_PACKET  (-1)     // keep the whole packet (max snaplen)
#define DROP_PACKET  0        // drop it from our socket's view
#define IP_IHL_MASK  0x0f     // low nibble of byte 0 = IP header length, in 32-bit words

// Classic packet loads (emit LD_ABS/LD_IND); results are in host byte order.
unsigned long long load_byte(void *skb, unsigned long long off) asm("llvm.bpf.load.byte");
unsigned long long load_half(void *skb, unsigned long long off) asm("llvm.bpf.load.half");

__attribute__((section("socket"), used))
int only_ssh(void *skb)
{
        if (load_half(skb, offsetof(struct ethhdr, h_proto)) != ETH_P_IP)
                return DROP_PACKET;                       // not IPv4
        if (load_byte(skb, ETH_HLEN + offsetof(struct iphdr, protocol)) != IPPROTO_TCP)
                return DROP_PACKET;                       // not TCP

        unsigned long long ihl = (load_byte(skb, ETH_HLEN) & IP_IHL_MASK) * 4;
        unsigned long long sport = load_half(skb, ETH_HLEN + ihl + offsetof(struct tcphdr, source));
        unsigned long long dport = load_half(skb, ETH_HLEN + ihl + offsetof(struct tcphdr, dest));

        if (sport == SSH_PORT || dport == SSH_PORT)
                return KEEP_PACKET;                       // SSH
        return DROP_PACKET;                               // TCP but not SSH
}

char _license[] __attribute__((section("license"), used)) = "GPL";

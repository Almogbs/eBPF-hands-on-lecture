# eBPF From Zero - A Hands-On Lecture (with 3 working programs)

This is a lecture for someone who has **never used eBPF**. By the end you will
understand what eBPF is, and you will have built and run **three** real programs
on an ARM64 Linux target:

1. **Simple exec tracer** - prints a line every time a program is launched.
2. **Simple packet filter** - lets your socket see *only* SSH (TCP port 22) packets.
3. **Packet filter + map** - the same filter, but it *counts* packets in a kernel
   table that userspace reads live.

Every program below was compiled and run on the target. All source is included
verbatim, with copy-paste commands so you can try each one yourself.

- **Target**: an ARM64 Linux board (kernel 6.12), reached over a serial console and a
  point-to-point network link.
- **Host**: a development machine with an aarch64 cross toolchain (`aarch64-linux-gnu-*`) and `clang`.

---

# Part 1 - What is eBPF? (the lecture)

## 1.1 The one-sentence definition

eBPF lets you load a tiny program **into the running kernel**, where the kernel runs
it at a chosen **hook** (a network packet arriving, a process starting, a function
being called...). You do this **without writing a kernel module and without
rebooting**.

## 1.2 Why would you want that?

- **Observability**: watch what the kernel is doing live - which programs run, which
  packets arrive, how long a function takes - with almost no overhead.
- **Networking**: filter, count, or redirect packets very early and very fast.
- **Safety**: a buggy kernel *module* can crash the machine. A buggy eBPF program
  cannot - the kernel **verifies** it before running it (more below).
- **No rebuild loop**: you change behavior on a *running* kernel. For us that means no
  rebuild + reflash + reboot of the target just to add a probe.

## 1.3 The single most important idea: there are always TWO halves

```
        USERSPACE                                   KERNEL
  ┌──────────────────────┐                   ┌──────────────────────────────┐
  │  loader program (C)   │   bpf() syscall   │   verifier ──► JIT compiler   │
  │  - a normal process   │ ────────────────► │      │             │         │
  │  - loads + attaches    │   BPF_PROG_LOAD   │      ▼             ▼         │
  │  - reads results       │ ◄──────────────── │  accept/reject  native arm64 │
  │                        │   a file descriptor                   │         │
  │                        │                   │   hook ─fires─► [ program ]  │
  │  read map / trace_pipe │ ◄──────────────── │   maps  /  trace buffer       │
  └──────────────────────┘                   └──────────────────────────────┘
```

- The **loader** is an ordinary userspace program (plain C). It does not run in the
  kernel. Its job is to *install* the eBPF program and then read its results.
- The **eBPF program** is the small piece of code that actually runs **inside the
  kernel**, at the hook.
- They communicate through **file descriptors** and **maps** (shared tables).

When people say "I wrote an eBPF program", they almost always mean **both** halves.

## 1.4 How a program gets into the kernel

Everything goes through **one syscall**: `bpf()`. The loader calls
`bpf(BPF_PROG_LOAD, ...)` and hands the kernel the program's **bytecode** (a small
RISC-like instruction set, ~10 registers). The kernel then:

1. **Verifies** it - statically proves the program cannot crash, loop forever, or
   read memory it shouldn't. If the proof fails, the load is **rejected** and you get
   a "verifier log" explaining why. This is the safety guarantee.
2. **JIT-compiles** it to native arm64 - so it runs at full speed.
3. Returns a **file descriptor** representing the loaded program.

The bytecode itself is produced by **clang** (`clang -target bpf`) from C source.
gcc cannot emit eBPF bytecode; clang is the compiler for the in-kernel half.

## 1.5 What can the eBPF program do? (it is sandboxed)

It is **not** normal kernel code. It may only:
- call **helper functions** - a fixed, curated allowlist (e.g. `bpf_trace_printk`,
  `bpf_map_lookup_elem`), and the set is *restricted per program type*;
- read its **context** (the packet, the event) within bounds the verifier checks;
- use **maps** for state.

It may **not** call arbitrary kernel functions, dereference arbitrary pointers, read
random kernel variables, or loop unbounded. The verifier enforces all of this.

## 1.6 Hooks (program types) and maps

A **hook** is where your program runs. Common ones: `tracepoint` (a named kernel
event), `kprobe` (any kernel function), `socket_filter` (packets on a socket), `XDP`
/ `tc` (packets in the datapath). Each is a **program type** (`BPF_PROG_TYPE_*`).

A **map** is a kernel-resident key/value table that both the eBPF program and
userspace can read/write. It is how a program keeps state across events and reports
it to userspace. We use one in Program 3.

## 1.7 The build pattern we use (memorize it)

Normally a library called **libbpf** does the loading and "relocations" for you. On
this target we could not cross-build libbpf, so our loaders make the raw `bpf()` calls
themselves. That is actually great for learning - you see every step libbpf hides:

```
write X.bpf.c ──clang -target bpf──► X.bpf.o ──readelf+dd──► raw bytecode ──xxd -i──► C array
                                                                                        │
loader.c (embed the array) ──aarch64 gcc -static──► binary ──scp via the relay host──► target ──run──┘
   loader: bpf(BPF_PROG_LOAD) → verifier+JIT → attach → read results
```

---

# Part 2 - Setup (do this once)

## 2.1 Install the compiler (dev-desktop)
```bash
sudo yum install -y clang        # clang compiles the .bpf.c into eBPF bytecode
clang --version | head -1        # expect 11.x
```

## 2.2 The kernel must support eBPF
All already enabled on this target's kernel:
```
CONFIG_BPF_SYSCALL=y   CONFIG_BPF_JIT=y      # the bpf() syscall + native JIT
CONFIG_BPF_EVENTS=y    CONFIG_PERF_EVENTS=y  # attach to tracepoints (Program 1)
CONFIG_TRACEPOINTS=y                          # the tracepoints themselves
CONFIG_PACKET=y                               # AF_PACKET raw sockets (Programs 2 & 3)
```

## 2.3 The generic "copy to target" step (used by all 3 programs)
```bash
scp <binary> user@relay-host:/tmp/                                   # dev-desktop -> relay host
ssh user@relay-host 'scp -o StrictHostKeyChecking=no /tmp/<binary> root@<target-ip>:/tmp/'   # relay host -> target
```

---

# Part 3 - Program 1: Simple exec tracer

**Goal**: print a line in the kernel trace buffer every time any program is `exec`'d.
**Hook**: the `sched:sched_process_exec` tracepoint (fires on every program launch).

## 3.1 The eBPF program - `p1_exec.bpf.c`
```c
// p1_exec.bpf.c - tracepoint program: print a line whenever a program is exec'd.
#include <linux/bpf.h>

// bpf_trace_printk is helper BPF_FUNC_trace_printk (id from include/uapi/linux/bpf.h).
static long (*bpf_trace_printk)(const char *fmt, __u32 fmt_size, ...) =
        (void *)BPF_FUNC_trace_printk;

__attribute__((section("tracepoint/sched/sched_process_exec"), used))
int on_exec(void *ctx)
{
        char msg[] = "exec\n";
        bpf_trace_printk(msg, sizeof(msg));
        return 0;
}

char _license[] __attribute__((section("license"), used)) = "GPL";
```
Notes for a newcomer:
- `bpf_trace_printk` is declared as a function pointer set to the **helper name**
  `BPF_FUNC_trace_printk` (not a magic number). Calling it makes clang emit a "call
  helper" instruction; at runtime the kernel routes it to the real helper that writes
  to the trace buffer.
- `section(...)` is a label our loader uses to find the code; `used` stops the
  optimizer from deleting the function; the `"GPL"` license is required to use
  `bpf_trace_printk`.

## 3.2 The loader - `p1_exec.c`
```c
// p1_exec.c - loader for the exec tracepoint program (no libbpf).
#define _GNU_SOURCE
#include <linux/bpf.h>
#include <linux/perf_event.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

// clang-compiled bytecode of p1_exec.bpf.c
static unsigned char prog[] = {
  0xb7, 0x01, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x6b, 0x1a, 0xfc, 0xff,
  0x00, 0x00, 0x00, 0x00, 0xb7, 0x01, 0x00, 0x00, 0x65, 0x78, 0x65, 0x63,
  0x63, 0x1a, 0xf8, 0xff, 0x00, 0x00, 0x00, 0x00, 0xbf, 0xa1, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x07, 0x01, 0x00, 0x00, 0xf8, 0xff, 0xff, 0xff,
  0xb7, 0x02, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x85, 0x00, 0x00, 0x00,
  0x06, 0x00, 0x00, 0x00, 0xb7, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

#define TP_ID_PATH "/sys/kernel/debug/tracing/events/sched/sched_process_exec/id"
#define TRACE_PIPE "/sys/kernel/debug/tracing/trace_pipe"

static long sys_bpf(enum bpf_cmd cmd, union bpf_attr *attr)
{
        return syscall(__NR_bpf, cmd, attr, sizeof(*attr));
}

int main(void)
{
        union bpf_attr attr;
        struct perf_event_attr pe;
        char idbuf[16] = {0}, line[512], verlog[8192] = {0};
        int prog_fd, perf_fd, fd, n, i;

        // 1) load the program into the kernel (verifier + JIT)
        memset(&attr, 0, sizeof(attr));
        attr.prog_type = BPF_PROG_TYPE_TRACEPOINT;
        attr.insn_cnt  = sizeof(prog) / sizeof(struct bpf_insn);
        attr.insns     = (unsigned long)prog;
        attr.license   = (unsigned long)"GPL";
        attr.log_buf   = (unsigned long)verlog;
        attr.log_size  = sizeof(verlog);
        attr.log_level = 1;
        prog_fd = sys_bpf(BPF_PROG_LOAD, &attr);
        if (prog_fd < 0) { perror("BPF_PROG_LOAD"); if (verlog[0]) fputs(verlog, stderr); return 1; }

        // 2) look up the tracepoint's numeric id
        fd = open(TP_ID_PATH, O_RDONLY);
        if (fd < 0) { perror("open tracepoint id"); return 1; }
        read(fd, idbuf, sizeof(idbuf) - 1); close(fd);

        // 3) open the tracepoint as a perf event
        memset(&pe, 0, sizeof(pe));
        pe.type   = PERF_TYPE_TRACEPOINT;
        pe.size   = sizeof(pe);
        pe.config = atoi(idbuf);
        perf_fd = syscall(__NR_perf_event_open, &pe, -1, 0, -1, 0); // pid=-1, cpu=0
        if (perf_fd < 0) { perror("perf_event_open"); return 1; }

        // 4) attach our program and enable the event
        ioctl(perf_fd, PERF_EVENT_IOC_SET_BPF, prog_fd);
        ioctl(perf_fd, PERF_EVENT_IOC_ENABLE, 0);
        printf("attached to sched_process_exec; triggering 3 execs...\n");

        // 5) trigger: fork children that exec /bin/sh
        for (i = 0; i < 3; i++)
                if (fork() == 0) { execl("/bin/sh", "sh", "-c", "exit", (char *)NULL); _exit(0); }
                else wait(NULL);

        // 6) read what the program printed to the kernel trace buffer
        fd = open(TRACE_PIPE, O_RDONLY | O_NONBLOCK);
        usleep(200000);
        while ((n = read(fd, line, sizeof(line) - 1)) > 0) { line[n] = 0; fputs(line, stdout); }
        return 0;
}
```
How the loader works: **load** the program (`BPF_PROG_LOAD`) → **find** the
tracepoint's id in `tracefs` → **open** it as a perf event (`perf_event_open`) →
**attach** our program (`PERF_EVENT_IOC_SET_BPF`) and **enable** it → **trigger** a few
execs → **read** the trace buffer.

## 3.3 Build, copy, run
```bash
cd /tmp
clang -O2 -target bpf -c p1_exec.bpf.c -o p1_exec.bpf.o          # compile the eBPF program
# (the bytecode array above was produced by: readelf -S -W p1_exec.bpf.o ; dd ... ; xxd -i)
aarch64-linux-gnu-gcc -static -O2 -Wall -o p1_exec p1_exec.c   # compile the loader
aarch64-linux-gnu-strip p1_exec
# copy to target (generic step from 2.3), then on the target:
/tmp/p1_exec
```
Expected:
```
attached to sched_process_exec; triggering 3 execs...
   sh-535 [003] ...21 16520.087844: bpf_trace_printk: exec
   sh-536 [004] ...21 16520.088265: bpf_trace_printk: exec
   sh-537 [005] ...21 16520.088694: bpf_trace_printk: exec
```
Each line is your code running **inside the kernel**, once per program launch.

---

# Part 4 - Program 2: Simple packet filter (only SSH / port 22)

**Goal**: open a packet-sniffing socket, but have an eBPF program in the kernel let
through **only TCP packets on port 22 (SSH)** - everything else is dropped before your
socket sees it. This is read-only and cannot disturb real traffic.

**Hook**: `socket_filter` on an `AF_PACKET` raw socket. The filter's **return value**
is how many bytes of the packet your socket gets: `-1` = the whole packet, `0` = drop.

## 4.1 The eBPF program - `p2_ssh.bpf.c`
```c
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
```
How to read a packet field (the key skill): you do **not** guess byte offsets. You
read the field's position from the kernel struct with `offsetof`:
- ethertype = `offsetof(struct ethhdr, h_proto)` = 12
- IP protocol = `ETH_HLEN + offsetof(struct iphdr, protocol)` = 14 + 9 = 23
- TCP ports = `ETH_HLEN + ihl + offsetof(struct tcphdr, source/dest)`

`load_byte`/`load_half` are the classic packet-read builtins for socket filters; they
return the value already in host byte order, so you compare directly (no `ntohs`).
The constants come from the headers: `ETH_P_IP`, `ETH_HLEN` (`if_ether.h`),
`IPPROTO_TCP` (`in.h`); `SSH_PORT` is named (port 22 from `/etc/services`).

## 4.2 The loader - `p2_ssh.c`
```c
// p2_ssh.c - loader for the SSH-only socket filter (no libbpf).
#define _GNU_SOURCE
#include <linux/bpf.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#ifndef SO_ATTACH_BPF
#define SO_ATTACH_BPF 50          // from asm-generic/socket.h (define if header lacks it)
#endif

// clang-compiled bytecode of p2_ssh.bpf.c
static unsigned char prog[] = {
  0xbf, 0x16, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xb7, 0x07, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00,
  0x55, 0x00, 0x15, 0x00, 0x00, 0x08, 0x00, 0x00, 0x30, 0x00, 0x00, 0x00,
  0x17, 0x00, 0x00, 0x00, 0x55, 0x00, 0x13, 0x00, 0x06, 0x00, 0x00, 0x00,
  0x30, 0x00, 0x00, 0x00, 0x0e, 0x00, 0x00, 0x00, 0xbf, 0x07, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x67, 0x07, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
  0x57, 0x07, 0x00, 0x00, 0x3c, 0x00, 0x00, 0x00, 0xbf, 0x78, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x07, 0x08, 0x00, 0x00, 0x0e, 0x00, 0x00, 0x00,
  0x48, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xbf, 0x08, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x07, 0x07, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00,
  0x48, 0x70, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xb7, 0x07, 0x00, 0x00,
  0x01, 0x00, 0x00, 0x00, 0xb7, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
  0x15, 0x00, 0x01, 0x00, 0x16, 0x00, 0x00, 0x00, 0xb7, 0x01, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x15, 0x08, 0x01, 0x00, 0x16, 0x00, 0x00, 0x00,
  0xb7, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4f, 0x17, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x57, 0x07, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
  0x87, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xbf, 0x70, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

static long sys_bpf(enum bpf_cmd cmd, union bpf_attr *attr)
{
        return syscall(__NR_bpf, cmd, attr, sizeof(*attr));
}

int main(int argc, char **argv)
{
        const char *ifname = (argc > 1) ? argv[1] : "<iface>";
        int want = (argc > 2) ? atoi(argv[2]) : 10;
        union bpf_attr attr;
        struct sockaddr_ll sll;
        unsigned char buf[2048];
        char verlog[8192] = {0};
        int prog_fd, sock, got = 0;

        // 1) load the filter program
        memset(&attr, 0, sizeof(attr));
        attr.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
        attr.insn_cnt  = sizeof(prog) / sizeof(struct bpf_insn);
        attr.insns     = (unsigned long)prog;
        attr.license   = (unsigned long)"GPL";
        attr.log_buf   = (unsigned long)verlog;
        attr.log_size  = sizeof(verlog);
        attr.log_level = 1;
        prog_fd = sys_bpf(BPF_PROG_LOAD, &attr);
        if (prog_fd < 0) { perror("BPF_PROG_LOAD"); if (verlog[0]) fputs(verlog, stderr); return 1; }

        // 2) raw packet socket bound to the interface
        sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
        memset(&sll, 0, sizeof(sll));
        sll.sll_family   = AF_PACKET;
        sll.sll_protocol = htons(ETH_P_ALL);
        sll.sll_ifindex  = if_nametoindex(ifname);
        if (sll.sll_ifindex == 0) { fprintf(stderr, "no iface %s\n", ifname); return 1; }
        bind(sock, (struct sockaddr *)&sll, sizeof(sll));

        // 3) attach the eBPF filter to the socket
        if (setsockopt(sock, SOL_SOCKET, SO_ATTACH_BPF, &prog_fd, sizeof(prog_fd)) < 0) {
                perror("SO_ATTACH_BPF"); return 1;
        }
        printf("SSH sniffer on %s (filter accepts only TCP:22), %d packets:\n", ifname, want);

        // 4) only SSH packets reach us; print length + ports
        while (got < want) {
                int n = recv(sock, buf, sizeof(buf), 0);
                if (n < (int)(ETH_HLEN + sizeof(struct iphdr) + 4)) continue;
                unsigned char *ip = buf + ETH_HLEN;
                int ihl = (ip[0] & 0x0f) * 4;
                unsigned char *tcp = ip + ihl;
                printf("  %d bytes   port %u -> %u\n", n,
                       ntohs(*(unsigned short *)tcp), ntohs(*(unsigned short *)(tcp + 2)));
                got++;
        }
        return 0;
}
```
How the loader works: **load** the filter → open an **AF_PACKET** raw socket → **bind**
it to `<iface>` → **attach** the filter with `setsockopt(SO_ATTACH_BPF)` → **receive**;
only SSH packets arrive, so we just print their length and ports.

## 4.3 Build, copy, run
```bash
cd /tmp
clang -O2 -target bpf -c p2_ssh.bpf.c -o p2_ssh.bpf.o
aarch64-linux-gnu-gcc -static -O2 -Wall -o p2_ssh p2_ssh.c
aarch64-linux-gnu-strip p2_ssh
# copy to target (2.3), then on the target:
/tmp/p2_ssh <iface> 10
```
Generate SSH traffic (your `ssh`/`scp` to the target is port-22 traffic). Expected:
```
SSH sniffer on <iface> (filter accepts only TCP:22), 10 packets:
  92 bytes   port 50432 -> 22
  76 bytes   port 22 -> 50432
```
If you `ping` the target now, **nothing** prints - the kernel filter dropped the ICMP
before your socket saw it. That is the eBPF condition working.

---

# Part 5 - Program 3: Packet filter + a counting map

**Goal**: same SSH filter, but instead of printing each packet, the eBPF program
**counts** packets in a kernel **map**, and userspace reads the live counts. This
introduces the third core primitive: **maps**.

## 5.1 The eBPF program - `p3_ssh_map.bpf.c`
```c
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
```
New ideas:
- A **map** is declared (`struct bpf_map_def ... counters`) - an array of 2 `u64`
  counters. The eBPF program looks up a counter with `bpf_map_lookup_elem` and
  increments it atomically with `__sync_fetch_and_add` (a BPF atomic-add).
- It always returns `DROP_PACKET` - we are counting, not capturing, so nothing is
  queued to a socket; userspace reads the **map** instead.

## 5.2 The loader - `p3_ssh_map.c`
```c
// p3_ssh_map.c - loader for the counting SSH filter (no libbpf).
// Creates a BPF map, patches its fd into the program's map references
// (the job libbpf normally does), attaches the filter, polls the counters.
#define _GNU_SOURCE
#include <linux/bpf.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <stdint.h>

#ifndef SO_ATTACH_BPF
#define SO_ATTACH_BPF 50
#endif

#define IDX_IP    0
#define IDX_SSH   1
#define LD_IMM64  (BPF_LD | BPF_IMM | BPF_DW)   // opcode of a 64-bit load (= 0x18)

// clang-compiled bytecode of p3_ssh_map.bpf.c (map refs are LD_IMM64 placeholders)
static unsigned char prog[] = {
  0xbf, 0x16, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00,
  0x0c, 0x00, 0x00, 0x00, 0x55, 0x00, 0x21, 0x00, 0x00, 0x08, 0x00, 0x00,
  0xb7, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x63, 0x1a, 0xf8, 0xff,
  0x00, 0x00, 0x00, 0x00, 0xbf, 0xa2, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x07, 0x02, 0x00, 0x00, 0xf8, 0xff, 0xff, 0xff, 0x18, 0x01, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x85, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x15, 0x00, 0x02, 0x00,
  0x00, 0x00, 0x00, 0x00, 0xb7, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
  0xdb, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x00, 0x00, 0x00,
  0x17, 0x00, 0x00, 0x00, 0x55, 0x00, 0x15, 0x00, 0x06, 0x00, 0x00, 0x00,
  0x30, 0x00, 0x00, 0x00, 0x0e, 0x00, 0x00, 0x00, 0xbf, 0x08, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x67, 0x08, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
  0x57, 0x08, 0x00, 0x00, 0x3c, 0x00, 0x00, 0x00, 0xbf, 0x87, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x07, 0x07, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00,
  0x48, 0x70, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xbf, 0x07, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x07, 0x08, 0x00, 0x00, 0x0e, 0x00, 0x00, 0x00,
  0x48, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x15, 0x00, 0x01, 0x00,
  0x16, 0x00, 0x00, 0x00, 0x55, 0x07, 0x09, 0x00, 0x16, 0x00, 0x00, 0x00,
  0xb7, 0x06, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x63, 0x6a, 0xfc, 0xff,
  0x00, 0x00, 0x00, 0x00, 0xbf, 0xa2, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x07, 0x02, 0x00, 0x00, 0xfc, 0xff, 0xff, 0xff, 0x18, 0x01, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x85, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x15, 0x00, 0x01, 0x00,
  0x00, 0x00, 0x00, 0x00, 0xdb, 0x60, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0xb7, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00
};

static long sys_bpf(enum bpf_cmd cmd, union bpf_attr *attr)
{
        return syscall(__NR_bpf, cmd, attr, sizeof(*attr));
}

// Read counter at index `idx` from the map.
static uint64_t map_get(int map_fd, uint32_t idx)
{
        union bpf_attr attr;
        uint64_t val = 0;

        memset(&attr, 0, sizeof(attr));
        attr.map_fd = map_fd;
        attr.key    = (unsigned long)&idx;
        attr.value  = (unsigned long)&val;
        sys_bpf(BPF_MAP_LOOKUP_ELEM, &attr);
        return val;
}

int main(int argc, char **argv)
{
        const char *ifname = (argc > 1) ? argv[1] : "<iface>";
        int secs = (argc > 2) ? atoi(argv[2]) : 15;
        union bpf_attr attr;
        struct sockaddr_ll sll;
        char verlog[8192] = {0};
        int map_fd, prog_fd, sock, i;

        // 1) create the array map (2 x u64 counters)
        memset(&attr, 0, sizeof(attr));
        attr.map_type    = BPF_MAP_TYPE_ARRAY;
        attr.key_size    = sizeof(uint32_t);
        attr.value_size  = sizeof(uint64_t);
        attr.max_entries = 2;
        map_fd = sys_bpf(BPF_MAP_CREATE, &attr);
        if (map_fd < 0) { perror("BPF_MAP_CREATE"); return 1; }

        // 2) patch each map reference: set src_reg = BPF_PSEUDO_MAP_FD and imm = map_fd
        //    (this is what libbpf does from the ELF relocations).
        for (i = 0; i + (int)sizeof(struct bpf_insn) * 2 <= (int)sizeof(prog); ) {
                if (prog[i] == LD_IMM64) {
                        prog[i + 1] = (prog[i + 1] & 0x0f) | (BPF_PSEUDO_MAP_FD << 4);
                        *(int32_t *)(prog + i + 4) = map_fd;
                        i += sizeof(struct bpf_insn) * 2;     // LD_IMM64 spans 2 slots
                } else {
                        i += sizeof(struct bpf_insn);
                }
        }

        // 3) load the program
        memset(&attr, 0, sizeof(attr));
        attr.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
        attr.insn_cnt  = sizeof(prog) / sizeof(struct bpf_insn);
        attr.insns     = (unsigned long)prog;
        attr.license   = (unsigned long)"GPL";
        attr.log_buf   = (unsigned long)verlog;
        attr.log_size  = sizeof(verlog);
        attr.log_level = 1;
        prog_fd = sys_bpf(BPF_PROG_LOAD, &attr);
        if (prog_fd < 0) { perror("BPF_PROG_LOAD"); if (verlog[0]) fputs(verlog, stderr); return 1; }

        // 4) AF_PACKET socket on the interface, attach the filter
        sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
        memset(&sll, 0, sizeof(sll));
        sll.sll_family   = AF_PACKET;
        sll.sll_protocol = htons(ETH_P_ALL);
        sll.sll_ifindex  = if_nametoindex(ifname);
        if (sll.sll_ifindex == 0) { fprintf(stderr, "no iface %s\n", ifname); return 1; }
        bind(sock, (struct sockaddr *)&sll, sizeof(sll));
        if (setsockopt(sock, SOL_SOCKET, SO_ATTACH_BPF, &prog_fd, sizeof(prog_fd)) < 0) {
                perror("SO_ATTACH_BPF"); return 1;
        }

        // 5) poll the map and print live counts
        printf("counting on %s for %ds. generate traffic...\n", ifname, secs);
        for (i = 0; i < secs; i++) {
                printf("  t=%2ds   IP=%llu   SSH(:22)=%llu\n", i,
                       (unsigned long long)map_get(map_fd, IDX_IP),
                       (unsigned long long)map_get(map_fd, IDX_SSH));
                sleep(1);
        }
        return 0;
}
```
The one genuinely new step is the **map-fd patching** (step 2). When clang compiles a
reference to the map, it emits a 64-bit load (`LD_IMM64`) with a *placeholder* and a
**relocation** noting "this is the map `counters`". libbpf normally reads that
relocation and fills in the real map file descriptor. We have no libbpf, so the loader
scans the bytecode for those `LD_IMM64` instructions and writes in `BPF_PSEUDO_MAP_FD`
+ the real `map_fd` itself. Then: create map → patch → load → attach → poll the map.

## 5.3 Build, copy, run
```bash
cd /tmp
clang -O2 -target bpf -c p3_ssh_map.bpf.c -o p3_ssh_map.bpf.o
# (re-extract + re-embed the bytecode if you change the .bpf.c:
#   readelf -S -W p3_ssh_map.bpf.o | grep ' socket '   # Off, Size
#   dd if=p3_ssh_map.bpf.o of=p3.bin bs=1 skip=$((0xOFF)) count=$((0xSIZE)) ; xxd -i p3.bin
#   readelf -r p3_ssh_map.bpf.o                         # confirm the map relocation offsets )
aarch64-linux-gnu-gcc -static -O2 -Wall -o p3_ssh_map p3_ssh_map.c
aarch64-linux-gnu-strip p3_ssh_map
# copy to target (2.3), then on the target:
/tmp/p3_ssh_map <iface> 15
```
Generate traffic: an `scp`/`ssh` to the target bumps **SSH**; a `ping` bumps only **IP**.
Expected:
```
counting on <iface> for 15s. generate traffic...
  t= 0s   IP=0     SSH(:22)=0
  t= 1s   IP=14    SSH(:22)=14      <- an scp running
  t= 2s   IP=31    SSH(:22)=29
  t= 3s   IP=45    SSH(:22)=29      <- a ping added: IP climbs, SSH does not
```
You now have the full eBPF triangle: **program ↔ map ↔ userspace**.

---

# Part 6 - Appendix

## 6.1 The universal recipe (all 3 programs)
1. Write `X.bpf.c`. 2. `clang -O2 -target bpf -c X.bpf.c -o X.bpf.o`.
3. `readelf -S -W X.bpf.o` to find the program section's Off/Size; `dd` it out;
   `xxd -i` to get a C array. 4. Paste the array into the loader.
5. `aarch64-linux-gnu-gcc -static -O2 -o X X.c`. 6. scp to the target (2.3). 7. run.

## 6.2 Kernel source to read (paths in the Linux 6.12 source tree)
| Topic | File : line |
|-------|-------------|
| `bpf()` syscall | `kernel/bpf/syscall.c:5783` |
| Verifier | `kernel/bpf/verifier.c` |
| arm64 JIT | `arch/arm64/net/bpf_jit_comp.c:1792` |
| `bpf_trace_printk` helper | `kernel/trace/bpf_trace.c:374` |
| helper id table | `include/uapi/linux/bpf.h` (`FN(...)`, enum `bpf_func_id`) |
| socket filter run site | `net/packet/af_packet.c:2134` (`bpf_prog_run_clear_cb`) |
| socket-filter docs | `Documentation/networking/filter.rst` |
| BPF docs | `Documentation/bpf/` , `man bpf-helpers(7)` |

## 6.3 Gotchas
- The eBPF program is attached only while the loader process lives; closing the
  fd detaches it.
- `trace_pipe` allows only **one** reader at a time.
- `__attribute__((used))` is mandatory or `-O2` clang deletes your program.
- `"GPL"` license is required for many helpers (e.g. `bpf_trace_printk`).
- `insn_cnt = sizeof(prog) / sizeof(struct bpf_insn)`; a `LD_IMM64` is **2 slots**.
- After extracting bytecode, check the first 4 bytes are NOT `7f 45 4c 46` (ELF header).
- A `socket_filter` is read-only - it filters only your socket's copy; the real
  packet continues to its real destination untouched.

---

*Sources alongside this document: `p1_exec.*`, `p2_ssh.*`, `p3_ssh_map.*`.*

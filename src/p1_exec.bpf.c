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

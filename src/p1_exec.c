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

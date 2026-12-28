// SPDX-License-Identifier: MIT
// HL-EDR Phase 3: Selective Connection-Level CO-RE eBPF Flow Probe (Debian 12 / Linux 6.1+)
//
// Design Guardrails:
//   - Hooks ONLY connection state transitions (TCP SYN_SENT) and DNS (UDP port 53).
//   - NEVER hooks packet-level XDP/tc paths so LiveKit WebRTC UDP media experiences zero overhead.
//   - Drops excluded UDP media ports (50000-60000 + BPF map entries) inside kernel space.
//
// Compile on Debian 12 with:
//   bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
//   clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -c edr_netflow.bpf.c -o edr_netflow.bpf.o

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

#define AF_INET 2
#define TCP_SYN_SENT 2
#define PROTO_TCP 6
#define PROTO_UDP 17
#define WEBRTC_UDP_MIN 50000
#define WEBRTC_UDP_MAX 60000
#define DNS_PORT 53

struct flow_event {
    __u64 ts_ns;
    __u32 pid;
    __u32 uid;
    __u32 dst_ip;
    __u16 dst_port;
    __u8 protocol;
    __u8 pad;
    char comm[16];
};

// Ring buffer for low-overhead kernel -> userspace delivery
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} flow_events SEC(".maps");

// Dynamic exclusion map for additional WebRTC / STUN / TURN UDP ports (e.g. 3478, 5349, 7881, 7882)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 128);
    __type(key, __u16);
    __type(value, __u8);
} excluded_udp_ports SEC(".maps");

static __always_inline bool is_loopback_v4(__u32 addr_be) {
    // 127.0.0.0/8 in network byte order has 127 (0x7f) in lowest byte on little-endian
    return (addr_be & 0x000000ff) == 0x7f;
}

SEC("tracepoint/sock/inet_sock_set_state")
int handle_inet_sock_set_state(struct trace_event_raw_inet_sock_set_state *ctx) {
    if (ctx->family != AF_INET || ctx->protocol != PROTO_TCP) {
        return 0;
    }
    // Emit only on outbound connection initiation (SYN_SENT)
    if (ctx->newstate != TCP_SYN_SENT) {
        return 0;
    }

    __u32 daddr = 0;
    __builtin_memcpy(&daddr, ctx->daddr, sizeof(daddr));
    if (daddr == 0 || is_loopback_v4(daddr)) {
        return 0;
    }

    struct flow_event *ev = bpf_ringbuf_reserve(&flow_events, sizeof(*ev), 0);
    if (!ev) {
        return 0;
    }

    ev->ts_ns = bpf_ktime_get_ns();
    ev->pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    ev->uid = (__u32)(bpf_get_current_uid_gid() & 0xffffffff);
    ev->dst_ip = daddr;
    ev->dst_port = ctx->dport;
    ev->protocol = PROTO_TCP;
    ev->pad = 0;
    bpf_get_current_comm(&ev->comm, sizeof(ev->comm));

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

SEC("kprobe/udp_sendmsg")
int handle_udp_sendmsg(struct pt_regs *ctx) {
    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    if (!sk) {
        return 0;
    }

    __u16 dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));

    // Fast-path kernel drop for WebRTC UDP media port range & configured media ports
    if (dport >= WEBRTC_UDP_MIN && dport <= WEBRTC_UDP_MAX) {
        return 0;
    }
    if (bpf_map_lookup_elem(&excluded_udp_ports, &dport) != NULL) {
        return 0;
    }

    // Observe only outbound DNS queries (port 53) to keep UDP overhead near zero
    if (dport != DNS_PORT) {
        return 0;
    }

    __u32 daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
    if (daddr == 0 || is_loopback_v4(daddr)) {
        return 0;
    }

    struct flow_event *ev = bpf_ringbuf_reserve(&flow_events, sizeof(*ev), 0);
    if (!ev) {
        return 0;
    }

    ev->ts_ns = bpf_ktime_get_ns();
    ev->pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    ev->uid = (__u32)(bpf_get_current_uid_gid() & 0xffffffff);
    ev->dst_ip = daddr;
    ev->dst_port = dport;
    ev->protocol = PROTO_UDP;
    ev->pad = 0;
    bpf_get_current_comm(&ev->comm, sizeof(ev->comm));

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

#include "network_event.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define AF_INET     2
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17
#define LOCALHOST_BE 0x0100007f

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 256 * 1024);
} rb SEC(".maps");

// ? simple heuristic
static __always_inline __u8 get_direction(__u16 sport, __u16 dport) {
  if (sport > 1024 && dport <= 1024) {
    return DIRECTION_OUTBOUND;
  }
  if (dport > 1024 && sport <= 1024) {
    return DIRECTION_INBOUND;
  }
  return (sport > 1024) ? DIRECTION_OUTBOUND : DIRECTION_INBOUND;
}

static __always_inline void fill_common_data(struct network_event_t *event) {
  struct task_struct *task = bpf_get_current_task_btf();

  event->pid = bpf_get_current_pid_tgid() >> 32;
  event->ppid = BPF_CORE_READ(task, real_parent, tgid);
  bpf_get_current_comm(&event->comm, sizeof(event->comm));

  __u64 uid_gid = bpf_get_current_uid_gid();
  event->uid = (__u32)uid_gid;
  event->gid = uid_gid >> 32;
  event->timestamp = bpf_ktime_get_ns();
}

static __always_inline bool should_filter_localhost(__u32 saddr, __u32 daddr) {
  return (saddr == LOCALHOST_BE || daddr == LOCALHOST_BE);
}

static __always_inline int extract_socket_info(struct sock *sk,
                                               __u32 *saddr, __u32 *daddr,
                                               __u16 *sport, __u16 *dport,
                                               __u16 *family, __u8 *protocol) {
  if (!sk) return -1;

  if (bpf_probe_read_kernel(family, sizeof(*family), &sk->__sk_common.skc_family) != 0)
    return -1;

  if (*family != AF_INET)
    return -1;

  if (bpf_probe_read_kernel(protocol, sizeof(*protocol), &sk->sk_protocol) != 0)
    return -1;

  bpf_probe_read_kernel(saddr, sizeof(*saddr), &sk->__sk_common.skc_rcv_saddr);
  bpf_probe_read_kernel(sport, sizeof(*sport), &sk->__sk_common.skc_num);
  bpf_probe_read_kernel(daddr, sizeof(*daddr), &sk->__sk_common.skc_daddr);
  bpf_probe_read_kernel(dport, sizeof(*dport), &sk->__sk_common.skc_dport);

  return 0;
}

SEC("tracepoint/sock/inet_sock_set_state")
int trace_tcp_state_change(struct trace_event_raw_inet_sock_set_state *ctx) {
  __u16 family = ctx->family;
  __u8 protocol = ctx->protocol;

  if (family != AF_INET || protocol != IPPROTO_TCP)
    return 0;

  __u32 saddr = 0, daddr = 0;
  __builtin_memcpy(&saddr, ctx->saddr, sizeof(saddr));
  __builtin_memcpy(&daddr, ctx->daddr, sizeof(daddr));

  if (should_filter_localhost(saddr, daddr))
    return 0;

  struct network_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event)
    return 0;

  fill_common_data(event);

  event->saddr = saddr;
  event->daddr = daddr;
  event->sport = ctx->sport;
  event->dport = ctx->dport;
  event->protocol = PROTO_TCP;
  event->event_type = EVENT_TCP_STATE_CHANGE;
  event->direction = get_direction(ctx->sport, ctx->dport);
  event->proto_data.tcp.old_state = ctx->oldstate;
  event->proto_data.tcp.new_state = ctx->newstate;

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("kprobe/udp_sendmsg")
int BPF_KPROBE(trace_udp_send, struct sock *sk, struct msghdr *msg, size_t len) {
  if (!sk || !msg)
    return 0;

  __u32 saddr = 0, daddr = 0;
  __u16 sport = 0, dport = 0;
  __u16 family = 0;
  __u8 protocol = 0;

  if (extract_socket_info(sk, &saddr, &daddr, &sport, &dport, &family, &protocol) != 0)
    return 0;

  if (protocol != IPPROTO_UDP)
    return 0;

  if (daddr == 0) {
    struct sockaddr *msg_name = NULL;
    __u32 msg_namelen = 0;

    if (bpf_probe_read_kernel(&msg_name, sizeof(msg_name), &msg->msg_name) == 0 &&
      bpf_probe_read_kernel(&msg_namelen, sizeof(msg_namelen), &msg->msg_namelen) == 0 &&
      msg_name && msg_namelen >= sizeof(struct sockaddr_in)) {

      struct sockaddr_in addr_in = {};
      if (bpf_probe_read_user(&addr_in, sizeof(addr_in), msg_name) == 0 &&
        addr_in.sin_family == AF_INET) {
        daddr = addr_in.sin_addr.s_addr;
        dport = addr_in.sin_port;
      }
    }
  }

  if (should_filter_localhost(saddr, daddr))
    return 0;

  struct network_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event)
    return 0;

  fill_common_data(event);

  event->saddr = saddr;
  event->daddr = daddr;
  event->sport = sport;
  event->dport = bpf_ntohs(dport);
  event->protocol = PROTO_UDP;
  event->event_type = EVENT_UDP_SEND;
  event->direction = DIRECTION_OUTBOUND;
  event->proto_data.udp.data_size = (__u32)len;

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("kprobe/udp_recvmsg")
int BPF_KPROBE(trace_udp_recv, struct sock *sk, struct msghdr *msg, size_t len) {
  if (!sk)
    return 0;

  __u32 saddr = 0, daddr = 0;
  __u16 sport = 0, dport = 0;
  __u16 family = 0;
  __u8 protocol = 0;

  if (extract_socket_info(sk, &saddr, &daddr, &sport, &dport, &family, &protocol) != 0)
    return 0;

  if (protocol != IPPROTO_UDP)
    return 0;

  __u32 remote_addr = daddr;
  __u16 remote_port = dport;
  __u32 local_addr = saddr;
  __u16 local_port = sport;

  if (should_filter_localhost(remote_addr, local_addr))
    return 0;

  struct network_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event)
    return 0;

  fill_common_data(event);

  event->saddr = remote_addr;
  event->daddr = local_addr;
  event->sport = bpf_ntohs(remote_port);
  event->dport = local_port;
  event->protocol = PROTO_UDP;
  event->event_type = EVENT_UDP_RECV;
  event->direction = DIRECTION_INBOUND;
  event->proto_data.udp.data_size = (__u32)len;

  bpf_ringbuf_submit(event, 0);
  return 0;
}

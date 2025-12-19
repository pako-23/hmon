#ifndef NETWORK_EVENT_H
#define NETWORK_EVENT_H

#define TASK_COMM_LEN 16

// direction
#define DIRECTION_OUTBOUND 0
#define DIRECTION_INBOUND  1

// protocol types
enum protocol_type {
  PROTO_TCP = 0,
  PROTO_UDP = 1
};

// Event types
enum network_event_type {
  EVENT_TCP_STATE_CHANGE = 0,
  EVENT_UDP_SEND = 1,
  EVENT_UDP_RECV = 2
};

struct network_event_t {
  // common fields
  int pid;
  int ppid;
  int uid;
  int gid;
  char comm[TASK_COMM_LEN];
  __u64 timestamp;

  // network fields
  __u32 saddr;
  __u32 daddr;
  __u16 sport;
  __u16 dport;
  __u8 protocol;
  __u8 event_type;
  __u8 direction;

  // protocol-specific data
  union {
    struct {
      __u8 old_state;
      __u8 new_state;
    } tcp;

    struct {
      __u32 data_size;
    } udp;
  } proto_data;
} __attribute__((packed));

#endif

#include "HmonEngine.h"
#include "network_event.h"
#include "network_event.skel.h"

#include <csignal>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <arpa/inet.h>

static volatile bool running = true;

static void SignalHandler(int sig) {
  (void)sig;
  running = false;
}

// TCP state names
static const char* TcpStateName(uint8_t state) {
  switch (state) {
    case 1:  return "ESTABLISHED";
    case 2:  return "SYN_SENT";
    case 3:  return "SYN_RECV";
    case 4:  return "FIN_WAIT1";
    case 5:  return "FIN_WAIT2";
    case 6:  return "TIME_WAIT";
    case 7:  return "CLOSE";
    case 8:  return "CLOSE_WAIT";
    case 9:  return "LAST_ACK";
    case 10: return "LISTEN";
    case 11: return "CLOSING";
    case 12: return "NEW_SYN_RECV";
    default: return "UNKNOWN";
  }
}

// conevrt IP to string
static std::string IpToString(uint32_t ip) {
  struct in_addr addr;
  addr.s_addr = ip;
  return std::string(inet_ntoa(addr));
}

// convert network_event_t to Event
static Event EventFromNetwork(const network_event_t* e) {
  Event event;

  switch (e->event_type) {
    case EVENT_TCP_STATE_CHANGE:
      event.identifier = "tcp_state_change";
      event.SetArg("old_state", std::string(TcpStateName(e->proto_data.tcp.old_state)));
      event.SetArg("new_state", std::string(TcpStateName(e->proto_data.tcp.new_state)));
      break;

    case EVENT_UDP_SEND:
      event.identifier = "udp_send";
      event.SetArg("data_size", static_cast<int64_t>(e->proto_data.udp.data_size));
      break;

    case EVENT_UDP_RECV:
      event.identifier = "udp_recv";
      event.SetArg("data_size", static_cast<int64_t>(e->proto_data.udp.data_size));
      break;

    default:
      event.identifier = "unknown";
      break;
  }

  // common network fields
  event.SetArg("saddr", IpToString(e->saddr));
  event.SetArg("daddr", IpToString(e->daddr));
  event.SetArg("sport", static_cast<int64_t>(e->sport));
  event.SetArg("dport", static_cast<int64_t>(e->dport));
  event.SetArg("protocol", e->protocol == PROTO_TCP ? std::string("tcp") : std::string("udp"));
  event.SetArg("direction", e->direction == DIRECTION_OUTBOUND ? std::string("outbound") : std::string("inbound"));

  // common process fields
  event.SetArg("pid", static_cast<int64_t>(e->pid));
  event.SetArg("ppid", static_cast<int64_t>(e->ppid));
  event.SetArg("uid", static_cast<int64_t>(e->uid));
  event.SetArg("gid", static_cast<int64_t>(e->gid));
  event.SetArg("comm", std::string(e->comm));

  return event;
}

// global pointer for the callback
static RuleSet* gRuleSet = nullptr;

// substitute variables in shell command 
static std::string SubstituteVars(const std::string& cmd, const Event& event, const network_event_t* e) {
  std::string result = cmd;

  // Helper lambda to replace all occurrences
  auto replaceAll = [&result](const std::string& from, const std::string& to) {
    size_t pos = 0;
    while ((pos = result.find(from, pos)) != std::string::npos) {
      result.replace(pos, from.length(), to);
      pos += to.length();
    }
  };

  // Process fields
  replaceAll("{pid}", std::to_string(e->pid));
  replaceAll("{ppid}", std::to_string(e->ppid));
  replaceAll("{uid}", std::to_string(e->uid));
  replaceAll("{gid}", std::to_string(e->gid));
  replaceAll("{comm}", std::string(e->comm));
  replaceAll("{saddr}", IpToString(e->saddr));
  replaceAll("{daddr}", IpToString(e->daddr));
  replaceAll("{sport}", std::to_string(e->sport));
  replaceAll("{dport}", std::to_string(e->dport));
  replaceAll("{protocol}", e->protocol == PROTO_TCP ? "tcp" : "udp");
  replaceAll("{direction}", e->direction == DIRECTION_OUTBOUND ? "outbound" : "inbound");
  replaceAll("{event}", event.identifier);

  return result;
}

static int HandleEvent(void* ctx, void* data, size_t dataSize) {
  (void)ctx;

  if (dataSize < sizeof(network_event_t)) {
    return 0;
  }

  const auto* netEvent = static_cast<const network_event_t*>(data);

  Event event = EventFromNetwork(netEvent);

  auto matches = gRuleSet->Match(event);

  for (const Rule* rule : matches) {
    if (rule->action.type == ActionType::Log) {
      std::string srcIp = IpToString(netEvent->saddr);
      std::string dstIp = IpToString(netEvent->daddr);

      if (netEvent->event_type == EVENT_TCP_STATE_CHANGE) {
        Logger::Instance().Info("[%s] %s:%d -> %s:%d %s->%s pid=%d comm=%s",
            event.identifier.c_str(),
            srcIp.c_str(), netEvent->sport,
            dstIp.c_str(), netEvent->dport,
            TcpStateName(netEvent->proto_data.tcp.old_state),
            TcpStateName(netEvent->proto_data.tcp.new_state),
            netEvent->pid,
            netEvent->comm);
      } else {
        Logger::Instance().Info("[%s] %s:%d -> %s:%d bytes=%d pid=%d comm=%s",
            event.identifier.c_str(),
            srcIp.c_str(), netEvent->sport,
            dstIp.c_str(), netEvent->dport,
            netEvent->proto_data.udp.data_size,
            netEvent->pid,
            netEvent->comm);
      }
    } else if (rule->action.type == ActionType::Shell) {
      std::string cmd = SubstituteVars(rule->action.command, event, netEvent);
      Logger::Instance().Info("Executing: %s", cmd.c_str());
      int ret = system(cmd.c_str());
      if (ret != 0) {
        Logger::Instance().Warning("Shell command returned %d", ret);
      }
    }
  }

  return 0;
}

static void PrintUsage(const char* progName) {
  fprintf(stderr, "Usage: %s -r <rules_file> [-l <log_file>]\n", progName);
  fprintf(stderr, "  -r <rules_file>  Path to rules file (required)\n");
  fprintf(stderr, "  -l <log_file>    Path to log file (optional)\n");
  fprintf(stderr, "  -h               Show this help\n");
  fprintf(stderr, "\nSupported events:\n");
  fprintf(stderr, "  tcp_state_change  - TCP connection state changes\n");
  fprintf(stderr, "  udp_send          - UDP packet sent\n");
  fprintf(stderr, "  udp_recv          - UDP packet received\n");
  fprintf(stderr, "\nMatchable arguments:\n");
  fprintf(stderr, "  saddr, daddr      - Source/destination IP (string)\n");
  fprintf(stderr, "  sport, dport      - Source/destination port (integer)\n");
  fprintf(stderr, "  protocol          - \"tcp\" or \"udp\"\n");
  fprintf(stderr, "  direction         - \"inbound\" or \"outbound\"\n");
  fprintf(stderr, "  pid, ppid, uid, gid, comm - Process info\n");
  fprintf(stderr, "  old_state, new_state - TCP states (for tcp_state_change)\n");
  fprintf(stderr, "\nShell command variables:\n");
  fprintf(stderr, "  {pid}, {ppid}, {uid}, {gid}, {comm}\n");
  fprintf(stderr, "  {saddr}, {daddr}, {sport}, {dport}\n");
  fprintf(stderr, "  {protocol}, {direction}, {event}\n");
  fprintf(stderr, "\nExample rules:\n");
  fprintf(stderr, "  log tcp_state_change\n");
  fprintf(stderr, "  log udp_send(dport=53)\n");
  fprintf(stderr, "  shell \"kill -9 {pid}\" tcp_state_change(daddr=\"1.2.3.4\")\n");
}

int main(int argc, char* argv[]) {
  std::string rulesPath;
  std::string logPath;

  int opt;
  while ((opt = getopt(argc, argv, "r:l:h")) != -1) {
    switch (opt) {
      case 'r':
        rulesPath = optarg;
        break;
      case 'l':
        logPath = optarg;
        break;
      case 'h':
      default:
        PrintUsage(argv[0]);
        return (opt == 'h') ? 0 : 1;
    }
  }

  if (rulesPath.empty()) {
    fprintf(stderr, "Error: Rules file is required\n");
    PrintUsage(argv[0]);
    return 1;
  }

  signal(SIGINT, SignalHandler);
  signal(SIGTERM, SignalHandler);

  Logger::Instance().SetOutput(logPath.empty() ? LogOutput::Terminal : LogOutput::Both);
  if (!logPath.empty()) {
    Logger::Instance().SetLogFile(logPath);
  }

  // load rules
  RuleSet ruleSet;
  gRuleSet = &ruleSet;
  FILE* f = fopen(rulesPath.c_str(), "r");
  if (!f) {
    fprintf(stderr, "Failed to open rules file: %s\n", rulesPath.c_str());
    return 1;
  }

  fseek(f, 0, SEEK_END);
  long size = ftell(f);
  fseek(f, 0, SEEK_SET);

  std::string rulesContent(size, '\0');
  fread(rulesContent.data(), 1, size, f);
  fclose(f);

  if (!ruleSet.LoadFromString(rulesContent)) {
    fprintf(stderr, "Failed to parse rules: %s (line %zu)\n",
        ruleSet.GetError().c_str(), ruleSet.GetErrorLine());
    return 1;
  }

  Logger::Instance().Info("Loaded %zu rules from %s", ruleSet.RuleCount(), rulesPath.c_str());

  // open and attach bpf program
  struct network_event_bpf* skel = network_event_bpf__open_and_load();
  if (!skel) {
    Logger::Instance().Error("Failed to open and load BPF skeleton");
    return 1;
  }

  int err = network_event_bpf__attach(skel);
  if (err) {
    Logger::Instance().Error("Failed to attach BPF program: %d", err);
    network_event_bpf__destroy(skel);
    return 1;
  }

  Logger::Instance().Info("BPF program attached successfully");

  struct ring_buffer* rb = ring_buffer__new(
      bpf_map__fd(skel->maps.rb),
      HandleEvent,
      nullptr,
      nullptr
      );

  if (!rb) {
    Logger::Instance().Error("Failed to create ring buffer");
    network_event_bpf__destroy(skel);
    return 1;
  }

  Logger::Instance().Info("hmon-network started, press Ctrl+C to stop");

  while (running) {
    err = ring_buffer__poll(rb, 100);
    if (err == -EINTR) {
      break;
    }
    if (err < 0) {
      Logger::Instance().Error("Ring buffer poll error: %d", err);
      break;
    }
  }

  Logger::Instance().Info("Shutting down...");

  ring_buffer__free(rb);
  network_event_bpf__destroy(skel);

  return 0;
}

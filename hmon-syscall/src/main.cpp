#include "HmonEngine.h"
#include "syscall_event.h"
#include "syscall_event.skel.h"

#include <csignal>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

static volatile bool running = true;

static void SignalHandler(int sig) {
  (void)sig;
  running = false;
}

static Event EventFromSyscall(const syscall_event_t* e) {
  Event event;

  switch (e->syscall) {
    case SYSCALL_EXECVE:
      event.identifier = "execve";
      event.SetArg("filename", std::string(e->execve_data.filename));
      event.SetArg("argc", static_cast<int64_t>(e->execve_data.argc));
      break;

    case SYSCALL_EXECVEAT:
      event.identifier = "execveat";
      event.SetArg("dirfd", static_cast<int64_t>(e->execveat_data.dirfd));
      event.SetArg("filename", std::string(e->execveat_data.filename));
      event.SetArg("flags", static_cast<int64_t>(e->execveat_data.flags));
      break;

    case SYSCALL_FORK:
      event.identifier = "fork";
      break;

    case SYSCALL_VFORK:
      event.identifier = "vfork";
      break;

    case SYSCALL_CLONE:
      event.identifier = "clone";
      event.SetArg("flags", static_cast<int64_t>(e->clone_data.flags));
      break;

    case SYSCALL_CLONE3:
      event.identifier = "clone3";
      event.SetArg("flags", static_cast<int64_t>(e->clone3_data.flags));
      event.SetArg("args_size", static_cast<int64_t>(e->clone3_data.args_size));
      break;

    case SYSCALL_PTRACE:
      event.identifier = "ptrace";
      event.SetArg("request", static_cast<int64_t>(e->ptrace_data.request));
      event.SetArg("target_pid", static_cast<int64_t>(e->ptrace_data.target_pid));
      break;

    case SYSCALL_PRCTL:
      event.identifier = "prctl";
      event.SetArg("option", static_cast<int64_t>(e->prctl_data.option));
      event.SetArg("arg2", static_cast<int64_t>(e->prctl_data.arg2));
      break;

    case SYSCALL_SETUID:
      event.identifier = "setuid";
      event.SetArg("uid", static_cast<int64_t>(e->setuid_data.uid));
      break;

    case SYSCALL_SETGID:
      event.identifier = "setgid";
      event.SetArg("gid", static_cast<int64_t>(e->setgid_data.gid));
      break;

    case SYSCALL_SETREUID:
      event.identifier = "setreuid";
      event.SetArg("ruid", static_cast<int64_t>(e->setreuid_data.ruid));
      event.SetArg("euid", static_cast<int64_t>(e->setreuid_data.euid));
      break;

    case SYSCALL_SETREGID:
      event.identifier = "setregid";
      event.SetArg("rgid", static_cast<int64_t>(e->setregid_data.rgid));
      event.SetArg("egid", static_cast<int64_t>(e->setregid_data.egid));
      break;

    case SYSCALL_SETRESUID:
      event.identifier = "setresuid";
      event.SetArg("ruid", static_cast<int64_t>(e->setresuid_data.ruid));
      event.SetArg("euid", static_cast<int64_t>(e->setresuid_data.euid));
      event.SetArg("suid", static_cast<int64_t>(e->setresuid_data.suid));
      break;

    case SYSCALL_SETRESGID:
      event.identifier = "setresgid";
      event.SetArg("rgid", static_cast<int64_t>(e->setresgid_data.rgid));
      event.SetArg("egid", static_cast<int64_t>(e->setresgid_data.egid));
      event.SetArg("sgid", static_cast<int64_t>(e->setresgid_data.sgid));
      break;

    case SYSCALL_SETGROUPS:
      event.identifier = "setgroups";
      event.SetArg("size", static_cast<int64_t>(e->setgroups_data.size));
      break;

    case SYSCALL_SETFSUID:
      event.identifier = "setfsuid";
      event.SetArg("fsuid", static_cast<int64_t>(e->setfsuid_data.fsuid));
      break;

    case SYSCALL_SETFSGID:
      event.identifier = "setfsgid";
      event.SetArg("fsgid", static_cast<int64_t>(e->setfsgid_data.fsgid));
      break;

    case SYSCALL_CAPSET:
      event.identifier = "capset";
      event.SetArg("version", static_cast<int64_t>(e->capset_data.version));
      event.SetArg("target_pid", static_cast<int64_t>(e->capset_data.target_pid));
      break;

    case SYSCALL_CHMOD:
      event.identifier = "chmod";
      event.SetArg("path", std::string(e->chmod_data.path));
      event.SetArg("mode", static_cast<int64_t>(e->chmod_data.mode));
      break;

    case SYSCALL_FCHMOD:
      event.identifier = "fchmod";
      event.SetArg("fd", static_cast<int64_t>(e->fchmod_data.fd));
      event.SetArg("mode", static_cast<int64_t>(e->fchmod_data.mode));
      break;

    case SYSCALL_FCHMODAT:
      event.identifier = "fchmodat";
      event.SetArg("dirfd", static_cast<int64_t>(e->fchmodat_data.dirfd));
      event.SetArg("path", std::string(e->fchmodat_data.path));
      event.SetArg("mode", static_cast<int64_t>(e->fchmodat_data.mode));
      break;

    case SYSCALL_CHOWN:
      event.identifier = "chown";
      event.SetArg("path", std::string(e->chown_data.path));
      event.SetArg("owner", static_cast<int64_t>(e->chown_data.owner));
      event.SetArg("group", static_cast<int64_t>(e->chown_data.group));
      break;

    case SYSCALL_FCHOWN:
      event.identifier = "fchown";
      event.SetArg("fd", static_cast<int64_t>(e->fchown_data.fd));
      event.SetArg("owner", static_cast<int64_t>(e->fchown_data.owner));
      event.SetArg("group", static_cast<int64_t>(e->fchown_data.group));
      break;

    case SYSCALL_FCHOWNAT:
      event.identifier = "fchownat";
      event.SetArg("dirfd", static_cast<int64_t>(e->fchownat_data.dirfd));
      event.SetArg("path", std::string(e->fchownat_data.path));
      event.SetArg("owner", static_cast<int64_t>(e->fchownat_data.owner));
      event.SetArg("group", static_cast<int64_t>(e->fchownat_data.group));
      break;

    case SYSCALL_LCHOWN:
      event.identifier = "lchown";
      event.SetArg("path", std::string(e->lchown_data.path));
      event.SetArg("owner", static_cast<int64_t>(e->lchown_data.owner));
      event.SetArg("group", static_cast<int64_t>(e->lchown_data.group));
      break;

    case SYSCALL_MOUNT:
      event.identifier = "mount";
      event.SetArg("source", std::string(e->mount_data.source));
      event.SetArg("target", std::string(e->mount_data.target));
      event.SetArg("fstype", std::string(e->mount_data.fstype));
      event.SetArg("flags", static_cast<int64_t>(e->mount_data.flags));
      break;

    case SYSCALL_UMOUNT2:
      event.identifier = "umount2";
      event.SetArg("target", std::string(e->umount2_data.target));
      event.SetArg("flags", static_cast<int64_t>(e->umount2_data.flags));
      break;

    case SYSCALL_PIVOT_ROOT:
      event.identifier = "pivot_root";
      event.SetArg("new_root", std::string(e->pivot_root_data.new_root));
      event.SetArg("put_old", std::string(e->pivot_root_data.put_old));
      break;

    case SYSCALL_CHROOT:
      event.identifier = "chroot";
      event.SetArg("path", std::string(e->chroot_data.path));
      break;

    case SYSCALL_MKNOD:
      event.identifier = "mknod";
      event.SetArg("path", std::string(e->mknod_data.path));
      event.SetArg("mode", static_cast<int64_t>(e->mknod_data.mode));
      event.SetArg("dev", static_cast<int64_t>(e->mknod_data.dev));
      break;

    case SYSCALL_MKNODAT:
      event.identifier = "mknodat";
      event.SetArg("dirfd", static_cast<int64_t>(e->mknodat_data.dirfd));
      event.SetArg("path", std::string(e->mknodat_data.path));
      event.SetArg("mode", static_cast<int64_t>(e->mknodat_data.mode));
      break;

    case SYSCALL_SYMLINK:
      event.identifier = "symlink";
      event.SetArg("target", std::string(e->symlink_data.target));
      event.SetArg("linkpath", std::string(e->symlink_data.linkpath));
      break;

    case SYSCALL_SYMLINKAT:
      event.identifier = "symlinkat";
      event.SetArg("target", std::string(e->symlinkat_data.target));
      event.SetArg("newdirfd", static_cast<int64_t>(e->symlinkat_data.newdirfd));
      event.SetArg("linkpath", std::string(e->symlinkat_data.linkpath));
      break;

    case SYSCALL_LINK:
      event.identifier = "link";
      event.SetArg("oldpath", std::string(e->link_data.oldpath));
      event.SetArg("newpath", std::string(e->link_data.newpath));
      break;

    case SYSCALL_LINKAT:
      event.identifier = "linkat";
      event.SetArg("olddirfd", static_cast<int64_t>(e->linkat_data.olddirfd));
      event.SetArg("oldpath", std::string(e->linkat_data.oldpath));
      event.SetArg("newdirfd", static_cast<int64_t>(e->linkat_data.newdirfd));
      event.SetArg("newpath", std::string(e->linkat_data.newpath));
      event.SetArg("flags", static_cast<int64_t>(e->linkat_data.flags));
      break;

    case SYSCALL_UNLINK:
      event.identifier = "unlink";
      event.SetArg("path", std::string(e->unlink_data.path));
      break;

    case SYSCALL_UNLINKAT:
      event.identifier = "unlinkat";
      event.SetArg("dirfd", static_cast<int64_t>(e->unlinkat_data.dirfd));
      event.SetArg("path", std::string(e->unlinkat_data.path));
      event.SetArg("flags", static_cast<int64_t>(e->unlinkat_data.flags));
      break;

    case SYSCALL_RMDIR:
      event.identifier = "rmdir";
      event.SetArg("path", std::string(e->rmdir_data.path));
      break;

    case SYSCALL_RENAME:
      event.identifier = "rename";
      event.SetArg("oldpath", std::string(e->rename_data.oldpath));
      event.SetArg("newpath", std::string(e->rename_data.newpath));
      break;

    case SYSCALL_RENAMEAT:
      event.identifier = "renameat";
      event.SetArg("olddirfd", static_cast<int64_t>(e->renameat_data.olddirfd));
      event.SetArg("oldpath", std::string(e->renameat_data.oldpath));
      event.SetArg("newdirfd", static_cast<int64_t>(e->renameat_data.newdirfd));
      event.SetArg("newpath", std::string(e->renameat_data.newpath));
      break;

    case SYSCALL_RENAMEAT2:
      event.identifier = "renameat2";
      event.SetArg("olddirfd", static_cast<int64_t>(e->renameat2_data.olddirfd));
      event.SetArg("oldpath", std::string(e->renameat2_data.oldpath));
      event.SetArg("newdirfd", static_cast<int64_t>(e->renameat2_data.newdirfd));
      event.SetArg("newpath", std::string(e->renameat2_data.newpath));
      event.SetArg("flags", static_cast<int64_t>(e->renameat2_data.flags));
      break;

    case SYSCALL_INIT_MODULE:
      event.identifier = "init_module";
      event.SetArg("len", static_cast<int64_t>(e->init_module_data.len));
      event.SetArg("name", std::string(e->init_module_data.name));
      break;

    case SYSCALL_FINIT_MODULE:
      event.identifier = "finit_module";
      event.SetArg("fd", static_cast<int64_t>(e->finit_module_data.fd));
      event.SetArg("flags", static_cast<int64_t>(e->finit_module_data.flags));
      event.SetArg("name", std::string(e->finit_module_data.name));
      break;

    case SYSCALL_DELETE_MODULE:
      event.identifier = "delete_module";
      event.SetArg("name", std::string(e->delete_module_data.name));
      event.SetArg("flags", static_cast<int64_t>(e->delete_module_data.flags));
      break;

    case SYSCALL_REBOOT:
      event.identifier = "reboot";
      event.SetArg("magic1", static_cast<int64_t>(e->reboot_data.magic1));
      event.SetArg("magic2", static_cast<int64_t>(e->reboot_data.magic2));
      event.SetArg("cmd", static_cast<int64_t>(e->reboot_data.cmd));
      break;

    case SYSCALL_SETHOSTNAME:
      event.identifier = "sethostname";
      event.SetArg("name", std::string(e->sethostname_data.name));
      break;

    case SYSCALL_SETDOMAINNAME:
      event.identifier = "setdomainname";
      event.SetArg("name", std::string(e->setdomainname_data.name));
      break;

    case SYSCALL_SETTIMEOFDAY:
      event.identifier = "settimeofday";
      event.SetArg("tv_sec", static_cast<int64_t>(e->settimeofday_data.tv_sec));
      event.SetArg("tv_usec", static_cast<int64_t>(e->settimeofday_data.tv_usec));
      break;

    case SYSCALL_CLOCK_SETTIME:
      event.identifier = "clock_settime";
      event.SetArg("clockid", static_cast<int64_t>(e->clock_settime_data.clockid));
      event.SetArg("tv_sec", static_cast<int64_t>(e->clock_settime_data.tv_sec));
      event.SetArg("tv_nsec", static_cast<int64_t>(e->clock_settime_data.tv_nsec));
      break;

    case SYSCALL_SYSLOG:
      event.identifier = "syslog";
      event.SetArg("type", static_cast<int64_t>(e->syslog_data.type));
      break;

    case SYSCALL_BPF:
      event.identifier = "bpf";
      event.SetArg("cmd", static_cast<int64_t>(e->bpf_data.cmd));
      event.SetArg("attr_size", static_cast<int64_t>(e->bpf_data.attr_size));
      break;

    case SYSCALL_PERF_EVENT_OPEN:
      event.identifier = "perf_event_open";
      event.SetArg("cpu", static_cast<int64_t>(e->perf_event_open_data.cpu));
      event.SetArg("group_fd", static_cast<int64_t>(e->perf_event_open_data.group_fd));
      event.SetArg("flags", static_cast<int64_t>(e->perf_event_open_data.flags));
      break;

    case SYSCALL_KILL:
      event.identifier = "kill";
      event.SetArg("target_pid", static_cast<int64_t>(e->kill_data.target_pid));
      event.SetArg("sig", static_cast<int64_t>(e->kill_data.sig));
      break;

    case SYSCALL_TKILL:
      event.identifier = "tkill";
      event.SetArg("target_pid", static_cast<int64_t>(e->tkill_data.target_pid));
      event.SetArg("sig", static_cast<int64_t>(e->tkill_data.sig));
      break;

    case SYSCALL_TGKILL:
      event.identifier = "tgkill";
      event.SetArg("tgid", static_cast<int64_t>(e->tgkill_data.tgid));
      event.SetArg("target_pid", static_cast<int64_t>(e->tgkill_data.target_pid));
      event.SetArg("sig", static_cast<int64_t>(e->tgkill_data.sig));
      break;

    case SYSCALL_UNSHARE:
      event.identifier = "unshare";
      event.SetArg("flags", static_cast<int64_t>(e->unshare_data.flags));
      break;

    case SYSCALL_SETNS:
      event.identifier = "setns";
      event.SetArg("fd", static_cast<int64_t>(e->setns_data.fd));
      event.SetArg("nstype", static_cast<int64_t>(e->setns_data.nstype));
      break;

    case SYSCALL_MEMFD_CREATE:
      event.identifier = "memfd_create";
      event.SetArg("name", std::string(e->memfd_create_data.name));
      event.SetArg("flags", static_cast<int64_t>(e->memfd_create_data.flags));
      break;

    case SYSCALL_MPROTECT:
      event.identifier = "mprotect";
      event.SetArg("addr", static_cast<int64_t>(e->mprotect_data.addr));
      event.SetArg("len", static_cast<int64_t>(e->mprotect_data.len));
      event.SetArg("prot", static_cast<int64_t>(e->mprotect_data.prot));
      break;

    default:
      event.identifier = "unknown";
      break;
  }

  event.SetArg("pid", static_cast<int64_t>(e->pid));
  event.SetArg("ppid", static_cast<int64_t>(e->ppid));
  event.SetArg("uid", static_cast<int64_t>(e->uid));
  event.SetArg("gid", static_cast<int64_t>(e->gid));
  event.SetArg("comm", std::string(e->comm));

  return event;
}

static RuleSet* gRuleSet = nullptr;

static std::string SubstituteVars(const std::string& cmd, const syscall_event_t* e) {
  std::string result = cmd;

  auto replaceAll = [&result](const std::string& from, const std::string& to) {
    size_t pos = 0;
    while ((pos = result.find(from, pos)) != std::string::npos) {
      result.replace(pos, from.length(), to);
      pos += to.length();
    }
  };

  replaceAll("{pid}", std::to_string(e->pid));
  replaceAll("{ppid}", std::to_string(e->ppid));
  replaceAll("{uid}", std::to_string(e->uid));
  replaceAll("{gid}", std::to_string(e->gid));
  replaceAll("{comm}", std::string(e->comm));

  return result;
}

static int HandleEvent(void* ctx, void* data, size_t dataSize) {
  (void)ctx;

  if (dataSize < sizeof(syscall_event_t)) {
    return 0;
  }

  const auto* bpfEvent = static_cast<const syscall_event_t*>(data);

  Event event = EventFromSyscall(bpfEvent);

  auto matches = gRuleSet->Match(event);

  for (const Rule* rule : matches) {
    if (rule->action.type == ActionType::Log) {
      Logger::Instance().Info("[%s] pid=%d ppid=%d comm=%s uid=%d gid=%d",
          event.identifier.c_str(),
          bpfEvent->pid,
          bpfEvent->ppid,
          bpfEvent->comm,
          bpfEvent->uid,
          bpfEvent->gid);
    } else if (rule->action.type == ActionType::Shell) {
      std::string cmd = SubstituteVars(rule->action.command, bpfEvent);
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

  struct syscall_event_bpf* skel = syscall_event_bpf__open_and_load();
  if (!skel) {
    Logger::Instance().Error("Failed to open and load BPF skeleton");
    return 1;
  }

  int err = syscall_event_bpf__attach(skel);
  if (err) {
    Logger::Instance().Error("Failed to attach BPF program: %d", err);
    syscall_event_bpf__destroy(skel);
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
    syscall_event_bpf__destroy(skel);
    return 1;
  }

  Logger::Instance().Info("hmon-syscall started, press Ctrl+C to stop");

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
  syscall_event_bpf__destroy(skel);

  return 0;
}

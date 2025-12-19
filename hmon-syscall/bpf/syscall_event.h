#ifndef SYSCALL_EVENT_H
#define SYSCALL_EVENT_H

#define TASK_COMM_LEN 16
#define MAX_PATH_LEN  256
#define MAX_ARGV_LEN  128
#define MAX_ARGV_COUNT 8

// Capability version constants (from include/uapi/linux/capability.h)
#define _LINUX_CAPABILITY_VERSION_1  0x19980330
#define _LINUX_CAPABILITY_U32S_1     1

#define _LINUX_CAPABILITY_VERSION_2  0x20071026
#define _LINUX_CAPABILITY_U32S_2     2

#define _LINUX_CAPABILITY_VERSION_3  0x20080522
#define _LINUX_CAPABILITY_U32S_3     2

// Clone3 size versions (from include/uapi/linux/sched.h)
#define CLONE_ARGS_SIZE_VER0 64
#define CLONE_ARGS_SIZE_VER1 80
#define CLONE_ARGS_SIZE_VER2 88

enum syscall_type {
  SYSCALL_EXECVE = 0,
  SYSCALL_EXECVEAT,
  SYSCALL_FORK,
  SYSCALL_VFORK,
  SYSCALL_CLONE,
  SYSCALL_CLONE3,
  SYSCALL_PTRACE,
  SYSCALL_PRCTL,

  SYSCALL_SETUID,
  SYSCALL_SETGID,
  SYSCALL_SETREUID,
  SYSCALL_SETREGID,
  SYSCALL_SETRESUID,
  SYSCALL_SETRESGID,
  SYSCALL_SETGROUPS,
  SYSCALL_SETFSUID,
  SYSCALL_SETFSGID,
  SYSCALL_CAPSET,

  SYSCALL_CHMOD,
  SYSCALL_FCHMOD,
  SYSCALL_FCHMODAT,
  SYSCALL_CHOWN,
  SYSCALL_FCHOWN,
  SYSCALL_FCHOWNAT,
  SYSCALL_LCHOWN,

  SYSCALL_MOUNT,
  SYSCALL_UMOUNT2,
  SYSCALL_PIVOT_ROOT,
  SYSCALL_CHROOT,

  SYSCALL_MKNOD,
  SYSCALL_MKNODAT,
  SYSCALL_SYMLINK,
  SYSCALL_SYMLINKAT,
  SYSCALL_LINK,
  SYSCALL_LINKAT,
  SYSCALL_UNLINK,
  SYSCALL_UNLINKAT,
  SYSCALL_RMDIR,
  SYSCALL_RENAME,
  SYSCALL_RENAMEAT,
  SYSCALL_RENAMEAT2,

  SYSCALL_INIT_MODULE,
  SYSCALL_FINIT_MODULE,
  SYSCALL_DELETE_MODULE,
  SYSCALL_REBOOT,
  SYSCALL_SETHOSTNAME,
  SYSCALL_SETDOMAINNAME,
  SYSCALL_SETTIMEOFDAY,
  SYSCALL_CLOCK_SETTIME,
  SYSCALL_SYSLOG,
  SYSCALL_BPF,
  SYSCALL_PERF_EVENT_OPEN,

  SYSCALL_KILL,
  SYSCALL_TKILL,
  SYSCALL_TGKILL,

  SYSCALL_UNSHARE,
  SYSCALL_SETNS,

  SYSCALL_MEMFD_CREATE,
  SYSCALL_MPROTECT,

  SYSCALL_MAX
};

struct cap_user_header {
  __u32 version;
  int pid;
} __attribute__((packed));

struct cap_user_data {
  __u32 effective;
  __u32 permitted;
  __u32 inheritable;
} __attribute__((packed));

struct syscall_event_t {
  int pid;
  int ppid;
  char comm[TASK_COMM_LEN];
  int uid;
  int gid;
  enum syscall_type syscall;
  __u64 timestamp;

  union {
    struct {
      char filename[MAX_PATH_LEN];
      char argv[MAX_ARGV_COUNT][MAX_ARGV_LEN];
      int argc;
    } execve_data;

    struct {
      int dirfd;
      char filename[MAX_PATH_LEN];
      int flags;
    } execveat_data;

    // fork/vfork have no additional args
    struct {
      int dummy; 
    } fork_data;

    struct {
      unsigned long flags;
      void *stack;
    } clone_data;

    struct {
      __u64 flags;
      __u64 pidfd;
      __u64 child_tid;
      __u64 parent_tid;
      __u64 exit_signal;
      __u64 stack;
      __u64 stack_size;
      __u64 tls;
      __u64 set_tid;
      __u64 set_tid_size;
      __u64 cgroup;
      __u64 args_size;
      int set_tid_pids[8];
      int actual_pid_count;
    } clone3_data;

    struct {
      int request;
      int target_pid;
      unsigned long addr;
      unsigned long data;
    } ptrace_data;

    struct {
      int option;
      unsigned long arg2;
      unsigned long arg3;
      unsigned long arg4;
      unsigned long arg5;
    } prctl_data;

    struct {
      int uid;
    } setuid_data;

    struct {
      int gid;
    } setgid_data;

    struct {
      int ruid;
      int euid;
    } setreuid_data;

    struct {
      int rgid;
      int egid;
    } setregid_data;

    struct {
      int ruid;
      int euid;
      int suid;
    } setresuid_data;

    struct {
      int rgid;
      int egid;
      int sgid;
    } setresgid_data;

    struct {
      int size;
      int gids[32]; // First 32 groups
    } setgroups_data;

    struct {
      int fsuid;
    } setfsuid_data;

    struct {
      int fsgid;
    } setfsgid_data;

    struct {
      __u32 version;
      int target_pid;
      __u32 u32s_count;
      __u32 effective[2];
      __u32 permitted[2];
      __u32 inheritable[2];
    } capset_data;

    struct {
      char path[MAX_PATH_LEN];
      int mode;
    } chmod_data;

    struct {
      int fd;
      int mode;
    } fchmod_data;

    struct {
      int dirfd;
      char path[MAX_PATH_LEN];
      int mode;
      int flags;
    } fchmodat_data;

    struct {
      char path[MAX_PATH_LEN];
      int owner;
      int group;
    } chown_data;

    struct {
      int fd;
      int owner;
      int group;
    } fchown_data;

    struct {
      int dirfd;
      char path[MAX_PATH_LEN];
      int owner;
      int group;
      int flags;
    } fchownat_data;

    struct {
      char path[MAX_PATH_LEN];
      int owner;
      int group;
    } lchown_data;

    struct {
      char source[MAX_PATH_LEN];
      char target[MAX_PATH_LEN];
      char fstype[32];
      unsigned long flags;
    } mount_data;

    struct {
      char target[MAX_PATH_LEN];
      int flags;
    } umount2_data;

    struct {
      char new_root[MAX_PATH_LEN];
      char put_old[MAX_PATH_LEN];
    } pivot_root_data;

    struct {
      char path[MAX_PATH_LEN];
    } chroot_data;

    struct {
      char path[MAX_PATH_LEN];
      int mode;
      unsigned int dev;
    } mknod_data;

    struct {
      int dirfd;
      char path[MAX_PATH_LEN];
      int mode;
      unsigned int dev;
    } mknodat_data;

    struct {
      char target[MAX_PATH_LEN];
      char linkpath[MAX_PATH_LEN];
    } symlink_data;

    struct {
      char target[MAX_PATH_LEN];
      int newdirfd;
      char linkpath[MAX_PATH_LEN];
    } symlinkat_data;

    struct {
      char oldpath[MAX_PATH_LEN];
      char newpath[MAX_PATH_LEN];
    } link_data;

    struct {
      int olddirfd;
      char oldpath[MAX_PATH_LEN];
      int newdirfd;
      char newpath[MAX_PATH_LEN];
      int flags;
    } linkat_data;

    struct {
      char path[MAX_PATH_LEN];
    } unlink_data;

    struct {
      int dirfd;
      char path[MAX_PATH_LEN];
      int flags;
    } unlinkat_data;

    struct {
      char path[MAX_PATH_LEN];
    } rmdir_data;

    struct {
      char oldpath[MAX_PATH_LEN];
      char newpath[MAX_PATH_LEN];
    } rename_data;

    struct {
      int olddirfd;
      char oldpath[MAX_PATH_LEN];
      int newdirfd;
      char newpath[MAX_PATH_LEN];
    } renameat_data;

    struct {
      int olddirfd;
      char oldpath[MAX_PATH_LEN];
      int newdirfd;
      char newpath[MAX_PATH_LEN];
      unsigned int flags;
    } renameat2_data;

    struct {
      unsigned long len;
      char name[64];
    } init_module_data;

    struct {
      int fd;
      int flags;
      char name[64];
    } finit_module_data;

    struct {
      char name[64];
      int flags;
    } delete_module_data;

    struct {
      int magic1;
      int magic2;
      int cmd;
    } reboot_data;

    struct {
      char name[65]; // HOST_NAME_MAX + 1
    } sethostname_data;

    struct {
      char name[65];
    } setdomainname_data;

    struct {
      __s64 tv_sec;
      __s64 tv_usec;
    } settimeofday_data;

    struct {
      int clockid;
      __s64 tv_sec;
      __s64 tv_nsec;
    } clock_settime_data;

    struct {
      int type;
    } syslog_data;

    struct {
      int cmd;
      unsigned int attr_size;
    } bpf_data;

    struct {
      int type;
      int config;
      int cpu;
      int group_fd;
      unsigned long flags;
    } perf_event_open_data;

    struct {
      int target_pid;
      int sig;
    } kill_data;

    struct {
      int target_pid;
      int sig;
    } tkill_data;

    struct {
      int tgid;
      int target_pid;
      int sig;
    } tgkill_data;

    struct {
      int flags;
    } unshare_data;

    struct {
      int fd;
      int nstype;
    } setns_data;

    struct {
      char name[MAX_PATH_LEN];
      __u32 flags;
    } memfd_create_data;

    struct {
      unsigned long addr;
      unsigned long len;
      int prot;
    } mprotect_data;
  };
} __attribute__((packed));

#endif

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#include "syscall_event.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 256 * 1024);
} rb SEC(".maps");

static __always_inline void fill_common_data(struct syscall_event_t *event, enum syscall_type type) {
  struct task_struct *task = bpf_get_current_task_btf();

  event->pid = bpf_get_current_pid_tgid() >> 32;
  event->ppid = BPF_CORE_READ(task, real_parent, tgid);
  bpf_get_current_comm(&event->comm, sizeof(event->comm));

  __u64 uid_gid = bpf_get_current_uid_gid();
  event->uid = (__u32)uid_gid;
  event->gid = uid_gid >> 32;
  event->syscall = type;
  event->timestamp = bpf_ktime_get_ns();
}

SEC("tp/syscalls/sys_enter_execve")
int trace_execve_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_EXECVE);

  const char *filename = (const char *)ctx->args[0];
  bpf_probe_read_user_str(event->execve_data.filename, sizeof(event->execve_data.filename), filename);

  const char *const *argv = (const char *const *)ctx->args[1];
  if (argv) {
    for (int i = 0; i < MAX_ARGV_COUNT; i++) {
      const char *arg;
      if (bpf_probe_read_user(&arg, sizeof(arg), &argv[i]) != 0 || !arg) {
        event->execve_data.argc = i;
        break;
      }
      bpf_probe_read_user_str(event->execve_data.argv[i], MAX_ARGV_LEN, arg);
      event->execve_data.argc = i + 1;
    }
  }

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_execveat")
int trace_execveat_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_EXECVEAT);

  event->execveat_data.dirfd = (int)ctx->args[0];
  const char *filename = (const char *)ctx->args[1];
  bpf_probe_read_user_str(event->execveat_data.filename, sizeof(event->execveat_data.filename), filename);
  event->execveat_data.flags = (int)ctx->args[4];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_fork")
int trace_fork_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_FORK);

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_vfork")
int trace_vfork_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_VFORK);

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_clone")
int trace_clone_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_CLONE);

  event->clone_data.flags = (unsigned long)ctx->args[0];
  event->clone_data.stack = (void *)ctx->args[1];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_clone3")
int trace_clone3_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_CLONE3);

  struct clone_args *cl_args = (struct clone_args *)ctx->args[0];
  __u64 size = (__u64)ctx->args[1];
  event->clone3_data.args_size = size;

  if (cl_args && size > 0) {
    if (size >= 8)
      bpf_probe_read_user(&event->clone3_data.flags, sizeof(event->clone3_data.flags), &cl_args->flags);
    if (size >= 16)
      bpf_probe_read_user(&event->clone3_data.pidfd, sizeof(event->clone3_data.pidfd), &cl_args->pidfd);
    if (size >= 40)
      bpf_probe_read_user(&event->clone3_data.exit_signal, sizeof(event->clone3_data.exit_signal), &cl_args->exit_signal);
    if (size >= 48)
      bpf_probe_read_user(&event->clone3_data.stack, sizeof(event->clone3_data.stack), &cl_args->stack);
    if (size >= 56)
      bpf_probe_read_user(&event->clone3_data.stack_size, sizeof(event->clone3_data.stack_size), &cl_args->stack_size);
  }

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_ptrace")
int trace_ptrace_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_PTRACE);

  event->ptrace_data.request = (int)ctx->args[0];
  event->ptrace_data.target_pid = (int)ctx->args[1];
  event->ptrace_data.addr = (unsigned long)ctx->args[2];
  event->ptrace_data.data = (unsigned long)ctx->args[3];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_prctl")
int trace_prctl_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_PRCTL);

  event->prctl_data.option = (int)ctx->args[0];
  event->prctl_data.arg2 = (unsigned long)ctx->args[1];
  event->prctl_data.arg3 = (unsigned long)ctx->args[2];
  event->prctl_data.arg4 = (unsigned long)ctx->args[3];
  event->prctl_data.arg5 = (unsigned long)ctx->args[4];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_setuid")
int trace_setuid_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_SETUID);
  event->setuid_data.uid = (int)ctx->args[0];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_setgid")
int trace_setgid_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_SETGID);
  event->setgid_data.gid = (int)ctx->args[0];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_setreuid")
int trace_setreuid_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_SETREUID);
  event->setreuid_data.ruid = (int)ctx->args[0];
  event->setreuid_data.euid = (int)ctx->args[1];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_setregid")
int trace_setregid_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_SETREGID);
  event->setregid_data.rgid = (int)ctx->args[0];
  event->setregid_data.egid = (int)ctx->args[1];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_setresuid")
int trace_setresuid_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_SETRESUID);
  event->setresuid_data.ruid = (int)ctx->args[0];
  event->setresuid_data.euid = (int)ctx->args[1];
  event->setresuid_data.suid = (int)ctx->args[2];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_setresgid")
int trace_setresgid_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_SETRESGID);
  event->setresgid_data.rgid = (int)ctx->args[0];
  event->setresgid_data.egid = (int)ctx->args[1];
  event->setresgid_data.sgid = (int)ctx->args[2];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_setgroups")
int trace_setgroups_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_SETGROUPS);

  int size = (int)ctx->args[0];
  event->setgroups_data.size = size;

  const int *gids = (const int *)ctx->args[1];
  if (gids && size > 0) {
    int count = size > 16 ? 16 : size;
    for (int i = 0; i < count && i < 16; i++) {
      bpf_probe_read_user(&event->setgroups_data.gids[i], sizeof(int), &gids[i]);
    }
  }

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_setfsuid")
int trace_setfsuid_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_SETFSUID);
  event->setfsuid_data.fsuid = (int)ctx->args[0];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_setfsgid")
int trace_setfsgid_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_SETFSGID);
  event->setfsgid_data.fsgid = (int)ctx->args[0];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_capset")
int trace_capset_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_CAPSET);

  struct cap_user_header *header = (struct cap_user_header *)ctx->args[0];
  struct cap_user_data *data = (struct cap_user_data *)ctx->args[1];

  if (header) {
    bpf_probe_read_user(&event->capset_data.version, sizeof(event->capset_data.version), &header->version);
    bpf_probe_read_user(&event->capset_data.target_pid, sizeof(event->capset_data.target_pid), &header->pid);

    switch(event->capset_data.version) {
      case _LINUX_CAPABILITY_VERSION_1:
        event->capset_data.u32s_count = _LINUX_CAPABILITY_U32S_1;
        break;
      case _LINUX_CAPABILITY_VERSION_2:
      case _LINUX_CAPABILITY_VERSION_3:
        event->capset_data.u32s_count = _LINUX_CAPABILITY_U32S_3;
        break;
      default:
        event->capset_data.u32s_count = 1;
        break;
    }

    if (data) {
      bpf_probe_read_user(&event->capset_data.effective[0], sizeof(__u32), &data[0].effective);
      bpf_probe_read_user(&event->capset_data.permitted[0], sizeof(__u32), &data[0].permitted);
      bpf_probe_read_user(&event->capset_data.inheritable[0], sizeof(__u32), &data[0].inheritable);

      if (event->capset_data.u32s_count >= 2) {
        bpf_probe_read_user(&event->capset_data.effective[1], sizeof(__u32), &data[1].effective);
        bpf_probe_read_user(&event->capset_data.permitted[1], sizeof(__u32), &data[1].permitted);
        bpf_probe_read_user(&event->capset_data.inheritable[1], sizeof(__u32), &data[1].inheritable);
      }
    }
  }

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_chmod")
int trace_chmod_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_CHMOD);

  const char *path = (const char *)ctx->args[0];
  bpf_probe_read_user_str(event->chmod_data.path, sizeof(event->chmod_data.path), path);
  event->chmod_data.mode = (int)ctx->args[1];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_fchmod")
int trace_fchmod_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_FCHMOD);

  event->fchmod_data.fd = (int)ctx->args[0];
  event->fchmod_data.mode = (int)ctx->args[1];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_fchmodat2")
int trace_fchmodat_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_FCHMODAT);

  event->fchmodat_data.dirfd = (int)ctx->args[0];
  const char *path = (const char *)ctx->args[1];
  bpf_probe_read_user_str(event->fchmodat_data.path, sizeof(event->fchmodat_data.path), path);
  event->fchmodat_data.mode = (int)ctx->args[2];
  event->fchmodat_data.flags = (int)ctx->args[3];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_chown")
int trace_chown_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_CHOWN);

  const char *path = (const char *)ctx->args[0];
  bpf_probe_read_user_str(event->chown_data.path, sizeof(event->chown_data.path), path);
  event->chown_data.owner = (int)ctx->args[1];
  event->chown_data.group = (int)ctx->args[2];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_fchown")
int trace_fchown_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_FCHOWN);

  event->fchown_data.fd = (int)ctx->args[0];
  event->fchown_data.owner = (int)ctx->args[1];
  event->fchown_data.group = (int)ctx->args[2];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_fchownat")
int trace_fchownat_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_FCHOWNAT);

  event->fchownat_data.dirfd = (int)ctx->args[0];
  const char *path = (const char *)ctx->args[1];
  bpf_probe_read_user_str(event->fchownat_data.path, sizeof(event->fchownat_data.path), path);
  event->fchownat_data.owner = (int)ctx->args[2];
  event->fchownat_data.group = (int)ctx->args[3];
  event->fchownat_data.flags = (int)ctx->args[4];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_lchown")
int trace_lchown_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_LCHOWN);

  const char *path = (const char *)ctx->args[0];
  bpf_probe_read_user_str(event->lchown_data.path, sizeof(event->lchown_data.path), path);
  event->lchown_data.owner = (int)ctx->args[1];
  event->lchown_data.group = (int)ctx->args[2];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_mount")
int trace_mount_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_MOUNT);

  const char *source = (const char *)ctx->args[0];
  const char *target = (const char *)ctx->args[1];
  const char *fstype = (const char *)ctx->args[2];

  if (source)
    bpf_probe_read_user_str(event->mount_data.source, sizeof(event->mount_data.source), source);
  if (target)
    bpf_probe_read_user_str(event->mount_data.target, sizeof(event->mount_data.target), target);
  if (fstype)
    bpf_probe_read_user_str(event->mount_data.fstype, sizeof(event->mount_data.fstype), fstype);

  event->mount_data.flags = (unsigned long)ctx->args[3];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_umount")
int trace_umount2_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_UMOUNT2);

  const char *target = (const char *)ctx->args[0];
  bpf_probe_read_user_str(event->umount2_data.target, sizeof(event->umount2_data.target), target);
  event->umount2_data.flags = (int)ctx->args[1];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_pivot_root")
int trace_pivot_root_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_PIVOT_ROOT);

  const char *new_root = (const char *)ctx->args[0];
  const char *put_old = (const char *)ctx->args[1];
  bpf_probe_read_user_str(event->pivot_root_data.new_root, sizeof(event->pivot_root_data.new_root), new_root);
  bpf_probe_read_user_str(event->pivot_root_data.put_old, sizeof(event->pivot_root_data.put_old), put_old);

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_chroot")
int trace_chroot_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_CHROOT);

  const char *path = (const char *)ctx->args[0];
  bpf_probe_read_user_str(event->chroot_data.path, sizeof(event->chroot_data.path), path);

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_mknod")
int trace_mknod_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_MKNOD);

  const char *path = (const char *)ctx->args[0];
  bpf_probe_read_user_str(event->mknod_data.path, sizeof(event->mknod_data.path), path);
  event->mknod_data.mode = (int)ctx->args[1];
  event->mknod_data.dev = (unsigned int)ctx->args[2];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_mknodat")
int trace_mknodat_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_MKNODAT);

  event->mknodat_data.dirfd = (int)ctx->args[0];
  const char *path = (const char *)ctx->args[1];
  bpf_probe_read_user_str(event->mknodat_data.path, sizeof(event->mknodat_data.path), path);
  event->mknodat_data.mode = (int)ctx->args[2];
  event->mknodat_data.dev = (unsigned int)ctx->args[3];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_symlink")
int trace_symlink_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_SYMLINK);

  const char *target = (const char *)ctx->args[0];
  const char *linkpath = (const char *)ctx->args[1];
  bpf_probe_read_user_str(event->symlink_data.target, sizeof(event->symlink_data.target), target);
  bpf_probe_read_user_str(event->symlink_data.linkpath, sizeof(event->symlink_data.linkpath), linkpath);

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_symlinkat")
int trace_symlinkat_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_SYMLINKAT);

  const char *target = (const char *)ctx->args[0];
  event->symlinkat_data.newdirfd = (int)ctx->args[1];
  const char *linkpath = (const char *)ctx->args[2];
  bpf_probe_read_user_str(event->symlinkat_data.target, sizeof(event->symlinkat_data.target), target);
  bpf_probe_read_user_str(event->symlinkat_data.linkpath, sizeof(event->symlinkat_data.linkpath), linkpath);

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_link")
int trace_link_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_LINK);

  const char *oldpath = (const char *)ctx->args[0];
  const char *newpath = (const char *)ctx->args[1];
  bpf_probe_read_user_str(event->link_data.oldpath, sizeof(event->link_data.oldpath), oldpath);
  bpf_probe_read_user_str(event->link_data.newpath, sizeof(event->link_data.newpath), newpath);

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_linkat")
int trace_linkat_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_LINKAT);

  event->linkat_data.olddirfd = (int)ctx->args[0];
  const char *oldpath = (const char *)ctx->args[1];
  event->linkat_data.newdirfd = (int)ctx->args[2];
  const char *newpath = (const char *)ctx->args[3];
  event->linkat_data.flags = (int)ctx->args[4];
  bpf_probe_read_user_str(event->linkat_data.oldpath, sizeof(event->linkat_data.oldpath), oldpath);
  bpf_probe_read_user_str(event->linkat_data.newpath, sizeof(event->linkat_data.newpath), newpath);

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_unlink")
int trace_unlink_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_UNLINK);

  const char *path = (const char *)ctx->args[0];
  bpf_probe_read_user_str(event->unlink_data.path, sizeof(event->unlink_data.path), path);

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_unlinkat")
int trace_unlinkat_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_UNLINKAT);

  event->unlinkat_data.dirfd = (int)ctx->args[0];
  const char *path = (const char *)ctx->args[1];
  event->unlinkat_data.flags = (int)ctx->args[2];
  bpf_probe_read_user_str(event->unlinkat_data.path, sizeof(event->unlinkat_data.path), path);

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_rmdir")
int trace_rmdir_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_RMDIR);

  const char *path = (const char *)ctx->args[0];
  bpf_probe_read_user_str(event->rmdir_data.path, sizeof(event->rmdir_data.path), path);

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_rename")
int trace_rename_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_RENAME);

  const char *oldpath = (const char *)ctx->args[0];
  const char *newpath = (const char *)ctx->args[1];
  bpf_probe_read_user_str(event->rename_data.oldpath, sizeof(event->rename_data.oldpath), oldpath);
  bpf_probe_read_user_str(event->rename_data.newpath, sizeof(event->rename_data.newpath), newpath);

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_renameat")
int trace_renameat_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_RENAMEAT);

  event->renameat_data.olddirfd = (int)ctx->args[0];
  const char *oldpath = (const char *)ctx->args[1];
  event->renameat_data.newdirfd = (int)ctx->args[2];
  const char *newpath = (const char *)ctx->args[3];
  bpf_probe_read_user_str(event->renameat_data.oldpath, sizeof(event->renameat_data.oldpath), oldpath);
  bpf_probe_read_user_str(event->renameat_data.newpath, sizeof(event->renameat_data.newpath), newpath);

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_renameat2")
int trace_renameat2_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_RENAMEAT2);

  event->renameat2_data.olddirfd = (int)ctx->args[0];
  const char *oldpath = (const char *)ctx->args[1];
  event->renameat2_data.newdirfd = (int)ctx->args[2];
  const char *newpath = (const char *)ctx->args[3];
  event->renameat2_data.flags = (unsigned int)ctx->args[4];
  bpf_probe_read_user_str(event->renameat2_data.oldpath, sizeof(event->renameat2_data.oldpath), oldpath);
  bpf_probe_read_user_str(event->renameat2_data.newpath, sizeof(event->renameat2_data.newpath), newpath);

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_init_module")
int trace_init_module_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_INIT_MODULE);

  event->init_module_data.len = (unsigned long)ctx->args[1];
  const char *params = (const char *)ctx->args[2];
  if (params)
    bpf_probe_read_user_str(event->init_module_data.name, sizeof(event->init_module_data.name), params);

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_finit_module")
int trace_finit_module_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_FINIT_MODULE);

  event->finit_module_data.fd = (int)ctx->args[0];
  const char *params = (const char *)ctx->args[1];
  if (params)
    bpf_probe_read_user_str(event->finit_module_data.name, sizeof(event->finit_module_data.name), params);
  event->finit_module_data.flags = (int)ctx->args[2];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_delete_module")
int trace_delete_module_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_DELETE_MODULE);

  const char *name = (const char *)ctx->args[0];
  bpf_probe_read_user_str(event->delete_module_data.name, sizeof(event->delete_module_data.name), name);
  event->delete_module_data.flags = (int)ctx->args[1];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_reboot")
int trace_reboot_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_REBOOT);

  event->reboot_data.magic1 = (int)ctx->args[0];
  event->reboot_data.magic2 = (int)ctx->args[1];
  event->reboot_data.cmd = (int)ctx->args[2];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_sethostname")
int trace_sethostname_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_SETHOSTNAME);

  const char *name = (const char *)ctx->args[0];
  bpf_probe_read_user_str(event->sethostname_data.name, sizeof(event->sethostname_data.name), name);

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_setdomainname")
int trace_setdomainname_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_SETDOMAINNAME);

  const char *name = (const char *)ctx->args[0];
  bpf_probe_read_user_str(event->setdomainname_data.name, sizeof(event->setdomainname_data.name), name);

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_settimeofday")
int trace_settimeofday_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_SETTIMEOFDAY);

  struct __kernel_old_timeval *tv = (struct __kernel_old_timeval *)ctx->args[0];
  if (tv) {
    bpf_probe_read_user(&event->settimeofday_data.tv_sec, sizeof(event->settimeofday_data.tv_sec), &tv->tv_sec);
    bpf_probe_read_user(&event->settimeofday_data.tv_usec, sizeof(event->settimeofday_data.tv_usec), &tv->tv_usec);
  }

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_clock_settime")
int trace_clock_settime_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_CLOCK_SETTIME);

  event->clock_settime_data.clockid = (int)ctx->args[0];
  struct __kernel_timespec *ts = (struct __kernel_timespec *)ctx->args[1];
  if (ts) {
    bpf_probe_read_user(&event->clock_settime_data.tv_sec, sizeof(event->clock_settime_data.tv_sec), &ts->tv_sec);
    bpf_probe_read_user(&event->clock_settime_data.tv_nsec, sizeof(event->clock_settime_data.tv_nsec), &ts->tv_nsec);
  }

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_syslog")
int trace_syslog_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_SYSLOG);

  event->syslog_data.type = (int)ctx->args[0];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_bpf")
int trace_bpf_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_BPF);

  event->bpf_data.cmd = (int)ctx->args[0];
  event->bpf_data.attr_size = (unsigned int)ctx->args[2];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_perf_event_open")
int trace_perf_event_open_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_PERF_EVENT_OPEN);

  // perf_event_attr is complex, just get basic info
  event->perf_event_open_data.cpu = (int)ctx->args[2];
  event->perf_event_open_data.group_fd = (int)ctx->args[3];
  event->perf_event_open_data.flags = (unsigned long)ctx->args[4];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_kill")
int trace_kill_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_KILL);

  event->kill_data.target_pid = (int)ctx->args[0];
  event->kill_data.sig = (int)ctx->args[1];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_tkill")
int trace_tkill_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_TKILL);

  event->tkill_data.target_pid = (int)ctx->args[0];
  event->tkill_data.sig = (int)ctx->args[1];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_tgkill")
int trace_tgkill_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_TGKILL);

  event->tgkill_data.tgid = (int)ctx->args[0];
  event->tgkill_data.target_pid = (int)ctx->args[1];
  event->tgkill_data.sig = (int)ctx->args[2];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_unshare")
int trace_unshare_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_UNSHARE);

  event->unshare_data.flags = (int)ctx->args[0];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_setns")
int trace_setns_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_SETNS);

  event->setns_data.fd = (int)ctx->args[0];
  event->setns_data.nstype = (int)ctx->args[1];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_memfd_create")
int trace_memfd_create_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_MEMFD_CREATE);

  const char *name = (const char *)ctx->args[0];
  if (name)
    bpf_probe_read_user_str(event->memfd_create_data.name, sizeof(event->memfd_create_data.name), name);
  event->memfd_create_data.flags = (__u32)ctx->args[1];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tp/syscalls/sys_enter_mprotect")
int trace_mprotect_enter(struct trace_event_raw_sys_enter *ctx) {
  struct syscall_event_t *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
  if (!event) return 0;

  fill_common_data(event, SYSCALL_MPROTECT);

  event->mprotect_data.addr = (unsigned long)ctx->args[0];
  event->mprotect_data.len = (unsigned long)ctx->args[1];
  event->mprotect_data.prot = (int)ctx->args[2];

  bpf_ringbuf_submit(event, 0);
  return 0;
}

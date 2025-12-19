# hmon

A modular eBPF host monitoring system for linux. The system consists of a core engine library and specialized monitoring applications

## Components
#### hmon-engine
Generic C++ library which provides:
- Rule Parser: DSL for defining monitoring rules
- Event matching: pattern matching engine for filtering events
- Secure file I/O: FileHandle interface with security validations
- BPF wrapper: template-based libbpf skeleton wrapper
- Logger: singleton logger with both file and terminal output

The engine itself is domain agnostic, and the specific identifiers are defined by the applications

#### hmon-syscall
Monitors critical linux syscalls using eBPF tracepoints. It monitors the following syscalls:
```
execve, execveat - Program execution
fork, vfork, clone, clone3 - Process creation
ptrace - Process tracing/debugging
prctl - Process control

setuid, setgid - Set user/group ID
setreuid, setregid - Set real/effective IDs
setresuid, setresgid - Set real/effective/saved IDs
setfsuid, setfsgid - Set filesystem IDs
setgroups - Set supplementary groups
capset - Set process capabilities

chmod, fchmod, fchmodat - Change file mode
chown, fchown, fchownat, lchown - Change file ownership
umask - Set file creation mask

mknod, mknodat - Create special files
symlink, symlinkat - Create symbolic links
link, linkat - Create hard links
unlink, unlinkat, rmdir - Remove files/directories
rename, renameat, renameat2 - Rename files
mount, umount2 - Mount/unmount filesystems
pivot_root, chroot - Change root directory

init_module, finit_module, delete_module - Kernel module operations
reboot - System reboot
sethostname, setdomainname - Set system names
settimeofday, clock_settime - Set system time
syslog - Kernel log operations
bpf, perf_event_open - BPF and performance monitoring

kill, tkill, tgkill - Send signals to processes

unshare - Disassociate namespace
setns - Join namespace

memfd_create - Create anonymous file
mprotect - Set memory protection
```

#### hmon-network
Monitors TCP and UDP traffic using eBPF. 

## Rule language
Rules specify actions to take when an event matches specified criteria

Examples:
```
# Log all execve syscalls
log execve

# Log chmod on specific file
log chmod(path="/etc/passwd")

# Log TCP connections to specific port
log tcp_state_change(dport=22)

# Kill processes connecting to blocked IP
shell "kill -9 {pid} tcp_state_change(daddr="10.0.0.1)"

# Supports multiple matchers (works as OR)
log fork, clone, clone3
```

## Building
Requires:
- C++20 compiler
- Meson
- libbpf development headers
- Linux kernel with BTF support
- bpftool for BPF compilation

Commands on root directory:
```
meson setup Building
cd build
ninja
```

## Usage
```
# syscall - run with rules file (not provided)
sudo ./hmon-syscall -r /etc/hmon/syscall.rules
# with log file
sudo ./hmon-syscall -r /etc/hmon/syscall.rules -l /var/log/hmon-syscall.log

# network - run with rules file (not provided)
sudo ./hmon-network -r /etc/hmon/network.rules
# with log file
sudo ./hmon-network -r /etc/hmon/network.rules -l /var/log/hmon-network.log
```

Example syscall rules file:
```
log setuid, setgid, setresuid, capset

log execve(uid=0)

log execve, clone3

log init_module, finit_module, delete_module

log chmod(path="/etc/shadow")
log chown(path="/etc/passwd")
log renameatoldpathpath="/etc/passwd")

shell "kill -9 {pid}" memfd_create(name="")

shell "logger -t hmon 'ptrace by {comm} ({pid})" ptrace
```

Example network rules file:
```
# logs all TCP state changes
log tcp_state_change

log udp_send(dport=53)
log udp_recv(dport=53)

log tcp_state_change(daddr="93.184.215.14")

shell "kill -9 {pid}" tcp_state_change(daddr="192.168.1.100")

shell "logger -t hmon 'Connection to {daddr}:{dport} by {comm}" tcp_state_change(dport=4444)
```



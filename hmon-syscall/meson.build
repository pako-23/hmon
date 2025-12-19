# BPF compilation
bpftool = find_program('bpftool')
clang = find_program('clang')

# Generate vmlinux.h if not exists
vmlinux_h = custom_target('vmlinux.h',
  output: 'vmlinux.h',
  command: [bpftool, 'btf', 'dump', 'file', '/sys/kernel/btf/vmlinux', 'format', 'c'],
  capture: true,
  )

# Compile BPF program
bpf_obj = custom_target('syscall_event.bpf.o',
  input: 'bpf/syscall_event.bpf.c',
  output: 'syscall_event.bpf.o',
  depends: vmlinux_h,
  command: [
    clang,
    '-g', '-O2',
    '-target', 'bpf',
    '-D__TARGET_ARCH_x86',
    '-I' + meson.current_build_dir(),
    '-I' + meson.current_source_dir() + '/bpf',
    '-c', '@INPUT@',
    '-o', '@OUTPUT@'
    ],
  )

# Generate skeleton header
skel_h = custom_target('syscall_event.skel.h',
  input: bpf_obj,
  output: 'syscall_event.skel.h',
  command: [bpftool, 'gen', 'skeleton', '@INPUT@'],
  capture: true,
  )

# Main executable
hmon_syscall_sources = files(
  'src/main.cpp',
  )

executable('hmon-syscall', 
  hmon_syscall_sources,
  skel_h,
  dependencies: [hmon_engine_dep, libbpf_dep],
  include_directories: [
    include_directories('bpf'),
    include_directories('.')
    ],
  cpp_args: ['-Wall', '-Wextra'],
  install: true,
  )

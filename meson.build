project('hmon', 'cpp', 'c',
  version: '0.1',
  default_options: ['cpp_std=c++20', 'buildtype=debug'])

libbpf_dep = dependency('libbpf', required: false)

if not libbpf_dep.found()
  libbpf_dep = declare_dependency(
    include_directories: include_directories('libbpf/include/uapi'),
    dependencies: [dependency('zlib'), dependency('libelf')],
    link_with: static_library('bpf',
      sources: files('libbpf/src/bpf.c', 'libbpf/src/libbpf.c', 'libbpf/src/nlattr.c', 'libbpf/src/str_error.c'),
      include_directories: include_directories('libbpf/src'),
      c_args: ['-D__LIBBPF_NO_LIBELF', '-D__LIBBPF_NO_BPF_STRERROR'],
    )
  )
endif

subdir('hmon-engine')
subdir('hmon-syscall')
subdir('hmon-network')

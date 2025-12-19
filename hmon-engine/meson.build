hmon_engine_sources = files(
  'src/Logger.cpp',
  'src/FileHandle.cpp',
  'src/Tokenizer.cpp',
  'src/Parser.cpp',
  'src/RuleSet.cpp',
  'src/Engine.cpp'
)

hmon_engine_lib = static_library('hmon-engine', hmon_engine_sources,
  include_directories: include_directories('./src'),
  cpp_args: ['-Wall', '-Wextra'],
)
hmon_engine_dep = declare_dependency(
  include_directories: include_directories('./include'),
  link_with: hmon_engine_lib
)


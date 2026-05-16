project('volchara', 'rust', version: '3.2.0')

fs = import('fs')
cargo = find_program('cargo')
tar = find_program('tar')
unzip = find_program('unzip')
curl = find_program('curl')
cp = find_program('cp')
gpg   = find_program('gpg2', required: get_option('gpg-sign'))
shasum = find_program('sha256sum', required: get_option('sha256'))

app_name = meson.project_name()
cargo_target_dir = meson.project_build_root() / 'cargo-target'

cargo_flags = []
if get_option('vendoring')
  cargo_flags += ['--offline']
endif

if get_option('buildtype') == 'release'
  cargo_flags += ['--release']
  cargo_bin_info = cargo_target_dir / 'release' / app_name
else
  cargo_bin_info = cargo_target_dir / 'debug' / app_name
endif

cargo_build = custom_target(
  'cargo-build',
  input: ['Cargo.toml', 'Cargo.lock'],
  output: app_name,
  console: true,
  command: [
    cargo, 'build',
    '--manifest-path', meson.project_source_root() / 'Cargo.toml',
    '--target-dir', cargo_target_dir,
    cargo_flags,
    '&&', cp, cargo_bin_info, '@OUTPUT@'
  ]
)

archive_inputs = [cargo_build]
extra_files = []

archive_inputs = [cargo_build]
extra_files = []

if get_option('portable')
  tools_list_file = files('external-binary.txt')
  
  tools_config = fs.read(tools_list_file)
  
  lines = tools_config.strip().split('\n')

  foreach line : lines
    line = line.strip()
    if line == ''
      continue
    endif

    parts = line.split(';')
    
    if parts.length() == 4
      out_name = parts[0].strip()
      pattern  = parts[1].strip()
      url      = parts[2].strip()
      type     = parts[3].strip()

      if type == 'tar'
        dl = custom_target(
          'unpack-tar-' + out_name,
          output: out_name,
          command: ['sh', '-c', 'curl -L @0@ | tar -xzf - --wildcards --to-stdout "@1@" > @OUTPUT@ && chmod +x @OUTPUT@'.format(url, pattern)]
        )
      elif type == 'zip'
        dl = custom_target(
          'unpack-zip-' + out_name,
          output: out_name,
          command: ['sh', '-c', 'curl -L @0@ -o temp.zip && unzip -p temp.zip "@1@" > @OUTPUT@ && rm temp.zip && chmod +x @OUTPUT@'.format(url, pattern)]
        )
      endif
      
      archive_inputs += dl
      extra_files += out_name
    endif
  endforeach
endif


archive_type = get_option('portable') ? 'portable' : 'standard'
archive_name = '@0@-@1@-@2@.tar.gz'.format(app_name, meson.project_version(), archive_type)

main_archive = custom_target(
  'create-archive',
  input: archive_inputs,
  output: archive_name,
  build_by_default: true,
  command: [
    tar, '-czf', '@OUTPUT@',
    '-C', meson.project_build_root(),
    app_name,
    extra_files
  ]
)

if get_option('gpg-sign')
  custom_target(
    'gpg-sign',
    input: main_archive,
    output: archive_name + '.sig',
    build_by_default: true,
    command: [gpg, '--detach-sign', '--armor', '--output', '@OUTPUT@', '@INPUT@']
  )
endif

if get_option('sha256')
  custom_target(
    'sha256sum',
    input: main_archive,
    output: 'SHA256SUMS',
    build_by_default: true,
    command: ['sh', '-c', 'cd @0@ && sha256sum @1@ > @OUTPUT@'.format(meson.project_build_root(), archive_name)]
  )
endif
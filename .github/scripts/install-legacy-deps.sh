#!/usr/bin/env bash
set -euo pipefail

# 5.6 lacks cpanm support. On 5.8 the bundled prove lacks parallel tests
# and the bundled Test::More predates done_testing.
version=$(perl -MConfig -e 'print $Config{version}')
case "$version" in
  5.6.2|5.8.9) ;;
  *) echo "Unexpected Perl $version" >&2; exit 1 ;;
esac
build_dir=$(mktemp -d)

install_module() (
  cd "$build_dir"
  local path=$1 checksum=$2 archive=${1##*/}
  curl -fsSL --retry 3 "https://cpan.metacpan.org/authors/id/$path" -o "$archive"
  printf '%s  %s\n' "$checksum" "$archive" | sha256sum --check
  tar -xzf "$archive"
  cd "${archive%.tar.gz}"
  perl Makefile.PL
  make -j4
  make install
)

while read -r path checksum; do
  case "$version/${path##*/}" in
    5.8.9/Test-Simple-*|5.8.9/Test-Harness-*) ;;
    5.8.9/*|5.6.2/Test-Harness-*) continue ;;
  esac
  install_module "$path" "$checksum" </dev/null
done < "$(dirname "$0")/legacy-perl-deps.txt"

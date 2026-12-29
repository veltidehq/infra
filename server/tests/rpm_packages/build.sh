#!/bin/bash
# Builds the packages of a test and their repository in /repo, inside a container of Oracle Linux 8 that has `rpm-build`.
set -euo pipefail
mkdir -p /repo

# build <source> <package> <version> <architecture> [line of the header]...
build() {
  local source="$1" package="$2" version="$3" architecture="$4"
  shift 4
  {
    printf 'Name: %s\nVersion: %s\nRelease: 1\n' "$source" "$version"
    printf 'Summary: do-not-send-me\nLicense: none\nURL: https://do-not-send-me.example\n'
    printf '%s\n' "$@"
    printf '%%description\ndo-not-send-me\n'
    printf '%%package -n %s\nSummary: do-not-send-me\n' "$package"
    printf '%%description -n %s\ndo-not-send-me\n' "$package"
    printf '%%files -n %s\n' "$package"
  } >/package.spec
  # Without these two, the package would have the vendor of the computer that builds it.
  rpmbuild -bb --quiet --target "$architecture" --undefine vendor --undefine _vendor \
    --define "_rpmdir /repo" --define "_rpmfilename %%{NAME}-%%{VERSION}.%%{ARCH}.rpm" /package.spec
}

own="$(uname -m)"
vendor='Vendor: Example Ltd'
for version in 1.0 2.0; do
  build offered-source offered "$version" noarch "$vendor" 'Epoch: 1'
  build locked-source locked "$version" noarch "$vendor"
  build excluded-source excluded "$version" noarch "$vendor"
  build barred-source barred "$version" noarch "$vendor"
done
build moved-source moved 1.0 noarch "$vendor"
build moved-source moved 2.0 "$own" "$vendor"
for version in 1.0 1.1 2.0; do build twice-source twice "$version" noarch "$vendor"; done
for version in 1.0 1.5 2.0; do build ranked-source ranked "$version" noarch "$vendor"; done
build modular-source modular 1.0 noarch "$vendor" 'ModularityLabel: stream:1.24:1:abc'
build offered-source replaced 1.0 noarch
build lone-source lone 1.0 noarch
# Only the packages that a machine can install as an update are in the two repositories.
mkdir /repo/offered /repo/preferred
mv /repo/*-2.0.*.rpm /repo/offered/
mv /repo/ranked-1.5.*.rpm /repo/preferred/
for one in offered preferred; do createrepo_c --quiet "/repo/$one"; done

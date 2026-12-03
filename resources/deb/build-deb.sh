#!/usr/bin/env sh
# shellcheck shell=dash

#
# SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
#
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
#

# Build a Debian package from a prebuilt Stalwart binary.
#
# The package uses the same FHS layout, service account and systemd unit
# as install.sh, except that the binary is installed to /usr/bin.

set -e
set -u

umask 022

print_usage() {
    cat <<'EOF'
Usage: build-deb.sh <binary> <rust-target> <version> <output-dir>

  binary       Path to a prebuilt stalwart binary
  rust-target  Target triple the binary was built for, one of:
                 x86_64-unknown-linux-gnu
                 aarch64-unknown-linux-gnu
                 armv7-unknown-linux-gnueabihf
  version      Package version, e.g. 1.2.2 or v1.2.2
  output-dir   Directory the package stalwart-<arch>.deb is written to
EOF
}

err() {
    printf '%s\n' "$1" >&2
    exit 1
}

if [ $# -ne 4 ]; then
    print_usage >&2
    exit 1
fi

_bin="$1"
_target="$2"
_version="$3"
_out_dir="$4"

case "$_target" in
    x86_64-unknown-linux-gnu)      _arch="amd64" ;;
    aarch64-unknown-linux-gnu)     _arch="arm64" ;;
    armv7-unknown-linux-gnueabihf) _arch="armhf" ;;
    *) err "Unsupported target: $_target" ;;
esac

# Strip the tag prefix and let pre-releases (1.3.0-rc1) sort before
# the final release (1.3.0~rc1 < 1.3.0).
_version="${_version#v}"
_version="$(printf '%s' "$_version" | tr '-' '~')"
case "$_version" in
    [0-9]*) ;;
    *) err "Invalid version: $_version" ;;
esac

[ -f "$_bin" ] || err "Binary not found: $_bin"
command -v dpkg-deb > /dev/null 2>&1 || err "need 'dpkg-deb' (command not found)"

_src_dir="$(cd "$(dirname "$0")" && pwd)"
_repo_dir="$(cd "${_src_dir}/../.." && pwd)"
_root="$(mktemp -d)"
trap 'rm -rf "$_root"' EXIT
chmod 0755 "$_root"

# Package contents
install -D -m 0755 "$_bin" "${_root}/usr/bin/stalwart"
install -D -m 0644 "${_src_dir}/stalwart.service" "${_root}/usr/lib/systemd/system/stalwart.service"
install -D -m 0640 "${_src_dir}/stalwart.env" "${_root}/etc/stalwart/stalwart.env"
install -D -m 0644 "${_src_dir}/copyright" "${_root}/usr/share/doc/stalwart/copyright"
gzip -9n < "${_repo_dir}/CHANGELOG.md" > "${_root}/usr/share/doc/stalwart/changelog.gz"
chmod 0644 "${_root}/usr/share/doc/stalwart/changelog.gz"
install -d -m 0755 "${_root}/usr/share/doc/stalwart/licenses"
install -m 0644 "${_repo_dir}/LICENSES/AGPL-3.0-only.txt" "${_repo_dir}/LICENSES/LicenseRef-SEL.txt" \
    "${_root}/usr/share/doc/stalwart/licenses/"

_installed_size="$(du -sk "$_root" | cut -f1)"

# Package metadata and maintainer scripts
install -d -m 0755 "${_root}/DEBIAN"
install -m 0755 "${_src_dir}/postinst" "${_src_dir}/prerm" "${_src_dir}/postrm" "${_root}/DEBIAN/"
printf '/etc/stalwart/stalwart.env\n' > "${_root}/DEBIAN/conffiles"
cat > "${_root}/DEBIAN/control" <<EOF
Package: stalwart
Version: ${_version}
Architecture: ${_arch}
Maintainer: Stalwart Labs LLC <hello@stalw.art>
Installed-Size: ${_installed_size}
Depends: libc6 (>= 2.28), passwd, ca-certificates
Section: mail
Priority: optional
Homepage: https://stalw.art
Description: Secure, scalable mail and collaboration server
 Stalwart is a mail and collaboration server with JMAP, IMAP4, POP3, SMTP,
 CalDAV, CardDAV, WebDAV and Microsoft Exchange support.
EOF

mkdir -p "$_out_dir"
_deb="${_out_dir}/stalwart-${_arch}.deb"
dpkg-deb -Zxz --root-owner-group --build "$_root" "$_deb"

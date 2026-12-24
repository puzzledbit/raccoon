#!/usr/bin/env bash
set -euo pipefail

binary=$(realpath "${1:?usage: build-deb.sh BINARY DIST}")
dist=$(realpath "${2:?usage: build-deb.sh BINARY DIST}")
repo=$(cd "$(dirname "$0")/.." && pwd)
maintainer='Vadim Smal <puzzledbit@gmail.com>'
read -r app version <<< "$("$binary" --version)"
[[ $app == raccoon && $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
arch=$(dpkg --print-architecture)
case "$arch" in amd64|arm64) ;; *) exit 1 ;; esac

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
package=debian/raccoon
mkdir -p "$package/DEBIAN"
cat > debian/control <<EOF
Source: raccoon
Maintainer: $maintainer

Package: raccoon
Architecture: any
Description: Review disk usage, large personal files, and cache cleanup
EOF
install -Dm755 "$binary" "$package/usr/bin/raccoon"
depends=$(dpkg-shlibdeps -O -e"$package/usr/bin/raccoon")
[[ $depends == shlibs:Depends=* && ${depends#*=} != "" ]]
cat > "$package/DEBIAN/control" <<EOF
Package: raccoon
Version: $version
Architecture: $arch
Maintainer: $maintainer
Homepage: https://github.com/puzzledbit/raccoon
Section: utils
Priority: optional
Depends: ${depends#*=}
Recommends: zenity, xdg-utils
Description: Review disk usage, large personal files, and cache cleanup
EOF
mkdir -p "$package/usr/share/applications"
cat > "$package/usr/share/applications/raccoon.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Raccoon
Comment=Review disk usage and clean up personal files
Exec=/usr/bin/raccoon desktop
Icon=drive-harddisk
Terminal=false
Categories=Utility;System;
EOF
desktop-file-validate "$package/usr/share/applications/raccoon.desktop"
doc=$package/usr/share/doc/raccoon
install -Dm644 "$repo/LICENSE-MIT" "$doc/LICENSE-MIT"
install -Dm644 "$repo/LICENSE-APACHE" "$doc/LICENSE-APACHE"
{
  printf 'Raccoon is available under either of the following licenses.\n\n'
  cat "$repo/LICENSE-MIT" "$repo/LICENSE-APACHE"
} > "$doc/copyright"
name="raccoon_${version}_$arch.deb"
dpkg-deb --root-owner-group --build "$package" "$dist/$name"
cd "$dist"
sha256sum "$name" > "$name.sha256"

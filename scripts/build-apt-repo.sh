#!/usr/bin/env bash
set -euo pipefail

version=${1:?usage: build-apt-repo.sh VERSION DIST NEW_REPO_DIR SIGNING_FINGERPRINT}
dist=$(realpath "${2:?missing artifact directory}")
output=${3:?missing output directory}
fingerprint=${4:?missing signing fingerprint}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
[[ $fingerprint =~ ^([[:xdigit:]]{40}|[[:xdigit:]]{64})$ ]]

for arch in amd64 arm64; do
  name="raccoon_${version}_$arch.deb"
  expected=$(cut -d ' ' -f 1 "$dist/$name.sha256")
  actual=$(sha256sum "$dist/$name")
  [[ $expected == "${actual%% *}" ]]
  [[ $(dpkg-deb -f "$dist/$name" Package) == raccoon ]]
  [[ $(dpkg-deb -f "$dist/$name" Version) == "$version" ]]
  [[ $(dpkg-deb -f "$dist/$name" Architecture) == "$arch" ]]
done

mkdir -- "$output"
cd "$output"
pool=pool/main/r/raccoon
suite=dists/stable
mkdir -p "$pool"
for arch in amd64 arm64; do
  cp "$dist/raccoon_${version}_$arch.deb" "$pool/"
done
for arch in amd64 arm64; do
  index="$suite/main/binary-$arch/Packages"
  mkdir -p "$(dirname "$index")"
  dpkg-scanpackages --arch "$arch" pool /dev/null > "$index"
  gzip -n -k "$index"
done
apt-ftparchive -o APT::FTPArchive::Release::Origin=Raccoon \
  -o APT::FTPArchive::Release::Label=Raccoon \
  -o APT::FTPArchive::Release::Suite=stable \
  -o APT::FTPArchive::Release::Codename=stable \
  -o 'APT::FTPArchive::Release::Architectures=amd64 arm64' \
  -o APT::FTPArchive::Release::Components=main release "$suite" > Release
mv Release "$suite/Release"
gpg --batch --local-user "$fingerprint" --clearsign --output "$suite/InRelease" "$suite/Release"
gpg --batch --local-user "$fingerprint" --armor --detach-sign --output "$suite/Release.gpg" "$suite/Release"
gpg --batch --export "$fingerprint" > raccoon.gpg
test -s raccoon.gpg

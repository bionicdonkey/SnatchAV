#!/usr/bin/env bash
#
# Builds snatchav_<version>_<arch>.deb from the current checkout.
#
#   packaging/deb/build-deb.sh [output-dir]      (default: dist/)
#
# Build on the oldest distribution the package should install on (Ubuntu 24.04):
# the library dependencies are computed from what the binary links.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
out="$(realpath -m "${1:-$root/dist}")"
cd "$root"

name=snatchav
id=app.snatchav.SnatchAV
version="$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)"
arch="$(dpkg --print-architecture)"
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
pkg="$stage/pkg"

cargo build --release --locked
binary="target/release/$name"

install -Dm755 "$binary" "$pkg/usr/bin/$name"
strip --strip-unneeded "$pkg/usr/bin/$name"
install -Dm644 "data/$id.svg" "$pkg/usr/share/icons/hicolor/scalable/apps/$id.svg"
install -Dm644 data/snatchav-nautilus.py "$pkg/usr/share/nautilus-python/extensions/snatchav-nautilus.py"
for pair in "data/$id.desktop:applications/$id.desktop" "data/lorin-action.desktop:lorin-explorer/actions/$name.desktop"; do
    target="$pkg/usr/share/${pair#*:}"
    install -d "$(dirname "$target")"
    sed "s|@BIN@|/usr/bin/$name|g" "${pair%%:*}" > "$target"
    chmod 644 "$target"
done

install -d "$pkg/usr/share/doc/$name"
printf '%s\n' \
    'Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/' \
    'Upstream-Name: SnatchAV' \
    'Source: https://github.com/bionicdonkey/SnatchAV' \
    '' \
    'Files: *' \
    'Copyright: Josh Benoit' \
    'License: GPL-3.0-or-later' \
    ' On Debian systems, the full text of the GNU General Public License version 3' \
    ' can be found in /usr/share/common-licenses/GPL-3.' \
    > "$pkg/usr/share/doc/$name/copyright"
chmod 644 "$pkg/usr/share/doc/$name/copyright"

# Link-time dependencies come from the binary itself. The tool wants a
# debian/control to run against; a minimal one is enough.
shlibs="$(
    cd "$stage"
    mkdir -p debian
    printf 'Source: %s\n\nPackage: %s\nArchitecture: any\n' "$name" "$name" > debian/control
    dpkg-shlibdeps -O -e"$root/$binary" 2>/dev/null | sed -n 's/^shlibs:Depends=//p'
)"
if [[ -z "$shlibs" ]]; then
    echo "dpkg-shlibdeps found no dependencies for $binary" >&2
    exit 1
fi

control=(
    "Package: $name"
    "Version: $version"
    "Architecture: $arch"
    "Maintainer: Josh Benoit <18510219+bionicdonkey@users.noreply.github.com>"
    "Installed-Size: $(du -sk "$pkg/usr" | cut -f1)"
    "Depends: $shlibs, clamav"
    "Recommends: clamav-daemon, clamdscan, python3-nautilus, pkexec | policykit-1"
    "Section: utils"
    "Priority: optional"
    "Homepage: https://github.com/bionicdonkey/SnatchAV"
    "Description: Desktop antivirus frontend for ClamAV"
    " Quick, full, custom and scheduled scans, quarantine, real-time protection for"
    " download folders, a system tray agent and file manager context menu entries."
)
install -d "$pkg/DEBIAN"
printf '%s\n' "${control[@]}" > "$pkg/DEBIAN/control"

# dpkg triggers refresh the icon cache and desktop database.
find "$pkg" -type d -exec chmod 755 {} +
mkdir -p "$out"
deb="$out/${name}_${version}_${arch}.deb"
dpkg-deb --root-owner-group --build "$pkg" "$deb" > /dev/null
echo "$deb"

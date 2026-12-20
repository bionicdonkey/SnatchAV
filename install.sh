#!/usr/bin/env bash
# Installs SnatchAV for the current user. Run with --uninstall to remove it.
set -euo pipefail
cd "$(dirname "$0")"

ID=app.snatchav.SnatchAV
DATA="${XDG_DATA_HOME:-$HOME/.local/share}"
CONFIG="${XDG_CONFIG_HOME:-$HOME/.config}"
BIN="$HOME/.local/bin/snatchav"
DESKTOP="$DATA/applications/$ID.desktop"
ICON="$DATA/icons/hicolor/scalable/apps/$ID.svg"
EXTENSION="$DATA/nautilus-python/extensions/snatchav-nautilus.py"
LORIN="$DATA/lorin-explorer/actions/snatchav.desktop"

if [[ "${1:-}" == "--uninstall" ]]; then
    rm -f "$BIN" "$DESKTOP" "$ICON" "$EXTENSION" "$LORIN" "$CONFIG/autostart/$ID.desktop"
    echo "Removed. Settings, history and quarantined files are kept in $CONFIG/snatchav and $DATA/snatchav."
    exit 0
fi

cargo build --release
install -Dm755 target/release/snatchav "$BIN"
install -Dm644 data/$ID.svg "$ICON"
install -Dm644 data/snatchav-nautilus.py "$EXTENSION"
mkdir -p "$(dirname "$DESKTOP")"
sed "s|@BIN@|\"$BIN\"|g" data/$ID.desktop > "$DESKTOP"
mkdir -p "$(dirname "$LORIN")"
sed "s|@BIN@|\"$BIN\"|g" data/lorin-action.desktop > "$LORIN"
update-desktop-database "$DATA/applications" 2>/dev/null || true
gtk-update-icon-cache -qtf "$DATA/icons/hicolor" 2>/dev/null || true

echo "Installed to $BIN"
command -v clamscan >/dev/null || echo "ClamAV is missing: sudo apt install clamav clamav-daemon clamdscan"
dpkg -s python3-nautilus >/dev/null 2>&1 || echo "For the context menu: sudo apt install python3-nautilus"
echo "Restart Files to load the context menu: nautilus -q"

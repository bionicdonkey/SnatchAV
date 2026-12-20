# SnatchAV

A small GTK 4 / libadwaita frontend for [ClamAV](https://www.clamav.net/) on Linux.

- Quick, full and custom scans with progress and cancel
- Quarantine with restore and delete, plus scan history
- Exclusions for files and folders (Preferences), honoured by scans and real-time protection
- System tray agent
- Real-time protection for download and startup folders
- "Scan with SnatchAV" in the GNOME / Zorin Files and Lorin Explorer context menus

## Real-time protection

Turn it on from the main window. New and changed files in Downloads, Desktop, `~/.local/bin`,
`~/.config/autostart` and any folders you add are checked by `clamd`, then quarantined (or only
reported, if you prefer). Enabling it also starts SnatchAV at login.

It needs `clamav-daemon`. It checks files **after** they are written and does not block access to
them; ClamAV's `clamonacc` does that, needs root setup, and is not configured by SnatchAV.
Files that arrived while SnatchAV was not running are not checked until you scan them.

The Lorin Explorer entry needs a Lorin version with context menu actions.

## Install

```sh
sudo apt install clamav clamav-daemon clamdscan python3-nautilus libgtk-4-dev libadwaita-1-dev
./install.sh
nautilus -q
```

Needs Rust, GTK 4.14+ and libadwaita 1.5+. The tray icon needs StatusNotifier support
(built into Zorin OS and Ubuntu; stock GNOME needs the AppIndicator extension).

`./install.sh --uninstall` removes it.

## Command line

```
snatchav                     open the window
snatchav --background        start in the tray
snatchav --quick-scan        run a quick scan
snatchav --scan -- PATH...   scan files or folders
```

A running instance receives these commands.

## Notes

- `clamd` is used when it is running (faster start); otherwise `clamscan`.
- Files the current user cannot read are counted and reported as not scanned.
- Symbolic links found inside a folder are not followed.
- ClamAV's own size limits apply to very large files and archives.

## Tests

```sh
cargo test
SNATCHAV_DB=/path/to/test-signatures cargo test -- --ignored   # needs clamscan
```

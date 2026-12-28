# SnatchAV

A small GTK 4 / libadwaita frontend for [ClamAV](https://www.clamav.net/) on Linux.

- Quick, full and custom scans with progress and cancel
- Scheduled quick and full scans
- Automatic virus definition updates on a schedule, and **Check now** for on demand
- A list of unresolved threats on the main screen, and a warning when definitions are old
- Quarantine with restore and delete, plus scan history
- Exclusions for files and folders (Preferences), honoured by scans and real-time protection
- System tray agent
- Real-time protection for download and startup folders
- "Scan with SnatchAV" in the GNOME / Zorin Files and Lorin Explorer context menus

| Protected | Threat found |
| --- | --- |
| ![Home screen showing Protected, with scan buttons and real-time protection on](docs/screenshots/protected.png) | ![A detected EICAR test file with Exclude and Quarantine buttons](docs/screenshots/threat.png) |

| Scanning | Dark mode |
| --- | --- |
| ![Scan in progress with a progress bar and file count](docs/screenshots/scanning.png) | ![The home screen in dark mode](docs/screenshots/dark.png) |

## Real-time protection

Turn it on from the main window. New and changed files in Downloads, Desktop, `~/.local/bin`,
`~/.config/autostart` and any folders you add are checked by `clamd`, then quarantined (or only
reported, if you prefer). Enabling it also starts SnatchAV at login.

It needs `clamav-daemon`. It checks files **after** they are written and does not block access to
them; ClamAV's `clamonacc` does that, needs root setup, and is not configured by SnatchAV.
Files that arrived while SnatchAV was not running are not checked until you scan them.

The Lorin Explorer entry needs a Lorin version with context menu actions.

## Install

Download the `.deb` from the latest release (Ubuntu 24.04, Zorin OS 18 or newer), then:

```sh
sudo apt install ./snatchav_*_amd64.deb
nautilus -q      # load the Files context menu; closes open Files windows
```

ClamAV is installed with it. If real-time protection says it is waiting for the service right
after a first install, the daemon started before the definitions had downloaded:
`sudo systemctl start clamav-daemon`.

The tray icon needs StatusNotifier support (built into Zorin OS and Ubuntu; stock GNOME needs
the AppIndicator extension).

### From source

```sh
sudo apt install clamav clamav-daemon clamdscan python3-nautilus libgtk-4-dev libadwaita-1-dev
./install.sh
```

This installs for the current user only; `./install.sh --uninstall` removes it. Do that before
installing the package, or the local copy takes precedence.

## Releasing

Set `version` in `Cargo.toml`, run `cargo build` to update `Cargo.lock`, commit, and push a
matching tag such as `v0.2.0`. CI builds the package and publishes the release.
`packaging/deb/build-deb.sh` builds the same package locally.

## Command line

```
snatchav                     open the window
snatchav --background        start in the tray
snatchav --quick-scan        run a quick scan
snatchav --scan -- PATH...   scan files or folders
```

A running instance receives these commands.

## Notes

- **Automatic updates** in Preferences (installed package only) turns the system's
  `clamav-freshclam` service on or off and sets how often it checks, after a password prompt. It
  keeps running when SnatchAV is closed, and after SnatchAV is removed. The interval is written
  to `/etc/systemd/system/clamav-freshclam.service.d/snatchav.conf`.
- **Check now** updates definitions straight away, after a password prompt. If automatic
  updates are on, their service is paused while it runs.
- `clamd` is used when it is running (faster start); otherwise `clamscan`.
- Quick Scan covers Downloads, Desktop, `~/.local/bin` and autostart. Full Scan skips network
  shares; use Custom Scan to check one.
- Files the current user cannot read are counted and reported as not scanned.
- Symbolic links found inside a folder are not followed.
- Files over a size limit are not checked, and SnatchAV says so: in scan results, History and
  real-time notifications. Preferences sets the limits (default 500 MB per file, 1000 MB
  unpacked per archive, at most 2000 MB per file).
- The ClamAV service has its own, lower limits (Debian and Ubuntu: 25 MB per file, 100 MB per
  archive). **Apply limits…** in Preferences (installed package only) writes yours to
  `/etc/clamav/clamd.conf` after a password prompt and restarts the service. It also sets
  `AlertExceedsMax`, without which the service reports a partly unpacked archive as clean.

## Tests

```sh
cargo test
SNATCHAV_DB=/path/to/test-signatures cargo test -- --ignored   # needs clamscan
```

## Credits

SnatchAV was written by Claude, Anthropic's AI model (Claude Sonnet 5.5, using Claude Code), at
the direction of [@bionicdonkey](https://github.com/bionicdonkey), who set the requirements and
tried it out. It has not had an independent human code review or security audit.

Virus detection is done by [ClamAV](https://www.clamav.net/). SnatchAV is not affiliated with or
endorsed by the ClamAV project or Cisco.

## Licence

GPL-3.0-or-later. See [LICENSE](LICENSE).

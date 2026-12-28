//! Scheduled definition updates, done by the system's `clamav-freshclam` service
//! so that they happen whether or not SnatchAV is running.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use crate::limits;

const SERVICE: &str = "clamav-freshclam.service";
/// The one-shot alternative to the service, turned off so only one schedule applies.
const ONCE_TIMER: &str = "clamav-freshclam-once.timer";
const CRON: &str = "/etc/cron.d/clamav-freshclam";
const DROP_IN: &str = "/etc/systemd/system/clamav-freshclam.service.d/snatchav.conf";
const CONF: &str = "/etc/clamav/freshclam.conf";
/// freshclam's own default when nothing sets `Checks`.
const DEFAULT_CHECKS: u32 = 12;
/// The most `freshclam --checks` accepts.
const MAX_CHECKS: u32 = 50;

/// Checks per day that Preferences offers.
pub const CHOICES: [(u32, &str); 4] =
    [(0, "Off"), (1, "Once a day"), (4, "Every 6 hours"), (24, "Every hour")];

fn drop_in(checks: u32) -> String {
    format!(
        "# Written by SnatchAV: how often virus definitions are checked for.\n\
         [Service]\n\
         ExecStart=\n\
         ExecStart=/usr/bin/freshclam -d --foreground=true --checks={checks}\n"
    )
}

fn drop_in_checks(text: &str) -> Option<u32> {
    text.lines()
        .filter(|l| l.starts_with("ExecStart="))
        .flat_map(str::split_whitespace)
        .find_map(|word| word.strip_prefix("--checks=")?.parse().ok())
}

fn conf_checks(text: &str) -> Option<u32> {
    text.lines().rev().find_map(|line| {
        let mut words = line.split_whitespace();
        (words.next() == Some("Checks")).then(|| words.next()?.parse().ok()).flatten()
    })
}

fn systemctl(args: &[&str]) -> bool {
    Command::new("systemctl").args(args).status().is_ok_and(|s| s.success())
}

/// Whether the service is installed at all.
pub fn available() -> bool {
    Command::new("systemctl")
        .args(["cat", SERVICE])
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Checks per day the system is set to make; 0 when automatic updates are off.
pub fn current() -> u32 {
    let on = systemctl(&["is-enabled", "--quiet", SERVICE])
        || systemctl(&["is-active", "--quiet", SERVICE]);
    if !on {
        return if systemctl(&["is-enabled", "--quiet", ONCE_TIMER]) { once_timer_checks() } else { 0 };
    }
    let read = |path| std::fs::read_to_string(path).ok();
    read(DROP_IN)
        .and_then(|t| drop_in_checks(&t))
        .or_else(|| read(CONF).and_then(|t| conf_checks(&t)))
        .unwrap_or(DEFAULT_CHECKS)
}

/// Checks per day made by the one-shot timer, going by its interval.
fn once_timer_checks() -> u32 {
    Command::new("systemctl")
        .args(["cat", ONCE_TIMER])
        .output()
        .ok()
        .and_then(|o| timer_checks(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or(1)
}

/// `OnUnitActiveSec=` in whole hours, or `OnCalendar=hourly`, as checks per day.
fn timer_checks(unit: &str) -> Option<u32> {
    unit.lines().rev().find_map(|line| {
        let (key, value) = line.split_once('=')?;
        match (key.trim(), value.trim()) {
            ("OnCalendar", "hourly") => Some(24),
            ("OnCalendar", "daily") => Some(1),
            ("OnUnitActiveSec", v) => {
                let hours: u32 = v.strip_suffix('h')?.parse().ok()?;
                (hours > 0).then(|| (24 / hours).max(1))
            }
            _ => None,
        }
    })
}

/// The `--set-definition-updates` entry point, run as root through pkexec.
pub fn apply_as_root(checks: &str) -> Result<(), String> {
    let checks: u32 = checks
        .parse()
        .ok()
        .filter(|n| *n <= MAX_CHECKS)
        .ok_or_else(|| format!("checks per day must be 0 to {MAX_CHECKS}: {checks}"))?;
    let run = |args: &[&str]| {
        systemctl(args)
            .then_some(())
            .ok_or_else(|| format!("systemctl {} failed", args.join(" ")))
    };
    // Checked first, so that refusing changes nothing.
    if checks > 0 && Path::new(CRON).exists() {
        return Err(format!("Updates are run by cron ({CRON}); remove it first"));
    }
    // Absent on some systems, so a failure here does not matter.
    systemctl(&["disable", "--now", ONCE_TIMER]);
    if checks == 0 {
        return run(&["disable", "--now", SERVICE]);
    }
    write_drop_in(Path::new(DROP_IN), checks).map_err(|e| format!("{DROP_IN}: {e}"))?;
    run(&["daemon-reload"])?;
    run(&["enable", SERVICE])?;
    // `enable --now` would leave a running service on the old interval.
    run(&["restart", SERVICE])
}

fn write_drop_in(path: &Path, checks: u32) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, drop_in(checks))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644))
}

/// Blocking. Shows a password prompt.
pub fn set(checks: u32) -> Result<(), String> {
    limits::run_as_root(&["--set-definition-updates", &checks.to_string()])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_back_what_it_writes() {
        assert_eq!(drop_in_checks(&drop_in(4)), Some(4));
        assert_eq!(drop_in_checks("[Service]\nExecStart=\n"), None);
    }

    #[test]
    fn reads_checks_from_freshclam_conf() {
        assert_eq!(conf_checks("# Checks 3\nDebug false\nChecks 24\n"), Some(24));
        assert_eq!(conf_checks("Debug false\n"), None);
    }

    #[test]
    fn reads_the_timer_interval() {
        assert_eq!(timer_checks("[Timer]\nOnUnitActiveSec=6h\n"), Some(4));
        assert_eq!(timer_checks("[Timer]\nOnCalendar=hourly\n"), Some(24));
        assert_eq!(timer_checks("[Timer]\n"), None);
    }

    #[test]
    fn refuses_values_freshclam_would_not_take() {
        for bad in ["51", "-1", "", "4; reboot"] {
            assert!(apply_as_root(bad).is_err(), "{bad}");
        }
    }
}

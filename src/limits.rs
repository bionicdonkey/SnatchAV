//! ClamAV size limits. Files over them are reported as skipped, never as clean.

use std::path::{Path, PathBuf};
use std::process::Command;

pub const MIB: u64 = 1024 * 1024;
/// ClamAV cannot scan files of 2 GB or more.
pub const MAX_FILE_MB: u32 = 2000;
/// `clamscan` takes at most 4 GB.
pub const MAX_SCAN_MB: u32 = 4000;

const CLAMD_CONF: &str = "/etc/clamav/clamd.conf";

/// In bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Largest file that is scanned.
    pub file: u64,
    /// Most data scanned for one file, counting what is unpacked from it.
    pub scan: u64,
}

impl Limits {
    pub fn from_mb(file: u32, scan: u32) -> Self {
        let file = file.clamp(1, MAX_FILE_MB);
        let scan = scan.clamp(file, MAX_SCAN_MB);
        Self { file: u64::from(file) * MIB, scan: u64::from(scan) * MIB }
    }

    /// Plain files count towards both limits.
    pub fn largest_file(self) -> u64 {
        self.file.min(self.scan)
    }

    pub fn min(self, other: Self) -> Self {
        Self { file: self.file.min(other.file), scan: self.scan.min(other.scan) }
    }
}

/// `25M`, `1G`, `512K` or bytes, optionally quoted. 0 means no limit.
fn parse_size(text: &str) -> Option<u64> {
    let text = text.trim().trim_matches('"');
    let (digits, unit) = match text.chars().last()? {
        'k' | 'K' => (&text[..text.len() - 1], 1024),
        'm' | 'M' => (&text[..text.len() - 1], MIB),
        'g' | 'G' => (&text[..text.len() - 1], 1024 * MIB),
        _ => (text, 1),
    };
    match digits.parse::<u64>().ok()?.checked_mul(unit)? {
        0 => Some(u64::MAX),
        bytes => Some(bytes),
    }
}

/// Reads the `clamd.conf` section of `clamconf` output, which includes defaults.
fn parse_clamconf(text: &str) -> Option<Limits> {
    let section = text.split("Config file: ").find(|s| s.starts_with("clamd.conf"))?;
    let value = |key: &str| {
        section.lines().find_map(|line| {
            let (name, value) = line.split_once('=')?;
            (name.trim() == key).then(|| parse_size(value)).flatten()
        })
    };
    Some(Limits { file: value("MaxFileSize")?, scan: value("MaxScanSize")? })
}

/// What the running service will accept. Assumes Debian's small defaults if unknown.
pub fn service() -> Limits {
    Command::new("clamconf")
        .output()
        .ok()
        .and_then(|out| parse_clamconf(&String::from_utf8_lossy(&out.stdout)))
        .unwrap_or_else(|| Limits::from_mb(25, 100))
}

/// Sets the limits in `clamd.conf` text, and has the service report archives it
/// could not finish instead of calling them clean.
fn rewrite(conf: &str, limits: Limits) -> String {
    let settings = [
        ("MaxFileSize", format!("{}M", limits.file / MIB)),
        ("MaxScanSize", format!("{}M", limits.scan / MIB)),
        ("AlertExceedsMax", "yes".to_string()),
    ];
    let mut out: String = conf
        .lines()
        .filter(|line| {
            let key = line.split_whitespace().next();
            !settings.iter().any(|(name, _)| key == Some(name))
        })
        .map(|line| format!("{line}\n"))
        .collect();
    for (name, value) in settings {
        out += &format!("{name} {value}\n");
    }
    out
}

fn write_conf(path: &Path, limits: Limits) -> std::io::Result<()> {
    let conf = std::fs::read_to_string(path)?;
    let temp = path.with_extension("conf.snatchav");
    std::fs::write(&temp, rewrite(&conf, limits))?;
    std::fs::set_permissions(&temp, std::fs::metadata(path)?.permissions())?;
    std::fs::rename(temp, path)
}

/// The `--apply-clamd-limits` entry point, run as root through pkexec.
pub fn apply_as_root(file_mb: &str, scan_mb: &str) -> Result<(), String> {
    let number = |s: &str| s.parse::<u32>().map_err(|_| format!("not a number: {s}"));
    let limits = Limits::from_mb(number(file_mb)?, number(scan_mb)?);
    write_conf(Path::new(CLAMD_CONF), limits).map_err(|e| format!("{CLAMD_CONF}: {e}"))?;
    let restarted = Command::new("systemctl")
        .args(["try-restart", "clamav-daemon"])
        .status()
        .is_ok_and(|s| s.success());
    if restarted { Ok(()) } else { Err("could not restart clamav-daemon".into()) }
}

/// The program to run as root. Only an installed copy: a binary the user can
/// write to must not be given root.
pub fn helper() -> Option<PathBuf> {
    current_exe().ok().filter(|exe| exe.starts_with("/usr") && exe.exists())
}

/// `current_exe`, without the mark Linux adds once an upgrade has replaced the
/// running binary.
pub fn current_exe() -> std::io::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    Ok(exe
        .to_str()
        .and_then(|e| e.strip_suffix(" (deleted)"))
        .map_or_else(|| exe.clone(), PathBuf::from))
}

/// Blocking. Shows a password prompt.
pub fn apply_to_service(file_mb: u32, scan_mb: u32) -> Result<(), String> {
    run_as_root(&["--apply-clamd-limits", &file_mb.to_string(), &scan_mb.to_string()])
}

/// Runs the installed binary as root with `args`. Blocking.
pub fn run_as_root(args: &[&str]) -> Result<(), String> {
    let helper = helper().ok_or("Only the installed package can change the service")?;
    let out = Command::new("pkexec")
        .arg(helper)
        .args(args)
        .output()
        .map_err(|e| format!("Could not run pkexec: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    if matches!(out.status.code(), Some(126) | Some(127)) {
        return Err("Authorisation was cancelled".into());
    }
    let text = String::from_utf8_lossy(&out.stderr);
    Err(text.lines().last().unwrap_or("Could not change the service").to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sizes() {
        assert_eq!(parse_size("25M"), Some(25 * MIB));
        assert_eq!(parse_size("\"26214400\""), Some(25 * MIB));
        assert_eq!(parse_size("1G"), Some(1024 * MIB));
        assert_eq!(parse_size("0"), Some(u64::MAX));
        assert_eq!(parse_size("disabled"), None);
    }

    #[test]
    fn reads_only_the_daemon_section() {
        let text = "Config file: clamd.conf\nMaxScanSize = \"104857600\"\nMaxFileSize = \"26214400\"\n\
                    \nConfig file: clamav-milter.conf\nMaxFileSize = \"1\"\n";
        assert_eq!(parse_clamconf(text), Some(Limits::from_mb(25, 100)));
    }

    #[test]
    fn rewrites_only_the_size_settings() {
        let out = rewrite("# MaxFileSize note\nMaxFileSize 25M\nMaxThreads 12\n", Limits::from_mb(500, 1000));
        assert_eq!(
            out,
            "# MaxFileSize note\nMaxThreads 12\nMaxFileSize 500M\nMaxScanSize 1000M\nAlertExceedsMax yes\n"
        );
    }

    #[test]
    fn clamps_to_what_clamav_accepts() {
        assert_eq!(Limits::from_mb(9000, 1), Limits::from_mb(2000, 2000));
    }
}

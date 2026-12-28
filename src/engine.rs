//! ClamAV process handling. No GTK in here so it can be tested on its own.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_channel::Sender;

use crate::limits::{self, Limits};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Engine {
    /// The running `clamd` daemon (signatures already loaded).
    Daemon,
    /// Standalone `clamscan`.
    Standalone,
}

#[derive(Clone, Debug)]
pub struct Threat {
    pub path: PathBuf,
    pub signature: String,
}

#[derive(Clone, Debug, Default)]
pub struct Summary {
    pub scanned: u64,
    pub unreadable: u64,
    /// Files over a size limit: not checked, or only partly.
    pub too_large: Vec<PathBuf>,
    /// The largest file the scanner that ran would check, in bytes.
    pub file_limit: u64,
    pub threats: Vec<Threat>,
    pub cancelled: bool,
    pub seconds: u64,
    pub error: Option<String>,
}

#[derive(Debug)]
pub enum Event {
    Counting(u64),
    Loading,
    Progress { done: u64, total: u64, current: PathBuf },
    Threat(Threat),
    Finished(Summary),
}

/// Lets the UI stop a scan that is running on another thread.
#[derive(Clone, Default)]
pub struct Cancel {
    flag: Arc<AtomicBool>,
    child: Arc<Mutex<Option<Child>>>,
}

impl Cancel {
    pub fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
        if let Some(child) = self.child.lock().unwrap().as_mut() {
            let _ = child.kill();
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }
}

pub struct Request {
    pub roots: Vec<PathBuf>,
    pub excluded: Vec<PathBuf>,
    pub include_hidden: bool,
    /// Fail rather than fall back to the slow standalone scanner.
    pub require_daemon: bool,
    /// The user's size limits. The service's own limits also apply to it.
    pub limits: Limits,
}

pub fn installed() -> bool {
    version().is_some()
}

/// Output of `clamscan --version`, e.g. `ClamAV 1.4.2/27500/Mon Jan  6 ...`.
pub fn version() -> Option<String> {
    let out = Command::new("clamscan").args(database_arg()).arg("--version").output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// (engine version, signature database description)
pub fn describe_version(raw: &str) -> (String, Option<String>) {
    let mut parts = raw.splitn(3, '/');
    let engine = parts.next().unwrap_or(raw).to_string();
    let db = match (parts.next(), parts.next()) {
        (Some(number), Some(date)) => Some(format!("Version {number} · {date}")),
        _ => None,
    };
    (engine, db)
}

/// When the signatures were published, from `clamscan --version` output.
/// The time zone is ignored; only the age in days matters.
pub fn definitions_date(raw: &str) -> Option<u64> {
    let mut parts = raw.splitn(3, '/').nth(2)?.split_whitespace();
    let (_weekday, month, day, time, year) =
        (parts.next()?, parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    let months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let month = months.iter().position(|m| *m == month)? as i64 + 1;
    let (day, year): (i64, i64) = (day.parse().ok()?, year.parse().ok()?);
    let mut clock = time.split(':').map(|v| v.parse::<i64>().ok());
    let (h, m, s) = (clock.next()??, clock.next()??, clock.next()??);
    // Days since 1970-01-01 in the Gregorian calendar.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    u64::try_from(days * 86_400 + h * 3600 + m * 60 + s).ok()
}

/// Age in whole days, when definitions are old enough to warn about.
pub fn stale_days(published: u64, now: u64) -> Option<u64> {
    let days = now.saturating_sub(published) / 86_400;
    (days >= 3).then_some(days)
}

/// Mount points of network filesystems, from `/proc/mounts` content.
pub fn network_mounts(table: &str) -> Vec<PathBuf> {
    table
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(' ');
            let (_, point, kind) = (fields.next()?, fields.next()?, fields.next()?);
            let remote = ["nfs", "nfs4", "cifs", "smb3", "fuse.sshfs", "fuse.rclone", "davfs", "9p", "ceph"];
            remote.contains(&kind).then(|| {
                PathBuf::from(point.replace("\\040", " ").replace("\\011", "\t"))
            })
        })
        .collect()
}

/// Optional override of the signature directory.
fn database_arg() -> Option<OsString> {
    std::env::var_os("SNATCHAV_DB").map(|dir| {
        let mut arg = OsString::from("--database=");
        arg.push(dir);
        arg
    })
}

pub fn daemon_running() -> bool {
    Command::new("clamdscan")
        .args(["--ping", "1"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

pub fn daemon_client_installed() -> bool {
    Command::new("clamdscan")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

fn detect_engine() -> Engine {
    // A custom database only applies to clamscan.
    if database_arg().is_some() {
        return Engine::Standalone;
    }
    if daemon_running() {
        Engine::Daemon
    } else {
        Engine::Standalone
    }
}

fn command(engine: Engine, limits: Limits) -> Command {
    let mut cmd = match engine {
        Engine::Daemon => {
            let mut c = Command::new("clamdscan");
            // clamd runs as its own user; pass open descriptors so it can read our files.
            c.args(["--fdpass", "--multiscan"]);
            c
        }
        Engine::Standalone => {
            let mut c = Command::new("clamscan");
            c.args(database_arg());
            c.arg(format!("--max-filesize={}", limits.file));
            c.arg(format!("--max-scansize={}", limits.scan));
            c.arg("--alert-exceeds-max=yes");
            c
        }
    };
    cmd.args(["--stdout", "--no-summary"]);
    cmd
}

#[derive(Debug, PartialEq)]
enum Line {
    Found(PathBuf, String),
    Scanned(PathBuf),
    Failed(PathBuf),
    /// Over a size limit, so not fully checked.
    TooLarge(PathBuf),
    Other,
}

fn parse_line(line: &[u8]) -> Line {
    let Some(split) = line.windows(2).rposition(|w| w == b": ") else {
        return Line::Other;
    };
    let path = PathBuf::from(OsString::from_vec(line[..split].to_vec()));
    if !path.is_absolute() {
        return Line::Other;
    }
    let status = String::from_utf8_lossy(&line[split + 2..]);
    if status == "Virus(es) detected ERROR" {
        // Follows a FOUND line for the same file.
        Line::Other
    } else if status.starts_with("Heuristics.Limits.Exceeded") {
        Line::TooLarge(path)
    } else if let Some(signature) = status.strip_suffix(" FOUND") {
        Line::Found(path, signature.to_string())
    } else if status == "OK" || status == "Empty file" {
        Line::Scanned(path)
    } else if status.ends_with("ERROR") || status == "Access denied" {
        Line::Failed(path)
    } else {
        Line::Other
    }
}

struct FileList {
    /// Newline-separated paths for `--file-list`.
    list: PathBuf,
    listed: u64,
    /// Names containing a newline cannot go in the list; they are scanned one by one.
    awkward: Vec<PathBuf>,
    unreadable: u64,
    too_large: Vec<PathBuf>,
}

impl Drop for FileList {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.list);
    }
}

fn collect(req: &Request, largest: u64, cancel: &Cancel, tx: &Sender<Event>) -> std::io::Result<FileList> {
    use std::os::unix::fs::OpenOptionsExt;
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    let dir = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let list = dir.join(format!(
        "snatchav-{}-{}.list",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&list)?;
    let mut out = BufWriter::new(file);
    let mut found = FileList { list, listed: 0, awkward: Vec::new(), unreadable: 0, too_large: Vec::new() };

    let mut stack = Vec::new();
    for root in &req.roots {
        // Follow a symlink the user picked explicitly, but none found while walking.
        match fs::canonicalize(root) {
            Ok(p) => stack.push((p, true)),
            Err(_) => found.unreadable += 1,
        }
    }

    let mut last = Instant::now();
    while let Some((path, is_root)) = stack.pop() {
        if cancel.is_cancelled() {
            break;
        }
        if req.excluded.iter().any(|e| path.starts_with(e)) {
            continue;
        }
        let hidden = path.file_name().is_some_and(|n| n.as_bytes().starts_with(b"."));
        if hidden && !is_root && !req.include_hidden {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            found.unreadable += 1;
            continue;
        };
        if meta.is_dir() {
            match fs::read_dir(&path) {
                Ok(entries) => {
                    for entry in entries {
                        match entry {
                            Ok(e) => stack.push((e.path(), false)),
                            Err(_) => found.unreadable += 1,
                        }
                    }
                }
                Err(_) => found.unreadable += 1,
            }
        } else if meta.is_file() {
            if File::open(&path).is_err() {
                found.unreadable += 1;
            } else if meta.len() > largest {
                // The service would report these as clean without reading them.
                found.too_large.push(path);
            } else if path.as_os_str().as_bytes().contains(&b'\n') {
                found.awkward.push(path);
            } else {
                out.write_all(path.as_os_str().as_bytes())?;
                out.write_all(b"\n")?;
                found.listed += 1;
                if last.elapsed() > Duration::from_millis(100) {
                    last = Instant::now();
                    let _ = tx.send_blocking(Event::Counting(found.listed));
                }
            }
        }
    }
    out.flush()?;
    Ok(found)
}

/// Runs one scanner process, feeding each stdout line to `on_line`.
/// Returns the exit code (None if killed) and captured stderr.
fn run(
    mut cmd: Command,
    cancel: &Cancel,
    mut on_line: impl FnMut(&[u8]),
) -> std::io::Result<(Option<i32>, String)> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = child.stdout.take().expect("piped");
    let mut stderr = child.stderr.take().expect("piped");
    *cancel.child.lock().unwrap() = Some(child);
    if cancel.is_cancelled() {
        cancel.cancel();
    }

    // Drain stderr concurrently so a chatty scanner can't block on a full pipe.
    let errors = std::thread::spawn(move || {
        let mut tail = Vec::new();
        let mut buf = [0u8; 4096];
        while let Ok(n) = stderr.read(&mut buf) {
            if n == 0 {
                break;
            }
            tail.extend_from_slice(&buf[..n]);
            if tail.len() > 2048 {
                tail.drain(..tail.len() - 2048);
            }
        }
        String::from_utf8_lossy(&tail).trim().to_string()
    });

    let mut reader = BufReader::new(stdout);
    let mut line = Vec::new();
    loop {
        line.clear();
        if reader.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        if line.last() == Some(&b'\n') {
            line.pop();
        }
        on_line(&line);
    }

    let child = cancel.child.lock().unwrap().take();
    let code = match child {
        Some(mut c) => c.wait()?.code(),
        None => None,
    };
    Ok((code, errors.join().unwrap_or_default()))
}

/// Blocking; call from a worker thread. Always ends with `Event::Finished`.
pub fn scan(req: Request, cancel: Cancel, tx: Sender<Event>) {
    let start = Instant::now();
    let mut summary = Summary::default();
    if let Err(e) = scan_inner(&req, &cancel, &tx, &mut summary) {
        summary.error = Some(e.to_string());
    }
    summary.cancelled = cancel.is_cancelled();
    summary.seconds = start.elapsed().as_secs();
    let _ = tx.send_blocking(Event::Finished(summary));
}

fn scan_inner(
    req: &Request,
    cancel: &Cancel,
    tx: &Sender<Event>,
    summary: &mut Summary,
) -> std::io::Result<()> {
    let engine = if req.require_daemon { Engine::Daemon } else { detect_engine() };
    let limits = match engine {
        Engine::Daemon => req.limits.min(limits::service()),
        Engine::Standalone => req.limits,
    };
    summary.file_limit = limits.largest_file();
    let mut files = collect(req, limits.largest_file(), cancel, tx)?;
    summary.unreadable = files.unreadable;
    summary.too_large = std::mem::take(&mut files.too_large);
    let total = files.listed + files.awkward.len() as u64;
    if cancel.is_cancelled() || total == 0 {
        return Ok(());
    }

    let _ = tx.send_blocking(Event::Loading);
    // Archives the scanner gives up on are only known once it has run.
    let skipped_before = summary.too_large.len() as u64;
    let mut last = Instant::now() - Duration::from_secs(1);
    let mut failure = None;

    if files.listed > 0 {
        let mut cmd = command(engine, limits);
        let mut arg = OsString::from("--file-list=");
        arg.push(&files.list);
        cmd.arg(arg);
        let (code, stderr) = run(cmd, cancel, |line| {
            let current = match parse_line(line) {
                Line::Found(path, signature) => {
                    summary.scanned += 1;
                    let threat = Threat { path: path.clone(), signature };
                    summary.threats.push(threat.clone());
                    let _ = tx.send_blocking(Event::Threat(threat));
                    path
                }
                Line::Scanned(path) => {
                    summary.scanned += 1;
                    path
                }
                Line::Failed(path) => {
                    summary.unreadable += 1;
                    path
                }
                Line::TooLarge(path) => {
                    summary.too_large.push(path.clone());
                    path
                }
                Line::Other => return,
            };
            if last.elapsed() > Duration::from_millis(100) {
                last = Instant::now();
                let done = summary.scanned;
                let _ = tx.send_blocking(Event::Progress { done, total, current });
            }
        })?;
        // 0 = clean, 1 = threats found, anything else = trouble.
        if !matches!(code, Some(0) | Some(1)) {
            failure = Some(stderr);
        }
    }

    for path in &files.awkward {
        if cancel.is_cancelled() {
            break;
        }
        let mut cmd = command(engine, limits);
        cmd.arg("--").arg(path);
        let mut output = Vec::new();
        let (code, _) = run(cmd, cancel, |line| {
            output.extend_from_slice(line);
            output.push(b'\n');
        })?;
        // The name spans lines here, so look for the signature alone.
        let text = String::from_utf8_lossy(&output);
        let signature = text
            .lines()
            .find_map(|l| l.strip_suffix(" FOUND"))
            .and_then(|l| l.rsplit_once(": "))
            .map(|(_, s)| s.to_string());
        match (code, signature) {
            (Some(0), _) => summary.scanned += 1,
            (Some(1), Some(s)) if s.starts_with("Heuristics.Limits.Exceeded") => {
                summary.too_large.push(path.clone());
            }
            (Some(1), signature) => {
                summary.scanned += 1;
                let signature = signature.unwrap_or_else(|| "Unknown threat".into());
                let threat = Threat { path: path.clone(), signature };
                summary.threats.push(threat.clone());
                let _ = tx.send_blocking(Event::Threat(threat));
            }
            _ => summary.unreadable += 1,
        }
    }

    if let Some(stderr) = failure.filter(|_| !cancel.is_cancelled()) {
        // Per-file errors also exit 2; only treat it as fatal if files went unaccounted for.
        let skipped = summary.too_large.len() as u64 - skipped_before;
        if summary.scanned + summary.unreadable + skipped < total {
            let reason = stderr.lines().last().unwrap_or("the scanner stopped unexpectedly");
            summary.error = Some(reason.to_string());
        }
    }
    Ok(())
}

/// Blocking scan of a few specific files, for real-time protection.
pub fn scan_files(files: Vec<PathBuf>, excluded: Vec<PathBuf>, limits: Limits) -> Result<Summary, String> {
    let request = Request { roots: files, excluded, include_hidden: true, require_daemon: true, limits };
    let (tx, rx) = async_channel::unbounded();
    scan(request, Cancel::default(), tx);
    while let Ok(event) = rx.try_recv() {
        if let Event::Finished(summary) = event {
            return match summary.error {
                Some(e) if summary.threats.is_empty() => Err(e),
                _ => Ok(summary),
            };
        }
    }
    Err("the scan did not finish".into())
}

pub fn service_active(name: &str) -> bool {
    Command::new("systemctl")
        .args(["is-active", "--quiet", name])
        .status()
        .is_ok_and(|s| s.success())
}

/// Runs `$1` (freshclam) with the update service paused, since the two cannot run
/// at once, and leaves the service as it was. Fixed text: it runs as root.
const UPDATE_NOW: &str = r#"
if systemctl is-active --quiet clamav-freshclam; then
    systemctl stop clamav-freshclam || exit 1
    trap 'systemctl start clamav-freshclam' EXIT
fi
"$1"
"#;

/// Blocking. Runs freshclam with a polkit prompt.
pub fn update_definitions() -> Result<(), String> {
    let freshclam = ["/usr/bin/freshclam", "/usr/local/bin/freshclam"]
        .iter()
        .find(|p| Path::new(p).exists())
        .ok_or("freshclam is not installed")?;
    let out = Command::new("pkexec")
        .args(["/bin/sh", "-c", UPDATE_NOW, "sh", freshclam])
        .output()
        .map_err(|e| format!("Could not run pkexec: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    if matches!(out.status.code(), Some(126) | Some(127)) {
        return Err("Authorisation was cancelled".into());
    }
    let text = String::from_utf8_lossy(&out.stderr);
    Err(text.lines().last().unwrap_or("freshclam failed").to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_scanner_lines() {
        assert_eq!(
            parse_line(b"/tmp/a: b.txt: Eicar-Test-Signature FOUND"),
            Line::Found("/tmp/a: b.txt".into(), "Eicar-Test-Signature".into())
        );
        assert_eq!(parse_line(b"/tmp/x: OK"), Line::Scanned("/tmp/x".into()));
        assert_eq!(parse_line(b"/tmp/x: Can't open file ERROR"), Line::Failed("/tmp/x".into()));
        assert_eq!(parse_line(b"LibClamAV Warning: something"), Line::Other);
    }

    #[test]
    fn limit_alerts_are_skips_not_threats() {
        assert_eq!(
            parse_line(b"/tmp/a.zip: Heuristics.Limits.Exceeded.MaxScanSize FOUND"),
            Line::TooLarge("/tmp/a.zip".into())
        );
        assert_eq!(parse_line(b"/tmp/a: Virus(es) detected ERROR"), Line::Other);
    }

    #[test]
    fn oversized_files_are_listed_not_scanned() {
        let dir = std::env::temp_dir().join(format!("snatchav-big-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        // Sparse, so it takes no space.
        File::create(dir.join("big")).unwrap().set_len(2 * limits::MIB).unwrap();
        fs::write(dir.join("small"), b"hello").unwrap();
        let request = Request {
            roots: vec![dir.clone()],
            excluded: Vec::new(),
            include_hidden: true,
            require_daemon: false,
            limits: Limits::from_mb(1, 1),
        };
        let (tx, _rx) = async_channel::unbounded();
        let found = collect(&request, limits::MIB, &Cancel::default(), &tx).unwrap();
        assert_eq!(found.listed, 1);
        assert_eq!(found.too_large, [fs::canonicalize(&dir).unwrap().join("big")]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reads_definition_dates_and_warns_when_old() {
        let published = definitions_date("ClamAV 1.5.5/28216/Sat Dec 19 17:27:06 2026").unwrap();
        assert_eq!(published, 1_797_701_226);
        assert!(definitions_date("ClamAV 1.5.5/1/Mon Jan  6 09:00:00 2025").is_some());
        assert_eq!(definitions_date("ClamAV 1.5.5"), None);
        assert_eq!(stale_days(published, published + 2 * 86_400), None);
        assert_eq!(stale_days(published, published + 9 * 86_400), Some(9));
    }

    #[test]
    fn finds_network_mounts() {
        let table = "/dev/sda1 / ext4 rw 0 0\n//nas/b /mnt/My\\040Share cifs rw 0 0\n";
        assert_eq!(network_mounts(table), [PathBuf::from("/mnt/My Share")]);
    }

    /// Needs clamscan and SNATCHAV_DB holding a signature for the marker below.
    #[test]
    #[ignore]
    fn end_to_end() {
        let dir = std::env::temp_dir().join(format!("snatchav-e2e-{}", std::process::id()));
        fs::create_dir_all(dir.join("skip")).unwrap();
        for name in ["bad.bin", "odd\nname.bin", ".hidden.bin", "skip/excluded.bin"] {
            fs::write(dir.join(name), b"SNATCHAV-TEST-MARKER").unwrap();
        }
        fs::write(dir.join("clean.txt"), b"hello").unwrap();

        let (tx, rx) = async_channel::unbounded();
        let req = Request {
            roots: vec![dir.clone()],
            excluded: vec![dir.join("skip")],
            include_hidden: true,
            require_daemon: false,
            limits: Limits::from_mb(500, 1000),
        };
        scan(req, Cancel::default(), tx);
        let mut summary = None;
        while let Ok(event) = rx.try_recv() {
            if let Event::Finished(s) = event {
                summary = Some(s);
            }
        }
        fs::remove_dir_all(&dir).unwrap();
        let summary = summary.unwrap();
        assert_eq!(summary.error, None);
        assert_eq!(summary.scanned, 4);
        assert_eq!(summary.threats.len(), 3);
    }
}

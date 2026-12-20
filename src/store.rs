//! Settings, scan history and quarantine, all stored under the user's home.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::limits::Limits;
use serde::{Deserialize, Serialize};

use crate::engine::Threat;

pub fn home() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| "/".into())
}

fn xdg(var: &str, fallback: &str) -> PathBuf {
    std::env::var_os(var)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home().join(fallback))
}

pub fn config_home() -> PathBuf {
    xdg("XDG_CONFIG_HOME", ".config")
}

pub fn data_dir() -> PathBuf {
    xdg("XDG_DATA_HOME", ".local/share").join("snatchav")
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn write_private(path: &Path, content: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    io::Write::write_all(&mut file, content)?;
    fs::rename(tmp, path)
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "lowercase")]
pub enum Frequency {
    #[default]
    Off,
    Daily,
    Weekly,
    Monthly,
}

impl Frequency {
    pub const ALL: [Frequency; 4] = [Self::Off, Self::Daily, Self::Weekly, Self::Monthly];

    pub fn is_due(self, last: u64, now: u64) -> bool {
        let days = match self {
            Self::Off => return false,
            Self::Daily => 1,
            Self::Weekly => 7,
            Self::Monthly => 30,
        };
        now.saturating_sub(last) >= days * 86_400
    }
}

/// When each scheduled scan last started.
#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
pub struct LastRuns {
    pub quick: u64,
    pub full: u64,
}

impl LastRuns {
    fn path() -> PathBuf {
        data_dir().join("schedule.json")
    }

    pub fn load() -> Self {
        fs::read(Self::path())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) -> io::Result<()> {
        write_private(&Self::path(), &serde_json::to_vec(self)?)
    }
}

/// A detected file that is still where it was found.
#[derive(Serialize, Deserialize, Clone)]
pub struct Unresolved {
    path: Vec<u8>,
    pub signature: String,
    pub when: u64,
}

impl Unresolved {
    pub fn path(&self) -> PathBuf {
        PathBuf::from(std::ffi::OsString::from_vec(self.path.clone()))
    }

    pub fn threat(&self) -> Threat {
        Threat { path: self.path(), signature: self.signature.clone() }
    }
}

pub struct UnresolvedList {
    file: PathBuf,
}

impl UnresolvedList {
    pub fn new() -> Self {
        Self::at(data_dir().join("unresolved.json"))
    }

    pub fn at(file: PathBuf) -> Self {
        Self { file }
    }

    /// Entries whose file has since gone are left out.
    pub fn items(&self) -> Vec<Unresolved> {
        let all: Vec<Unresolved> = fs::read(&self.file)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        all.into_iter()
            // Only a definite "not there" drops an entry, not an unreadable folder.
            .filter(|u| !matches!(fs::symlink_metadata(u.path()), Err(e) if e.kind() == io::ErrorKind::NotFound))
            .collect()
    }

    fn save(&self, items: &[Unresolved]) -> io::Result<()> {
        write_private(&self.file, &serde_json::to_vec(items)?)
    }

    pub fn add(&self, threat: &Threat) -> io::Result<()> {
        let path = threat.path.as_os_str().as_bytes().to_vec();
        let mut all = self.items();
        all.retain(|u| u.path != path);
        all.insert(0, Unresolved { path, signature: threat.signature.clone(), when: now() });
        self.save(&all)
    }

    pub fn remove(&self, path: &Path) -> io::Result<()> {
        let mut all = self.items();
        all.retain(|u| u.path() != path);
        self.save(&all)
    }
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct Config {
    pub quick_schedule: Frequency,
    pub full_schedule: Frequency,
    pub realtime: bool,
    pub realtime_quarantine: bool,
    /// Folders watched in addition to the built-in ones.
    pub watched: Vec<PathBuf>,
    /// Files and folders that scans and real-time protection skip.
    pub excluded: Vec<PathBuf>,
    pub close_to_tray: bool,
    pub auto_quarantine: bool,
    pub scan_hidden: bool,
    /// Size limits in MB; see `limits::Limits`.
    pub max_file_mb: u32,
    pub max_scan_mb: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            quick_schedule: Frequency::Off,
            full_schedule: Frequency::Off,
            realtime: false,
            realtime_quarantine: true,
            watched: Vec::new(),
            excluded: Vec::new(),
            close_to_tray: true,
            auto_quarantine: false,
            scan_hidden: true,
            max_file_mb: 500,
            max_scan_mb: 1000,
        }
    }
}

impl Config {
    pub fn limits(&self) -> Limits {
        Limits::from_mb(self.max_file_mb, self.max_scan_mb)
    }

    /// Whether closing the window must not end the process.
    pub fn must_keep_running(&self) -> bool {
        self.realtime || self.quick_schedule != Frequency::Off || self.full_schedule != Frequency::Off
    }

    fn path() -> PathBuf {
        config_home().join("snatchav/config.toml")
    }

    pub fn load() -> Self {
        fs::read_to_string(Self::path())
            .ok()
            .and_then(|s| toml::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) -> io::Result<()> {
        let text = toml::to_string_pretty(self).map_err(io::Error::other)?;
        write_private(&Self::path(), text.as_bytes())
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Record {
    pub when: u64,
    pub kind: String,
    pub scanned: u64,
    pub threats: u64,
    pub unreadable: u64,
    /// Files not checked because of a size limit.
    #[serde(default)]
    pub skipped: u64,
    /// "completed", "cancelled", "failed", or what happened to a real-time hit
    pub outcome: String,
    /// The file involved, for real-time detections.
    #[serde(default)]
    pub path: Option<String>,
}

pub fn history() -> Vec<Record> {
    fs::read(data_dir().join("history.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// Newest first, capped at 100 entries.
pub fn add_history(record: Record) -> io::Result<()> {
    let mut all = history();
    all.insert(0, record);
    all.truncate(100);
    write_private(&data_dir().join("history.json"), &serde_json::to_vec(&all)?)
}

pub fn clear_history() -> io::Result<()> {
    write_private(&data_dir().join("history.json"), b"[]")
}

/// Identifies one exact version of a file.
#[derive(Serialize, Deserialize, PartialEq)]
struct Stamp {
    path: Vec<u8>,
    dev: u64,
    ino: u64,
    size: u64,
    modified: (i64, i64),
}

impl Stamp {
    fn of(source: &Path, path: &Path) -> io::Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let m = fs::symlink_metadata(source)?;
        Ok(Self {
            path: path.as_os_str().as_bytes().to_vec(),
            dev: m.dev(),
            ino: m.ino(),
            size: m.size(),
            modified: (m.mtime(), m.mtime_nsec()),
        })
    }
}

/// Files the user restored, which real-time protection leaves alone until they change.
#[derive(Clone)]
pub struct AllowList {
    file: PathBuf,
}

impl AllowList {
    pub fn at(file: PathBuf) -> Self {
        Self { file }
    }

    fn entries(&self) -> Vec<Stamp> {
        fs::read(&self.file)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn contains(&self, path: &Path) -> bool {
        Stamp::of(path, path).is_ok_and(|s| self.entries().contains(&s))
    }

    /// Allows the file now at `source` once it has been renamed to `path`.
    /// Recording before the move leaves no window for the watcher to see it first.
    pub fn add_after(&self, source: &Path, path: &Path) -> io::Result<()> {
        let stamp = Stamp::of(source, path)?;
        let mut all = self.entries();
        all.retain(|s| s.path != stamp.path);
        all.push(stamp);
        write_private(&self.file, &serde_json::to_vec(&all)?)?;
        if source != path {
            fs::rename(source, path)?;
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Item {
    pub id: String,
    /// Raw bytes, because Linux paths need not be UTF-8.
    original: Vec<u8>,
    pub signature: String,
    pub when: u64,
    mode: u32,
}

impl Item {
    pub fn original(&self) -> PathBuf {
        PathBuf::from(std::ffi::OsString::from_vec(self.original.clone()))
    }
}

pub struct Quarantine {
    dir: PathBuf,
}

impl Quarantine {
    pub fn new() -> Self {
        Self::at(data_dir().join("quarantine"))
    }

    pub fn at(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn allow_list(&self) -> AllowList {
        AllowList::at(self.dir.join("allowed.list"))
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn blob(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.quar"))
    }

    fn meta(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    pub fn items(&self) -> Vec<Item> {
        let mut items: Vec<Item> = fs::read_dir(&self.dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
            .filter_map(|e| serde_json::from_slice(&fs::read(e.path()).ok()?).ok())
            .collect();
        items.sort_by_key(|i| std::cmp::Reverse(i.when));
        items
    }

    pub fn add(&self, threat: &Threat) -> io::Result<()> {
        let meta = fs::symlink_metadata(&threat.path)?;
        if !meta.is_file() {
            return Err(io::Error::other("not a regular file"));
        }
        fs::create_dir_all(&self.dir)?;
        fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700))?;

        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let item = Item {
            id: format!("{nanos:x}-{}", std::process::id()),
            original: threat.path.as_os_str().as_bytes().to_vec(),
            signature: threat.signature.clone(),
            when: now(),
            mode: meta.permissions().mode() & 0o7777,
        };
        let blob = self.blob(&item.id);
        // Write the record first so a moved file is never left without one.
        write_private(&self.meta(&item.id), &serde_json::to_vec(&item)?)?;
        if let Err(e) = move_file(&threat.path, &blob) {
            let _ = fs::remove_file(self.meta(&item.id));
            return Err(e);
        }
        fs::set_permissions(&blob, fs::Permissions::from_mode(0o000))
    }

    /// Puts the file back. Never overwrites something already at that path.
    pub fn restore(&self, item: &Item) -> io::Result<()> {
        let target = item.original();
        if fs::symlink_metadata(&target).is_ok() {
            return Err(io::Error::other("a file already exists at the original location"));
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let blob = self.blob(&item.id);
        fs::set_permissions(&blob, fs::Permissions::from_mode(0o600))?;
        fs::set_permissions(&blob, fs::Permissions::from_mode(item.mode))?;
        let allow = self.allow_list();
        let moved = match allow.add_after(&blob, &target) {
            Err(e) if e.kind() == io::ErrorKind::CrossesDevices => {
                // A copy gets a new identity, so record it once it exists.
                move_file(&blob, &target)
                    .and_then(|_| fs::set_permissions(&target, fs::Permissions::from_mode(item.mode)))
                    .and_then(|_| allow.add_after(&target, &target))
            }
            other => other,
        };
        if let Err(e) = moved {
            let _ = fs::set_permissions(&blob, fs::Permissions::from_mode(0o000));
            return Err(e);
        }
        fs::remove_file(self.meta(&item.id))
    }

    pub fn delete(&self, item: &Item) -> io::Result<()> {
        fs::remove_file(self.blob(&item.id))?;
        fs::remove_file(self.meta(&item.id))
    }
}

/// Rename, falling back to copy-and-delete across filesystems.
fn move_file(from: &Path, to: &Path) -> io::Result<()> {
    match fs::rename(from, to) {
        Err(e) if e.kind() == io::ErrorKind::CrossesDevices => {
            let mut source = File::open(from)?;
            let mut dest = OpenOptions::new().write(true).create_new(true).mode(0o600).open(to)?;
            let copied = io::copy(&mut source, &mut dest)
                .and_then(|_| dest.sync_all())
                .and_then(|_| fs::remove_file(from));
            if copied.is_err() {
                let _ = fs::remove_file(to);
            }
            copied
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedules_come_due_after_their_interval() {
        let day = 86_400;
        assert!(!Frequency::Off.is_due(0, 100 * day));
        assert!(!Frequency::Weekly.is_due(day, 7 * day));
        assert!(Frequency::Weekly.is_due(day, 8 * day));
    }

    #[test]
    fn unresolved_threats_persist_until_handled_or_gone() {
        let root = std::env::temp_dir().join(format!("snatchav-u-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let (a, b) = (root.join("a"), root.join("b"));
        fs::write(&a, b"x").unwrap();
        fs::write(&b, b"x").unwrap();
        let list = UnresolvedList::at(root.join("list.json"));
        for path in [&a, &b, &a] {
            list.add(&Threat { path: path.clone(), signature: "Test".into() }).unwrap();
        }
        assert_eq!(list.items().len(), 2);
        fs::remove_file(&b).unwrap();
        assert_eq!(list.items().len(), 1);
        list.remove(&a).unwrap();
        assert!(list.items().is_empty());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn quarantine_round_trip_keeps_mode_and_never_overwrites() {
        let root = std::env::temp_dir().join(format!("snatchav-q-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let file = root.join("bad");
        fs::write(&file, b"payload").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o750)).unwrap();

        let q = Quarantine::at(root.join("q"));
        q.add(&Threat { path: file.clone(), signature: "Test".into() }).unwrap();
        assert!(!file.exists());
        let item = q.items().remove(0);

        fs::write(&file, b"newer").unwrap();
        assert!(q.restore(&item).is_err());
        assert_eq!(fs::read(&file).unwrap(), b"newer");

        fs::remove_file(&file).unwrap();
        q.restore(&item).unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"payload");
        assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o7777, 0o750);
        assert!(q.items().is_empty());
        fs::remove_dir_all(root).unwrap();
    }
}

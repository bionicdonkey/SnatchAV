//! Real-time protection: watches high-risk folders with inotify and hands
//! finished files to `clamd`. Detects after a file is written; it does not
//! block access.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant, SystemTime};

use async_channel::Sender;
use inotify::{EventMask, Inotify, WatchDescriptor, WatchMask};

use crate::limits::Limits;
use crate::engine::{self, Threat};
use crate::store::AllowList;

/// Well under the usual per-user limit, which every application shares.
const WATCH_BUDGET: usize = 4096;
const SETTLE: Duration = Duration::from_secs(1);
const BATCH: usize = 200;
const QUEUE_LIMIT: usize = 20_000;

#[derive(Clone, Debug)]
pub struct Root {
    pub path: PathBuf,
    /// How many levels of subfolders to watch.
    pub depth: usize,
}

#[derive(Debug)]
pub enum Event {
    Watching { folders: usize, limited: bool },
    /// `clamd` became reachable or stopped answering.
    Service(bool),
    Detected(Threat),
    /// Over a size limit, so not checked.
    TooLarge(PathBuf),
}

/// Stops the monitor threads when dropped.
pub struct Monitor {
    stop: Arc<AtomicBool>,
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

impl Monitor {
    pub fn start(
        roots: Vec<Root>,
        excluded: Vec<PathBuf>,
        allow: AllowList,
        limits: Limits,
        tx: Sender<Event>,
    ) -> std::io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let mut watcher = Watcher {
            inotify: Inotify::init()?,
            dirs: HashMap::new(),
            roots,
            excluded: excluded.clone(),
            limited: false,
            pending: HashMap::new(),
        };
        watcher.watch_trees(&watcher.roots.clone(), false);
        let _ = tx.send_blocking(watcher.status());

        let (files, queue) = mpsc::channel::<PathBuf>();
        {
            let (stop, tx) = (stop.clone(), tx.clone());
            std::thread::spawn(move || scan_loop(queue, excluded, allow, limits, stop, tx));
        }
        {
            let stop = stop.clone();
            std::thread::spawn(move || watcher.run(files, stop, tx));
        }
        Ok(Self { stop })
    }
}

struct Watched {
    path: PathBuf,
    depth: usize,
}

struct Watcher {
    inotify: Inotify,
    dirs: HashMap<WatchDescriptor, Watched>,
    roots: Vec<Root>,
    excluded: Vec<PathBuf>,
    limited: bool,
    /// Files waiting for writes to settle.
    pending: HashMap<PathBuf, Instant>,
}

/// Browser downloads in progress; the rename to the final name is what we scan.
fn partial(name: &OsStr) -> bool {
    let name = name.as_bytes();
    [&b".part"[..], b".crdownload", b".download"].iter().any(|s| name.ends_with(s))
}

impl Watcher {
    fn status(&self) -> Event {
        Event::Watching { folders: self.dirs.len(), limited: self.limited }
    }

    fn queue(&mut self, path: PathBuf) {
        if !path.file_name().is_some_and(partial) {
            self.pending.insert(path, Instant::now() + SETTLE);
        }
    }

    /// Watches the trees shallowest level first across all of them, so one huge
    /// folder cannot use up the budget before the others are covered. With
    /// `queue_files`, also scans what is already there (files can land before
    /// the watch does).
    fn watch_trees(&mut self, tops: &[Root], queue_files: bool) {
        let mask = WatchMask::CLOSE_WRITE
            | WatchMask::MOVED_TO
            | WatchMask::CREATE
            | WatchMask::ONLYDIR
            | WatchMask::DONT_FOLLOW;
        let mut todo = VecDeque::new();
        for top in tops {
            // A root the user chose may itself be a symlink.
            if let Ok(path) = fs::canonicalize(&top.path) {
                todo.push_back((path, top.depth));
            }
        }
        while let Some((dir, depth)) = todo.pop_front() {
            if self.excluded.iter().any(|e| dir.starts_with(e)) {
                continue;
            }
            if self.dirs.len() >= WATCH_BUDGET {
                self.limited = true;
                break;
            }
            match self.inotify.watches().add(&dir, mask) {
                Ok(wd) => {
                    self.dirs.insert(wd, Watched { path: dir.clone(), depth });
                }
                Err(e) => {
                    self.limited |= e.kind() == std::io::ErrorKind::StorageFull;
                    continue;
                }
            }
            let Ok(entries) = fs::read_dir(&dir) else { continue };
            for entry in entries.flatten() {
                let Ok(kind) = entry.file_type() else { continue };
                if kind.is_dir() && depth > 0 {
                    todo.push_back((entry.path(), depth - 1));
                } else if kind.is_file() && queue_files {
                    self.queue(entry.path());
                }
            }
        }
    }

    /// After the kernel drops events, look for anything changed recently.
    fn rescan_recent(&mut self) {
        let since = SystemTime::now() - Duration::from_secs(120);
        let dirs: Vec<PathBuf> = self.dirs.values().map(|w| w.path.clone()).collect();
        for dir in dirs {
            for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
                let Ok(meta) = entry.metadata() else { continue };
                if meta.is_file() && meta.modified().is_ok_and(|m| m > since) {
                    self.queue(entry.path());
                }
            }
        }
    }

    fn run(mut self, files: mpsc::Sender<PathBuf>, stop: Arc<AtomicBool>, tx: Sender<Event>) {
        let mut buffer = [0u8; 16 * 1024];
        while !stop.load(Ordering::SeqCst) {
            let before = (self.dirs.len(), self.limited);
            // Non-blocking: WouldBlock just means nothing happened.
            let events: Vec<_> = match self.inotify.read_events(&mut buffer) {
                Ok(events) => events
                    .map(|e| (e.wd, e.mask, e.name.map(OsStr::to_os_string)))
                    .collect(),
                Err(_) => Vec::new(),
            };
            let busy = !events.is_empty();
            for (wd, mask, name) in events {
                if mask.contains(EventMask::Q_OVERFLOW) {
                    self.rescan_recent();
                    continue;
                }
                if mask.contains(EventMask::IGNORED) {
                    self.dirs.remove(&wd);
                    continue;
                }
                let (Some(dir), Some(name)) = (self.dirs.get(&wd), name) else { continue };
                let (path, depth) = (dir.path.join(name), dir.depth);
                if mask.contains(EventMask::ISDIR) {
                    if depth > 0 {
                        self.watch_trees(&[Root { path, depth: depth - 1 }], true);
                    }
                } else if mask.intersects(EventMask::CLOSE_WRITE | EventMask::MOVED_TO) {
                    self.queue(path);
                }
            }

            let now = Instant::now();
            let due: Vec<PathBuf> = self
                .pending
                .iter()
                .filter(|(_, at)| **at <= now)
                .map(|(p, _)| p.clone())
                .collect();
            for path in due {
                self.pending.remove(&path);
                let _ = files.send(path);
            }
            if before != (self.dirs.len(), self.limited) {
                let _ = tx.send_blocking(self.status());
            }
            if !busy {
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }
}

fn scan_loop(
    queue: mpsc::Receiver<PathBuf>,
    excluded: Vec<PathBuf>,
    allow: AllowList,
    limits: Limits,
    stop: Arc<AtomicBool>,
    tx: Sender<Event>,
) {
    let mut waiting: VecDeque<PathBuf> = VecDeque::new();
    let mut queued: HashSet<PathBuf> = HashSet::new();
    let mut online = None;
    // A big download is written in bursts; report each version of it once.
    let mut reported = HashSet::new();
    let mut checked = Instant::now();

    while !stop.load(Ordering::SeqCst) {
        let first = queue.recv_timeout(Duration::from_millis(500)).ok();
        for path in first.into_iter().chain(queue.try_iter()) {
            if waiting.len() < QUEUE_LIMIT && queued.insert(path.clone()) {
                waiting.push_back(path);
            }
        }

        if online.is_none() || checked.elapsed() > Duration::from_secs(5) {
            checked = Instant::now();
            let up = engine::daemon_running();
            if online != Some(up) {
                online = Some(up);
                let _ = tx.send_blocking(Event::Service(up));
            }
        }
        // Files wait here until the service is back.
        if online != Some(true) || waiting.is_empty() {
            continue;
        }

        let batch: Vec<PathBuf> = waiting.drain(..waiting.len().min(BATCH)).collect();
        for path in &batch {
            queued.remove(path);
        }
        let wanted: Vec<PathBuf> = batch
            .iter()
            // Only regular files: never follow links or open a FIFO.
            .filter(|p| fs::symlink_metadata(p).is_ok_and(|m| m.is_file()))
            .filter(|p| !allow.contains(p))
            .cloned()
            .collect();
        if wanted.is_empty() {
            continue;
        }
        match engine::scan_files(wanted, excluded.clone(), limits) {
            Ok(summary) => {
                for path in summary.too_large {
                    let version = fs::metadata(&path).ok().map(|m| (m.len(), m.modified().ok()));
                    if reported.insert((path.clone(), version)) {
                        let _ = tx.send_blocking(Event::TooLarge(path));
                    }
                }
                for threat in summary.threats {
                    let _ = tx.send_blocking(Event::Detected(threat));
                }
            }
            Err(_) => {
                for path in batch {
                    if queued.insert(path.clone()) {
                        waiting.push_back(path);
                    }
                }
                online = None;
                std::thread::sleep(Duration::from_secs(2));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect(rx: &async_channel::Receiver<Event>, secs: u64) -> Vec<PathBuf> {
        let end = Instant::now() + Duration::from_secs(secs);
        let mut found = Vec::new();
        while Instant::now() < end {
            match rx.try_recv() {
                Ok(Event::Detected(t)) => found.push(t.path),
                Ok(_) => {}
                Err(_) => std::thread::sleep(Duration::from_millis(50)),
            }
        }
        found
    }

    /// Needs a running clamd whose database flags the marker below.
    #[test]
    #[ignore]
    fn realtime_end_to_end() {
        const BAD: &[u8] = b"SNATCHAV-TEST-MARKER";
        let base = std::env::temp_dir().join(format!("snatchav-rt-{}", std::process::id()));
        let watched = base.join("watched");
        let outside = base.join("outside");
        fs::create_dir_all(&watched).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let watched = fs::canonicalize(watched).unwrap();
        fs::write(watched.join("preexisting"), BAD).unwrap();
        // Old enough that an overflow rescan would not pick it up either.
        fs::File::options()
            .write(true)
            .open(watched.join("preexisting"))
            .unwrap()
            .set_modified(SystemTime::now() - Duration::from_secs(3600))
            .unwrap();

        let allow = AllowList::at(base.join("allowed.json"));
        let (tx, rx) = async_channel::unbounded();
        let monitor = Monitor::start(
            vec![Root { path: watched.clone(), depth: 3 }],
            vec![watched.join("ignored"), watched.join("skip.bin")],
            allow.clone(),
            Limits::from_mb(500, 1000),
            tx,
        )
        .unwrap();

        fs::write(watched.join("written"), BAD).unwrap();
        fs::write(watched.join("skip.bin"), BAD).unwrap();
        fs::create_dir(watched.join("ignored")).unwrap();
        fs::write(watched.join("ignored/inside"), BAD).unwrap();
        fs::write(watched.join("download.part"), BAD).unwrap();
        fs::rename(watched.join("download.part"), watched.join("download.exe")).unwrap();
        fs::write(outside.join("moved"), BAD).unwrap();
        fs::rename(outside.join("moved"), watched.join("moved")).unwrap();
        fs::create_dir_all(watched.join("new/deeper")).unwrap();
        fs::write(watched.join("new/deeper/nested"), BAD).unwrap();
        for i in 0..2000 {
            fs::write(watched.join(format!("clean-{i}")), b"fine").unwrap();
        }

        let mut found = collect(&rx, 8);
        found.sort();
        let mut expected: Vec<PathBuf> = ["download.exe", "moved", "new/deeper/nested", "written"]
            .iter()
            .map(|n| watched.join(n))
            .collect();
        expected.sort();
        assert_eq!(found, expected);

        // A file the user restored is left alone until it changes.
        fs::write(outside.join("restored"), BAD).unwrap();
        allow.add_after(&outside.join("restored"), &watched.join("restored")).unwrap();
        assert_eq!(collect(&rx, 3), Vec::<PathBuf>::new());
        fs::write(watched.join("restored"), [BAD, b""].concat()).unwrap();
        assert_eq!(collect(&rx, 3), vec![watched.join("restored")]);

        drop(monitor);
        fs::remove_dir_all(base).unwrap();
    }
}

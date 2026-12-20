//! StatusNotifierItem tray agent. Runs on ksni's own thread.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use async_channel::Sender;
use ksni::blocking::{Handle, TrayMethods};
use ksni::menu::{MenuItem, StandardItem};

#[derive(Debug, Clone, Copy)]
pub enum Command {
    Open,
    QuickScan,
    ScanFolder,
    Quit,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Status {
    Idle,
    Protected,
    Scanning,
    Threat,
}

pub struct Tray {
    status: Status,
    tx: Sender<Command>,
    online: Arc<AtomicBool>,
}

impl Tray {
    fn item(label: &str, command: Command) -> MenuItem<Self> {
        StandardItem {
            label: label.into(),
            activate: Box::new(move |t: &mut Self| {
                let _ = t.tx.send_blocking(command);
            }),
            ..Default::default()
        }
        .into()
    }
}

impl ksni::Tray for Tray {
    fn id(&self) -> String {
        "snatchav".into()
    }

    fn title(&self) -> String {
        match self.status {
            Status::Idle => "SnatchAV".into(),
            Status::Protected => "SnatchAV — real-time protection on".into(),
            Status::Scanning => "SnatchAV — scanning".into(),
            Status::Threat => "SnatchAV — threats found".into(),
        }
    }

    fn icon_name(&self) -> String {
        match self.status {
            Status::Idle | Status::Protected => "security-high-symbolic",
            Status::Scanning => "security-medium-symbolic",
            Status::Threat => "security-low-symbolic",
        }
        .into()
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        let _ = self.tx.send_blocking(Command::Open);
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        vec![
            Self::item("Open SnatchAV", Command::Open),
            MenuItem::Separator,
            Self::item("Quick Scan", Command::QuickScan),
            Self::item("Scan Folder…", Command::ScanFolder),
            MenuItem::Separator,
            Self::item("Quit", Command::Quit),
        ]
    }

    fn watcher_online(&self) {
        self.online.store(true, Ordering::SeqCst);
    }

    fn watcher_offline(&self, _reason: ksni::OfflineReason) -> bool {
        self.online.store(false, Ordering::SeqCst);
        true // keep waiting for a tray host to appear
    }
}

pub struct Agent {
    handle: Handle<Tray>,
    online: Arc<AtomicBool>,
}

impl Agent {
    pub fn spawn(tx: Sender<Command>) -> Option<Self> {
        let online = Arc::new(AtomicBool::new(true));
        let tray = Tray { status: Status::Idle, tx, online: online.clone() };
        // At login the tray host may not be up yet, so don't fail if it is missing.
        let handle = tray.assume_sni_available(true).spawn().ok()?;
        Some(Self { handle, online })
    }

    /// Whether a tray host is actually showing the icon.
    pub fn visible(&self) -> bool {
        self.online.load(Ordering::SeqCst)
    }

    pub fn set_status(&self, status: Status) {
        self.handle.update(|t| t.status = status);
    }
}

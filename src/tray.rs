//! StatusNotifierItem tray agent. Runs on ksni's own thread.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use async_channel::Sender;
use ksni::blocking::{Handle, TrayMethods};
use ksni::menu::{MenuItem, StandardItem};

use crate::brand::{self, Health};

#[derive(Debug, Clone, Copy)]
pub enum Command {
    Open,
    QuickScan,
    ScanFolder,
    Quit,
}

pub struct Tray {
    health: Health,
    headline: String,
    detail: String,
    /// One icon set per health, drawn up front on the main thread.
    icons: Vec<(Health, Vec<ksni::Icon>)>,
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
        "SnatchAV".into()
    }

    // No `icon_name`: hosts would prefer a themed icon over our coloured one.
    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        self.icons
            .iter()
            .find(|(h, _)| *h == self.health)
            .map(|(_, icons)| icons.clone())
            .unwrap_or_default()
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip {
            title: format!("SnatchAV: {}", self.headline),
            description: self.detail.clone(),
            ..Default::default()
        }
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
        let icons = Health::ALL
            .iter()
            .map(|&health| {
                let set = brand::tray_pixmaps(health)
                    .into_iter()
                    .map(|(size, data)| ksni::Icon { width: size, height: size, data })
                    .collect();
                (health, set)
            })
            .collect();
        let tray = Tray {
            health: Health::default(),
            headline: String::new(),
            detail: String::new(),
            icons,
            tx,
            online: online.clone(),
        };
        // At login the tray host may not be up yet, so don't fail if it is missing.
        let handle = tray.assume_sni_available(true).spawn().ok()?;
        Some(Self { handle, online })
    }

    /// Whether a tray host is actually showing the icon.
    pub fn visible(&self) -> bool {
        self.online.load(Ordering::SeqCst)
    }

    pub fn set_status(&self, health: Health, headline: String, detail: String) {
        self.handle.update(|t| {
            t.health = health;
            t.headline = headline;
            t.detail = detail;
        });
    }
}

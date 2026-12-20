use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use adw::prelude::*;
use gtk::{gio, glib};

use crate::engine::{self, Cancel, Event, Request, Summary, Threat};
use crate::realtime::{self, Monitor, Root};
use crate::store::{self, Config, Quarantine, Record};
use crate::tray::{Agent, Command, Status};

/// One of the path lists in the settings.
type PathField = fn(&mut Config) -> &mut Vec<PathBuf>;

struct Job {
    kind: &'static str,
    roots: Vec<PathBuf>,
}

pub struct Ui {
    app: adw::Application,
    window: adw::ApplicationWindow,
    toasts: adw::ToastOverlay,
    stack: adw::ViewStack,
    home: gtk::Stack,

    hero_icon: gtk::Image,
    hero_title: gtk::Label,
    hero_subtitle: gtk::Label,
    scan_buttons: gtk::Box,
    realtime_row: adw::SwitchRow,
    definitions: adw::ActionRow,
    update_button: gtk::Button,
    last_scan: adw::ActionRow,

    progress_title: gtk::Label,
    progress_bar: gtk::ProgressBar,
    progress_file: gtk::Label,
    progress_counts: gtk::Label,

    result_icon: gtk::Image,
    result_title: gtk::Label,
    result_subtitle: gtk::Label,
    threat_list: gtk::ListBox,
    quarantine_all: gtk::Button,

    quarantine_page: gtk::Stack,
    quarantine_list: gtk::ListBox,
    history_page: gtk::Stack,
    history_list: gtk::ListBox,

    config: RefCell<Config>,
    quarantine: Quarantine,
    queue: RefCell<VecDeque<Job>>,
    cancel: RefCell<Option<Cancel>>,
    pending: RefCell<Vec<(Threat, adw::ActionRow)>>,
    available: Cell<bool>,
    monitor: RefCell<Option<Monitor>>,
    /// Folder count and whether the watch budget was hit.
    watching: Cell<(usize, bool)>,
    service: Cell<Option<bool>>,
    /// A real-time hit the user has not looked at yet.
    alert: Cell<bool>,
    tray: Option<Agent>,
    _hold: gio::ApplicationHoldGuard,
}

fn label(text: &str, classes: &[&str]) -> gtk::Label {
    gtk::Label::builder()
        .label(text)
        .css_classes(classes.to_vec())
        .wrap(true)
        .justify(gtk::Justification::Center)
        .build()
}

fn button(text: &str, classes: &[&str]) -> gtk::Button {
    gtk::Button::builder()
        .label(text)
        .css_classes(classes.to_vec())
        .halign(gtk::Align::Center)
        .valign(gtk::Align::Center)
        .build()
}

fn scan_card(icon: &str, title: &str, hint: &str) -> gtk::Button {
    let content = gtk::Box::new(gtk::Orientation::Vertical, 6);
    content.append(&gtk::Image::from_icon_name(icon));
    content.append(&label(title, &["heading"]));
    content.append(&label(hint, &["caption", "dim-label"]));
    gtk::Button::builder()
        .child(&content)
        .css_classes(["card", "scan-card"])
        .hexpand(true)
        .build()
}

fn column() -> gtk::Box {
    gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(18)
        .margin_top(32)
        .margin_bottom(32)
        .margin_start(18)
        .margin_end(18)
        .build()
}

fn scrolled(child: &impl IsA<gtk::Widget>) -> gtk::ScrolledWindow {
    let clamp = adw::Clamp::builder().maximum_size(620).child(child).build();
    gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .vexpand(true)
        .child(&clamp)
        .build()
}

fn boxed_list() -> gtk::ListBox {
    gtk::ListBox::builder()
        .selection_mode(gtk::SelectionMode::None)
        .css_classes(["boxed-list"])
        .valign(gtk::Align::Start)
        .build()
}

/// A stack showing either a placeholder or a titled list.
fn list_page(icon: &str, title: &str, hint: &str, list: &gtk::ListBox, extra: Option<&gtk::Button>) -> gtk::Stack {
    let stack = gtk::Stack::new();
    let empty = adw::StatusPage::builder().icon_name(icon).title(title).description(hint).build();
    stack.add_named(&empty, Some("empty"));
    let content = column();
    content.append(list);
    if let Some(extra) = extra {
        content.append(extra);
    }
    stack.add_named(&scrolled(&content), Some("list"));
    stack
}

/// Rows show file names, which must never be read as markup.
fn row(title: &str, subtitle: &str) -> adw::ActionRow {
    let row = adw::ActionRow::builder().use_markup(false).subtitle_lines(2).build();
    // Set after construction so markup is already off.
    row.set_title(title);
    row.set_subtitle(subtitle);
    row
}

fn clear(list: &gtk::ListBox) {
    while let Some(child) = list.first_child() {
        list.remove(&child);
    }
}

fn when_text(secs: u64) -> String {
    glib::DateTime::from_unix_local(secs as i64)
        .and_then(|d| d.format("%e %b %Y, %H:%M"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn plural(n: u64, word: &str) -> String {
    format!("{n} {word}{}", if n == 1 { "" } else { "s" })
}

fn quick_roots() -> Vec<PathBuf> {
    use glib::UserDirectory::{Desktop, Downloads};
    let home = store::home();
    let mut roots: Vec<PathBuf> = [Downloads, Desktop]
        .into_iter()
        .filter_map(glib::user_special_dir)
        // An unset XDG directory resolves to $HOME, which is not "quick".
        .filter(|d| *d != home)
        .collect();
    roots.extend([
        home.join(".local/bin"),
        store::config_home().join("autostart"),
        std::env::temp_dir(),
    ]);
    roots.retain(|r| r.exists());
    roots
}

/// Built-in real-time folders, plus the ones the user added.
fn watch_roots(extra: &[PathBuf]) -> Vec<Root> {
    use glib::UserDirectory::{Desktop, Downloads};
    let home = store::home();
    let mut roots: Vec<Root> = [Downloads, Desktop]
        .into_iter()
        .filter_map(glib::user_special_dir)
        .filter(|d| *d != home)
        .map(|path| Root { path, depth: 6 })
        .collect();
    roots.extend(
        [home.join(".local/bin"), store::config_home().join("autostart")]
            .map(|path| Root { path, depth: 0 }),
    );
    roots.extend(extra.iter().map(|path| Root { path: path.clone(), depth: 12 }));
    roots.retain(|r| r.path.is_dir());
    roots
}

fn autostart_file() -> PathBuf {
    store::config_home().join(format!("autostart/{}.desktop", crate::APP_ID))
}

fn set_autostart(enabled: bool) -> std::io::Result<()> {
    let path = autostart_file();
    if !enabled {
        return match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
    }
    let exe = std::env::current_exe()?;
    std::fs::create_dir_all(path.parent().expect("has parent"))?;
    std::fs::write(
        path,
        format!(
            "[Desktop Entry]\nType=Application\nName=SnatchAV\nExec=\"{}\" --background\nIcon={}\nX-GNOME-Autostart-enabled=true\n",
            exe.display(),
            crate::APP_ID
        ),
    )
}

impl Ui {
    pub fn new(app: &adw::Application) -> Rc<Self> {
        let css = gtk::CssProvider::new();
        css.load_from_string(include_str!("style.css"));
        if let Some(display) = gtk::gdk::Display::default() {
            gtk::style_context_add_provider_for_display(&display, &css, gtk::STYLE_PROVIDER_PRIORITY_APPLICATION);
        }

        // Home: idle
        let hero_icon = gtk::Image::builder()
            .css_classes(["hero-icon"])
            .halign(gtk::Align::Center)
            .build();
        let hero_title = label("", &["title-1"]);
        let hero_subtitle = label("", &["dim-label"]);
        let scan_buttons = gtk::Box::builder().spacing(12).homogeneous(true).build();
        let quick = scan_card("system-search-symbolic", "Quick Scan", "Downloads & startup");
        let full = scan_card("drive-harddisk-symbolic", "Full Scan", "Entire system");
        let custom = scan_card("folder-open-symbolic", "Custom Scan", "Choose a folder");
        for b in [&quick, &full, &custom] {
            scan_buttons.append(b);
        }
        let realtime_row = adw::SwitchRow::builder().title("Real-time protection").build();
        let definitions = row("Virus definitions", "");
        let update_button = button("Update", &[]);
        definitions.add_suffix(&update_button);
        let last_scan = row("Last scan", "");
        let info = boxed_list();
        info.append(&realtime_row);
        info.append(&definitions);
        info.append(&last_scan);
        let idle = column();
        for w in [
            hero_icon.upcast_ref::<gtk::Widget>(),
            hero_title.upcast_ref(),
            hero_subtitle.upcast_ref(),
            scan_buttons.upcast_ref(),
            info.upcast_ref(),
        ] {
            idle.append(w);
        }

        // Home: scanning
        let progress_title = label("", &["title-2"]);
        let progress_bar = gtk::ProgressBar::new();
        let progress_file = gtk::Label::builder()
            .css_classes(["caption", "dim-label"])
            .ellipsize(gtk::pango::EllipsizeMode::Middle)
            .build();
        let progress_counts = label("", &["numeric"]);
        let stop = button("Cancel", &["pill"]);
        let scanning = column();
        scanning.set_valign(gtk::Align::Center);
        for w in [
            progress_title.upcast_ref::<gtk::Widget>(),
            progress_bar.upcast_ref(),
            progress_file.upcast_ref(),
            progress_counts.upcast_ref(),
            stop.upcast_ref(),
        ] {
            scanning.append(w);
        }

        // Home: results
        let result_icon = gtk::Image::builder()
            .css_classes(["hero-icon"])
            .halign(gtk::Align::Center)
            .build();
        let result_title = label("", &["title-1"]);
        let result_subtitle = label("", &["dim-label"]);
        let threat_list = boxed_list();
        let quarantine_all = button("Quarantine All", &["pill", "destructive-action"]);
        let done = button("Done", &["pill"]);
        let actions = gtk::Box::builder().spacing(12).halign(gtk::Align::Center).build();
        actions.append(&quarantine_all);
        actions.append(&done);
        let results = column();
        for w in [
            result_icon.upcast_ref::<gtk::Widget>(),
            result_title.upcast_ref(),
            result_subtitle.upcast_ref(),
            threat_list.upcast_ref(),
            actions.upcast_ref(),
        ] {
            results.append(w);
        }

        let home = gtk::Stack::builder()
            .transition_type(gtk::StackTransitionType::Crossfade)
            .build();
        home.add_named(&scrolled(&idle), Some("idle"));
        home.add_named(&scrolled(&scanning), Some("scanning"));
        home.add_named(&scrolled(&results), Some("results"));

        let quarantine_list = boxed_list();
        let quarantine_page = list_page(
            "security-high-symbolic",
            "Quarantine is empty",
            "Isolated files appear here.",
            &quarantine_list,
            None,
        );
        let history_list = boxed_list();
        let clear_button = button("Clear History", &["pill"]);
        let history_page = list_page(
            "document-open-recent-symbolic",
            "No scans yet",
            "Finished scans are listed here.",
            &history_list,
            Some(&clear_button),
        );

        let stack = adw::ViewStack::new();
        stack.add_titled_with_icon(&home, Some("home"), "Protection", "security-high-symbolic");
        stack.add_titled_with_icon(&quarantine_page, Some("quarantine"), "Quarantine", "changes-prevent-symbolic");
        stack.add_titled_with_icon(&history_page, Some("history"), "History", "document-open-recent-symbolic");

        let switcher = adw::ViewSwitcher::builder()
            .stack(&stack)
            .policy(adw::ViewSwitcherPolicy::Wide)
            .build();
        let header = adw::HeaderBar::builder().title_widget(&switcher).build();
        let menu = gio::Menu::new();
        menu.append(Some("Preferences"), Some("app.preferences"));
        menu.append(Some("About SnatchAV"), Some("app.about"));
        menu.append(Some("Quit"), Some("app.quit"));
        header.pack_end(&gtk::MenuButton::builder().icon_name("open-menu-symbolic").menu_model(&menu).primary(true).build());

        let toasts = adw::ToastOverlay::new();
        toasts.set_child(Some(&stack));
        let view = adw::ToolbarView::new();
        view.add_top_bar(&header);
        view.set_content(Some(&toasts));

        let window = adw::ApplicationWindow::builder()
            .application(app)
            .title("SnatchAV")
            .default_width(720)
            .default_height(660)
            .width_request(460)
            .height_request(400)
            .content(&view)
            .build();

        let (tray_tx, tray_rx) = async_channel::unbounded();
        let tray = Agent::spawn(tray_tx);

        let ui = Rc::new(Self {
            app: app.clone(),
            window,
            toasts,
            stack,
            home,
            hero_icon,
            hero_title,
            hero_subtitle,
            scan_buttons,
            realtime_row,
            definitions,
            update_button,
            last_scan,
            progress_title,
            progress_bar,
            progress_file,
            progress_counts,
            result_icon,
            result_title,
            result_subtitle,
            threat_list,
            quarantine_all,
            quarantine_page,
            quarantine_list,
            history_page,
            history_list,
            config: RefCell::new(Config::load()),
            quarantine: Quarantine::new(),
            queue: RefCell::default(),
            cancel: RefCell::default(),
            pending: RefCell::default(),
            available: Cell::new(false),
            monitor: RefCell::default(),
            watching: Cell::default(),
            service: Cell::default(),
            alert: Cell::default(),
            tray,
            _hold: app.hold(),
        });

        let this = ui.clone();
        quick.connect_clicked(move |_| this.quick_scan());
        let this = ui.clone();
        full.connect_clicked(move |_| this.enqueue("Full scan", vec!["/".into()]));
        let this = ui.clone();
        custom.connect_clicked(move |_| this.choose_folder());
        let this = ui.clone();
        stop.connect_clicked(move |_| this.stop());
        let this = ui.clone();
        done.connect_clicked(move |_| {
            let left = this.pending.borrow().len() as u64;
            if left == 0 {
                this.dismiss_results();
                return;
            }
            this.confirm(
                &format!("Leave {} in place?", plural(left, "threat")),
                "Flagged files that are not quarantined stay where they are, and SnatchAV will not keep a list of them.",
                "Leave",
                |this| this.dismiss_results(),
            );
        });
        let this = ui.clone();
        ui.quarantine_all.connect_clicked(move |_| this.quarantine_pending());
        let this = ui.clone();
        ui.update_button.connect_clicked(move |_| this.update_definitions());
        let this = ui.clone();
        clear_button.connect_clicked(move |_| {
            this.report(store::clear_history());
            this.refresh_history();
            this.refresh_status();
        });

        let this = ui.clone();
        ui.window.connect_close_request(move |w| {
            // Only hide if the tray can bring us back, or protection must keep
            // running (launching the app again reopens the window).
            let tray_ok = this.tray.as_ref().is_some_and(Agent::visible);
            let config = this.config.borrow().clone();
            if config.realtime || (tray_ok && config.close_to_tray) {
                w.set_visible(false);
                glib::Propagation::Stop
            } else {
                this.request_quit();
                glib::Propagation::Stop
            }
        });

        ui.add_action("preferences", Self::preferences);
        ui.add_action("about", Self::about);
        ui.add_action("quit", |this| this.request_quit());
        ui.add_action("show", |this| this.present());
        app.set_accels_for_action("app.quit", &["<Control>q"]);
        app.set_accels_for_action("app.preferences", &["<Control>comma"]);

        let this = ui.clone();
        glib::spawn_future_local(async move {
            while let Ok(command) = tray_rx.recv().await {
                match command {
                    Command::Open => this.present(),
                    Command::QuickScan => {
                        this.present();
                        this.quick_scan();
                    }
                    Command::ScanFolder => {
                        this.present();
                        this.choose_folder();
                    }
                    Command::Quit => this.request_quit(),
                }
            }
        });

        ui.realtime_row.set_active(ui.config.borrow().realtime);
        let this = ui.clone();
        ui.realtime_row.connect_active_notify(move |r| this.set_realtime(r.is_active()));
        if ui.config.borrow().realtime {
            ui.start_monitor();
        }

        ui.home.set_visible_child_name("idle");
        ui.available.set(engine::installed());
        ui.refresh_status();
        ui.refresh_quarantine();
        ui.refresh_history();
        ui
    }

    fn add_action(self: &Rc<Self>, name: &str, run: impl Fn(&Rc<Self>) + 'static) {
        let action = gio::SimpleAction::new(name, None);
        let this = self.clone();
        action.connect_activate(move |_, _| run(&this));
        self.app.add_action(&action);
    }

    pub fn present(&self) {
        // ClamAV may have been installed since we started.
        if !self.available.get() && engine::installed() {
            self.available.set(true);
            self.refresh_status();
        }
        self.window.present();
        if self.alert.replace(false) {
            self.update_tray();
        }
    }

    fn request_quit(self: &Rc<Self>) {
        if !self.config.borrow().realtime {
            self.quit();
            return;
        }
        self.window.present();
        self.confirm(
            "Quit SnatchAV?",
            "Real-time protection will stop until SnatchAV runs again.",
            "Quit",
            |this| this.quit(),
        );
    }

    fn update_tray(&self) {
        let status = if self.cancel.borrow().is_some() {
            Status::Scanning
        } else if self.alert.get() || !self.pending.borrow().is_empty() {
            Status::Threat
        } else if self.monitor.borrow().is_some() && self.service.get() == Some(true) {
            Status::Protected
        } else {
            Status::Idle
        };
        self.set_tray(status);
    }

    fn set_realtime(self: &Rc<Self>, on: bool) {
        self.config.borrow_mut().realtime = on;
        let saved = self.config.borrow().save();
        self.report(saved);
        if on {
            // Protection that vanishes at the next reboot would be a surprise.
            if self.report(set_autostart(true)) {
                self.toast("SnatchAV will now start at login");
            }
            self.start_monitor();
        } else {
            self.monitor.borrow_mut().take();
            self.service.set(None);
        }
        self.refresh_status();
        self.update_tray();
    }

    fn start_monitor(self: &Rc<Self>) {
        // Drop any previous monitor before starting another.
        self.monitor.borrow_mut().take();
        self.service.set(None);
        let (tx, rx) = async_channel::unbounded();
        let started = Monitor::start(
            watch_roots(&self.config.borrow().watched),
            [vec![self.quarantine.dir().to_path_buf()], self.exclusions()].concat(),
            self.quarantine.allow_list(),
            tx,
        );
        match started {
            Ok(monitor) => *self.monitor.borrow_mut() = Some(monitor),
            Err(e) => {
                self.toast(&format!("Real-time protection could not start: {e}"));
                return;
            }
        }
        let this = self.clone();
        // Ends by itself when the monitor is dropped and its senders go away.
        glib::spawn_future_local(async move {
            while let Ok(event) = rx.recv().await {
                match event {
                    realtime::Event::Watching { folders, limited } => {
                        this.watching.set((folders, limited));
                        this.refresh_protection_row();
                        continue;
                    }
                    realtime::Event::Service(up) => this.service.set(Some(up)),
                    realtime::Event::Detected(threat) => this.realtime_hit(threat),
                }
                this.refresh_status();
                this.update_tray();
            }
        });
    }

    fn realtime_hit(self: &Rc<Self>, threat: Threat) {
        let path = threat.path.to_string_lossy().into_owned();
        let (outcome, handled) = if !self.config.borrow().realtime_quarantine {
            ("left in place".to_string(), false)
        } else {
            match self.quarantine.add(&threat) {
                Ok(()) => ("quarantined".to_string(), true),
                Err(e) => (format!("could not quarantine: {e}"), false),
            }
        };
        self.alert.set(!handled || !self.window.is_active());
        self.report(store::add_history(Record {
            when: store::now(),
            kind: "Real-time".into(),
            scanned: 1,
            threats: 1,
            unreadable: 0,
            outcome: outcome.clone(),
            path: Some(path.clone()),
        }));
        self.refresh_history();
        self.refresh_quarantine();

        let title = format!("Threat detected: {}", threat.signature);
        self.toast(&title);
        let note = gio::Notification::new(&title);
        // Notification bodies may be rendered as markup.
        note.set_body(Some(&glib::markup_escape_text(&format!("{path}\n{outcome}"))));
        note.set_default_action("app.show");
        note.set_priority(gio::NotificationPriority::Urgent);
        self.app.send_notification(None, &note);
    }

    fn quit(&self) {
        self.queue.borrow_mut().clear();
        if let Some(cancel) = self.cancel.borrow().as_ref() {
            cancel.cancel();
        }
        self.app.quit();
    }

    fn toast(&self, text: &str) {
        let toast = adw::Toast::builder().title(glib::markup_escape_text(text)).build();
        self.toasts.add_toast(toast);
    }

    fn report<T>(&self, result: std::io::Result<T>) -> bool {
        match result {
            Ok(_) => true,
            Err(e) => {
                self.toast(&e.to_string());
                false
            }
        }
    }

    fn set_tray(&self, status: Status) {
        if let Some(tray) = &self.tray {
            tray.set_status(status);
        }
    }

    fn set_hero(image: &gtk::Image, icon: &str, class: &str) {
        image.set_icon_name(Some(icon));
        for old in ["success", "warning", "error"] {
            image.remove_css_class(old);
        }
        image.add_css_class(class);
    }

    fn refresh_status(&self) {
        let version = engine::version();
        self.available.set(version.is_some());
        let last = store::history().into_iter().find(|r| r.kind != "Real-time");
        let realtime_on = self.monitor.borrow().is_some();
        self.refresh_protection_row();

        self.last_scan.set_subtitle(&match &last {
            Some(r) => format!("{} · {} · {}", r.kind, when_text(r.when), r.outcome),
            None => "Never".into(),
        });

        let database = version.as_deref().and_then(|v| engine::describe_version(v).1);
        let automatic = engine::service_active("clamav-freshclam");
        self.definitions.set_subtitle(&match (&database, automatic) {
            (Some(db), true) => format!("{db} · updates automatically"),
            (Some(db), false) => db.clone(),
            (None, true) => "Downloading…".into(),
            (None, false) => "No definitions found".into(),
        });
        // freshclam refuses to run alongside its own service.
        self.update_button.set_visible(version.is_some() && !automatic);

        let (icon, class, title, subtitle) = if version.is_none() {
            ("dialog-warning-symbolic", "error", "ClamAV is not installed",
             "Install it with: sudo apt install clamav clamav-daemon clamdscan")
        } else if database.is_none() {
            ("dialog-warning-symbolic", "warning", "Definitions needed",
             "Download virus definitions before scanning.")
        } else if last.as_ref().is_some_and(|r| r.threats > 0) {
            ("security-low-symbolic", "warning", "Threats were found",
             "Scan again to make sure nothing is left behind.")
        } else if realtime_on && self.service.get() == Some(false) {
            ("dialog-warning-symbolic", "warning", "Protection paused",
             "Real-time protection needs the ClamAV service.")
        } else if realtime_on && self.service.get() == Some(true) {
            ("security-high-symbolic", "success", "Protected",
             "Real-time protection is on.")
        } else if last.is_none() {
            ("security-medium-symbolic", "warning", "Ready to scan",
             "Run a quick scan to check the usual places.")
        } else {
            ("security-high-symbolic", "success", "No threats found",
             "Your last scan did not detect anything.")
        };
        Self::set_hero(&self.hero_icon, icon, class);
        self.hero_title.set_label(title);
        self.hero_subtitle.set_label(subtitle);
        self.hero_subtitle.set_selectable(version.is_none());
        self.scan_buttons.set_sensitive(version.is_some());
    }

    fn refresh_protection_row(&self) {
        let realtime_on = self.monitor.borrow().is_some();
        let (folders, limited) = self.watching.get();
        let mut protection = match (realtime_on, self.service.get()) {
            (false, _) => "Scans new and changed files in your download and startup folders".to_string(),
            (true, None) => "Starting…".into(),
            (true, Some(false)) if !engine::daemon_client_installed() => {
                "Needs clamdscan: sudo apt install clamdscan".into()
            }
            (true, Some(false)) => "Waiting for the ClamAV service (clamav-daemon)".into(),
            (true, Some(true)) => format!("On · watching {}", plural(folders as u64, "folder")),
        };
        if realtime_on && limited {
            protection += " · watch limit reached, some subfolders are not covered";
        }
        if engine::service_active("clamav-clamonacc") {
            protection += " · system on-access scanning also active";
        }
        self.realtime_row.set_subtitle(&protection);
    }

    fn refresh_history(&self) {
        clear(&self.history_list);
        let records = store::history();
        for r in &records {
            let mut detail = format!(
                "{} · {} scanned · {}",
                when_text(r.when),
                plural(r.scanned, "file"),
                plural(r.threats, "threat")
            );
            if r.unreadable > 0 {
                detail += &format!(" · {} not scanned", r.unreadable);
            }
            let detail = match &r.path {
                Some(path) => format!("{} · {path}", when_text(r.when)),
                None => detail,
            };
            let entry = row(&format!("{} — {}", r.kind, r.outcome), &detail);
            let icon = if r.threats > 0 {
                "security-low-symbolic"
            } else if r.outcome == "completed" {
                "security-high-symbolic"
            } else {
                "dialog-warning-symbolic"
            };
            entry.add_prefix(&gtk::Image::from_icon_name(icon));
            self.history_list.append(&entry);
        }
        self.history_page.set_visible_child_name(if records.is_empty() { "empty" } else { "list" });
    }

    fn refresh_quarantine(self: &Rc<Self>) {
        clear(&self.quarantine_list);
        let items = self.quarantine.items();
        for item in &items {
            let path = item.original();
            let entry = row(
                &path.to_string_lossy(),
                &format!("{} · {}", item.signature, when_text(item.when)),
            );
            let restore = button("Restore", &["flat"]);
            let delete = button("Delete", &["flat", "destructive-action"]);
            entry.add_suffix(&restore);
            entry.add_suffix(&delete);
            self.quarantine_list.append(&entry);

            let (this, it) = (self.clone(), item.clone());
            restore.connect_clicked(move |_| {
                let item = it.clone();
                this.confirm(
                    "Restore this file?",
                    &format!("{}\n\nIt was flagged as {}. Only restore it if you are sure it is safe.", item.original().display(), item.signature),
                    "Restore",
                    move |this| {
                        if this.report(this.quarantine.restore(&item)) {
                            this.toast("File restored");
                        }
                        this.refresh_quarantine();
                    },
                );
            });
            let (this, it) = (self.clone(), item.clone());
            delete.connect_clicked(move |_| {
                let item = it.clone();
                this.confirm(
                    "Delete permanently?",
                    &format!("{}\n\nThis cannot be undone.", item.original().display()),
                    "Delete",
                    move |this| {
                        this.report(this.quarantine.delete(&item));
                        this.refresh_quarantine();
                    },
                );
            });
        }
        self.quarantine_page.set_visible_child_name(if items.is_empty() { "empty" } else { "list" });
    }

    fn confirm(self: &Rc<Self>, heading: &str, body: &str, action: &str, run: impl Fn(&Rc<Self>) + 'static) {
        let dialog = adw::AlertDialog::new(Some(heading), Some(body));
        dialog.add_responses(&[("cancel", "Cancel"), ("ok", action)]);
        dialog.set_response_appearance("ok", adw::ResponseAppearance::Destructive);
        dialog.set_close_response("cancel");
        let this = self.clone();
        dialog.connect_response(Some("ok"), move |_, _| run(&this));
        dialog.present(Some(&self.window));
    }

    fn choose_folder(self: &Rc<Self>) {
        let dialog = gtk::FileDialog::builder().title("Choose a folder to scan").build();
        let this = self.clone();
        dialog.select_folder(Some(&self.window), gio::Cancellable::NONE, move |result| {
            if let Some(path) = result.ok().and_then(|f| f.path()) {
                this.enqueue("Custom scan", vec![path]);
            }
        });
    }

    pub fn quick_scan(self: &Rc<Self>) {
        self.enqueue("Quick scan", quick_roots());
    }

    pub fn scan_paths(self: &Rc<Self>, paths: Vec<PathBuf>) {
        self.enqueue("Custom scan", paths);
    }

    fn enqueue(self: &Rc<Self>, kind: &'static str, roots: Vec<PathBuf>) {
        self.stack.set_visible_child_name("home");
        if !self.available.get() {
            self.available.set(engine::installed());
        }
        if !self.available.get() {
            self.refresh_status();
            self.toast("ClamAV is not installed");
            return;
        }
        self.queue.borrow_mut().push_back(Job { kind, roots });
        if self.cancel.borrow().is_some() {
            self.toast("Added to the scan queue");
        } else {
            self.next_job();
        }
    }

    fn stop(&self) {
        self.queue.borrow_mut().clear();
        if let Some(cancel) = self.cancel.borrow().as_ref() {
            cancel.cancel();
            self.progress_title.set_label("Stopping…");
        }
    }

    fn next_job(self: &Rc<Self>) {
        let Some(job) = self.queue.borrow_mut().pop_front() else {
            return;
        };
        let cancel = Cancel::default();
        *self.cancel.borrow_mut() = Some(cancel.clone());
        // Unhandled threats from an earlier queued scan stay in the list.
        if self.pending.borrow().is_empty() {
            clear(&self.threat_list);
        }

        self.progress_title.set_label(job.kind);
        self.progress_bar.set_fraction(0.0);
        self.progress_file.set_label("");
        self.progress_counts.set_label("Preparing…");
        self.home.set_visible_child_name("scanning");
        self.set_tray(Status::Scanning);

        let mut excluded: Vec<PathBuf> = vec![self.quarantine.dir().to_path_buf()];
        excluded.extend(["/proc", "/sys", "/dev"].map(PathBuf::from));
        // Runtime and snap mounts are skipped unless asked for directly.
        for dir in ["/run", "/snap"] {
            if !job.roots.iter().any(|r| r.starts_with(dir)) {
                excluded.push(dir.into());
            }
        }
        let include_hidden = self.config.borrow().scan_hidden;
        // Picking an excluded item itself (or something inside it) still scans it.
        excluded.extend(self.exclusions().into_iter().filter(|e| {
            !job.roots.iter().any(|r| std::fs::canonicalize(r).is_ok_and(|r| r.starts_with(e)))
        }));
        let request = Request { roots: job.roots, excluded, include_hidden, require_daemon: false };

        let (tx, rx) = async_channel::bounded(256);
        std::thread::spawn(move || engine::scan(request, cancel, tx));

        let this = self.clone();
        let kind = job.kind;
        glib::spawn_future_local(async move {
            while let Ok(event) = rx.recv().await {
                match event {
                    Event::Counting(n) => this.progress_counts.set_label(&format!("Found {}…", plural(n, "file"))),
                    Event::Loading => {
                        this.progress_counts.set_label("Loading virus definitions…");
                        this.pulse_until_progress();
                    }
                    Event::Progress { done, total, current } => {
                        this.progress_bar.set_fraction(done as f64 / total.max(1) as f64);
                        this.progress_file.set_label(&current.to_string_lossy());
                        this.progress_counts.set_label(&format!("{done} of {total} files"));
                    }
                    Event::Threat(threat) => this.add_threat(threat),
                    Event::Finished(summary) => this.finish(kind, summary),
                }
            }
        });
    }

    fn pulse_until_progress(self: &Rc<Self>) {
        let this = self.clone();
        glib::timeout_add_local(std::time::Duration::from_millis(120), move || {
            let loading = this.cancel.borrow().is_some()
                && this.progress_counts.label().starts_with("Loading");
            if loading {
                this.progress_bar.pulse();
                glib::ControlFlow::Continue
            } else {
                glib::ControlFlow::Break
            }
        });
    }

    fn add_threat(self: &Rc<Self>, threat: Threat) {
        let entry = row(&threat.path.to_string_lossy(), &threat.signature);
        entry.add_prefix(&gtk::Image::from_icon_name("dialog-warning-symbolic"));
        self.threat_list.append(&entry);
        if self.config.borrow().auto_quarantine {
            match self.quarantine.add(&threat) {
                Ok(()) => entry.set_subtitle(&format!("{} · quarantined", threat.signature)),
                Err(e) => {
                    entry.set_subtitle(&format!("{} · could not quarantine: {e}", threat.signature));
                    self.pending.borrow_mut().push((threat, entry));
                }
            }
            self.refresh_quarantine();
        } else {
            self.pending.borrow_mut().push((threat, entry));
        }
    }

    fn dismiss_results(&self) {
        self.pending.borrow_mut().clear();
        self.update_tray();
        self.home.set_visible_child_name("idle");
        self.refresh_status();
    }

    fn quarantine_pending(self: &Rc<Self>) {
        let pending = std::mem::take(&mut *self.pending.borrow_mut());
        let mut failed = Vec::new();
        for (threat, entry) in pending {
            match self.quarantine.add(&threat) {
                Ok(()) => entry.set_subtitle(&format!("{} · quarantined", threat.signature)),
                Err(e) => {
                    entry.set_subtitle(&format!("{} · could not quarantine: {e}", threat.signature));
                    failed.push((threat, entry));
                }
            }
        }
        self.quarantine_all.set_visible(!failed.is_empty());
        *self.pending.borrow_mut() = failed;
        self.update_tray();
        self.refresh_quarantine();
    }

    fn finish(self: &Rc<Self>, kind: &str, s: Summary) {
        *self.cancel.borrow_mut() = None;
        let threats = s.threats.len() as u64;
        let outcome = if s.cancelled {
            "cancelled"
        } else if s.error.is_some() {
            "failed"
        } else {
            "completed"
        };
        self.report(store::add_history(Record {
            when: store::now(),
            kind: kind.into(),
            scanned: s.scanned,
            threats,
            unreadable: s.unreadable,
            outcome: outcome.into(),
            path: None,
        }));

        let (icon, class, title) = if threats > 0 {
            ("security-low-symbolic", "error", format!("{} found", plural(threats, "threat")))
        } else if s.error.is_some() {
            ("dialog-warning-symbolic", "error", "Scan failed".into())
        } else if s.cancelled {
            ("dialog-warning-symbolic", "warning", "Scan cancelled".into())
        } else if s.scanned == 0 {
            ("dialog-warning-symbolic", "warning", "Nothing was scanned".into())
        } else {
            ("security-high-symbolic", "success", "No threats found".into())
        };
        Self::set_hero(&self.result_icon, icon, class);
        self.result_title.set_label(&title);

        let mut detail = format!("{} scanned in {}m {:02}s", plural(s.scanned, "file"), s.seconds / 60, s.seconds % 60);
        if s.unreadable > 0 {
            detail += &format!("\n{} could not be read and were not scanned", plural(s.unreadable, "item"));
        }
        if let Some(error) = &s.error {
            detail += &format!("\n{error}");
        }
        self.result_subtitle.set_label(&detail);
        let has_pending = !self.pending.borrow().is_empty();
        self.threat_list.set_visible(self.threat_list.first_child().is_some());
        self.quarantine_all.set_visible(has_pending);

        self.refresh_history();
        self.refresh_status();
        self.update_tray();
        self.home.set_visible_child_name("results");

        if !self.window.is_active() {
            let note = gio::Notification::new(&title);
            note.set_body(Some(&format!("{kind}: {detail}")));
            note.set_default_action("app.show");
            if threats > 0 {
                note.set_priority(gio::NotificationPriority::Urgent);
            }
            self.app.send_notification(Some("scan"), &note);
        }
        self.next_job();
    }

    fn update_definitions(self: &Rc<Self>) {
        self.update_button.set_sensitive(false);
        self.update_button.set_label("Updating…");
        let (tx, rx) = async_channel::bounded(1);
        std::thread::spawn(move || tx.send_blocking(engine::update_definitions()));
        let this = self.clone();
        glib::spawn_future_local(async move {
            if let Ok(result) = rx.recv().await {
                match result {
                    Ok(()) => this.toast("Virus definitions are up to date"),
                    Err(e) => this.toast(&e),
                }
                this.update_button.set_label("Update");
                this.update_button.set_sensitive(true);
                this.refresh_status();
            }
        });
    }

    fn preferences(self: &Rc<Self>) {
        let dialog = adw::PreferencesDialog::new();
        let page = adw::PreferencesPage::new();
        let group = adw::PreferencesGroup::new();
        let config = self.config.borrow().clone();

        let switch = |title: &str, subtitle: &str, active: bool| {
            let row = adw::SwitchRow::builder().title(title).subtitle(subtitle).active(active).build();
            group.add(&row);
            row
        };
        let tray = switch("Keep running in the tray", "Closing the window leaves SnatchAV running", config.close_to_tray);
        let login = switch("Start at login", "Start quietly in the system tray", Path::new(&autostart_file()).exists());
        let auto = switch("Quarantine automatically", "Isolate threats as soon as they are found", config.auto_quarantine);
        let hidden = switch("Scan hidden files", "Include files and folders starting with a dot", config.scan_hidden);

        let bind = |row: &adw::SwitchRow, set: fn(&mut Config, bool)| {
            let this = self.clone();
            row.connect_active_notify(move |r| {
                set(&mut this.config.borrow_mut(), r.is_active());
                let saved = this.config.borrow().save();
                this.report(saved);
            });
        };
        bind(&tray, |c, v| c.close_to_tray = v);
        bind(&auto, |c, v| c.auto_quarantine = v);
        bind(&hidden, |c, v| c.scan_hidden = v);
        let this = self.clone();
        login.connect_active_notify(move |r| {
            this.report(set_autostart(r.is_active()));
        });

        page.add(&group);

        let protection = adw::PreferencesGroup::builder()
            .title("Real-time protection")
            .description("Downloads, Desktop, ~/.local/bin and autostart are always watched. Files are checked after they are written; access is not blocked.")
            .build();
        let quarantine_hits = adw::SwitchRow::builder()
            .title("Quarantine detected files")
            .subtitle("When off, you are only notified")
            .active(config.realtime_quarantine)
            .build();
        bind(&quarantine_hits, |c, v| c.realtime_quarantine = v);
        protection.add(&quarantine_hits);
        let watched: PathField = |c| &mut c.watched;
        self.path_rows(&protection, &config.watched, watched);
        protection.add(&self.add_path_button(&dialog, "Watch another folder…", true, watched));
        page.add(&protection);

        let exclusions = adw::PreferencesGroup::builder()
            .title("Exclusions")
            .description("Skipped by scans and real-time protection. Choosing an excluded item to scan still scans it.")
            .build();
        let excluded: PathField = |c| &mut c.excluded;
        self.path_rows(&exclusions, &config.excluded, excluded);
        exclusions.add(&self.add_path_button(&dialog, "Exclude a folder…", true, excluded));
        exclusions.add(&self.add_path_button(&dialog, "Exclude a file…", false, excluded));
        page.add(&exclusions);
        dialog.add(&page);
        dialog.present(Some(&self.window));
    }

    /// The user's exclusions, resolved the same way scanned paths are.
    fn exclusions(&self) -> Vec<PathBuf> {
        self.config
            .borrow()
            .excluded
            .iter()
            .map(|p| std::fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
            .collect()
    }

    fn apply_paths(self: &Rc<Self>) {
        let saved = self.config.borrow().save();
        self.report(saved);
        if self.config.borrow().realtime {
            self.start_monitor();
        }
    }

    fn path_rows(self: &Rc<Self>, group: &adw::PreferencesGroup, paths: &[PathBuf], field: PathField) {
        for path in paths {
            let entry = row(&path.to_string_lossy(), "");
            let remove = button("Remove", &["flat"]);
            entry.add_suffix(&remove);
            group.add(&entry);
            let (this, path, group) = (self.clone(), path.clone(), group.clone());
            remove.connect_clicked(move |_| {
                field(&mut this.config.borrow_mut()).retain(|p| *p != path);
                this.apply_paths();
                group.remove(&entry);
            });
        }
    }

    fn add_path_button(
        self: &Rc<Self>,
        prefs: &adw::PreferencesDialog,
        text: &str,
        folder: bool,
        field: PathField,
    ) -> gtk::Button {
        let add = button(text, &["flat"]);
        let (this, prefs) = (self.clone(), prefs.clone());
        add.connect_clicked(move |_| {
            // Reopened afterwards so the list shows the new entry.
            prefs.close();
            let chooser = gtk::FileDialog::builder().title(if folder { "Choose a folder" } else { "Choose a file" }).build();
            let this = this.clone();
            let window = this.window.clone();
            let done = move |result: Result<gio::File, glib::Error>| {
                if let Some(path) = result.ok().and_then(|f| f.path()) {
                    if !field(&mut this.config.borrow_mut()).contains(&path) {
                        field(&mut this.config.borrow_mut()).push(path);
                        this.apply_paths();
                    }
                }
                this.preferences();
            };
            if folder {
                chooser.select_folder(Some(&window), gio::Cancellable::NONE, done);
            } else {
                chooser.open(Some(&window), gio::Cancellable::NONE, done);
            }
        });
        add
    }

    fn about(self: &Rc<Self>) {
        let version = engine::version().map(|v| engine::describe_version(&v).0);
        adw::AboutDialog::builder()
            .application_name("SnatchAV")
            .application_icon(crate::APP_ID)
            .version(env!("CARGO_PKG_VERSION"))
            .comments(format!(
                "A desktop frontend for ClamAV.\nEngine: {}",
                version.as_deref().unwrap_or("not installed")
            ))
            .build()
            .present(Some(&self.window));
    }
}

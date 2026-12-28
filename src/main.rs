mod brand;
mod engine;
mod limits;
mod realtime;
mod store;
mod tray;
mod ui;
mod updates;

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;

use adw::prelude::*;
use gtk::{gio, glib};

pub const APP_ID: &str = "app.snatchav.SnatchAV";

fn main() -> glib::ExitCode {
    // Runs as root via pkexec, so handle it before any GTK or user settings.
    let args: Vec<String> = std::env::args().collect();
    let as_root = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        [_, "--apply-clamd-limits", file, scan] => Some(limits::apply_as_root(file, scan)),
        [_, "--set-definition-updates", checks] => Some(updates::apply_as_root(checks)),
        _ => None,
    };
    if let Some(result) = as_root {
        return match result {
            Ok(()) => glib::ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                glib::ExitCode::FAILURE
            }
        };
    }

    let app = adw::Application::builder()
        .application_id(APP_ID)
        .flags(gio::ApplicationFlags::HANDLES_COMMAND_LINE)
        .build();

    for (name, help) in [
        ("background", "Start in the system tray without opening a window"),
        ("quick-scan", "Run a quick scan"),
        ("scan", "Scan the files and folders given as arguments"),
    ] {
        app.add_main_option(name, 0.into(), glib::OptionFlags::NONE, glib::OptionArg::None, help, None);
    }
    app.add_main_option(
        glib::OPTION_REMAINING,
        0.into(),
        glib::OptionFlags::NONE,
        glib::OptionArg::FilenameArray,
        "",
        Some("[PATH…]"),
    );

    let ui: Rc<RefCell<Option<Rc<ui::Ui>>>> = Rc::default();

    app.connect_command_line(move |app, cmd| {
        let options = cmd.options_dict();
        let existing = ui.borrow().clone();
        let first = existing.is_none();
        let ui = existing.unwrap_or_else(|| {
            let new = ui::Ui::new(app);
            *ui.borrow_mut() = Some(new.clone());
            new
        });

        let paths: Vec<PathBuf> = options
            .lookup_value(glib::OPTION_REMAINING, None)
            .and_then(|v| v.get::<Vec<PathBuf>>())
            .unwrap_or_default()
            .into_iter()
            // Relative paths belong to the caller's directory, not ours.
            .map(|p| match cmd.cwd() {
                Some(cwd) if p.is_relative() => cwd.join(p),
                _ => p,
            })
            .collect();

        let background = options.contains("background");
        if !(background && first) {
            ui.present();
        }
        if options.contains("quick-scan") {
            ui.quick_scan();
        } else if !paths.is_empty() {
            ui.scan_paths(paths);
        }
        0.into()
    });

    app.run()
}

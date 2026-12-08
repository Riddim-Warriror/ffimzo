//! WO36a evidence probe — a temporary example.
//!
//! Built with `cargo run -p ffimzo-gui --example wo36a_probe` and then removed
//! from the tree, so it is not part of the committed crate. It prints the *real*
//! behaviour of the settings store and the per-operation cancellability matrix,
//! so the evidence log is the store's own output rather than a hand-written
//! summary. The source is kept at
//! `docs/security/evidence/wo36a/settings_probe.rs` for reproduction.

use ffimzo_gui::logic::{PaneId, Theme, CANCELLABILITY};
use ffimzo_gui::settings::{GuiSettings, SettingsStore};

fn main() {
    println!("=== per-operation cancellability matrix (logic::CANCELLABILITY) ===");
    for row in CANCELLABILITY {
        println!(
            "{:?}\tcancellable={}\tboundary={}\toutcome={}",
            row.operation, row.cancellable, row.boundary, row.outcome
        );
    }

    let dir = std::env::temp_dir().join(format!("ffimzo-wo36a-probe-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    println!();
    println!("=== settings store: round trip ===");
    let path = dir.join("ffimzo").join("settings.conf");
    let store = SettingsStore::at(path.clone());
    let first = store.load();
    println!("first load: source={:?}", first.source);
    println!("first load: note={:?}", first.note);
    println!("first load: settings={:?}", first.settings);

    let changed = GuiSettings {
        theme: Theme::Light,
        ui_scale: 1.25,
        last_pane: PaneId::Shredder,
        reduced_motion: true,
    };
    store.save(&changed).expect("save into a fresh temp dir");
    println!("after save, {} contains:", path.display());
    print!("{}", std::fs::read_to_string(&path).unwrap());
    let reloaded = store.load();
    println!(
        "reload: source={:?} matches_saved={}",
        reloaded.source,
        reloaded.settings == changed
    );

    println!();
    println!("=== settings store: corrupt file ===");
    let cpath = dir.join("corrupt").join("settings.conf");
    std::fs::create_dir_all(cpath.parent().unwrap()).unwrap();
    let garbage: &[u8] = b"version 1\nthis is not a settings file \x01\x02\n";
    std::fs::write(&cpath, garbage).unwrap();
    let cstore = SettingsStore::at(cpath.clone());
    let loaded = cstore.load();
    println!("corrupt load: source={:?}", loaded.source);
    println!("corrupt load: note={:?}", loaded.note);
    println!(
        "corrupt load: preserved copy exists={} bytes_preserved={} bytes_identical={}",
        cstore.corrupt_path().exists(),
        std::fs::read(cstore.corrupt_path())
            .map(|b| b.len())
            .unwrap_or(0),
        std::fs::read(cstore.corrupt_path())
            .map(|b| b == garbage)
            .unwrap_or(false)
    );

    println!();
    println!("=== settings store: unwritable location ===");
    let blocker = dir.join("blocker");
    std::fs::write(&blocker, b"not a directory").unwrap();
    let ustore = SettingsStore::at(blocker.join("settings.conf"));
    let uloaded = ustore.load();
    println!("unwritable load: source={:?}", uloaded.source);
    println!("unwritable load: note={:?}", uloaded.note);
    match ustore.save(&changed) {
        Ok(()) => println!("unwritable save: unexpectedly returned Ok"),
        Err(e) => {
            println!("unwritable save: returned Err({e}) — the app keeps its in-memory values")
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}

//! Output for people: short, calm, in the app's words (SPEC §12). Everything
//! here renders the same [`crate::views`] documents the JSON uses, so the two
//! can't drift apart. Third-party text is stripped of control characters
//! before it reaches a terminal.

use std::fmt::Write as _;

use crate::views::{
    CategoryJson, DepotData, DeviceJson, DeviceStatus, EntryJson, EntryKindJson, HistoryData,
    InstallData, InstallEventJson, NotifyData, OutcomeJson, PlanItemJson, RestorePointState,
    ResultOutcomeJson, ScanData, UndoData, UpdatesData,
};

/// Removes control characters (escape sequences, newlines), Unicode
/// bidirectional controls and other invisible formatting characters
/// ([`detent_core::is_invisible`]) from third-party text, and turns line and
/// paragraph separators into spaces, so it can't move the cursor, fake
/// lines, hide text or reorder what a terminal shows (a device name with
/// U+202E could make `Malware` read as something else).
#[must_use]
pub fn clean(s: &str) -> String {
    s.chars()
        .filter(|&c| !c.is_control() && !detent_core::is_invisible(c))
        .map(|c| {
            if matches!(c, '\u{2028}' | '\u{2029}') {
                ' '
            } else {
                c
            }
        })
        .collect()
}

/// `N MB`, `N.N GB`, `<1 MB` (decimal, like the app); `–` when unknown (0:
/// the source didn't say, or it is already downloaded).
#[must_use]
pub fn size(bytes: u64) -> String {
    const MB: u64 = 1_000_000;
    const GB: u64 = 1_000_000_000;
    if bytes == 0 {
        "\u{2013}".into()
    } else if bytes < MB {
        "<1 MB".into()
    } else if bytes < GB {
        format!("{} MB", (bytes + MB / 2) / MB)
    } else {
        let tenths = (bytes + GB / 20) / (GB / 10);
        format!("{}.{} GB", tenths / 10, tenths % 10)
    }
}

/// ` · 1.2 GB`, or nothing when no size is known.
fn total(bytes: u64) -> String {
    if bytes == 0 {
        String::new()
    } else {
        format!(" \u{b7} {}", size(bytes))
    }
}

/// `566.36.0.0` → `566.36`; keeps at least two parts.
#[must_use]
pub fn short_version(v: &str) -> String {
    let mut parts: Vec<&str> = v.split('.').collect();
    while parts.len() > 2 && parts.last() == Some(&"0") {
        parts.pop();
    }
    parts.join(".")
}

fn ver(v: Option<&String>) -> String {
    v.map_or_else(|| "none".into(), |v| short_version(v))
}

fn category_label(c: CategoryJson) -> &'static str {
    match c {
        CategoryJson::Display => "Display",
        CategoryJson::Network => "Network",
        CategoryJson::Audio => "Audio",
        CategoryJson::System => "System",
        CategoryJson::Storage => "Storage",
        CategoryJson::Usb => "USB",
        CategoryJson::Bluetooth => "Bluetooth",
        CategoryJson::Input => "Input",
        CategoryJson::Printers => "Printers",
        CategoryJson::Sensors => "Sensors",
        CategoryJson::Other => "Other",
    }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// Pads/truncates to `w` display chars.
fn col(s: &str, w: usize) -> String {
    let n = s.chars().count();
    if n > w {
        let mut t: String = s.chars().take(w.saturating_sub(1)).collect();
        t.push('…');
        t
    } else {
        format!("{s}{}", " ".repeat(w - n))
    }
}

/// `detent scan`.
#[must_use]
pub fn scan(d: &ScanData) -> String {
    let mut out = String::new();
    let mut last = None;
    for dev in &d.devices {
        if last != Some(dev.category) {
            if last.is_some() {
                out.push('\n');
            }
            let _ = writeln!(out, "{}", category_label(dev.category));
            last = Some(dev.category);
        }
        let _ = writeln!(
            out,
            "  {}  {}",
            col(&clean(&dev.name), 44),
            device_state(dev)
        );
    }
    if d.devices.is_empty() {
        out.push_str("No devices found.\n");
    }
    out
}

fn device_state(d: &DeviceJson) -> String {
    match (d.status, &d.driver) {
        (DeviceStatus::NeedsDriver, _) | (_, None) => "no driver".into(),
        (DeviceStatus::Problem, Some(drv)) => {
            format!(
                "{}  problem {}",
                ver(drv.version.as_ref()),
                d.problem_code.unwrap_or(0)
            )
        }
        (DeviceStatus::Ok, Some(drv)) => ver(drv.version.as_ref()),
    }
}

/// `detent updates`.
#[must_use]
pub fn updates(d: &UpdatesData) -> String {
    let mut out = String::new();
    for w in &d.warnings {
        let _ = writeln!(
            out,
            "Couldn't check {}: {}",
            source_label(w.source),
            clean(&w.message)
        );
    }
    if d.updates.is_empty() {
        out.push_str("Up to date.\n");
        return out;
    }
    let _ = writeln!(
        out,
        "{}{}\n",
        plural(d.updates.len(), "update", "updates"),
        total(d.total_bytes)
    );
    let mut last = None;
    for u in &d.updates {
        if last != Some(u.category) {
            if last.is_some() {
                out.push('\n');
            }
            let _ = writeln!(out, "{}", category_label(u.category));
            last = Some(u.category);
        }
        let to = u
            .version
            .as_deref()
            .map_or_else(|| "newer".into(), short_version);
        // An extension installs beside the device's driver: new, not a
        // change of that driver's version.
        let change = if u.reason == crate::views::OfferReasonJson::AddsExtension {
            format!("new extension {to}")
        } else {
            format!("{} → {to}", ver(u.installed_version.as_ref()))
        };
        let note = if u.in_install_all {
            ""
        } else {
            "  firmware, install by id"
        };
        let _ = writeln!(
            out,
            "  {}  {}  {:>7}  {}{note}",
            col(&clean(&u.device_name), 38),
            col(&change, 30),
            size(u.size_bytes),
            u.id
        );
    }
    out.push_str("\nInstall all: detent install --all\n");
    out
}

fn source_label(s: crate::views::SourceJson) -> &'static str {
    match s {
        crate::views::SourceJson::WindowsUpdate => "Windows Update",
        crate::views::SourceJson::Pack => "driver packs",
        crate::views::SourceJson::Catalog => "Microsoft Update Catalog",
        crate::views::SourceJson::Nvidia => "NVIDIA",
        crate::views::SourceJson::Depot => "driver server",
        crate::views::SourceJson::Upstream => "the vendor",
    }
}

/// `detent sources`: one line per source.
#[must_use]
pub fn sources(d: &crate::views::SourcesData) -> String {
    let mut out = String::new();
    for s in &d.sources {
        let _ = write!(
            out,
            "{:<3} {:<26} {}",
            if s.on { "on" } else { "off" },
            clean(&s.label),
            s.name
        );
        if let Some(n) = &s.note {
            let _ = write!(out, "  ({})", clean(n));
        } else if s.channel.as_deref() == Some("game_ready") {
            // Studio has a note.
            out.push_str("  (Game Ready drivers)");
        }
        out.push('\n');
    }
    out
}

/// `detent sources packs list | add | remove`.
#[must_use]
pub fn pack_folders(d: &crate::views::PackFoldersData) -> String {
    let mut out = String::new();
    for f in &d.folders {
        let _ = writeln!(
            out,
            "{:<12} {}",
            if f.approved {
                "approved"
            } else {
                "not approved"
            },
            clean(&f.path)
        );
    }
    if d.folders.is_empty() {
        out.push_str("No driver-pack folders.\n");
    } else {
        if d.folders.iter().any(|f| !f.approved) {
            out.push_str(
                "Detent won't install from a folder you haven't approved: \
                 `detent sources packs add <folder>` asks you.\n",
            );
        }
        if !d.on {
            out.push_str("Driver packs are off: `detent sources enable packs`.\n");
        }
    }
    for n in &d.notes {
        let _ = writeln!(out, "Note: {}", clean(n));
    }
    out
}

/// `detent ignored list | add | remove`.
#[must_use]
pub fn ignored(d: &crate::views::IgnoredData) -> String {
    if d.devices.is_empty() {
        return "No devices are ignored.\n".into();
    }
    d.devices.iter().map(|n| clean(n) + "\n").collect()
}

/// Which `detent depot` command printed [`DepotData`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DepotAction {
    Pair,
    Status,
    Unpair,
}

fn server_words(d: &DepotData) -> String {
    let url = d.url.as_deref().map(clean).unwrap_or_default();
    match d.name.as_deref().map(clean).filter(|n| !n.is_empty()) {
        Some(n) => format!("{n} ({url})"),
        None => url,
    }
}

/// `detent depot pair | status | unpair`.
#[must_use]
pub fn depot(d: &DepotData, action: DepotAction) -> String {
    let mut out = String::new();
    match action {
        DepotAction::Pair => {
            let _ = writeln!(out, "Paired with {}.", server_words(d));
            out.push_str(
                "Updates now come from Windows Update and this driver server. The catalog, \
                 NVIDIA, the vendors and driver packs are off; turn them back on in Settings \
                 or with `detent sources enable`.\n",
            );
            if d.notify {
                out.push_str("Detent will tell you when new drivers are ready.\n");
            }
        }
        DepotAction::Status if !d.paired => out.push_str("No driver server is paired.\n"),
        DepotAction::Status => {
            let _ = writeln!(out, "Driver server: {}", server_words(d));
            if let Some(id) = &d.device_id {
                let _ = writeln!(out, "This PC: {}", clean(id));
            }
            let _ = writeln!(
                out,
                "Notifications: {}",
                if d.notify { "on" } else { "off" }
            );
            match (d.reachable, &d.version) {
                (Some(true), Some(v)) => {
                    let _ = writeln!(out, "Reachable: yes (version {})", clean(v));
                }
                (Some(true), None) => out.push_str("Reachable: yes\n"),
                _ => out.push_str("Reachable: no\n"),
            }
        }
        DepotAction::Unpair => match &d.url {
            Some(u) => {
                let _ = writeln!(
                    out,
                    "Unpaired from {}. Your earlier source settings are back.",
                    clean(u)
                );
            }
            None => out.push_str("No driver server was paired.\n"),
        },
    }
    for n in &d.notes {
        let _ = writeln!(out, "Note: {}", clean(n));
    }
    out
}

/// `detent notify`.
#[must_use]
pub fn notify(d: &NotifyData) -> String {
    if let Some(on) = d.task_installed {
        return if on {
            "Detent will check for new drivers at logon and every 4 hours.\n".into()
        } else {
            "Detent no longer checks for new drivers on its own.\n".into()
        };
    }
    match (&d.message, d.checked) {
        (Some(m), _) => format!("{}\n", clean(m)),
        (None, true) => "No new drivers.\n".into(),
        (None, false) => "No driver server is paired, or notifications are off.\n".into(),
    }
}

/// `detent history`.
#[must_use]
pub fn history(d: &HistoryData) -> String {
    let mut out = String::new();
    if d.entries.is_empty() {
        out.push_str("Nothing changed yet.\n");
        return out;
    }
    for e in &d.entries {
        entry(&mut out, e);
    }
    if let Some(n) = d.last_undoable {
        let _ = writeln!(out, "\nUndo #{n}: detent undo");
    }
    out
}

fn entry(out: &mut String, e: &EntryJson) {
    let day = e.at.get(..10).unwrap_or(&e.at);
    match e.kind {
        EntryKindJson::Batch => {
            let installed = e
                .items
                .iter()
                .filter(|i| i.outcome == OutcomeJson::Installed)
                .count();
            let rp = match e.restore_point.as_ref().map(|r| r.status) {
                Some(RestorePointState::Created) => "restore point",
                Some(RestorePointState::Skipped) => "no restore point (skipped by Windows)",
                Some(RestorePointState::Failed) => "no restore point (failed)",
                Some(RestorePointState::NotRequested) | None => "no restore point",
            };
            let restart = if e.reboot_pending {
                " · restart needed"
            } else {
                ""
            };
            let _ = writeln!(
                out,
                "#{:<3} {day}  {} · {rp}{restart}",
                e.id,
                plural(installed, "driver", "drivers")
            );
        }
        EntryKindJson::Rollback => {
            let _ = writeln!(
                out,
                "#{:<3} {day}  Rolled back (undoes #{})",
                e.id,
                e.undoes.unwrap_or(0)
            );
        }
    }
    for i in &e.items {
        let from = ver(i.before.as_ref().and_then(|d| d.version.as_ref()));
        let to = ver(i.after.as_ref().and_then(|d| d.version.as_ref()));
        let what = match i.outcome {
            OutcomeJson::Installed | OutcomeJson::RolledBack => format!("{from} → {to}"),
            OutcomeJson::Failed | OutcomeJson::RollbackFailed => format!(
                "failed, still on {from}{}",
                i.message
                    .as_deref()
                    .map(|m| format!(": {}", clean(m)))
                    .unwrap_or_default()
            ),
            OutcomeJson::Cancelled => "cancelled".into(),
        };
        let _ = writeln!(out, "      {}  {what}", col(&clean(&i.device_name), 38));
    }
}

/// The line printed before the batch starts.
#[must_use]
pub fn plan_line(items: &[PlanItemJson], total_bytes: u64) -> String {
    format!(
        "Installing {}{}. Confirm in Detent's window.",
        plural(items.len(), "driver", "drivers"),
        total(total_bytes)
    )
}

/// Live progress for people (stderr). Keeps the names from the plan so item
/// events can say which driver they're about.
#[derive(Debug, Default)]
pub struct Progress {
    names: Vec<(String, String)>,
    /// A `\r` status line is showing and must be cleared before the next line.
    status_shown: bool,
    tty: bool,
}

impl Progress {
    /// `tty`: stderr is a terminal (then a single status line updates in place).
    #[must_use]
    pub fn new(tty: bool) -> Self {
        Self {
            tty,
            ..Self::default()
        }
    }

    fn name(&self, id: &str) -> String {
        self.names
            .iter()
            .find(|(i, _)| i == id)
            .map_or_else(|| id.to_owned(), |(_, n)| n.clone())
    }

    /// Text to write to stderr for `e` (may be empty).
    pub fn render(&mut self, e: &InstallEventJson) -> String {
        let line = match e {
            InstallEventJson::Plan {
                items, total_bytes, ..
            } => {
                self.names = items
                    .iter()
                    .map(|i| (i.id.clone(), clean(&i.device_name)))
                    .collect();
                Some(plan_line(items, *total_bytes))
            }
            InstallEventJson::RestorePoint(rp) => Some(match rp.status {
                RestorePointState::Created => "Restore point created.".to_owned(),
                RestorePointState::Skipped => {
                    "No restore point: Windows skipped it (one was made in the last 24 hours, or System Protection is off).".to_owned()
                }
                RestorePointState::Failed => format!(
                    "No restore point: {}",
                    clean(rp.reason.as_deref().unwrap_or("Windows couldn't create one."))
                ),
                RestorePointState::NotRequested => "No restore point (turned off).".to_owned(),
            }),
            InstallEventJson::Item {
                id, state, message, ..
            } => {
                use crate::views::ItemStateJson as S;
                let n = self.name(id);
                match state {
                    S::Installing => Some(format!("Installing {n}")),
                    S::Done => Some(format!("Installed {n}")),
                    S::Failed => Some(format!(
                        "{n} failed{}",
                        message
                            .as_deref()
                            .map(|m| format!(": {}", clean(m)))
                            .unwrap_or_default()
                    )),
                    S::Cancelled => Some(format!("{n} cancelled")),
                    S::Queued | S::Downloading | S::Verifying | S::Ready => None,
                }
            }
            InstallEventJson::Retrying { id } => Some(format!("Trying {} again", self.name(id))),
            InstallEventJson::Refused { id, reason } => Some(format!(
                "{}: {}",
                id.as_deref().map_or_else(|| "Batch".to_owned(), |i| self.name(i)),
                clean(reason)
            )),
            InstallEventJson::Progress {
                downloaded_bytes,
                total_bytes,
                eta_text,
                ..
            } => {
                if !self.tty {
                    return String::new();
                }
                self.status_shown = true;
                let eta = if eta_text.is_empty() {
                    String::new()
                } else {
                    format!(" · {eta_text}")
                };
                return format!(
                    "\r\x1b[2K{} of {}{eta}",
                    size(*downloaded_bytes),
                    size(*total_bytes)
                );
            }
        };
        let Some(line) = line else {
            return String::new();
        };
        let prefix = if std::mem::take(&mut self.status_shown) {
            "\r\x1b[2K"
        } else {
            ""
        };
        format!("{prefix}{line}\n")
    }

    /// Clears a leftover status line.
    pub fn finish(&mut self) -> String {
        if std::mem::take(&mut self.status_shown) {
            "\r\x1b[2K".into()
        } else {
            String::new()
        }
    }
}

/// `detent install` summary (stdout).
#[must_use]
pub fn installed(d: &InstallData) -> String {
    let s = d.summary;
    let mut out = String::new();
    let mut parts = Vec::new();
    if s.installed > 0 {
        parts.push(format!("{} installed", s.installed));
    }
    if s.failed > 0 {
        parts.push(format!("{} failed", s.failed));
    }
    if s.cancelled > 0 {
        parts.push(format!("{} cancelled", s.cancelled));
    }
    let _ = writeln!(out, "Done. {}.", parts.join(", "));
    for i in d
        .items
        .iter()
        .filter(|i| i.outcome == ResultOutcomeJson::Failed)
    {
        let _ = writeln!(
            out,
            "  {} failed, still on {}",
            clean(&i.device_name),
            ver(i.from_version.as_ref())
        );
    }
    if d.reboot_required {
        out.push_str("Restart to finish.\n");
    }
    out
}

/// `detent undo`.
#[must_use]
pub fn undone(d: &UndoData) -> String {
    let mut out = String::new();
    for i in &d.items {
        if i.succeeded {
            let to = i
                .driver
                .as_ref()
                .and_then(|d| d.version.as_deref())
                .map_or_else(
                    || " to the previous driver".into(),
                    |v| format!(" to {}", short_version(v)),
                );
            let _ = writeln!(out, "Rolled back {}{to}.", clean(&i.device_name));
        } else {
            let _ = writeln!(
                out,
                "Couldn't roll back {}: {}",
                clean(&i.device_name),
                clean(i.message.as_deref().unwrap_or("unknown error"))
            );
        }
    }
    if d.reboot_required {
        out.push_str("Restart to finish.\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_strips_controls_and_bidi_overrides() {
        assert_eq!(clean("a\x1b[2Jb\nc"), "a[2Jbc");
        assert_eq!(clean("evil\u{202E}gnp.exe"), "evilgnp.exe");
        assert_eq!(clean("x\u{2066}y\u{2069}\u{200F}"), "xy");
        assert_eq!(clean("Café – ™"), "Café – ™");
        assert_eq!(
            clean("Intel\u{2028}Wi\u{2060}-Fi\u{e0041}\u{3164}"),
            "Intel Wi-Fi"
        );
    }

    #[test]
    fn sizes_match_the_app() {
        assert_eq!(size(0), "\u{2013}", "unknown, never 0 B");
        assert_eq!(size(1), "<1 MB");
        assert_eq!(size(999_999), "<1 MB");
        assert_eq!(size(1_000_000), "1 MB");
        assert_eq!(size(38_000_000), "38 MB");
        assert_eq!(size(912_000_000), "912 MB");
        assert_eq!(size(999_400_000), "999 MB");
        assert_eq!(size(1_025_000_000), "1.0 GB");
        assert_eq!(size(1_960_000_000), "2.0 GB");
        assert_eq!(size(12_340_000_000), "12.3 GB");
    }

    #[test]
    fn no_updates_reads_up_to_date() {
        let d = UpdatesData {
            updates: vec![],
            total_bytes: 0,
            not_offered: vec![],
            warnings: vec![],
            total_updates: 0,
            ignored: vec![],
            age_seconds: 0,
        };
        assert_eq!(updates(&d), "Up to date.\n");
    }

    #[test]
    fn short_versions() {
        assert_eq!(short_version("566.36.0.0"), "566.36");
        assert_eq!(short_version("23.110.0.4"), "23.110.0.4");
        assert_eq!(short_version("10.0.0.0"), "10.0");
        assert_eq!(short_version("6.0.9733.1"), "6.0.9733.1");
    }

    #[test]
    fn clean_strips_terminal_escapes() {
        assert_eq!(clean("Evil\x1b[2J\r\nName"), "Evil[2JName");
    }

    #[test]
    fn columns_truncate_with_ellipsis() {
        assert_eq!(col("abc", 5), "abc  ");
        assert_eq!(col("abcdef", 4), "abc…");
    }

    #[test]
    fn progress_status_line_is_cleared_before_the_next_line() {
        let mut p = Progress::new(true);
        let s = p.render(&InstallEventJson::Progress {
            downloaded_bytes: 5_000_000,
            total_bytes: 10_000_000,
            eta_seconds: Some(30),
            eta_text: "<1 min".into(),
        });
        assert_eq!(s, "\r\x1b[2K5 MB of 10 MB · <1 min");
        let s = p.render(&InstallEventJson::Retrying { id: "x".into() });
        assert_eq!(s, "\r\x1b[2KTrying x again\n");
        assert_eq!(p.finish(), "");
        // Not a terminal: no status line at all.
        let mut p = Progress::new(false);
        assert_eq!(
            p.render(&InstallEventJson::Progress {
                downloaded_bytes: 1,
                total_bytes: 2,
                eta_seconds: None,
                eta_text: "–".into(),
            }),
            ""
        );
    }
}

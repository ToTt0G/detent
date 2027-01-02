//! Output for people: short, calm, in the app's words (SPEC §12). Everything
//! here renders the same [`crate::views`] documents the JSON uses, so the two
//! can't drift apart. Third-party text is stripped of control characters
//! before it reaches a terminal.

use std::fmt::Write as _;

use crate::{
    ops::SearchProgress,
    views::{
        CategoryJson, DepotData, DeviceJson, DeviceStatus, EntryJson, EntryKindJson, ExclusionJson,
        HistoryData, InstallData, InstallEventJson, NotifyData, OfferReasonJson, OutcomeJson,
        PlanData, PlanItemJson, RestorePointRuleJson, RestorePointState, ResultOutcomeJson,
        ScanData, UndoData, UpdatesData,
    },
};

/// Empties the terminal line the cursor is on.
pub const CLEAR_LINE: &str = "\r\x1b[2K";

/// The longest status line: one less than the narrowest usual terminal, so it
/// never wraps (a wrapped line can't be redrawn in place).
const STATUS_WIDTH: usize = 79;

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

/// The status line during a search: `Searching (2 of 6 done): NVIDIA,
/// Vendors…`. Names that don't fit are left out.
#[must_use]
pub fn searching(p: &SearchProgress) -> String {
    let mut line = format!("Searching ({} of {} done)", p.done, p.total);
    if let Some(detail) = &p.detail
        && p.waiting.len() <= 1
    {
        let extra = format!(": {detail}");
        if line.chars().count() + extra.chars().count() + 1 <= STATUS_WIDTH {
            line.push_str(&extra);
            line.push('…');
            return line;
        }
    }
    let mut sep = ": ";
    for name in &p.waiting {
        // One more for the ellipsis.
        if line.chars().count() + sep.len() + name.chars().count() + 1 > STATUS_WIDTH {
            break;
        }
        line.push_str(sep);
        line.push_str(name);
        sep = ", ";
    }
    line.push('…');
    line
}

/// `detent scan`. `only_problems`: it was asked for problems and nothing else.
#[must_use]
pub fn scan(d: &ScanData, only_problems: bool) -> String {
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
        let _ = match (d.total_devices, only_problems) {
            (0, _) => writeln!(out, "No devices found."),
            (n, true) => writeln!(out, "Every device works ({n} in all)."),
            (n, false) => writeln!(out, "No matching devices ({n} in all)."),
        };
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

/// `1.0 → 2.0`, or `new extension 2.0`: an extension installs beside the
/// device's driver, so it is not a change of that driver's version.
fn change(reason: OfferReasonJson, from: Option<&String>, to: Option<&str>) -> String {
    let to = to.map_or_else(|| "newer".into(), short_version);
    if reason == OfferReasonJson::AddsExtension {
        format!("new extension {to}")
    } else {
        format!("{} → {to}", ver(from))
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
        if d.total_updates == 0 {
            out.push_str("Up to date.\n");
        } else {
            let _ = writeln!(out, "No matching updates ({} in all).", d.total_updates);
        }
        out.push_str(&ignored_updates(d));
        return out;
    }
    let filtered = d.updates.len() < d.total_updates;
    let count = if filtered {
        format!("{} of {} updates", d.updates.len(), d.total_updates)
    } else {
        plural(d.updates.len(), "update", "updates")
    };
    let _ = writeln!(out, "{count}{}\n", total(d.total_bytes));
    let mut last = None;
    for u in &d.updates {
        if last != Some(u.category) {
            if last.is_some() {
                out.push('\n');
            }
            let _ = writeln!(out, "{}", category_label(u.category));
            last = Some(u.category);
        }
        let change = change(u.reason, u.installed_version.as_ref(), u.version.as_deref());
        let note = if u.in_install_all {
            ""
        } else if u.tier == crate::views::TierJson::Firmware {
            "  firmware, install by id"
        } else {
            "  adds software, install by id"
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
    let ignored = ignored_updates(d);
    if !filtered || !ignored.is_empty() {
        out.push('\n');
    }
    if !filtered {
        out.push_str("Install all: detent install --all\n");
    }
    out.push_str(&ignored);
    out
}

/// The line naming ignored devices that have updates; empty without any.
fn ignored_updates(d: &UpdatesData) -> String {
    let mut names: Vec<String> = Vec::new();
    for u in &d.ignored {
        let name = clean(&u.device_name);
        // A device can have a driver and an extension.
        if !names.contains(&name) {
            names.push(name);
        }
    }
    if names.is_empty() {
        return String::new();
    }
    format!(
        "Ignored, but with updates: {}. Change that: detent ignored\n",
        names.join(", ")
    )
}

/// `detent install --dry-run`.
#[must_use]
pub fn plan(d: &PlanData) -> String {
    let mut out = String::new();
    if d.items.is_empty() {
        out.push_str("Nothing to install.\n");
    } else {
        let _ = writeln!(
            out,
            "Would install {}{}, in this order:\n",
            plural(d.items.len(), "driver", "drivers"),
            total(d.total_bytes)
        );
    }
    for (n, i) in d.items.iter().enumerate() {
        let _ = writeln!(
            out,
            "{:>3}. {}  {}  {:>7}",
            n + 1,
            col(&clean(&i.device_name), 38),
            col(
                &change(i.reason, i.from_version.as_ref(), i.to_version.as_deref()),
                30
            ),
            size(i.size_bytes)
        );
    }
    if !d.excluded.is_empty() {
        out.push_str("\nLeft out\n");
    }
    let mut not_chosen = 0;
    for x in &d.excluded {
        let why = match x.reason {
            ExclusionJson::Skipped => "skipped by --skip or --category".to_owned(),
            ExclusionJson::FirmwareNeedsExplicitChoice => {
                format!("firmware, install by id: {}", clean(&x.id))
            }
            ExclusionJson::AddsSoftware => {
                format!(
                    "adds software, not a newer driver; install by id: {}",
                    clean(&x.id)
                )
            }
            ExclusionJson::NotSelected => {
                not_chosen += 1;
                continue;
            }
        };
        let _ = writeln!(out, "  {}  {why}", col(&clean(&x.device_name), 38));
    }
    if not_chosen > 0 {
        let _ = writeln!(
            out,
            "  {} not chosen",
            plural(not_chosen, "other update", "other updates")
        );
    }
    if !d.items.is_empty() {
        let _ = writeln!(
            out,
            "\nRestore point: {}\nRestart: {}\n\nNothing was installed: this was a dry run.",
            match d.restore_point {
                RestorePointRuleJson::Required =>
                    "required (storage drivers and firmware install only with one)",
                RestorePointRuleJson::Recommended => "recommended, not required",
            },
            if d.reboot_likely {
                "likely"
            } else {
                "not expected"
            }
        );
    }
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
    let older = d.total_entries.saturating_sub(d.entries.len());
    if older > 0 {
        let _ = writeln!(
            out,
            "\n{} not shown.",
            plural(older, "older entry", "older entries")
        );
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

    fn update(name: &str) -> crate::views::UpdateJson {
        use crate::views::{OfferReasonJson, SignerJson, SourceJson, TierJson};
        crate::views::UpdateJson {
            id: "wu:a:1".into(),
            device_id: "PCI\\A".into(),
            device_name: name.into(),
            category: CategoryJson::Audio,
            tier: TierJson::Normal,
            title: "t".into(),
            provider: None,
            installed_version: Some("1.0.0.0".into()),
            version: Some("2.0.0.0".into()),
            date: None,
            size_bytes: 5_000_000,
            source: SourceJson::WindowsUpdate,
            upstream: None,
            signer: SignerJson::Whql,
            reason: OfferReasonJson::Newer,
            reboot_likely: false,
            in_install_all: true,
        }
    }

    #[test]
    fn filtered_updates_say_the_total_and_drop_the_install_all_hint() {
        let mut d = UpdatesData {
            updates: vec![],
            total_bytes: 0,
            not_offered: vec![],
            warnings: vec![],
            total_updates: 5,
            ignored: vec![],
            age_seconds: 0,
        };
        assert_eq!(updates(&d), "No matching updates (5 in all).\n");
        d.updates = vec![update("Speaker")];
        d.total_bytes = 5_000_000;
        let s = updates(&d);
        assert!(s.starts_with("1 of 5 updates · 5 MB\n\nAudio\n"), "{s}");
        assert!(!s.contains("Install all"), "{s}");
        assert!(s.ends_with("wu:a:1\n"), "{s}");
        d.total_updates = 1;
        let s = updates(&d);
        assert!(s.starts_with("1 update · 5 MB\n"), "{s}");
        assert!(
            s.ends_with("\n\nInstall all: detent install --all\n"),
            "{s}"
        );
    }

    #[test]
    fn ignored_devices_with_updates_are_named_once() {
        let mut d = UpdatesData {
            updates: vec![],
            total_bytes: 0,
            not_offered: vec![],
            warnings: vec![],
            total_updates: 0,
            ignored: vec![
                update("Mouse\x1b[2J"),
                update("Mouse\x1b[2J"),
                update("Hub"),
            ],
            age_seconds: 0,
        };
        let line = "Ignored, but with updates: Mouse[2J, Hub. Change that: detent ignored\n";
        assert_eq!(updates(&d), format!("Up to date.\n{line}"));
        d.updates = vec![update("Speaker")];
        d.total_updates = 1;
        assert!(updates(&d).ends_with(&format!("Install all: detent install --all\n{line}")));
        d.total_updates = 2;
        assert!(updates(&d).ends_with(&format!("wu:a:1\n\n{line}")));
    }

    #[test]
    fn a_scan_that_shows_nothing_says_why() {
        let mut d = ScanData {
            devices: vec![],
            total_devices: 19,
        };
        assert_eq!(scan(&d, false), "No matching devices (19 in all).\n");
        assert_eq!(scan(&d, true), "Every device works (19 in all).\n");
        d.total_devices = 0;
        assert_eq!(scan(&d, true), "No devices found.\n");
    }

    #[test]
    fn a_plan_says_what_is_left_out_and_what_it_needs() {
        use crate::views::{PlanExcludedJson, TierJson};
        let mut d = PlanData {
            items: vec![],
            excluded: vec![
                PlanExcludedJson {
                    id: "wu:fw:1".into(),
                    device_name: "System\x1b Firmware".into(),
                    reason: ExclusionJson::FirmwareNeedsExplicitChoice,
                },
                PlanExcludedJson {
                    id: "wu:b:1".into(),
                    device_name: "Hub".into(),
                    reason: ExclusionJson::NotSelected,
                },
            ],
            total_bytes: 0,
            restore_point: RestorePointRuleJson::Recommended,
            reboot_likely: false,
            warnings: vec![],
        };
        let s = plan(&d);
        assert!(
            s.starts_with("Nothing to install.\n\nLeft out\n  System Firmware "),
            "{s}"
        );
        assert!(s.contains("  firmware, install by id: wu:fw:1\n"), "{s}");
        assert!(s.ends_with("\n  1 other update not chosen\n"), "{s}");

        d.excluded.clear();
        assert_eq!(plan(&d), "Nothing to install.\n");

        d.items = vec![PlanItemJson {
            id: "wu:s:1".into(),
            device_name: "NVMe".into(),
            title: "t".into(),
            from_version: None,
            to_version: None,
            size_bytes: 0,
            tier: TierJson::BootCriticalStorage,
            reason: crate::views::OfferReasonJson::MissingDriver,
        }];
        d.restore_point = RestorePointRuleJson::Required;
        let s = plan(&d);
        assert!(
            s.starts_with("Would install 1 driver, in this order:\n\n  1. NVMe "),
            "{s}"
        );
        assert!(s.contains("none → newer"), "{s}");
        d.items[0].reason = OfferReasonJson::AddsExtension;
        d.items[0].to_version = Some("1.0.19".into());
        assert!(
            plan(&d).contains("  new extension 1.0.19  "),
            "{}",
            plan(&d)
        );
        assert!(s.contains("\nRestore point: required ("), "{s}");
        assert!(s.contains("\nRestart: not expected\n"), "{s}");
        assert!(
            s.ends_with("\nNothing was installed: this was a dry run.\n"),
            "{s}"
        );
    }

    #[test]
    fn a_limited_history_says_how_many_are_older() {
        let mut d = HistoryData {
            entries: vec![EntryJson {
                id: 4,
                kind: EntryKindJson::Rollback,
                at: "2026-12-01T09:20:00Z".into(),
                finished_at: None,
                restore_point: None,
                undoes: Some(3),
                method: None,
                items: vec![],
                reboot_pending: false,
                undoable: false,
            }],
            last_undoable: Some(2),
            pending_reboot: None,
            total_entries: 4,
        };
        assert_eq!(
            history(&d),
            "#4   2026-12-01  Rolled back (undoes #3)\n\n3 older entries not shown.\n\n\
             Undo #2: detent undo\n"
        );
        d.total_entries = 2;
        assert!(history(&d).contains("\n1 older entry not shown.\n"));
        d.total_entries = 1;
        assert!(!history(&d).contains("older"));
    }

    #[test]
    fn the_search_status_line_never_wraps() {
        let mut p = SearchProgress {
            done: 4,
            total: 6,
            waiting: vec!["NVIDIA", "Vendors"],
            detail: None,
        };
        assert_eq!(searching(&p), "Searching (4 of 6 done): NVIDIA, Vendors…");
        p.waiting.clear();
        p.done = 6;
        assert_eq!(searching(&p), "Searching (6 of 6 done)…");
        p.done = 0;
        p.waiting = vec![
            "Windows Update",
            "Update Catalog",
            "NVIDIA",
            "Driver packs",
            "Driver server",
            "Vendors",
        ];
        let line = searching(&p);
        assert!(line.chars().count() < 80, "{line}");
        assert!(line.ends_with("NVIDIA, Driver packs…"), "{line}");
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

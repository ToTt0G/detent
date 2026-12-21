//! The helper's own confirmation window (THREAT_MODEL T1, T6).
//!
//! Before any install or rollback, the elevated helper shows a window it
//! draws itself, listing the exact drivers. On Windows it is a `TaskDialog`
//! (`sys::dialog`). Because the helper runs at high integrity, **User
//! Interface Privilege Isolation** stops medium-integrity processes (the app,
//! the CLI, an agent, malware running as the user) from sending it input or
//! window messages (`SendInput`, `PostMessage`, `SendMessage` of clicks or
//! keys are dropped), so only the person at the PC can press *Install*. The
//! default button is *Cancel*, so a stray Enter does nothing.
//!
//! This module builds the window's text from what the **helper** resolved
//! (never from the caller's text), so it is pure and unit-tested.

use detent_core::{
    category::Category,
    device::{SourceKind, UntrustedText},
    policy::{OfferedUpdate, Tier},
    version::DriverVersion,
};
use detent_ipc::ClientKind;

use crate::preflight::{Finding, Severity};

/// What the user is asked to approve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Start a batch.
    Install,
    /// Add drivers to the running batch.
    Add,
    /// Roll one device back.
    Rollback,
    /// Let the helper install from these driver-pack folders (each line's
    /// `device` is a folder path).
    TrustFolders,
    /// Put back drivers from a backup.
    RestoreBackup,
    /// Let the helper install drivers from this driver server (the one
    /// line's `device` is its address).
    TrustDepot,
}

/// One row of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// Device name (third-party text, sanitized).
    pub device: UntrustedText,
    /// Installed version, if known.
    pub from: Option<String>,
    /// New version, if known.
    pub to: Option<String>,
    /// Where it comes from.
    pub source: Option<SourceKind>,
    /// Firmware: cannot be undone.
    pub firmware: bool,
    /// An extension INF (adds to the device's driver; `from` is the
    /// extension it replaces).
    pub extension: bool,
    /// A graphics driver (the screen may go dark while it installs).
    pub display: bool,
}

/// NVIDIA's licence for its driver software, shown (as text, never opened
/// from the elevated helper) when a batch installs an NVIDIA driver.
pub const NVIDIA_LICENCE_URL: &str =
    "https://www.nvidia.com/content/DriverDownloads/licence.php?lang=us";

impl Line {
    /// The row for an offered update.
    #[must_use]
    pub fn for_offer(o: &OfferedUpdate) -> Self {
        Self {
            device: o.device_name.clone(),
            from: o.installed_version.map(|v: DriverVersion| v.to_string()),
            to: o.candidate.version.map(|v| v.to_string()),
            source: Some(o.candidate.source.kind()),
            firmware: o.tier == Tier::Firmware,
            extension: o.candidate.is_extension(),
            display: o.category == Category::Display,
        }
    }

    /// The row as text: `Device: 1.0 → 2.0 (Windows Update)`.
    #[must_use]
    pub fn text(&self) -> String {
        let versions = match (&self.from, &self.to, self.extension) {
            (Some(f), Some(t), false) => format!("{f} → {t}"),
            (None, Some(t), false) => format!("new driver {t}"),
            (Some(f), None, false) => format!("{f} → newer driver"),
            (None, None, false) => "new driver".to_owned(),
            (Some(f), Some(t), true) => format!("extension driver {f} → {t}"),
            (None, Some(t), true) => format!("adds extension driver {t}"),
            (Some(f), None, true) => format!("extension driver {f} → newer"),
            (None, None, true) => "adds an extension driver".to_owned(),
        };
        let source = match self.source {
            Some(SourceKind::WindowsUpdate) => " (Windows Update)",
            Some(SourceKind::Pack) => " (driver pack)",
            Some(SourceKind::Catalog) => " (Microsoft Update Catalog)",
            Some(SourceKind::Nvidia) => " (NVIDIA)",
            Some(SourceKind::Depot) => " (driver server)",
            Some(SourceKind::Upstream) => " (from the vendor, via Detent)",
            None => "",
        };
        let fw = if self.firmware {
            " — firmware, cannot be undone"
        } else {
            ""
        };
        format!("{}: {versions}{source}{fw}", self.device)
    }

    /// The row for a rollback: what is there now → what comes back.
    #[must_use]
    pub fn rollback_text(&self) -> String {
        let change = match (&self.from, &self.to, self.extension) {
            (Some(f), None, true) => format!("remove extension driver {f}"),
            (None, None, true) => "remove the extension driver Detent installed".to_owned(),
            (f, Some(t), true) => format!(
                "extension driver {} → {t}",
                f.as_deref().unwrap_or("(unknown version)")
            ),
            (Some(f), Some(t), false) => format!("{f} → {t}"),
            (Some(f), None, false) => format!("{f} → the previous driver"),
            (None, Some(t), false) => format!("back to {t}"),
            (None, None, false) => "back to the previous driver".to_owned(),
        };
        format!("{}: {change}", self.device)
    }
}

/// Everything the window shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Confirmation {
    /// What is being approved.
    pub action: Action,
    /// The drivers (one per device).
    pub lines: Vec<Line>,
    /// Preflight warnings (blockers never reach the window).
    pub warnings: Vec<String>,
    /// Who asked.
    pub requested_by: ClientKind,
    /// Whether a restore point is made first.
    pub restore_point: bool,
}

/// Rows shown in the main text; the rest go in the expandable section.
pub const MAX_VISIBLE_LINES: usize = 12;

impl Confirmation {
    /// A confirmation for installing (or adding) `offers`.
    #[must_use]
    pub fn install(
        action: Action,
        offers: &[OfferedUpdate],
        findings: &[Finding],
        requested_by: ClientKind,
        restore_point: bool,
    ) -> Self {
        Self {
            action,
            lines: offers.iter().map(Line::for_offer).collect(),
            warnings: findings
                .iter()
                .filter(|f| f.severity == Severity::Warn)
                .map(|f| f.message.clone())
                .collect(),
            requested_by,
            restore_point,
        }
    }

    /// Window title.
    #[must_use]
    pub fn title(&self) -> &'static str {
        "Detent"
    }

    /// The main instruction (the big line).
    #[must_use]
    pub fn heading(&self) -> String {
        let n = self.lines.len();
        let drivers = if n == 1 {
            "1 driver".to_owned()
        } else {
            format!("{n} drivers")
        };
        match self.action {
            Action::TrustFolders => {
                if n == 1 {
                    "Let Detent install drivers from this folder?".to_owned()
                } else {
                    format!("Let Detent install drivers from these {n} folders?")
                }
            }
            Action::RestoreBackup => format!("Restore {drivers} from the backup?"),
            Action::TrustDepot => "Let Detent install drivers from this driver server?".to_owned(),
            Action::Install => format!("Install {drivers}?"),
            Action::Add => format!("Add {drivers} to the running update?"),
            Action::Rollback => match &self.lines[..] {
                [l] => format!("Roll back the driver for {}?", l.device),
                [] => "Roll back a driver?".to_owned(),
                _ => format!("Roll back {drivers}?"),
            },
        }
    }

    /// The body: the visible rows, the restore point line, who asked, warnings.
    #[must_use]
    pub fn body(&self) -> String {
        let mut out = String::new();
        for l in self.lines.iter().take(MAX_VISIBLE_LINES) {
            out.push_str("• ");
            out.push_str(&self.line_text(l));
            out.push('\n');
        }
        let hidden = self.lines.len().saturating_sub(MAX_VISIBLE_LINES);
        if hidden > 0 {
            out.push_str(&format!("…and {hidden} more (see the full list below)\n"));
        }
        out.push('\n');
        match self.action {
            Action::TrustFolders => {
                out.push_str(
                    "Detent will look for drivers in these driver-pack folders. Each driver \
                     is still checked (Microsoft signature, the device it is for) and shown \
                     to you before it installs. Only add folders you trust: anyone who can \
                     change files there can change what Detent offers.\n",
                );
            }
            Action::TrustDepot => {
                out.push_str(
                    "Detent will offer drivers from this server. Each driver is still \
                     checked (Microsoft signature, the device it is for) and shown to you \
                     before it installs. Only allow a server you run or trust.\n",
                );
            }
            Action::RestoreBackup => {
                out.push_str(
                    "Each device gets the driver it had when the backup was made. Each \
                     driver's signature is checked again first. A restore point is created \
                     first, and you can undo this in History.\n",
                );
                if self.lines.iter().any(|l| l.display) {
                    out.push_str(
                        "Graphics drivers restore last. While one installs, your screen \
                         may go black or flicker for a while; that is normal, so don't \
                         turn the PC off.\n",
                    );
                }
            }
            Action::Rollback if self.lines.iter().all(|l| l.extension) => {
                out.push_str(
                    "Windows removes the extension driver Detent installed; \
                     the device keeps its own driver.\n",
                );
            }
            Action::Rollback if self.lines.len() > 1 => {
                out.push_str(
                    "Windows puts back the drivers these devices used before, and removes \
                     extension drivers Detent added. Each is undone in turn.\n",
                );
            }
            Action::Rollback => {
                out.push_str("Windows will put back the driver this device used before.\n");
            }
            Action::Install | Action::Add => {
                if self.restore_point {
                    out.push_str("A restore point is created first.\n");
                }
                out.push_str("Drivers install one at a time. Your PC may need a restart.\n");
                if self.lines.iter().any(|l| l.display) {
                    out.push_str(
                        "Graphics drivers install last. While one installs, your screen \
                         may go black or flicker for a while; that is normal, so don't \
                         turn the PC off.\n",
                    );
                }
                if self
                    .lines
                    .iter()
                    .any(|l| l.source == Some(SourceKind::Nvidia))
                {
                    out.push_str(&format!(
                        "\nThe NVIDIA driver is NVIDIA's software under NVIDIA's licence. \
                         By installing it you accept that licence: {NVIDIA_LICENCE_URL}\n"
                    ));
                }
            }
        }
        match self.requested_by {
            ClientKind::Mcp => out.push_str(
                "\nAn AI agent (detent mcp) asked for this. Only continue if you asked it to.\n",
            ),
            ClientKind::Cli => out.push_str("\nRequested from the command line (detent.exe).\n"),
            ClientKind::App => {}
        }
        for w in &self.warnings {
            out.push_str("\n⚠ ");
            out.push_str(w);
            out.push('\n');
        }
        out.trim_end().to_owned()
    }

    /// The full list, when it doesn't fit in the body.
    #[must_use]
    pub fn expanded(&self) -> Option<String> {
        (self.lines.len() > MAX_VISIBLE_LINES).then(|| {
            self.lines
                .iter()
                .map(|l| format!("• {}", self.line_text(l)))
                .collect::<Vec<_>>()
                .join("\n")
        })
    }

    /// One row's text for this action.
    #[must_use]
    pub fn line_text(&self, l: &Line) -> String {
        match self.action {
            Action::Rollback | Action::RestoreBackup => l.rollback_text(),
            Action::Install | Action::Add => l.text(),
            Action::TrustFolders | Action::TrustDepot => l.device.to_string(),
        }
    }

    /// The accept button's label.
    #[must_use]
    pub fn accept_label(&self) -> &'static str {
        match self.action {
            Action::Install => "Install",
            Action::Add => "Add",
            Action::Rollback => "Roll back",
            Action::TrustFolders | Action::TrustDepot => "Allow",
            Action::RestoreBackup => "Restore",
        }
    }
}

/// Shows the window and returns the user's answer: `Ok(true)` = approved.
/// An `Err` (the window could not be shown) counts as "not approved".
pub trait Confirmer: Send + Sync {
    /// Blocks until the user answers.
    fn confirm(&self, c: &Confirmation) -> Result<bool, String>;
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use detent_core::fake::FakeScenario;

    fn offers(n: usize) -> Vec<OfferedUpdate> {
        let s = FakeScenario::generated(n);
        detent_core::policy::evaluate_all(
            &s.devices,
            s.candidates,
            &detent_core::policy::Blocklist::default(),
            detent_core::policy::PolicyOptions {
                packs_for_working_devices: true,
            },
        )
        .offered
    }

    #[test]
    fn lists_every_driver_and_who_asked() {
        let o = offers(3);
        let c = Confirmation::install(Action::Install, &o, &[], ClientKind::Mcp, true);
        assert_eq!(c.heading(), format!("Install {} drivers?", o.len()));
        let body = c.body();
        for offer in &o {
            assert!(body.contains(offer.device_name.as_str()), "{body}");
        }
        assert!(body.contains("AI agent"));
        assert!(body.contains("restore point"));
        assert!(c.expanded().is_none());
        assert_eq!(c.accept_label(), "Install");
    }

    #[test]
    fn long_lists_go_to_the_expanded_section() {
        let o = offers(40);
        assert!(o.len() > MAX_VISIBLE_LINES);
        let c = Confirmation::install(Action::Add, &o, &[], ClientKind::App, false);
        assert!(c.heading().starts_with("Add "));
        let hidden = o.len() - MAX_VISIBLE_LINES;
        assert!(c.body().contains(&format!("and {hidden} more")));
        assert!(!c.body().contains("restore point"));
        assert_eq!(c.expanded().unwrap().lines().count(), o.len());
    }

    #[test]
    fn warnings_shown_blockers_not() {
        let o = offers(1);
        let f = [
            Finding::warn("Your PC is on battery."),
            Finding::block("A restart is pending."),
        ];
        let c = Confirmation::install(Action::Install, &o, &f, ClientKind::App, true);
        assert!(c.body().contains("on battery"));
        assert!(!c.body().contains("restart is pending"));
    }

    #[test]
    fn line_text() {
        let l = Line {
            device: UntrustedText::new("GPU\u{202e}evil"),
            from: Some("1.0".into()),
            to: Some("2.0".into()),
            source: Some(SourceKind::WindowsUpdate),
            firmware: true,
            extension: false,
            display: false,
        };
        assert_eq!(
            l.text(),
            "GPUevil: 1.0 → 2.0 (Windows Update) — firmware, cannot be undone"
        );
        let r = Confirmation {
            action: Action::Rollback,
            lines: vec![l],
            warnings: vec![],
            requested_by: ClientKind::App,
            restore_point: false,
        };
        assert_eq!(r.heading(), "Roll back the driver for GPUevil?");
        assert_eq!(r.accept_label(), "Roll back");
        assert!(
            r.body().starts_with("• GPUevil: 1.0 → 2.0\n"),
            "{}",
            r.body()
        );
    }

    fn line(extension: bool, from: Option<&str>, to: Option<&str>) -> Line {
        Line {
            device: UntrustedText::new("USB Composite Device"),
            from: from.map(Into::into),
            to: to.map(Into::into),
            source: Some(SourceKind::WindowsUpdate),
            firmware: false,
            extension,
            display: false,
        }
    }

    #[test]
    fn extension_rows() {
        assert_eq!(
            line(true, None, Some("1.0.19.0")).text(),
            "USB Composite Device: adds extension driver 1.0.19.0 (Windows Update)"
        );
        assert_eq!(
            line(true, Some("1.0.18.0"), Some("1.0.19.0")).text(),
            "USB Composite Device: extension driver 1.0.18.0 → 1.0.19.0 (Windows Update)"
        );
        let r = Confirmation {
            action: Action::Rollback,
            lines: vec![line(true, Some("1.0.19.0"), None)],
            warnings: vec![],
            requested_by: ClientKind::App,
            restore_point: false,
        };
        let body = r.body();
        assert!(body.contains("remove extension driver 1.0.19.0"), "{body}");
        assert!(body.contains("keeps its own driver"), "{body}");
        assert_eq!(
            line(false, Some("2.0"), None).rollback_text(),
            "USB Composite Device: 2.0 → the previous driver"
        );
    }

    #[test]
    fn graphics_warning_and_nvidia_licence() {
        let mut l = line(false, Some("582.66"), Some("582.78"));
        l.display = true;
        l.source = Some(SourceKind::Nvidia);
        let c = Confirmation {
            action: Action::Install,
            lines: vec![l.clone()],
            warnings: vec![],
            requested_by: ClientKind::App,
            restore_point: true,
        };
        let body = c.body();
        assert!(body.contains("screen may go black or flicker"), "{body}");
        assert!(body.contains(NVIDIA_LICENCE_URL), "{body}");
        l.display = false;
        l.source = Some(SourceKind::WindowsUpdate);
        let c = Confirmation {
            lines: vec![l],
            ..c
        };
        assert!(!c.body().contains("flicker"));
        assert!(!c.body().contains("licence"));
    }

    #[test]
    fn trusting_folders_and_restoring_a_backup() {
        let folder = |p: &str| Line {
            device: UntrustedText::new(p),
            from: None,
            to: None,
            source: Some(SourceKind::Pack),
            firmware: false,
            extension: false,
            display: false,
        };
        let c = Confirmation {
            action: Action::TrustFolders,
            lines: vec![folder(r"C:\SDIO")],
            warnings: Vec::new(),
            requested_by: ClientKind::App,
            restore_point: false,
        };
        assert_eq!(c.heading(), "Let Detent install drivers from this folder?");
        assert!(c.body().starts_with("• C:\\SDIO\n"), "{}", c.body());
        assert!(c.body().contains("Only add folders you trust"));
        assert_eq!(c.accept_label(), "Allow");

        let r = Confirmation {
            action: Action::RestoreBackup,
            lines: vec![Line {
                device: UntrustedText::new("NVIDIA GeForce GTX 1060"),
                from: Some("32.0.15.8278".into()),
                to: Some("32.0.15.8266".into()),
                source: None,
                firmware: false,
                extension: false,
                display: true,
            }],
            warnings: Vec::new(),
            requested_by: ClientKind::Cli,
            restore_point: true,
        };
        assert_eq!(r.heading(), "Restore 1 driver from the backup?");
        assert!(
            r.body()
                .starts_with("• NVIDIA GeForce GTX 1060: 32.0.15.8278 → 32.0.15.8266\n"),
            "{}",
            r.body()
        );
        assert!(r.body().contains("command line"));
        assert_eq!(r.accept_label(), "Restore");
    }
}

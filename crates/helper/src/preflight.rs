//! Preflight checks before every batch (PLAN "Preflight").
//!
//! Facts are gathered from Windows by `sys::facts` (each one `None` when it
//! could not be read); [`evaluate`] turns them into findings for one batch.
//! A [`Severity::Block`] finding refuses the batch with its message;
//! [`Severity::Warn`] findings are shown in the confirmation window.
//!
//! | Check | Blocks | Warns |
//! |---|---|---|
//! | Pending reboot | firmware or storage in the batch | otherwise |
//! | Power | firmware without AC (or unknown); battery under 20 % | on battery |
//! | BitLocker on the system drive | – | firmware or storage in the batch |
//! | Free space on the system drive | under 2 GiB or 3× the download | – |
//! | Metered connection | – | any download |
//! | Remote Desktop session | – | network drivers in the batch |
//! | Windows Update service disabled | Windows Update items | – |
//! | Another batch (any user) | always (checked by the server's batch lock) | – |

use detent_core::{
    device::SourceKind,
    policy::{OfferedUpdate, Tier},
};

/// What Windows told us. `None` = could not be read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    /// Windows is waiting for a restart (CBS, Windows Update, pending renames).
    pub pending_reboot: Option<bool>,
    /// AC power and battery.
    pub power: Option<Power>,
    /// BitLocker protection is on for the system drive.
    pub bitlocker_on: Option<bool>,
    /// Free bytes on the system drive.
    pub free_bytes: Option<u64>,
    /// The internet connection is metered.
    pub metered: Option<bool>,
    /// This session is a Remote Desktop session.
    pub remote_session: Option<bool>,
    /// The Windows Update service (`wuauserv`) is disabled.
    pub wu_service_disabled: Option<bool>,
}

/// Power state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Power {
    /// Plugged in. `false` = on battery.
    pub on_ac: bool,
    /// Battery charge, if there is a battery.
    pub battery_percent: Option<u8>,
}

/// How serious a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    /// The batch does not start.
    Block,
    /// Shown in the confirmation window.
    Warn,
}

/// One finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// How serious.
    pub severity: Severity,
    /// For the user.
    pub message: String,
}

impl Finding {
    /// A blocking finding.
    #[must_use]
    pub fn block(m: impl Into<String>) -> Self {
        Self {
            severity: Severity::Block,
            message: m.into(),
        }
    }

    /// A warning.
    #[must_use]
    pub fn warn(m: impl Into<String>) -> Self {
        Self {
            severity: Severity::Warn,
            message: m.into(),
        }
    }
}

/// Gathers [`Facts`] (Windows: registry, power, disk, WinRT, SCM, WMI).
pub trait FactSource: Send + Sync {
    /// Reads the facts now.
    fn gather(&self) -> Facts;
}

/// Facts that are all unknown: for tests and `--fake` on other systems.
#[derive(Debug, Default)]
pub struct NoFacts;

impl FactSource for NoFacts {
    fn gather(&self) -> Facts {
        Facts::default()
    }
}

/// Minimum free space on the system drive.
pub const MIN_FREE_BYTES: u64 = 2 << 30;

/// Battery level below which no batch starts on battery.
pub const MIN_BATTERY_PERCENT: u8 = 20;

/// Evaluates `facts` for the drivers in `items`.
#[must_use]
pub fn evaluate(facts: &Facts, items: &[OfferedUpdate]) -> Vec<Finding> {
    let has = |t: Tier| items.iter().any(|o| o.tier == t);
    let wu = items
        .iter()
        .any(|o| o.candidate.source.kind() == SourceKind::WindowsUpdate);
    let download: u64 = items
        .iter()
        .fold(0u64, |acc, o| acc.saturating_add(o.candidate.size_bytes));
    evaluate_summary(
        facts,
        has(Tier::Firmware),
        has(Tier::BootCriticalStorage),
        has(Tier::Network),
        wu,
        download,
    )
}

/// Evaluates `facts` given summary flags for an operation (batch install or
/// backup restore).
#[must_use]
pub fn evaluate_summary(
    facts: &Facts,
    firmware: bool,
    storage: bool,
    network: bool,
    wu: bool,
    download: u64,
) -> Vec<Finding> {
    let mut out = Vec::new();

    if facts.pending_reboot == Some(true) {
        if firmware || storage {
            out.push(Finding::block(
                "Windows is waiting for a restart. Restart your PC before updating firmware or storage drivers.",
            ));
        } else {
            out.push(Finding::warn(
                "Windows is waiting for a restart from an earlier update. Restarting first is safer.",
            ));
        }
    }

    match facts.power {
        Some(Power { on_ac: false, .. }) if firmware => out.push(Finding::block(
            "Plug in your PC: firmware updates need AC power.",
        )),
        None if firmware => out.push(Finding::block(
            "Detent couldn't confirm your PC is plugged in, which firmware updates need.",
        )),
        Some(Power {
            on_ac: false,
            battery_percent: Some(p),
        }) if p < MIN_BATTERY_PERCENT => out.push(Finding::block(format!(
            "The battery is at {p}%. Plug in your PC before updating drivers."
        ))),
        Some(Power { on_ac: false, .. }) => out.push(Finding::warn(
            "Your PC is on battery. Keep it plugged in if you can.",
        )),
        _ => {}
    }

    if facts.bitlocker_on == Some(true) && (firmware || storage) {
        out.push(Finding::warn(
            "BitLocker is on. Have your recovery key ready: firmware and storage updates can ask for it.",
        ));
    }

    if let Some(free) = facts.free_bytes {
        let need = MIN_FREE_BYTES.max(download.saturating_mul(3));
        if free < need {
            out.push(Finding::block(format!(
                "Not enough free space on the system drive: {} free, {} needed.",
                gib(free),
                gib(need)
            )));
        }
    }

    if facts.metered == Some(true) && download > 0 {
        out.push(Finding::warn(format!(
            "Your connection is metered; this downloads about {}.",
            mib(download)
        )));
    }

    if facts.remote_session == Some(true) && network {
        out.push(Finding::warn(
            "You are connected through Remote Desktop. Updating network drivers can drop this connection.",
        ));
    }

    if facts.wu_service_disabled == Some(true) && wu {
        out.push(Finding::block(
            "The Windows Update service is disabled, so Windows Update drivers can't be installed.",
        ));
    }

    out
}

/// Whether any finding blocks the batch; the blocking messages, joined.
#[must_use]
pub fn blocking(findings: &[Finding]) -> Option<String> {
    let msgs: Vec<&str> = findings
        .iter()
        .filter(|f| f.severity == Severity::Block)
        .map(|f| f.message.as_str())
        .collect();
    (!msgs.is_empty()).then(|| msgs.join(" "))
}

#[allow(clippy::cast_precision_loss, reason = "display only")]
fn gib(b: u64) -> String {
    format!("{:.1} GB", b as f64 / f64::from(1u32 << 30))
}

#[allow(clippy::cast_precision_loss, reason = "display only")]
fn mib(b: u64) -> String {
    if b >= 1 << 30 {
        gib(b)
    } else {
        format!("{:.0} MB", b as f64 / f64::from(1u32 << 20))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use detent_core::fake::FakeScenario;

    fn offer(tier: Tier, mb: u64) -> OfferedUpdate {
        let s = FakeScenario::prototype();
        let mut o = detent_core::policy::evaluate_all(
            &s.devices,
            s.candidates,
            &detent_core::policy::Blocklist::default(),
            detent_core::policy::PolicyOptions::default(),
        )
        .offered
        .into_iter()
        .find(|o| o.candidate.source.kind() == SourceKind::WindowsUpdate)
        .unwrap();
        o.tier = tier;
        o.candidate.size_bytes = mb << 20;
        o
    }

    fn ok_facts() -> Facts {
        Facts {
            pending_reboot: Some(false),
            power: Some(Power {
                on_ac: true,
                battery_percent: Some(90),
            }),
            bitlocker_on: Some(false),
            free_bytes: Some(100 << 30),
            metered: Some(false),
            remote_session: Some(false),
            wu_service_disabled: Some(false),
        }
    }

    #[test]
    fn healthy_pc_has_no_findings() {
        assert!(evaluate(&ok_facts(), &[offer(Tier::Firmware, 10)]).is_empty());
        assert!(evaluate(&Facts::default(), &[offer(Tier::Normal, 10)]).is_empty());
    }

    #[test]
    fn firmware_needs_ac_and_no_pending_reboot() {
        let fw = [offer(Tier::Firmware, 10)];
        let battery = Facts {
            power: Some(Power {
                on_ac: false,
                battery_percent: Some(90),
            }),
            ..ok_facts()
        };
        assert!(
            blocking(&evaluate(&battery, &fw))
                .unwrap()
                .contains("AC power")
        );
        let unknown = Facts {
            power: None,
            ..ok_facts()
        };
        assert!(blocking(&evaluate(&unknown, &fw)).is_some());
        let reboot = Facts {
            pending_reboot: Some(true),
            ..ok_facts()
        };
        assert!(blocking(&evaluate(&reboot, &fw)).is_some());
        // A normal driver only warns.
        let f = evaluate(&reboot, &[offer(Tier::Normal, 1)]);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Warn);
        assert!(blocking(&f).is_none());
    }

    #[test]
    fn battery_levels() {
        let low = Facts {
            power: Some(Power {
                on_ac: false,
                battery_percent: Some(12),
            }),
            ..ok_facts()
        };
        assert!(
            blocking(&evaluate(&low, &[offer(Tier::Normal, 1)]))
                .unwrap()
                .contains("12%")
        );
        let fine = Facts {
            power: Some(Power {
                on_ac: false,
                battery_percent: Some(60),
            }),
            ..ok_facts()
        };
        let f = evaluate(&fine, &[offer(Tier::Normal, 1)]);
        assert_eq!(
            f,
            vec![Finding::warn(
                "Your PC is on battery. Keep it plugged in if you can."
            )]
        );
    }

    #[test]
    fn disk_metered_rdp_bitlocker_service() {
        let f = Facts {
            free_bytes: Some(1 << 30),
            ..ok_facts()
        };
        assert!(
            blocking(&evaluate(&f, &[offer(Tier::Normal, 1)]))
                .unwrap()
                .contains("free space")
        );
        // 3x a 1 GiB download is more than 2 GiB.
        let f = Facts {
            free_bytes: Some(5 << 30),
            ..ok_facts()
        };
        assert!(evaluate(&f, &[offer(Tier::Normal, 1024)]).is_empty());
        assert!(blocking(&evaluate(&f, &[offer(Tier::Normal, 2048)])).is_some());

        let f = Facts {
            metered: Some(true),
            remote_session: Some(true),
            bitlocker_on: Some(true),
            ..ok_facts()
        };
        let got = evaluate(
            &f,
            &[
                offer(Tier::Network, 300),
                offer(Tier::BootCriticalStorage, 5),
            ],
        );
        assert_eq!(got.len(), 3, "{got:?}");
        assert!(got.iter().all(|x| x.severity == Severity::Warn));
        assert!(got[2].message.contains("Remote Desktop"));
        assert!(got[1].message.contains("305 MB"));

        let f = Facts {
            wu_service_disabled: Some(true),
            ..ok_facts()
        };
        assert!(
            blocking(&evaluate(&f, &[offer(Tier::Normal, 1)]))
                .unwrap()
                .contains("Windows Update service")
        );
    }
}

//! In-memory fakes reproducing the design prototype's data, so the app and CLI
//! can be built and demoed without Windows, admin rights or the helper.
//!
//! - [`FakeScenario::prototype`]: the five drivers from `docs/design` (NVIDIA
//!   RTX 4070, Intel Wi-Fi 6E AX211, Realtek HD Audio — fails its first install,
//!   Intel Serial IO I2C, Goodix fingerprint from a driver pack) plus up-to-date devices.
//! - [`FakeScenario::generated`]: 30 or 300 (or any n) drivers, deterministic.
//!
//! Timing is scaled by [`FakeConfig::time_scale`]: `0.0` is instant (tests),
//! `1.0` is roughly real time. Timers come from `futures-timer`, which works
//! on any executor (GPUI's included).

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
    time::Duration,
};

use futures::{FutureExt, StreamExt, future::BoxFuture, stream::BoxStream};

use crate::{
    category::Category,
    device::{
        Candidate, CandidateSource, Device, InstalledDriver, MatchRank, SignerClass, SourceKind,
        UntrustedText,
    },
    eta::install_prior_secs,
    ids::{DeviceInstanceId, HardwareId, ManifestId, UpdateId},
    journal::{RestorePointStatus, RollbackMethod},
    source::{
        Failure, FailureKind, InstallOutcome, Installer, Inventory, ProgressFn, RollbackOutcome,
        Source, Staged,
    },
    version::DriverDate,
};

/// Fake timing.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FakeConfig {
    /// Multiplier on every delay. 0 = instant.
    pub time_scale: f64,
    /// Simulated download speed per download, bytes/second.
    pub bytes_per_sec: f64,
    /// Total time the scan takes before the last candidate arrives.
    pub scan_time: Duration,
}

impl FakeConfig {
    /// No delays at all (tests).
    #[must_use]
    pub fn instant() -> Self {
        Self {
            time_scale: 0.0,
            ..Self::realistic()
        }
    }

    /// Roughly real time: 25 MB/s per download, a 3 s scan.
    #[must_use]
    pub fn realistic() -> Self {
        Self {
            time_scale: 1.0,
            bytes_per_sec: 25e6,
            scan_time: Duration::from_secs(3),
        }
    }

    /// Four times faster than realistic, for UI demos.
    #[must_use]
    pub fn demo() -> Self {
        Self {
            time_scale: 0.25,
            ..Self::realistic()
        }
    }
}

impl Default for FakeConfig {
    fn default() -> Self {
        Self::demo()
    }
}

async fn sleep(d: Duration, cfg: FakeConfig) {
    if cfg.time_scale > 0.0 && !d.is_zero() {
        futures_timer::Delay::new(d.mul_f64(cfg.time_scale)).await;
    }
}

/// A complete fake PC: devices, candidates, behaviour.
#[derive(Debug, Clone, Default)]
pub struct FakeScenario {
    /// Every device (offered and up to date).
    pub devices: Vec<Device>,
    /// Candidates the fake sources return.
    pub candidates: Vec<Candidate>,
    /// Install time per candidate (seconds, before scaling).
    pub install_secs: HashMap<crate::ids::CandidateId, f64>,
    /// Candidates whose first install attempt fails (retryable).
    pub fail_first_install: HashSet<crate::ids::CandidateId>,
}

struct Spec<'a> {
    name: &'a str,
    category: Category,
    class: &'a str,
    from: Option<(&'a str, &'a str)>, // (version, date)
    to: (&'a str, &'a str),
    provider: &'a str,
    mb: f64,
    install_secs: f64,
    reboot: bool,
    pack: bool,
    flaky: bool,
}

fn class_for(c: Category) -> &'static str {
    match c {
        Category::Display => "Display",
        Category::Network => "Net",
        Category::Audio => "MEDIA",
        Category::System | Category::Other => "System",
        Category::Storage => "DiskDrive",
        Category::Usb => "USB",
        Category::Bluetooth => "Bluetooth",
        Category::Input => "HIDClass",
        Category::Printers => "Printer",
        Category::Sensors => "Sensor",
    }
}

fn date(s: &str) -> DriverDate {
    DriverDate::parse(s)
        .unwrap_or_else(|_| DriverDate::new(2024, 1, 1).unwrap_or_else(|_| unreachable!()))
}

impl FakeScenario {
    fn add_device(
        &mut self,
        n: usize,
        name: &str,
        category: Category,
        class: &str,
        installed: Option<InstalledDriver>,
    ) -> DeviceInstanceId {
        let tag = category.label().to_ascii_uppercase();
        let instance_id =
            DeviceInstanceId::new(format!(r"FAKE\{tag}\{n:04}")).unwrap_or_else(|_| unreachable!());
        let hwid = HardwareId::new(format!(r"FAKE\VEN_DE7E&DEV_{n:04X}"))
            .unwrap_or_else(|_| unreachable!());
        self.devices.push(Device {
            instance_id: instance_id.clone(),
            hardware_ids: vec![hwid],
            compatible_ids: vec![],
            class_guid: None,
            class_name: Some(class.into()),
            name: UntrustedText::new(name),
            manufacturer: None,
            installed,
            problem_code: None,
            extensions: Vec::new(),
        });
        instance_id
    }

    fn add(&mut self, s: &Spec<'_>) {
        let n = self.devices.len();
        let installed = s.from.map(|(v, d)| InstalledDriver {
            inf_name: format!("oem{n}.inf"),
            provider: s.provider.into(),
            version: v.parse().ok(),
            date: Some(date(d)),
            signer: SignerClass::Whql,
            match_rank: Some(MatchRank::HardwareId(0)),
        });
        let device = self.add_device(n, s.name, s.category, s.class, installed);
        let source = if s.pack {
            CandidateSource::Pack {
                pack: "DP_Biometric_25061.7z".into(),
                inf_path: format!("All/Goodix/{n}/goodix.inf"),
                manifest_id: ManifestId::new(format!("fake-pack-{n}"))
                    .unwrap_or_else(|_| unreachable!()),
            }
        } else {
            CandidateSource::WindowsUpdate {
                update_id: UpdateId::new(format!("de7e0000-0000-4000-8000-{n:012x}"))
                    .unwrap_or_else(|_| unreachable!()),
                revision: 200,
            }
        };
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "positive MB"
        )]
        let size_bytes = (s.mb * 1_000_000.0) as u64;
        let c = Candidate {
            id: source.candidate_id(),
            device,
            source,
            version: s.to.0.parse().ok(),
            date: Some(date(s.to.1)),
            provider: Some(s.provider.into()),
            size_bytes,
            signer: SignerClass::Whql,
            match_rank: Some(MatchRank::HardwareId(0)),
            class_guid: None,
            title: UntrustedText::new(format!(
                "{} - {} - {}",
                s.provider,
                s.category.label(),
                s.to.0
            )),
            reboot_likely: s.reboot,
            effect: crate::effect::PackageEffect::Unknown,
        };
        self.install_secs.insert(c.id.clone(), s.install_secs);
        if s.flaky {
            self.fail_first_install.insert(c.id.clone());
        }
        self.candidates.push(c);
    }

    fn up_to_date(&mut self, names: &[(&str, Category)]) {
        for (name, category) in names {
            let n = self.devices.len();
            let installed = InstalledDriver {
                inf_name: format!("oem{n}.inf"),
                provider: "Contoso".into(),
                version: "10.0.26100.1".parse().ok(),
                date: Some(date("2025-06-01")),
                signer: SignerClass::Whql,
                match_rank: Some(MatchRank::HardwareId(0)),
            };
            self.add_device(n, name, *category, class_for(*category), Some(installed));
        }
    }

    /// The prototype's five drivers plus up-to-date devices.
    #[must_use]
    pub fn prototype() -> Self {
        let mut s = Self::default();
        for spec in base_specs() {
            s.add(&spec);
        }
        s.up_to_date(CHECKED);
        s
    }

    /// `n` offered drivers: the prototype's five, then plausible extras spread
    /// over categories like the prototype's 30/300 test sizes. Deterministic.
    #[must_use]
    pub fn generated(n: usize) -> Self {
        let mut s = Self::default();
        for spec in base_specs().into_iter().take(n) {
            s.add(&spec);
        }
        let weights: Vec<(Category, usize)> = if n <= 30 { D30.to_vec() } else { D300.to_vec() };
        let total_w: usize = weights.iter().map(|w| w.1).sum();
        let extra = n.saturating_sub(s.candidates.len());
        let mut rng = Lcg(0x00de_7e17);
        let mut made = 0;
        let mut round = 0;
        while made < extra {
            for &(cat, w) in &weights {
                let quota = (extra * w).div_ceil(total_w);
                let pool = pool(cat);
                if round >= quota || made >= extra {
                    continue;
                }
                let base = pool[round % pool.len()];
                let name = if round < pool.len() {
                    base.to_owned()
                } else {
                    format!("{base} #{}", round / pool.len() + 1)
                };
                let major = 10 + rng.below(30);
                let minor = rng.below(200);
                let (lo_mb, hi_mb) = size_range(cat);
                #[allow(clippy::cast_precision_loss, reason = "small numbers")]
                let mb = lo_mb + (hi_mb - lo_mb) * (rng.below(1000) as f64 / 1000.0);
                let from_v = format!("{major}.{minor}.{}.{}", rng.below(100), rng.below(1000));
                let to_v = format!(
                    "{major}.{}.{}.{}",
                    minor + 1 + rng.below(20),
                    rng.below(100),
                    rng.below(1000)
                );
                let from_d = format!("2024-{:02}-{:02}", 1 + rng.below(12), 1 + rng.below(28));
                let to_d = format!("2025-{:02}-{:02}", 1 + rng.below(12), 1 + rng.below(28));
                s.add(&Spec {
                    name: &name,
                    category: cat,
                    class: class_for(cat),
                    from: Some((&from_v, &from_d)),
                    to: (&to_v, &to_d),
                    provider: "Contoso",
                    mb,
                    install_secs: install_prior_secs(cat),
                    reboot: cat == Category::Display,
                    pack: false,
                    flaky: false,
                });
                made += 1;
            }
            round += 1;
        }
        s.candidates.truncate(n);
        s
    }

    /// The scenario as shared fakes: (inventory, source for each kind, installer).
    #[must_use]
    pub fn into_fakes(
        self,
        cfg: FakeConfig,
    ) -> (Arc<FakeInventory>, Vec<Arc<dyn Source>>, Arc<FakeInstaller>) {
        let s = Arc::new(self);
        (
            Arc::new(FakeInventory {
                scenario: s.clone(),
            }),
            vec![
                Arc::new(FakeSource {
                    scenario: s.clone(),
                    cfg,
                    kind: SourceKind::WindowsUpdate,
                }),
                Arc::new(FakeSource {
                    scenario: s.clone(),
                    cfg,
                    kind: SourceKind::Pack,
                }),
            ],
            Arc::new(FakeInstaller::new(s, cfg)),
        )
    }
}

fn base_specs() -> Vec<Spec<'static>> {
    let s = |name, category, class, from, to, provider, mb, install_secs| Spec {
        name,
        category,
        class,
        from,
        to,
        provider,
        mb,
        install_secs,
        reboot: false,
        pack: false,
        flaky: false,
    };
    vec![
        Spec {
            reboot: true,
            ..s(
                "NVIDIA GeForce RTX 4070",
                Category::Display,
                "Display",
                Some(("566.36", "2024-12-05")),
                ("581.42", "2025-09-30"),
                "NVIDIA",
                912.0,
                150.0,
            )
        },
        s(
            "Intel Wi-Fi 6E AX211",
            Category::Network,
            "Net",
            Some(("23.30.0.6", "2024-01-15")),
            ("23.110.0.4", "2025-02-20"),
            "Intel",
            38.0,
            20.0,
        ),
        Spec {
            flaky: true,
            ..s(
                "Realtek High Definition Audio",
                Category::Audio,
                "MEDIA",
                Some(("6.0.9549.1", "2023-03-10")),
                ("6.0.9733.1", "2024-10-08"),
                "Realtek",
                64.0,
                30.0,
            )
        },
        s(
            "Intel Serial IO I2C Host Controller",
            Category::System,
            "System",
            Some(("30.100.2031.2", "2023-05-02")),
            ("30.100.2237.20", "2025-03-11"),
            "Intel",
            2.0,
            10.0,
        ),
        Spec {
            pack: true,
            ..s(
                "Fingerprint reader (Goodix)",
                Category::Sensors,
                "Biometric",
                None,
                ("3.12.804.1", "2024-04-18"),
                "Goodix",
                9.0,
                15.0,
            )
        },
    ]
}

struct Lcg(u64);
impl Lcg {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }
}

fn size_range(c: Category) -> (f64, f64) {
    match c {
        Category::Display => (250.0, 900.0),
        Category::Network | Category::Audio => (20.0, 80.0),
        Category::Printers => (20.0, 120.0),
        Category::Bluetooth => (10.0, 30.0),
        Category::Storage | Category::Sensors => (3.0, 20.0),
        Category::System | Category::Usb | Category::Input | Category::Other => (1.0, 8.0),
    }
}

const D30: [(Category, usize); 10] = [
    (Category::Display, 3),
    (Category::Network, 4),
    (Category::Audio, 3),
    (Category::System, 5),
    (Category::Storage, 3),
    (Category::Usb, 4),
    (Category::Bluetooth, 2),
    (Category::Input, 3),
    (Category::Printers, 1),
    (Category::Sensors, 2),
];
const D300: [(Category, usize); 10] = [
    (Category::Display, 22),
    (Category::Network, 34),
    (Category::Audio, 30),
    (Category::System, 38),
    (Category::Storage, 30),
    (Category::Usb, 36),
    (Category::Bluetooth, 26),
    (Category::Input, 34),
    (Category::Printers, 24),
    (Category::Sensors, 26),
];

const CHECKED: &[(&str, Category)] = &[
    ("Intel Core i7-13700H", Category::System),
    ("Logitech USB Receiver", Category::Input),
    ("Samsung SSD 990 PRO 2TB", Category::Storage),
    ("Generic PnP Monitor", Category::Display),
    ("Intel Management Engine Interface", Category::System),
    ("USB Root Hub (USB 3.0)", Category::Usb),
    ("Synaptics Precision Touchpad", Category::Input),
    ("Integrated Webcam", Category::Sensors),
    ("Intel Wireless Bluetooth", Category::Bluetooth),
    ("HP DeskJet 2700 series", Category::Printers),
    ("High Precision Event Timer", Category::System),
    ("Intel SMBus Controller", Category::System),
    ("Microsoft Print to PDF", Category::Printers),
    ("Standard NVM Express Controller", Category::Storage),
];

fn pool(c: Category) -> &'static [&'static str] {
    match c {
        Category::Display => &[
            "Intel UHD Graphics 770",
            "Dell U2723QE",
            "LG UltraGear 27GP850",
            "Intel Iris Xe Graphics",
            "Generic PnP Monitor",
            "DisplayLink USB Graphics",
            "AMD Radeon RX 7600M XT",
            "ASUS ProArt PA279CV",
            "Wacom Cintiq 16",
            "BenQ PD2705U",
            "Microsoft Remote Display Adapter",
            "Samsung Odyssey G7",
        ],
        Category::Network => &[
            "Intel Ethernet Controller I226-V",
            "Realtek PCIe 2.5GbE Family Controller",
            "Realtek USB GbE Family Controller",
            "MediaTek Wi-Fi 6 MT7921",
            "Qualcomm FastConnect 7800",
            "Killer E3100G 2.5 Gigabit Ethernet",
            "Intel Ethernet Connection I219-LM",
            "Aquantia AQtion 10Gbit Network Adapter",
            "Broadcom NetXtreme Gigabit Ethernet",
            "TP-Link Archer TX3000E",
            "WAN Miniport (IKEv2)",
            "WAN Miniport (L2TP)",
            "WAN Miniport (SSTP)",
            "Hyper-V Virtual Ethernet Adapter",
            "TAP-Windows Adapter V9",
            "WireGuard Tunnel",
        ],
        Category::Audio => &[
            "NVIDIA High Definition Audio",
            "Intel Smart Sound Technology",
            "Realtek USB Audio",
            "Focusrite Scarlett 2i2",
            "Logitech G Pro X Headset",
            "Jabra Speak 510",
            "Blue Yeti",
            "Dolby Atmos Speaker System",
            "Nahimic Mirroring Device",
            "AMD High Definition Audio Device",
            "Sennheiser USB Headset",
            "Creative Sound Blaster X4",
            "Elgato Wave:3",
            "Steam Streaming Speakers",
            "Intel Display Audio",
            "Shure MV7",
        ],
        Category::System | Category::Other => &[
            "Intel Management Engine Interface",
            "Intel Dynamic Tuning Processor",
            "Intel Serial IO GPIO Host Controller",
            "Intel Serial IO UART Host Controller",
            "Intel SMBus Controller",
            "Intel LPC Controller",
            "Intel Thunderbolt Controller",
            "Intel GNA Scoring Accelerator",
            "Intel Platform Monitoring Technology",
            "Intel Innovation Platform Framework",
            "Intel Power Engine Plug-in",
            "Intel Host Bridge",
            "Intel Shared SRAM",
            "Intel SPI (flash) Controller",
            "AMD GPIO Controller",
            "AMD PSP 11.0 Device",
            "PCI Express Root Port",
            "High Precision Event Timer",
            "ACPI Thermal Zone",
            "Trusted Platform Module 2.0",
        ],
        Category::Storage => &[
            "Samsung SSD 990 PRO 2TB",
            "WD_BLACK SN850X 1TB",
            "Intel RST VMD Controller",
            "Standard NVM Express Controller",
            "Crucial P5 Plus 1TB",
            "Realtek PCIE CardReader",
            "AMD RAIDXpert2 Controller",
            "Seagate BarraCuda 4TB",
            "SanDisk Extreme Portable SSD",
            "Intel Optane Memory",
            "ASMedia SATA Controller",
            "Kingston DataTraveler 3.0",
            "Microsoft Storage Spaces Controller",
            "Marvell 92xx SATA Controller",
        ],
        Category::Usb => &[
            "Intel USB 3.20 eXtensible Host Controller",
            "USB Root Hub (USB 3.0)",
            "Generic SuperSpeed USB Hub",
            "ASMedia USB 3.1 eXtensible Host Controller",
            "USB Composite Device",
            "Intel USB4 Host Router",
            "Thunderbolt 4 Dock",
            "CalDigit TS4",
            "Anker PowerExpand Hub",
            "Realtek USB 3.0 Card Reader",
            "Apple Mobile Device USB",
            "Android Composite ADB Interface",
            "VIA USB 3.0 Hub",
            "Renesas USB 3.0 Host Controller",
            "USB Type-C Connector System",
            "Garmin USB Device",
        ],
        Category::Bluetooth => &[
            "Intel Wireless Bluetooth",
            "Realtek Bluetooth 5.3 Adapter",
            "MediaTek Bluetooth Adapter",
            "Bluetooth LE Enumerator",
            "Xbox Wireless Controller",
            "Sony WH-1000XM5",
            "AirPods Pro",
            "Logitech MX Keys Bluetooth",
            "Bose QC45",
            "Surface Pen",
            "JBL Flip 6",
            "Microsoft Bluetooth Mouse",
            "Jabra Elite 85t",
            "Garmin Forerunner 265",
        ],
        Category::Input => &[
            "Logitech MX Master 3S",
            "Synaptics Precision Touchpad",
            "Keychron K2",
            "Logitech G502 X",
            "Razer DeathAdder V3",
            "ELAN Touchpad",
            "Wacom Intuos Pro",
            "HID-compliant Touch Screen",
            "Corsair K70 RGB",
            "SteelSeries Apex Pro",
            "Xbox 360 Controller",
            "Elgato Stream Deck",
            "Intel HID Event Filter",
            "Microsoft Surface Dial",
            "DualSense Wireless Controller",
            "3Dconnexion SpaceMouse",
        ],
        Category::Printers => &[
            "HP DeskJet 2700 series",
            "Brother HL-L2350DW",
            "Canon PIXMA TS8350",
            "Epson EcoTank ET-2850",
            "Microsoft Print to PDF",
            "HP LaserJet Pro M404",
            "Zebra ZD421",
            "DYMO LabelWriter 550",
            "Fujitsu ScanSnap iX1600",
            "Canon CanoScan LiDE 400",
            "Epson Perfection V600",
            "Brother ADS-2700W",
            "Kyocera ECOSYS M5526",
            "Xerox VersaLink C405",
            "Rollo Label Printer",
            "Microsoft XPS Document Writer",
        ],
        Category::Sensors => &[
            "Integrated Webcam",
            "Windows Hello Face (IR Camera)",
            "Logitech BRIO 4K",
            "Intel RealSense Depth Camera",
            "HID Sensor Collection V2",
            "Ambient Light Sensor",
            "Intel Integrated Sensor Solution",
            "Elgato Facecam",
            "Synaptics WBDI Fingerprint",
            "GPS/GNSS Sensor",
            "Razer Kiyo Pro",
            "ST Accelerometer",
            "Intel Context Sensing",
            "Obsbot Tiny 2",
            "NFC Proximity Device",
            "Intel Visual Sensing Controller",
        ],
    }
}

/// Fake [`Inventory`].
#[derive(Debug, Clone)]
pub struct FakeInventory {
    scenario: Arc<FakeScenario>,
}

impl Inventory for FakeInventory {
    fn devices(&self) -> BoxFuture<'_, Result<Vec<Device>, Failure>> {
        futures::future::ready(Ok(self.scenario.devices.clone())).boxed()
    }
}

/// Fake [`Source`] (one per kind).
#[derive(Debug, Clone)]
pub struct FakeSource {
    scenario: Arc<FakeScenario>,
    cfg: FakeConfig,
    kind: SourceKind,
}

impl Source for FakeSource {
    fn kind(&self) -> SourceKind {
        self.kind
    }

    fn scan<'a>(&'a self, devices: &'a [Device]) -> BoxStream<'a, Result<Candidate, Failure>> {
        let mine: Vec<Candidate> = self
            .scenario
            .candidates
            .iter()
            .filter(|c| {
                c.source.kind() == self.kind && devices.iter().any(|d| d.instance_id == c.device)
            })
            .cloned()
            .collect();
        #[allow(clippy::cast_possible_truncation, reason = "small counts")]
        let step = self.cfg.scan_time / (mine.len().max(1) as u32);
        let cfg = self.cfg;
        futures::stream::iter(mine)
            .then(move |c| async move {
                sleep(step, cfg).await;
                Ok(c)
            })
            .boxed()
    }

    fn download<'a>(
        &'a self,
        candidate: &'a Candidate,
        progress: ProgressFn,
    ) -> BoxFuture<'a, Result<Staged, Failure>> {
        let cfg = self.cfg;
        async move {
            let total = candidate.size_bytes;
            #[allow(clippy::cast_precision_loss, reason = "byte counts")]
            let secs = total as f64 / cfg.bytes_per_sec.max(1.0);
            #[allow(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "bounded"
            )]
            let steps = ((secs / 0.1).ceil() as u64).clamp(1, 200);
            for k in 1..=steps {
                sleep(Duration::from_secs_f64(secs / steps as f64), cfg).await;
                progress(total * k / steps, total);
            }
            Ok(Staged {
                candidate: candidate.id.clone(),
                token: format!("fake:{}", candidate.id),
            })
        }
        .boxed()
    }

    fn verify<'a>(
        &'a self,
        candidate: &'a Candidate,
        staged: &'a Staged,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        let cfg = self.cfg;
        async move {
            sleep(Duration::from_millis(200), cfg).await;
            if staged.candidate == candidate.id {
                Ok(())
            } else {
                Err(Failure::new(
                    FailureKind::Verification,
                    "staged payload does not match",
                    false,
                ))
            }
        }
        .boxed()
    }
}

/// Fake [`Installer`]: tracks bound drivers; fails flaky candidates once.
#[derive(Debug)]
pub struct FakeInstaller {
    scenario: Arc<FakeScenario>,
    cfg: FakeConfig,
    attempts: Mutex<HashMap<crate::ids::CandidateId, u32>>,
    /// Currently bound driver per device, starting from the scenario.
    bound: Mutex<HashMap<DeviceInstanceId, Vec<InstalledDriver>>>,
}

impl FakeInstaller {
    fn new(scenario: Arc<FakeScenario>, cfg: FakeConfig) -> Self {
        let bound = scenario
            .devices
            .iter()
            .map(|d| {
                (
                    d.instance_id.clone(),
                    d.installed.clone().into_iter().collect(),
                )
            })
            .collect();
        Self {
            scenario,
            cfg,
            attempts: Mutex::new(HashMap::new()),
            bound: Mutex::new(bound),
        }
    }

    /// Replays the installs and rollbacks `journal` records onto the fake
    /// PC, so a fake helper started later (e.g. for `detent undo` after
    /// `detent install`) sees the drivers earlier runs left, as Windows
    /// would.
    pub fn replay(&self, journal: &crate::journal::Journal) {
        use crate::journal::{EntryKind, ItemOutcome};
        let Ok(mut b) = self.bound.lock() else {
            return;
        };
        for e in &journal.entries {
            match &e.kind {
                EntryKind::Batch(batch) => {
                    for i in &batch.items {
                        if let (ItemOutcome::Installed { .. }, Some(after)) = (&i.outcome, &i.after)
                        {
                            b.entry(i.device.clone()).or_default().push(after.clone());
                        }
                    }
                }
                EntryKind::Rollback(r) if r.succeeded => {
                    if let Some(stack) = b.get_mut(&r.device)
                        && stack.len() >= 2
                    {
                        stack.pop();
                    }
                }
                EntryKind::Rollback(_) => {}
            }
        }
    }

    /// The driver the fake PC has bound to `device` now.
    #[must_use]
    pub fn bound(&self, device: &DeviceInstanceId) -> Option<InstalledDriver> {
        self.bound.lock().ok()?.get(device)?.last().cloned()
    }
}

impl Installer for FakeInstaller {
    fn create_restore_point<'a>(
        &'a self,
        _description: &'a str,
    ) -> BoxFuture<'a, Result<RestorePointStatus, Failure>> {
        let cfg = self.cfg;
        async move {
            sleep(Duration::from_secs(4), cfg).await;
            Ok(RestorePointStatus::Created { sequence: 101 })
        }
        .boxed()
    }

    fn install<'a>(
        &'a self,
        candidate: &'a Candidate,
        _staged: &'a Staged,
    ) -> BoxFuture<'a, Result<InstallOutcome, Failure>> {
        let cfg = self.cfg;
        async move {
            let secs = self.scenario.install_secs.get(&candidate.id).copied().unwrap_or(15.0);
            sleep(Duration::from_secs_f64(secs), cfg).await;
            let attempt = {
                let mut a = self.attempts.lock().map_err(|_| Failure::new(FailureKind::Other, "poisoned", false))?;
                let n = a.entry(candidate.id.clone()).or_insert(0);
                *n += 1;
                *n
            };
            if attempt == 1 && self.scenario.fail_first_install.contains(&candidate.id) {
                return Err(Failure::new(
                    FailureKind::Install,
                    "Windows couldn't install this driver (0x800f0247). Trying again usually works.",
                    true,
                ));
            }
            let after = InstalledDriver {
                inf_name: "oem99.inf".into(),
                provider: candidate.provider.clone().unwrap_or_default(),
                version: candidate.version,
                date: candidate.date,
                signer: candidate.signer,
                match_rank: candidate.match_rank,
            };
            if let Ok(mut b) = self.bound.lock() {
                b.entry(candidate.device.clone()).or_default().push(after.clone());
            }
            Ok(InstallOutcome { reboot_required: candidate.reboot_likely, bound_after: Some(after) })
        }
        .boxed()
    }

    fn rollback<'a>(
        &'a self,
        device: &'a DeviceInstanceId,
    ) -> BoxFuture<'a, Result<RollbackOutcome, Failure>> {
        let cfg = self.cfg;
        async move {
            sleep(Duration::from_secs(5), cfg).await;
            let mut b = self
                .bound
                .lock()
                .map_err(|_| Failure::new(FailureKind::Other, "poisoned", false))?;
            let stack = b
                .get_mut(device)
                .ok_or_else(|| Failure::new(FailureKind::Other, "unknown device", false))?;
            if stack.len() < 2 {
                return Err(Failure::new(
                    FailureKind::Install,
                    "Nothing to roll back to",
                    false,
                ));
            }
            stack.pop();
            Ok(RollbackOutcome {
                method: RollbackMethod::DiRollbackDriver,
                bound_after: stack.last().cloned(),
                reboot_required: false,
            })
        }
        .boxed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        batch::{Selection, SkipSet, plan},
        pipeline::{FailureAction, ItemState},
        policy::{Blocklist, PolicyOptions, evaluate_all},
        runner::{BatchEvent, Control, LocalRunner, RunnerOptions},
        source::BatchRunner,
    };
    use futures::executor::block_on;

    fn scan(s: &FakeScenario) -> crate::policy::Evaluation {
        let (inv, sources, _) = s.clone().into_fakes(FakeConfig::instant());
        block_on(async {
            let devices = inv.devices().await.unwrap();
            let mut cands = Vec::new();
            for src in &sources {
                let mut st = src.scan(&devices);
                while let Some(c) = st.next().await {
                    cands.push(c.unwrap());
                }
            }
            evaluate_all(
                &devices,
                cands,
                &Blocklist::default(),
                PolicyOptions::default(),
            )
        })
    }

    #[test]
    fn prototype_offers_the_five_drivers() {
        let s = FakeScenario::prototype();
        let ev = scan(&s);
        let names: Vec<String> = ev
            .offered
            .iter()
            .map(|o| o.device_name.to_string())
            .collect();
        assert_eq!(names.len(), 5, "{:?}", ev.rejected);
        assert!(names[0].contains("RTX 4070"));
        let gpu = &ev.offered[0];
        assert_eq!(gpu.candidate.size_bytes, 912_000_000);
        assert_eq!(gpu.installed_version.unwrap().to_string(), "566.36.0.0");
        let fp = ev
            .offered
            .iter()
            .find(|o| o.category == Category::Sensors)
            .unwrap();
        assert_eq!(fp.reason, crate::policy::OfferReason::MissingDriver);
        assert_eq!(fp.candidate.source.kind(), SourceKind::Pack);
        assert!(s.devices.len() > 15, "includes up-to-date devices");
    }

    #[test]
    fn generated_sizes() {
        for n in [30, 300] {
            let s = FakeScenario::generated(n);
            assert_eq!(s.candidates.len(), n);
            assert_eq!(scan(&s).offered.len(), n);
        }
        assert_eq!(FakeScenario::generated(3).candidates.len(), 3);
    }

    #[test]
    fn prototype_batch_runs_with_one_failure_then_retry() {
        let s = FakeScenario::prototype();
        let ev = scan(&s);
        let p = plan(&ev.offered, &Selection::All, &SkipSet::default());
        let (_, sources, installer) = s.into_fakes(FakeConfig::instant());
        let runner = LocalRunner::new(sources, installer.clone(), RunnerOptions::default());
        let (fut, mut h) = runner.run(p);
        block_on(async move {
            let drive = fut;
            let watch = async {
                let mut events = Vec::new();
                let mut retried = false;
                while let Some(e) = h.events.next().await {
                    if let BatchEvent::Idle(r) = &e {
                        let failed: Vec<_> = r
                            .items
                            .iter()
                            .filter(|i| matches!(i.state, ItemState::Failed { .. }))
                            .collect();
                        if !retried {
                            assert_eq!(failed.len(), 1, "Realtek fails first");
                            assert_eq!(failed[0].failure_action, Some(FailureAction::Retry));
                            h.control
                                .unbounded_send(Control::Retry(failed[0].id.clone()))
                                .unwrap();
                            retried = true;
                        } else {
                            assert!(failed.is_empty());
                            h.control.unbounded_send(Control::Close).unwrap();
                        }
                    }
                    events.push(e);
                }
                events
            };
            let ((), events) = futures::join!(drive, watch);
            let Some(BatchEvent::Finished(report)) = events.last() else {
                panic!("no Finished")
            };
            assert_eq!(report.summary.done, 5);
            assert!(
                report.summary.reboot_required,
                "the GPU driver needs a restart"
            );
            assert!(matches!(
                report.restore_point,
                Some(RestorePointStatus::Created { .. })
            ));
            // Network (Wi-Fi) installed after normal drivers, and graphics
            // (RTX 4070) installed last in the first pass; the retried Realtek
            // install comes after that.
            let order: Vec<&str> = report.installed.iter().map(|(id, _)| id.as_str()).collect();
            assert!(order[2].ends_with("000000000001:200"), "{order:?}");
            assert!(order[3].ends_with("000000000000:200"), "{order:?}");
            assert!(order[4].ends_with("000000000002:200"), "{order:?}");
        });
        // The fake PC now has the new GPU driver bound.
        let gpu = DeviceInstanceId::new(r"FAKE\DISPLAY\0000").unwrap();
        assert_eq!(
            installer.bound(&gpu).unwrap().version.unwrap().to_string(),
            "581.42.0.0"
        );
    }

    #[test]
    fn cancel_finishes_the_batch() {
        let s = FakeScenario::generated(30);
        let ev = scan(&s);
        let p = plan(&ev.offered, &Selection::All, &SkipSet::default());
        let (_, sources, installer) = s.into_fakes(FakeConfig::instant());
        let runner = LocalRunner::new(
            sources,
            installer,
            RunnerOptions {
                restore_point: false,
                ..Default::default()
            },
        );
        let (fut, h) = runner.run(p);
        h.control.unbounded_send(Control::Cancel).unwrap();
        block_on(fut);
        let events: Vec<_> = block_on(h.events.collect());
        let Some(BatchEvent::Finished(r)) = events.last() else {
            panic!()
        };
        assert_eq!(r.summary.pending, 0);
        assert!(r.summary.cancelled > 0);
    }

    #[test]
    fn rollback_restores_previous_driver() {
        let s = FakeScenario::prototype();
        let c = s.candidates[3].clone(); // I2C
        let (_, _, installer) = s.into_fakes(FakeConfig::instant());
        block_on(async {
            let staged = Staged {
                candidate: c.id.clone(),
                token: String::new(),
            };
            installer.install(&c, &staged).await.unwrap();
            let r = installer.rollback(&c.device).await.unwrap();
            assert_eq!(
                r.bound_after.unwrap().version.unwrap().to_string(),
                "30.100.2031.2"
            );
            assert!(installer.rollback(&c.device).await.is_err());
        });
    }

    #[test]
    fn a_new_fake_pc_replays_the_journal() {
        use crate::journal::{BatchItem, BatchRecord, ItemOutcome, Journal, RollbackRecord};
        let s = FakeScenario::prototype();
        let c = s.candidates[3].clone(); // I2C
        let (_, _, first) = s.clone().into_fakes(FakeConfig::instant());
        let staged = Staged {
            candidate: c.id.clone(),
            token: String::new(),
        };
        let before = first.bound(&c.device);
        let after = block_on(first.install(&c, &staged)).unwrap().bound_after;
        let mut j = Journal::default();
        let item = |outcome, after| BatchItem {
            device: c.device.clone(),
            device_name: crate::device::UntrustedText::new("I2C"),
            candidate: c.id.clone(),
            before: before.clone(),
            after,
            outcome,
            extension: Some(false),
        };
        let batch = j.record_batch(BatchRecord {
            started_at: crate::journal::Timestamp(1),
            finished_at: Some(crate::journal::Timestamp(2)),
            restore_point: RestorePointStatus::NotRequested,
            items: vec![
                // A failed first attempt, then the retry that installed.
                item(
                    ItemOutcome::Failed {
                        message: "0x800f0247".into(),
                    },
                    before.clone(),
                ),
                item(
                    ItemOutcome::Installed {
                        reboot_required: false,
                    },
                    after.clone(),
                ),
            ],
            reboot_pending: false,
            boot_time: None,
        });
        // A later helper process (e.g. `detent undo`) sees the install.
        let (_, _, second) = s.clone().into_fakes(FakeConfig::instant());
        second.replay(&j);
        assert_eq!(second.bound(&c.device), after);
        // And after a rollback, the driver it had before.
        j.record_rollback(RollbackRecord {
            at: crate::journal::Timestamp(3),
            undoes: batch,
            device: c.device.clone(),
            device_name: crate::device::UntrustedText::new("I2C"),
            method: crate::journal::RollbackMethod::DiRollbackDriver,
            before: after.clone(),
            after: before.clone(),
            succeeded: true,
            message: None,
            reboot_required: false,
        });
        let (_, _, third) = s.into_fakes(FakeConfig::instant());
        third.replay(&j);
        assert_eq!(third.bound(&c.device), before);
    }

    #[test]
    fn enqueue_of_storage_without_restore_point_is_refused() {
        let s = FakeScenario::prototype();
        let ev = scan(&s);
        let first = ev.offered[0].clone();
        let mut storage_offer = first.clone();
        storage_offer.tier = crate::policy::Tier::BootCriticalStorage;
        storage_offer.category = Category::Storage;
        storage_offer.candidate.id = crate::ids::CandidateId::new("wu:storage:1").unwrap();

        let p = plan(
            &ev.offered,
            &Selection::Only([first.candidate.id.clone()].into()),
            &SkipSet::default(),
        );
        let (_, sources, installer) = s.into_fakes(FakeConfig::instant());
        let runner = LocalRunner::new(
            sources,
            installer,
            RunnerOptions {
                restore_point: false,
                ..Default::default()
            },
        );
        let (fut, mut h) = runner.run(p);
        block_on(async move {
            let watch = async {
                let mut rejected = false;
                let mut sent = false;
                while let Some(e) = h.events.next().await {
                    match e {
                        BatchEvent::Idle(_) if !sent => {
                            sent = true;
                            h.control
                                .unbounded_send(Control::Enqueue(Box::new(storage_offer.clone())))
                                .unwrap();
                        }
                        BatchEvent::Rejected {
                            error: crate::pipeline::ActionError::Refused(_),
                            ..
                        } => {
                            rejected = true;
                            h.control.unbounded_send(Control::Close).unwrap();
                        }
                        BatchEvent::Idle(_) => {
                            h.control.unbounded_send(Control::Close).unwrap();
                        }
                        _ => {}
                    }
                }
                rejected
            };
            let ((), rejected) = futures::join!(fut, watch);
            assert!(
                rejected,
                "storage enqueue without a restore point must be refused"
            );
        });
    }
}

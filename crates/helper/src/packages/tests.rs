#![allow(clippy::unwrap_used)]

use std::sync::Mutex;

use detent_core::{
    device::{InstalledDriver, MatchRank, UntrustedText},
    ids::{CandidateId, ClassGuid, HardwareId, UpdateId},
    version::DriverDate,
};

use super::*;

const HWID: &str = r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0900&SUBSYS_1458A0B4";

fn device(extensions: Vec<InstalledDriver>) -> Device {
    Device {
        instance_id: DeviceInstanceId::new(format!(r"{HWID}\1")).unwrap(),
        hardware_ids: vec![HardwareId::new(HWID).unwrap()],
        compatible_ids: vec![],
        class_guid: None,
        class_name: Some("MEDIA".into()),
        name: UntrustedText::new("Realtek Audio"),
        manufacturer: None,
        installed: Some(InstalledDriver {
            inf_name: "oem5.inf".into(),
            provider: "Realtek".into(),
            version: Some("6.0.8000.1".parse().unwrap()),
            date: DriverDate::new(2020, 1, 1).ok(),
            signer: SignerClass::Whql,
            match_rank: Some(MatchRank::HardwareId(0)),
        }),
        problem_code: None,
        extensions,
    }
}

fn candidate() -> Candidate {
    let source = CandidateSource::Catalog {
        update_id: UpdateId::new("33c416fa-d0f9-4fe1-be19-f218922508e3").unwrap(),
        hardware_id: HardwareId::new(HWID).unwrap(),
    };
    Candidate {
        id: source.candidate_id(),
        device: DeviceInstanceId::new(format!(r"{HWID}\1")).unwrap(),
        source,
        version: Some("6.0.9126.1".parse().unwrap()),
        date: DriverDate::new(2021, 3, 2).ok(),
        provider: Some("Realtek".into()),
        size_bytes: 0,
        signer: SignerClass::Whql,
        match_rank: Some(MatchRank::HardwareId(0)),
        class_guid: None,
        title: UntrustedText::new("Realtek audio"),
        reboot_likely: false,
        effect: detent_core::PackageEffect::Unknown,
    }
}

fn package() -> VerifiedPackage {
    VerifiedPackage {
        inf: PathBuf::from(r"C:\staging\catalog-x\hdx.inf"),
        catalog: PathBuf::from(r"C:\staging\catalog-x\hdx.cat"),
        catalog_os_attr: "2:10.0".into(),
        version: Some("6.0.9126.1".parse().unwrap()),
        date: DriverDate::new(2021, 3, 2).ok(),
        provider: Some("Realtek".into()),
        class_guid: Some(ClassGuid::new("{4d36e96c-e325-11ce-bfc1-08002be10318}").unwrap()),
        hardware_ids: vec![HardwareId::new(HWID).unwrap()],
    }
}

struct Check(VerifiedPackage);

impl PackageCheck for Check {
    fn kind(&self) -> SourceKind {
        SourceKind::Catalog
    }

    fn verify_staged<'a>(
        &'a self,
        _: &'a Candidate,
        _: &'a Staged,
    ) -> BoxFuture<'a, Result<VerifiedPackage, Failure>> {
        futures::future::ready(Ok(self.0.clone())).boxed()
    }
}

struct Ops {
    catalog: PathBuf,
    signer: Result<SignerClass, Failure>,
    /// The device Windows leaves behind.
    after: Device,
    installed: Mutex<Vec<(PathBuf, PackageKind)>>,
}

impl PackageOps for Ops {
    fn members(&self, inf: &Path) -> Result<PackageMembers, String> {
        Ok(PackageMembers {
            catalog: self.catalog.clone(),
            members: vec![inf.to_owned()],
            unused: vec![],
            missing: vec![],
        })
    }

    fn verify_signature(
        &self,
        _: PathBuf,
        _: Vec<PathBuf>,
    ) -> BoxFuture<'static, Result<SignerClass, Failure>> {
        futures::future::ready(self.signer.clone()).boxed()
    }

    fn install(
        &self,
        inf: PathBuf,
        _: DeviceInstanceId,
        kind: PackageKind,
    ) -> BoxFuture<'static, Result<PackageInstall, Failure>> {
        self.installed.lock().unwrap().push((inf, kind));
        futures::future::ready(Ok(PackageInstall {
            reboot_required: false,
            device_after: Some(self.after.clone()),
        }))
        .boxed()
    }
}

struct Reader(Device);

impl DeviceReader for Reader {
    fn read(&self, _: &DeviceInstanceId) -> BoxFuture<'_, Result<Option<Device>, Failure>> {
        futures::future::ready(Ok(Some(self.0.clone()))).boxed()
    }
}

struct Setup {
    pkg: VerifiedPackage,
    before: Device,
    after: Device,
    signer: Result<SignerClass, Failure>,
    catalog: PathBuf,
    staging: Option<PathBuf>,
    /// Microsoft's list, if any.
    microsoft: Option<detent_blocklist::MsPolicy>,
}

impl Setup {
    fn new() -> Self {
        let pkg = package();
        let mut after = device(vec![]);
        let i = after.installed.as_mut().unwrap();
        i.inf_name = "oem77.inf".into();
        i.version = pkg.version;
        Self {
            catalog: pkg.catalog.clone(),
            pkg,
            before: device(vec![]),
            after,
            signer: Ok(SignerClass::Whql),
            staging: Some(PathBuf::from(r"C:\staging")),
            microsoft: None,
        }
    }

    fn run(self, c: &Candidate) -> (Result<InstallOutcome, Failure>, Vec<(PathBuf, PackageKind)>) {
        let ops = Arc::new(Ops {
            catalog: self.catalog,
            signer: self.signer,
            after: self.after,
            installed: Mutex::new(vec![]),
        });
        let pi = PackageInstaller {
            checks: vec![Arc::new(Check(self.pkg))],
            ops: ops.clone(),
            devices: Arc::new(Reader(self.before)),
            blocklists: Arc::new(Store::fixed(Blocklist::default(), self.microsoft)),
            policy: PolicyOptions::default(),
            staging: self.staging,
        };
        let staged = Staged {
            candidate: c.id.clone(),
            token: "catalog-x".into(),
        };
        let r = futures::executor::block_on(pi.install(c, &staged));
        let done = ops.installed.lock().unwrap().clone();
        (r, done)
    }
}

#[test]
fn a_checked_package_is_installed_and_read_back() {
    let (r, done) = Setup::new().run(&candidate());
    let out = r.unwrap();
    assert_eq!(out.bound_after.unwrap().inf_name, "oem77.inf");
    assert_eq!(done.len(), 1);
    assert_eq!(done[0].1, PackageKind::FunctionDriver);
}

#[test]
fn a_package_for_other_devices_is_refused() {
    let mut s = Setup::new();
    s.pkg.hardware_ids = vec![HardwareId::new(r"PCI\VEN_8086&DEV_0001").unwrap()];
    let (r, done) = s.run(&candidate());
    assert_eq!(r.unwrap_err().kind, FailureKind::Verification);
    assert!(done.is_empty());
}

#[test]
fn an_extension_offered_as_a_device_driver_is_refused() {
    let mut s = Setup::new();
    s.pkg.class_guid = Some(ClassGuid::new(EXTENSION_CLASS_GUID).unwrap());
    let (r, done) = s.run(&candidate());
    let e = r.unwrap_err();
    assert_eq!(e.kind, FailureKind::Verification);
    assert!(e.message.contains("extension"), "{}", e.message);
    assert!(done.is_empty());
}

#[test]
fn the_certificate_decides_the_signer() {
    // The source claimed WHQL; the catalog is only Authenticode-signed,
    // weaker than the installed WHQL driver.
    let mut s = Setup::new();
    s.signer = Ok(SignerClass::Authenticode);
    let (r, done) = s.run(&candidate());
    let e = r.unwrap_err();
    assert_eq!(e.kind, FailureKind::Policy);
    assert!(e.message.contains("signature"), "{}", e.message);
    assert!(done.is_empty());
}

#[test]
fn the_inf_decides_the_version() {
    // The candidate claims 6.0.9126.1; the INF really is older than installed.
    let mut s = Setup::new();
    s.pkg.version = Some("6.0.7000.1".parse().unwrap());
    s.pkg.date = DriverDate::new(2019, 1, 1).ok();
    let (r, done) = s.run(&candidate());
    assert_eq!(r.unwrap_err().kind, FailureKind::Policy);
    assert!(done.is_empty());
}

#[test]
fn a_bad_signature_installs_nothing() {
    let mut s = Setup::new();
    s.signer = Err(Failure::new(
        FailureKind::Verification,
        "hdx.sys does not hash into the catalog",
        false,
    ));
    let (r, done) = s.run(&candidate());
    assert!(r.unwrap_err().message.contains("hash"));
    assert!(done.is_empty());
}

#[test]
fn a_second_catalog_is_refused() {
    let mut s = Setup::new();
    s.catalog = PathBuf::from(r"C:\staging\catalog-x\other.cat");
    let (r, done) = s.run(&candidate());
    assert_eq!(r.unwrap_err().kind, FailureKind::Verification);
    assert!(done.is_empty());
}

#[test]
fn windows_keeping_another_driver_fails_the_item() {
    let mut s = Setup::new();
    s.after = device(vec![]);
    let (r, done) = s.run(&candidate());
    let e = r.unwrap_err();
    assert_eq!(e.kind, FailureKind::Install);
    assert!(e.message.contains("Realtek 6.0.8000.1"), "{}", e.message);
    assert_eq!(done.len(), 1);
}

#[test]
fn an_extension_package_is_installed_as_one() {
    let mut s = Setup::new();
    s.pkg.class_guid = Some(ClassGuid::new(EXTENSION_CLASS_GUID).unwrap());
    s.pkg.provider = Some("SteelSeries ApS".into());
    let ext = InstalledDriver {
        inf_name: "oem200.inf".into(),
        provider: "SteelSeries ApS".into(),
        version: s.pkg.version,
        date: s.pkg.date,
        signer: SignerClass::Whql,
        match_rank: None,
    };
    s.after = device(vec![ext.clone()]);
    let mut c = candidate();
    c.class_guid = Some(ClassGuid::new(EXTENSION_CLASS_GUID).unwrap());
    c.provider = Some("SteelSeries ApS".into());
    let (r, done) = s.run(&c);
    assert_eq!(r.unwrap().bound_after, Some(ext));
    assert_eq!(done[0].1, PackageKind::Extension);
}

#[test]
fn a_payload_for_another_candidate_is_refused() {
    let s = Setup::new();
    let ops = Arc::new(Ops {
        catalog: s.catalog,
        signer: s.signer,
        after: s.after,
        installed: Mutex::new(vec![]),
    });
    let pi = PackageInstaller {
        checks: vec![Arc::new(Check(s.pkg))],
        ops,
        devices: Arc::new(Reader(s.before)),
        blocklists: Arc::new(Store::fixed(Blocklist::default(), None)),
        policy: PolicyOptions::default(),
        staging: s.staging,
    };
    let staged = Staged {
        candidate: CandidateId::new("catalog:00000000-0000-0000-0000-000000000000").unwrap(),
        token: "x".into(),
    };
    let e = futures::executor::block_on(pi.install(&candidate(), &staged)).unwrap_err();
    assert_eq!(e.kind, FailureKind::Verification);
}

#[test]
fn a_package_outside_staging_is_refused() {
    let mut s = Setup::new();
    s.pkg.inf = PathBuf::from(r"C:\Users\me\Downloads\hdx.inf");
    s.pkg.catalog = PathBuf::from(r"C:\Users\me\Downloads\hdx.cat");
    s.catalog = s.pkg.catalog.clone();
    let (r, done) = s.run(&candidate());
    assert_eq!(r.unwrap_err().kind, FailureKind::Verification);
    assert!(done.is_empty());
}

#[test]
fn match_rank_comes_from_the_inf_not_the_candidate() {
    // Device is currently bound via HardwareId(0); candidate claims HardwareId(0),
    // but the INF only matches a compatible id (worse match -> policy refuses).
    let compat = r"HDAUDIO\FUNC_01&VEN_10EC";
    let mut s = Setup::new();
    s.before.compatible_ids = vec![HardwareId::new(compat).unwrap()];
    s.pkg.hardware_ids = vec![HardwareId::new(compat).unwrap()];
    let (r, done) = s.run(&candidate());
    let e = r.unwrap_err();
    assert_eq!(e.kind, FailureKind::Policy);
    assert!(e.message.contains("matches"), "{}", e.message);
    assert!(done.is_empty());
}

#[test]
fn files_that_cant_be_checked_against_microsofts_list_are_refused() {
    let policy = r#"<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy"><FileRules>
<Deny ID="ID_DENY_X" Hash="0102030405060708090A0B0C0D0E0F1011121314"/></FileRules></SiPolicy>"#;
    let mut s = Setup::new();
    s.microsoft = Some(detent_blocklist::MsPolicy::parse(policy.as_bytes()).unwrap());
    // The package's files are not on this disk: they can't be shown to be
    // off the list.
    let (r, installed) = s.run(&candidate());
    let e = r.unwrap_err();
    assert_eq!(e.kind, FailureKind::Verification);
    assert!(
        e.message
            .contains("Microsoft's vulnerable driver blocklist"),
        "{}",
        e.message
    );
    assert!(installed.is_empty());
}

/// Signs by file name; checks nothing else.
struct SignedNames(&'static [(&'static str, SignerClass)]);

impl PackageOps for SignedNames {
    fn verify_signature(
        &self,
        _: PathBuf,
        members: Vec<PathBuf>,
    ) -> BoxFuture<'static, Result<SignerClass, Failure>> {
        let mut class = Err(verification("nothing to check"));
        for m in &members {
            let name = m.file_name().unwrap().to_str().unwrap();
            class = match (self.0.iter().find(|(n, _)| *n == name), &class) {
                (None, _) => Err(verification(format!("{name} is not covered"))),
                (Some((_, c)), Ok(before)) if c != before => Err(verification("mixed")),
                (Some((_, c)), _) => Ok(*c),
            };
            if class.is_err() {
                break;
            }
        }
        futures::future::ready(class).boxed()
    }

    fn install(
        &self,
        _: PathBuf,
        _: DeviceInstanceId,
        _: PackageKind,
    ) -> BoxFuture<'static, Result<PackageInstall, Failure>> {
        unreachable!("only the check is tested")
    }
}

/// A folder removed again even when an assertion fails.
struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A package folder with these files; `unused` ones are listed as such.
fn package_dir(tag: &str, members: &[&str], unused: &[&str]) -> (TempDir, PackageMembers) {
    let dir =
        TempDir(std::env::temp_dir().join(format!("detent-members-{tag}-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&dir.0);
    std::fs::create_dir_all(&dir.0).unwrap();
    let put = |n: &&str| {
        let p = dir.0.join(n);
        std::fs::write(&p, b"x").unwrap();
        p
    };
    let m = PackageMembers {
        catalog: put(&"nv.cat"),
        members: members.iter().map(put).collect(),
        unused: unused.iter().map(put).collect(),
        missing: vec![],
    };
    (dir, m)
}

#[test]
fn unsigned_files_no_device_uses_are_removed_before_the_install() {
    let ops = SignedNames(&[
        ("nv.inf", SignerClass::Whql),
        ("nv.sys", SignerClass::Whql),
        ("spare.dll", SignerClass::Whql),
        ("other.dll", SignerClass::Attestation),
    ]);
    let (dir, m) = package_dir(
        "removed",
        &["nv.inf", "nv.sys"],
        &["spare.dll", "dlssg.dll", "other.dll"],
    );
    let (signer, files) = futures::executor::block_on(verify_members(&ops, m, "test")).unwrap();
    assert_eq!(signer, SignerClass::Whql);
    let kept = ["nv.inf", "nv.sys", "spare.dll", "nv.cat"].map(|n| dir.0.join(n));
    assert_eq!(files, kept);
    assert!(kept.iter().all(|f| f.is_file()));
    assert!(!dir.0.join("dlssg.dll").exists());
    assert!(!dir.0.join("other.dll").exists());
}

#[test]
fn an_unsigned_file_a_device_uses_still_refuses_the_package() {
    let ops = SignedNames(&[("nv.inf", SignerClass::Whql)]);
    let (dir, m) = package_dir("refused", &["nv.inf", "nv.sys"], &["dlssg.dll"]);
    let e = futures::executor::block_on(verify_members(&ops, m, "test")).unwrap_err();
    assert_eq!(e.kind, FailureKind::Verification);
    assert!(e.message.contains("nv.sys"), "{}", e.message);
    // Refused as a whole: nothing was touched.
    assert!(dir.0.join("dlssg.dll").exists());
}

#[test]
fn an_unsigned_file_that_cannot_be_removed_refuses_the_package() {
    let ops = SignedNames(&[("nv.inf", SignerClass::Whql)]);
    let (dir, mut m) = package_dir("stuck", &["nv.inf"], &[]);
    m.unused = vec![dir.0.join("gone.dll")];
    let e = futures::executor::block_on(verify_members(&ops, m, "test")).unwrap_err();
    assert!(e.message.contains("could not be removed"), "{}", e.message);
}

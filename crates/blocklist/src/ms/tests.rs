use sha1::Sha1;
use sha2::{Digest, Sha256};

use super::*;
use crate::{
    pe::tests::{Spec, TempDir, build},
    sig::tests::{signed_data, tbs},
};

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect()
}

/// A trimmed policy in Microsoft's schema with one rule of each kind.
fn policy_xml(deny_sha256: &str) -> String {
    let bad_ca = hex_of(&Sha256::digest(tbs("Bad CA")));
    let oem_ca = hex_of(&Sha1::digest(tbs("Third Party CA")));
    let allowed_ca = hex_of(&Sha256::digest(tbs("Good CA")));
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy" PolicyType="Base Policy">
  <VersionEx>10.0.1.0</VersionEx>
  <FileRules>
    <Allow ID="ID_ALLOW_ALL_1" FriendlyName="" FileName="*" />
    <Deny ID="ID_DENY_HASH" FriendlyName="bad.sys Hash Sha256" Hash="{deny_sha256}" />
    <Deny ID="ID_DENY_NAME" FriendlyName="" FileName="worse.sys" MaximumFileVersion="3.0.0.0" />
    <FileAttrib ID="ID_FILEATTRIB_EVIL" FileName="Evil.sys" MinimumFileVersion="1.0.0.0" MaximumFileVersion="2.0.0.0" />
    <FileAttrib ID="ID_FILEATTRIB_PAN" ProductName="Pan Tool" MinimumFileVersion="1.0.0.1" />
    <FileAttrib ID="ID_FILEATTRIB_UNUSED" FileName="allowed.sys" />
  </FileRules>
  <Signers>
    <Signer ID="ID_SIGNER_ATTRIBS" Name="Some CA">
      <CertRoot Type="TBS" Value="{allowed_ca}" />
      <FileAttribRef RuleID="ID_FILEATTRIB_EVIL" />
      <FileAttribRef RuleID="ID_FILEATTRIB_PAN" />
    </Signer>
    <Signer ID="ID_SIGNER_BAD" Name="Bad CA">
      <CertRoot Type="TBS" Value="{bad_ca}" />
      <CertPublisher Value="Bad Ltd" />
    </Signer>
    <Signer ID="ID_SIGNER_OEM" Name="Third Party CA Bad OEM OPUS">
      <CertRoot Type="TBS" Value="{oem_ca}" />
      <CertOemID Value="Bad OEM" />
    </Signer>
    <Signer ID="ID_SIGNER_ALLOWED" Name="Good CA">
      <CertRoot Type="TBS" Value="{allowed_ca}" />
      <FileAttribRef RuleID="ID_FILEATTRIB_UNUSED" />
    </Signer>
  </Signers>
  <SigningScenarios>
    <SigningScenario Value="131" ID="ID_SIGNINGSCENARIO_DENIED" FriendlyName="">
      <ProductSigners>
        <DeniedSigners>
          <DeniedSigner SignerId="ID_SIGNER_ATTRIBS" />
          <DeniedSigner SignerId="ID_SIGNER_BAD" />
          <DeniedSigner SignerId="ID_SIGNER_OEM" />
        </DeniedSigners>
        <AllowedSigners>
          <AllowedSigner SignerId="ID_SIGNER_ALLOWED" />
        </AllowedSigners>
      </ProductSigners>
    </SigningScenario>
  </SigningScenarios>
</SiPolicy>"#
    )
}

fn policy() -> MsPolicy {
    MsPolicy::parse(policy_xml(&"AB".repeat(32)).as_bytes()).unwrap()
}

fn named(name: &'static str, v: [u16; 4]) -> Spec {
    Spec {
        version: Some((v, vec![("OriginalFilename", name)])),
        ..Spec::default()
    }
}

#[test]
fn reads_each_kind_of_rule() {
    let p = policy();
    assert_eq!(p.version, "10.0.1.0");
    // hash; worse.sys + Evil.sys + Pan Tool; two signer-wide rules
    assert_eq!(p.counts(), (1, 3, 2));
}

#[test]
fn blocks_a_file_by_its_hash() {
    let dir = TempDir::new("ms-hash");
    let bad = dir.file(
        "renamed.bin",
        &build(&Spec {
            payload: 9,
            ..Spec::default()
        }),
    );
    let sha256 = crate::pe::read(&bad).unwrap().sha256;
    let p = MsPolicy::parse(policy_xml(&hex_of(&sha256)).as_bytes()).unwrap();
    let inf = dir.file("x.inf", b"[Version]\r\n");
    let fine = dir.file("fine.sys", &build(&Spec::default()));
    assert_eq!(p.screen(&[inf.clone(), fine.clone()]).unwrap(), None);
    let hit = p.screen(&[inf, fine, bad.clone()]).unwrap().unwrap();
    assert_eq!((hit.file, hit.rule.as_str()), (bad, "ID_DENY_HASH"));
    assert_eq!(
        hit_reason("renamed.bin"),
        "renamed.bin is on Microsoft's vulnerable driver blocklist"
    );
}

fn hit_reason(name: &str) -> String {
    Hit {
        file: PathBuf::from("C:\\staging").join(name),
        rule: String::new(),
    }
    .reason()
}

#[test]
fn version_range_edges() {
    let dir = TempDir::new("ms-range");
    let p = policy();
    let check = |spec: &Spec| {
        let f = dir.file("f.sys", &build(spec));
        p.screen(&[f]).unwrap().map(|h| h.rule)
    };
    let evil = Some("ID_FILEATTRIB_EVIL".to_owned());
    assert_eq!(check(&named("Evil.sys", [1, 0, 0, 0])), evil);
    assert_eq!(check(&named("EVIL.SYS", [2, 0, 0, 0])), evil);
    assert_eq!(check(&named("Evil.sys", [2, 0, 0, 1])), None);
    assert_eq!(check(&named("Evil.sys", [0, 65535, 65535, 65535])), None);
    assert_eq!(
        check(&named("worse.sys", [0, 0, 0, 0])),
        Some("ID_DENY_NAME".into())
    );
    assert_eq!(check(&named("worse.sys", [3, 0, 0, 1])), None);
    // Only a minimum: every version.
    let pan = |v| Spec {
        version: Some((v, vec![("ProductName", "pan tool")])),
        ..Spec::default()
    };
    assert_eq!(check(&pan([0, 0, 0, 1])), Some("ID_FILEATTRIB_PAN".into()));
    assert_eq!(
        check(&pan([65535, 0, 0, 0])),
        Some("ID_FILEATTRIB_PAN".into())
    );
    // Rules of signers that are not denied don't count.
    assert_eq!(check(&named("allowed.sys", [1, 0, 0, 0])), None);
}

#[test]
fn blocks_by_signer_in_files_and_catalogs() {
    let dir = TempDir::new("ms-signer");
    let p = policy();
    let signed = |sig: Vec<u8>| {
        let f = dir.file(
            "s.sys",
            &build(&Spec {
                signature: Some(sig),
                ..Spec::default()
            }),
        );
        p.screen(&[f]).unwrap().map(|h| h.rule)
    };
    let bad = Some("ID_SIGNER_BAD".to_owned());
    assert_eq!(signed(signed_data(&["Bad Ltd", "Bad CA"], None, None)), bad);
    assert_eq!(
        signed(signed_data(&["Good Ltd", "Bad CA"], None, None)),
        None
    );
    assert_eq!(
        signed(signed_data(&["Bad Ltd", "Other CA"], None, None)),
        None
    );
    // The bad chain only in a nested signature.
    let nested = signed_data(&["Bad Ltd", "Bad CA"], None, None);
    assert_eq!(signed(signed_data(&["Fine"], None, Some(&nested))), bad);
    // Microsoft's hardware signing: the OEM name decides.
    let oem = Some("ID_SIGNER_OEM".to_owned());
    assert_eq!(
        signed(signed_data(
            &["MS HW", "Third Party CA"],
            Some("Bad OEM"),
            None
        )),
        oem
    );
    assert_eq!(
        signed(signed_data(
            &["MS HW", "Third Party CA"],
            Some("Good OEM"),
            None
        )),
        None
    );
    assert_eq!(
        signed(signed_data(&["MS HW", "Third Party CA"], None, None)),
        None
    );

    let cat = dir.file("pkg.CAT", &signed_data(&["Bad Ltd", "Bad CA"], None, None));
    assert_eq!(p.screen(&[cat]).unwrap().map(|h| h.rule), bad);
    let fine_cat = dir.file("ok.cat", &signed_data(&["Good Ltd", "Good CA"], None, None));
    assert_eq!(p.screen(&[fine_cat]).unwrap(), None);
}

#[test]
fn unreadable_files_are_errors_not_passes() {
    let dir = TempDir::new("ms-unreadable");
    let p = policy();
    let truncated = dir.file("t.sys", &build(&Spec::default())[..0x80]);
    assert!(p.screen(&[truncated]).is_err());
    let bad_sig = dir.file(
        "b.sys",
        &build(&Spec {
            signature: Some(vec![0x30, 0x05, 1]),
            ..Spec::default()
        }),
    );
    assert!(p.screen(&[bad_sig]).is_err());
    let bad_cat = dir.file("b.cat", b"not a signature");
    assert!(p.screen(&[bad_cat]).is_err());
    assert!(p.screen(&[dir.0.join("missing.sys")]).is_err());
}

#[test]
fn refuses_malformed_policies() {
    let ok = policy_xml(&"AB".repeat(32));
    let bad = |xml: &str| MsPolicy::parse(xml.as_bytes()).unwrap_err();
    assert!(matches!(bad("not xml"), PolicyError::Malformed(_)));
    assert!(matches!(
        bad("<Other xmlns=\"urn:x\"/>"),
        PolicyError::Malformed(_)
    ));
    assert!(matches!(
        bad(&ok.replace(&"AB".repeat(32), "XYZ")),
        PolicyError::Malformed(_)
    ));
    assert!(matches!(
        bad(&ok.replace("FileName=\"worse.sys\"", "FileName=\"*\"")),
        PolicyError::Malformed(_)
    ));
    assert!(matches!(
        bad(&ok.replace("RuleID=\"ID_FILEATTRIB_PAN\"", "RuleID=\"ID_NOPE\"")),
        PolicyError::Malformed(_)
    ));
    assert!(matches!(
        bad(&ok.replace(
            "MaximumFileVersion=\"2.0.0.0\"",
            "MaximumFileVersion=\"two\""
        )),
        PolicyError::Malformed(_)
    ));
    let empty = r#"<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy"><FileRules/></SiPolicy>"#;
    assert!(matches!(bad(empty), PolicyError::Malformed(_)));
    let huge = vec![b' '; MAX_XML + 1];
    assert_eq!(MsPolicy::parse(&huge).unwrap_err(), PolicyError::TooLarge);
    // A byte-order mark is fine.
    assert!(MsPolicy::parse(format!("\u{FEFF}{ok}").as_bytes()).is_ok());
}

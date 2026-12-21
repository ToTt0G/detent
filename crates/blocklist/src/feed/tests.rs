use super::*;

/// A throwaway key pair, made per test run.
pub(crate) struct Signer(minisign::KeyPair);

impl Signer {
    pub(crate) fn new() -> Self {
        Self(
            minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519)
                .unwrap(),
        )
    }

    pub(crate) fn public(&self) -> PublicKey {
        PublicKey::from_base64(&self.0.pk.to_base64()).unwrap()
    }

    pub(crate) fn sign(&self, data: &[u8]) -> Vec<u8> {
        minisign::sign(
            Some(&self.0.pk),
            &self.0.sk,
            data,
            Some("detent blocklist"),
            None,
        )
        .unwrap()
        .to_string()
        .into_bytes()
    }
}

pub(crate) fn list(serial: u64, expires: &str) -> Vec<u8> {
    format!(
        r#"{{"format":1,"serial":{serial},"expires":"{expires}","entries":[
          {{"hardware_id_prefix":"pci\\VEN_10EC&DEV_8168","provider":"Realtek",
            "versions":["10.0.0.0","10.0.0.9"],"reason":"drops the link after sleep"}},
          {{"provider":"Bad Vendor","reason":"ships a vulnerable kernel driver"}}]}}"#
    )
    .into_bytes()
}

fn date(s: &str) -> DriverDate {
    DriverDate::parse(s).unwrap()
}

#[test]
fn verifies_and_reads_a_signed_list() {
    let s = Signer::new();
    let bytes = list(3, "2027-06-30");
    let l = verify(&bytes, &s.sign(&bytes), &[s.public()]).unwrap();
    assert_eq!((l.serial, l.expires), (3, date("2027-06-30")));
    let e = &l.blocklist.entries[0];
    assert_eq!(
        e.hardware_id_prefix.as_deref(),
        Some("PCI\\VEN_10EC&DEV_8168")
    );
    assert_eq!(
        e.versions,
        Some(("10.0.0.0".parse().unwrap(), "10.0.0.9".parse().unwrap()))
    );
    assert_eq!(l.blocklist.entries[1].hardware_id_prefix, None);
}

#[test]
fn refuses_bad_signatures() {
    let s = Signer::new();
    let other = Signer::new();
    let bytes = list(3, "2027-06-30");
    let sig = s.sign(&bytes);
    assert_eq!(verify(&bytes, &sig, &[]), Err(FeedError::NoKey));
    assert!(matches!(
        verify(&bytes, &sig, &[other.public()]),
        Err(FeedError::BadSignature(_))
    ));
    let mut tampered = bytes.clone();
    tampered[30] ^= 1;
    assert!(matches!(
        verify(&tampered, &sig, &[s.public()]),
        Err(FeedError::BadSignature(_))
    ));
    assert!(matches!(
        verify(&bytes, b"garbage", &[s.public()]),
        Err(FeedError::BadSignature(_))
    ));
    assert!(matches!(
        verify(&bytes, &[0xFF, 0xFE], &[s.public()]),
        Err(FeedError::BadSignature(_))
    ));
    // Any of several keys (a rotation).
    assert!(verify(&bytes, &sig, &[other.public(), s.public()]).is_ok());
    let big = vec![b' '; MAX_LIST + 1];
    assert_eq!(verify(&big, &sig, &[s.public()]), Err(FeedError::TooLarge));
}

#[test]
fn refuses_malformed_lists_even_when_signed() {
    let s = Signer::new();
    let check = |json: &str| {
        let r = verify(json.as_bytes(), &s.sign(json.as_bytes()), &[s.public()]);
        assert!(matches!(r, Err(FeedError::Malformed(_))), "{json}: {r:?}");
    };
    let entry =
        |e: &str| format!(r#"{{"format":1,"serial":1,"expires":"2027-01-01","entries":[{e}]}}"#);
    check("not json");
    check(r#"{"format":2,"serial":1,"expires":"2027-01-01","entries":[]}"#);
    check(r#"{"format":1,"serial":1,"expires":"2027-02-30","entries":[]}"#);
    check(r#"{"format":1,"serial":-1,"expires":"2027-01-01","entries":[]}"#);
    check(r#"{"format":1,"serial":1,"expires":"2027-01-01","entries":[],"extra":1}"#);
    check(&entry(r#"{"reason":"blocks everything"}"#));
    check(&entry(r#"{"provider":"  ","reason":"blank"}"#));
    check(&entry(r#"{"provider":"X"}"#));
    check(&entry(r#"{"provider":"X","reason":""}"#));
    check(&entry(r#"{"provider":"X","reason":"a\nb"}"#));
    check(&entry(
        r#"{"provider":"X","reason":"r","versions":["2.0","1.0"]}"#,
    ));
    check(&entry(
        r#"{"provider":"X","reason":"r","versions":["1.0"]}"#,
    ));
    check(&entry(r#"{"provider":"X","reason":"r","colour":"red"}"#));
}

#[test]
fn serial_and_expiry_rules() {
    let s = Signer::new();
    let read = |serial, expires| {
        let b = list(serial, expires);
        (verify(&b, &s.sign(&b), &[s.public()]).unwrap(), b)
    };
    let today = date("2027-01-10");
    let (v5, b5) = read(5, "2027-06-30");
    let (v4, b4) = read(4, "2027-06-30");
    let (v6, b6) = read(6, "2027-06-30");
    assert_eq!(accept(&v5, &b5, None, today), Ok(()));
    assert_eq!(accept(&v6, &b6, Some((&v5, &b5)), today), Ok(()));
    assert_eq!(accept(&v5, &b5, Some((&v5, &b5)), today), Ok(()));
    assert_eq!(
        accept(&v4, &b4, Some((&v5, &b5)), today),
        Err(FeedError::Rollback { have: 5, got: 4 })
    );
    // Same serial, other bytes.
    let (v5b, b5b) = read(5, "2027-07-01");
    assert_eq!(
        accept(&v5b, &b5b, Some((&v5, &b5)), today),
        Err(FeedError::Rollback { have: 5, got: 5 })
    );
    // Expiry: the last day is still current.
    let (last, bl) = read(7, "2027-01-10");
    assert_eq!(accept(&last, &bl, Some((&v6, &b6)), today), Ok(()));
    assert_eq!(
        accept(&last, &bl, Some((&v6, &b6)), date("2027-01-11")),
        Err(FeedError::Expired("2027-01-10".into()))
    );
    assert!(!last.expired(today) && last.expired(date("2027-01-11")));
}

#[test]
fn dates_of_unix_times() {
    assert_eq!(date_of_unix(0), date("1970-01-01"));
    assert_eq!(date_of_unix(951_782_400), date("2000-02-29"));
    assert_eq!(date_of_unix(1_798_761_599), date("2026-12-31"));
    assert_eq!(date_of_unix(1_798_761_600), date("2027-01-01"));
}

#[test]
fn parses_key_files() {
    let s = Signer::new();
    let text = format!(
        "# comment\n\nuntrusted comment: minisign public key\n{}\n",
        s.0.pk.to_base64()
    );
    assert_eq!(parse_keys(&text).unwrap().len(), 1);
    assert!(parse_keys("# only comments\n").unwrap().is_empty());
    assert!(parse_keys("not a key").is_err());
}

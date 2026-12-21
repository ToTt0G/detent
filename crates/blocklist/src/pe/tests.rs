use std::path::PathBuf;

use sha2::{Digest, Sha256};

use super::*;

/// A file version and version strings.
pub(crate) type Version = ([u16; 4], Vec<(&'static str, &'static str)>);

/// What [`build`] puts in a test PE file.
#[derive(Debug, Clone, Default)]
pub(crate) struct Spec {
    /// File version and version strings.
    pub(crate) version: Option<Version>,
    /// One embedded `PKCS_SIGNED_DATA` blob.
    pub(crate) signature: Option<Vec<u8>>,
    /// PE32 instead of PE32+.
    pub(crate) pe32: bool,
    /// The optional header's checksum.
    pub(crate) checksum: u32,
    /// Bytes that make the file content differ.
    pub(crate) payload: u8,
}

fn utf16z(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn pad4(v: &mut Vec<u8>) {
    while !v.len().is_multiple_of(4) {
        v.push(0);
    }
}

fn vblock(key: &str, value: &[u8], text: bool, value_len: u16, children: &[Vec<u8>]) -> Vec<u8> {
    let mut b = vec![0, 0];
    b.extend(value_len.to_le_bytes());
    b.extend(u16::from(text).to_le_bytes());
    b.extend(utf16z(key));
    pad4(&mut b);
    b.extend(value);
    for c in children {
        pad4(&mut b);
        b.extend(c);
    }
    let len = u16::try_from(b.len()).unwrap().to_le_bytes();
    b[..2].copy_from_slice(&len);
    b
}

fn version_info(v: [u16; 4], strings: &[(&str, &str)]) -> Vec<u8> {
    let mut fixed = Vec::new();
    for x in [0xFEEF_04BD_u32, 0x0001_0000] {
        fixed.extend(x.to_le_bytes());
    }
    let ms = (u32::from(v[0]) << 16) | u32::from(v[1]);
    let ls = (u32::from(v[2]) << 16) | u32::from(v[3]);
    fixed.extend(ms.to_le_bytes());
    fixed.extend(ls.to_le_bytes());
    fixed.resize(52, 0);
    let strings: Vec<Vec<u8>> = strings
        .iter()
        .map(|(k, v)| {
            let chars = u16::try_from(v.encode_utf16().count() + 1).unwrap();
            vblock(k, &utf16z(v), true, chars, &[])
        })
        .collect();
    let table = vblock("040904b0", &[], true, 0, &strings);
    let sfi = vblock("StringFileInfo", &[], true, 0, &[table]);
    vblock("VS_VERSION_INFO", &fixed, false, 52, &[sfi])
}

fn put(b: &mut [u8], at: usize, v: &[u8]) {
    b[at..at + v.len()].copy_from_slice(v);
}

/// Offsets of the checksum and the security directory entry in [`build`]'s
/// output.
pub(crate) fn offsets(pe32: bool) -> (usize, usize) {
    let opt = 0x40 + 4 + 20;
    (opt + 64, opt + if pe32 { 96 } else { 112 } + 32)
}

/// A minimal PE file: one `.rsrc` section, optionally a version resource
/// and an embedded signature.
pub(crate) fn build(spec: &Spec) -> Vec<u8> {
    const RSRC_VA: u32 = 0x1000;
    let opt_size: u16 = if spec.pe32 { 224 } else { 240 };
    let mut f = vec![0u8; 0x200];
    put(&mut f, 0, b"MZ");
    put(&mut f, 0x3C, &0x40u32.to_le_bytes());
    put(&mut f, 0x40, b"PE\0\0");
    let coff = 0x44;
    put(&mut f, coff, &0x8664u16.to_le_bytes());
    put(&mut f, coff + 2, &1u16.to_le_bytes());
    put(&mut f, coff + 16, &opt_size.to_le_bytes());
    let opt = coff + 20;
    put(
        &mut f,
        opt,
        &(if spec.pe32 { 0x10Bu16 } else { 0x20B }).to_le_bytes(),
    );
    let (checksum, _) = offsets(spec.pe32);
    put(&mut f, checksum, &spec.checksum.to_le_bytes());
    let (n_dirs, dirs) = if spec.pe32 {
        (opt + 92, opt + 96)
    } else {
        (opt + 108, opt + 112)
    };
    put(&mut f, n_dirs, &16u32.to_le_bytes());

    // Resource tree: type 16 → name 1 → language 0x409 → data.
    let mut rsrc = vec![0u8; 0x58];
    if let Some((v, strings)) = &spec.version {
        let vi = version_info(*v, strings);
        for (dir, id, target) in [
            (0usize, 16u32, 0x8000_0018u32),
            (0x18, 1, 0x8000_0030),
            (0x30, 0x409, 0x48),
        ] {
            put(&mut rsrc, dir + 14, &1u16.to_le_bytes());
            put(&mut rsrc, dir + 16, &id.to_le_bytes());
            put(&mut rsrc, dir + 20, &target.to_le_bytes());
        }
        put(&mut rsrc, 0x48, &(RSRC_VA + 0x58).to_le_bytes());
        put(
            &mut rsrc,
            0x4C,
            &u32::try_from(vi.len()).unwrap().to_le_bytes(),
        );
        rsrc.extend(vi);
    }
    rsrc.push(spec.payload);
    let rsrc_len = u32::try_from(rsrc.len()).unwrap();
    rsrc.resize(rsrc.len().div_ceil(0x200) * 0x200, 0);
    put(&mut f, dirs + 16, &RSRC_VA.to_le_bytes());
    put(&mut f, dirs + 20, &rsrc_len.to_le_bytes());
    let sec = opt + usize::from(opt_size);
    put(&mut f, sec, b".rsrc\0\0\0");
    put(&mut f, sec + 8, &rsrc_len.to_le_bytes());
    put(&mut f, sec + 12, &RSRC_VA.to_le_bytes());
    put(
        &mut f,
        sec + 16,
        &u32::try_from(rsrc.len()).unwrap().to_le_bytes(),
    );
    put(&mut f, sec + 20, &0x200u32.to_le_bytes());
    f.extend(rsrc);

    if let Some(blob) = &spec.signature {
        let at = u32::try_from(f.len()).unwrap();
        let mut cert = Vec::new();
        cert.extend(u32::try_from(blob.len() + 8).unwrap().to_le_bytes());
        cert.extend(0x0200u16.to_le_bytes());
        cert.extend(2u16.to_le_bytes());
        cert.extend(blob);
        while !cert.len().is_multiple_of(8) {
            cert.push(0);
        }
        put(&mut f, dirs + 32, &at.to_le_bytes());
        put(
            &mut f,
            dirs + 36,
            &u32::try_from(cert.len()).unwrap().to_le_bytes(),
        );
        f.extend(cert);
    }
    f
}

/// A temporary directory removed on drop.
#[derive(Debug)]
pub(crate) struct TempDir(pub(crate) PathBuf);

impl TempDir {
    pub(crate) fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("detent-blocklist-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    pub(crate) fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, bytes).unwrap();
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn authenticode_hash_skips_checksum_directory_and_signature() {
    let dir = TempDir::new("pe-hash");
    for pe32 in [false, true] {
        let unsigned = build(&Spec {
            pe32,
            checksum: 1,
            ..Spec::default()
        });
        let signed = build(&Spec {
            pe32,
            checksum: 0xABCD,
            signature: Some(vec![0x30, 0x00]),
            ..Spec::default()
        });
        let a = read(&dir.file("a.sys", &unsigned)).unwrap();
        let b = read(&dir.file("b.sys", &signed)).unwrap();
        assert_eq!((&a.sha1, &a.sha256), (&b.sha1, &b.sha256), "pe32={pe32}");
        assert_eq!(b.signatures, [vec![0x30, 0x00]]);
        let (cs, sd) = offsets(pe32);
        let expected = Sha256::new()
            .chain_update(&unsigned[..cs])
            .chain_update(&unsigned[cs + 4..sd])
            .chain_update(&unsigned[sd + 8..])
            .finalize()
            .to_vec();
        assert_eq!(a.sha256, expected);
        let other = build(&Spec {
            pe32,
            payload: 7,
            ..Spec::default()
        });
        assert_ne!(read(&dir.file("c.sys", &other)).unwrap().sha256, a.sha256);
    }
}

#[test]
fn reads_the_version_resource() {
    let dir = TempDir::new("pe-version");
    let pe = build(&Spec {
        version: Some((
            [1, 2, 300, 65535],
            vec![
                ("OriginalFilename", "Evil.sys"),
                ("ProductName", "Evil Tool"),
                ("Comments", "x"),
            ],
        )),
        ..Spec::default()
    });
    let v = read(&dir.file("v.sys", &pe)).unwrap().version.unwrap();
    assert_eq!(v.file_version, Some(DriverVersion([1, 2, 300, 65535])));
    assert_eq!(v.original_filename, ["Evil.sys"]);
    assert_eq!(v.product_name, ["Evil Tool"]);
    assert!(v.internal_name.is_empty());
    assert_eq!(
        read(&dir.file("n.sys", &build(&Spec::default())))
            .unwrap()
            .version,
        None
    );
}

#[test]
fn refuses_malformed_files() {
    let dir = TempDir::new("pe-bad");
    let good = build(&Spec {
        version: Some(([1, 0, 0, 0], vec![("OriginalFilename", "a.sys")])),
        signature: Some(vec![0x30, 0x00]),
        ..Spec::default()
    });
    for cut in [2, 0x40, 0x90, 0x150] {
        assert!(
            read(&dir.file("cut.sys", &good[..cut])).is_err(),
            "cut at {cut:#x}"
        );
    }
    let mut bad_magic = good.clone();
    bad_magic[0x58] = 0x99;
    assert!(read(&dir.file("magic.sys", &bad_magic)).is_err());
    let mut bad_certs = good.clone();
    let (_, sd) = offsets(false);
    put(&mut bad_certs, sd + 4, &0x00FF_FFFFu32.to_le_bytes());
    assert!(matches!(
        read(&dir.file("certs.sys", &bad_certs)),
        Err(PeError::Malformed(_))
    ));
    let mut bad_vi = good.clone();
    put(&mut bad_vi, 0x200 + 0x58, &0xFFFFu16.to_le_bytes());
    assert!(read(&dir.file("vi.sys", &bad_vi)).is_err());
    assert!(!is_pe(&dir.file("x.inf", b"[Version]")).unwrap());
    assert!(!is_pe(&dir.file("empty", b"")).unwrap());
}

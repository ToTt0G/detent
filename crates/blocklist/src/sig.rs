//! What Microsoft's signer rules look at in an Authenticode signature (a
//! PKCS #7 `SignedData`, embedded in a `.sys` file or forming a `.cat`
//! catalog): every certificate's TBS hash, every certificate's subject
//! common name, and the OEM name Microsoft's hardware signing puts in the
//! signer's `SpcSpOpusInfo` program name. Nested signatures (a SHA-256
//! signature carried inside a SHA-1 one) are read too.
//!
//! Nothing here checks that a signature is valid: Windows does that
//! (`WinVerifyTrust` in `detent_wu::package`). A blocklist only needs to
//! know whom a signature names.

use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

pub use crate::der::Malformed;
use crate::der::{self, OID, SEQUENCE, SET, Tlv};

/// 1.2.840.113549.1.7.2, PKCS #7 signedData.
const OID_SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
/// 2.5.4.3, commonName.
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
/// 1.3.6.1.4.1.311.2.1.12, SpcSpOpusInfo.
const OID_OPUS: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0C];
/// 1.3.6.1.4.1.311.2.4.1, a nested signature.
const OID_NESTED: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x04, 0x01];

/// How deep nested signatures are followed.
const MAX_NESTING: u8 = 3;

/// Whom one signature (with its nested ones) names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignerFacts {
    /// SHA-1, SHA-256, SHA-384 and SHA-512 of every certificate's
    /// `TBSCertificate`. A rule's TBS value is one of these: its length
    /// says which (Windows picks the hash by the certificate's own
    /// signature algorithm).
    pub tbs_hashes: Vec<Vec<u8>>,
    /// Every certificate's subject common names.
    pub common_names: Vec<String>,
    /// Every signer's `SpcSpOpusInfo` program name (the OEM on Microsoft's
    /// hardware signatures).
    pub program_names: Vec<String>,
}

impl SignerFacts {
    /// Reads a DER `ContentInfo` holding `SignedData`.
    ///
    /// # Errors
    /// The blob is not such a structure.
    pub fn parse(content_info: &[u8]) -> Result<Self, Malformed> {
        let mut facts = Self::default();
        facts.add(content_info, 0)?;
        Ok(facts)
    }

    fn add(&mut self, content_info: &[u8], depth: u8) -> Result<(), Malformed> {
        let (ci, _) = der::expect(content_info, SEQUENCE)?;
        let (oid, rest) = der::expect(ci.value, OID)?;
        if oid.value != OID_SIGNED_DATA {
            return Err(Malformed);
        }
        let (explicit, _) = der::expect(rest, 0xA0)?;
        let (sd, _) = der::expect(explicit.value, SEQUENCE)?;
        for item in der::children(sd.value) {
            let item = item?;
            match item.tag {
                0xA0 => {
                    for cert in der::children(item.value) {
                        let cert = cert?;
                        if cert.tag == SEQUENCE {
                            self.add_certificate(cert)?;
                        }
                    }
                }
                SET => {
                    for si in der::children(item.value) {
                        self.add_signer_info(si?, depth)?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn add_certificate(&mut self, cert: Tlv<'_>) -> Result<(), Malformed> {
        let (tbs, _) = der::expect(cert.value, SEQUENCE)?;
        self.tbs_hashes.extend([
            Sha1::digest(tbs.raw).to_vec(),
            Sha256::digest(tbs.raw).to_vec(),
            Sha384::digest(tbs.raw).to_vec(),
            Sha512::digest(tbs.raw).to_vec(),
        ]);
        // version [0] (optional), serial, signature, issuer, validity, subject
        let fields = der::children(tbs.value)
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .skip_while(|t| t.tag == 0xA0)
            .collect::<Vec<_>>();
        let subject = fields.get(4).ok_or(Malformed)?;
        for rdn in der::children(subject.value) {
            for atv in der::children(rdn?.value) {
                let (oid, rest) = der::expect(atv?.value, OID)?;
                if oid.value == OID_CN {
                    let (value, _) = der::read(rest)?;
                    self.common_names.push(text(value));
                }
            }
        }
        Ok(())
    }

    fn add_signer_info(&mut self, si: Tlv<'_>, depth: u8) -> Result<(), Malformed> {
        for field in der::children(si.value) {
            let field = field?;
            let signed = match field.tag {
                0xA0 => true,
                0xA1 => false,
                _ => continue,
            };
            for attr in der::children(field.value) {
                let (oid, rest) = der::expect(attr?.value, OID)?;
                let (values, _) = der::expect(rest, SET)?;
                for v in der::children(values.value) {
                    let v = v?;
                    if signed && oid.value == OID_OPUS {
                        self.add_opus(v)?;
                    } else if !signed && oid.value == OID_NESTED && depth < MAX_NESTING {
                        self.add(v.raw, depth + 1)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn add_opus(&mut self, opus: Tlv<'_>) -> Result<(), Malformed> {
        for f in der::children(opus.value) {
            let f = f?;
            if f.tag == 0xA0 {
                // programName [0] EXPLICIT SpcString: unicode [0] or ascii [1]
                let (s, _) = der::read(f.value)?;
                let name = match s.tag {
                    0x80 => bmp(s.value),
                    0x81 => latin1(s.value),
                    _ => return Err(Malformed),
                };
                self.program_names.push(name);
            }
        }
        Ok(())
    }
}

fn text(v: Tlv<'_>) -> String {
    match v.tag {
        0x1E => bmp(v.value),
        0x0C => String::from_utf8_lossy(v.value).into_owned(),
        _ => latin1(v.value),
    }
}

fn bmp(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_be_bytes(c))
        .collect();
    String::from_utf16_lossy(&units)
}

fn latin1(b: &[u8]) -> String {
    b.iter().map(|&c| char::from(c)).collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let n = value.len();
        if n < 0x80 {
            out.push(u8::try_from(n).unwrap());
        } else {
            let b = u16::try_from(n).unwrap().to_be_bytes();
            out.extend([0x82, b[0], b[1]]);
        }
        out.extend(value);
        out
    }

    fn cat(parts: &[Vec<u8>]) -> Vec<u8> {
        parts.concat()
    }

    /// A `TBSCertificate` with only the fields this reader looks at.
    pub(crate) fn tbs(cn: &str) -> Vec<u8> {
        let atv = tlv(
            SEQUENCE,
            &cat(&[tlv(OID, OID_CN), tlv(0x0C, cn.as_bytes())]),
        );
        let name = tlv(SEQUENCE, &tlv(SET, &atv));
        tlv(
            SEQUENCE,
            &cat(&[
                tlv(0xA0, &tlv(0x02, &[2])),
                tlv(0x02, &[1]),
                tlv(SEQUENCE, &[]),
                name.clone(),
                tlv(SEQUENCE, &[]),
                name,
            ]),
        )
    }

    /// A `ContentInfo` with certificates for `cns`, one signer naming
    /// `program`, and optionally a nested signature.
    pub(crate) fn signed_data(
        cns: &[&str],
        program: Option<&str>,
        nested: Option<&[u8]>,
    ) -> Vec<u8> {
        let certs: Vec<u8> = cns
            .iter()
            .map(|cn| {
                tlv(
                    SEQUENCE,
                    &cat(&[tbs(cn), tlv(SEQUENCE, &[]), tlv(0x03, &[0])]),
                )
            })
            .collect::<Vec<_>>()
            .concat();
        let mut si = vec![tlv(0x02, &[1]), tlv(SEQUENCE, &[]), tlv(SEQUENCE, &[])];
        if let Some(p) = program {
            let units: Vec<u8> = p.encode_utf16().flat_map(u16::to_be_bytes).collect();
            let opus = tlv(SEQUENCE, &tlv(0xA0, &tlv(0x80, &units)));
            let attr = tlv(SEQUENCE, &cat(&[tlv(OID, OID_OPUS), tlv(SET, &opus)]));
            si.push(tlv(0xA0, &attr));
        }
        si.extend([tlv(SEQUENCE, &[]), tlv(0x04, &[0])]);
        if let Some(n) = nested {
            let attr = tlv(SEQUENCE, &cat(&[tlv(OID, OID_NESTED), tlv(SET, n)]));
            si.push(tlv(0xA1, &attr));
        }
        let sd = tlv(
            SEQUENCE,
            &cat(&[
                tlv(0x02, &[1]),
                tlv(SET, &[]),
                tlv(SEQUENCE, &[]),
                tlv(0xA0, &certs),
                tlv(SET, &tlv(SEQUENCE, &si.concat())),
            ]),
        );
        tlv(SEQUENCE, &cat(&[tlv(OID, OID_SIGNED_DATA), tlv(0xA0, &sd)]))
    }

    #[test]
    fn reads_names_hashes_and_nested_signatures() {
        let inner = signed_data(&["Inner CA"], Some("Inner OEM"), None);
        let blob = signed_data(
            &["Leaf Ltd", "Some CA"],
            Some("ENE Technology Inc."),
            Some(&inner),
        );
        let f = SignerFacts::parse(&blob).unwrap();
        assert_eq!(f.common_names, ["Leaf Ltd", "Some CA", "Inner CA"]);
        assert_eq!(f.program_names, ["ENE Technology Inc.", "Inner OEM"]);
        assert_eq!(f.tbs_hashes.len(), 12);
        assert!(
            f.tbs_hashes
                .contains(&Sha256::digest(tbs("Some CA")).to_vec())
        );
        assert!(
            f.tbs_hashes
                .contains(&Sha1::digest(tbs("Inner CA")).to_vec())
        );
    }

    #[test]
    fn refuses_malformed_blobs() {
        let good = signed_data(&["A"], None, None);
        for cut in [1, 5, good.len() / 2, good.len() - 1] {
            assert!(SignerFacts::parse(&good[..cut]).is_err(), "cut at {cut}");
        }
        let mut wrong_oid = good.clone();
        wrong_oid[6] ^= 0xFF;
        assert!(SignerFacts::parse(&wrong_oid).is_err());
        assert!(SignerFacts::parse(b"not der at all").is_err());
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later

//! What kind of Microsoft signature a driver catalog (`.cat`) claims, from
//! the extended-key-usage OIDs in its signer certificate:
//!
//! - `1.3.6.1.4.1.311.10.3.5` "Windows Hardware Driver Verification": WHQL
//!   (HLK-tested);
//! - `1.3.6.1.4.1.311.10.3.5.1` "Windows Hardware Driver Attested
//!   Verification": attestation-signed (not tested).
//!
//! This is a byte scan for the DER-encoded OIDs, not a signature check. It
//! classifies a Microsoft-signed catalog honestly as `Whql` or `Attestation`
//! (and rejects catalogs with neither EKU); the helper's `WinVerifyTrust`
//! on the catalog is what proves anything.

use detent_core::SignerClass;

/// DER `OBJECT IDENTIFIER` 1.3.6.1.4.1.311.10.3.5 (tag, length, value).
const WHQL_OID: &[u8] = &[
    0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0A, 0x03, 0x05,
];
/// DER `OBJECT IDENTIFIER` 1.3.6.1.4.1.311.10.3.5.1.
const ATTESTED_OID: &[u8] = &[
    0x06, 0x0B, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0A, 0x03, 0x05, 0x01,
];

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// The strongest Microsoft driver signature the catalog's certificates name:
/// `Whql`, `Attestation`, or `Unknown` if neither EKU appears.
#[must_use]
pub fn catalog_signer(cat: &[u8]) -> SignerClass {
    if contains(cat, WHQL_OID) {
        SignerClass::Whql
    } else if contains(cat, ATTESTED_OID) {
        SignerClass::Attestation
    } else {
        SignerClass::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_whql_from_attestation() {
        let mut whql = vec![0x30, 0x10];
        whql.extend_from_slice(WHQL_OID);
        assert_eq!(catalog_signer(&whql), SignerClass::Whql);
        let mut att = vec![0x30, 0x10];
        att.extend_from_slice(ATTESTED_OID);
        // The attested OID's bytes contain the WHQL value bytes, but not its
        // tag+length prefix, so it is not mistaken for WHQL.
        assert_eq!(catalog_signer(&att), SignerClass::Attestation);
        assert_eq!(catalog_signer(b"no oids"), SignerClass::Unknown);
    }
}

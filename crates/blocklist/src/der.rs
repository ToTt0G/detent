//! A small DER reader for the few PKCS #7 and X.509 fields the signer rules
//! need. It borrows from the input, accepts definite lengths only and
//! single-byte tags, and checks every length against what is left, so a
//! hostile signature can make it fail but not read out of bounds.

/// The input is not the DER this reader expects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("malformed DER")]
pub struct Malformed;

/// One tag-length-value.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Tlv<'a> {
    /// The tag byte (class, constructed bit and number).
    pub(crate) tag: u8,
    /// The contents.
    pub(crate) value: &'a [u8],
    /// Tag, length and contents: what a TBS hash covers.
    pub(crate) raw: &'a [u8],
}

pub(crate) const SEQUENCE: u8 = 0x30;
pub(crate) const SET: u8 = 0x31;
pub(crate) const OID: u8 = 0x06;

/// Reads one TLV from the front of `input`; returns it and the rest.
pub(crate) fn read(input: &[u8]) -> Result<(Tlv<'_>, &[u8]), Malformed> {
    let (&tag, rest) = input.split_first().ok_or(Malformed)?;
    if tag & 0x1F == 0x1F {
        return Err(Malformed); // multi-byte tag numbers: not used here
    }
    let (&first, rest) = rest.split_first().ok_or(Malformed)?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7F);
        // 0x80 is BER's indefinite length; more than 4 bytes is absurd here.
        if n == 0 || n > 4 || rest.len() < n {
            return Err(Malformed);
        }
        let len = rest[..n]
            .iter()
            .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
        (len, &rest[n..])
    };
    if rest.len() < len {
        return Err(Malformed);
    }
    let header = input.len() - rest.len();
    Ok((
        Tlv {
            tag,
            value: &rest[..len],
            raw: &input[..header + len],
        },
        &rest[len..],
    ))
}

/// Reads one TLV that must carry `tag`.
pub(crate) fn expect(input: &[u8], tag: u8) -> Result<(Tlv<'_>, &[u8]), Malformed> {
    let (t, rest) = read(input)?;
    if t.tag == tag {
        Ok((t, rest))
    } else {
        Err(Malformed)
    }
}

/// The TLVs inside a constructed value, in order.
pub(crate) fn children(mut input: &[u8]) -> impl Iterator<Item = Result<Tlv<'_>, Malformed>> {
    std::iter::from_fn(move || {
        if input.is_empty() {
            return None;
        }
        match read(input) {
            Ok((t, rest)) => {
                input = rest;
                Some(Ok(t))
            }
            Err(e) => {
                input = &[];
                Some(Err(e))
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_and_long_lengths() {
        let (t, rest) = read(&[0x04, 0x02, 0xAA, 0xBB, 0xFF]).unwrap();
        assert_eq!(
            (t.tag, t.value, rest),
            (0x04, &[0xAA, 0xBB][..], &[0xFF][..])
        );
        let mut long = vec![0x04, 0x81, 0x80];
        long.extend([0x11; 0x80]);
        let (t, rest) = read(&long).unwrap();
        assert_eq!((t.value.len(), t.raw.len(), rest.len()), (0x80, 0x83, 0));
    }

    #[test]
    fn refuses_what_it_cannot_bound() {
        assert_eq!(read(&[]).unwrap_err(), Malformed);
        assert_eq!(read(&[0x30]).unwrap_err(), Malformed);
        assert_eq!(read(&[0x30, 0x80, 0x00, 0x00]).unwrap_err(), Malformed); // indefinite
        assert_eq!(read(&[0x30, 0x05, 0x01]).unwrap_err(), Malformed); // too short
        assert_eq!(read(&[0x30, 0x85, 1, 1, 1, 1, 1]).unwrap_err(), Malformed);
        assert_eq!(read(&[0x1F, 0x01, 0x00]).unwrap_err(), Malformed);
        assert_eq!(expect(&[0x31, 0x00], SEQUENCE).unwrap_err(), Malformed);
        let bad: Vec<_> = children(&[0x02, 0x01, 0x05, 0x30, 0x09]).collect();
        assert!(bad[0].is_ok() && bad[1].is_err() && bad.len() == 2);
    }
}

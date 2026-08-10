//! Nix's nonstandard base32 codec.
//!
//! The alphabet drops `e o t u` from the conventional set, and digits are
//! emitted from the HIGH end of the bit string: character `i` (counting from
//! the end of the output) covers bits `[5i, 5i+5)` of the little-endian byte
//! sequence (`NarHash` rendering).

use std::fmt;

const ALPHABET: &[u8; 32] = b"0123456789abcdfghijklmnpqrsvwxyz";

/// Failure decoding a nix-base32 string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Base32Error {
    /// The input length can never be produced by encoding any byte sequence.
    InvalidLength(usize),
    /// A character outside the nix-base32 alphabet.
    InvalidChar(char),
    /// The trailing padding bits (beyond the decoded byte length) were not
    /// all zero, so the string is not a canonical encoding.
    NonZeroPadding,
}

impl fmt::Display for Base32Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength(len) => {
                write!(
                    f,
                    "invalid nix-base32 length {len}: not ceil(n*8/5) for any byte count n"
                )
            }
            Self::InvalidChar(c) => write!(f, "invalid nix-base32 character {c:?}"),
            Self::NonZeroPadding => write!(f, "non-zero padding bits in nix-base32 string"),
        }
    }
}

impl std::error::Error for Base32Error {}

/// Encodes bytes in nix-base32 (high-end-first digit order).
#[must_use]
pub fn nix_base32_encode(data: &[u8]) -> String {
    let len = (data.len() * 8).div_ceil(5);
    let mut out = String::with_capacity(len);
    for i in (0..len).rev() {
        let bit = i * 5;
        let byte = bit / 8;
        let shift = bit % 8;
        let mut c = data[byte] >> shift;
        // A shift of 0 means the digit sits entirely inside one byte; the
        // spill term would be `<< 8`, which u8 cannot express (and contributes
        // nothing anyway).
        if shift > 0 && byte + 1 < data.len() {
            c |= data[byte + 1] << (8 - shift);
        }
        out.push(char::from(ALPHABET[usize::from(c & 0x1f)]));
    }
    out
}

/// Decodes a nix-base32 string produced by [`nix_base32_encode`].
///
/// # Errors
///
/// Returns [`Base32Error`] for lengths no encoding can produce, characters
/// outside the alphabet, and non-canonical (non-zero) padding bits.
pub fn nix_base32_decode(s: &str) -> Result<Vec<u8>, Base32Error> {
    let n = s.len() * 5 / 8;
    if (n * 8).div_ceil(5) != s.len() {
        return Err(Base32Error::InvalidLength(s.len()));
    }
    let mut out = vec![0u8; n];
    for (pos, ch) in s.chars().enumerate() {
        let digit = digit_value(ch).ok_or(Base32Error::InvalidChar(ch))?;
        // The first character of the string is the HIGHEST digit (see encode).
        let i = s.len() - 1 - pos;
        let bit = i * 5;
        let byte = bit / 8;
        let shift = bit % 8;
        out[byte] |= digit << shift;
        if shift > 0 {
            let carry = digit >> (8 - shift);
            if byte + 1 < n {
                out[byte + 1] |= carry;
            } else if carry != 0 {
                return Err(Base32Error::NonZeroPadding);
            }
        }
    }
    Ok(out)
}

fn digit_value(ch: char) -> Option<u8> {
    if !ch.is_ascii() {
        return None;
    }
    let b = ch as u8;
    ALPHABET
        .iter()
        .position(|&a| a == b)
        .map(|i| u8::try_from(i).expect("alphabet index fits in u8"))
}

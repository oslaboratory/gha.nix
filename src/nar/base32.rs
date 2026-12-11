//! Nix's nonstandard base32 encoding.
//!
//! The alphabet drops `e o t u` from the conventional set, and digits are
//! emitted from the HIGH end of the bit string: character `i` (counting from
//! the end of the output) covers bits `[5i, 5i+5)` of the little-endian byte
//! sequence (`NarHash` rendering).

const ALPHABET: &[u8; 32] = b"0123456789abcdfghijklmnpqrsvwxyz";

/// Tests membership in the Nix base32 alphabet without decoding a digit.
#[must_use]
pub fn is_nix_base32_byte(b: u8) -> bool {
    ALPHABET.contains(&b)
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digits_run_from_high_end_to_low_end() {
        assert_eq!(nix_base32_encode(&[0x34, 0x12]), "04il");
    }
}

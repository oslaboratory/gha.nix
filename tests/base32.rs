use gha_nix_cache::nar::{is_nix_base32_byte, nix_base32_encode};

#[test]
fn matches_nix_base32_golden_vectors() {
    for (hex, encoded) in [
        ("", ""),
        ("ff", "7z"),
        ("0001", "0080"),
        ("0100", "0001"),
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "07qy3lf1n6hr30bic58l2c91240g1q6hq2qa1440f1h50h1h4080",
        ),
        (
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73",
        ),
        (
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "1b8m03r63zqhnjf7l5wnldhh7c134ap5vpj0850ymkq1iyzicy5s",
        ),
    ] {
        let bytes = data_encoding::HEXLOWER.decode(hex.as_bytes()).unwrap();
        assert_eq!(nix_base32_encode(&bytes), encoded, "encoding {hex}");
    }
}

#[test]
fn recognizes_exactly_the_nix_base32_alphabet() {
    let alphabet = b"0123456789abcdfghijklmnpqrsvwxyz";
    for byte in u8::MIN..=u8::MAX {
        assert_eq!(is_nix_base32_byte(byte), alphabet.contains(&byte), "{byte}");
    }
}

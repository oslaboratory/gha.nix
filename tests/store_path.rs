use gha_nix_cache::nar::{StorePath, StorePathError};

const VALID: &str = "/nix/store/7rjj86a3kaxpsjzzbjjmm8l6p9vhwi5w-hello-2.12.2";

#[test]
fn parses_valid_path() {
    let path = StorePath::parse(VALID).unwrap();
    assert_eq!(path.as_str(), VALID);
    assert_eq!(path.hash_part(), "7rjj86a3kaxpsjzzbjjmm8l6p9vhwi5w");
}

#[test]
fn accepts_full_name_charset() {
    assert!(StorePath::parse("/nix/store/00000000000000000000000000000000-a+b.c_d?e=f-G9").is_ok());
}

#[test]
fn rejects_wrong_prefix() {
    for bad in [
        "",
        "hello",
        "/nix/var/7rjj86a3kaxpsjzzbjjmm8l6p9vhwi5w-x",
        "nix/store/7rjj86a3kaxpsjzzbjjmm8l6p9vhwi5w-x",
    ] {
        assert_eq!(
            StorePath::parse(bad),
            Err(StorePathError::MissingStoreDir),
            "{bad:?}"
        );
    }
}

#[test]
fn rejects_bad_hash_part() {
    // Too short, bad charset ('e' not in the nix alphabet), uppercase, and a
    // 33-char hash (no '-' at position 32).
    for bad in [
        "/nix/store/7rjj86a3-x",
        "/nix/store/erjj86a3kaxpsjzzbjjmm8l6p9vhwi5w-x",
        "/nix/store/7RJJ86A3KAXPSJZZBJJMM8L6P9VHWI5W-x",
        "/nix/store/7rjj86a3kaxpsjzzbjjmm8l6p9vhwi5w0-x",
    ] {
        assert_eq!(
            StorePath::parse(bad),
            Err(StorePathError::InvalidHashPart),
            "{bad:?}"
        );
    }
}

#[test]
fn rejects_missing_or_invalid_name() {
    assert_eq!(
        StorePath::parse("/nix/store/7rjj86a3kaxpsjzzbjjmm8l6p9vhwi5w"),
        Err(StorePathError::MissingName)
    );
    assert_eq!(
        StorePath::parse("/nix/store/7rjj86a3kaxpsjzzbjjmm8l6p9vhwi5w-"),
        Err(StorePathError::MissingName)
    );
    assert_eq!(
        StorePath::parse("/nix/store/7rjj86a3kaxpsjzzbjjmm8l6p9vhwi5w-a b"),
        Err(StorePathError::InvalidName)
    );
    assert_eq!(
        StorePath::parse("/nix/store/7rjj86a3kaxpsjzzbjjmm8l6p9vhwi5w-a/b"),
        Err(StorePathError::InvalidName)
    );
}

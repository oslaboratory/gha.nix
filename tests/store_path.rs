use gha_nix_cache::nar::{STORE_DIR, StoreHash, StorePath, StorePathError};

const VALID: &str = "/nix/store/7rjj86a3kaxpsjzzbjjmm8l6p9vhwi5w-hello-2.12.2";
const HASH: &str = "7rjj86a3kaxpsjzzbjjmm8l6p9vhwi5w";

#[test]
fn parses_valid_path() {
    let path = StorePath::parse(VALID).unwrap();
    assert_eq!(path.as_str(), VALID);
    assert_eq!(path.hash(), HASH.parse::<StoreHash>().unwrap());
    assert_eq!(path.hash().to_string(), HASH);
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

#[test]
fn applies_nix_check_name_rules() {
    let with_name = |name: &str| StorePath::parse(&format!("{STORE_DIR}/{HASH}-{name}"));
    let longest = "x".repeat(211);
    assert_eq!(with_name(&longest).unwrap().name(), longest);
    assert_eq!(
        with_name(&"x".repeat(212)),
        Err(StorePathError::InvalidName)
    );
    assert_eq!(with_name(".foo").unwrap().name(), ".foo");
    for invalid in [".", "..", ".-foo", "..-foo"] {
        assert_eq!(with_name(invalid), Err(StorePathError::InvalidName));
    }
}

#[test]
fn store_hash_serialization_keeps_the_validated_cache_key() {
    let hash = StoreHash::parse(HASH).unwrap();
    let json = serde_json::to_string(&hash).unwrap();
    assert_eq!(json, format!("\"{HASH}\""));
    assert_eq!(serde_json::from_str::<StoreHash>(&json).unwrap(), hash);
    assert_eq!(
        StoreHash::parse(&HASH[..31]),
        Err(StorePathError::InvalidHashPart)
    );
    assert!(serde_json::from_str::<StoreHash>(&json.replace('7', "e")).is_err());
}

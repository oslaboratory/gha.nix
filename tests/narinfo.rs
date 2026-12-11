use ed25519_dalek::{Signature, SigningKey};
use gha_nix_cache::nar::{Compression, NarInfo, NarInfoError};

const FULL: &str = "StorePath: /nix/store/7rjj86a3kaxpsjzzbjjmm8l6p9vhwi5w-hello-2.12.2\n\
URL: nar/1w1fff338fvdw53sqgamddn1b2xgds473pv6y13gizdbqjv4i5p3.nar.zst\n\
Compression: zstd\n\
FileHash: sha256:1w1fff338fvdw53sqgamddn1b2xgds473pv6y13gizdbqjv4i5p3\n\
FileSize: 41904\n\
NarHash: sha256:0yzhigwjl6bws649vcs2asa4lbs8hg93hyix187gc7s7a74w5h80\n\
NarSize: 206104\n\
References: 7rjj86a3kaxpsjzzbjjmm8l6p9vhwi5w-hello-2.12.2 ayg5rhjhi9ic73hqw33mjqjxwv59ndym-glibc-2.39-52\n\
Deriver: s6c2vpwj77xrvf0jmnrsnznff7l1y152-hello-2.12.2.drv\n\
Sig: cache.nixos.org-1:aaaFakeSigBytesForRoundtripOnlyaaaFakeSigBytesForRoundtripOnly+base64pad==\n\
Sig: extra-key-1:bbbFakeSigBytesForRoundtripOnlybbbFakeSigBytesForRoundtripOnly+base64pad==\n\
CA: fixed:r:sha256:1w1fff338fvdw53sqgamddn1b2xgds473pv6y13gizdbqjv4i5p3\n\
Provenance:   { \"builder\" : \"example\", \"line\" : \"hello\\nworld\" }  \n";

#[test]
fn roundtrip_all_fields() {
    let info = NarInfo::parse(FULL).unwrap();
    assert_eq!(
        info.store_path,
        "/nix/store/7rjj86a3kaxpsjzzbjjmm8l6p9vhwi5w-hello-2.12.2"
    );
    assert_eq!(info.compression, Compression::Zstd);
    assert_eq!(info.file_size, Some(41904));
    assert_eq!(info.nar_size, 206_104);
    assert_eq!(info.references.len(), 2);
    assert_eq!(info.sigs.len(), 2);
    assert!(info.sigs[0].starts_with("cache.nixos.org-1:"));
    assert_eq!(
        std::path::Path::new(info.deriver.as_deref().unwrap()).extension(),
        Some("drv".as_ref())
    );
    assert!(info.ca.as_deref().unwrap().starts_with("fixed:r:"));
    assert_eq!(
        info.provenance(),
        Some(r#"  { "builder" : "example", "line" : "hello\nworld" }  "#)
    );
    let without_provenance = FULL.split_once("Provenance:").unwrap().0;
    assert_eq!(
        NarInfo::parse(without_provenance).unwrap().fingerprint(),
        info.fingerprint()
    );
    // Emission must be byte-identical for a document already in nix order.
    assert_eq!(info.to_string(), FULL);
    assert_eq!(NarInfo::parse(&info.to_string()).unwrap(), info);
}

fn minimal() -> String {
    "StorePath: /nix/store/7rjj86a3kaxpsjzzbjjmm8l6p9vhwi5w-hello-2.12.2\n\
        URL: nar/x.nar\n\
        NarHash: sha256:0yzhigwjl6bws649vcs2asa4lbs8hg93hyix187gc7s7a74w5h80\n\
        NarSize: 206104\n"
        .to_owned()
}

#[test]
fn missing_compression_is_bzip2() {
    let info = NarInfo::parse(&minimal()).unwrap();
    assert_eq!(info.compression, Compression::Bzip2);
    assert_eq!(info.references, Vec::<String>::new());
    assert_eq!(info.deriver, None);
    // Re-emission makes the legacy default explicit.
    assert!(info.to_string().contains("Compression: bzip2\n"));
}

#[test]
fn unknown_deriver_is_none() {
    let text = minimal() + "Deriver: unknown-deriver\n";
    assert_eq!(NarInfo::parse(&text).unwrap().deriver, None);
}

#[test]
fn duplicate_references_is_error() {
    let text = minimal() + "References: a-x\nReferences: b-y\n";
    assert_eq!(
        NarInfo::parse(&text),
        Err(NarInfoError::DuplicateField("References"))
    );
}

#[test]
fn empty_fields_with_or_without_the_separator_space_are_equivalent() {
    let expected = NarInfo::parse(&minimal()).unwrap();
    for suffix in [
        "References:\nCompression:\n",
        "References: \nCompression: \n",
    ] {
        let info = NarInfo::parse(&(minimal() + suffix)).unwrap();
        assert_eq!(info, expected);
        assert!(info.to_string().contains("\nReferences: \n"));
    }
    assert_eq!(NarInfo::parse(&(minimal() + "Key:\n")).unwrap(), expected);
}

#[test]
fn compression_preserves_known_and_unknown_values() {
    for (value, expected) in [
        ("none", Compression::None),
        ("zstd", Compression::Zstd),
        ("xz", Compression::Xz),
        ("future", Compression::Other("future".to_owned())),
    ] {
        let info = NarInfo::parse(&format!("{}Compression: {value}\n", minimal())).unwrap();
        assert_eq!(info.compression, expected);
        assert_eq!(NarInfo::parse(&info.to_string()).unwrap(), info);
    }
}

#[test]
fn missing_required_fields_error() {
    assert_eq!(
        NarInfo::parse("URL: nar/x.nar\nNarHash: sha256:0\nNarSize: 1\n"),
        Err(NarInfoError::MissingField("StorePath"))
    );
    assert_eq!(
        NarInfo::parse(&minimal().replace("NarSize: 206104\n", "")),
        Err(NarInfoError::MissingField("NarSize"))
    );
    assert_eq!(
        NarInfo::parse(&minimal().replace("NarSize: 206104", "NarSize: many")),
        Err(NarInfoError::InvalidInteger("NarSize"))
    );
    assert!(matches!(
        NarInfo::parse("garbage line without separator\n"),
        Err(NarInfoError::MalformedLine(_))
    ));
}

#[test]
fn fingerprint_vector() {
    let mut info = NarInfo::parse(&minimal()).unwrap();
    info.references = vec![
        "7rjj86a3kaxpsjzzbjjmm8l6p9vhwi5w-hello-2.12.2".to_owned(),
        "ayg5rhjhi9ic73hqw33mjqjxwv59ndym-glibc-2.39-52".to_owned(),
    ];
    assert_eq!(
        info.fingerprint(),
        "1;/nix/store/7rjj86a3kaxpsjzzbjjmm8l6p9vhwi5w-hello-2.12.2;\
            sha256:0yzhigwjl6bws649vcs2asa4lbs8hg93hyix187gc7s7a74w5h80;206104;\
            /nix/store/7rjj86a3kaxpsjzzbjjmm8l6p9vhwi5w-hello-2.12.2,\
            /nix/store/ayg5rhjhi9ic73hqw33mjqjxwv59ndym-glibc-2.39-52"
    );
    info.references.clear();
    assert!(info.fingerprint().ends_with(";206104;"));
}

#[test]
fn sign_appends_verifiable_signature() {
    let mut info = NarInfo::parse(&minimal()).unwrap();
    let key = SigningKey::from_bytes(&[7u8; 32]);
    info.sign("test-key-1", &key);
    let sig = info.sigs.last().unwrap();
    let encoded = sig.strip_prefix("test-key-1:").expect("key name prefix");
    let bytes = data_encoding::BASE64
        .decode(encoded.as_bytes())
        .expect("padded base64");
    let signature = Signature::from_bytes(&bytes.try_into().expect("64-byte signature"));
    key.verifying_key()
        .verify_strict(info.fingerprint().as_bytes(), &signature)
        .expect("signature verifies over the fingerprint");
    assert!(info.to_string().contains(&format!("Sig: {sig}\n")));
}

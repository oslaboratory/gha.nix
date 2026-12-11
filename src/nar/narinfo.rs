//! The `.narinfo` text format, fingerprinting, and ed25519 signing.
//!
//! Field semantics and emission order match nix's `.narinfo` handling:
//! `Name: value` lines, required
//! StorePath/URL/NarHash/NarSize, and the legacy quirk that a missing (or
//! empty) `Compression` means bzip2.

use std::fmt;

use ed25519_dalek::{Signer, SigningKey};

use super::STORE_DIR;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Compression {
    None,
    Zstd,
    Xz,
    #[default]
    Bzip2,
    Other(String),
}

impl Compression {
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::None => "none",
            Self::Zstd => "zstd",
            Self::Xz => "xz",
            Self::Bzip2 => "bzip2",
            Self::Other(value) => value,
        }
    }
}

impl fmt::Display for Compression {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<&str> for Compression {
    fn from(value: &str) -> Self {
        match value {
            "none" => Self::None,
            "zstd" => Self::Zstd,
            "xz" => Self::Xz,
            "" | "bzip2" => Self::Bzip2,
            other => Self::Other(other.to_owned()),
        }
    }
}

/// Parsed `.narinfo` metadata for one store path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NarInfo {
    pub store_path: String,
    pub url: String,
    pub compression: Compression,
    pub file_hash: Option<String>,
    pub file_size: Option<u64>,
    pub nar_hash: String,
    pub nar_size: u64,
    /// Reference basenames (`<hash>-<name>`, no `/nix/store/` prefix).
    pub references: Vec<String>,
    /// Deriver basename; `unknown-deriver` parses as `None`.
    pub deriver: Option<String>,
    /// `<keyName>:<base64 signature>` entries, in input order.
    pub sigs: Vec<String>,
    pub ca: Option<String>,
    provenance: Option<String>,
}

/// Failure parsing a `.narinfo` document.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NarInfoError {
    #[error("narinfo is missing required field {0}")]
    MissingField(&'static str),
    #[error("narinfo field {0} appears more than once")]
    DuplicateField(&'static str),
    #[error("narinfo line {0} must be 'Name: value' or 'Name:'")]
    MalformedLine(usize),
    #[error("narinfo field {0} is not an unsigned integer")]
    InvalidInteger(&'static str),
    #[error("narinfo Provenance must fit on one line of JSON")]
    InvalidProvenance,
}

impl NarInfo {
    #[must_use]
    pub fn new(
        store_path: String,
        url: String,
        compression: Compression,
        nar_hash: String,
        nar_size: u64,
    ) -> Self {
        Self {
            store_path,
            url,
            compression,
            file_hash: None,
            file_size: None,
            nar_hash,
            nar_size,
            references: Vec::new(),
            deriver: None,
            sigs: Vec::new(),
            ca: None,
            provenance: None,
        }
    }

    /// Single-line JSON preserved verbatim and excluded from the Nix fingerprint.
    #[must_use]
    pub fn provenance(&self) -> Option<&str> {
        self.provenance.as_deref()
    }

    /// # Errors
    ///
    /// Returns [`NarInfoError::InvalidProvenance`] without changing the current value
    /// when the replacement is multiline or malformed JSON.
    pub fn set_provenance(&mut self, provenance: Option<String>) -> Result<(), NarInfoError> {
        if let Some(value) = &provenance {
            validate_provenance(value)?;
        }
        self.provenance = provenance;
        Ok(())
    }

    /// Parses a `.narinfo` document.
    ///
    /// Unknown keys are ignored; `Sig` may repeat (order preserved);
    /// `Deriver: unknown-deriver` yields `None`; a missing or empty
    /// `Compression` yields `"bzip2"` (legacy default); an absent
    /// `References` line and an empty one both yield an empty vec.
    ///
    /// # Errors
    ///
    /// Returns [`NarInfoError`] on malformed lines, duplicated `References`,
    /// `CA`, or `Provenance`, invalid sizes or provenance, and missing fields.
    pub fn parse(s: &str) -> Result<Self, NarInfoError> {
        let mut store_path = None;
        let mut url = None;
        let mut compression = Compression::default();
        let mut file_hash = None;
        let mut file_size = None;
        let mut nar_hash = None;
        let mut nar_size = None;
        let mut references: Option<Vec<String>> = None;
        let mut deriver = None;
        let mut sigs = Vec::new();
        let mut ca: Option<String> = None;
        let mut provenance = None;

        for (index, line) in s.split('\n').enumerate() {
            if line.is_empty() {
                continue;
            }
            let (key, value) = line
                .split_once(':')
                .and_then(|(key, value)| {
                    let value = if value.is_empty() {
                        value
                    } else {
                        value.strip_prefix(' ')?
                    };
                    Some((key, value))
                })
                .ok_or(NarInfoError::MalformedLine(index + 1))?;
            match key {
                "StorePath" => store_path = Some(value.to_owned()),
                "URL" => url = Some(value.to_owned()),
                "Compression" => compression = Compression::from(value),
                "FileHash" => file_hash = Some(value.to_owned()),
                "FileSize" => file_size = Some(parse_u64(value, "FileSize")?),
                "NarHash" => nar_hash = Some(value.to_owned()),
                "NarSize" => nar_size = Some(parse_u64(value, "NarSize")?),
                "References" => {
                    if references.is_some() {
                        return Err(NarInfoError::DuplicateField("References"));
                    }
                    references = Some(value.split_whitespace().map(str::to_owned).collect());
                }
                "Deriver" => {
                    deriver = (value != "unknown-deriver").then(|| value.to_owned());
                }
                "Sig" => sigs.push(value.to_owned()),
                "CA" => {
                    if ca.is_some() {
                        return Err(NarInfoError::DuplicateField("CA"));
                    }
                    ca = Some(value.to_owned());
                }
                "Provenance" => {
                    if provenance.is_some() {
                        return Err(NarInfoError::DuplicateField("Provenance"));
                    }
                    validate_provenance(value)?;
                    provenance = Some(value.to_owned());
                }
                _ => {}
            }
        }

        Ok(Self {
            store_path: store_path.ok_or(NarInfoError::MissingField("StorePath"))?,
            url: url.ok_or(NarInfoError::MissingField("URL"))?,
            compression,
            file_hash,
            file_size,
            nar_hash: nar_hash.ok_or(NarInfoError::MissingField("NarHash"))?,
            nar_size: nar_size.ok_or(NarInfoError::MissingField("NarSize"))?,
            references: references.unwrap_or_default(),
            deriver,
            sigs,
            ca,
            provenance,
        })
    }

    /// The string that gets ed25519-signed:
    /// `1;<path>;<nar hash>;<nar size>;<comma-joined FULL reference paths>`.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let mut fp = format!("1;{};{};{};", self.store_path, self.nar_hash, self.nar_size);
        for (i, r) in self.references.iter().enumerate() {
            if i > 0 {
                fp.push(',');
            }
            fp.push_str(STORE_DIR);
            fp.push('/');
            fp.push_str(r);
        }
        fp
    }

    /// Appends `Sig: <key_name>:<base64 detached signature>` over
    /// [`Self::fingerprint`].
    pub fn sign(&mut self, key_name: &str, key: &SigningKey) {
        let signature = key.sign(self.fingerprint().as_bytes());
        let encoded = data_encoding::BASE64.encode(&signature.to_bytes());
        self.sigs.push(format!("{key_name}:{encoded}"));
    }
}

/// Emits the document in nix's field order; `References` is always present
/// (even when empty) because some consumers treat its absence as corruption.
impl fmt::Display for NarInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "StorePath: {}", self.store_path)?;
        writeln!(f, "URL: {}", self.url)?;
        writeln!(f, "Compression: {}", self.compression)?;
        if let Some(file_hash) = &self.file_hash {
            writeln!(f, "FileHash: {file_hash}")?;
        }
        if let Some(file_size) = self.file_size {
            writeln!(f, "FileSize: {file_size}")?;
        }
        writeln!(f, "NarHash: {}", self.nar_hash)?;
        writeln!(f, "NarSize: {}", self.nar_size)?;
        f.write_str("References:")?;
        if self.references.is_empty() {
            f.write_str(" ")?;
        }
        for reference in &self.references {
            write!(f, " {reference}")?;
        }
        writeln!(f)?;
        if let Some(deriver) = &self.deriver {
            writeln!(f, "Deriver: {deriver}")?;
        }
        for sig in &self.sigs {
            writeln!(f, "Sig: {sig}")?;
        }
        if let Some(ca) = &self.ca {
            writeln!(f, "CA: {ca}")?;
        }
        if let Some(provenance) = &self.provenance {
            writeln!(f, "Provenance: {provenance}")?;
        }
        Ok(())
    }
}

fn validate_provenance(value: &str) -> Result<(), NarInfoError> {
    if value.contains(['\r', '\n'])
        || !(value.is_empty() || serde_json::from_str::<serde::de::IgnoredAny>(value).is_ok())
    {
        return Err(NarInfoError::InvalidProvenance);
    }
    Ok(())
}

fn parse_u64(value: &str, field: &'static str) -> Result<u64, NarInfoError> {
    value
        .parse()
        .map_err(|_| NarInfoError::InvalidInteger(field))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = "StorePath: /nix/store/0000000000000000000000000000000a-example\n\
        URL: nar/example.nar\nNarHash: sha256:0\nNarSize: 512\n";

    #[test]
    fn empty_fields_and_missing_compression_follow_nix_defaults() {
        for suffix in [
            "",
            "Compression:\nReferences:\n",
            "Compression: \nReferences: \n",
        ] {
            let info = NarInfo::parse(&format!("{MINIMAL}{suffix}")).unwrap();
            assert_eq!(info.compression, Compression::Bzip2);
            assert_eq!(info.references, Vec::<String>::new());
            assert!(info.to_string().contains("References: \n"));
        }
    }

    #[test]
    fn provenance_round_trips_verbatim_without_affecting_signature() {
        let json = r#"  { "built-by" : "runner", "line" : "x\ny" }  "#;
        let mut info = NarInfo::parse(&format!("{MINIMAL}Provenance: {json}\n")).unwrap();
        assert_eq!(info.provenance(), Some(json));
        assert_eq!(NarInfo::parse(&info.to_string()).unwrap(), info);
        let key = SigningKey::from_bytes(&[7; 32]);
        info.sign("test-key", &key);
        let sig = info.sigs[0].strip_prefix("test-key:").unwrap();
        let bytes = data_encoding::BASE64.decode(sig.as_bytes()).unwrap();
        let sig = ed25519_dalek::Signature::from_bytes(&bytes.try_into().unwrap());
        let unsigned = NarInfo::parse(MINIMAL).unwrap();
        key.verifying_key()
            .verify_strict(unsigned.fingerprint().as_bytes(), &sig)
            .unwrap();
        assert_eq!(
            NarInfo::parse(&format!("{MINIMAL}Provenance: {{\n\"x\": 1\n}}\n")),
            Err(NarInfoError::InvalidProvenance)
        );
    }

    #[test]
    fn rejects_line_breaks_before_serializing_provenance() {
        let mut info = NarInfo::parse(MINIMAL).unwrap();
        info.set_provenance(Some("{}".to_owned())).unwrap();
        for json in ["{\n}", "{\r}", "invalid"] {
            assert_eq!(
                info.set_provenance(Some(json.to_owned())),
                Err(NarInfoError::InvalidProvenance)
            );
            assert_eq!(
                NarInfo::parse(&format!("{MINIMAL}Provenance: {json}\n")),
                Err(NarInfoError::InvalidProvenance)
            );
        }
        assert_eq!(
            NarInfo::parse(&info.to_string()).unwrap().provenance(),
            Some("{}")
        );
    }
}

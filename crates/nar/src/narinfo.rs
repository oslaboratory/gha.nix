//! The `.narinfo` text format, fingerprinting, and ed25519 signing.
//!
//! Field semantics and emission order match nix's `.narinfo` handling:
//! `Name: value` lines, required
//! StorePath/URL/NarHash/NarSize, and the legacy quirk that a missing (or
//! empty) `Compression` means bzip2.

use std::fmt;

use ed25519_dalek::{Signer, SigningKey};

/// Parsed `.narinfo` metadata for one store path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NarInfo {
    pub store_path: String,
    pub url: String,
    pub compression: String,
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
}

/// Failure parsing a `.narinfo` document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NarInfoError {
    /// A required field (`StorePath`, `URL`, `NarHash`, `NarSize`) is absent.
    MissingField(&'static str),
    /// A field that must appear at most once (`References`, `CA`) repeated.
    DuplicateField(&'static str),
    /// A non-empty line without the `Name: value` shape.
    MalformedLine(String),
    /// A numeric field (`NarSize`, `FileSize`) did not parse as u64.
    InvalidInteger(&'static str),
}

impl fmt::Display for NarInfoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingField(name) => write!(f, "narinfo is missing required field {name}"),
            Self::DuplicateField(name) => write!(f, "narinfo field {name} appears more than once"),
            Self::MalformedLine(line) => {
                write!(f, "narinfo line is not 'Name: value': {line:?}")
            }
            Self::InvalidInteger(name) => {
                write!(f, "narinfo field {name} is not an unsigned integer")
            }
        }
    }
}

impl std::error::Error for NarInfoError {}

impl NarInfo {
    /// Parses a `.narinfo` document.
    ///
    /// Unknown keys are ignored; `Sig` may repeat (order preserved);
    /// `Deriver: unknown-deriver` yields `None`; a missing or empty
    /// `Compression` yields `"bzip2"` (legacy default); an absent
    /// `References` line and an empty one both yield an empty vec.
    ///
    /// # Errors
    ///
    /// Returns [`NarInfoError`] on malformed lines, duplicated `References`
    /// or `CA`, unparsable sizes, or missing required fields.
    pub fn parse(s: &str) -> Result<Self, NarInfoError> {
        let mut store_path = None;
        let mut url = None;
        let mut compression: Option<String> = None;
        let mut file_hash = None;
        let mut file_size = None;
        let mut nar_hash = None;
        let mut nar_size = None;
        let mut references: Option<Vec<String>> = None;
        let mut deriver = None;
        let mut sigs = Vec::new();
        let mut ca: Option<String> = None;

        for line in s.split('\n') {
            if line.is_empty() {
                continue;
            }
            let Some((key, value)) = line.split_once(": ") else {
                return Err(NarInfoError::MalformedLine(line.to_owned()));
            };
            match key {
                "StorePath" => store_path = Some(value.to_owned()),
                "URL" => url = Some(value.to_owned()),
                "Compression" => compression = Some(value.to_owned()),
                "FileHash" => file_hash = Some(value.to_owned()),
                "FileSize" => {
                    file_size = Some(
                        value
                            .parse()
                            .map_err(|_| NarInfoError::InvalidInteger("FileSize"))?,
                    );
                }
                "NarHash" => nar_hash = Some(value.to_owned()),
                "NarSize" => {
                    nar_size = Some(
                        value
                            .parse()
                            .map_err(|_| NarInfoError::InvalidInteger("NarSize"))?,
                    );
                }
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
                _ => {}
            }
        }

        Ok(Self {
            store_path: store_path.ok_or(NarInfoError::MissingField("StorePath"))?,
            url: url.ok_or(NarInfoError::MissingField("URL"))?,
            // Legacy quirk: absent or empty Compression means bzip2, so it is
            // materialized here and always re-emitted explicitly.
            compression: match compression {
                Some(c) if !c.is_empty() => c,
                _ => "bzip2".to_owned(),
            },
            file_hash,
            file_size,
            nar_hash: nar_hash.ok_or(NarInfoError::MissingField("NarHash"))?,
            nar_size: nar_size.ok_or(NarInfoError::MissingField("NarSize"))?,
            references: references.unwrap_or_default(),
            deriver,
            sigs,
            ca,
        })
    }

    /// The string that gets ed25519-signed:
    /// `1;<path>;<nar hash>;<nar size>;<comma-joined FULL reference paths>`.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let refs = self
            .references
            .iter()
            .map(|r| format!("/nix/store/{r}"))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "1;{};{};{};{refs}",
            self.store_path, self.nar_hash, self.nar_size
        )
    }

    /// Appends `Sig: <key_name>:<base64 detached signature>` over
    /// [`Self::fingerprint`].
    pub fn sign(&mut self, key: &SigningKey, key_name: &str) {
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
        writeln!(f, "References: {}", self.references.join(" "))?;
        if let Some(deriver) = &self.deriver {
            writeln!(f, "Deriver: {deriver}")?;
        }
        for sig in &self.sigs {
            writeln!(f, "Sig: {sig}")?;
        }
        if let Some(ca) = &self.ca {
            writeln!(f, "CA: {ca}")?;
        }
        Ok(())
    }
}

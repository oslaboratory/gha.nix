//! Validated `/nix/store` path names.

use std::fmt;

/// The store directory is fixed: the daemon serves `StoreDir: /nix/store`
/// verbatim (`/nix-cache-info`), so any other
/// prefix could never round-trip through the cache anyway.
const STORE_DIR: &str = "/nix/store/";
const HASH_LEN: usize = 32;

/// A syntactically valid store path: `/nix/store/<32 nix-base32>-<name>`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct StorePath(String);

/// Failure parsing a store path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorePathError {
    /// The path does not start with `/nix/store/`.
    MissingStoreDir,
    /// The hash part is not exactly 32 nix-base32 characters followed by `-`.
    InvalidHashPart,
    /// Nothing follows the `<hash>-` prefix.
    MissingName,
    /// The name contains a character outside `[A-Za-z0-9+._?=-]`.
    InvalidName,
}

impl fmt::Display for StorePathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingStoreDir => write!(f, "store path must start with {STORE_DIR}"),
            Self::InvalidHashPart => write!(
                f,
                "store path hash part must be exactly {HASH_LEN} nix-base32 characters followed by '-'"
            ),
            Self::MissingName => write!(f, "store path name must not be empty"),
            Self::InvalidName => {
                write!(f, "store path name may only contain [A-Za-z0-9+._?=-]")
            }
        }
    }
}

impl std::error::Error for StorePathError {}

impl StorePath {
    /// Parses and validates a full store path.
    ///
    /// # Errors
    ///
    /// Returns [`StorePathError`] when the prefix, hash part, or name does
    /// not match `/nix/store/<32 nix-base32>-<name>`.
    pub fn parse(s: &str) -> Result<Self, StorePathError> {
        let rest = s
            .strip_prefix(STORE_DIR)
            .ok_or(StorePathError::MissingStoreDir)?;
        let bytes = rest.as_bytes();
        if bytes.len() < HASH_LEN || !bytes[..HASH_LEN].iter().all(|&b| is_base32_char(b)) {
            return Err(StorePathError::InvalidHashPart);
        }
        if bytes.len() == HASH_LEN {
            return Err(StorePathError::MissingName);
        }
        if bytes[HASH_LEN] != b'-' {
            return Err(StorePathError::InvalidHashPart);
        }
        let name = &bytes[HASH_LEN + 1..];
        if name.is_empty() {
            return Err(StorePathError::MissingName);
        }
        if !name.iter().all(|&b| is_name_char(b)) {
            return Err(StorePathError::InvalidName);
        }
        Ok(Self(s.to_owned()))
    }

    /// The full path, e.g. `/nix/store/<hash>-<name>`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The 32-character nix-base32 hash part (the narinfo lookup key).
    #[must_use]
    pub fn hash_part(&self) -> &str {
        &self.0[STORE_DIR.len()..STORE_DIR.len() + HASH_LEN]
    }
}

impl fmt::Display for StorePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn is_base32_char(b: u8) -> bool {
    b.is_ascii_digit() || (b.is_ascii_lowercase() && !matches!(b, b'e' | b'o' | b't' | b'u'))
}

fn is_name_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'_' | b'?' | b'=' | b'-')
}

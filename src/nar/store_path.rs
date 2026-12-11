//! Validated Nix store paths and their cache lookup keys.

use std::fmt;
use std::path::Path;
use std::str::FromStr;

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::is_nix_base32_byte;

/// Logical store directory used by Nix's binary cache protocol.
pub const STORE_DIR: &str = "/nix/store";
const HASH_LEN: usize = 32;
const BASENAME_START: usize = STORE_DIR.len() + 1;
const MAX_NAME_LEN: usize = 211;

/// The 32-character Nix base32 portion of a store path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoreHash([u8; HASH_LEN]);

/// A store path in the logical `/nix/store`, independent of its physical root.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct StorePath(String);

/// Failure parsing a store path or its hash part.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StorePathError {
    #[error("store path must start with {}/", STORE_DIR)]
    MissingStoreDir,
    #[error(
        "store path hash part must be exactly {} Nix base32 characters",
        HASH_LEN
    )]
    InvalidHashPart,
    #[error("store path name must not be empty")]
    MissingName,
    #[error(
        "store path name must be at most {} characters of [A-Za-z0-9+._?=-] and its first dash-separated component cannot be '.' or '..'",
        MAX_NAME_LEN
    )]
    InvalidName,
}

impl StoreHash {
    /// # Errors
    ///
    /// Returns [`StorePathError::InvalidHashPart`] for a wrong length or digit.
    pub fn parse(s: &str) -> Result<Self, StorePathError> {
        let bytes = <[u8; HASH_LEN]>::try_from(s.as_bytes())
            .map_err(|_| StorePathError::InvalidHashPart)?;
        if !bytes.into_iter().all(is_nix_base32_byte) {
            return Err(StorePathError::InvalidHashPart);
        }
        Ok(Self(bytes))
    }

    /// # Panics
    ///
    /// Only if the internal ASCII invariant is broken. All constructors validate it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match std::str::from_utf8(&self.0) {
            Ok(hash) => hash,
            Err(_) => unreachable!("Nix base32 digits are ASCII"),
        }
    }
}

impl FromStr for StoreHash {
    type Err = StorePathError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for StoreHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for StoreHash {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for StoreHash {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct HashVisitor;

        impl Visitor<'_> for HashVisitor {
            type Value = StoreHash;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a 32-character Nix base32 store hash")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<StoreHash, E> {
                StoreHash::parse(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(HashVisitor)
    }
}

impl StorePath {
    /// # Errors
    ///
    /// Returns [`StorePathError`] when the prefix, hash, or name is invalid.
    pub fn parse(s: &str) -> Result<Self, StorePathError> {
        Self::validated_hash(s)?;
        Ok(Self(s.to_owned()))
    }

    pub(crate) fn validated_hash(s: &str) -> Result<StoreHash, StorePathError> {
        let basename = s
            .strip_prefix(STORE_DIR)
            .and_then(|rest| rest.strip_prefix('/'))
            .ok_or(StorePathError::MissingStoreDir)?;
        Self::validate_basename(basename)
    }

    pub(super) fn validate_basename(basename: &str) -> Result<StoreHash, StorePathError> {
        let (hash, suffix) = basename
            .split_at_checked(HASH_LEN)
            .ok_or(StorePathError::InvalidHashPart)?;
        let hash = StoreHash::parse(hash)?;
        if suffix.is_empty() {
            return Err(StorePathError::MissingName);
        }
        let name = suffix
            .strip_prefix('-')
            .ok_or(StorePathError::InvalidHashPart)?;
        if name.is_empty() {
            return Err(StorePathError::MissingName);
        }
        // Nix checkName excludes "." and ".." as the first dash-separated component.
        let dot_component = matches!(
            name.as_bytes(),
            [b'.'] | [b'.', b'.'] | [b'.', b'-', ..] | [b'.', b'.', b'-', ..]
        );
        if name.len() > MAX_NAME_LEN || dot_component || !name.bytes().all(is_name_byte) {
            return Err(StorePathError::InvalidName);
        }
        Ok(hash)
    }

    pub(super) fn from_validated_basename(basename: &str) -> Self {
        Self(format!("{STORE_DIR}/{basename}"))
    }

    #[must_use]
    pub fn hash(&self) -> StoreHash {
        let mut bytes = [0; HASH_LEN];
        bytes.copy_from_slice(self.hash_part().as_bytes());
        StoreHash(bytes)
    }

    #[must_use]
    pub fn hash_part(&self) -> &str {
        &self.basename()[..HASH_LEN]
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.basename()[HASH_LEN + 1..]
    }

    #[must_use]
    pub fn basename(&self) -> &str {
        &self.0[BASENAME_START..]
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn as_path(&self) -> &Path {
        Path::new(self.as_str())
    }
}

impl fmt::Display for StorePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<StorePath> for String {
    fn from(path: StorePath) -> Self {
        path.0
    }
}

fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'_' | b'?' | b'=' | b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "0000000000000000000000000000000a";

    #[test]
    fn store_hash_deserialization_enforces_the_same_alphabet() {
        let hash = StoreHash::parse(HASH).unwrap();
        assert_eq!(serde_json::to_string(&hash).unwrap(), format!("\"{HASH}\""));
        assert_eq!(
            serde_json::from_str::<StoreHash>(&format!("\"{HASH}\"")).unwrap(),
            hash
        );
        let invalid = HASH.replace('a', "o");
        assert!(serde_json::from_str::<StoreHash>(&format!("\"{invalid}\"")).is_err());
    }

    #[test]
    fn validates_path_name_and_exposes_its_components() {
        let name = "a+b.c_d?e=f-G9";
        let basename = format!("{HASH}-{name}");
        let path = StorePath::parse(&format!("{STORE_DIR}/{basename}")).unwrap();
        assert_eq!(path.basename(), basename);
        assert_eq!(path.hash().as_str(), HASH);
        assert_eq!(path.name(), name);
        let path_with = |name: &str| StorePath::parse(&format!("{STORE_DIR}/{HASH}-{name}"));
        assert!(path_with(&"a".repeat(MAX_NAME_LEN)).is_ok());
        assert_eq!(
            path_with(&"a".repeat(MAX_NAME_LEN + 1)),
            Err(StorePathError::InvalidName)
        );
        for name in [".name", "..name", "...", "...-name", "-."] {
            assert_eq!(path_with(name).unwrap().name(), name);
        }
        for name in [".", "..", ".-", "..-", ".-name", "..-name"] {
            assert_eq!(path_with(name), Err(StorePathError::InvalidName));
        }
    }
}

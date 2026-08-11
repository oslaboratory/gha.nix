//! NAR (Nix archive) encoding, narinfo model, nix-base32, and signing.
//!
//! This crate is the pure,
//! I/O-light half of the bridge: it owns the byte-exact NAR serialization,
//! the narinfo text format, nix's nonstandard base32 codec, and the ed25519
//! fingerprint/signature scheme.

mod base32;
mod nar;
mod narinfo;
mod store_path;

pub use base32::{Base32Error, nix_base32_decode, nix_base32_encode};
pub use nar::nar_encode;
pub use narinfo::{NarInfo, NarInfoError};
pub use store_path::{StorePath, StorePathError};

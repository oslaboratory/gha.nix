//! Store membership captured from directory entries without opening Nix's database.

use std::collections::HashSet;
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

use super::{StoreHash, StorePath};

// Count every directory entry, including names that cannot be store paths.
const MAX_STORE_SCAN_ENTRIES: usize = 1_000_000;
const STORE_SCAN_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug)]
pub struct StoreSnapshot {
    hashes: HashSet<StoreHash>,
}

impl StoreSnapshot {
    /// Capture the valid store hashes present in `root`.
    ///
    /// # Errors
    ///
    /// Fails on directory I/O or when the scan exceeds its entry or time bound.
    pub fn capture(root: &Path) -> io::Result<Self> {
        let mut hashes = HashSet::new();
        scan(root, |hash, _| {
            hashes.insert(hash);
        })?;
        Ok(Self { hashes })
    }

    #[must_use]
    pub fn from_hashes(hashes: HashSet<StoreHash>) -> Self {
        Self { hashes }
    }

    pub fn hashes(&self) -> impl Iterator<Item = StoreHash> + '_ {
        self.hashes.iter().copied()
    }

    /// Return paths whose hash did not exist at capture time.
    ///
    /// # Errors
    ///
    /// Fails on directory I/O or when the scan exceeds its entry or time bound.
    pub fn delta(&self, root: &Path) -> io::Result<Vec<StorePath>> {
        let mut paths = Vec::new();
        scan(root, |hash, basename| {
            if !self.hashes.contains(&hash) {
                paths.push(StorePath::from_validated_basename(basename));
            }
        })?;
        Ok(paths)
    }
}

fn scan(root: &Path, mut visit: impl FnMut(StoreHash, &str)) -> io::Result<()> {
    let started = Instant::now();
    let entries = std::fs::read_dir(root)?;
    for (index, entry) in entries.enumerate() {
        if index >= MAX_STORE_SCAN_ENTRIES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("store scan exceeded {MAX_STORE_SCAN_ENTRIES} entries"),
            ));
        }
        check_elapsed(started)?;
        let basename = entry?.file_name();
        if let Some(basename) = basename.to_str()
            && let Ok(hash) = StorePath::validate_basename(basename)
        {
            visit(hash, basename);
        }
    }
    check_elapsed(started)
}

fn check_elapsed(started: Instant) -> io::Result<()> {
    if started.elapsed() >= STORE_SCAN_TIMEOUT {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "store scan exceeded {} seconds",
                STORE_SCAN_TIMEOUT.as_secs()
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nar::STORE_DIR;

    #[test]
    fn delta_ignores_existing_hashes_and_non_store_entries() {
        let root = tempfile::tempdir().unwrap();
        let old = "00000000000000000000000000000001-old";
        let new = "00000000000000000000000000000002-new";
        std::fs::create_dir(root.path().join(old)).unwrap();
        let snapshot = StoreSnapshot::capture(root.path()).unwrap();
        std::fs::create_dir(root.path().join("00000000000000000000000000000001-alias")).unwrap();
        std::fs::create_dir(root.path().join(new)).unwrap();
        std::fs::create_dir(
            root.path()
                .join("00000000000000000000000000000003-..-invalid"),
        )
        .unwrap();
        std::fs::create_dir(root.path().join(".links")).unwrap();
        assert_eq!(
            snapshot.delta(root.path()).unwrap(),
            [StorePath::parse(&format!("{STORE_DIR}/{new}")).unwrap()]
        );
    }
}

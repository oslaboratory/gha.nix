//! Byte-exact NAR (Nix archive) serialization.
//!
//! Wire format: every token is a framed string --
//! u64 little-endian byte length, the bytes, then zero padding to the next
//! 8-byte boundary. The archive is `str("nix-archive-1")` followed by one
//! node; nodes are parenthesized `type` records; directory entries appear in
//! byte-sorted name order. Names and symlink targets are raw bytes, never
//! UTF-8.

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::nix_base32_encode;
const COPY_BUF_LEN: usize = 128 * 1024;

/// A filesystem node or destination could not be serialized as a NAR.
#[derive(Debug, thiserror::Error)]
pub enum NarEncodeError {
    #[error("NAR I/O: {0}")]
    Io(#[from] io::Error),
    #[error("cannot archive {}: expected a regular file, directory, or symlink", .0.display())]
    UnsupportedNode(PathBuf),
    #[error("{} shrank while encoding: expected {expected} bytes, read {actual}", .path.display())]
    ShortFile {
        path: PathBuf,
        expected: u64,
        actual: u64,
    },
}

/// Serializes the filesystem tree at `root` as a NAR into `sink`.
///
/// To hash and count the accepted bytes while encoding, pass a [`NarHasher`].
/// The executable flag is derived from the owner-execute permission bit,
/// matching nix's `st_mode & S_IXUSR` check. Symlinks are archived by target
/// (dangling targets are fine); any other special file is an error.
///
/// # Errors
///
/// Propagates I/O errors from traversal and `sink`. Special files and files
/// that shrink during encoding produce their own error variants.
pub fn encode_path(root: &Path, sink: &mut dyn Write) -> Result<(), NarEncodeError> {
    write_str(sink, b"nix-archive-1")?;
    let mut state = EncodeState {
        path: root.to_path_buf(),
        buf: vec![0; COPY_BUF_LEN],
    };
    encode_node(sink, &mut state, None)
}

struct EncodeState {
    path: PathBuf,
    buf: Vec<u8>,
}

/// Hashes and counts the bytes accepted by a writer.
pub struct NarHasher<W> {
    inner: W,
    digest: Sha256,
    written: u64,
}

impl<W> NarHasher<W> {
    #[must_use]
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            digest: Sha256::new(),
            written: 0,
        }
    }

    /// Return the writer, Nix base32 digest, and byte count without flushing it.
    #[must_use]
    pub fn finish(self) -> (W, String, u64) {
        (
            self.inner,
            nix_base32_encode(&self.digest.finalize()),
            self.written,
        )
    }
}

impl<W: Write> Write for NarHasher<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.digest.update(&buf[..n]);
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn encode_node(
    w: &mut dyn Write,
    state: &mut EncodeState,
    hint: Option<fs::FileType>,
) -> Result<(), NarEncodeError> {
    write_str(w, b"(")?;
    write_str(w, b"type")?;
    if hint.is_some_and(|ft| ft.is_dir()) {
        encode_dir(w, state)?;
    } else if hint.is_some_and(|ft| ft.is_symlink()) {
        encode_symlink(w, &state.path)?;
    } else {
        let meta = fs::symlink_metadata(&state.path)?;
        let file_type = meta.file_type();
        if file_type.is_file() {
            write_str(w, b"regular")?;
            if meta.permissions().mode() & 0o100 != 0 {
                write_str(w, b"executable")?;
                write_str(w, b"")?;
            }
            write_str(w, b"contents")?;
            write_file_contents(w, &state.path, meta.len(), &mut state.buf)?;
        } else if file_type.is_symlink() {
            encode_symlink(w, &state.path)?;
        } else if file_type.is_dir() {
            encode_dir(w, state)?;
        } else {
            return Err(NarEncodeError::UnsupportedNode(state.path.clone()));
        }
    }
    write_str(w, b")")?;
    Ok(())
}

fn encode_symlink(w: &mut dyn Write, path: &Path) -> Result<(), NarEncodeError> {
    write_str(w, b"symlink")?;
    write_str(w, b"target")?;
    let target = fs::read_link(path)?;
    write_str(w, target.as_os_str().as_bytes())?;
    Ok(())
}

fn encode_dir(w: &mut dyn Write, state: &mut EncodeState) -> Result<(), NarEncodeError> {
    write_str(w, b"directory")?;
    let mut entries = fs::read_dir(&state.path)?
        .map(|entry| {
            let entry = entry?;
            Ok((entry.file_name(), entry.file_type().ok()))
        })
        .collect::<io::Result<Vec<_>>>()?;
    // NAR mandates a canonical order: sort by raw name bytes.
    entries.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    for (name, file_type) in entries {
        write_str(w, b"entry")?;
        write_str(w, b"(")?;
        write_str(w, b"name")?;
        write_str(w, name.as_bytes())?;
        write_str(w, b"node")?;
        state.path.push(&name);
        let result = encode_node(w, state, file_type);
        state.path.pop();
        result?;
        write_str(w, b")")?;
    }
    Ok(())
}

/// Streams a regular file's contents as one framed string without buffering
/// the whole file: header from the stat size, then exactly that many bytes.
fn write_file_contents(
    w: &mut dyn Write,
    path: &Path,
    len: u64,
    buf: &mut [u8],
) -> Result<(), NarEncodeError> {
    w.write_all(&len.to_le_bytes())?;
    let mut file = fs::File::open(path)?;
    let mut remaining = len;
    while remaining != 0 {
        let limit = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        let read = match file.read(&mut buf[..limit]) {
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        };
        if read == 0 {
            return Err(NarEncodeError::ShortFile {
                path: path.to_owned(),
                expected: len,
                actual: len - remaining,
            });
        }
        w.write_all(&buf[..read])?;
        remaining -= read as u64;
    }
    write_padding(w, len)?;
    Ok(())
}

fn write_str(w: &mut dyn Write, s: &[u8]) -> io::Result<()> {
    let len = s.len() as u64;
    w.write_all(&len.to_le_bytes())?;
    w.write_all(s)?;
    write_padding(w, len)
}

fn write_padding(w: &mut dyn Write, len: u64) -> io::Result<()> {
    const ZEROS: [u8; 8] = [0; 8];
    let pad = usize::try_from((8 - len % 8) % 8).expect("padding is at most 7 bytes");
    w.write_all(&ZEROS[..pad])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use std::os::unix::fs::symlink;

    #[test]
    fn encodes_dangling_non_utf8_symlink_as_exact_nar_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("link");
        symlink(Path::new(OsStr::from_bytes(b"\xff")), &path).unwrap();
        let expected = b"\x0d\0\0\0\0\0\0\0nix-archive-1\0\0\0\
            \x01\0\0\0\0\0\0\0(\0\0\0\0\0\0\0\
            \x04\0\0\0\0\0\0\0type\0\0\0\0\
            \x07\0\0\0\0\0\0\0symlink\0\
            \x06\0\0\0\0\0\0\0target\0\0\
            \x01\0\0\0\0\0\0\0\xff\0\0\0\0\0\0\0\
            \x01\0\0\0\0\0\0\0)\0\0\0\0\0\0\0";
        let mut writer = NarHasher::new(Vec::new());
        encode_path(&path, &mut writer).unwrap();
        let (body, digest, len) = writer.finish();
        assert_eq!(body.as_slice(), expected.as_slice());
        assert_eq!(digest, nix_base32_encode(&Sha256::digest(expected)));
        assert_eq!(len, expected.len() as u64);
    }

    #[test]
    fn refuses_special_files() {
        assert!(matches!(
            encode_path(Path::new("/dev/null"), &mut io::sink()),
            Err(NarEncodeError::UnsupportedNode(_))
        ));
    }
}

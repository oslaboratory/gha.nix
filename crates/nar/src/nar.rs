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
use std::path::Path;

/// Serializes the filesystem tree at `root` as a NAR into `sink`.
///
/// Returns the total number of NAR bytes written (the `NarSize`).
/// The executable flag is derived from the owner-execute permission bit,
/// matching nix's `st_mode & S_IXUSR` check. Symlinks are archived by target
/// (dangling targets are fine); any other special file is an error.
///
/// # Errors
///
/// Propagates I/O errors from traversal and `sink`; fails with
/// [`io::ErrorKind::InvalidInput`] on sockets/FIFOs/devices and with
/// [`io::ErrorKind::UnexpectedEof`] when a file shrinks mid-encoding.
pub fn nar_encode(root: &Path, sink: &mut dyn Write) -> io::Result<u64> {
    let mut w = CountingWriter {
        inner: sink,
        written: 0,
    };
    write_str(&mut w, b"nix-archive-1")?;
    encode_node(&mut w, root)?;
    Ok(w.written)
}

struct CountingWriter<'a> {
    inner: &'a mut dyn Write,
    written: u64,
}

impl Write for CountingWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn encode_node(w: &mut CountingWriter<'_>, path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    let file_type = meta.file_type();
    write_str(w, b"(")?;
    write_str(w, b"type")?;
    if file_type.is_file() {
        write_str(w, b"regular")?;
        if meta.permissions().mode() & 0o100 != 0 {
            write_str(w, b"executable")?;
            write_str(w, b"")?;
        }
        write_str(w, b"contents")?;
        write_file_contents(w, path, meta.len())?;
    } else if file_type.is_symlink() {
        write_str(w, b"symlink")?;
        write_str(w, b"target")?;
        let target = fs::read_link(path)?;
        write_str(w, target.as_os_str().as_bytes())?;
    } else if file_type.is_dir() {
        write_str(w, b"directory")?;
        let mut entries = Vec::new();
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            entries.push(entry.file_name());
        }
        // NAR mandates a canonical order: sort by raw name bytes.
        entries.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        for name in entries {
            write_str(w, b"entry")?;
            write_str(w, b"(")?;
            write_str(w, b"name")?;
            write_str(w, name.as_bytes())?;
            write_str(w, b"node")?;
            encode_node(w, &path.join(&name))?;
            write_str(w, b")")?;
        }
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "cannot archive {}: only regular files, directories, and symlinks have a NAR representation",
                path.display()
            ),
        ));
    }
    write_str(w, b")")
}

/// Streams a regular file's contents as one framed string without buffering
/// the whole file: header from the stat size, then exactly that many bytes.
fn write_file_contents(w: &mut CountingWriter<'_>, path: &Path, len: u64) -> io::Result<()> {
    w.write_all(&len.to_le_bytes())?;
    let file = fs::File::open(path)?;
    let copied = io::copy(&mut file.take(len), w)?;
    if copied != len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!(
                "{} shrank while encoding: expected {len} bytes, read {copied}",
                path.display()
            ),
        ));
    }
    write_padding(w, len)
}

fn write_str(w: &mut CountingWriter<'_>, s: &[u8]) -> io::Result<()> {
    let len = s.len() as u64;
    w.write_all(&len.to_le_bytes())?;
    w.write_all(s)?;
    write_padding(w, len)
}

fn write_padding(w: &mut CountingWriter<'_>, len: u64) -> io::Result<()> {
    const ZEROS: [u8; 8] = [0; 8];
    let pad = usize::try_from((8 - len % 8) % 8).expect("padding is at most 7 bytes");
    w.write_all(&ZEROS[..pad])
}

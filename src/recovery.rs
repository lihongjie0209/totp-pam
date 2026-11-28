use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::PathBuf,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::store;

fn paths(username: &str) -> io::Result<(PathBuf, PathBuf)> {
    let base = store::path(username)?;
    Ok((
        base.with_extension("recovery"),
        base.with_extension("recovery.lock"),
    ))
}
fn safe_file(file: &File) -> io::Result<()> {
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != 0 || meta.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe recovery file",
        ));
    }
    Ok(())
}
fn lock(username: &str) -> io::Result<(PathBuf, File)> {
    let (path, lock_path) = paths(username)?;
    let dir = fs::symlink_metadata(store::STORE)?;
    if !dir.file_type().is_dir() || dir.uid() != 0 || dir.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe store directory",
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(lock_path)?;
    safe_file(&file)?;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((path, file))
}
fn digest(code: &str) -> [u8; 32] {
    Sha256::digest(code.as_bytes()).into()
}
fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}
fn parse_hash(text: &str) -> io::Result<[u8; 32]> {
    if text.len() != 64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid recovery hash",
        ));
    }
    let mut bytes = [0u8; 32];
    for (i, chunk) in text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        bytes[i] = u8::from_str_radix(
            std::str::from_utf8(chunk).map_err(|_| io::ErrorKind::InvalidData)?,
            16,
        )
        .map_err(|_| io::ErrorKind::InvalidData)?;
    }
    Ok(bytes)
}
fn read_hashes(path: &PathBuf) -> io::Result<Vec<[u8; 32]>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    safe_file(&file)?;
    let mut content = String::new();
    file.take(4097).read_to_string(&mut content)?;
    if content.len() > 4096 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "recovery file too large",
        ));
    }
    let mut lines = content.lines();
    if lines.next() != Some("v1") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid recovery version",
        ));
    }
    lines.map(parse_hash).collect()
}
fn write_hashes(path: &PathBuf, hashes: &[[u8; 32]]) -> io::Result<()> {
    let tmp = path.with_extension(format!("recovery.{}.tmp", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = (|| {
        file.write_all(b"v1\n")?;
        for hash in hashes {
            writeln!(file, "{}", hex(hash))?;
        }
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        File::open(store::STORE)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}
pub fn generate(username: &str) -> io::Result<String> {
    let (path, _guard) = lock(username)?;
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    let code = base32::encode(base32::Alphabet::Rfc4648 { padding: false }, &bytes);
    bytes.zeroize();
    write_hashes(&path, &[digest(&code)])?;
    Ok(code)
}
pub fn remove(username: &str) -> io::Result<()> {
    let (path, _guard) = lock(username)?;
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

pub fn verify_and_consume(username: &str, code: &str) -> io::Result<bool> {
    if code.len() != 26
        || !code
            .bytes()
            .all(|c| c.is_ascii_uppercase() || (b'2'..=b'7').contains(&c))
    {
        return Ok(false);
    }
    let (path, _guard) = lock(username)?;
    let mut hashes = read_hashes(&path)?;
    let candidate = digest(code);
    let index = hashes
        .iter()
        .position(|hash| bool::from(hash.ct_eq(&candidate)));
    if let Some(index) = index {
        hashes.remove(index);
        write_hashes(&path, &hashes)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recovery_hash_round_trip() {
        let code = "ABCDEFGHIJKLMNOP234567ABCD";
        assert_eq!(parse_hash(&hex(&digest(code))).unwrap(), digest(code));
    }
}

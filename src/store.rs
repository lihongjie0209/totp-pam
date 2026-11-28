use serde::{Deserialize, Serialize};
use std::{
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use tss_esapi::{
    attributes::ObjectAttributesBuilder,
    interface_types::key_bits::RsaKeyBits,
    interface_types::{
        algorithm::{HashingAlgorithm, PublicAlgorithm},
        resource_handles::Hierarchy,
    },
    structures::RsaExponent,
    structures::{
        Digest, KeyedHashScheme, Private, Public, PublicBuilder, PublicKeyedHashParameters,
        SensitiveData, SymmetricDefinitionObject,
    },
    traits::{Marshall, UnMarshall},
    utils::create_restricted_decryption_rsa_public,
    Context, TctiNameConf,
};
use zeroize::Zeroize;

pub const STORE: &str = "/var/lib/pam-tpm-totp";
#[derive(Serialize, Deserialize)]
struct Blob {
    version: u8,
    public: Vec<u8>,
    private: Vec<u8>,
}

pub fn path(username: &str) -> io::Result<PathBuf> {
    if username.is_empty()
        || username.len() > 256
        || !username
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        || username == "."
        || username == ".."
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid username",
        ));
    }
    Ok(Path::new(STORE).join(format!("{username}.json")))
}
fn context() -> Result<Context, String> {
    let tcti = std::env::var("TPM2TOOLS_TCTI")
        .ok()
        .map(|v| v.parse::<TctiNameConf>().map_err(|e| e.to_string()))
        .transpose()?
        .unwrap_or(TctiNameConf::Device(Default::default()));
    Context::new(tcti).map_err(|e| e.to_string())
}
fn parent(ctx: &mut Context) -> Result<tss_esapi::handles::KeyHandle, String> {
    let public = create_restricted_decryption_rsa_public(
        SymmetricDefinitionObject::AES_128_CFB,
        RsaKeyBits::Rsa2048,
        RsaExponent::default(),
    )
    .map_err(|e| e.to_string())?;
    ctx.execute_with_nullauth_session(|ctx| {
        ctx.create_primary(Hierarchy::Owner, public, None, None, None, None)
    })
    .map(|v| v.key_handle)
    .map_err(|e| e.to_string())
}
pub fn seal(secret: &[u8]) -> Result<Vec<u8>, String> {
    if secret.len() < 16 || secret.len() > 64 {
        return Err("secret length must be 16..64 bytes".into());
    }
    let mut ctx = context()?;
    let parent = parent(&mut ctx)?;
    let attrs = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_user_with_auth(true)
        .build()
        .map_err(|e| e.to_string())?;
    let public = PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::KeyedHash)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attrs)
        .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
        .with_keyed_hash_unique_identifier(Digest::default())
        .build()
        .map_err(|e| e.to_string())?;
    let sensitive = SensitiveData::try_from(secret.to_vec()).map_err(|e| e.to_string())?;
    let created = ctx
        .execute_with_nullauth_session(|ctx| {
            ctx.create(parent, public, None, Some(sensitive), None, None)
        })
        .map_err(|e| e.to_string())?;
    let blob = Blob {
        version: 1,
        public: created.out_public.marshall().map_err(|e| e.to_string())?,
        private: created.out_private.value().to_vec(),
    };
    serde_json::to_vec(&blob).map_err(|e| e.to_string())
}
pub fn unseal(data: &[u8]) -> Result<Vec<u8>, String> {
    let blob: Blob = serde_json::from_slice(data).map_err(|e| e.to_string())?;
    if blob.version != 1 {
        return Err("unsupported blob version".into());
    }
    let mut ctx = context()?;
    let parent = parent(&mut ctx)?;
    let public = Public::unmarshall(&blob.public).map_err(|e| e.to_string())?;
    let private = Private::try_from(blob.private).map_err(|e| e.to_string())?;
    let key = ctx
        .execute_with_nullauth_session(|ctx| ctx.load(parent, private, public))
        .map_err(|e| e.to_string())?;
    ctx.execute_with_nullauth_session(|ctx| ctx.unseal(key.into()))
        .map(|v| v.value().to_vec())
        .map_err(|e| e.to_string())
}
fn check_directory() -> io::Result<()> {
    let dir = fs::symlink_metadata(STORE)?;
    if !dir.file_type().is_dir()
        || std::os::unix::fs::MetadataExt::uid(&dir) != 0
        || dir.permissions().mode() & 0o077 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe store directory",
        ));
    }
    Ok(())
}

pub fn read(username: &str) -> io::Result<Vec<u8>> {
    check_directory()?;
    let path = path(username)?;
    let meta = fs::symlink_metadata(&path)?;
    if !meta.file_type().is_file()
        || meta.permissions().mode() & 0o077 != 0
        || std::os::unix::fs::MetadataExt::uid(&meta) != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe blob permissions",
        ));
    }
    if meta.len() > 8192 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "blob too large"));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file()
        || opened.permissions().mode() & 0o077 != 0
        || std::os::unix::fs::MetadataExt::uid(&opened) != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe blob permissions",
        ));
    }
    let mut bytes = Vec::new();
    file.take(8193).read_to_end(&mut bytes)?;
    if bytes.len() > 8192 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "blob too large"));
    }
    Ok(bytes)
}
pub fn write(username: &str, bytes: &[u8]) -> io::Result<()> {
    let path = path(username)?;
    match DirBuilder::new().mode(0o700).create(STORE) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    check_directory()?;
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&tmp, &path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}
pub fn remove(username: &str) -> io::Result<()> {
    fs::remove_file(path(username)?)
}
pub fn decode_base32(text: &str) -> Result<Vec<u8>, String> {
    let mut decoded = base32::decode(
        base32::Alphabet::Rfc4648 { padding: false },
        &text.to_ascii_uppercase(),
    )
    .ok_or("invalid Base32 secret")?;
    if decoded.len() < 16 || decoded.len() > 64 {
        decoded.zeroize();
        return Err("secret length must be 16..64 bytes".into());
    }
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn username_rejects_path_traversal() {
        assert!(path("../root").is_err());
    }
    #[test]
    fn tpm_round_trip_when_configured() {
        if std::env::var("TPM2TOOLS_TCTI").is_err() {
            return;
        }
        let secret = b"12345678901234567890";
        let blob = seal(secret).unwrap();
        assert_eq!(unseal(&blob).unwrap(), secret);
    }
}

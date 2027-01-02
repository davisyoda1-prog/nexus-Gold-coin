#![forbid(unsafe_code)]

//! Encrypted local key storage and transaction helpers for Nexus Gold.

use std::{
    ffi::OsString,
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use nexus_chain::{Address, HybridSigningKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

const WALLET_VERSION: u8 = 2;
const KEY_DOMAIN: &[u8] = b"nexus-gold-wallet:v2";
const SALT_LENGTH: usize = 16;
const NONCE_LENGTH: usize = 24;
const KEY_LENGTH: usize = 32;
const ARGON_MEMORY_KIB: u32 = 64 * 1024;
const ARGON_ITERATIONS: u32 = 3;
const ARGON_PARALLELISM: u32 = 1;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct EncryptedWallet {
    version: u8,
    ed25519_public_key: String,
    ml_dsa_65_public_key: String,
    salt: String,
    nonce: String,
    ciphertext: String,
}

impl EncryptedWallet {
    pub fn create(password: &str) -> Result<(Self, HybridSigningKey), WalletError> {
        let mut ed25519_seed = [0_u8; 32];
        let mut ml_dsa_65_seed = [0_u8; 32];
        OsRng.fill_bytes(&mut ed25519_seed);
        OsRng.fill_bytes(&mut ml_dsa_65_seed);
        let signing_key = HybridSigningKey::from_seeds(ed25519_seed, ml_dsa_65_seed);
        ed25519_seed.zeroize();
        ml_dsa_65_seed.zeroize();
        let wallet = Self::encrypt(&signing_key, password)?;
        Ok((wallet, signing_key))
    }

    pub fn encrypt(signing_key: &HybridSigningKey, password: &str) -> Result<Self, WalletError> {
        if password.is_empty() {
            return Err(WalletError::EmptyPassword);
        }
        let public_key = signing_key.public_key();
        let mut salt = [0_u8; SALT_LENGTH];
        let mut nonce = [0_u8; NONCE_LENGTH];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce);
        let key = derive_key(password, &salt)?;
        let cipher =
            XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| WalletError::Encryption)?;
        let aad = associated_data(&public_key.ed25519, &public_key.ml_dsa_65);
        let mut secret = Zeroizing::new(Vec::with_capacity(64));
        secret.extend_from_slice(&signing_key.ed25519_seed());
        secret.extend_from_slice(&signing_key.ml_dsa_65_seed());
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: secret.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| WalletError::Encryption)?;

        Ok(Self {
            version: WALLET_VERSION,
            ed25519_public_key: hex::encode(public_key.ed25519),
            ml_dsa_65_public_key: hex::encode(public_key.ml_dsa_65),
            salt: hex::encode(salt),
            nonce: hex::encode(nonce),
            ciphertext: hex::encode(ciphertext),
        })
    }

    pub fn decrypt(&self, password: &str) -> Result<HybridSigningKey, WalletError> {
        if self.version != WALLET_VERSION {
            return Err(WalletError::UnsupportedVersion(self.version));
        }
        let ed25519_public_key =
            decode_array::<32>("Ed25519 public key", &self.ed25519_public_key)?;
        let ml_dsa_65_public_key = hex::decode(&self.ml_dsa_65_public_key).map_err(|error| {
            WalletError::InvalidFile(format!("invalid ML-DSA-65 public key: {error}"))
        })?;
        let salt = decode_array::<SALT_LENGTH>("salt", &self.salt)?;
        let nonce = decode_array::<NONCE_LENGTH>("nonce", &self.nonce)?;
        let ciphertext = hex::decode(&self.ciphertext)
            .map_err(|error| WalletError::InvalidFile(format!("invalid ciphertext: {error}")))?;
        let key = derive_key(password, &salt)?;
        let cipher =
            XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| WalletError::Encryption)?;
        let aad = associated_data(&ed25519_public_key, &ml_dsa_65_public_key);
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(&nonce),
                    Payload {
                        msg: &ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| WalletError::InvalidPassword)?,
        );
        if plaintext.len() != 64 {
            return Err(WalletError::InvalidFile(
                "invalid hybrid secret-key length".into(),
            ));
        }
        let mut ed25519_seed: [u8; 32] = plaintext[..32]
            .try_into()
            .map_err(|_| WalletError::InvalidFile("invalid Ed25519 seed length".into()))?;
        let mut ml_dsa_65_seed: [u8; 32] = plaintext[32..]
            .try_into()
            .map_err(|_| WalletError::InvalidFile("invalid ML-DSA-65 seed length".into()))?;
        let signing_key = HybridSigningKey::from_seeds(ed25519_seed, ml_dsa_65_seed);
        ed25519_seed.zeroize();
        ml_dsa_65_seed.zeroize();
        let derived_public_key = signing_key.public_key();
        if derived_public_key.ed25519 != ed25519_public_key
            || derived_public_key.ml_dsa_65 != ml_dsa_65_public_key
        {
            return Err(WalletError::InvalidFile(
                "public keys do not match encrypted hybrid secret".into(),
            ));
        }
        Ok(signing_key)
    }

    pub fn address(&self) -> Result<Address, WalletError> {
        if self.version != WALLET_VERSION {
            return Err(WalletError::UnsupportedVersion(self.version));
        }
        let _ = decode_array::<SALT_LENGTH>("salt", &self.salt)?;
        let _ = decode_array::<NONCE_LENGTH>("nonce", &self.nonce)?;
        let ciphertext = hex::decode(&self.ciphertext)
            .map_err(|error| WalletError::InvalidFile(format!("invalid ciphertext: {error}")))?;
        if ciphertext.is_empty() {
            return Err(WalletError::InvalidFile("empty ciphertext".into()));
        }
        let ml_dsa_65 = hex::decode(&self.ml_dsa_65_public_key).map_err(|error| {
            WalletError::InvalidFile(format!("invalid ML-DSA-65 public key: {error}"))
        })?;
        if ml_dsa_65.len() != nexus_chain::ML_DSA_65_PUBLIC_KEY_BYTES {
            return Err(WalletError::InvalidFile(format!(
                "invalid ML-DSA-65 public key length: expected {}, got {}",
                nexus_chain::ML_DSA_65_PUBLIC_KEY_BYTES,
                ml_dsa_65.len()
            )));
        }
        let public_key = nexus_chain::HybridPublicKey {
            ed25519: decode_array::<32>("Ed25519 public key", &self.ed25519_public_key)?,
            ml_dsa_65,
        };
        public_key
            .validate()
            .map_err(|_| WalletError::InvalidFile("invalid hybrid public key".into()))?;
        Ok(public_key.address())
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self, WalletError> {
        Ok(serde_json::from_slice(&fs::read(path)?)?)
    }

    pub fn save_new(&self, path: impl AsRef<Path>) -> Result<(), WalletError> {
        let path = path.as_ref();
        let created_dirs = ensure_parent_dirs(path)?;
        self.write_new(path)?;
        sync_dirs_after_create(path, &created_dirs)?;
        Ok(())
    }

    pub fn change_password(
        path: impl AsRef<Path>,
        old_password: &str,
        new_password: &str,
    ) -> Result<(), WalletError> {
        let path = path.as_ref();
        let signing_key = Self::load(path)?.decrypt(old_password)?;
        let replacement = Self::encrypt(&signing_key, new_password)?;
        let temporary = temporary_path(path)?;
        replacement.write_new(&temporary)?;
        if let Err(error) = fs::rename(&temporary, path) {
            let _ = fs::remove_file(&temporary);
            return Err(error.into());
        }
        sync_parent_dir(path)?;
        Ok(())
    }

    fn write_new(&self, path: &Path) -> Result<(), WalletError> {
        let bytes = serde_json::to_vec_pretty(self)?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path)?;
        if let Err(error) = file.write_all(&bytes).and_then(|_| file.sync_all()) {
            let _ = fs::remove_file(path);
            return Err(error.into());
        }
        Ok(())
    }
}

fn ensure_parent_dirs(path: &Path) -> Result<Vec<std::path::PathBuf>, WalletError> {
    let Some(parent) = path.parent() else {
        return Ok(Vec::new());
    };
    if parent.as_os_str().is_empty() {
        return Ok(Vec::new());
    }
    let mut missing = Vec::new();
    let mut cursor = parent;
    while !cursor.as_os_str().is_empty() && !cursor.exists() {
        missing.push(cursor.to_path_buf());
        let Some(next) = cursor.parent() else {
            break;
        };
        cursor = next;
    }
    if !missing.is_empty() {
        fs::create_dir_all(parent)?;
    }
    missing.reverse();
    Ok(missing)
}

fn sync_dirs_after_create(
    file_path: &Path,
    created_dirs: &[std::path::PathBuf],
) -> Result<(), WalletError> {
    sync_parent_dir(file_path)?;
    for dir in created_dirs.iter().rev() {
        sync_parent_dir(dir)?;
    }
    Ok(())
}

fn sync_parent_dir(path: &Path) -> Result<(), WalletError> {
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

fn temporary_path(path: &Path) -> Result<std::path::PathBuf, WalletError> {
    let name = path
        .file_name()
        .ok_or_else(|| WalletError::InvalidFile("wallet path must contain a file name".into()))?;
    let mut suffix = [0_u8; 8];
    OsRng.fill_bytes(&mut suffix);
    let mut temporary_name = OsString::from(name);
    temporary_name.push(format!(".{}.tmp", hex::encode(suffix)));
    Ok(path.with_file_name(temporary_name))
}

pub fn parse_nxg(value: &str) -> Result<nexus_chain::Amount, WalletError> {
    let (whole, fractional) = value.split_once('.').unwrap_or((value, ""));
    if whole.is_empty()
        || whole.starts_with('-')
        || fractional.len() > nexus_chain::COIN_DECIMALS as usize
        || !whole.bytes().all(|byte| byte.is_ascii_digit())
        || !fractional.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(WalletError::InvalidAmount(value.into()));
    }
    let whole = whole
        .parse::<u64>()
        .map_err(|_| WalletError::InvalidAmount(value.into()))?;
    let mut fractional_units = fractional.to_owned();
    fractional_units.extend(std::iter::repeat_n(
        '0',
        nexus_chain::COIN_DECIMALS as usize - fractional.len(),
    ));
    let fractional = if fractional_units.is_empty() {
        0
    } else {
        fractional_units
            .parse::<u64>()
            .map_err(|_| WalletError::InvalidAmount(value.into()))?
    };
    whole
        .checked_mul(nexus_chain::COIN)
        .and_then(|units| units.checked_add(fractional))
        .ok_or_else(|| WalletError::InvalidAmount(value.into()))
}

pub fn format_nxg(value: nexus_chain::Amount) -> String {
    let whole = value / nexus_chain::COIN;
    let fractional = value % nexus_chain::COIN;
    if fractional == 0 {
        return whole.to_string();
    }
    format!(
        "{whole}.{}",
        format!("{fractional:08}").trim_end_matches('0')
    )
}

fn derive_key(password: &str, salt: &[u8]) -> Result<Zeroizing<[u8; KEY_LENGTH]>, WalletError> {
    let params = Params::new(
        ARGON_MEMORY_KIB,
        ARGON_ITERATIONS,
        ARGON_PARALLELISM,
        Some(KEY_LENGTH),
    )
    .map_err(|error| WalletError::KeyDerivation(error.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0_u8; KEY_LENGTH]);
    argon2
        .hash_password_into(password.as_bytes(), salt, key.as_mut())
        .map_err(|error| WalletError::KeyDerivation(error.to_string()))?;
    Ok(key)
}

fn associated_data(ed25519_public_key: &[u8; 32], ml_dsa_65_public_key: &[u8]) -> Vec<u8> {
    let mut aad = KEY_DOMAIN.to_vec();
    aad.extend_from_slice(ed25519_public_key);
    aad.extend_from_slice(ml_dsa_65_public_key);
    aad
}

fn decode_array<const N: usize>(name: &str, value: &str) -> Result<[u8; N], WalletError> {
    let bytes = hex::decode(value)
        .map_err(|error| WalletError::InvalidFile(format!("invalid {name}: {error}")))?;
    bytes
        .try_into()
        .map_err(|_| WalletError::InvalidFile(format!("invalid {name} length")))
}

#[derive(Debug, Error)]
pub enum WalletError {
    #[error("wallet passwords cannot be empty")]
    EmptyPassword,
    #[error("wallet password is incorrect or the file was modified")]
    InvalidPassword,
    #[error("wallet version {0} is not supported")]
    UnsupportedVersion(u8),
    #[error("wallet file is invalid: {0}")]
    InvalidFile(String),
    #[error("wallet encryption failed")]
    Encryption,
    #[error("key derivation failed: {0}")]
    KeyDerivation(String),
    #[error("invalid NXG amount: {0}")]
    InvalidAmount(String),
    #[error("wallet I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("wallet JSON failed: {0}")]
    Json(#[from] serde_json::Error),
}

impl Drop for EncryptedWallet {
    fn drop(&mut self) {
        self.ciphertext.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypts_and_decrypts_signing_keys() {
        let signing_key = HybridSigningKey::from_seeds([7; 32], [71; 32]);
        let wallet = EncryptedWallet::encrypt(&signing_key, "correct horse").unwrap();
        assert_eq!(
            wallet.decrypt("correct horse").unwrap().ed25519_seed(),
            signing_key.ed25519_seed()
        );
        assert_eq!(
            wallet.decrypt("correct horse").unwrap().ml_dsa_65_seed(),
            signing_key.ml_dsa_65_seed()
        );
        assert!(matches!(
            wallet.decrypt("wrong"),
            Err(WalletError::InvalidPassword)
        ));
    }

    #[test]
    fn parses_and_formats_nxg_without_floating_point() {
        assert_eq!(parse_nxg("50").unwrap(), 50 * nexus_chain::COIN);
        assert_eq!(parse_nxg("0.00000001").unwrap(), 1);
        assert_eq!(format_nxg(5_050_000_000), "50.5");
        assert!(parse_nxg("1.000000001").is_err());
        assert!(parse_nxg("-1").is_err());
    }

    #[test]
    fn refuses_to_overwrite_wallet_files() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("wallet.json");
        let wallet =
            EncryptedWallet::encrypt(&HybridSigningKey::from_seeds([8; 32], [72; 32]), "password")
                .unwrap();
        wallet.save_new(&path).unwrap();
        assert!(wallet.save_new(&path).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn changes_password_atomically_without_changing_address() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("wallet.json");
        let signing_key = HybridSigningKey::from_seeds([9; 32], [73; 32]);
        EncryptedWallet::encrypt(&signing_key, "old password")
            .unwrap()
            .save_new(&path)
            .unwrap();
        let original = fs::read(&path).unwrap();

        assert!(matches!(
            EncryptedWallet::change_password(&path, "wrong password", "new password"),
            Err(WalletError::InvalidPassword)
        ));
        assert_eq!(fs::read(&path).unwrap(), original);

        EncryptedWallet::change_password(&path, "old password", "new password").unwrap();
        let changed = EncryptedWallet::load(&path).unwrap();
        assert!(matches!(
            changed.decrypt("old password"),
            Err(WalletError::InvalidPassword)
        ));
        assert_eq!(
            changed.decrypt("new password").unwrap().ed25519_seed(),
            signing_key.ed25519_seed()
        );
        assert_eq!(
            changed.address().unwrap(),
            nexus_chain::Address::from(&signing_key)
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn validates_wallet_metadata_before_returning_address() {
        let signing_key = HybridSigningKey::from_seeds([10; 32], [74; 32]);
        let mut tampered = EncryptedWallet::encrypt(&signing_key, "secret").unwrap();
        tampered.ml_dsa_65_public_key = "abcd".into();
        assert!(matches!(
            tampered.address(),
            Err(WalletError::InvalidFile(_))
        ));

        let mut wrong_version = EncryptedWallet::encrypt(&signing_key, "secret").unwrap();
        wrong_version.version = 1;
        assert!(matches!(
            wrong_version.address(),
            Err(WalletError::UnsupportedVersion(1))
        ));
    }
}

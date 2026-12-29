use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{
    decrypt_blob, encrypt_blob, encrypt_blob_verified, CryptoError, EncryptedBlob, SecretKey,
};
use crate::{EncryptedPayload, PayloadError};
use tracing::instrument;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultCryptoError {
    InvalidBlob,
    InvalidKeyLength,
    InvalidPayload,
    EncryptFailed,
    DecryptFailed,
    VerificationFailed(CryptoError),
    UnsupportedPayloadVersion(u32),
}

impl VaultCryptoError {
    #[must_use]
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::InvalidBlob => "invalid_blob",
            Self::InvalidKeyLength => "invalid_key_length",
            Self::InvalidPayload => "invalid_payload",
            Self::EncryptFailed => "encrypt_failed",
            Self::DecryptFailed => "decrypt_failed",
            Self::VerificationFailed(_) => "verification_failed",
            Self::UnsupportedPayloadVersion(_) => "unsupported_payload_version",
        }
    }
}

impl std::fmt::Display for VaultCryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidBlob => write!(f, "invalid encrypted blob"),
            Self::InvalidKeyLength => write!(f, "invalid key length"),
            Self::InvalidPayload => write!(f, "invalid payload"),
            Self::EncryptFailed => write!(f, "encryption failed"),
            Self::DecryptFailed => write!(f, "decryption failed"),
            Self::VerificationFailed(source) => {
                write!(f, "new ciphertext verification failed: {source}")
            }
            Self::UnsupportedPayloadVersion(version) => {
                write!(f, "unsupported payload version: {version}")
            }
        }
    }
}

impl std::error::Error for VaultCryptoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::VerificationFailed(source) => Some(source),
            _ => None,
        }
    }
}

fn verified_encryption_error(error: CryptoError) -> VaultCryptoError {
    match error {
        CryptoError::EncryptionFailed => VaultCryptoError::EncryptFailed,
        source => VaultCryptoError::VerificationFailed(source),
    }
}

impl From<PayloadError> for VaultCryptoError {
    fn from(error: PayloadError) -> Self {
        match error {
            PayloadError::UnsupportedPayloadVersion(version) => {
                Self::UnsupportedPayloadVersion(version)
            }
            PayloadError::InvalidJson(_) => Self::InvalidPayload,
        }
    }
}

#[must_use]
pub fn vault_key_aad(vault_id: Uuid) -> Vec<u8> {
    let mut aad = b"zann:vault_key:v1".to_vec();
    aad.extend_from_slice(vault_id.as_bytes());
    aad
}

#[must_use]
pub fn payload_aad(vault_id: Uuid, item_id: Uuid) -> Vec<u8> {
    let mut aad = b"zann:payload:v1".to_vec();
    aad.extend_from_slice(vault_id.as_bytes());
    aad.extend_from_slice(item_id.as_bytes());
    aad
}

#[must_use]
pub fn rotation_candidate_aad(vault_id: Uuid, item_id: Uuid) -> Vec<u8> {
    let mut aad = b"zann:rotation_candidate:v1".to_vec();
    aad.extend_from_slice(vault_id.as_bytes());
    aad.extend_from_slice(item_id.as_bytes());
    aad
}

#[instrument(level = "debug", skip(master_key, vault_key), fields(vault_id = %vault_id))]
pub fn encrypt_vault_key(
    master_key: &SecretKey,
    vault_id: Uuid,
    vault_key: &SecretKey,
) -> Result<Vec<u8>, VaultCryptoError> {
    let aad = vault_key_aad(vault_id);
    let blob = encrypt_blob_verified(master_key, vault_key.as_bytes(), &aad)
        .map_err(verified_encryption_error)?;
    Ok(blob.to_bytes())
}

#[instrument(level = "debug", skip(master_key, vault_key_enc), fields(vault_id = %vault_id))]
pub fn decrypt_vault_key(
    master_key: &SecretKey,
    vault_id: Uuid,
    vault_key_enc: &[u8],
) -> Result<SecretKey, VaultCryptoError> {
    let blob =
        EncryptedBlob::from_bytes(vault_key_enc).map_err(|_| VaultCryptoError::InvalidBlob)?;
    let aad = vault_key_aad(vault_id);
    let key_bytes = Zeroizing::new(
        decrypt_blob(master_key, &blob, &aad).map_err(|_| VaultCryptoError::DecryptFailed)?,
    );
    if key_bytes.len() != 32 {
        return Err(VaultCryptoError::InvalidKeyLength);
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&key_bytes);
    Ok(SecretKey::from_bytes(key))
}

/// Retains the vault key and uses the canonical Decrypt-Before-Commit writer.
pub fn rewrap_vault_key(
    old_master_key: &SecretKey,
    new_master_key: &SecretKey,
    vault_id: Uuid,
    vault_key_enc: &[u8],
) -> Result<Vec<u8>, VaultCryptoError> {
    let key = decrypt_vault_key(old_master_key, vault_id, vault_key_enc)?;
    encrypt_vault_key(new_master_key, vault_id, &key)
}

#[instrument(
    level = "debug",
    skip(vault_key, payload_bytes),
    fields(vault_id = %vault_id, item_id = %item_id, payload_len = payload_bytes.len())
)]
pub fn encrypt_payload_bytes(
    vault_key: &SecretKey,
    vault_id: Uuid,
    item_id: Uuid,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, VaultCryptoError> {
    let aad = payload_aad(vault_id, item_id);
    let blob = encrypt_blob(vault_key, payload_bytes, &aad)
        .map_err(|_| VaultCryptoError::EncryptFailed)?;
    Ok(blob.to_bytes())
}

#[instrument(
    level = "debug",
    skip(vault_key, payload_enc),
    fields(vault_id = %vault_id, item_id = %item_id, payload_len = payload_enc.len())
)]
pub fn decrypt_payload_bytes(
    vault_key: &SecretKey,
    vault_id: Uuid,
    item_id: Uuid,
    payload_enc: &[u8],
) -> Result<Vec<u8>, VaultCryptoError> {
    let blob = EncryptedBlob::from_bytes(payload_enc).map_err(|_| VaultCryptoError::InvalidBlob)?;
    let aad = payload_aad(vault_id, item_id);
    decrypt_blob(vault_key, &blob, &aad).map_err(|_| VaultCryptoError::DecryptFailed)
}

#[instrument(
    level = "debug",
    skip(vault_key, candidate),
    fields(vault_id = %vault_id, item_id = %item_id, candidate_len = candidate.len())
)]
pub fn encrypt_rotation_candidate(
    vault_key: &SecretKey,
    vault_id: Uuid,
    item_id: Uuid,
    candidate: &[u8],
) -> Result<Vec<u8>, VaultCryptoError> {
    let aad = rotation_candidate_aad(vault_id, item_id);
    let blob =
        encrypt_blob_verified(vault_key, candidate, &aad).map_err(verified_encryption_error)?;
    Ok(blob.to_bytes())
}

#[instrument(
    level = "debug",
    skip(vault_key, candidate_enc),
    fields(vault_id = %vault_id, item_id = %item_id, candidate_len = candidate_enc.len())
)]
pub fn decrypt_rotation_candidate(
    vault_key: &SecretKey,
    vault_id: Uuid,
    item_id: Uuid,
    candidate_enc: &[u8],
) -> Result<Vec<u8>, VaultCryptoError> {
    let blob =
        EncryptedBlob::from_bytes(candidate_enc).map_err(|_| VaultCryptoError::InvalidBlob)?;
    let aad = rotation_candidate_aad(vault_id, item_id);
    decrypt_blob(vault_key, &blob, &aad).map_err(|_| VaultCryptoError::DecryptFailed)
}

#[instrument(
    level = "debug",
    skip(vault_key, payload),
    fields(vault_id = %vault_id, item_id = %item_id)
)]
pub fn encrypt_payload(
    vault_key: &SecretKey,
    vault_id: Uuid,
    item_id: Uuid,
    payload: &EncryptedPayload,
) -> Result<Vec<u8>, VaultCryptoError> {
    let payload_bytes = Zeroizing::new(payload.to_bytes().map_err(VaultCryptoError::from)?);
    encrypt_payload_bytes(vault_key, vault_id, item_id, &payload_bytes)
}

/// Rotation writes verify the exact new payload before their transaction commits.
pub fn encrypt_payload_verified(
    vault_key: &SecretKey,
    vault_id: Uuid,
    item_id: Uuid,
    payload: &EncryptedPayload,
) -> Result<Vec<u8>, VaultCryptoError> {
    let bytes = Zeroizing::new(payload.to_bytes().map_err(VaultCryptoError::from)?);
    let blob = encrypt_blob_verified(vault_key, &bytes, &payload_aad(vault_id, item_id))
        .map_err(verified_encryption_error)?;
    Ok(blob.to_bytes())
}

#[instrument(
    level = "debug",
    skip(vault_key, payload_enc),
    fields(vault_id = %vault_id, item_id = %item_id, payload_len = payload_enc.len())
)]
pub fn decrypt_payload(
    vault_key: &SecretKey,
    vault_id: Uuid,
    item_id: Uuid,
    payload_enc: &[u8],
) -> Result<EncryptedPayload, VaultCryptoError> {
    let payload_bytes = Zeroizing::new(decrypt_payload_bytes(
        vault_key,
        vault_id,
        item_id,
        payload_enc,
    )?);
    EncryptedPayload::from_bytes(&payload_bytes).map_err(VaultCryptoError::from)
}

#[must_use]
pub fn payload_checksum(payload_enc: &[u8]) -> String {
    blake3::hash(payload_enc).to_hex().to_string()
}

/// Stable identifier for the key that produced a local cache ciphertext.
///
/// This intentionally preserves the existing twelve-hex-character storage
/// format. It is a compare-and-swap provenance marker, not a replacement for
/// authenticated encryption or a cryptographic key identifier.
#[must_use]
pub fn cache_key_fingerprint(key: &SecretKey) -> String {
    let hex = blake3::hash(key.as_bytes()).to_hex().to_string();
    hex[..12].to_string()
}

/// Private index key and AEAD binding for one local, vault-scoped site icon.
pub fn site_icon_tag(key: &SecretKey, storage: Uuid, vault: Uuid, host: &str) -> String {
    icon_tag(key, b"zann.site-icon.v1\0", storage, vault, host)
}

/// Portable index and AEAD binding for a site icon private to a server account.
pub fn synced_site_icon_tag(key: &SecretKey, account: Uuid, vault: Uuid, host: &str) -> String {
    icon_tag(key, b"zann.site-icon-sync.v1\0", account, vault, host)
}

fn icon_tag(key: &SecretKey, domain: &[u8], scope: Uuid, vault: Uuid, host: &str) -> String {
    let mut mac = blake3::Hasher::new_keyed(key.as_bytes());
    mac.update(domain);
    mac.update(scope.as_bytes());
    mac.update(vault.as_bytes());
    mac.update(host.as_bytes());
    mac.finalize().to_hex().to_string()
}

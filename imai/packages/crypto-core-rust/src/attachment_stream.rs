//! Streaming chunked AEAD encryption for large attachments (up to 750 MB ceiling).
//! Implements ADR-008: random 256-bit DEK -> HKDF-SHA256 per-chunk key & nonce ->
//! XChaCha20-Poly1305 with AAD binding (attachment_id, chunk_index, is_final).

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    CryptoError, MAX_ATTACHMENT_BYTES, MAX_CHUNK_SIZE_BYTES_LIMIT, MIN_CHUNK_SIZE_BYTES,
};

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct AttachmentKey {
    dek: [u8; 32],
}

impl AttachmentKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { dek: bytes }
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.dek
    }

    fn derive_chunk_key_and_nonce(
        &self,
        attachment_id: &[u8; 16],
        chunk_index: u64,
    ) -> Result<([u8; 32], [u8; 24]), CryptoError> {
        let hk = Hkdf::<Sha256>::new(Some(attachment_id), &self.dek);
        let mut info = Vec::with_capacity(24);
        info.extend_from_slice(b"imai-att-v1-chk");
        info.extend_from_slice(&chunk_index.to_be_bytes());

        let mut okm = [0u8; 56]; // 32-byte key + 24-byte XNonce
        hk.expand(&info, &mut okm)
            .map_err(|_| CryptoError::InvalidKeyLength)?;

        let mut key = [0u8; 32];
        let mut nonce = [0u8; 24];
        key.copy_from_slice(&okm[..32]);
        nonce.copy_from_slice(&okm[32..56]);
        okm.zeroize();
        Ok((key, nonce))
    }
}

fn build_aad(attachment_id: &[u8; 16], chunk_index: u64, is_final: bool) -> [u8; 25] {
    let mut aad = [0u8; 25];
    aad[..16].copy_from_slice(attachment_id);
    aad[16..24].copy_from_slice(&chunk_index.to_be_bytes());
    aad[24] = u8::from(is_final);
    aad
}

pub fn validate_attachment_params(total_size: u64, chunk_size: usize) -> Result<(), CryptoError> {
    if total_size == 0 || total_size > MAX_ATTACHMENT_BYTES {
        return Err(CryptoError::AttachmentTooLarge);
    }
    if !(MIN_CHUNK_SIZE_BYTES..=MAX_CHUNK_SIZE_BYTES_LIMIT).contains(&chunk_size) {
        return Err(CryptoError::InvalidChunkSize(chunk_size));
    }
    Ok(())
}

/// Encrypts a single streaming chunk. Binding `chunk_index` and `is_final` in AAD
/// defeats chunk reordering, duplication, and stream truncation attacks.
pub fn encrypt_chunk(
    key: &AttachmentKey,
    attachment_id: &[u8; 16],
    chunk_index: u64,
    is_final: bool,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let (mut subkey, nonce_bytes) = key.derive_chunk_key_and_nonce(attachment_id, chunk_index)?;
    let cipher = XChaCha20Poly1305::new((&subkey).into());
    subkey.zeroize();

    let aad = build_aad(attachment_id, chunk_index, is_final);
    cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload { msg: plaintext, aad: &aad },
        )
        .map_err(|_| CryptoError::EncryptFailed)
}

/// Decrypts and authenticates a single streaming chunk.
pub fn decrypt_chunk(
    key: &AttachmentKey,
    attachment_id: &[u8; 16],
    chunk_index: u64,
    is_final: bool,
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let (mut subkey, nonce_bytes) = key.derive_chunk_key_and_nonce(attachment_id, chunk_index)?;
    let cipher = XChaCha20Poly1305::new((&subkey).into());
    subkey.zeroize();

    let aad = build_aad(attachment_id, chunk_index, is_final);
    cipher
        .decrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload { msg: ciphertext, aad: &aad },
        )
        .map_err(|_| CryptoError::DecryptFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_tamper_resistance() {
        let key = AttachmentKey::from_bytes([7u8; 32]);
        let att_id = [42u8; 16];
        let pt = b"encrypted attachment streaming chunk payload";

        let ct = encrypt_chunk(&key, &att_id, 0, true, pt).expect("encrypt");
        let recovered = decrypt_chunk(&key, &att_id, 0, true, &ct).expect("decrypt");
        assert_eq!(recovered, pt);

        // Truncation / flipped is_final MUST fail
        assert!(decrypt_chunk(&key, &att_id, 0, false, &ct).is_err());
        // Reordering (wrong chunk_index) MUST fail
        assert!(decrypt_chunk(&key, &att_id, 1, true, &ct).is_err());
        // Wrong attachment_id MUST fail
        let other_id = [99u8; 16];
        assert!(decrypt_chunk(&key, &other_id, 0, true, &ct).is_err());
    }

    #[test]
    fn enforces_750_mb_ceiling() {
        assert!(validate_attachment_params(786_432_000, 8 * 1024 * 1024).is_ok());
        assert!(validate_attachment_params(786_432_001, 8 * 1024 * 1024).is_err());
        assert!(validate_attachment_params(1024, 512).is_err());
    }
}

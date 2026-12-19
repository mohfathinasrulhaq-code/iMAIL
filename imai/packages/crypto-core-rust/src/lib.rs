//! iMAI Phase 0 — Rust Crypto Core Proof of Concept
//!
//! STATUS: PHASE 0 EVALUATION ONLY — NOT PRODUCTION-READY.
//! This crate intentionally exposes a narrow, opaque-byte boundary suitable for
//! `flutter_rust_bridge` v2 so NO private key material crosses into the Dart heap.

pub mod attachment_stream;

use thiserror::Error;

/// Default MLS cipher suite candidates to benchmark during Phase 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlsSuiteChoice {
    /// Constant-time friendly on older ARM devices without hardware AES.
    X25519ChaCha20Poly1305Sha256Ed25519,
    /// RFC 9420 mandatory-to-implement suite; fast with ARMv8 AES extensions.
    X25519Aes128GcmSha256Ed25519,
}

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid chunk size: {0}")]
    InvalidChunkSize(usize),
    #[error("attachment exceeds hard product ceiling of 750 MB")]
    AttachmentTooLarge,
    #[error("AEAD encryption failed")]
    EncryptFailed,
    #[error("AEAD authentication/decryption failed (tampered, truncated, or wrong key)")]
    DecryptFailed,
    #[error("invalid key material length")]
    InvalidKeyLength,
    #[error("epoch conflict: expected {expected}, actual {actual}")]
    EpochConflict { expected: u64, actual: u64 },
}

/// Hard ceiling enforced identically on mobile, API, and PostgreSQL (750 MiB? No, exact 786,432,000 bytes).
pub const MAX_ATTACHMENT_BYTES: u64 = 786_432_000;
/// Default streaming chunk size: 8 MiB.
pub const DEFAULT_CHUNK_SIZE_BYTES: usize = 8 * 1024 * 1024;
/// Minimum allowed streaming chunk size: 1 MiB.
pub const MIN_CHUNK_SIZE_BYTES: usize = 1 * 1024 * 1024;
/// Maximum allowed streaming chunk size: 16 MiB.
pub const MAX_CHUNK_SIZE_BYTES_LIMIT: usize = 16 * 1024 * 1024;

/// Opaque envelope exchanged across the Flutter–Rust FFI boundary.
#[derive(Debug, Clone)]
pub struct EncryptedEnvelope {
    pub group_id: Vec<u8>,
    pub epoch: u64,
    pub ciphertext: Vec<u8>,
    pub ciphertext_sha256: [u8; 32],
}

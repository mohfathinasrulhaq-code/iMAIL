// iMAI Phase 0 — Narrow Dart Interface for Rust Crypto Bridge (FRB v2 Contract)
//
// STATUS: DESIGN CONTRACT ONLY (uncompiled here; Flutter/Dart SDK absent).
// Rule: NO private key bytes, MLS secrets, or raw DEKs are stored in Dart state.

import 'dart:typed_data';

enum MlsSuiteChoice {
  x25519ChaCha20Poly1305Sha256Ed25519,
  x25519Aes128GcmSha256Ed25519,
}

class EncryptedEnvelopeDto {
  const EncryptedEnvelopeDto({
    required this.groupId,
    required this.epoch,
    required this.ciphertext,
    required this.ciphertextSha256,
  });

  final Uint8List groupId;
  final int epoch;
  final Uint8List ciphertext;
  final Uint8List ciphertextSha256;
}

abstract class ImaiCryptoBridge {
  /// Opens the single Rust-owned SQLCipher store using a key unlocked from
  /// Android Keystore / iOS Keychain (passed transiently, zeroized in Rust).
  Future<void> initializeStore({
    required String dbPath,
    required Uint8List masterKeyBytes,
    required MlsSuiteChoice suite,
  });

  /// Generates public MLS KeyPackages for server upload.
  Future<List<Uint8List>> generateKeyPackages({required int count});

  /// Creates a new MLS group and returns initial opaque group identifier/state metadata.
  Future<int> createGroup({required Uint8List groupId});

  /// Processes an incoming ordered MLS event (Welcome / Commit / Proposal).
  Future<int> processCryptoEvent({
    required Uint8List groupId,
    required int expectedEpoch,
    required Uint8List protocolPayload,
  });

  /// Builds a Remove Commit for revoked device leaf IDs to satisfy server `removal_pending`.
  Future<Uint8List> buildRemoveDevicesCommit({
    required Uint8List groupId,
    required List<int> leafIndices,
  });

  /// Encrypts a chat message payload inside the group's current epoch.
  Future<EncryptedEnvelopeDto> encryptGroupMessage({
    required Uint8List groupId,
    required Uint8List plaintextBytes,
  });

  /// Decrypts and persists a received envelope atomically inside SQLCipher.
  Future<Uint8List> decryptAndStoreMessage({
    required EncryptedEnvelopeDto envelope,
  });

  /// Streams a single encrypted chunk (1–16 MiB; default 8 MiB) without holding full 750 MB in RAM.
  Future<Uint8List> encryptAttachmentChunk({
    required String localAttachmentHandle,
    required int chunkIndex,
    required bool isFinal,
    required Uint8List plaintextChunk,
  });

  /// Decrypts a single verified attachment chunk.
  Future<Uint8List> decryptAttachmentChunk({
    required String localAttachmentHandle,
    required int chunkIndex,
    required bool isFinal,
    required Uint8List ciphertextChunk,
  });

  /// Closes SQLCipher cleanly and zeroizes sensitive Rust buffers.
  Future<void> lockAndZeroize();
}

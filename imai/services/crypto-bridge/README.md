# `services/crypto-bridge` — Flutter ↔ Rust FFI Contract (FRB v2)

## Design Rules
1. Uses **`flutter_rust_bridge` v2** (`flutter_rust_bridge_codegen`).
2. **Zero raw private keys** may cross into Dart GC heap.
3. Rust owns a single encrypted SQLCipher DB (key unlocked from Android Keystore / iOS Keychain) so MLS ratchet state transitions and decrypted message writes are strictly atomic.
4. All heavy operations (Commit processing, KeyPackage batch generation, 8 MiB attachment chunk AEAD) run asynchronously off the UI isolate.

## Integration Commands (Run on Host with Flutter + Rust + Android NDK / Xcode)
```bash
# 1. Install FRB v2 codegen CLI
cargo install flutter_rust_bridge_codegen

# 2. Register mobile Rust targets
rustup target add aarch64-linux-android armv7-linux-androideabi \
  aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios

# 3. Generate Dart <-> Rust bindings once wired into apps/mobile
cd imai/apps/mobile
flutter_rust_bridge_codegen generate
```

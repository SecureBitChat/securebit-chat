# SB3 suite 01 across the local clients

> Historical lab report. For the web 6.10.0 integration and its limits, see the [current test notes](README.md).

See [the subsequent main-screen and real WebRTC tests](CLIENTS.md) for the current local integration. The results below describe the previous milestone.

This milestone extends the [web review](REVIEW.md) with a Rust implementation and isolated client adapters. The shipped user flows still use their existing protocol. No production negotiation, persistent contacts, audio, video or group changes are included. This work has not undergone an independent cryptographic audit.

## Boundaries

The executable entry is the local lab. Desktop uses the Tauri command `sb3_step`, Android uses Kotlin `Sb3Link` over JNI and iOS uses Swift `SB3Link` over the C ABI. The two checkouts of the shared core have matching source. Each link owns a fresh authentication attempt. The desktop lab allows only one at a time.

The adapter must choose operations based on local protocol state. Never submit a remote JSON command directly to the bridge. The private test drivers accept operations only from the local test controller. They are separate from app targets. No private key or ratchet state crosses the bridge.

The [wire profile](SB3-01.md) describes the binary exchange. On IPC only, encode the complete handshake frame with standard base64. The outer descriptor must begin with `SB3:01:`. An inner descriptor version of 02 identifies the ICE codec. Both signatures must verify before the local comparison. An application must keep the local seven digits out of the data channel and prompt for a human comparison. The test controller compares synthetic codes in memory. Hold an early confirmation until the local decision. The offerer sends the first encrypted message. A rejected step destroys the attempt. Never reconnect via a legacy entry point.

Close the link on transport loss and discard queued work. Native adapters expect the caller to provide connected state and actual SDP from a live peer connection. Rust checks the supplied fingerprints and deadline on handshake steps. Native transport event wiring, active cancellation at idle expiry, a native comparison screen and genuine phone-to-browser ICE remain separate product gates.

## Evidence

- The web harness imports the same local SB3 protocol for tests and browser runs. Node fixture runs use host and relay-shaped descriptions, both roles and three two-way exchanges per session. A relay description does not imply a live TURN connection.
- The Chrome test creates two local peer connections with empty ICE server lists. One uses the web implementation. The other uses the desktop transport adapter with a bridge to the selected Rust, JNI or Swift process. Both WebRTC transports run on the Mac. Tests use the real Rust code and synthetic messages. The desktop runner substitutes a process pipe for Tauri IPC.
- The Android harness runs the Kotlin wrapper and JNI library through a temporary Dalvik process on the USB device. iOS uses the Swift wrapper and static library in the iOS 18.6 simulator. No user chat data, recordings or external signaling services are required.
- Reject cases include genuine legacy descriptors in Rust, replay, disconnected transport, mismatched fingerprints, sending before mutual confirmation, wrong code, corrupted signatures and invalid peer confirmation. The tests never attempt to recover by retrying another suite.
- During an initial Android-backed Chrome run, one attempt stopped at offer gathering. The test now waits for the prior bridge queue to drain. Three subsequent two-role runs passed. The original cause was not isolated.

## Reproduce from the web checkout

Use sibling checkouts `tauri` and `securebitchat`. The browser harness requires the locally installed Chrome, esbuild and puppeteer-core.

```sh
cargo test --offline --manifest-path ../tauri/core/Cargo.toml
cargo build --offline --manifest-path ../tauri/core/Cargo.toml --example sb3_peer
node --test tests/auth-v3/*.test.mjs
node tests/auth-v3/verify-vector.mjs
node tests/auth-v3/native-interop.mjs ../tauri/core/target/debug/examples/sb3_peer
node tests/auth-v3/desktop-link.mjs ../tauri/core/target/debug/examples/sb3_peer
node tests/auth-v3/native-browser.cjs ../tauri/core/target/debug/examples/sb3_peer
```

The last two native test runners accept a command plus arguments for a dedicated client process. For mobile use the drivers in `securebitchat/shared/sb3-lab`. Keep drivers out of release packages. Preserve one process for a complete test run and use private pipes. Each line in is a synthetic local request. Each response begins with `RESULT ` and carries one JSON value or null for rejection. Never log the request or response.

## Local results, 26 December 2026

| Test | Result |
|---|---|
| Shared core, cargo test | 97 passed, including 3 new SB3 cases |
| Web SB3 tests | 28 passed |
| Web Chrome to Chrome regression | 20 sessions passed |
| Desktop adapter with Rust executable | Both roles passed, including refusal after disconnect |
| Chrome to desktop Rust process | 2 of 2 roles passed |
| Chrome to Android Kotlin/JNI process on ARMv7 | 2 of 2 roles passed with optimized JNI |
| Chrome to Swift/C ABI on iOS 18.6 simulator | 2 of 2 roles passed with optimized static library |
| Web protocol fixture matrix | 4 of 4 per platform, 12 total, plus rejection checks on all three |
| Public vector, Node and OpenSSL | Passed |
| Web product build and secret-pattern regression | Passed |

Only ARMv7 was executed on Android. The packaged libraries also include ARM64 and x86_64. The Apple framework includes simulator and device slices. Only the Intel simulator ran the test. The initial Android harness used the wrong ABI. The correct ARMv7 runner used the same Kotlin code. Temporary files were removed from the phone.

### Changed local components

- Both core copies contain `src/sb3.rs`, the per-Core state slot, module registration, RustCrypto ML-DSA dependency, `tests/sb3_interop.rs` and `examples/sb3_peer.rs`.
- Desktop contains `src/sb3.mjs`, `src/sb3Channel.mjs`, Tauri command registration and lockfile updates.
- Mobile changes cover the JNI and C bridges, their dependency locks, `SecureBitCore.kt`, `SecureBitCore.swift`, the local JNI libraries, XCFramework and separate drivers under `shared/sb3-lab`.
- Web changes are confined to the lab under `tests/auth-v3`. The pre-existing tracked diff was checked byte-for-byte against the baseline. No version, Git remote or deployment changes.

The desktop Tauri project passed cargo check. Android compileDebugKotlin succeeded offline on JDK 21 after Gradle rejected JDK 25. Xcode built the SecureBit Debug app for the iOS simulator with code signing disabled. The mobile project libraries match the staged binaries. This does not validate a mobile UI session or the native WebRTC transport.

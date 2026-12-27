# SB3 suite 01 · local follow-up review

> Historical lab report. For the web 6.10.0 integration and its limits, see the [current test notes](README.md).

See [the subsequent Rust and mobile integration](NATIVE.md) for the local SB3 adapters. The record below describes the earlier web-only milestone.

**Decision: keep SB3 experimental.** The web prototype exchanged encrypted
messages between Safari and Firefox. The desktop and native mobile builds
cannot speak SB3. The shipping web app remains on SBQ2.

## Review and changes

A second AI agent inspected the original prototype independently, reproduced
the stale-transport case with synthetic inputs and reviewed the fixes. This was
a local implementation review. A third-party cryptographic audit and protocol
analysis are still required. The reviewer did not run the browser matrix.

| Finding | Local resolution | Evidence |
|---|---|---|
| P1. A closed connection could still reach confirmation when the caller omitted cleanup | Bind the peer to its connection, check liveness around async steps and invalidate queued work on close | Closed PC with and without events, invalidated handles |
| P1. Synchronized tests could miss early confirmations and channel loss | One persistent ordered receiver per channel, bounded queue, one early confirmation, reject duplicates | Delayed comparison, duplicate, cancellation and channel loss |
| P1. Concurrent ratchet operations could advance state out of order | Serialize encryption and decryption through one session queue | Eight concurrent sends and decryptions, ordered headers, pending cancellation |
| P2. Malformed JSON could leave a read pending | Parse and validate inside the receiver, abort and reject pending reads | Malformed JSON during pending read |
| P2. Independent vector reader skipped parts of the frame | Check both roles, all frame headers, sizes, canonical encodings and exact synthetic descriptors before crypto verification | Independent Node and OpenSSL verification |
| Follow-up. Peer expiry could leave the adapter waiting on a second timer | One deadline and an AbortSignal for outstanding reads | Simulated 550 s invitation age and 110.001 s additional delay |
| Follow-up. Another incoming channel could replace the bound channel | One-shot binding and fail closed on another channel | Duplicate data channel test |

The reviewer confirmed the two follow-up fixes. The shortened expiry test was
added after that review. These changes are confined to tests/auth-v3 and do
not change the shared application ratchet or the deployed client.

## Compatibility matrix

Local macOS 15.8.3, x86_64. Synthetic sessions only. Browser tests use no
external ICE service, no camera, microphone or persistent peer data.

| Endpoints | Result and limits |
|---|---|
| Safari 27.2 ↔ Firefox 153.0.3 | 10/10 final, five offers per browser. Earlier run also passed 10/10. Both signatures, matching synthetic SAS, mutual confirmation and two concurrent messages in each direction. |
| Firefox ↔ Firefox | 10/10 final. Proof plus SAS p50 30 ms, p95 81 ms over 20 measurements. |
| Chrome 160.0.8195.44 ↔ Chrome | 20/20 final. Proof plus SAS p50 5.5 ms, p95 7.2 ms over 40 measurements. |
| Safari ↔ Safari in one tab | ICE timed out before authentication. Both peers offered two mDNS candidates. A separate empty WebRTC data channel using original SDP also stayed in checking for 12 s. Cause unresolved. No policy change, STUN, TURN or alternate handshake used. |
| Desktop core c51f45e | Local Rust desktop fixture accepted its SB2 control. SB3 offers and answers were rejected in both protocol directions. No Tauri window test. |
| Android via USB | Installed native interop test package called processOffer with a fresh SB3 offer. No answer or SAS. The responder fixture stopped at its missing-answer assertion. |
| iOS 18.6 simulator, iPhone SE | Separate native interop package rejected a fresh SB3 offer before an answer or SAS. No physical iPhone test. |

Desktop and mobile results are **negative compatibility checks**. No SB3 chat,
audio or verified native session was established. The native checks used the
previous test builds, separate from user apps. Their source guards accept
only the SB2 prefix. The negative check did not request microphone access.
No native source or system browser settings were changed.

Mixed-browser testing uses a short-lived, random-path 127.0.0.1 controller for
synthetic invitations, comparison and a completion barrier. The controller
temporarily sees synthetic codes in RAM. No SAS or SDP is printed. The two
browsers exchange handshake frames and application ciphertext over WebRTC.
No manual human identity check was performed. QR checks used in-memory images,
not cameras. Measurements exclude ICE, user comparison and end-to-end latency.

## Reproduction

Run from the web project root with existing test dependencies. The Firefox
runner uses a temporary profile and expects FIREFOX to point to its executable.
The Safari runner opens a normal local tab on macOS. A test local to Safari
returns a nonzero exit if ICE fails. The mixed-browser test is independent.

```sh
node --test tests/auth-v3/*.test.mjs
node tests/auth-v3/verify-vector.mjs
node tests/product-build.test.cjs
node tests/auth-v3/local-browser.cjs pair
node tests/auth-v3/local-browser.cjs firefox
node tests/auth-v3/local-browser.cjs safari
node tests/auth-v3/browser.cjs
node tests/auth-v3/desktop-negative.mjs ../tauri/core/target/debug/examples/hybrid_peer
```

28/28 local tests passed. The existing build and diff secret-pattern scan passed.
The full product suite was not rerun in this follow-up. The earlier theme
baseline issue is recorded in [README](README.md). See [wire format and threat
model](SB3-01.md). Next gates are real multi-device ICE validation, implementing
this draft in the shared Rust core and client adapters, independent cryptographic
review, and product verification UI. No trusted contacts or release work yet.

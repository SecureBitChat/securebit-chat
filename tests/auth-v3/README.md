# Stage 0 and 1 · local review record

## Web 6.10.0

Build with `npm run build` first. Run the browser tests with puppeteer-core available to Node and the CHROME environment variable pointing to Chrome. Each test uses isolated profiles and synthetic data.

- `node --test tests/auth-v3/*.test.mjs` checks the session, channel and group records.
- `node tests/auth-v3/ui.cjs` checks the built app, QR generation, refusal of old invitations and answers, missing relay credentials, mutual confirmation, bidirectional text and disconnect.
- `node tests/auth-v3/group-ui.cjs` starts with a verified chat and checks three-way group messages and delivery counts.
- `node tests/auth-v3/web-media.cjs` instruments the web entry in memory. It transfers a synthetic file, starts and ends SFrame audio, checks refusal without encoded transforms and separately requests video. Fake devices cannot establish whether a person hears intelligible speech.

Personal web records use the encrypted W3 envelope. Group records retain G3. Earlier native lab results do not certify W3 compatibility. No physical device or external cryptographic review is implied by these checks.

## Historical lab notes

See [the subsequent main-screen and real WebRTC tests](CLIENTS.md) for the current local integration. The results below describe the previous milestone.

See [the subsequent Rust and mobile integration](NATIVE.md) for the local SB3 adapters. The record below describes the earlier web-only milestone.

See [the follow-up review and browser matrix](REVIEW.md) for the current results.

25 December 2026. Experimental web authentication only. See the [wire profile
and threat model](SB3-01.md) and [public vector](vector.json). No package version,
deployment, native code, production entry point or contact storage changes.

## Baseline

Web main b4434e3, package 6.9.1, 38 tracked modifications and five untracked
files on entry. The existing diff includes the ML-KEM preference, media ICE and
hangup handling, web documentation and download updates. Its SHA-256 was checked
unchanged after the prototype. Desktop f783dfc and both Rust core copies
c51f45e (0.2.0) were clean. Native Android and iOS directories have no separate
Git metadata here. No signing material was needed.

Web SBQ2 already uses P-384 ECDH, ML-KEM-1024 in both directions by default,
ECDSA proofs, AES-256-GCM and Double Ratchet. The existing code permits an
explicit legacy opt-out. Its SAS uses ECDH with a public transcript salt.
Shared core has the existing hybrid key exchange. No SB3 implementation was
found in the other clients. Ordinary voice and video use DTLS-SRTP. Additional
SFrame audio runs in an isolated preview. Trusted contacts and rendezvous were
not part of this patch.

## Reproduction from the web project root

Use Node 22, installed project dependencies, OpenSSL 3.5+ with ML-DSA and
Chrome. The browser harness uses puppeteer-core 24.43.1 from the local test
toolchain, available through NODE_PATH. CHROME can select the executable.
The test page is intercepted locally. No listener, STUN, TURN, camera or
microphone is needed for the SB3 harness.

```sh
node --test tests/auth-v3/*.test.mjs
node tests/auth-v3/verify-vector.mjs
node tests/auth-v3/browser.cjs
node tests/product-build.test.cjs
```

The optional make-vectors.mjs prints a fresh public fixture on stdout. Keep
the checked-in reference stable unless deliberately revising the profile.
The browser harness creates two endpoints through createPeer
in protocol.mjs. loopback.mjs exercises real WebRTC with virtual copy/paste,
automatic synthetic comparison and in-memory QR decoding.

## Initial prototype results before transport review

- 17/17 SB3 tests passed, including isolated ECDSA and ML-DSA failures,
  modified ICE and KEM frames, DTLS mismatch, stale answer, consumed offer,
  reflected confirmation, premature confirmation, cancellation, replay,
  invalid lengths, suite mismatch, altered SAS inputs and bidirectional messages.
- OpenSSL 3.6.2 independently verified both ML-DSA signatures. Node Crypto
  independently checked both ECDSA signatures and the transcript and KDF fixture.
- Chrome 160.0.8195.44 on this Mac completed 20/20 fresh loopbacks. Forty calls
  to receiveProof including key import, both verifications and SAS derivation
  measured 5.4 ms p50 and 6.4 ms p95, nearest rank. These are local timings,
  excluding key generation, ICE, human comparison and confirmation.
- Existing hybrid, descriptor, Double Ratchet, media ICE and SFrame component
  tests passed. The pre-change copy passed test:pq-messages after rebuilding.
  Shared core passed 53/53 library tests offline. test:protected-audio passed
  in the Git checkout with synthetic devices, including mute, pause/resume,
  hangup, redial, wrong key, downgrade, loss of SAS and incompatible browser.
  The two TURN credential tests and build/diff secret-pattern scan passed.
- The general npm test baseline remains red. Initial runs needed network for
  GitHub asset checks, generated HTML refreshed in the temporary copy, and a
  Git index for asset checks. After that, theme-switching.test.mjs flagged
  the existing CommunityCTA hover border using --sb-orange. The two tests
  after it passed separately. The original worktree was left intact.

| Profile | Offer ASCII bytes | Answer ASCII bytes |
|---|---:|---:|
| Live local data channel | 129 | 139 |
| Host fixture | 145 | 155 |
| STUN fixture | 154 | 165 |
| All transports fixture | 173 | 183 |
| Relay-only fixture | 138 | 149 |

Each pair fit single QR codes at level M and decoded at 512 and 720 pixels.
The four profiles are synthetic descriptors. The browser read them with
line-wrapped text as well. We did not test a camera or the shipping SB2 scanner with an
SB3 invitation in this test. The four binary frames add 10,741 bytes per
direction before WebRTC overhead.

## Initial review boundaries

No comparison on Safari, Firefox, native clients, physical cameras, mobile
networks, tab suspension or real relays was performed for SB3. The normal UI
and shipping protocol have no SB3 code path. Real UI confirmation, transport
lifecycle, multi-tab behavior and independent review remain release gates.
No contact implementation should proceed until authentication is reviewed.

## Reference check

- [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), including the NIST
  errata notice, and [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html)
  for public-key wrapping in the independent verifier.
- [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.html) and
  [Web Crypto](https://www.w3.org/TR/WebCryptoAPI/) for HKDF and platform keys.
- [WebRTC security considerations](https://www.rfc-editor.org/rfc/rfc8826.html),
  [security architecture](https://www.rfc-editor.org/rfc/rfc8827.html) and
  [SFrame](https://www.rfc-editor.org/rfc/rfc9605.html).
- The project pins [noble-post-quantum 0.7.1](https://github.com/paulmillr/noble-post-quantum/tree/0.7.1).
  Upstream lists [0.8.1](https://github.com/paulmillr/noble-post-quantum/releases/tag/0.8.1).
  Review the dependency delta separately before integration. No lockfile changes.
- [RFC 6455](https://www.rfc-editor.org/rfc/rfc6455.html) and
  [TUF specification 1.0.37](https://theupdateframework.github.io/specification/latest/)
  are references for later stages only.

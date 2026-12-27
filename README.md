<div align="center">

<img src="logo/securebit-logo.png" width="120" alt="SecureBit.chat" />

# SecureBit.chat

**End-to-end encrypted, peer-to-peer chat that runs entirely in your browser.**

No accounts. No servers storing your messages. No installation required.

[![License: MIT](https://img.shields.io/badge/License-MIT-f0892a.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-6.10.0-3ecf8e.svg)](CHANGELOG.md)
[![Get it from the Snap Store](https://snapcraft.io/securebit-chat/badge.svg)](https://snapcraft.io/securebit-chat)
[![PWA](https://img.shields.io/badge/PWA-installable-3ecf8e.svg)](#install-as-an-app)
[![Encryption](https://img.shields.io/badge/crypto-ECDH%20%2B%20ML--KEM--1024%20%C2%B7%20AES--256--GCM-blue.svg)](#security-model)
[![Forward secrecy](https://img.shields.io/badge/forward%20secrecy-Double%20Ratchet-3ecf8e.svg)](#forward-secrecy)

[Features](#features) · [How it works](#how-it-works) · [Security](#security-model) · [Quick start](#quick-start) · [Documentation](#documentation)

</div>

---

SecureBit.chat is a browser-based, peer-to-peer messenger built on **WebRTC** and the **Web Crypto API**. Two browsers establish an end-to-end encrypted channel and both people compare a safety code. The connection can be direct or run through a TURN relay. The relay forwards encrypted packets. SecureBit has no account database or message archive.

## Features

- Private messages, files and voice notes in the browser.
- Group text with signed delivery confirmations.
- One-to-one voice calls with mandatory SFrame and video calls with DTLS-SRTP.
- Direct WebRTC when available, TURN for restrictive networks and an optional relay-only mode.

## How it works

Both browsers now need a fresh SB3 invitation. Compare the seven digits together before you confirm. If one person still has an older version open, reload both pages and start again.

To make a group, open your first verified chat and choose **Add participant**. A count of **2/2** means both other clients accepted the message. It does not tell you who read it.

Files and one-to-one calls are available in the verified chat. Voice calls require SFrame support at both ends. Video calls use DTLS-SRTP. Group calls are unavailable in SB3.

## Security model

SB3 suite 01 combines ECDH P-384 and ML-KEM-1024. Both ECDSA P-384 and ML-DSA-87 signatures are required. Keys are fresh for each attempt. Compare the code over an independent trusted channel to identify your peer. SB2 invitations are rejected.

The [Double Ratchet](doc/CRYPTOGRAPHY.md) protects application records, including file transfer and call signalling. Groups use separate pairwise sessions and ECDSA group signatures. The ratchet still uses classical DH for updates. This release does not provide a continuous post-quantum ratchet or an independent audit. Older desktop and native apps may be incompatible. Use the current web client on both sides.

See the [wire format](tests/auth-v3/SB3-01.md), [call protection](doc/CALLS.md) and [session lifecycle](doc/ARCHITECTURE.md).

## Quick start

### Run locally

```bash
npm install
npm run build
npm run serve
```

Open the printed local URL in two browser windows or profiles, then:

1. Create an offer in the first window.
2. Transfer it to the second and create an answer.
3. Return the answer to the first window.
4. Compare the SAS code out-of-band and enter it on both sides.
5. Start chatting once both peers are verified.

### Install as an app

SecureBit is a progressive web app. Open it in a supported browser and choose **Install** (or *Add to Home Screen* on mobile) to run it as a standalone, offline-capable app.

## Configuration

### Web 6.10.0

Hybrid key exchange and both signatures are mandatory. The network settings control routing only.

### TURN / privacy mode

Direct WebRTC connections can reveal IP addresses to the peer. SecureBit supports a relay-only privacy mode:

- **Default** on securebit.chat gathers direct and Cloudflare TURN candidates together. ICE normally prefers a direct route. If NAT blocks it, the same invitation can work through a relay. A relay can see network addresses, timing and traffic volume.
- **Custom servers** replace the hosted list. Switch back to defaults to use the hosted relay.
- **Relay-only** sets `iceTransportPolicy: "relay"` and requires a configured TURN server.
- STUN alone does not hide IP addresses; public TURN credentials are never bundled.

Configure your own STUN/TURN servers under **Advanced network settings**, or at deployment time. See [`doc/CONFIGURATION.md`](doc/CONFIGURATION.md).

### File transfer policy

Incoming transfers require explicit consent. Metadata is validated and dangerous names rejected before the prompt appears. Accepted: common raster images, PDF, plain text, and ZIP. Executable/scriptable formats (`.exe`, `.bat`, `.sh`, `.js`, `.msi`, `.dmg`, `.jar`, `.ps1`, `.vbs`, `.html`, `.svg`) are blocked, and MIME type must agree with the file extension.

## Development

**Requirements:** Node.js 18+ and npm.

```bash
npm install
npm test          # run the test suite
npm audit         # check dependencies
npm run build     # build CSS + JS bundles and refresh meta.json
npm run dev       # build and serve locally
```

### Project structure

```text
src/network/      WebRTC connection and session lifecycle
src/transfer/     secure file-transfer implementation
src/crypto/       cryptographic utilities and the Double Ratchet
src/components/   React UI components
src/styles/       component styles
tests/            node:assert suites, run by `npm test`
doc/              technical documentation
dist/             built bundles served in production
```

## Documentation

Everything technical lives in [`doc/`](doc/README.md).

| Document | What it covers |
| --- | --- |
| [`doc/ARCHITECTURE.md`](doc/ARCHITECTURE.md) | How a session is established, verified and torn down |
| [`doc/CRYPTOGRAPHY.md`](doc/CRYPTOGRAPHY.md) | Key schedule, the Double Ratchet, verification, memory handling |
| [`doc/CONFIGURATION.md`](doc/CONFIGURATION.md) | Deployment, ICE and TURN, privacy modes, file policy |
| [`doc/CALLS.md`](doc/CALLS.md) | Voice and video: codecs, adaptation, and why each value was chosen |
| [`doc/API.md`](doc/API.md) | Internal interfaces |
| [`doc/CONTRIBUTING.md`](doc/CONTRIBUTING.md) | Development workflow |
| [`doc/USE-POLICY.md`](doc/USE-POLICY.md) | Terms of use and the limits of what the software protects |
| [`SECURITY.md`](SECURITY.md) | Security policy and vulnerability reporting |
| [`CHANGELOG.md`](CHANGELOG.md) | Release history |

## Contributing

Issues and pull requests are welcome. Read [`doc/CONTRIBUTING.md`](doc/CONTRIBUTING.md) for the workflow and [`doc/USE-POLICY.md`](doc/USE-POLICY.md) for what the project is and is not for.

## License

Released under the [MIT License](LICENSE).

<div align="center">
<sub>Built with WebRTC and the Web Crypto API · No accounts or server-side message history.</sub>
</div>

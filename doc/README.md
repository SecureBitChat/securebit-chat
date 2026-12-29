# Documentation

## Start a conversation

Open [SecureBit.chat](https://securebit.chat/) on both devices. One person generates an invitation, the other returns an answer. Compare all seven digits through a trusted channel before you both confirm. The [connection walkthrough](ARCHITECTURE.md) covers QR codes, expired invitations and adding someone to a group.

## What protects each conversation?

| Activity | Protection in the web app |
| --- | --- |
| Starting a chat | SB3 combines ECDH P-384 with ML-KEM-1024 and requires ECDSA P-384 and ML-DSA-87 signatures. |
| Text | Double Ratchet derives message keys for AES-256-GCM. Group messages also carry sender signatures. |
| Files and voice notes | Encrypted chunks travel inside the verified chat. SHA-256 checks the completed file. |
| Voice and video | SFrame protects audio and video separately over DTLS-SRTP on every call connection. |

Read [Encryption](CRYPTOGRAPHY.md) for the limits of this protection or [Voice and video calls](CALLS.md) to start a group call.

## Reference

| Document | What it covers |
| --- | --- |
| [ARCHITECTURE.md](ARCHITECTURE.md) | How a session is established, verified and torn down, and where each guarantee comes from |
| [CRYPTOGRAPHY.md](CRYPTOGRAPHY.md) | SB3 verification, the Double Ratchet, SFrame and signed group receipts |
| [DESCRIPTOR-SBQ2.md](DESCRIPTOR-SBQ2.md) | Historical invitation format through 6.9.1: wire layout, why it is small, the in-band key exchange, decoder rules |
| [CONFIGURATION.md](CONFIGURATION.md) | Deployment, ICE and TURN setup, privacy modes, file transfer policy |
| [CALLS.md](CALLS.md) | Voice and video calls, browser requirements, group participation and recovery |
| [API.md](API.md) | Internal interfaces of the WebRTC manager and file transfer system |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development workflow and what needs extra review |
| [USE-POLICY.md](USE-POLICY.md) | Terms of use, intended use, and the limits of what the software can protect |

Security policy and vulnerability reporting live in [SECURITY.md](../SECURITY.md) at
the repository root, where GitHub expects to find them.

## Keeping this accurate

These documents describe the current release and are expected to change with it.
Every value quoted here (limits, timeouts, algorithm parameters) is taken from the
source rather than restated from memory, so if you change one in code, change it
here in the same commit. [CONTRIBUTING.md](CONTRIBUTING.md) lists which documents
are affected by which areas of the code.

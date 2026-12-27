# Architecture

SecureBit.chat connects two browsers over WebRTC. The hosted web app requests temporary Cloudflare TURN credentials as it prepares the invitation or answer. ICE can select a direct route or a relay, depending on network reachability and the chosen privacy mode. The relay sees connection metadata and encrypted packets. It has no access to session keys.

## Session lifecycle

1. Open a chat in two current web clients. The creator shares an SB3 invitation and the recipient returns an answer. Both descriptors carry connection details. Keep them private and use them promptly.
2. The peers open an ordered WebRTC data channel. They bind the [SB3 handshake](CRYPTOGRAPHY.md) to the connection and display seven digits.
3. Compare all digits in person or over a trusted channel. Close the dialog on a mismatch. The main conversation opens only after mutual confirmation and synchronization.
4. The conversation uses a single authenticated reader. It routes private messages, files, delivery confirmations, group records and call signalling to their respective handlers. Media has [separate protection](CALLS.md).

## Groups

First verify a chat with each person you want to invite. Return to the first conversation and choose **Add participant**. The current peer is already selected. Invite the others and compare the group code together. Each pair uses an SB3 link. The group verifies signed messages and tracks delivery per recipient.

## Disconnect and recovery

A failed handshake or lost chat transport closes the session. Start again with a new invitation and compare the new code. The browser never retries as SB2. A temporary interruption of the separate voice transport can recover while the verified chat survives. Keep the tab open. There is no server-side history to restore.

## Code layout

The web entry is in src/app.jsx. The modules in src/sb3 handle invitations, transport, verification and routing. GroupSession manages membership and acknowledgements. EnhancedSecureWebRTCManager supplies the conversation, file and call interfaces. Older handshake routines remain for regression tests and separate previews.

[Previous architecture](https://github.com/SecureBitChat/securebit-chat/blob/b4434e3/doc/ARCHITECTURE.md)

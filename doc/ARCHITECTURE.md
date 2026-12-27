# Architecture

SecureBit.chat connects two browsers over WebRTC. The hosted web app requests temporary Cloudflare TURN credentials as it prepares the invitation or answer. ICE can select a direct route or a relay, depending on network reachability and the chosen privacy mode. The relay sees connection metadata and encrypted packets. It has no access to session keys.

## Create or join a chat

1. Open [the web app](https://securebit.chat/) on both devices. The person starting the chat chooses **Generate keys & invitation**. Stay on this page.
2. Show the QR code or copy the invitation and send it privately. The other person chooses **Join**, scans the QR code or pastes the invitation, then generates an answer.
3. Return the answer to the creator. The creator scans or pastes it in the original card and chooses **Establish connection**. The browser opens an ordered WebRTC data channel and checks the [SB3 exchange](CRYPTOGRAPHY.md).
4. Compare the seven digits in person or through another channel where you recognise each other. Enter the matching digits and confirm on both devices. If they differ, reject the attempt. A check mark on your side alone does not open the chat.
5. Once both confirmations arrive, send a message, choose a file or start a [call](CALLS.md). A file recipient must accept the transfer. Keep both devices connected until it finishes.

## If an invitation fails

The invitation begins with `SB3:01:` and expires within ten minutes of starting the exchange. A QR code holds one complete descriptor. If scanning fails, copy the entire code. For an expired invitation or a response from a different attempt, go back and generate a fresh pair. Older SB2 codes cannot be converted. Ask both people to reload the current web app.

Keep the invitation and answer private. They include connection metadata. The private keys remain on the devices.

## Groups

First verify a chat with each person you want to invite. Return to the first conversation and choose **Add participant**. The current peer is already selected. Invite the others and compare the group code together. Each person accepts the invitation and confirms the same group code. A group can have up to eight members including the creator. Each pair uses an SB3 link. The group verifies signed messages and tracks delivery per recipient. In a three-person chat, **2/2** means both other clients accepted the message. Start a group call with the handset or camera button after verification. Each participant chooses whether to join.

## Disconnect and recovery

A failed handshake or lost chat transport closes the session. Start again with a new invitation and compare the new code. The browser never retries as SB2. A temporary interruption of the separate media transport can recover while the verified chat survives. Keep the tab open. There is no server-side history to restore.

## Code layout

The web entry is in src/app.jsx. The modules in src/sb3 handle invitations, transport, verification and routing. GroupSession manages membership and acknowledgements. EnhancedSecureWebRTCManager supplies the conversation, file and call interfaces. Older handshake routines remain for regression tests and separate previews.

[Previous architecture](https://github.com/SecureBitChat/securebit-chat/blob/b4434e3/doc/ARCHITECTURE.md)

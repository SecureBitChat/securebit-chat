# Cryptography

## Web 6.10.0 · SB3 suite 01

The browser accepts only the SB3:01: invitation format for new chats. The compact invitation reuses the SBQ2 codec for connection details. This inner encoding does not select an older protocol. The old SBQ2 handshake is never negotiated. See the [wire format](https://github.com/SecureBitChat/securebit-chat/blob/main/tests/auth-v3/SB3-01.md).

## Session establishment

Each attempt generates ephemeral ECDH P-384, ML-KEM-1024, ECDSA P-384 and ML-DSA-87 keys. The peers check the WebRTC certificate fingerprints and bind the roles, descriptors and exchanged key material to the handshake transcript. They require both signatures. HKDF-SHA-384 derives the seven-digit code and a separate confirmation key from the ECDH secret, both KEM contributions and the transcript hash. Each side checks an HMAC-SHA-384 tag bound to the other role and this transcript.

## Verification

Fresh signatures alone cannot identify the person at the other end. Compare all seven digits over a trusted channel before approving. Both people must confirm. Each client checks a keyed confirmation from the other side. Failure closes the attempt. A new connection needs new keys and a new comparison.

## What is post-quantum here?

SB3 uses ML-KEM-1024 for the initial exchange and ML-DSA-87 for the handshake proofs alongside their classical counterparts. Later ratchet steps use P-384, and group members sign with ECDSA P-384. A new message does not trigger a new ML-KEM exchange.

## Messages and files

The hybrid session seeds the Double Ratchet. The initiator sends the first encrypted synchronization record. The messenger then routes authenticated text, file records and call control through the same ordered channel. The ratchet uses AES-256-GCM and classical DH updates. File transfer also uses per-file encryption and integrity checks. There is no static-key fallback in the SB3 chat.

## Files and voice notes

The sender splits a file into chunks and encrypts them with AES-256-GCM under a per-file key. These records travel inside the ratcheted SB3 channel. The receiver checks the assembled file with SHA-256. A voice note follows this transfer path. A live microphone uses the call path below.

## Voice and video

The chat connection carries encrypted signalling. Each call uses a separate WebRTC media connection with DTLS-SRTP and SFrame. Each sender generates fresh random material for the call. HKDF-SHA-256 binds it to the session salt, call identifier and directional track identifier. Audio and video use separate SFrame contexts, keys and counters. Message keys are never reused as frame keys.

The implementation uses [RFC 9605](https://www.rfc-editor.org/rfc/rfc9605.html) suite 0x0005 with AES-256-GCM and HKDF-SHA-512. A worker encrypts encoded frames before transmission and authenticates received frames before decoding. Invalid or replayed frames are discarded. Both sides must authenticate every requested track before enabling live capture for transmission. A video authentication failure does not switch the call to audio. A new call creates fresh keys.

## Groups

Group text travels over pairwise SB3 channels. Membership, message and call roster signatures use ECDSA P-384. Compare the group safety code with all participants. A new member does not receive a server archive.

A signed join records a decision to participate. Each media connection is scoped to the group, membership epoch, call, media mode and pair of participant fingerprints. Each pair exchanges its own key material through its verified channel. A changed roster invalidates the previous media scope. See [Calls](CALLS.md).

### SB3 group delivery receipts

Once the group code is confirmed and a client accepts a signed text, it sends
a `g_ack` to the author through an SB3 channel. A member may forward the
receipt when the two peers lack a direct link. The receiving device signs
`lp("securebit/group/receipt/v1", groupMessagePayload, recipientFingerprint)`
with its group identity key. The author reconstructs the original signed payload
using the retained SHA-256 digest. The receipt carries the group ID, epoch,
sequence, recipient fingerprint (`fp`), author fingerprint (`to`) and signature.
It contains neither the body nor its digest.

The denominator counts the other members when the text was sent, including
those offline. The numerator counts distinct, verified responses for that text
and epoch. A successful channel write contributes zero. The sender keeps at most
512 outstanding records per group in memory. A lost receipt, a changed roster,
an evicted record or a closed group can leave a count incomplete. A receipt
indicates acceptance by the client. It says nothing about reading or storage.

## Limits

This is a hybrid handshake. It does not make the ongoing ratchet, group signatures or media transport fully post-quantum. See [voice and video](CALLS.md). A compromised browser can see plaintext. This implementation has not received an independent external cryptographic audit.

[Historical protocol details through 6.9.1](https://github.com/SecureBitChat/securebit-chat/blob/b4434e3/doc/CRYPTOGRAPHY.md)

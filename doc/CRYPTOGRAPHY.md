# Cryptography

## Web 6.10.0 · SB3 suite 01

The browser accepts only the SB3:01: invitation format for new chats. The compact invitation reuses a descriptor codec. The old SBQ2 handshake is never negotiated. See the [wire format and test vector](https://github.com/SecureBitChat/securebit-chat/tree/main/tests/auth-v3).

## Session establishment

Each attempt generates ephemeral ECDH P-384, ML-KEM-1024, ECDSA P-384 and ML-DSA-87 keys. The peers check the WebRTC certificate fingerprints and bind the roles, descriptors and exchanged key material to the handshake transcript. They require both signatures. HKDF-SHA-384 combines the ECDH secret and both KEM contributions.

## Verification

Fresh signatures alone cannot identify the person at the other end. Compare all seven digits over a trusted channel before approving. Both people must confirm. Each client checks a keyed confirmation from the other side. Failure closes the attempt. A new connection needs new keys and a new comparison.

## Messages and files

The hybrid session seeds the Double Ratchet. The initiator sends the first encrypted synchronization record. The messenger then routes authenticated text, file records and call control through the same ordered channel. The ratchet uses AES-256-GCM and classical DH updates. File transfer also uses per-file encryption and integrity checks. There is no static-key fallback in the SB3 chat.

## Groups

Group text travels over pairwise SB3 channels. Membership and message signatures use ECDSA P-384. Compare the group safety code with all participants. A new member does not receive a server archive.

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

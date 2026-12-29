# Security Policy

## Reporting a vulnerability

Report privately, before public disclosure.

- Email: `SecureBitChat@proton.me`
- Include the affected version, steps to reproduce, the impact you see, and any
  proof-of-concept material
- Please allow time for a fix to reach users before publishing details

Client fixes take effect when people load the updated build. An installed
PWA may still be running cached code. Close old tabs and reopen the app
before checking a fix. Report deployment-specific issues to the operator.

## Web protocol compatibility

Web 6.10.0 requires SB3 suite 01. Legacy SB2 invitations and answers are
rejected. Update both clients and create a fresh invitation if versions
differ. A network failure or a missing capability must never trigger a
downgrade to a previous handshake, static message keys or an unprotected call.

## What the software guarantees

Message content between two peers who have compared their safety code, against an
attacker on the network between them.

That guarantee has a precondition, and it is not optional. Completing the key
exchange proves that someone completed it, not who. The safety code comparison is
what identifies the peer, and it has to happen over a channel an attacker cannot
impersonate.

## What it does not guarantee

- A compromised endpoint. Malware, a hostile extension or physical access to an
  unlocked device sees the plaintext.
- Behaviour of the person you are talking to. View-once and disappearing messages
  are cooperative, not enforced against a determined recipient.
- Network privacy by default. A direct connection reveals your IP address to the
  peer. Relay-only mode restricts ICE to relay candidates. The relay can
  observe network addresses and traffic timing.
- The fact that you are using the software. That is visible to anyone watching
  your network.

[doc/USE-POLICY.md](doc/USE-POLICY.md) goes into more detail.

## Current behaviour

**Verification.** Each attempt uses fresh ECDH P-384 and ML-KEM-1024
key material. Both ECDSA P-384 and ML-DSA-87 proofs are required. Compare
all seven digits independently before confirming. A peer must verify the
other side's confirmation tag before opening the chat.

**Messages and groups.** The Double Ratchet protects private records with
AES-256-GCM. Each group link uses SB3. Compare the group code separately.
Group signatures and ratchet DH updates remain classical. A signed receipt
indicates client acceptance, without proving a person read the message.

**Calls.** Every private and group media link requires SFrame over
DTLS-SRTP. Audio and video use separate keys. If a requested track cannot
be protected, the call must fail. TURN only changes the route.

**File transfer.** Metadata is validated before the user is prompted, every
transfer requires explicit consent, and no receive buffer is allocated before
consent. Accepted types are an explicit allowlist checked by extension, with MIME
type as a secondary signal. Executable and scriptable formats are blocked. Voice
notes are the one exception to the prompt, and qualify only if the receiver
confirms they are genuine audio within size and per-session budgets.

**Local storage.** Sensitive IndexedDB metadata is stored encrypted. Legacy
plaintext records migrate on read. Corrupted encrypted metadata fails closed. No
message history is written to disk.

**Cleanup.** Disconnecting closes the channels, clears verification state, and
overwrites the key material that can be overwritten. Timers, retries, cover
traffic, pending transfers and interface callbacks are all torn down.

## Verifying a build

```bash
npm audit
npm test
npm run build
```

The bundles in `dist/` are committed and served directly. They are not currently
verified against the sources by automation, so if you are reviewing this project
seriously, build from source and compare rather than reading `src/` alone.

## Limitations of this policy

This is a small project. There has been no independent cryptographic audit. The
documentation in [`doc/`](doc/) describes the design in enough detail to review
it, and that is the intended substitute until an audit happens.

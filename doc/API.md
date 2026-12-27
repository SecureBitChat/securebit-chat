# API Notes

> Web 6.10.0 starts sessions through openWebSb3 and attaches the verified channel through attachMessenger. Legacy manager handshake methods below are not entry points for SB3. See [Architecture](ARCHITECTURE.md).

## Hosted relay access

The hosted browser calls POST /audio-lab/api/enroll with its public key and signs the returned challenge for POST /audio-lab/api/turn-credentials. Responses are private and uncached. Treat 403 as a rejected proof, 429 as a rate limit and 503 as disabled access. Keep the selected ICE policy on every error. These endpoints handle connectivity only. The peer verification gate remains independent.

## SB3 web entry

The setup card calls `openWebSb3` in src/sb3/web.mjs. The controller returns apply, confirm and stop operations for that attempt. The component renders the descriptor, QR and SAS in place. Closing the attempt clears its transport and pending state.

### Verification

The sender and recipient must confirm the same seven digits. The initiator sends the first encrypted synchronization record. Only after synchronization does `attachMessenger` bind the verified session to the conversation manager. Private records use W3 and group messages use G3. The Double Ratchet is mandatory. There is no initial static message path.

### Calls

The SB3 manager routes voice and video through `createAudioCall` in src/network/sframe/audioCall.js. The video flag requests a second protected track. GroupSession handles signed call events. GroupCallMedia manages capture and playback. The C3 records handled by src/sb3/groupMedia.mjs carry pairwise signalling inside the existing SB3 channel. Loss of the verified binding ends the affected media connection.

### Privacy mode

- relay-only configuration sets WebRTC `iceTransportPolicy` to `"relay"`.
- TURN availability is checked before claiming IP protection.

### File transfer callbacks

- `setFileTransferCallbacks(onProgress, onReceived, onError, onIncomingRequest)` updates manager fields and any live `EnhancedSecureFileTransfer` instance.
- Passing `null` values detaches callbacks from the active transfer system.

### Voice messages

- `sendFile(file, options)` accepts an optional `options` object. `options.voice`
  (`{ dur, bars }`) marks the transfer as a voice note and rides along as unsigned
  metadata; `options.uiId` correlates progress events to a UI bubble before the
  `fileId` resolves.
- `onProgress` receives `{ fileId, uiId, direction, progress, isVoice, voice }`.
  `onIncomingFileRequest` and `onReceived` include `isVoice` and `voice` so the UI
  can auto-accept and render a voice bubble instead of a file card.
- The `isVoice` a callback receives is the **receiver's** verdict, not the
  sender's claim: `validateIncomingMetadata` clears it unless the transfer
  declares a recognised audio MIME type and fits the per-note and per-session
  size budgets. A transfer that fails those checks is not rejected; it simply
  loses the consent-free shortcut and is offered as a normal file.

## EnhancedSecureFileTransfer

### Incoming transfers

- metadata is validated before prompting
- acceptance is explicit
- receive buffers are allocated only after consent
- file type acceptance is allowlist-based

### Cleanup

- pending sender consent promises are rejected on cleanup
- consent timeouts are cleared immediately
- retained received buffers are bounded
- evicted download handles fail with a user-facing availability message

## SecurePersistentKeyStorage

- metadata is encrypted before storage
- legacy plaintext records migrate lazily
- corrupted encrypted metadata is ignored safely

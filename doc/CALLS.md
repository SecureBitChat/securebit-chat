# Voice and video calls

The handset starts a voice call. The camera starts a video call. In both cases the web app requires SFrame in addition to WebRTC transport encryption. This applies to private calls and to each pair in a group.

## Call one person

1. Open the [verified chat](ARCHITECTURE.md). If you still see the seven digits, finish verification on both devices first.
2. Select the handset or camera. Allow microphone access, and camera access for video. Your contact must accept.
3. Wait for the connection to become active. The browser checks protected frames in both directions before enabling live sound or picture.
4. Mute or unmute the microphone as needed. In a video call you can turn the camera off or switch cameras. To move from voice to video, end the voice call and start a new video call.
5. Hang up to release the call tracks. The verified text conversation can stay open.

## Call a group

Start in the first verified conversation. Use **Add participant** to keep the current contact selected and invite your other verified contacts. Everyone compares the group safety code. Once the group is ready, use the handset or camera in its header.

Each recipient can join or dismiss the invitation. Joining the text group never turns on a microphone. The browser captures once and sends separately protected streams to the other participants. Each pair needs a working SB3 connection, which may run through TURN. A member who receives a call invitation can still be waiting for a media connection.

A three-person video call needs two outgoing and two incoming connections on each device. Larger groups use more upload bandwidth and processing power. If video stalls, end the call and explicitly start a voice call.

## Browser and device checks

Use the latest web app over HTTPS on all devices. Calls require WebRTC encoded transforms through `RTCRtpScriptTransform` and a working media worker. Video also requires VP8. If a browser lacks support or a transform fails, the affected call connection cannot continue. The app never retries with ordinary WebRTC media or an SB2 chat.

If no one can hear you, check the selected microphone, site permissions and mute button. If one participant is missing, check their connection and browser support. A successful text message alone cannot establish that media works.

## What happens if the screen locks?

When the browser hides the page, an established call can pause for up to 30 seconds. Return to the tab promptly. Recovery requires the same verified session and intact transforms. Both sides authenticate fresh recovery data before resuming. The operating system can terminate a background tab. If the chat closed, exchange a fresh invitation and compare the new code before calling again.

## What the network can see

WebRTC encrypts transport with DTLS-SRTP. SFrame protects the encoded frames with separate keys for each direction and media type. The verified SB3 channel carries call signalling and fresh key material. A TURN relay can observe addresses, timing and traffic volume. It does not receive the media decryption keys. Relay-only mode stops if a relay is unavailable.

See [Encryption](CRYPTOGRAPHY.md) for the key lifecycle and [Network settings](CONFIGURATION.md) for ICE and TURN.

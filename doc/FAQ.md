# Frequently asked questions

Start with [the invitation walkthrough](ARCHITECTURE.md) or [voice and video calls](CALLS.md).

## Do I need an account?

No. You do not need an email address, phone number or password. Generate an invitation in your browser and share it with your contact. The hosted TURN service uses temporary credentials to relay encrypted packets when needed.

## Where are my messages stored?

The web conversation lives on the participating devices. SecureBit does not keep a server archive or restore history after a chat closes. A participant can still copy messages, save files or record a call.

## Is there a server in the middle?

Sometimes. When a direct connection fails, Cloudflare TURN can forward encrypted packets. It can observe addresses, timing and traffic volume. The browsers keep the keys. In relay-only mode every connection must use a relay.

You exchange the invitation and answer yourself by QR code or copied text. Compare the safety code over a trusted channel before confirming. See [ARCHITECTURE.md](ARCHITECTURE.md).

## What encryption does SecureBit.chat use?

Web 6.10.0 requires SB3. You do not need to enable a post-quantum setting. Both peers use ECDH P-384 with ML-KEM-1024 and sign with ECDSA and ML-DSA-87. The Double Ratchet protects messages. Older clients cannot join. Use the current web version on both devices. See [Cryptography](CRYPTOGRAPHY.md).

## What is the safety code, and why do I have to compare it?

The seven digits represent the current key exchange. Compare them in person or over a trusted independent channel. Both people enter and confirm the matching code. If the numbers differ, reject the attempt. Never accept a replacement code sent by someone whose identity you have not checked.

## Why does an old invitation fail?

The web client requires SB3 and a fresh invitation. An attempt expires within ten minutes. Update both browsers, reopen the web app and exchange a new invitation and answer. A new chat cannot fall back to SB2.

## Is it free, and can I read the source?

Yes to both. The software is free, has no paid tier and no upsell, and is
published under the MIT licence at
[github.com/SecureBitChat/securebit-chat](https://github.com/SecureBitChat/securebit-chat).
Nothing is minified beyond recognition or hidden behind a build you cannot
reproduce; [CONFIGURATION.md](CONFIGURATION.md) describes building and running it
yourself.

## Do I have to install anything?

No. It runs in any current browser with WebRTC and the Web Crypto API. It can be
installed as a Progressive Web App if you would rather have an icon, and there are
native desktop builds for Windows, macOS and Linux. For calls on Linux, use the web version.

## Can the person I am talking to see my IP address?

On a default connection, yes — a direct WebRTC path means each side learns the
other's address. That is how a direct connection works, not a flaw in this
implementation.

Relay-only mode prevents it: it sets `iceTransportPolicy: "relay"`, so all traffic
goes through a TURN server and the peers see only the relay. The trade is that the
relay operator can then see both addresses and the timing of the traffic, though
never the content. Choose according to who you are protecting against.

## Do I need my own TURN server?

No. On securebit.chat, leave Advanced network settings at their defaults. The browser checks direct paths and can use Cloudflare TURN when NAT blocks them. A custom list replaces those defaults. Relay access is rate limited. If you require relay-only and no relay is available, the connection stops.

## Does TURN change call encryption?

No. A relay forwards encrypted packets and can see connection metadata. Private and group calls require SFrame over DTLS-SRTP. Audio and video use separate keys. See [Calls](CALLS.md).

## Can I chat if my browser cannot make a call?

Yes, if the SB3 conversation is verified. Calls additionally require encoded transforms, microphone access and, for video, a camera and VP8. If those requirements are missing the call cannot start in that mode. Try a compatible browser on both devices.

## Can I send files, and how large?

Yes, over the same encrypted channel, with a per-file AES-GCM key and a SHA-256
integrity check. The receiver sees name, size and type and has to accept before
the transfer begins. Short voice notes that pass the size and format checks may arrive automatically.

The ceiling is 100 MB per file, with lower limits by category: images 25 MB, PDFs
50 MB, text 10 MB, archives 100 MB, audio 20 MB. Executable and scriptable formats
are blocked outright — `.exe`, `.js`, `.html`, `.svg` and others — and the file
extension, not the browser-supplied MIME type, is the boundary that decides.

## Are group chats and calls supported?

Group text is available. Select **Add participant** in a verified conversation and compare the group code with everyone. Each delivery confirmation means another client accepted the message. Use the handset or camera in the verified group to invite members to a voice or video call. Everyone chooses whether to join.

## Is there a mobile app?

SecureBit has native Android and iOS clients. This site offers an Android APK.
You can also use SecureBit in a mobile browser and add it to your home screen.
This installs the web app, which is separate from the native client. For the SB3 and SFrame workflows described here, use the current web app on each device.

## What does it not protect against?

Read [USE-POLICY.md](USE-POLICY.md) before relying on this for anything that
matters. In short: a compromised device sees your messages exactly as you do, and
no transport encryption helps. The person you are talking to can screenshot or
repeat what you said. A safety code you skipped protects nothing. And someone
watching your network can see that you are using a WebRTC application, even though
they cannot see what you send — the software does not hide its own use.

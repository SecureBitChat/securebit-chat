# Frequently asked questions

Short answers to what people ask before they trust the software with anything.
Every one of them is drawn from the documents linked alongside it, so if an answer
here and a document disagree, the document is right and this page is stale.

## Do I need an account?

No. There is nothing to register, no email address, no phone number and no
password. You open the page, your browser generates a key pair, and you send the
resulting invitation to the person you want to talk to. Nothing about you is
stored anywhere, because there is nowhere to store it.

## Where are my messages stored?

Messages travel between the browsers over WebRTC and are
held only in the memory of the two devices taking part. There is no message
server, no database and no backup — which also means a conversation you close is
gone, and nobody can hand it over later because nobody has it.

## Is there a server in the middle?

Sometimes. When a direct connection fails, Cloudflare TURN can forward encrypted packets. It can observe addresses, timing and traffic volume. The browsers keep the keys. In relay-only mode every connection must use a relay.

You still exchange the invitation and answer yourself by QR code, text or link. Compare the safety code over a trusted channel before confirming. See [ARCHITECTURE.md](ARCHITECTURE.md).

## What encryption does SecureBit.chat use?

Compatible web clients combine ECDH P-384 with ML-KEM-1024. Enable the post-quantum requirement in Network settings to refuse older handshakes. ECDSA signatures remain classical. Messages use AES-256-GCM with the Double Ratchet. See [CRYPTOGRAPHY.md](CRYPTOGRAPHY.md) for the key schedule and [CALLS.md](CALLS.md) for audio and video.

## What is the safety code, and why do I have to compare it?

It is a short code derived from both sides of the completed key exchange. If the
two of you see the same code, nobody sat in the middle of the exchange; if someone
did, the codes differ and the session is not what it claims to be.

The comparison has to happen over a channel an attacker cannot impersonate — in
person, or a voice you recognise. Comparing it inside the chat itself proves
nothing. It is enforced rather than merely displayed: until both sides confirm,
reconnection signalling, call setup, delivery receipts and incoming file
transfers are all refused, and three incorrect entries end the session.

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

No. TURN forwards encrypted traffic and can observe connection metadata. Normal calls use DTLS-SRTP. Both people can open the [audio preview](https://securebit.chat/audio-lab/chat/) for additional SFrame protection after hybrid key exchange and SAS confirmation. Video stays on DTLS-SRTP.

One thing worth knowing: any TURN credential sent to a browser is public by
definition, because the browser has to read it. Apply quotas on the TURN server
rather than relying on the credential staying secret. [CONFIGURATION.md](CONFIGURATION.md)
covers the setup and how to verify it works.

## Can I send files, and how large?

Yes, over the same encrypted channel, with a per-file AES-GCM key and a SHA-256
integrity check. The receiver sees name, size and type and has to accept before
any buffer is allocated or a single chunk is sent.

The ceiling is 100 MB per file, with lower limits by category: images 25 MB, PDFs
50 MB, text 10 MB, archives 100 MB, audio 20 MB. Executable and scriptable formats
are blocked outright — `.exe`, `.js`, `.html`, `.svg` and others — and the file
extension, not the browser-supplied MIME type, is the boundary that decides.

## Are group chats and calls supported?

Yes. In the web app, up to eight people including the organizer can verify a
shared safety code and open an end-to-end encrypted group chat. Start a voice
call or video conference from the group. SecureBit does not store the group's
messages on its servers. To send a file to just one person, open a private chat
with that recipient. [CALLS.md](CALLS.md) describes how calls adapt to your network.

## Is there a mobile app?

SecureBit has native Android and iOS clients. This site offers an Android APK.
You can also use SecureBit in a mobile browser and add it to your home screen.
This installs the web app, which is separate from the native client.

## What does it not protect against?

Read [USE-POLICY.md](USE-POLICY.md) before relying on this for anything that
matters. In short: a compromised device sees your messages exactly as you do, and
no transport encryption helps. The person you are talking to can screenshot or
repeat what you said. A safety code you skipped protects nothing. And someone
watching your network can see that you are using a WebRTC application, even though
they cannot see what you send — the software does not hide its own use.

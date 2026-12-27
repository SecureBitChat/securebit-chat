# SecureBit web changelog

Changes to chat setup, group conversations and calls in the web app.

## 6.10.0 — SB3 comes to web chats and groups

Both browsers now need a fresh SB3 invitation. Compare the seven digits together before you confirm. If one person still has an older version open, reload both pages and start again.

To make a group, open your first verified chat and choose **Add participant**. A count of **2/2** means both other clients accepted the message. It does not tell you who read it.

Start a voice or video call in a verified chat or group. Each pair uses SFrame over DTLS-SRTP, with separate keys for sound and picture. A client that cannot use SFrame cannot join the call. The web app keeps the invitation, QR code and seven-digit check in the original chat setup screen.

## 6.9.1 — Connecting after an update

An installed copy of SecureBit could try an old relay service if it could not load the current network settings. We fixed that case. The app also refreshes its settings without reloading an open conversation.

We now check the website and the relay credential service separately, so a working home page can no longer hide a failed relay check.

## 6.9.0 — Calling across different networks

If one phone uses mobile data and the other uses Wi-Fi, their networks may block a direct connection. SecureBit can now use Cloudflare TURN to relay encrypted traffic. You still share the same invitation and compare the verification code. If you choose relay-only mode, the app will not switch to a direct connection.

Compatible web clients can require a hybrid handshake using ECDH and ML-KEM-1024. The separate voice preview adds SFrame to one-to-one audio. Standard web calls continue to use DTLS-SRTP.

## 6.8.15 — Android testing

We added a download for the Android test build and updated the roadmap to show the work in progress on mobile clients.

## 6.8.14 — Desktop downloads

The desktop links now point to version 1.0.6, which includes a light theme and updated invitation screens.

[Browse earlier releases on GitHub](https://github.com/SecureBitChat/securebit-chat/releases)

# Cloudflare TURN and SB3 on Android and macOS

> Historical lab report. For the web 6.10.0 integration and its limits, see the [current test notes](README.md).

The Mac and Android handset stayed on Wi-Fi by request. USB carried test coordination and the offline invitation exchange. Only synthetic text was sent over the data channel. The test used a local Tauri build, a local web bundle in a fresh Chrome profile, and an isolated Android instrumentation package. The controllers requested relay-only ICE before creating the peer connections. Clients obtained short-lived credentials separately through their existing HTTPS flows. The local web controller served the browser assets from disk and allowed the two issuer POST endpoints. No Cloudflare or Fly configuration changes were made.

## Diagnosis of the earlier local relay timeout

The failed run used a temporary LAN TURN server. The archived SB3 invitation from Android contained zero candidates. The web answer contained one relay candidate. The Android driver reported session closure in its pre-SAS wait 19 seconds after the answer. No further candidates could be exchanged in the single-descriptor flow. This identifies the missing route. The old run did not record why allocation failed to supply a candidate in time.

In the first live Cloudflare checks, Android reported five relay candidates after 5.19 s and 5.16 s. Credential requests took 1.22 s and 1.08 s respectively, measured separately. Both exchanges passed, including mutual SAS and delivery of text in both directions. Chrome reported relay to relay over UDP. Android reported relay to peer-reflexive for this pair. Tauri and Android both reported relay to relay on the desktop run. The classification of the remote candidate can differ between endpoints. Each endpoint's own selected candidate was a relay.

## Local changes

* Allow a second five-second gathering window for Android SB3 only if TURN was configured, no relay candidate arrived and gathering has not finished. The credential deadline stays separate. Existing routes are still available in automatic ICE mode.
* Require candidates in the final SB3 descriptor in JavaScript and both Rust core checkouts. The validation applies to received and locally generated invitations and answers. The underlying shared descriptor codec remains unchanged.
* No SB2 recovery path. In relay-only mode a missing relay ends the attempt. The driver records durations, counts and candidate types without recording the credentials or addresses in this report.

The local test uses the existing Android interop driver with the optional managedRelay argument set to relay. It obtains the credential before starting the measured ICE step. The driver's early timing probe explicitly initializes the JNI bridge, which the normal client initializes when starting SB3. Local protocol checks include both Rust sb3_interop suites, web protocol tests, the Chrome entry regression and the product build scan.

## Measurements

Each row represents a separate real Cloudflare session. All four selected a local relay candidate on each device, matched SAS, confirmed both sides and delivered both text messages. Times are milliseconds. Android gathering includes local session preparation after credential retrieval. Answer to SAS is a controller measurement and includes polling.

| Build | Created by | Joined by | Android grant | Android gathering | Android relay candidates | Answer to SAS |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| Before additional wait | Android | Chrome | 1215 | 5191 | 5 | 1602 |
| Before additional wait | Tauri | Android | 1079 | 5164 | 5 | 1595 |
| Updated | Android | Tauri | 1692 | 5173 | 5 | 2189 |
| Updated | Chrome | Android | 1047 | 5169 | 5 | 1197 |

With a controlled local allocation delay of 5.9 seconds, the previous Android build finished in 5203 ms with no candidate. The updated build finished in 10220 ms with one relay candidate. The test deliberately provided an unsupported answer and stopped before SAS. With an unreachable local TURN server, gathering ended in 10205 ms with no candidate, invitation or SAS. A valid legacy invitation was rejected separately in Tauri and on Android. The Android controller originally expected rejection during proof processing. The new descriptor check rejects it earlier, before any answer is exported. The rerun checked that earlier rejection, zero candidates and absence of an answer or SAS.

29 web tests passed and each Rust checkout passed its four integration tests. The product build scan and browser UI regression passed. The mobile Rust source changed and Android JNI libraries were rebuilt. No iOS application rebuild was performed in this follow-up. The live tests do not establish behavior across cellular NAT, automatic route selection on different networks, or voice/video calls.

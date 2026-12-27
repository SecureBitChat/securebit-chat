# Three-party SB3 transport test

> Historical lab report. For the web 6.10.0 integration and its limits, see the [current test notes](README.md).

Run `node tests/auth-v3/group-webrtc.cjs` from the web checkout with esbuild, puppeteer-core and local Chrome available. Set CHROME for another Chrome executable. The harness uses one browser page, three GroupSession instances and six RTCPeerConnections. It runs offline with synthetic messages and a test-only transport adapter.

## Observed result

* Three ordered SB3 channels matched and confirmed their pairwise codes. Each channel exchanged an encrypted initialization message. All three members obtained the same group code. Group text was refused before confirmation.
* Each member sent three texts to both peers. Each recipient verified the signed group message and returned a signed product receipt over the reverse ratchet. All 18 receipts were counted once.
* Ratchet counters advanced consecutively within each sending chain. Across the six directions the first run observed 7, 6, 6, 5, 4 and 3 distinct DH public headers respectively. No header contents were recorded.
* For a tenth text, both peers accepted the body. One deliberately withheld its receipt. The group send result still counted two successful sends, while the sender showed 1/2. Changed epoch, sequence, target and signature did not advance the count. Releasing the original receipt advanced the count to 2/2 exactly once, even after replay.

## Product checks in local builds

Run `node tests/auth-v3/group-ui.cjs` with the same Chrome dependencies. Three separate pages open two personal chats, compare the codes, return to the first conversation, select Add participant, verify that the current peer is pinned, create a group, accept the invitations while the private chats are open, compare the group code and wait for two open SB3 channels on each page. Each member sends one text to the other two and waits for the 2/2 status in its own UI. Run `node --test tests/auth-v3/group-links.test.mjs` for record separation, stale routes, SB2 rejection and missing TURN in relay-only mode.

The web and Tauri group adapters now use verified personal SB3 links and automatic SB3 mesh dialing. Android and iOS use the same separation between chat slots and individual connections. The confirmed group roster authenticates the mesh descriptors. Group confirmation remains required. Each pair has its own ratchet.

### Mixed client runs

Local interop drivers controlled native clients and compared codes automatically. These runs exercised native session and group logic without manual UI interaction. The drivers are outside this checkout. Each row used a separate three-member group with Chrome as creator. Each member sent one text and received both others. The two invited peers exchanged messages without forwarding through the creator.

| Other members | Network | Result |
| --- | --- | --- |
| macOS Tauri and iOS simulator | Same Mac, no ICE servers | Passed |
| Android handset and iOS simulator | Android Wi-Fi, Mac mobile uplink, Cloudflare TURN required | Passed |
| Android handset and macOS Tauri | Android Wi-Fi, Mac mobile uplink, Cloudflare TURN required | Passed |

A repeat run with Android and the iOS simulator closed each personal conversation and started a new one in the same UI slot. On both clients the new route had a distinct ID, was absent from the previous group and was ineligible for invitations before verification.
With no ICE servers the split-network attempt stopped before SAS. With relay-only enabled, Chrome reported two selected local relay candidates. Tauri also reported relay on both links in the desktop run. Forced TURN demonstrates relay connectivity. In a separate automatic ICE run Chrome used policy `all` and gathered host, server-reflexive and relay candidates. The Android side advertised all three types. The selected local candidate in Chrome was relay for Android and peer-reflexive for the same-host simulator. This tests initial selection. It does not simulate failure of a previously connected pair.

### Signed receipts with automatic ICE

In two more runs the Mac used a mobile uplink and the physical Android phone used Wi-Fi. All clients used automatic ICE. Each member sent one message and received two distinct signed responses. The test checked the visible counter on the web and the native and desktop message models.

| Group | Routes observed via WebRTC statistics | Confirmations |
| --- | --- | --- |
| Chrome, Tauri on macOS, Android | Chrome and Tauri used a local relay candidate for Android and a direct route to each other | 2/2 on each sender |
| Chrome, iOS simulator, Android | Chrome used a local relay candidate for Android and a host candidate for the simulator | 2/2 on each sender |

An earlier desktop test timed out waiting for the Android device to receive a non-forwarded message. The test had treated a bound session ID as an established connection. The repeat waited for both links to reach the linked state and recorded forwarding separately. Both directions between Tauri and Android used the mesh in that run. The earlier timeout alone does not establish its cause. TURN forwarding at the network layer is independent of forwarding by another group member.

The web suite passed 42 tests. The Rust group mesh suite passed 20, including signed receipts over an intermediate member. Desktop passed three group test files and 21 cross-client reference checks. Users still compare the verification codes manually. The automated runs used test clients and synthetic text.

## Limits

SB3 uses a hybrid start and pairwise Double Ratchet. Group roster and message signing still use ECDSA P-384. Delivery indicates acceptance by a recipient client. There is no read receipt or persistent acknowledgement queue. This work covers group text only. Group calls are disabled in the SB3 interface. File transfers, physical iOS devices, Windows and Linux were outside these runs.

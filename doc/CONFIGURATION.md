# Configuration

## Requirements

- A browser with WebRTC and Web Crypto support
- Node.js 22 for the deployment build
- A TURN service, if you need relay-only privacy mode or you expect users behind
  strict NAT

## Building and running

```bash
npm install
npm run build
npm run serve
```

`npm run build` compiles the CSS, bundles the JavaScript into `dist/`, and
regenerates `meta.json` with a build stamp. That stamp is what the update
mechanism compares, and it is also written into `sw.js` so the browser reinstalls
the service worker on each release. A deployment that skips `post-build` will not
notify anyone that an update exists.

A static HTTPS host can serve the client with your own ICE configuration. Managed relay access also needs a private credential issuer.

## Hosted web defaults in 6.10.0

The Fly deployment enables managed TURN in the production ICE configuration. When creating or restarting a connection, the browser obtains a 60-second challenge, signs it with a per-tab P-256 key and requests a five-minute credential. Parallel sessions share the request. A new connection renews it when less than 90 seconds remain. No renewal runs just because the homepage is open.

Standard ICE gathers potential relay paths alongside direct ones so the invitation can carry both. This may contact the relay even when the selected route is direct. Standard mode can still connect directly during an issuer outage. Relay-only cannot. A custom list takes precedence. This setting applies to the web client and installed PWA.

The private Node service runs behind nginx. The two HTTPS POST endpoints are /audio-lab/api/enroll and /audio-lab/api/turn-credentials. The path name is historical. Normal SB3 chats request relay access here. The issuer does not verify a chat partner or receive media keys. Only short-lived ICE credentials reach the browser. Key possession does not identify a person. Limits apply per process and do not cap bandwidth. See the [operator guide](https://github.com/SecureBitChat/securebit-chat/blob/main/deploy/relay/README.md) for deployment requirements.

## ICE and TURN

WebRTC needs to discover network paths between the two browsers. STUN is enough
to learn a public address; TURN is needed when a direct path cannot be
established, and is the only way to keep peers from seeing each other's IP
addresses.

Configuration comes from three places, in order of precedence:

1. User settings under Advanced network settings, stored in IndexedDB per device
2. `config/ice-servers.js`, an operator override loaded before the application
3. Built-in public STUN defaults

`config/ice-servers.js` is not committed, because it is where operator TURN
credentials would go. Use `config/ice-servers.example.js` as the template. The
Docker image copies `config/ice-servers.prod.js` into place at build time.

```js
window.SECUREBIT_ICE_SERVERS = [
  { urls: 'stun:stun.example.org:3478' },
  {
    urls: [
      'turn:turn.example.org:3478?transport=udp',
      'turn:turn.example.org:3478?transport=tcp',
      'turns:turn.example.org:443?transport=tcp'
    ],
    username: '...',
    credential: '...'
  }
];
```

Offering several transports is worth the extra lines. UDP is the most widely
usable, TCP covers networks that block UDP, and TURNS on 443 gets through
firewalls that only allow HTTPS. Some browsers also fail to resolve STUN and TURN
hostnames inside their WebRTC layer even when ordinary page DNS works, so listing
a raw IP alongside the hostname is a reasonable fallback.

Any TURN credential shipped to a browser is public by definition, because the
browser has to be able to read it. Treat it as a shared resource and apply quotas
on the TURN server rather than relying on the credential staying secret.

### User-supplied servers

Users can paste their own STUN and TURN servers. Input is validated against an
allowlist before it reaches `RTCPeerConnection`: only the `stun`, `stuns`, `turn`
and `turns` schemes, a hostname or bracketed IPv6 address with an optional port,
and an optional `transport=udp` or `transport=tcp` query. At most 10 servers with
8 URLs each. Anything else is rejected with a specific reason.

### Privacy modes

| Mode | Behaviour | IP exposure |
| --- | --- | --- |
| Default | Standard candidate gathering | Direct candidates can reveal addresses to the peer |
| Relay-only | Sets `iceTransportPolicy: "relay"` | Requires TURN; peers see only the relay |

STUN is not a substitute for TURN here. It reveals your public address to the
peer by design. Relay-only mode without a configured TURN server cannot connect
at all, and the interface warns when TURN is missing.

Validate a TURN deployment with `chrome://webrtc-internals` before relying on it.
A relay candidate should appear in the gathered set; if none does, the credentials
or the ports are wrong.

### When connections fail

The SB3 invitation gathers candidates before displaying the code. The web client waits for gathering to finish or for about ten seconds, then requires a usable candidate. Relay-only mode requires relay candidates. Try a new invitation after changing networks or server settings.

A call gathers its own media candidates. A chat may work even when a firewall blocks the new media path. Check [call requirements](CALLS.md), microphone permissions and TURN availability. The service health endpoint checks issuer configuration. A successful health check alone does not test a relay allocation.

## File transfer policy

Incoming files are validated before the consent prompt. Short voice notes may be accepted automatically within the format and size limits.

| Category | Extensions | Size limit |
| --- | --- | --- |
| Images | `.jpg` `.jpeg` `.png` `.gif` `.webp` `.bmp` `.ico` | 25 MB |
| Documents | `.pdf` | 50 MB |
| Text | `.txt` | 10 MB |
| Archives | `.zip` | 100 MB |
| Voice | `.webm` `.ogg` `.oga` `.opus` `.m4a` `.mp4` `.mp3` `.wav` | 20 MB |

Overall ceiling is 100 MB per file.

Blocked outright: `.exe` `.bat` `.cmd` `.sh` `.js` `.msi` `.dmg` `.app` `.jar`
`.scr` `.ps1` `.vbs` `.html` `.svg`

The extension list is the security boundary. MIME type is treated as advisory,
because it is client-supplied, varies between browsers and operating systems, and
is frequently absent. An allowed extension is accepted when the MIME type is
absent, generic, or one of the recognised types, but a clearly contradictory MIME
type is rejected as a spoofing signal.

Voice notes are the one transfer accepted without a prompt, so they are checked
more strictly. The receiver decides, not the sender: a genuine audio MIME type,
at most 4 MB, and a 64 MB budget for the whole session. A transfer that fails
those checks is not rejected, it simply loses the shortcut and appears as a normal
file with the usual prompt.

## Deployment notes

The repository includes an nginx configuration (`deploy/nginx.conf`) and an
Apache one (`.htaccess`). Both set the same policy, and the important parts are:

- `index.html`, `sw.js`, `manifest.json`, `meta.json` and `config/ice-servers.js`
  must not be cached. A stale `meta.json` breaks update notification, and a stale
  `sw.js` freezes the service worker.
- `dist/` bundles are query-versioned, so `no-cache` with revalidation is enough
  and avoids re-downloading unchanged bundles.
- `CDN-Cache-Control` is set separately, because a CDN reads it independently of
  the browser directive and will otherwise happily serve a stale app shell.
- `frame-ancestors` and HSTS have to be sent as headers. The rest of the content
  security policy is a meta tag in `index.html`.
- `.jsx` and `.mjs` must be served as JavaScript, or module loading fails.

Asset requests should return 404 when a file is missing rather than falling back
to the HTML shell. A missing script served as HTML fails in a confusing way.

### Publishing on securebit.chat

Run `npm run deploy:fly` from the production checkout with Node 22, dependencies installed and Fly CLI signed in. The command builds the site and compares the sitemap fingerprints with the current Fly release. It waits for deployment and verifies the public pages before notifying IndexNow. A cache version change alone does not trigger a notification.

Only new and updated canonical HTML pages in the sitemap are eligible. The notification contains public URLs without query strings or fragments. Chat invitations, the voice preview and static assets are excluded. The root verification text file must remain publicly accessible.

If submission fails after deployment, run `npm run indexnow:retry` from the same checkout. The local queue is excluded from the image. A direct `fly deploy` bypasses this step. Cloudflare notifications operate independently. Self-hosters should use their own origin and verification file.

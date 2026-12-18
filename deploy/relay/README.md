# Hosted TURN and SFrame audio

For Fly, see [Hosted web client and voice preview](#hosted-web-client-and-voice-preview). The isolated operator setup below uses a different issuer.

## Standalone audio preview

Run `npm run build:protected-audio` to create a separate temporary JS directory. Use its four bundles together under /dist/ in a private HTTPS preview on both endpoints. The normal build keeps the existing call mode. Only 1:1 voice uses the protected path. Sender seeds are exchanged over the verified Double Ratchet. The WebRTC media connection is separate and never streams an untransformed microphone. A new chat handshake requires fresh manual SAS verification. Video upgrades are unavailable in this mode.

## Optional TURN issuer

Cloudflare issuance is off by default. Direct calls can use STUN. A relay-only session requires a working relay. The operator can still provide custom ICE servers. The previous coturn deployment is retired. Its legacy handler requires explicit selection of coturn and would require a working operator hostname and secret before use.

The existing POST /api/turn-credentials route can forward to a single local Node issuer on 127.0.0.1:8789. Use a trusted HTTPS terminator that replaces X-Forwarded-Proto and blocks direct public access to the HTTP listener. The optional issuer is excluded from the static image. It requires separate process supervision and a shared loopback interface. The stock Fly image does not start it.

For an isolated test the operator must provide TURN_PROVIDER=cloudflare to nginx and the issuer. Only the issuer receives CF_TURN_ID and CF_TURN_TOKEN through server-side secret storage. Set TURN_GRANTS_UNTIL to an absolute Unix time in milliseconds. TURN_GRANT_SHA256 holds comma-separated SHA-256 hex digests of independent random 256-bit device grants encoded as lowercase hex strings. Hash the encoded string. The trusted enrollment service must set the corresponding __Host-sbturn cookie on securebit.chat with Secure, HttpOnly, SameSite=Strict, Path=/ and an expiry no later than the grant deadline. No enrollment service is included. SAS cannot authorize a grant. Never put the grant in a URL.

The issuer accepts POST only, checks exact origin and grant, and issues credentials for 300 seconds. It permits one request per minute per grant and ten per minute per process. This limits issuance, not traffic cost. Leave disabled pending enrollment, a shared quota across replicas, tests of trusted proxy headers and nginx routing, long-call renewal, and an operator decision on billing exposure. The client refreshes the list for subsequent connections and ICE restarts. Existing TURN allocations can still expire during long calls.

## Local verification

Run `npm run test:protected-audio` with puppeteer-core available on the Node resolution path and Chrome installed. CHROME can override the executable. The browser test uses loopback and synthetic audio. Peer setup uses a fixture for SBQ2 transport and the product manager for SAS and calls. Network and issuer tests use simulated responses. No Cloudflare credentials are needed.

## Hosted web client and voice preview

The hosted web client requests an ephemeral credential on connection setup and ICE restart. The default ICE policy allows direct and relay candidates together. A custom ICE list bypasses this service. Use the repository Dockerfile with the server environment variables CF_TURN_ID, CF_TURN_TOKEN, SB_DEVICE_SECRET and SB_TURN_PREVIEW set by the deployment secret store. Set the switch SB_TURN_PREVIEW to 1 to enable issuance for both web entry points. Keep the trusted Fly proxy headers and explicit origin allowlist in device.mjs. A standalone static host needs its own ICE configuration.

The Fly preview uses a separate upstream, device.mjs, and the /audio-lab/api/ routes in scripts/stage-voice-preview.cjs. It does not use the operator invitation cookie described above. The main website and its default call mode stay separate. The preview shell at /audio-lab/chat/ prefers standard ICE unless the user selects relay-only. The diagnostic page at /audio-lab/ has a relay-only checkbox. Both use the production manager, SAS gate and SFrame worker.

A browser tab creates a non-exportable P-256 private key. Its public key and origin are bound to a 60-second signed challenge. The observed address is used for rate limiting only, because the edge proxy can change between requests. The browser signs the challenge to receive temporary credentials. This proves key possession, not identity or physical device ownership. New tabs can enroll new keys. The endpoint requires HTTPS, exact host and Origin and an explicit preview switch. Keep the issuer and its secrets outside the static root.

Per process, the limits are one issuance per key, eight per observed ingress IP and twenty total per minute, plus 1,000 issuances per fixed 24-hour window starting at the first issuance. The network address can be an edge proxy shared by multiple users. Grant counters and used challenges live in memory on each machine and reset on restart. Credentials last 300 seconds. These limits do not cap relayed bytes or guarantee a zero bill. Before a wider rollout, use a shared replay cache and quotas, verify long-duration allocation refresh and monitor billable egress. The server can deny issuance without disabling direct connections in standard mode. Relay-only must never retry with a direct policy.

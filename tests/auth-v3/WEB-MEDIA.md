# Local SB3 media checks

Run the commands from a web checkout after installing the project dependencies. Chrome and puppeteer-core are required. The scripts use disposable profiles, loopback WebRTC and synthetic input devices.

```sh
npm run build:js
node tests/auth-v3/ui.cjs
node tests/auth-v3/web-media.cjs
node tests/auth-v3/group-ui.cjs --media
npm run test:protected-audio
```

## One-to-one calls

The chat connection carries data only. A call creates a separate media connection. Both directions must authenticate every requested track before either microphone or camera is enabled. Voice uses Opus. Video requires VP8 and encoded transforms. No alternate media path is negotiated if these are unavailable. Audio and video use distinct sender key identifiers and worker contexts. Switching the camera keeps the transform and counter.

The synthetic video test checks decoded frames on both sides, toggles and replaces the local camera, then supplies an incorrect video key on one receiver. Neither endpoint may expose a remote stream or enable the microphone or camera in that attempt. The call must time out while the chat stays verified.

## Group calls

The signed call roster determines which pairs may exchange media. A media leg requires an existing SB3 link and local consent. The group ID, roster epoch, call ID, video flag and sorted peer fingerprints bind that leg to the call. A participant captures once and uses separate cloned tracks and SFrame workers for each peer. A voice call cannot turn on video. Start a new video call instead.

The three-browser check verifies a signed group conversation, then voice and video on every pair. It checks transforms, incoming audio samples, decoded video frames, mute and camera controls, and teardown. It does not measure perceived quality. Larger groups, physical cameras, mobile suspension, production TURN, Safari and Firefox still need validation for this build.

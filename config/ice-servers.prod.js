// Public STUN only. Operator relay credentials are fetched at runtime.
// The Dockerfile copies this file to config/ice-servers.js.
window.SECUREBIT_ICE_SERVERS = [
  { urls: 'stun:stun.cloudflare.com:3478' },
  { urls: 'stun:stun.l.google.com:19302' },
  { urls: 'stun:stun1.l.google.com:19302' },
];

// Request a temporary relay only when starting or restarting a connection.
window.SECUREBIT_MANAGED_TURN = true;

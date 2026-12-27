// Older versions stored '1' or removed the key. Only an explicit opt-out
// in the new settings permits a classical handshake.
export const PQ_REQUIRED_KEY = 'securebit.requirePostQuantum';

export function readPqRequired() {
    try { return localStorage.getItem(PQ_REQUIRED_KEY) !== '0'; }
    catch { return true; }
}

export function writePqRequired(on) {
    try { localStorage.setItem(PQ_REQUIRED_KEY, on === false ? '0' : '1'); }
    catch { /* Inaccessible storage defaults to requiring ML-KEM. */ }
}

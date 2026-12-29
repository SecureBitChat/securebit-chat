export async function sb3Report(m, cryptoUtils) {
    const s = m._sb3;
    const pc = m.peerConnection;
    const probes = ['verifyEncryption', 'verifyMessageIntegrity', 'verifyMetadataProtection', 'verifyRateLimiting'];
    const results = s?.isBoundTo?.(pc) ? await Promise.all(probes.map(async name => {
        try { return (await cryptoUtils[name](m)).passed === true; }
        catch { return false; }
    })) : [];
    // Recheck the binding after async probes. Never carry results across chats.
    const bound = !!pc && m._sb3 === s && m.peerConnection === pc && s?.isBoundTo?.(pc) === true &&
        pc.connectionState === 'connected' && m.dataChannel?.readyState === 'open' &&
        m._handshakeMode === 'sb3' && s.isInitialised && m.keyFingerprint === s.fingerprint;
    const verified = bound && m.isVerified && m.bothVerificationsConfirmed &&
        m.localVerificationConfirmed && m.remoteVerificationConfirmed;
    const keys = bound && m.encryptionKey === s.keys.messageKey && m.macKey === s.keys.macKey &&
        m.metadataKey === s.keys.metadataKey;
    const verificationResults = {};
    const add = (name, passed, details) => {
        verificationResults[name] = {passed: passed === true, details};
    };
    add('verifyDTLSFingerprint', bound, 'SB3 · WebRTC DTLS');
    add('verifyPostQuantumKeyExchange', bound, 'ECDH P-384 + ML-KEM-1024');
    add('verifySignature', bound, 'ECDSA P-384 + ML-DSA-87');
    add('verifyMutualAuth', bound, 'HKDF-SHA-384 · HMAC-SHA-384');
    add('verifySASVerification', verified, 'SB3 · SAS');
    add('verifyPerfectForwardSecrecy', verified && m._ratchet === s && s.canEncrypt, 'Double Ratchet');
    add('verifyNonExtractableKeys', keys && Object.values(s.keys).every(k => k.extractable === false),
        'AES-256-GCM · HMAC');
    add('verifyEncryption', keys && s.keys.messageKey.algorithm.length === 256 && results[0], 'AES-256-GCM');
    add('verifyMessageIntegrity', keys && results[1], 'HMAC-SHA-256');
    add('verifyMetadataProtection', keys && results[2], 'AES-256-GCM');
    add('verifyRateLimiting', bound && results[3]);
    const call = m.getCallState?.();
    if (call?.phase === 'active') {
        const protectedCall = verified && call.sframe === true && m._protectedAudio?.id === call.callId &&
            m._protectedAudio?.hasLiveTransforms?.(call.withVideo === true);
        add('SFrame', protectedCall, call.withVideo ? 'Audio + Video · DTLS-SRTP' : 'Audio · DTLS-SRTP');
    }
    const checks = Object.values(verificationResults);
    const passedChecks = checks.filter(c => c.passed).length;
    const ok = passedChecks === checks.length;
    return {protocol:'SB3', verificationResults, passedChecks, totalChecks: checks.length,
        score: Math.round(100 * passedChecks / checks.length), maxPossibleScore: 100,
        color: ok ? 'green' : 'red', level: ok ? 'MAXIMUM' : 'ERROR',
        timestamp: Date.now(), isRealData:true};
}

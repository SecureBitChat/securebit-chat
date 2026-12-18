const encode = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)));
let identity;
export async function fetchDeviceTurn(timeout = 13000) {
    const signal = AbortSignal.timeout(timeout);
    if (location.protocol !== 'https:') throw Error('HTTPS required');
    identity ??= crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify']);
    const pair = await identity;
    const key = encode(await crypto.subtle.exportKey('spki',pair.publicKey));
    const post = (path,data) => fetch('/audio-lab/api/'+path,{
        method:'POST',mode:'same-origin',credentials:'omit',redirect:'error',cache:'no-store',
        headers:{'Content-Type':'application/json'},body:JSON.stringify({key,...data}),
        signal,
    });
    const response=await post('enroll',{});
    if (!response.ok) return response;
    const {challenge}=await response.json();
    if (!/^\d{13}\.[a-f0-9]{32}\.[a-f0-9]{64}$/.test(challenge)) throw Error('Invalid challenge');
    const data = new TextEncoder().encode('SecureBit TURN v1|'+location.origin+'|'+challenge);
    const signature=encode(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},pair.privateKey,data));
    return post('turn-credentials',{challenge,signature});
}

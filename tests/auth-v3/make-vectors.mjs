// Explicit invocation generates a NEW random public fixture on stdout.
// No real SDP, private keys, handshake secrets or session codes are exported.
import {createHash} from 'node:crypto';
globalThis.window={document:{}};
console.log = console.error;
const {createPeer,readDescriptor,transcript,authMaterial}=await import('./protocol.mjs');
const b64=x=>Buffer.from(x).toString('base64');
const now=Date.now();
function description(role) {
    const fp=Array.from({length:32},(_,i)=>(i+role*32).toString(16).padStart(2,'0')).join(':');
    const lines=['v=0','o=- 1 1 IN IP4 127.0.0.1','s=-','t=0 0',
        'm=application 9 UDP/DTLS/SCTP webrtc-datachannel','c=IN IP4 0.0.0.0',
        'a=ice-ufrag:demo'+role,'a=ice-pwd:SyntheticOnlyPublicFixture'+role,
        'a=fingerprint:sha-256 '+fp,'a=setup:'+(role?'active':'actpass'),
        'a=candidate:1 1 udp 2122260223 192.0.2.'+(role+1)+' 5000 typ host','a=sctp-port:5000',''];
    return {type:role?'answer':'offer',sdp:lines.join('\r\n')};
}
const a=await createPeer(0), b=await createPeer(1);
try {
    const offer=await a.write(description(0).sdp);
    await b.read(offer);
    const answer=await b.write(description(1).sdp);
    await a.read(answer);
    const pc=i=>({connectionState:'connected',localDescription:description(i),remoteDescription:description(1-i)});
    const hello=[await a.hello(pc(0)),await b.hello(pc(1))];
    const kem=[await a.receiveHello(hello[1]),await b.receiveHello(hello[0])];
    const proof=[await a.receiveKem(kem[1]),await b.receiveKem(kem[0])];
    const text=[offer,answer];
    const desc=text.map((s,i)=>readDescriptor(s,i).bytes);
    const hash=createHash('sha384').update(transcript(desc,hello,kem)).digest();
    // Independent public KDF example. These bytes never came from a session.
    const ikm=Uint8Array.from({length:96},(_,i)=>i);
    const {sas,confirmation}=await authMaterial(ikm,hash);
    const tags=[];
    for(const i of [0,1]){
        tags.push(b64(await crypto.subtle.sign('HMAC',confirmation,Uint8Array.of(3,1,4,i,...hash))));
    }
    process.stdout.write(JSON.stringify({profile:'SB3:01',now,text,hello:hello.map(b64),kem:kem.map(b64),
        proof:proof.map(b64),hash:b64(hash),syntheticKdf:{ikm:b64(ikm),sas,tags}},null,2)+"\n");
} finally {a.close();b.close();}

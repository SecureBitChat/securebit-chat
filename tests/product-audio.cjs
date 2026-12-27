// Loopback only. Real product boot bundle, SBQ2 handshake, ratchet, PC and worker.
// The fixture supplies manual invitation transport and synthetic device consent.
const {buildSync}=require('esbuild');
const pp=require('puppeteer-core');
const http=require('node:http');
const assert=require('node:assert/strict');
const bundle=entry=>buildSync({entryPoints:[entry],bundle:true,write:false,format:'esm',minify:true}).outputFiles[0].contents;
const routes=new Map([
    ['/dist/app-boot.js',bundle('src/scripts/app-boot.js')],
    ['/dist/sframe-worker.js',bundle('src/network/sframe/worker.mjs')],
    ['/fixture.js',bundle('tests/audio-lab/session.mjs')],
]);
const server=http.createServer((req,res)=>{
    if(req.url==='/')return res.writeHead(200,{'Content-Type':'text/html'}).end('<!doctype html><title>Loopback</title>');
    if(!routes.has(req.url))return res.writeHead(404).end();
    res.writeHead(200,{'Content-Type':'text/javascript'}).end(routes.get(req.url));
});
server.listen(0,'127.0.0.1',async()=>{
    let browser;
    try {
        browser=await pp.launch({executablePath:process.env.CHROME||'/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
            headless:true,args:['--use-fake-device-for-media-stream','--use-fake-ui-for-media-stream','--disable-background-networking']});
        const page=await browser.newPage();
        page.on('pageerror',e=>console.error('Page error',e.name));
        await page.goto('http://127.0.0.1:'+server.address().port);
        const result=await page.evaluate(async()=>{
            await import('/dist/app-boot.js');
            const M=window.EnhancedSecureWebRTCManager;
            const {Session}=await import('/fixture.js');
            const wait=async (fn,label,limit=7000)=>{
                const t=Date.now();
                while(!fn()){
                    if(Date.now()-t>limit)throw Error(label);
                    await new Promise(resolve=>setTimeout(resolve,30));
                }
            };
            const peers=[];
            for(let i=0;i<2;i++){
                const pc=new RTCPeerConnection({iceServers:[]});
                const channel=pc.createDataChannel('chat',{negotiated:true,id:0});
                const m=await Session.create(pc,channel,()=>{throw Error('Session failed')});
                peers.push(m);
                channel.onmessage=e=>m.handshake(JSON.parse(e.data));
            }
            const [a,b]=peers;
            for(const m of peers){
                if(m===b)await b.adopt(await a.describe(true),false);
                await m.peerConnection.setLocalDescription();
                await wait(()=>m.peerConnection.iceGatheringState==='complete','ICE');
            }
            await a.adopt(await b.describe(false),true);
            await wait(()=>peers.every(p=>p.dataChannel.readyState==='open'),'channel');
            await Promise.all(peers.map(p=>p._runSbq2KeyExchange()));
            await wait(()=>peers.every(p=>p._sbq2.completed),'SBQ2');

            for (const p of peers){
                Object.setPrototypeOf(p,M.prototype);
                Object.assign(p,{_config:{webrtc:{sframeAudio:true,iceServers:[],privacyMode:'standard'}},
                    _reconnect:{phase:'idle'},_callStateListeners:new Set(),callState:{active:false,phase:'idle'},
                    _checkInboundRateLimit:()=>true,_secureLog(){},onStatusChange(){},
                    processMessageQueue(){},
                    encryptionKey:{},macKey:{},_stopAdaptation(){},deliverMessageToUI(text,kind){if(kind!=='system')throw Error('Unexpected chat')}});

                p.dataChannel.onmessage=e=>{
                    const frame=JSON.parse(e.data);
                    if(frame.type==='verification_confirmed')return p.handleVerificationConfirmed(frame.data);
                    if(frame.type==='verification_both_confirmed')return p.handleVerificationBothConfirmed(frame.data);
                    return p._processRatchetMessage(frame);
                };
            }
            a.confirmVerification(b.verificationCode);
            b.confirmVerification(a.verificationCode);
            await wait(()=>peers.every(p=>p.isVerified),'SAS');
            await wait(()=>b._ratchet.canEncrypt,'ratchet bootstrap');
            const active=()=>peers.every(p=>p.callState.phase==='active'&&p.callState.sframe);
            const idle=()=>peers.every(p=>!p.callState.active);
            const ring=async()=>{
                await a.startCall(false);
                await wait(()=>b.callState.phase==='incoming','ring');
                if(a.localMediaStream||b.localMediaStream)throw Error('early capture');
                await b.acceptCall();
            };
            const refuse=async()=> {
                const denied=await a.startCall(false).then(()=>false,()=>true);
                if(!denied||!idle()) throw Error('gate bypass');
            };
            a._setRelayOnlyMode(true);
            await refuse();
            a._setRelayOnlyMode(false);
            a._sbq2.pq=false;
            await refuse();
            a._sbq2.pq=true;
            a.remoteVerificationConfirmed=false;
            await refuse();
            a.remoteVerificationConfirmed=true;
            await b._onIncomingCallOffer({callId:'legacy',withVideo:false});
            if(!idle())throw Error('downgrade');
            await ring();
            await wait(active,'voice');
            const original=a.callState.callId;
            if(!peers.every(p=>p.remoteMediaStream?.getAudioTracks()[0]?.readyState==='live' &&
                p.localMediaStream.getAudioTracks()[0].enabled)) throw Error('missing tracks');
            await a.upgradeToVideo();
            if(a.callState.withVideo)throw Error('video upgrade');
            a.setMicEnabled(false);
            if(a.localMediaStream.getAudioTracks()[0].enabled)throw Error('mute');
            Object.defineProperty(document,'hidden',{value:true,configurable:true});
            document.dispatchEvent(new Event('visibilitychange'));
            await wait(()=>peers.every(p=>!p.remoteMediaStream&&!p.localMediaStream.getAudioTracks()[0].enabled),'hold');
            delete document.hidden;
            document.dispatchEvent(new Event('visibilitychange'));
            await wait(active,'recovery');
            if(a.localMediaStream.getAudioTracks()[0].enabled)throw Error('mute lost');
            a.setMicEnabled(true);
            const originalSend=a._sendAudioControl.bind(a);
            let sent=false, ack=false;
            const receive=a._receiveAudioControl.bind(a);
            a._receiveAudioControl=body=>{
                const packet=JSON.parse(body);
                if(packet.type==='end-ack'&&packet.data.id===original)ack=true;
                return receive(body);
            };
            a._sendAudioControl=async (r,packet,guard)=>{
                if(packet.type==='end')await new Promise(resolve=>setTimeout(resolve,100));
                await originalSend(r,packet,guard);
                if(packet.type==='end')sent=true;
            };
            const mic=a.localMediaStream.getAudioTracks()[0];
            const closing=a.endCall();
            if(mic.readyState!=='ended')throw Error('hangup left microphone running');
            await closing;
            if(!sent||!ack)throw Error('hangup returned before authenticated end acknowledgement');
            await wait(idle,'hangup');
            if(peers.some(p=>p.callState.error))throw Error('false hangup error');
            a._sendAudioControl=originalSend;
            a._receiveAudioControl=receive;
            await ring();
            await wait(active,'redial');
            if(a.callState.callId===original)throw Error('reused id');
            await b.endCall();
            await wait(idle,'end before wrong key');
            if(peers.some(p=>p.callState.error))throw Error('false remote hangup error');
            const Transform=window.RTCRtpScriptTransform;
            let corrupted=false;
            window.RTCRtpScriptTransform=class extends Transform {
                constructor(worker,options){
                    if(options.usage==='decrypt'&&!corrupted){options.base[0]^=1;corrupted=true;}
                    super(worker,options);
                }
            };
            await ring();
            await wait(()=>peers.every(p=>!!p.localMediaStream),'wrong key capture');
            await new Promise(resolve=>setTimeout(resolve,1200));
            if(!corrupted||peers.some(p=>p.localMediaStream?.getAudioTracks()[0].enabled||p.remoteMediaStream))
                throw Error('wrong key unmuted');
            window.RTCRtpScriptTransform=Transform;
            await wait(idle,'wrong key timeout',18000);
            await ring();
            await wait(active,'before SAS loss');
            b._setVerifiedStatus(false);
            await wait(()=>!b.callState.active,'verification lost');
            await a.endCall(false);
            const Real=window.RTCRtpScriptTransform;
            window.RTCRtpScriptTransform=undefined;
            const refused=await a.startCall(false).then(()=>false,()=>true);
            window.RTCRtpScriptTransform=Real;
            return refused&&idle();
        });
        assert.equal(result,true);
        console.log('Product boot: protected audio, mute, pause/resume, redial, wrong key, downgrade, SAS loss and unsupported browser OK');
    }finally{await browser?.close();server.close();}
});

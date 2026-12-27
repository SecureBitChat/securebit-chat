// Two real WebRTC endpoints on loopback. No external ICE service or user data.
const {buildSync}=require('esbuild');
const pp=require('puppeteer-core');
const http=require('node:http');
const assert=require('node:assert/strict');
const bundle=buildSync({entryPoints:['src/scripts/app-boot.js'],bundle:true,write:false,format:'esm',minify:true}).outputFiles[0].contents;
const server=http.createServer((req,res)=>{
    if(req.url==='/')return res.writeHead(200,{'Content-Type':'text/html'}).end('<!doctype html><title>Loopback</title>');
    if(req.url==='/boot.js')return res.writeHead(200,{'Content-Type':'text/javascript'}).end(bundle);
    res.writeHead(404).end();
});
server.listen(0,'127.0.0.1',async()=>{
    let browser;
    try {
        browser=await pp.launch({executablePath:process.env.CHROME||'/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
            headless:true,args:['--disable-background-networking','--disable-features=WebRtcHideLocalIpsWithMdns']});
        const page=await browser.newPage();
        await page.goto('http://127.0.0.1:'+server.address().port);
        await page.addScriptTag({path:'libs/react/react.production.min.js'});
        await page.addScriptTag({path:'libs/react-dom/react-dom.production.min.js'});
        const count=await page.evaluate(async()=>{
            await import('/boot.js');
            const M=window.EnhancedSecureWebRTCManager;
            if(!M.isPostQuantumRequired())throw Error('Missing default');
            const wait=async (fn,label)=>{
                const t=Date.now();
                while(!fn()){
                    if(Date.now()-t>15000)throw Error(label);
                    await new Promise(resolve=>setTimeout(resolve,30));
                }
            };
            const panel=document.createElement('div');
            document.body.append(panel);
            const root=ReactDOM.createRoot(panel);
            const toggle=()=>[...panel.querySelectorAll('[role=switch]')].find(el=>el.textContent.includes('ML-KEM'));
            const show=key=>root.render(React.createElement(window.IceServerSettings,{
                key,isOpen:true,onApply:()=>{},onClose:()=>{}
            }));
            show('default');
            await wait(()=>panel.textContent.includes('SB3')&&panel.textContent.includes('ML-KEM'),'mandatory SB3');
            if(toggle())throw Error('Unexpected PQ opt-out');
            root.unmount();
            localStorage.removeItem(M.PQ_REQUIRED_PREF_KEY);
            const inbox=[[],[]], noop=()=>{};
            const peers=inbox.map(list=>new M((text,type)=>{if(type==='received')list.push(text);},
                noop,noop,noop,noop,noop,{webrtc:{iceServers:[],privacyMode:'standard'}}));
            const [a,b]=peers;
            try{
                const offer=await a.createSecureOffer();
                const answer=await b.createSecureAnswer(offer);
                await a.handleSecureAnswer(answer);

                await wait(()=>peers.every(p=>p._sbq2?.completed&&p.verificationCode),'handshake');
                if(a.verificationCode!==b.verificationCode)throw Error('SAS mismatch');
                if(!peers.every(p=>p._sbq2.pq&&p._sbq2.proofVerified&&p.securityFeatures.hasPostQuantumKeyExchange&&p.isRatchetActive()))throw Error('Hybrid required');
                if(await a.sendMessage('pre-SAS').then(()=>true,()=>false))throw Error('SAS gate');
                a.confirmVerification(b.verificationCode);
                b.confirmVerification(a.verificationCode);
                await wait(()=>peers.every(p=>p.isVerified),'SAS confirmation');
                let count=0;
                for(const i of [1,0,1,0,1]){
                    // The responder has no ratchet sending chain until the first
                    // message from the initiator. Its first envelope uses hybrid session keys.
                    const firstReply=count===0;
                    const message='Привіт '+crypto.randomUUID();
                    const channel=peers[i].dataChannel,send=channel.send.bind(channel);
                    let encrypted=false,plain=false;
                    channel.send=data=>{
                        if(typeof data==='string'){
                            plain ||= data.includes(message);
                            const frame=JSON.parse(data);
                            encrypted ||= firstReply ? frame.type==='enhanced_message'&&!!frame.data
                                : frame.type==='ratchet_message'&&!!frame.h&&!!frame.c;
                        }
                        return send(data);
                    };
                    try{await peers[i].sendMessage(message);}finally{channel.send=send;}
                    if(!encrypted||plain)throw Error('Unexpected message format');
                    await wait(()=>inbox[1-i].includes(message),'message delivery');
                    count++;
                }
                return count;
            }finally{await Promise.allSettled(peers.map(p=>p.disconnect()));}
        });
        assert.equal(count,5);
        console.log('Default hybrid handshake, SAS gate, responder-first envelope and four bidirectional ratchet messages OK');
    } catch(e){console.error(e.name,e.message.slice(0,140));process.exitCode=1;}
    finally{await browser?.close();server.close();}
});

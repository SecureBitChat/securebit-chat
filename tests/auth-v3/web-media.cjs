const puppeteer=require('puppeteer-core');
const {endpoint}=require('./ui.cjs');
// Expose the manager in this in-memory test bundle only. All media is synthetic.
const source=require('node:fs').readFileSync('src/app.jsx','utf8');
const bundle=require('esbuild').buildSync({stdin:{contents:source.replace(
 'attachMessenger(manager,binding);','attachMessenger(manager,binding);window.testManager=manager;'),
 loader:'jsx',resolveDir:process.cwd()+'/src'},write:false,bundle:true,format:'esm'}).outputFiles[0].contents;
let stage='start',browser,browser2;
(async()=>{
 const opts=({headless:true,executablePath:process.env.CHROME||'/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',args:['--disable-background-networking','--disable-features=WebRtcHideLocalIpsWithMdns','--use-fake-device-for-media-stream','--use-fake-ui-for-media-stream','--disable-background-timer-throttling','--disable-renderer-backgrounding']})
 browser=await puppeteer.launch(opts);browser2=await puppeteer.launch(opts);const a=await endpoint(browser,false,bundle),b=await endpoint(browser2,false,bundle);
 const wait=(n,fn)=>n.page.waitForFunction(fn,{polling:120,timeout:24000});
 await a.create();await b.join(await a.value('descriptor'));await a.fill('answer',await b.value('descriptor'));await a.click('apply');
 if(await a.value('sas')!==await b.value('sas'))throw Error();
 await a.click('confirm');await b.click('confirm');
 const checkReport=async(n,media)=>{
    const failures=await n.page.evaluate(async expected=>{
        const m=window.testManager;
        const report=await m.getRealSecurityLevel();
        const checks=report.verificationResults;
        if(report.protocol!=='SB3'||!checks.verifySignature.details.includes('ML-DSA-87')||
            !checks.verifyPostQuantumKeyExchange.details.includes('ML-KEM-1024')||
            Boolean(checks.SFrame)!==Boolean(expected)||
            (expected&&!checks.SFrame.details.includes(expected)))return ['suite'];
        return Object.keys(checks).filter(k=>!checks[k].passed);
    },media);
    if(failures.length){console.log('Report failures',failures);throw Error();}
 };
 stage='attached'
 for(const n of [a,b])await n.wait('text');
 for(const n of [a,b])await checkReport(n);
 await a.page.evaluate(()=>document.querySelector('.sb-secpill').click());
 await wait(a,()=>document.querySelector('#sb-security-report')?.textContent.includes('ML-DSA-87'));
 await a.page.evaluate(()=>document.querySelector('.sv-rerun').click());
 await wait(a,()=>document.querySelector('#sb-security-report')?.textContent.includes('ML-KEM-1024'));
 await a.page.evaluate(()=>document.querySelector('.sv-close').click());
 console.log('SB3 report and rerun ok');
 for(const [x,y] of [[a,b],[b,a]]){
  stage='message'
  const s=crypto.randomUUID()
  await x.page.bringToFront();await x.fill('text',s);await x.click('send');
  await y.page.waitForFunction(v=>document.body.textContent.includes(v),{polling:100,timeout:8000},s)
 }
 console.log('text ok')
 stage='file'
 await b.page.evaluate(()=>{
   const m=window.testManager;
   m.setFileTransferCallbacks(()=>{},async file=>{window.received=(await (await file.getBlob()).text())==='abc'.repeat(30000)},()=>{window.fileError=true},req=>{window.request=true;m.acceptIncomingFile(req.fileId)});
 })
 await a.page.evaluate(()=>{window.testManager.sendFile(new File(['abc'.repeat(30000)],'test.txt',{type:'text/plain'}))})
 await wait(b,()=>window.received===true)
 console.log('file ok')
 stage='audio'
 await a.page.bringToFront();await a.click('audio');console.log('calling');await wait(b,()=>window.testManager.callState.phase==='incoming')
 await b.page.bringToFront();
 await b.page.evaluate(()=>window.testManager.acceptCall());console.log('accepted')
 for(const n of [a,b])await wait(n,()=>window.testManager.callState.phase==='active'&&window.testManager.callState.sframe)
 for(const n of [a,b])await checkReport(n,'Audio');
 console.log('audio ok')
 await a.page.evaluate(()=>window.testManager.endCall())
 for(const n of [a,b])await wait(n,()=>!window.testManager.callState.active&&window.testManager.isVerified)
 await checkReport(a);
 console.log('end ok')
 stage='unsupported SFrame'
 await a.page.evaluate(async()=>{
   const m=window.testManager;
   const transform=window.RTCRtpScriptTransform;
   try{
     window.RTCRtpScriptTransform=undefined;
     for(const video of [false,true]){
       await m.startCall(video).catch(()=>{});
       if(m.callState.active||m.callState.error!=='sframe_unavailable'||m.localMediaStream)throw Error();
     }
   }finally{window.RTCRtpScriptTransform=transform}
 })
 console.log('SFrame required')
 stage="video";
 await a.page.evaluate(()=>window.testManager.startCall(true));
 await wait(b,()=>window.testManager.callState.phase==="incoming");
 await b.page.evaluate(()=>window.testManager.acceptCall());
 for(const n of [a,b])await wait(n,()=>window.testManager.remoteMediaStream?.getVideoTracks().some(t=>!t.muted));
 for(const n of [a,b])await wait(n,async()=>{
    const m=window.testManager;
    if(!m.callState.sframe || m.callState.phase!=='active' || m.peerConnection.getSenders().length)return false;
    const media=window.testConnections.find(pc=>pc.connectionState==='connected'&&pc.getSenders().length===2);
    if(!media?.getTransceivers().every(t=>t.sender.transform&&t.receiver.transform))return false;
    return [...(await media.getStats()).values()].some(r=>r.type==='inbound-rtp'&&r.kind==='video'&&r.framesDecoded>2);
 });
 await a.page.evaluate(async()=>{
    const m=window.testManager;
    await m.setCameraEnabled(false);
    if(m.localMediaStream.getVideoTracks()[0].enabled)throw Error();
    await m.switchCamera();
    await m.setCameraEnabled(true);
    if(!m.callState.sframe||!m.localMediaStream.getVideoTracks()[0].enabled)throw Error();
 });
 for(const n of [a,b])await checkReport(n,'Video');
 console.log('video ok');
 await a.page.evaluate(()=>window.testManager.endCall());
 stage='wrong video key';
 for(const n of [a,b])await wait(n,()=>!window.testManager.callState.active);
 await b.page.evaluate(()=>{
    window.RTCRtpScriptTransform=class extends RTCRtpScriptTransform{
        constructor(worker,opts){
            if(opts.usage==='decrypt' && opts.kid===3)opts.base[0]^=1;
            super(worker,opts);
        }
    };
 });
 await a.page.evaluate(()=>window.testManager.startCall(true));
 await wait(b,()=>window.testManager.callState.phase==='incoming');
 await b.page.evaluate(()=>window.testManager.acceptCall());
 for(const n of [a,b])await wait(n,()=>!!window.testManager.localMediaStream);
 await new Promise(resolve=>setTimeout(resolve,1700));
 for(const n of [a,b]){
    await n.page.evaluate(()=>{
        const m=window.testManager;
        if(m.remoteMediaStream||m.localMediaStream.getTracks().some(t=>t.enabled))throw Error('media enabled');
    });
 }
 for(const n of [a,b])await wait(n,()=>!window.testManager.callState.active && window.testManager.isVerified);
 console.log('Wrong video key stopped both tracks');
})().catch(async e=>{console.log('FAIL',stage,e.name,e.stack?.match(/cjs:\d+/g));process.exitCode=1;
 }).finally(()=>Promise.all([browser?.close(),browser2?.close()]))

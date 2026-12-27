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
 stage='attached'
 for(const n of [a,b])await n.wait('text');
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
 console.log('audio ok')
 await a.page.evaluate(()=>window.testManager.endCall())
 for(const n of [a,b])await wait(n,()=>!window.testManager.callState.active&&window.testManager.isVerified)
 console.log('end ok')
 stage='unsupported SFrame'
 await a.page.evaluate(async()=>{
   const m=window.testManager;
   const transform=window.RTCRtpScriptTransform;
   try{
     window.RTCRtpScriptTransform=undefined;
     await m.startCall(false).catch(()=>{});
     if(m.callState.active||m.callState.error!=='sframe_unavailable'||m.localMediaStream)throw Error();
   }finally{window.RTCRtpScriptTransform=transform}
 })
 console.log('SFrame required')
 stage="video";
 await a.page.evaluate(()=>window.testManager.startCall(true));
 await wait(b,()=>window.testManager.callState.phase==="incoming");
 await b.page.evaluate(()=>window.testManager.acceptCall());
 for(const n of [a,b])await wait(n,()=>window.testManager.remoteMediaStream?.getVideoTracks().some(t=>!t.muted));
 console.log("video ok");
 await a.page.evaluate(()=>window.testManager.endCall());
})().catch(async e=>{console.log('FAIL',stage,e.name,e.stack?.match(/cjs:\d+/g));process.exitCode=1;
 }).finally(()=>Promise.all([browser?.close(),browser2?.close()]))

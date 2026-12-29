// Test the actual bundled 1:1 entry with synthetic peers and isolated WebRTC.
const puppeteer = require('puppeteer-core');
const fs = require('node:fs');
const assert = require('node:assert/strict');
const app = fs.readFileSync('dist/app.js');
const joinChat=async (page,text)=>{
    await page.$eval('#sb-seg-join',e=>e.click());
    await page.waitForSelector('#offer-input');
    await page.$eval('#offer-input',(e,t)=>{
        Object.getOwnPropertyDescriptor(Object.getPrototypeOf(e),'value').set.call(e,t);
        e.dispatchEvent(new Event('input',{bubbles:true}));
    },text);
    await page.waitForSelector('#process-offer-btn:enabled');
    await page.$eval('#process-offer-btn',e=>e.click());
};
async function endpoint(browser,relay=false,bundle=app) {
    const page=await browser.newPage();
    page.setDefaultTimeout(60000);
    await page.evaluateOnNewDocument(r=>localStorage.setItem('securebit_relay_only_mode',String(r)),relay);
    await page.evaluateOnNewDocument(()=>{
        window.testRoutes=[];window.testConnections=[];
        const watch=dc=>window.testRoutes.push(dc);
        window.RTCPeerConnection=class extends RTCPeerConnection {
            constructor(config){super(config.iceTransportPolicy==="relay"?config:{...config,iceServers:[]});window.testConnections.push(this);this.addEventListener('datachannel',e=>watch(e.channel))}
            createDataChannel(...args){const dc=super.createDataChannel(...args);watch(dc);return dc}
        };
    });
    await page.setRequestInterception(true);
    page.on('request',r=>{
        const u=new URL(r.url()), name=u.pathname==='/'?'index.html':u.pathname.slice(1);
        if(u.origin!=='http://127.0.0.1'||name.includes('..')||
            !/^(index\.html$|(?:dist|assets|libs|config|locales|src)\/)/.test(name))return r.abort();
        if(name==='config/ice-servers.js') return r.respond({contentType:'application/javascript',
            body:"window.SECUREBIT_MANAGED_TURN=false;window.SECUREBIT_ICE_SERVERS=[{urls:'stun:127.0.0.1:43179'}]"});
        const contentType=name.endsWith('.js')?'application/javascript':name.endsWith('.css')?'text/css':
            name.endsWith('.html')?'text/html':name.endsWith('.json')?'application/json':'application/octet-stream';
        try{return r.respond({body:name==='dist/app.js'?Buffer.from(bundle):fs.readFileSync(name),contentType})}
        catch{return r.abort()}
    });
    await page.goto('http://127.0.0.1/',{waitUntil:'domcontentloaded'});
    const wait=id=>page.waitForSelector('#sb3-'+id);
    const click=async id=>{
        if(id==='confirm'){
            await fill('sas-input',await value('sas'));
            await page.waitForSelector('#sb3-confirm:enabled');
        }
        await wait(id);await page.$eval('#sb3-'+id,e=>e.click());
    };
    const fill=async(id,text)=>{await wait(id);await page.$eval('#sb3-'+id,(e,t)=>{
        Object.getOwnPropertyDescriptor(Object.getPrototypeOf(e),'value').set.call(e,t);
        e.dispatchEvent(new Event('input',{bubbles:true}));
    },text)};
    const value=async id=>{await wait(id);return page.$eval('#sb3-'+id,e=>e.value||e.textContent)};
    const closed=()=>page.waitForFunction(()=>document.querySelector('#sb3-status')?.textContent.includes('SB3'));
    await page.waitForSelector('#create-offer-btn');
    assert.ok(!await page.$('#sb3-entry'));
    const create=()=>page.$eval('#create-offer-btn',e=>e.click());
    const join=text=>joinChat(page,text);
    return {page,create,join,click,wait,fill,value,closed};
}
module.exports={endpoint};
if(require.main===module)(async()=>{
    const browser=await puppeteer.launch({headless:true,timeout:90000,executablePath:process.env.CHROME||'/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
        args:['--disable-background-networking','--disable-features=WebRtcHideLocalIpsWithMdns']});
    try{
        const restricted=await endpoint(browser,true);
        await restricted.create();await restricted.closed();
        assert.ok(!await restricted.page.$('#sb3-descriptor'));
        await restricted.page.close();
        const a=await endpoint(browser), b=await endpoint(browser);
        await a.create();
        await a.value('descriptor');
        await a.fill('answer','SB2:unsupported');await a.click('apply');
        await a.closed();
        assert.ok(!await a.page.$('#sb3-send'));
        assert.equal(await a.page.$('#sb3-chat'),null);
        await a.page.bringToFront();
        await a.page.waitForFunction(()=>!document.querySelector('#sb3-chat'));
        await a.create();
        const offer=await a.value('descriptor');
        assert.equal(await a.page.$('dialog[open]'),null);
        assert.ok(offer.startsWith('SB3:01:'));
        await b.page.bringToFront();
        await b.join(offer.replace('SB3:01:','SB2:'));
        await b.closed();
        assert.equal(await b.page.$('#sb3-chat'),null);await b.page.waitForFunction(()=>!document.querySelector('#sb3-chat'));
        await b.join(offer);
        const answer=await b.value('descriptor');
        assert.ok(answer.startsWith('SB3:01:'));
        for(const node of [a,b])await node.page.waitForFunction(()=>document.querySelector('#sb3-qr')?.naturalWidth>0,{polling:100,timeout:8000});
        await a.fill('answer',answer);await a.click('apply');
        const code=await a.value('sas');
        assert.ok(/^\d{7}$/.test(code)&&code===await b.value('sas'));
        await a.click('confirm');
        assert.ok(!await a.page.$('#sb3-send'));
        await b.click('confirm');
        for(const [x,y] of [[a,b],[b,a]]){
            const body=crypto.randomUUID();
            await x.page.bringToFront();
            await x.fill('text',body);await x.click('send');
            await y.page.waitForFunction(t=>document.body.textContent.includes(t),{polling:100},body);
        }
        await b.page.evaluate(()=>document.querySelector('.sb-secpill').click());
        await b.page.waitForSelector('#sb-security-report');
        const summary=await b.page.$eval('#sb-security-report',e=>e.textContent);
        for(const name of ['SB3','ML-KEM-1024','ML-DSA-87','Double Ratchet','11 / 11'])assert.ok(summary.includes(name),name);
        assert.ok(!summary.includes('SFrame'));
        console.log('PASS production SB3 report');
        await a.page.evaluate(()=>window.testRoutes.at(-1).close());
        await b.page.waitForFunction(()=>!document.querySelector('#sb3-text'),{polling:100});
        assert.ok(!await b.page.$('#sb3-send'));
        console.log('PASS default SB3, relay required, legacy offer and answer rejection, mutual verification, two-way chat, disconnect');
    } finally {await browser.close()}
})().catch(e=>{console.error(e.name,e.stack?.match(/ui.cjs:\d+/g));process.exitCode=1});

// No listener or signal server. Intercept the test page in a fresh browser profile.
const pp=require('puppeteer-core');
const {buildSync}=require('esbuild');
const path=require('node:path');
const script=buildSync({entryPoints:[path.join(__dirname,'loopback.mjs')],
    write:false,bundle:true,format:'iife',platform:'browser'}).outputFiles[0].text;
(async()=>{
    const browser=await pp.launch({executablePath:process.env.CHROME||'/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
        headless:true,args:['--disable-background-networking','--disable-features=WebRtcHideLocalIpsWithMdns']});
    try{
        const page=await browser.newPage();
        await page.setRequestInterception(true);
        page.on('request',r=>r.url()==='http://127.0.0.1/' ?
            r.respond({contentType:'text/html',body:'<!doctype html><title>SB3 loopback</title>'}):r.abort());
        await page.goto('http://127.0.0.1/');
        await page.addScriptTag({content:script});
        console.log(await browser.version(),await page.evaluate(f=>window.runSB3(20,f),require('../fixtures/sdp-chrome.json')));
    } finally {await browser.close();}
})().catch(e=>{console.error(e.name,e.stack?.match(/:[0-9]+:[0-9]+/g)?.slice(0,4));process.exitCode=1;});

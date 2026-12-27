const puppeteer=require('puppeteer-core');
const {buildSync}=require('esbuild');
const path=require('node:path');
(async()=>{
    const {outputFiles}=buildSync({entryPoints:[path.join(__dirname,'group-webrtc.mjs')],bundle:true,write:false});
    const browser=await puppeteer.launch({headless:true,executablePath:process.env.CHROME||
        '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
        args:['--disable-background-networking','--disable-features=WebRtcHideLocalIpsWithMdns']});
    try{
        const page=await browser.newPage();
        await page.setRequestInterception(true);
        page.on('request',r=>r.url()==='http://127.0.0.1/'?
            r.respond({contentType:'text/html',body:'<!doctype html>'}):r.abort());
        await page.goto('http://127.0.0.1/');
        await page.addScriptTag({content:outputFiles[0].text});
        console.log('PASS',await page.evaluate(()=>window.testGroup()));
    }finally{await browser.close()}
})().catch(e=>{console.error(e.name,e.message.slice(0,90));process.exitCode=1});

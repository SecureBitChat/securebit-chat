// Real local RTC on both sides. Replace one endpoint's crypto with the native bridge.
const pp=require('puppeteer-core');
const {buildSync}=require('esbuild');
const {spawn}=require('node:child_process');
const {createInterface}=require('node:readline');
const script=buildSync({stdin:{resolveDir:__dirname,contents:`
    import {round} from './loopback.mjs';
    import {createSb3Link} from '../../../tauri/src/sb3.mjs';
    window.nativeRound=role=>round(false,role,(i,pc)=>createSb3Link(window.nativeInvoke,i,pc));
`},write:false,bundle:true,format:'iife',platform:'browser'}).outputFiles[0].text;
(async()=>{
    const browser=await pp.launch({executablePath:process.env.CHROME||'/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
        headless:true,args:['--disable-background-networking','--disable-features=WebRtcHideLocalIpsWithMdns']});
    const proc=spawn(process.argv[2],process.argv.slice(3),{stdio:['pipe','pipe','inherit']});
    const reader=createInterface({input:proc.stdout})[Symbol.asyncIterator]();
    const timer=setTimeout(()=>proc.kill(),120000);
    let pending=Promise.resolve();
    try {
        const page=await browser.newPage();
        await page.setRequestInterception(true);
        page.on('request',r=>r.url()==='http://127.0.0.1/'?
            r.respond({contentType:'text/html',body:'<!doctype html><title>SB3 synthetic test</title>'}):r.abort());
        await page.goto('http://127.0.0.1/');
        await page.exposeFunction('nativeInvoke',(name,{request})=>{
            if(name!=='sb3_step')throw Error('wrong command');
            const job=pending.then(async()=>{
                proc.stdin.write(request+'\n');
                for(;;){
                    const {value,done}=await reader.next();
                    if(done){console.log('bridge stopped');throw Error('bridge stopped')}
                    if(value.startsWith('RESULT ')){
                        if(value==='RESULT null'){console.log('rejected',JSON.parse(request).op);throw Error('rejected')}
                        return value.slice(7);
                    }
                }
            });
            pending=job.catch(()=>{});
            return job;
        });
        await page.addScriptTag({content:script});
        for(const role of [0,1]){
            try{await page.evaluate(i=>window.nativeRound(i),role)}
            catch(e){console.log('failed at',await page.evaluate(()=>window.sbStage),e.name);throw e}
            await pending;
            console.log('PASS Chrome RTC native role',role);
        }
    }finally{await pending;proc.stdin.end();clearTimeout(timer);await browser.close()}
})().catch(()=>{process.exitCode=1});

// Ephemeral loopback-only page for installed browsers. No WebDriver, media or STUN.
const {spawn}=require('node:child_process');
const {buildSync}=require('esbuild');
const http=require('node:http'), fs=require('node:fs'), path=require('node:path');
const browser=process.argv[2];
const cross=browser==='pair';
const pairs=new Map();
const complete=new Set();
if(!['pair','safari','firefox'].includes(browser)) throw Error('Choose safari or firefox');
const script=buildSync({entryPoints:[path.join(__dirname,'loopback.mjs')],write:false,
    bundle:true,format:'iife',platform:'browser'}).outputFiles[0].text;
const token='/'+require('crypto').randomBytes(18).toString('hex');
const fixture=require('../fixtures/sdp-chrome.json');
const page=`<!doctype html><meta charset="utf-8"><title>SecureBit · SB3</title>
<style>body{background:#111;color:white;font:18px system-ui;max-width:680px;margin:10vh auto}h1{color:#ff9020}</style>
<h1>SecureBit · SB3</h1><p id="state">Локальна перевірка WebRTC…</p>
<script src="${token}/bundle"></script><script>
(async()=>{
const result={version:navigator.userAgent.match(/(?:Firefox|Version)\\/([0-9.]+)/)?.[1]};
try{result.side=Number(location.hash.slice(1));if(!${cross} && result.side===0)result.control=await window.checkLocalIce();result.stats=${cross}?await window.crossSB3(result.side,10):await window.runSB3(10,${JSON.stringify(fixture)})}
catch(e){result.ice=window.sbIce;result.failure=[window.sbStage||'load',e.name||'error',e.message?.match(/^[a-zA-Z ]{1,50}$/)?.[0]||'error']}
document.querySelector('#state').textContent=result.failure?'Тест зупинено. Можна закрити вкладку.':'Тест завершено. Можна закрити вкладку.';
await fetch(location.pathname+'/result',{method:'POST',body:JSON.stringify(result),credentials:'omit'});
})()</script>`;
let child,profile,origin;
function stop(code) {
    clearTimeout(timer);
    for(const entry of pairs.values())entry.res.writeHead(410).end();
    pairs.clear();
    server.close();
    child?.kill();
    process.exitCode=code;
}
const timer=setTimeout(()=>{console.log('timeout');stop(1)},140000);
const server=http.createServer((req,res)=>{
    res.setHeader('Cache-Control','no-store');
    res.setHeader('Referrer-Policy','no-referrer');
    res.setHeader('Content-Security-Policy',"default-src 'none'; script-src 'self' 'unsafe-inline'; worker-src blob:; style-src 'unsafe-inline'; connect-src 'self'; img-src data: blob:");
    if('http://'+req.headers.host!==origin)return res.writeHead(403).end();
    if(req.url===token)return res.writeHead(200,{'Content-Type':'text/html'}).end(page);
    if(req.url===token+'/bundle')return res.writeHead(200,{'Content-Type':'text/javascript'}).end(script);
    if(cross && req.url.startsWith(token+'/pair/') && req.method==='POST' && req.headers.origin===origin){
        const match=/^([0-9])\/(offer|answer|compare|complete)\/([01])$/.exec(req.url.slice(token.length+6));
        if(!match)return res.writeHead(403).end();
        const [,i,phase,side]=match;
        const key=i+phase;
        let data='';
        req.on('data',b=>{if(data.length<1025)data+=b});
        req.on('end',()=>{
            if(data.length>1024)return res.writeHead(413).end();
            const other=pairs.get(key);
            if(!other){pairs.set(key,{data,res,side});return}
            if(side===other.side)return res.writeHead(409).end();
            pairs.delete(key);
            if(phase==='compare'){
                const result=/^\d{7}$/.test(data)&&data===other.data?'equal':'failed';
                res.end(result);other.res.end(result);
            }else{res.end(other.data);other.res.end(data)}
        });
        return;
    }
    if(req.url===token+'/result'&&req.method==='POST'&&req.headers.origin===origin){
        let buf='';
        req.on('data',b=>{if(buf.length<2048)buf+=b});
        req.on('end',()=>{
            res.writeHead(204).end();
            try{
                if(buf.length>2048)throw Error();
                const r=JSON.parse(buf);
                console.log(browser,JSON.stringify(r));
                if(r.stats?.rounds!==10)return stop(1);
                complete.add(r.side);
                if(!cross || complete.size===2)stop(0);
            }catch{stop(1)}
        });
        return;
    }
    res.writeHead(404).end();
});
server.listen(0,'127.0.0.1',()=>{
    origin='http://127.0.0.1:'+server.address().port;
    const url=origin+token;
    if(browser==='safari'||cross)spawn('/usr/bin/open',['-g','-a','Safari',url+'#0'],{stdio:'ignore'});
    if(browser!=='safari'){
        profile=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'sb3-firefox-'));
        const prefs={'toolkit.telemetry.enabled':false,'datareporting.healthreport.uploadEnabled':false,
            'browser.shell.checkDefaultBrowser':false,'network.captive-portal-service.enabled':false,
            'network.connectivity-service.enabled':false,'network.proxy.type':1,'network.proxy.http':'127.0.0.1',
            'network.proxy.http_port':1,'network.proxy.ssl':'127.0.0.1','network.proxy.ssl_port':1,
            'network.proxy.no_proxies_on':'localhost,127.0.0.1'};
        fs.writeFileSync(path.join(profile,'user.js'),Object.entries(prefs).map(([k,v])=>'user_pref("'+k+'",'+JSON.stringify(v)+');').join('\n'));
        child=spawn(process.env.FIREFOX||'firefox',['-headless','-no-remote','-profile',profile,url+'#1'],{stdio:'ignore'});
        child.once('exit',()=>{fs.rmSync(profile,{recursive:true,force:true}); if(server.listening)stop(1)});
        child.once('error',()=>stop(1));
    }
});

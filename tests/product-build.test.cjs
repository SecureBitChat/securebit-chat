// Scan generated assets and changed text without printing matches or reading environment secrets.
const {buildSync}=require('esbuild');
const {execFileSync}=require('node:child_process');
const fs=require('node:fs');
const assert=require('node:assert/strict');
const check=(contents,browser)=>{
    assert(!/(?:Bearer\s+[a-z0-9._-]{25,}|-----BEGIN (?:RSA |EC )?PRIVATE KEY-----|(?:CF_TURN_TOKEN|TURN_SECRET|TURN_KEY_API_TOKEN)\s*[:=]\s*['"]?[a-z0-9._-]{20,}|(?:cfat_|cfut_)[a-z0-9_-]{16,})/i.test(contents),'Possible secret detected');
    if(browser)assert(!/rtc\.live\.cloudflare\.com|CF_TURN_TOKEN|TURN_GRANT_SHA256|credentials\/generate-ice-servers/.test(contents),'Server issuer in browser');
};
for(const enabled of [true,false]){
    const build=buildSync({entryPoints:['src/app.jsx','src/scripts/app-boot.js','src/network/sframe/worker.mjs','src/scripts/qr-local.js'],
        bundle:true,minify:true,sourcemap:'external',format:'esm',outdir:'dist',write:false,metafile:true,
        define:{__SB_SFRAME_AUDIO__:String(enabled)},logLevel:'silent'});
    assert(Object.keys(build.metafile.inputs).some(p=>p.endsWith('/sframe/audioCall.js')));
    assert(!Object.keys(build.metafile.inputs).some(p=>p.startsWith('deploy/')));
    for(const file of build.outputFiles)check(file.text,true);
}
const git=(...args)=>execFileSync('git',args,{encoding:'utf8',maxBuffer:128*1024*1024});
check(git('diff','HEAD','--no-ext-diff','--no-textconv','--unified=0').split('\n').filter(l=>l.startsWith('+')).join('\n'),false);
for(const path of git('ls-files','--others','--exclude-standard','-z','--','tests','src','deploy','scripts').split('\0').filter(Boolean)){
    if(/\.(?:m?js|cjs|jsx|md|conf)$/.test(path)&&fs.lstatSync(path).isFile())check(fs.readFileSync(path,'utf8'),false);
}
console.log('Both application builds, worker, source maps, diff and new code passed secret-pattern checks');

// Run on the deployer's machine only. No notification code runs in the browser.
import {readFileSync, writeFileSync, existsSync, renameSync, readdirSync, unlinkSync} from 'node:fs';
import {execFileSync} from 'node:child_process';
import {pathToFileURL} from 'node:url';
import {setTimeout as sleep} from 'node:timers/promises';
import {JSDOM} from 'jsdom';

const site = 'https://securebit.chat';
const origin = 'https://securebit-chat.fly.dev';
const state = 'scripts/sitemap-state.json';
const queue = '.indexnow-pending.json';
const read = path => readFileSync(path, 'utf8');
const run = (cmd, args) => execFileSync(cmd, args, {stdio:'inherit'});
const valid = url => /^https:\/\/securebit\.chat\/(?:[a-z0-9-]+\/)*$/.test(url)
    && !/^https:\/\/securebit\.chat\/(?:audio-lab|api|tests|assets|downloads|scripts|src|dist|doc|config|deploy)\//.test(url);

export function manifest(data) {
    const result = new Map();
    for (const [name,entry] of Object.entries(data)) {
        const url = name.startsWith('/') ? site + name : name;
        if (!valid(url) || result.has(url) || !/^[a-f0-9]{64}$/.test(entry.digest)) {
            throw Error('Invalid sitemap fingerprint or URL');
        }
        result.set(url,entry.digest);
    }
    if (!result.has(site+'/')) throw Error('Incomplete sitemap state');
    return result;
}

export function changed(previous, current, pending = []) {
    const retry = new Set(pending);
    return [...current.keys()].filter(url => retry.has(url) || previous.get(url)!==current.get(url));
}

export function verifyPage(url, html, pages) {
    const dom = new JSDOM(html);
    try {
        const doc = dom.window.document;
        const links = doc.querySelectorAll('link[rel="canonical"]');
        if (!valid(url) || links.length!==1 || links[0].getAttribute('href')!==url ||
            !doc.title || doc.querySelector('meta[http-equiv="refresh" i]') ||
            [...doc.querySelectorAll('meta[name]')].some(m => /^(robots|bingbot)$/i.test(m.name) && /noindex|\bnone\b/i.test(m.content))) {
            throw Error('Page is not indexable: '+url);
        }
        if (pages) {
            for (const el of doc.querySelectorAll('a[href],link[hreflang][href]')) {
                const target = new URL(el.getAttribute('href'), url);
                if (target.origin !== site || target.pathname === '/audio-lab/chat/') continue;
                if (!pages.has(site + target.pathname)) throw Error('Unknown internal link on '+url+' to '+target.pathname);
            }
        }
        doc.querySelectorAll('script,style').forEach(el => el.remove());
        return (doc.title+' '+doc.body.textContent).replace(/\s+/g,' ').trim();
    } finally {dom.window.close();}
}

async function get(url) {
    const res = await fetch(url,{redirect:'error',cache:'no-store',signal:AbortSignal.timeout(20000)});
    if (res.status!==200 || /noindex|\bnone\b/i.test(res.headers.get('x-robots-tag')||'')) {
        throw Error('Unexpected HTTP response for '+url+' ('+res.status+')');
    }
    return res.text();
}

async function liveState() {
    const response = await get(origin+'/'+state+'?deploy='+Date.now());
    return manifest(JSON.parse(response));
}

function save(urls) {
    if (!urls.length) {
        if (existsSync(queue)) unlinkSync(queue);
        return;
    }
    writeFileSync(queue+'.tmp',JSON.stringify(urls));
    renameSync(queue+'.tmp',queue);
}

export async function notify(urls, key, request=fetch) {
    if (!urls.length) return;
    if (!/^[0-9a-f]{32}$/.test(key) || !urls.every(valid) || urls.length>10000) throw Error('Invalid IndexNow batch');
    const result = await request('https://api.indexnow.org/indexnow',{
        method:'POST', redirect:'error', signal:AbortSignal.timeout(25000),
        headers:{'Content-Type':'application/json; charset=utf-8'},
        body:JSON.stringify({host:'securebit.chat',key,keyLocation:site+'/'+key+'.txt',urlList:urls})
    });
    if (![200,202].includes(result.status)) throw Error('IndexNow HTTP '+result.status);
    console.log('IndexNow HTTP '+result.status+' for '+urls.length+' URL(s)');
}

export async function deploy({retry=false,preview=false}={}) {
    if (!retry && !preview) run('npm',['run','build']);
    const keys = readdirSync('.').filter(f=>/^[a-f0-9]{32}\.txt$/.test(f));
    if (keys.length!==1 || read(keys[0]).trim()!==keys[0].slice(0,-4)) throw Error('Missing public verification file');
    const key=keys[0].slice(0,-4);
    const current=manifest(JSON.parse(read(state)));
    const locations=[...read('sitemap.xml').matchAll(/<loc>([^<]+)<\/loc>/g)].map(m=>m[1]);
    if (new Set(locations).size!==current.size || locations.some(url=>!current.has(url))) throw Error('Sitemap and state disagree');
    if (!retry) for (const url of locations) {
        verifyPage(url,read('.'+new URL(url).pathname+'index.html'),current);
    }
    const pending=existsSync(queue)?JSON.parse(read(queue)):[];
    const previous=await liveState();
    const urls=changed(retry?current:previous,current,pending);
    console.log('IndexNow candidates:',urls.length,urls.join(' '));
    const expected=new Map(urls.map(url=>[url,verifyPage(url,read('.'+new URL(url).pathname+'index.html'))]));
    if (preview || (retry && !urls.length)) return;
    if (!retry) run('fly',['deploy','--app','securebit-chat','--remote-only','--yes']);
    save(urls);
    try {
        for (let attempt=0;;attempt++) {
            try {
                const deployed=await liveState();
                if (deployed.size!==current.size || changed(deployed,current).length) throw Error('Fly has a different sitemap state');
                if ((await get(site+'/'+keys[0])).trim()!==key) throw Error('Verification file mismatch');
                for (const url of urls) {
                    if (verifyPage(url,await get(url))!==expected.get(url)) throw Error('Public content mismatch: '+url);
                }
                break;
            } catch(error) {
                if (attempt>=3) throw error;
                await sleep(3000*(attempt+1));
            }
        }
        await notify(urls,key);
        save([]);
    } catch(error) {
        console.error('Post-deploy verification or submission failed. Check the live release, then run npm run indexnow:retry.');
        throw error;
    }
}

if (process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href) {
    const args=process.argv.slice(2);
    if (args.length>1 || args.some(arg=>!['--retry','--preview'].includes(arg))) throw Error('Unknown option');
    await deploy({retry:args.includes('--retry'),preview:args.includes('--preview')});
}

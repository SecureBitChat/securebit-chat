const {endpoint}=require('./ui.cjs');
const puppeteer=require('puppeteer-core');
const assert=require('node:assert/strict');
let stage='setup';
async function click(page,selector){
    await page.waitForSelector(selector+':enabled');
    await page.$eval(selector,e=>e.click());
}
async function fill(page,selector,text){
    await page.waitForSelector(selector);
    await page.$eval(selector,(e,v)=>{
        Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(e,v);
        e.dispatchEvent(new Event('input',{bubbles:true}));
    },text);
}
async function pair(a,b){
    await a.create();
    await b.join(await a.value('descriptor'));
    await a.fill('answer',await b.value('descriptor'));
    await a.click('apply');
    assert.ok(await a.value('sas')===await b.value('sas'));
    for(const n of [a,b])await n.click('confirm');
    for(const n of [a,b])await n.wait('add-participant');
}
(async()=>{
    const media=process.argv.includes('--media');
    const browsers=[];
    const launch=()=>puppeteer.launch({headless:true,executablePath:process.env.CHROME||
        '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
        args:['--use-fake-device-for-media-stream','--use-fake-ui-for-media-stream','--disable-background-networking','--disable-features=WebRtcHideLocalIpsWithMdns',
            '--disable-background-timer-throttling','--disable-renderer-backgrounding']});
    const nodes=[];
    try{
        for(let i=0;i<3;i++){
            if(!i||media)browsers.push(await launch());
            const node=await endpoint(browsers.at(-1));
            node.page.setDefaultTimeout(35000);
            nodes.push(node);
        }
        const [a,b,c]=nodes;
        stage='pair AB';await pair(a,b);
        stage='first peer';
        const first=await a.page.$eval('[data-chat-id]',e=>e.dataset.chatId);
        const link=await a.page.$eval('#sb3-add-participant',e=>e.dataset.link);
        await a.click('new-chat');stage='pair AC';await pair(a,c);
        stage='group create';
        await a.page.$eval('[data-chat-id="'+first+'"]',e=>e.click());
        await a.wait('add-participant');
        assert.equal(await a.page.$eval('#sb3-add-participant',e=>e.title),'Add participant');
        await a.click('add-participant');
        await a.page.waitForSelector('[data-group-peer]:disabled');
        assert.equal(await a.page.$eval('[data-group-peer]:disabled',e=>e.dataset.groupPeer),link);
        await fill(a.page,'#group-name','TestGroup');
        assert.equal(await a.page.$$eval('[data-group-peer]',els=>{els.forEach(e=>e.click());return els.length}),2);
        await click(a.page,'#group-create');
        stage='invite';
        for(const n of [b,c]){
            await n.page.bringToFront();
            await n.page.waitForSelector('#group-accept:enabled');
            assert.equal(await n.page.$('#sb3-chat[open]'),null);
            await n.page.click('#group-accept');
        }
        stage='group SAS';
        const codes=await Promise.all(nodes.map(async({page})=>{
            await page.waitForSelector('#group-sas');
            return page.$eval('#group-sas',e=>e.textContent);
        }));
        assert.ok(new Set(codes).size===1&&/^\d{7}$/.test(codes[0]));
        for(const n of nodes)await click(n.page,'#group-confirm');
        stage='mesh';
        for(const n of nodes)await n.page.waitForFunction(()=>window.testRoutes?.filter(x=>x.readyState==='open'&&x.label==='SB3').length===2,{polling:100,timeout:45000});
        stage='messages';
        for(const n of nodes){
            const text=crypto.randomUUID();
            await fill(n.page,'#group-text',text);
            await click(n.page,'#group-send');
            await Promise.all(nodes.map(({page})=>page.waitForFunction(v=>document.body.textContent.includes(v),{polling:100},text)));
            await n.page.waitForSelector('[data-group-confirmed="2"]');
        }
        console.log('PASS three UI clients, matching group SAS, automatic SB3 mesh, all directions');
        if(media)for(const video of [false,true]){
            stage=video?'video':'voice';
            await click(a.page,'#group-call-'+stage);
            for(const n of [b,c])await click(n.page,'#group-join-call');
            stage+=' media';
            await Promise.all(nodes.map(({page})=>page.waitForFunction(async withVideo=>{
                const legs=window.testConnections.filter(pc=>pc.connectionState==='connected'&&pc.getSenders().length);
                if(legs.length!==2)return false;
                for(const pc of legs){
                    const trans=pc.getTransceivers();
                    if(trans.length!==(withVideo?2:1)||!trans.every(t=>t.sender.transform && t.receiver.transform &&
                        t.sender.track?.enabled && t.receiver.track.enabled))return false;
                    const reports=[...(await pc.getStats()).values()].filter(s=>s.type==='inbound-rtp');
                    if(!reports.some(s=>s.kind==='audio' && s.totalSamplesReceived>0))return false;
                    if(withVideo&&!reports.some(s=>s.kind==='video'&&s.framesDecoded>2))return false;
                }
                return true;
            },{polling:350,timeout:35000},video)));
            for (const kind of video ? ['audio','video'] : ['audio']){
                const selector=kind==='audio'?'#group-toggle-mic':'#group-toggle-camera';
                for(const enabled of [false,true]){
                    await click(a.page,selector);
                    await a.page.waitForFunction((kind,enabled)=>{
                        const senders=window.testConnections.filter(pc=>pc.connectionState==='connected')
                            .flatMap(pc=>pc.getSenders()).filter(s=>s.track?.kind===kind);
                        return senders.length===2 && senders.every(s=>s.transform && s.track.enabled===enabled);
                    },{timeout:4000},kind,enabled);
                }
            }
            console.log('PASS',stage,'all six directions');
            for(const n of [c,b,a])if(await n.page.$('#group-leave-call'))await click(n.page,'#group-leave-call');
            for(const n of nodes)await n.page.waitForFunction(()=>window.testConnections.every(pc=>!pc.getSenders().length||pc.connectionState==='closed'),{polling:100,timeout:6000});
        }
    }catch(e){
        for(const node of nodes)console.error(await node.page.evaluate(()=>[!!document.querySelector('#group-join-call'),!!document.querySelector('#group-leave-call'),window.testConnections.map(pc=>[pc.connectionState,pc.getSenders().length,pc.getSenders().every(s=>s.transform&&s.track?.enabled)])]));
        console.error(stage,e.name,e.stack?.match(/group-ui.cjs:\d+/g));
        process.exitCode=1;
    }finally{await Promise.all(browsers.map(browser=>browser.close()))}
})();

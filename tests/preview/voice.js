import { startTurnCredentialRefresh } from '../../src/network/turnCredentials.js';
const $ = id => document.getElementById(id);
const audio = document.querySelector('audio');
const status = message => { $('status').textContent = message; };
const servers = [{urls:'stun:stun.cloudflare.com:3478'}];
let manager, caller, ended = false, ringing = false;
async function finish(message) {
    if (ended) return;
    ended = true;
    for (const el of document.querySelectorAll('input,button,textarea,output')) {
        el.disabled=true;
        el.value='';
    }
    status(message);
    audio.srcObject=null;
    if (manager?.callState.active) await manager.endCall().catch(()=>{});
    await manager?.disconnect();
}
const action = fn => async () => {
    try {await fn();} catch { await finish('Сеанс закрито. Оновіть сторінку та повторіть перевірку.'); }
};
async function start(outgoing) {
    $('offer').disabled=$('join').disabled=true;
    caller=outgoing;
    const relayOnly=$('relay').checked;
    $('relay').disabled=true;
    status('Перевіряємо мережу…');
    const authorized=await startTurnCredentialRefresh({getList:()=>servers,deviceAccess:true});
    if(relayOnly && !authorized)return finish('TURN недоступний. Пряме з’єднання заборонено.');
    const noop=()=>{};
    manager=new window.EnhancedSecureWebRTCManager(noop,noop,noop,code=>{
        if(!code||ended)return;
        $('sas').value=code;
        $('confirm').disabled=false;
        status('Звірте код із співрозмовником.');
    }, noop, noop, {webrtc:{sframeAudio:true,relayOnly,iceServers:servers}});
    manager.addCallStateListener(s=>{
        if(ended)return;
        if(s.phase==='idle')return finish(s.error?'Захищений виклик недоступний.':'Виклик завершено.');
        if(!s.sframe)return finish('Несумісний дзвінок.');
        ringing=s.phase==='incoming';
        $('call').disabled=!ringing;
        $('mute').disabled=s.phase!=='active';
        const stream=manager.getRemoteMediaStream();
        if(audio.srcObject!==stream)audio.srcObject=stream;
        if(s.phase==='active'){
            audio.play().catch(()=>{$('resume').hidden=false;});
            status('SFrame · Обидва напрямки перевірено');
        } else status(ringing?'Вхідний захищений дзвінок':'Перевіряємо захищене з’єднання…');
    });
    const result=outgoing?await manager.createSecureOffer():
        await manager.createSecureAnswer({t:'offer',sbq2:$('remote').value.trim()});
    if(!result.sbq2)throw Error();
    $('local').value=result.sbq2;
    $('finish').disabled=!outgoing;
    status('Передайте код підключення співрозмовнику.');
}
$('offer').onclick=action(()=>start(true));
$('join').onclick=action(()=>start(false));
$('finish').onclick=action(async()=>{
    $('finish').disabled=true;
    await manager.handleSecureAnswer({t:'answer',sbq2:$('remote').value.trim()});
});
$('confirm').onclick=action(async()=>{
    $('confirm').disabled=true;
    manager.confirmVerification($('code').value);
    const end=Date.now()+18000;
    while(!ended && (!manager.isVerified || !manager._ratchet?.canEncrypt)){
        if(Date.now()>end)throw Error();
        await new Promise(r=>setTimeout(r,100));
    }
    if(ended||ringing||manager.callState.active)return;
    $('call').disabled=!caller;
    status(caller?'Можна почати захищений виклик':'Очікуємо виклик');
});
$('call').onclick=action(async()=>{
    $('call').disabled=true;
    if(caller)await manager.startCall(false);
    else if(ringing)await manager.acceptCall();
});
$('mute').onclick=()=>{manager.toggleMic();$('mute').textContent=manager.callState.micEnabled?'Вимкнути мікрофон':'Увімкнути мікрофон';};
$('resume').onclick=action(async()=>{await audio.play();$('resume').hidden=true;});
$('end').onclick=()=>finish('Виклик завершено.');

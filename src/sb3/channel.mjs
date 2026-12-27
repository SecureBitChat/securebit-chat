// One persistent receiver per ordered data channel. The caller owns the PC.
export function bindChannel(peer, pc, channel, role) {
    let closed=false, waiting, next=1, sent=0, started=false, session;
    const events=new EventTarget();
    const inbox=[];
    const listeners=[];
    const guard=ok=>{if(!ok)throw Error('SB3 channel rejected')};
    function listen(obj,event,fn) {
        obj.addEventListener(event,fn);
        listeners.push(()=>obj.removeEventListener(event,fn));
    }
    function close() {
        if(closed)return;
        closed=true;
        events.dispatchEvent(new Event('close'));
        for(const unbind of listeners)unbind();
        peer.close();
        session=null;
        inbox.length=0;
        waiting?.reject(Error('SB3 channel closed'));
        waiting=null;
        channel.close();
    }
    function check() {
        if(closed || channel.readyState!=='open' || pc.connectionState!=='connected'){
            close();
            throw Error('SB3 transport closed');
        }
    }
    function receive({data}) {
        try {
            guard(!closed && inbox.length<(session?128:8));
            if(next<=4){
                guard(data instanceof ArrayBuffer && data.byteLength===[0,4390,1572,4727,52][next]);
                data=new Uint8Array(data);
                guard(data[0]===3 && data[1]===1 && data[2]===next && data[3]===1-role);
                guard(sent>=next-1);
                next++;
            } else {
                guard(sent===4 && typeof data==='string' && data.length<=65536);
                data=JSON.parse(data);
                guard(typeof data.header==='string' && typeof data.ciphertext==='string');
            }
            if(waiting){
                const pending=waiting;
                waiting=null;
                pending.resolve(data);
            } else inbox.push(data);
        } catch {close();}
    }
    function read() {
        check();
        guard(!waiting);
        if(inbox.length)return Promise.resolve(inbox.shift());
        return new Promise((resolve,reject)=>{waiting={resolve,reject}});
    }
    function write(frame) {
        check();
        channel.send(frame);
        sent++;
    }
    try {
        guard(channel.label==='SB3' && channel.ordered && channel.maxRetransmits==null &&
            channel.maxPacketLifeTime==null && ['connecting','open'].includes(channel.readyState));
        guard(!peer.signal.aborted);
        listen(peer.signal,'abort',close);
        listen(pc,'datachannel',event=>{
            if(event.channel!==channel){
                event.channel.close();
                close();
            }
        });
        channel.binaryType='arraybuffer';
        listen(channel,'message',receive);
        for(const event of ['close','closing','error'])listen(channel,event,close);
        listen(pc,'connectionstatechange',()=>{
            if(started && pc.connectionState!=='connected')close();
        });
    } catch(e){close();throw e;}
    return Object.freeze({
        close,
        addEventListener:events.addEventListener.bind(events),
        removeEventListener:events.removeEventListener.bind(events),
        get bufferedAmount(){return channel.bufferedAmount || 0},
        async begin() {
            try {
                check();
                guard(!started);
                started=true;
                write(await peer.hello(pc));
                write(await peer.receiveHello(await read()));
                write(await peer.receiveKem(await read()));
                const proof=await read();
                const before=performance.now();
                const code=await peer.receiveProof(proof);
                check();
                return {code,ms:performance.now()-before};
            } catch(e){close();throw e;}
        },
        async confirm(code) {
            try {
                check();
                write(await peer.confirm(code));
                session=await peer.finish(await read());
                check();
                return session;
            } catch(e){close();throw e;}
        },
        async send(text) {
            check();
            guard(session);
            const packet=await session.encrypt(text);
            check();
            channel.send(JSON.stringify(packet));
        },
        async readMessage() {
            check();
            guard(session);
            const data=await read();
            const text=await session.decrypt(data.header,data.ciphertext);
            check();
            return text;
        }
    });
}

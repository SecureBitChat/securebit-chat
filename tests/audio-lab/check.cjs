const pp = require('puppeteer-core');
const assert = require('node:assert/strict');
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
const options = {
    executablePath: process.env.CHROME || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    headless: true,
    args: [
        '--use-fake-device-for-media-stream',
        '--use-fake-ui-for-media-stream',
        '--autoplay-policy=no-user-gesture-required',
    ],
};
async function measure(page, side) {
    return page.evaluate(async (side) => {
        const pc = window.pcs[side];
        const stats = [...(await pc.getStats()).values()];
        const rx = stats.find((s) => s.type === 'inbound-rtp');
        const tx = stats.find((s) => s.type === 'outbound-rtp');
        const path = stats.find((s) => s.type === 'candidate-pair' && s.nominated);
        const ms = (sec) => Math.round(sec * 10000) / 10;
        return {
            codec: stats.find((s) => s.id === tx?.codecId)?.mimeType,
            packets: rx?.packetsReceived,
            lost: rx?.packetsLost,
            bytes: tx?.bytesSent,
            energy: rx?.totalAudioEnergy,
            samples: rx?.totalSamplesReceived,
            jitterMs: ms(rx?.jitter),
            bufferMs: ms(rx?.jitterBufferDelay / rx?.jitterBufferEmittedCount),
            rttMs: ms(path?.currentRoundTripTime),
        };
    }, side);
}
async function baseline(browser) {
    const p = await browser.newPage();
    await p.goto('http://127.0.0.1:' + server.address().port);
    await p.evaluate(async () => {
        const [a, b] = (window.pcs = [new RTCPeerConnection(), new RTCPeerConnection()]);
        for (const pc of pcs) {
            const s = await navigator.mediaDevices.getUserMedia({ audio: true });
            pc.addTrack(s.getAudioTracks()[0], s);
            pc.ontrack = (e) => {
                const audio = document.createElement('audio');
                document.body.append(audio);
                audio.srcObject = new MediaStream([e.track]);
                audio.play();
            };
        }
        for (const [x, y] of [
            [a, b],
            [b, a],
        ]) {
            await x.setLocalDescription();
            while (x.iceGatheringState !== 'complete') await new Promise((r) => setTimeout(r, 30));
            await y.setRemoteDescription(x.localDescription);
        }
    });
    await sleep(6000);
    for (const i of [0, 1]) console.log('baseline', i, await measure(p, i));
    await p.close();
}
const server = require('./server.cjs');
server.listen(0, '127.0.0.1', async () => {
    let browser;
    try {
        browser = await pp.launch(options);
        console.log(await browser.version());
        if (process.argv.includes('--baseline')) await baseline(browser);
        await unsupported(browser);
        await enhanced(browser, 'hangup');
        await enhanced(browser, 'interrupt');
        await enhanced(browser, 'wrong-key');
        await enhanced(browser, 'bad-resume');
    } catch (e) {
        console.error(e);
        process.exitCode = 1;
    } finally {
        await browser?.close();
        server.close();
    }
});
async function unsupported(browser) {
    const p = await browser.newPage();
    await p.evaluateOnNewDocument(() => {
        window.RTCRtpScriptTransform = undefined;
    });
    await p.goto('http://127.0.0.1:' + server.address().port);
    assert(
        await p.evaluate(() => ['call', 'offer', 'join'].every((id) => document.getElementById(id).disabled)),
    );
    console.log('missing API blocked');
    await p.close();
}
async function enhanced(browser, scenario) {
    const url = 'http://127.0.0.1:' + server.address().port;
    // Each peer needs a foreground window, as on two unlocked phones.
    const a = await browser.newPage();
    const client = await browser.target().createCDPSession();
    const urlB = 'about:blank#second-peer';
    await client.send('Target.createTarget', { url: urlB, newWindow: true });
    const b = await (await browser.waitForTarget((t) => t.url() === urlB)).page();
    await client.detach();
    for (const p of [a, b]) {
        p.on('console', (m) => {
            if (m.type() === 'error') console.log(m.text().slice(0, 220));
        });
        p.on('pageerror', (e) => console.error(e.message));
        await p.evaluateOnNewDocument(() => {
            window.pcs = [];
            window.RTCPeerConnection = class extends RTCPeerConnection {
                constructor(...args) {
                    super(...args);
                    window.pcs.push(this);
                }
            };
        });
        if (scenario === 'wrong-key' && p === b)
            await p.evaluateOnNewDocument(() => {
                const Real = RTCRtpScriptTransform;
                window.RTCRtpScriptTransform = class extends Real {
                    constructor(worker, options) {
                        if (options.usage === 'decrypt') options.base[0] ^= 1;
                        super(worker, options);
                    }
                };
            });
        if (scenario === 'bad-resume' && p === b)
            await p.evaluateOnNewDocument(() => {
                window.Worker = class extends Worker {
                    postMessage(message, ...args) {
                        // Simulate a peer using a different authenticated recovery context.
                        super.postMessage(
                            typeof message === 'string' ? message + '-invalid' : message,
                            ...args,
                        );
                    }
                };
            });
        await p.goto(url);
    }
    const wait = async (p, selector) => {
        await p.waitForFunction(selector + ' || document.querySelector("#end").disabled', {
            timeout: 15000,
            polling: 100,
        });
        assert.equal(await p.$eval('#end', (n) => n.disabled), false, selector);
    };
    const send = async (x, y, btn) => {
        await wait(x, 'document.querySelector("#local").value');
        const value = await x.$eval('#local', (n) => n.value);
        await y.$eval('#remote', (n, v) => (n.value = v), value);
        await y.$eval(btn, (n) => n.click());
    };
    await a.$eval('#offer', (n) => n.click());
    await send(a, b, '#join');
    await send(b, a, '#finish');
    for (const p of [a, b]) await wait(p, 'document.querySelector("#sas").value');
    const code = await a.$eval('#sas', (n) => n.value);
    assert.equal(code, await b.$eval('#sas', (n) => n.value));
    console.log('SAS matches');
    for (const p of [a, b]) {
        await p.$eval('#code', (n, v) => (n.value = v), code);
        await p.$eval('#confirm', (n) => n.click());
    }
    for (const p of [a, b]) {
        await wait(p, '!document.querySelector("#call").disabled');
        await p.$eval('#call', (n) => n.click());
    }
    if (scenario === 'wrong-key') {
        await wait(a, 'pcs[1]?.connectionState==="connected"');
        await sleep(1600);
        assert((await measure(a, 1)).packets > 0);
        assert(
            await b.evaluate(
                () =>
                    document.querySelector('audio').srcObject === null &&
                    !document.querySelector('#end').disabled &&
                    pcs[1].connectionState === 'connected',
            ),
        );
        assert((await measure(b, 1)).packets > 0);
        assert(!(await measure(b, 1)).energy);
        console.log('wrong key blocked despite received RTP');
        for (const p of [a, b]) {
            assert(
                await p.evaluate(
                    () =>
                        pcs[1].getSenders()[0].track.enabled === false &&
                        document.querySelector('audio').srcObject === null,
                ),
            );
        }
        await Promise.all(
            [a, b].map((p) =>
                p.waitForFunction('document.querySelector("#end").disabled', {
                    timeout: 15000,
                    polling: 100,
                }),
            ),
        );
        console.log('wrong-key automatic shutdown OK');
    } else {
        for (const p of [a, b])
            await wait(p, 'document.querySelector("#status").textContent.startsWith("SFrame")');
        if (scenario === 'bad-resume') {
            for (const p of [a, b])
                await p.evaluate(() => {
                    window.reopened = false;
                    addEventListener('audio-lab-state', (e) => {
                        if (e.detail === 'voice enabled') window.reopened = true;
                    });
                });
            await a.evaluate(() => {
                Object.defineProperty(document, 'hidden', { configurable: true, value: true });
                document.dispatchEvent(new Event('visibilitychange'));
            });
            for (const p of [a, b]) await wait(p, 'document.querySelector("#mute").disabled');
            await a.evaluate(() => {
                delete document.hidden;
                document.dispatchEvent(new Event('visibilitychange'));
            });
            await sleep(1700);
            for (const p of [a, b])
                assert(
                    await p.evaluate(
                        () =>
                            !pcs[1].getSenders()[0].track.enabled &&
                            !document.querySelector('audio').srcObject &&
                            !document.querySelector('#end').disabled,
                    ),
                );
            await Promise.all(
                [a, b].map((p) =>
                    p.waitForFunction('document.querySelector("#end").disabled', {
                        timeout: 36000,
                        polling: 100,
                    }),
                ),
            );
            for (const p of [a, b]) assert.equal(await p.evaluate(() => window.reopened), false);
            console.log('Invalid recovery metadata kept both microphones blocked until automatic shutdown');
        } else {
            await sleep(6000);
            for (const p of [a, b]) {
                const metrics = await measure(p, 1);
                console.log('enhanced', metrics);
                assert(metrics.energy > 0 && metrics.samples > 0);
            }
            await a.$eval('#mute', (n) => n.click());
            await sleep(600);
            const energy = (await measure(b, 1)).energy;
            await sleep(800);
            assert((await measure(b, 1)).energy - energy < 0.001);
            await a.$eval('#mute', (n) => n.click());
            await sleep(1300);
            assert((await measure(b, 1)).energy > energy + 0.01);
            if (scenario === 'interrupt') {
                await a.$eval('#mute', (n) => n.click());
                for (const index of [0, 1]) {
                    await a.evaluate((index) => {
                        const pc = pcs[index];
                        Object.defineProperty(pc, 'iceConnectionState', {
                            value: 'disconnected',
                            configurable: true,
                        });
                        pc.dispatchEvent(new Event('iceconnectionstatechange'));
                    }, index);
                    for (const p of [a, b])
                        await p.waitForFunction(
                            'document.querySelector("#mute").disabled && !pcs[1].getSenders()[0].track.enabled && !document.querySelector("audio").srcObject',
                            { timeout: 5000, polling: 100 },
                        );
                    await a.evaluate((index) => {
                        delete pcs[index].iceConnectionState;
                        pcs[index].dispatchEvent(new Event('iceconnectionstatechange'));
                    }, index);
                    for (const p of [a, b]) await wait(p, '!document.querySelector("#mute").disabled');
                    assert.equal(await a.evaluate(() => pcs[1].getSenders()[0].track.enabled), false);
                }
                const oldIce = await a.evaluate(
                    () => pcs[1].localDescription.sdp.match(/a=ice-ufrag:(\S+)/)[1],
                );
                await a.evaluate(() => {
                    const pc = pcs[1];
                    Object.defineProperty(pc, 'iceConnectionState', { value: 'failed', configurable: true });
                    pc.dispatchEvent(new Event('iceconnectionstatechange'));
                    setTimeout(() => {
                        delete pc.iceConnectionState;
                        pc.dispatchEvent(new Event('iceconnectionstatechange'));
                    }, 250);
                });
                for (const p of [a, b]) await wait(p, '!document.querySelector("#mute").disabled');
                assert.notEqual(
                    await a.evaluate(() => pcs[1].localDescription.sdp.match(/a=ice-ufrag:(\S+)/)[1]),
                    oldIce,
                );
                console.log('Media ICE restart OK');
                await a.$eval('#mute', (n) => n.click());
                const before = (await measure(b, 1)).energy;
                await sleep(1300);
                assert((await measure(b, 1)).energy > before + 0.01);
                console.log('Both transports recovered, mute preserved and audio returned');
                await a.$eval('#end', (n) => n.click());
            } else await a.$eval('#end', (n) => n.click());
        }
    }
    await b.waitForFunction('document.querySelector("#end").disabled', { timeout: 10000, polling: 100 });
    for (const p of [a, b])
        assert(
            await p.evaluate(
                () =>
                    pcs.length === 2 &&
                    pcs.every((pc) => pc.connectionState === 'closed') &&
                    document.querySelector('audio').srcObject === null,
            ),
        );
    console.log(scenario, 'closed without fallback');
    for (const p of [a, b]) await p.close();
}

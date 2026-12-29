// Non-trickle SDP. One unreachable TURN transport can keep gathering open
// long after other allocations succeeded. Wait for alternatives to settle.
export async function gatherMedia(link, relayOnly, guard, now = () => performance.now(),
    wait = () => new Promise(resolve => setTimeout(resolve, 50))) {
    const renegotiating = !!link.currentLocalDescription;
    await link.setLocalDescription();
    const config = link.getConfiguration();
    // Never cut short the search for a relay when one is configured.
    const stunOnly = !relayOnly && config.iceTransportPolicy === 'all' &&
        config.iceServers?.length > 0 && config.iceServers.every(server =>
            [server.urls].flat().every(url => /^stuns?:/i.test(url)));
    const start = now();
    let changed = start, previous = '', awaitingGather = renegotiating;
    while (true) {
        guard();
        const description = link.localDescription.toJSON();
        const lines = description.sdp.match(/^a=candidate:.*$/gm) || [];
        const relay = line => / typ relay(?: |$)/.test(line);
        if (relayOnly && (link.getConfiguration().iceTransportPolicy !== 'relay' || !lines.every(relay)))
            throw Error('Relay required');
        const time = now();
        const current = lines.join('\n');
        if (current !== previous) {
            previous = current;
            changed = time;
        }
        // Chrome may still report the previous round as complete while the
        // new local SDP is empty. Never publish an empty or stale candidate list.
        if (link.iceGatheringState !== 'complete') awaitingGather = false;
        else if (awaitingGather && !lines.length && time - start < 1000) {
            await wait();
            continue;
        } else {
            if (!lines.length) throw Error('No media candidates');
            return description;
        }
        if (time - start >= 2500 && time - changed >= 750) {
            if (lines.some(relay)) return description;
            if (stunOnly && lines.some(line => / typ srflx(?: |$)/.test(line))) return description;
        }
        await wait();
    }
}

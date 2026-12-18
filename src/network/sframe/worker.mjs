import { context } from './sframe.mjs';
// Both directions switch AAD without ever resetting their key or counter.
let epoch = '',
    metadata = new Uint8Array(),
    received = 0;
self.onmessage = ({ data }) => {
    epoch = data;
    if (data !== null) metadata = new TextEncoder().encode(data);
    received = 0;
};
self.onrtctransform = async (event) => {
    const { options, readable, writable } = event.transformer;
    const { base, kid, usage } = options;
    try {
        const process = await context(base, kid, usage);
        base.fill(0);

        const pipe = readable
            .pipeThrough(
                new TransformStream({
                    async transform(frame, controller) {
                        const current = epoch;
                        // During a hold only the disabled sender continues sending encrypted silence.
                        if (current === null && usage === 'decrypt') return;
                        const result = await process(frame.data, metadata);
                        if (current !== epoch) return;
                        if (!result) return;
                        frame.data = result;
                        controller.enqueue(frame);
                        if (usage === 'decrypt') {
                            if (++received === 1) postMessage({ type: 'authenticated', epoch });
                            else if (received % 100 === 0) postMessage({ type: 'alive', epoch });
                        }
                    },
                }),
            )
            .pipeTo(writable);
        postMessage(usage);
        await pipe;
    } finally {
        base.fill(0);
        postMessage('closed');
    }
};

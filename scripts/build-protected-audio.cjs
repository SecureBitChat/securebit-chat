// Isolated preview. Leave the checked-in public dist/ and website alone.
const { buildSync } = require('esbuild');
const fs = require('node:fs');
const path = require('node:path');
const root = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'securebit-audio-'));
buildSync({
    entryPoints: {
        app: 'src/app.jsx',
        'app-boot': 'src/scripts/app-boot.js',
        'qr-local': 'src/scripts/qr-local.js',
        'sframe-worker': 'src/network/sframe/worker.mjs',
    },
    outdir: path.join(root, 'dist'),
    define: { __SB_SFRAME_AUDIO__: 'true' },
    bundle: true, format: 'esm', minify: true,
});
console.log('Protected audio JS preview:', root);

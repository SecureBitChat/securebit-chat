const fs = require('node:fs');
const path = require('node:path');
const bundle = require('esbuild').buildSync({
    entryPoints: [path.join(__dirname, 'app.mjs')],
    bundle: true,
    write: false,
    platform: 'browser',
}).outputFiles[0].contents;
const routes = new Map([['/lab.js', bundle]]);
for (const name of ['index.html', 'worker.mjs', 'sframe.mjs']) {
    routes.set(name === 'index.html' ? '/' : '/' + name, fs.readFileSync(path.join(__dirname, name)));
}
const server = (module.exports = require('node:http').createServer((req, res) => {
    if (req.headers.host !== '127.0.0.1:' + server.address().port || !routes.has(req.url)) {
        res.writeHead(404);
        return res.end();
    }
    res.setHeader('Content-Type', req.url === '/' ? 'text/html; charset=utf-8' : 'text/javascript');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader(
        'Content-Security-Policy',
        "default-src 'none'; script-src 'self'; worker-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
    );
    res.end(routes.get(req.url));
}));
if (require.main === module)
    server.listen(0, '127.0.0.1', () => console.log('http://127.0.0.1:' + server.address().port));

// Overlay a verified static release in a fresh private staging directory.
// Keep the access code outside the Docker build context and out of URLs.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { buildSync } = require('esbuild');
const base = path.resolve(process.argv[2]);
const tmp = fs.mkdtempSync('/private/tmp/sb-voice-');
const out = path.join(tmp, 'release');
fs.cpSync(base, out, { recursive: true });
const lab = path.join(out, 'private-audio');
fs.mkdirSync(lab);
const code = crypto.randomBytes(32).toString('hex');
const expires = Date.now() + 3 * 3600000;
fs.writeFileSync(path.join(tmp, 'invite'), code, { mode: 0o600 });
const digest = crypto.createHash('sha256').update(code).digest('hex');
for (const name of ['app', 'worker']) {
    const contents = fs
        .readFileSync(path.join(__dirname, name + '.mjs'), 'utf8')
        .replace("'/worker.mjs'", "'/audio-lab/worker.js'");
    if (name === 'app' && !contents.includes("'/audio-lab/worker.js'")) throw Error('Missing worker route');
    buildSync({
        stdin: { contents, resolveDir: __dirname },
        bundle: true,
        minify: true,
        platform: 'browser',
        format: 'esm',
        outfile: path.join(lab, name + '.js'),
    });
}
const relay = process.env.LAB_TURN === '1';
const html = fs
    .readFileSync(path.join(__dirname, 'index.html'), 'utf8')
    .replace('Лише для локальних тестів.', 'Закритий тест із мікрофоном. Використовуйте навушники.')
    .replace('<b>SecureBit', `<body data-ice="${relay ? 'relay' : 'stun'}"><b>SecureBit`)
    .replace('Обміняйтеся запрошенням', (relay ? 'Лише через TURN. ' :
        'Прямий зв’язок через STUN Cloudflare і Google. Співрозмовник може бачити вашу IP-адресу. ') +
        'Обміняйтеся запрошенням')
    .replace('src="/lab.js"', 'type="module" src="/audio-lab/app.js"');
fs.writeFileSync(path.join(lab, 'index.html'), html);
fs.writeFileSync(
    path.join(lab, 'login.html'),
    `<!doctype html><html lang="ru"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>SecureBit · Закрытая проверка</title>
<style>body{font:16px system-ui;background:#101012;color:#eee;margin:15vh auto;max-width:420px;padding:20px}button,input{font:inherit;padding:12px;box-sizing:border-box;width:100%;border-radius:10px;border:none;margin:8px 0}button{background:#f0892a}</style>
<h1>SecureBit</h1><p>Закрытый тест защищённого аудио</p>
<form action="/audio-lab/unlock" method="post" autocomplete="off">
<label>Код доступа<input type="password" name="code" required maxlength="64" autocomplete="off"></label>
<button>Войти</button></form></html>`,
);
fs.writeFileSync(
    path.join(out, 'voice-auth.js'),
    `import crypto from 'crypto';
function valid(value) {
    return Date.now() < ${expires} && /^[a-f0-9]{64}$/.test(value) &&
        crypto.createHash('sha256').update(value).digest('hex') === '${digest}';
}
function allowed(r) {
    if ((r.variables.host !== 'securebit-chat.fly.dev' && r.variables.host !== 'securebit.chat')) return '0';
    if (r.uri === '/audio-lab/login.html' || r.uri === '/audio-lab/unlock') return '1';
    return valid(r.variables.cookie_sbvoice || '') ? '1' : '0';
}
function unlock(r) {
    if((r.variables.host !== 'securebit-chat.fly.dev' && r.variables.host !== 'securebit.chat') || r.method !== 'POST' || r.headersIn.Origin !== 'https://' + r.variables.host) return r.return(403);
    const match = /^code=([a-f0-9]{64})$/.exec(r.requestText || '');
    if (!match || !valid(match[1])) return r.return(403);
    r.headersOut['Set-Cookie']='sbvoice='+match[1]+'; Path=/audio-lab/; Max-Age=10800; Secure; HttpOnly; SameSite=Strict';
    r.return(303,'/audio-lab/');
}
export default {allowed,unlock};
`,
);
const nginx = fs.readFileSync(path.join(base, 'deploy/nginx.conf'), 'utf8');
const insert = '        server_name _;';
if (!nginx.includes(insert)) throw Error('Unexpected server layout');
fs.writeFileSync(
    path.join(out, 'voice.conf'),
    nginx
        .replace(
            '    js_path',
            `    js_import voice from /etc/nginx/njs/voice-auth.js;
    js_set $voice_ok voice.allowed;
    js_path`,
        )
        .replace(
            insert,
            insert +
                `
        location ^~ /audio-lab/ {
            if ($voice_ok != 1) { return 403; }
            root /opt;
            access_log off;
            client_max_body_size 1k;
            add_header Cache-Control "private, no-store" always;
            add_header X-Robots-Tag "noindex, nofollow, noarchive" always;
            add_header Referrer-Policy "same-origin" always;
            add_header X-Content-Type-Options "nosniff" always;
            add_header Permissions-Policy "camera=(), microphone=(self)" always;
            add_header Content-Security-Policy "default-src 'none'; connect-src 'self'; script-src 'self'; worker-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'" always;
            location = /audio-lab/unlock { js_content voice.unlock; }
        }
`,
        ),
);
const docker = fs.readFileSync(path.join(base, 'Dockerfile'), 'utf8');
fs.writeFileSync(
    path.join(out, 'Dockerfile'),
    docker.replace(
        'COPY . /usr/share/nginx/html',
        `COPY . /usr/share/nginx/html
RUN mv /usr/share/nginx/html/private-audio /opt/audio-lab && \\
    mv /usr/share/nginx/html/voice-auth.js /etc/nginx/njs/voice-auth.js && \\
    mv /usr/share/nginx/html/voice.conf /etc/nginx/nginx.conf && nginx -t`,
    ),
);
console.log(out, new Date(expires).toISOString());

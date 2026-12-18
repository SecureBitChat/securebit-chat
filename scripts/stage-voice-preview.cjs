const {buildSync}=require('esbuild');
const fs=require('fs'),path=require('path');
const base=process.cwd();
const dir=path.resolve(process.argv[2]);
const put=(file,data)=>fs.writeFileSync(path.join(dir,file),data);
const read=file=>fs.readFileSync(path.join(base,file),'utf8');
fs.mkdirSync(path.join(dir,'preview/chat'),{recursive:true});
buildSync({
    entryPoints:{app:'src/app.jsx','app-boot':'src/scripts/app-boot.js','qr-local':'src/scripts/qr-local.js',
        'sframe-worker':'src/network/sframe/worker.mjs',voice:'tests/preview/voice.js'},
    bundle:true,format:'esm',minify:true,outdir:path.join(dir,'preview/dist'),
    define:{__SB_SFRAME_AUDIO__:'true',__SB_DEVICE_TURN__:'true'},
    plugins:[],
});
put('preview/chat/index.html',read('index.html').replaceAll('/dist/','/audio-lab/dist/')
    .replaceAll('/config/ice-servers.js','/audio-lab/ice.js'));
put('preview/ice.js',fs.readFileSync('config/ice-servers.prod.js'));
put('preview/index.html',fs.readFileSync('tests/audio-lab/index.html','utf8')
    .replace('Лише для локальних тестів.', 'Тест SFrame. <a style="color:#ff922b" href="/audio-lab/chat/">Відкрити тестовий месенджер</a>.')
    .replace('<textarea id="remote"', '<label><input type="checkbox" id="relay" style="width:auto"> Лише TURN (без прямого з’єднання)</label><textarea id="remote"')
    .replace('<script src="/lab.js"></script>', '<script type="module" src="/audio-lab/dist/app-boot.js"></script><script type="module" src="/audio-lab/dist/voice.js"></script>'));
const nginx=read('deploy/nginx.conf');
if(!nginx.includes('        server_name _;'))throw Error('unexpected nginx config');
put('preview.conf',nginx.replace('        server_name _;',`        server_name _;
        location = /dist/sframe-worker.js {
            alias /opt/audio-lab/dist/sframe-worker.js;
            add_header Cache-Control "no-store" always;
        }
        location = /audio-lab/app.js {return 404;}
        location = /audio-lab/worker.js {return 404;}
        location = /audio-lab/login.html {return 302 /audio-lab/;}
        location ^~ /audio-lab/ {
            root /opt;
            access_log off;
            client_max_body_size 1k;
            add_header Cache-Control "private, no-store" always;
            add_header X-Robots-Tag "noindex, nofollow, noarchive" always;
            add_header Referrer-Policy "same-origin" always;
            add_header X-Content-Type-Options "nosniff" always;
            add_header Permissions-Policy "camera=(), microphone=(self)" always;
            add_header Content-Security-Policy "default-src 'self'; img-src 'self' blob: data:; media-src 'self' blob:; font-src 'self' data:; object-src 'none'; connect-src 'self' stun: turn: turns:; script-src 'self'; worker-src 'self'; style-src 'unsafe-inline' 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'" always;
            location ^~ /audio-lab/api/ {
                limit_req zone=turn_per_client burst=10 nodelay;
                limit_req zone=turn_global burst=40 nodelay;
                proxy_pass_request_headers off;
                proxy_set_header Content-Type $http_content_type;
                proxy_set_header Host $host;
                proxy_set_header Origin $http_origin;
                proxy_set_header X-Forwarded-Proto $http_x_forwarded_proto;
                proxy_set_header X-Device-IP $http_fly_client_ip;
                proxy_pass http://127.0.0.1:8789;
            }
        }`));

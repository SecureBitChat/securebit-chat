# Build the isolated SFrame preview and keep server code outside the web root.
FROM node:22-alpine AS runtime
WORKDIR /build
COPY package*.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN node scripts/stage-voice-preview.cjs /out && \
    rm -rf node_modules tests deploy/relay

FROM nginx:1.27-alpine

# Replace the default nginx config with our static-serving config.
COPY --from=runtime /out/preview.conf /etc/nginx/nginx.conf
COPY --from=runtime /out/preview/ /opt/audio-lab/
COPY --from=runtime /usr/local/bin/node /usr/local/bin/node
COPY --from=runtime /usr/lib/libstdc++.so.6* /usr/lib/
COPY --from=runtime /usr/lib/libgcc_s.so.1 /usr/lib/
COPY deploy/relay/device.mjs deploy/relay/cloudflare.mjs /opt/issuer/

# The www.securebit.chat kill-switch worker. It lives outside the web root because
# it is deployment plumbing, not site content: the apex must never serve it as
# /sw.js, which is the real, caching worker.
COPY deploy/www-sw.js /etc/nginx/www-sw.js

# The TURN credential endpoint (POST /api/turn-credentials), run by nginx's njs
# module. The secret it signs with comes from the TURN_SECRET Fly secret.
COPY deploy/turn-credentials.js /etc/nginx/njs/turn-credentials.js

# Serve the repository (src/, assets/, libs/, dist/, config/, logo/, sw.js, ...).
COPY --from=runtime /build/ /usr/share/nginx/html

# config/ice-servers.js is git-ignored (it can hold operator TURN credentials),
# so it is absent from the build context. Provide the public-STUN production
# override so the operator-override path is populated and nothing 404s.
RUN cp /usr/share/nginx/html/config/ice-servers.prod.js \
       /usr/share/nginx/html/config/ice-servers.js

# Fly.io health checks and routing target this port.
EXPOSE 8080

RUN node -v && nginx -t
CMD ["sh","-c","(while true; do node /opt/issuer/device.mjs; sleep 3; done) & unset CF_TURN_TOKEN CF_TURN_ID SB_DEVICE_SECRET; exec nginx -g 'daemon off;'"]

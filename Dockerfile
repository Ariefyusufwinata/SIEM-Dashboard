FROM oven/bun:1-alpine

WORKDIR /app

ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=4200

COPY --chown=bun:bun package.json ./
COPY --chown=bun:bun src/config ./src/config
COPY --chown=bun:bun src/css ./src/css
COPY --chown=bun:bun src/fonts ./src/fonts
COPY --chown=bun:bun src/js ./src/js
COPY --chown=bun:bun src/index.html ./src/index.html
COPY --chown=bun:bun src/login.html ./src/login.html
COPY --chown=bun:bun src/auth.js ./src/auth.js
COPY --chown=bun:bun src/correlation_engine.js ./src/correlation_engine.js
COPY --chown=bun:bun src/db.js ./src/db.js
COPY --chown=bun:bun src/docker_collector.js ./src/docker_collector.js
COPY --chown=bun:bun src/telemetry_store.js ./src/telemetry_store.js
COPY --chown=bun:bun src/zenprimax_rules.js ./src/zenprimax_rules.js
COPY --chown=bun:bun src/server.js ./src/server.js

RUN mkdir -p /app/data && chown bun:bun /app/data

USER bun

EXPOSE 4200

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD bun -e "const p = (process.env.PORT || '').trim() || '4200'; fetch('http://127.0.0.1:' + p + '/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["bun", "run", "src/server.js"]

FROM oven/bun:1-alpine

WORKDIR /app

ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=4200

COPY package.json ./
COPY src/config ./src/config
COPY src/css ./src/css
COPY src/js ./src/js
COPY src/index.html ./src/index.html
COPY src/server.js ./src/server.js

USER bun

EXPOSE 4200

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD bun -e "fetch('http://127.0.0.1:' + (process.env.PORT || 4200) + '/api/runtime-config').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["bun", "run", "src/server.js"]

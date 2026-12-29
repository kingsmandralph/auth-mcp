FROM node:22-bookworm-slim

WORKDIR /app

COPY package.json package-lock.json* ./
RUN npm install --omit=dev \
  && npx playwright install --with-deps chromium

COPY . .

ENV AUTH_MCP_HOME=/data
VOLUME ["/data"]

ENTRYPOINT ["node", "/app/server.mjs"]

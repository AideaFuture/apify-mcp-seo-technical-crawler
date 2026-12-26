FROM node:22-alpine

WORKDIR /app

COPY package.json mcp-manifest.json ./
COPY .actor ./.actor
COPY src ./src

ENV NODE_ENV=production

CMD ["node", "src/main.mjs"]

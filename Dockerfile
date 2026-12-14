FROM node:20-bookworm-slim AS deps
WORKDIR /app
# Werkzeuge für native Module (sqlite3, bcrypt), falls kein fertiges Binärpaket passt.
RUN apt-get update \
  && apt-get install -y --no-install-recommends python3 make g++ \
  && rm -rf /var/lib/apt/lists/*
COPY package.json package-lock.json ./
RUN npm ci --omit=dev

FROM node:20-bookworm-slim
ENV NODE_ENV=production \
    PORT=3000 \
    LISTEN_HOST=0.0.0.0
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN mkdir -p data uploads && chown -R node:node data uploads
USER node
EXPOSE 3000
VOLUME ["/app/data", "/app/uploads"]
CMD ["node", "app.js"]

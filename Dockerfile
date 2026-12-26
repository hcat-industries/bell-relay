FROM node:22-alpine

WORKDIR /app

COPY package.json ./
COPY src ./src

RUN mkdir -p /data && chown -R node:node /data /app
USER node

ENV BELL_RELAY_HOST=0.0.0.0
ENV BELL_RELAY_PORT=8787
ENV BELL_RELAY_NAME=Main.bell
ENV BELL_RELAY_DATA_DIR=/data

VOLUME ["/data"]
EXPOSE 8787

CMD ["node", "src/server.mjs"]

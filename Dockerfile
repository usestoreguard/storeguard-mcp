FROM node:22-alpine

WORKDIR /app
COPY package.json LICENSE README.md ./
COPY bin ./bin
COPY engine ./engine
COPY lib ./lib

ENTRYPOINT ["node", "bin/storeguard-mcp.mjs"]

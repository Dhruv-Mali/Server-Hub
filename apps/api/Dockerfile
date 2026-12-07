FROM golang:alpine AS agent-build
WORKDIR /src/agent
COPY agent/go.mod agent/go.sum* ./
RUN go mod download
COPY agent ./
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o dist/serverhub-agent-linux-amd64 ./cmd/serverhub-agent && \
    CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="-s -w" -o dist/serverhub-agent-linux-arm64 ./cmd/serverhub-agent && \
    cp packaging/serverhub-agent.service dist/serverhub-agent.service && \
    go run ./cmd/pkgbuild -config packaging/nfpm.yaml -out dist -arch amd64

FROM node:22-alpine AS base
RUN corepack enable
WORKDIR /app

FROM base AS build
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml* ./
COPY packages/shared/package.json ./packages/shared/package.json
COPY apps/api/package.json ./apps/api/package.json
COPY packages/shared ./packages/shared
COPY apps/api ./apps/api
RUN pnpm install --frozen-lockfile=false
RUN pnpm --filter @serverhub/shared build && pnpm --filter @serverhub/api build

FROM base AS runtime
RUN apk add --no-cache openssh-client docker-cli
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/packages/shared ./packages/shared
COPY --from=build /app/apps/api ./apps/api
COPY prisma ./prisma
COPY scripts ./scripts
COPY --from=agent-build /src/agent/dist ./agent/dist
WORKDIR /app/apps/api
EXPOSE 3001 3443
CMD ["node", "dist/index.js"]

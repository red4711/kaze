# syntax=docker/dockerfile:1

FROM node:26-alpine
LABEL org.opencontainers.image.title="kaze-admin-ui" \
      org.opencontainers.image.description="Thin Admin UI proxy for kaze control plane" \
      org.opencontainers.image.source="https://github.com/red4711/kaze" \
      org.opencontainers.image.licenses="LicenseRef-MIT-NC"

WORKDIR /app
COPY admin-ui/package.json admin-ui/package-lock.json admin-ui/tsconfig.json ./
COPY admin-ui/src ./src

USER node
EXPOSE 9155
ENTRYPOINT ["node", "src/server.ts"]

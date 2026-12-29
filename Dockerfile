FROM node:24.22.1-bookworm-slim@sha256:be8204d4bd327363357f532187b752ff62759c31bedf98e9e18fc08c9cbd605c
WORKDIR /app
COPY package.json package-lock.json ./
COPY ts/packages/kit/package.json ts/packages/kit/
COPY ts/packages/format/package.json ts/packages/format/
COPY ts/apps/signature-service/package.json ts/apps/signature-service/
COPY ts/apps/viewer/package.json ts/apps/viewer/
RUN npm ci --include=dev --ignore-scripts --no-audit --no-fund && npm cache clean --force
COPY ts/packages/kit/src ts/packages/kit/src/
COPY ts/packages/format/src ts/packages/format/src/
COPY ts/apps/signature-service/src ts/apps/signature-service/src/
COPY ts/apps/signature-service/migrations ts/apps/signature-service/migrations/
USER node
ENTRYPOINT ["node","--import","tsx","ts/apps/signature-service/src/host.ts"]
CMD ["serve"]

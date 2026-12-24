FROM node:22-alpine AS builder
WORKDIR /app
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --ignore-scripts
COPY frontend/ ./
RUN npm run build

FROM alpine:3.21 AS prod-export
COPY --from=builder /app/dist /dist
CMD ["sh", "-c", "rm -rf /srv/frontend/* && cp -a /dist/. /srv/frontend/"]

FROM node:22-alpine AS preview
WORKDIR /app
COPY --from=builder /app/dist ./dist
EXPOSE 5174
CMD ["npx", "vite", "preview", "--host", "0.0.0.0", "--port", "5174"]

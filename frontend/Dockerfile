# Frontend – offline-ready multi-stage image.
# Base images must already exist in the internal registry (see scripts/cache-docker-images.sh).
# npm installs are served by the internal npm mirror; no outbound internet is required.

ARG REGISTRY=registry.internal:5000

FROM ${REGISTRY}/node:20-alpine AS builder

ARG NPM_REGISTRY=http://npm.internal/

WORKDIR /app

# Use the internal npm mirror only.
RUN npm config set registry "${NPM_REGISTRY}"

# Copy lockfile first for layer cache efficiency.
COPY package-lock.json package.json ./

# --prefer-offline ensures npm does not attempt outbound requests.
RUN npm ci --prefer-offline

COPY . .
RUN npm run build

FROM ${REGISTRY}/nginx:alpine

# Solo se publica el build estático; no se copian fuentes, lockfiles ni credenciales.
COPY --from=builder /app/dist /usr/share/nginx/html

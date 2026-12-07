# Self-hosted frontend: the Vite build, served as static files by unprivileged
# nginx, which also proxies /api to the API and adds the API key (nginx/).
#
# The key is a RUNTIME variable only. There is no build argument for it, no
# VITE_* variable is read by the build except the public VITE_DEMO_MODE flag
# (unset here), and the key is written into nginx's config when the container
# starts, so it is in no image layer and in no served file.

# Node 26 "Lithium", Active LTS from 2026-10-28 (nodejs/Release schedule).
# Pinned by digest (26.14.0, npm 11.21.3); bump the digest by hand.
FROM node:26-alpine@sha256:454d0b047f8c94058fee4e5c4c05c6ff84eb61989321c334cbb6f343f295a9eb AS build
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .
RUN npm run build

# nginxinc/nginx-unprivileged: runs as uid 101, listens on 8080, and ships the
# envsubst-on-templates entrypoint. Pinned by digest (nginx 1.31.7).
FROM nginxinc/nginx-unprivileged:alpine@sha256:b5047b9b76845eac124358373c6852377c52e4b05834a47647e955dd91cb8f1e
# The pinned base lags Alpine's security updates (Trivy: CRITICAL brotli-libs,
# HIGH libxml2/libexpat/openssl on 2026-12-07); take the patched packages, then
# drop back to the unprivileged user. Same practice as backend/Dockerfile.
USER root
RUN apk upgrade --no-cache
USER 101
# API_UPSTREAM: where /api goes. NGINX_ENTRYPOINT_LOCAL_RESOLVERS makes the
# image export the container's DNS servers as NGINX_LOCAL_RESOLVERS, so the
# API's address is looked up again as it changes (a recreated api container).
ENV API_UPSTREAM=http://api:8000 \
    NGINX_ENTRYPOINT_LOCAL_RESOLVERS=1
COPY --chmod=0755 nginx/05-require-api-key.sh /docker-entrypoint.d/05-require-api-key.sh
COPY --chmod=0755 nginx/25-verify-rendered-config.sh /docker-entrypoint.d/25-verify-rendered-config.sh
COPY nginx/security-headers.conf /etc/nginx/security-headers.conf
COPY nginx/security-headers-api.conf /etc/nginx/security-headers-api.conf
COPY nginx/default.conf.template /etc/nginx/templates/default.conf.template
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 8080

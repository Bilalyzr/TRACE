FROM node:22-alpine AS builder

WORKDIR /workspace/apps/web

COPY apps/web/package.json apps/web/package-lock.json ./
RUN npm ci

COPY apps/api/tests/out01.json /workspace/apps/api/tests/out01.json
COPY apps/web/ ./

ARG VITE_USE_MOCK_API=false
ARG VITE_OIDC_ISSUER=http://localhost:8180/realms/trace
ARG VITE_OIDC_CLIENT_ID=trace-web

ENV VITE_USE_MOCK_API=${VITE_USE_MOCK_API} \
    VITE_OIDC_ISSUER=${VITE_OIDC_ISSUER} \
    VITE_OIDC_CLIENT_ID=${VITE_OIDC_CLIENT_ID}

RUN npm run build

FROM nginxinc/nginx-unprivileged:1.27-alpine

ENV TRACE_API_UPSTREAM=http://api:8000 \
    NGINX_ENTRYPOINT_LOCAL_RESOLVERS=1 \
    NGINX_ENVSUBST_FILTER='^(TRACE_API_UPSTREAM|NGINX_LOCAL_RESOLVERS)$'

COPY apps/web/nginx.conf.template /etc/nginx/templates/default.conf.template
COPY --from=builder /workspace/apps/web/dist /usr/share/nginx/html

USER nginx

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget -qO- http://127.0.0.1:8080/nginx-health >/dev/null || exit 1

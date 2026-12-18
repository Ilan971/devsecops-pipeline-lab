# ==============================================================================
# Stage 1: Installation reproductible, tests automatisés & prune devDependencies
# ==============================================================================
FROM node:24-alpine AS verify

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci

COPY src/ ./src/
COPY public/ ./public/
COPY tests/ ./tests/

# Exécute la suite de tests (JWT, RBAC, AppSec, charge) pendant le build
RUN npm test

# Supprime toutes les devDependencies (@types/*) avant la copie vers le runtime
RUN npm prune --omit=dev

# ==============================================================================
# Stage 2: Image runtime minimale et durcie (non-root, sans npm/yarn/corepack)
# ==============================================================================
FROM node:24-alpine AS runtime

LABEL org.opencontainers.image.title="devsecops-pipeline-lab" \
      org.opencontainers.image.description="API REST TypeScript/Node.js + Console Web DevSecOps + PostgreSQL + JWT/RBAC durcie (multi-stage, non-root)" \
      org.opencontainers.image.authors="Ilan Molia"

# Mise à jour Alpine + suppression des gestionnaires de paquets inutiles au runtime
RUN apk upgrade --no-cache \
    && rm -rf /usr/local/lib/node_modules \
              /usr/local/bin/npm \
              /usr/local/bin/npx \
              /usr/local/bin/corepack \
              /usr/local/bin/yarn \
              /usr/local/bin/yarnpkg \
              /opt/yarn* \
    && addgroup -g 10001 -S appgroup \
    && adduser -u 10001 -S appuser -G appgroup -H -s /sbin/nologin

WORKDIR /app

# Copie uniquement le strict nécessaire (dépendances prod uniquement, aucun test)
COPY --from=verify --chown=root:root /app/package.json ./package.json
COPY --from=verify --chown=root:root /app/node_modules ./node_modules
COPY --from=verify --chown=root:root /app/src ./src
COPY --from=verify --chown=root:root /app/public ./public

# Verrouillage en lecture seule du code et des dépendances
RUN chmod -R a-w /app

ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=3000

USER 10001:10001
EXPOSE 3000

# Healthcheck natif Node.js (aucun curl/wget dans l'image)
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:3000/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "src/server.ts"]

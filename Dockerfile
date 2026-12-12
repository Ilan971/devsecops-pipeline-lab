# ==============================================================================
# Stage 1: Vérification & exécution de la suite de tests automatisés
# ==============================================================================
FROM node:24-alpine AS verify

WORKDIR /app
COPY package.json ./
COPY src/ ./src/
COPY tests/ ./tests/

# Exécute les tests unitaires et de sécurité pendant le build
RUN npm test

# ==============================================================================
# Stage 2: Image runtime minimale et durcie (non-root, sans outils de build)
# ==============================================================================
FROM node:24-alpine AS runtime

LABEL org.opencontainers.image.title="devsecops-pipeline-lab" \
      org.opencontainers.image.description="API REST TypeScript/Node.js durcie (multi-stage, non-root)" \
      org.opencontainers.image.authors="Ilan Molia"

# Mise à jour des paquets Alpine + suppression des gestionnaires de paquets inutiles au runtime (npm/yarn/corepack)
# Réduit drastiquement la taille de l'image et élimine les CVE liées aux dépendances internes de npm/yarn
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

# Copie uniquement le strict nécessaire (aucun test, aucun fichier dev)
COPY --from=verify --chown=root:root /app/package.json ./package.json
COPY --from=verify --chown=root:root /app/src ./src

# Code applicatif en lecture seule (l'utilisateur runtime ne peut pas modifier son propre code)
RUN chmod -R a-w /app

ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=3000

USER 10001:10001
EXPOSE 3000

# Healthcheck natif Node.js (pas besoin d'installer curl ou wget dans l'image)
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:3000/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "src/server.ts"]

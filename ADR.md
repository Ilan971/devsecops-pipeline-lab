# Architecture Decision Records (ADR)

Ce document recense les décisions d'architecture et d'arbitrage sécurité prises sur `devsecops-pipeline-lab`, avec leurs justifications et leurs limites assumées.

---

## ADR-001 — Zéro dépendance runtime tierce & Node.js 24 TypeScript natif

* **Contexte :** Une grande partie des incidents de sécurité applicative modernes provient des dépendances transitives (`npm` supply chain attacks, typosquatting, CVE dans des sous-paquets).
* **Décision :** Implémenter l'API REST uniquement avec les modules standards Node.js (`node:http`, `node:crypto`, `node:test`) et exécuter TypeScript nativement sous Node.js 24.
* **Avantages :** Surface d'attaque *Supply Chain* minimale, image Docker allégée, zéro dette de patching sur des centaines de sous-dépendances.
* **Limites :** Sur un projet métier plus vaste (ORM, authentification OIDC/SAML, routage complexe), l'ajout de librairies vérifiées (ex. Prisma, Fastify/Express) deviendrait pertinent — et serait alors couvert par `npm audit` + Trivy FS + SBOM.

---

## ADR-002 — Conteneurisation Multi-Stage `node:24-alpine` en utilisateur non-root

* **Contexte :** Une image `node:24` Debian complète dépasse ~1 Go, embarque des dizaines d'utilitaires système (compilateurs, `curl`, `apt`) exploitables après compromission et s'exécute souvent en `root` par défaut.
* **Décision :** Utiliser un build **multi-stage** (`verify` → `runtime`) basé sur `node:24-alpine`, exécuter `apk upgrade --no-cache`, supprimer les gestionnaires de paquets inutiles au runtime (`npm`, `npx`, `yarn`, `corepack`), créer un utilisateur dédié `appuser` (`UID 10001`), verrouiller `/app` en lecture seule et utiliser un `HEALTHCHECK` natif Node.js.
* **Avantages :** Image finale très réduite, élimination des CVE liées aux dépendances internes de `npm`/`yarn`, disparition de l'exécution `root`, surface d'attaque OS minimale, et compatibilité directe avec `--read-only` et `--cap-drop ALL`.
* **Limites :** Alpine utilise `musl` au lieu de `glibc`, ce qui peut nécessiter des ajustements si le projet devait intégrer des addons natifs C/C++. Une alternative encore plus minimale en production serait une image *Distroless* (`gcr.io/distroless/nodejs`).

---

## ADR-003 — Arbitrage des seuils CVE : bloquer `CRITICAL/HIGH` fixables, alerter sur `MEDIUM/LOW`

* **Contexte :** Bloquer une pipeline CI/CD sur absolument toutes les CVE (y compris `LOW` ou sans correctif éditeur disponible) paralyse les équipes de développement et pousse à contourner les contrôles sécurité.
* **Décision :**
  * `Gate 5a` : `exit-code: 1` (bloquant) sur `CRITICAL` et `HIGH` avec `ignore-unfixed: true`.
  * `Gate 5b` : `exit-code: 0` (rapport non bloquant) sur `MEDIUM` et `LOW` pour suivi en backlog sécurité.
* **Justification métier/sécurité :** Permet de couper immédiatement les vulnérabilités critiques réellement corrigeables sans créer de faux blocages sur des CVE sans patch amont, tout en conservant la visibilité complète pour la gestion du risque.

---

## ADR-004 — Outils Open-Source (Gitleaks, Semgrep, Trivy) & Génération d'un SBOM CycloneDX

* **Contexte :** Dans les environnements sensibles (Défense, OIV, secteur public), la souveraineté, l'auditabilité et l'absence de dépendance à un SaaS propriétaire externe (vendor lock-in) sont des critères clés.
* **Décision :** Utiliser exclusivement des scanners open-source exécutables localement ou en CI cloisonnée (**Gitleaks**, **Semgrep**, **Trivy**) et produire systématiquement un **SBOM au format CycloneDX** (`sbom.cdx.json`).
* **Avantages :** 0 € de licence, exécutable sur un runner auto-hébergé déconnecté d'Internet (*air-gapped*), et inventaire CycloneDX prêt pour répondre aux exigences de traçabilité (directive **NIS2**, **Cyber Resilience Act**) lorsqu'une nouvelle CVE majeure apparaît.

---

## ADR-005 — Moindre privilège sur la CI (`GITHUB_TOKEN`) et le runtime Docker

* **Contexte :** Une compromission de la chaîne CI/CD (ex. action tierce compromise) ou du conteneur en production peut permettre une élévation de privilèges ou un mouvement latéral.
* **Décision :**
  * Déclarer `permissions: contents: read` en haut du workflow GitHub Actions (aucun droit d'écriture sur le dépôt).
  * En exécution (`docker-compose.yml` et smoke test CI), appliquer `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges:true`, `tmpfs` en `noexec,nosuid`, et exposer uniquement sur `127.0.0.1`.
* **Limites :** La mise en production complète nécessite un reverse proxy TLS (Nginx, Traefik ou Caddy) en amont pour le chiffrement HTTPS et la gestion des certificats.

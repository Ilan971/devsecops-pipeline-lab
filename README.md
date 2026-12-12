# Usine Logicielle DevSecOps « Zéro Confiance » (`devsecops-pipeline-lab`)

[![DevSecOps CI/CD Pipeline](https://github.com/Ilan971/devsecops-pipeline-lab/actions/workflows/devsecops.yml/badge.svg?branch=main)](https://github.com/Ilan971/devsecops-pipeline-lab/actions/workflows/devsecops.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

Projet d'ingénierie **DevSecOps, AppSec, IaC & Supply Chain Security** démontrant l'industrialisation sécurisée d'une **API REST TypeScript / Node.js 24** avec persistance **PostgreSQL 16**, authentification **JWT HS256 + RBAC (`ANALYST` / `ADMIN`)**, module **Terraform IaC cloisonné** (VPC 3-tiers + RDS privé chiffré KMS), conteneurisation **Docker durcie non-root**, **DAST OWASP ZAP**, et génération de **SBOM CycloneDX**.

---

## Architecture du pipeline DevSecOps (7 verrous automatisés)

```mermaid
flowchart LR
    Dev["Commit / Pull Request"] --> G1["Gate 1: Gitleaks (Secrets)"]
    Dev --> G2["Gate 2: Tests JWT/RBAC, SQLi & PostgreSQL 16"]
    Dev --> G3["Gate 3: Semgrep SAST (OWASP + JS/TS)"]
    Dev --> G4["Gate 4: npm audit + Terraform Validate + Trivy IaC"]

    G1 --> Build["Gate 5: Docker Multi-Stage + Audit Conteneur + RBAC Live"]
    G2 --> Build
    G3 --> Build
    G4 --> Build

    Build --> DAST["Gate 5c: DAST OWASP ZAP Baseline (Rapport HTML/MD)"]
    DAST --> ScanImg["Gate 6: Trivy Image (Bloque CRITICAL/HIGH fixables)"]
    ScanImg --> SBOM["Gate 7: SBOM CycloneDX (Artifact CI)"]
```

---

## Les 7 verrous de sécurité automatisés

| Porte (Gate) | Outil(s) | Ce qui est vérifié | Politique d'arbitrage |
| :--- | :--- | :--- | :--- |
| **Gate 1 — Secrets** | **Gitleaks (`HEAD`)** | Clés API, JWT, mots de passe dans le code et l'historique de la branche | **Bloquant** dès la moindre fuite détectée |
| **Gate 2 — Intégration & AppSec** | **Node.js 24 + `postgres:16-alpine`** | Auth JWT (`alg:none`, expiration, signature), RBAC (`401`/`403`/`204`), SQLi paramétrée, CRLF, Prototype Pollution, Rate Limit (`429`), concurrence | **Bloquant** si un test échoue |
| **Gate 3 — SAST** | **Semgrep** | Failles OWASP Top 10, `p/security-audit`, `p/javascript`, `p/typescript` | **Bloquant** sur toute détection |
| **Gate 4 — SCA & IaC** | **`npm audit` + Terraform 1.9 + Trivy Config** | CVE prod `node_modules`, `terraform fmt/validate`, audit sécurité `Dockerfile`, `docker-compose.yml` et `infra/terraform/` | **Bloquant** sur `CRITICAL` / `HIGH` |
| **Gate 5 — Conteneur & DAST** | **Docker + Audit Runtime + OWASP ZAP** | Non-root `uid=10001`, `CapEff=0`, `read-only rootfs`, absence de `npm/yarn/curl`, sondes JWT/RBAC live + **DAST OWASP ZAP Baseline** | **Bloquant** sur échec d'audit ; rapport ZAP archivé |
| **Gate 6 — Image CVE** | **Trivy Image (`image.tar`)** | Scan OS Alpine + Node.js + `pg` sans monter `/var/run/docker.sock` | **Bloquant** sur `CRITICAL`/`HIGH` fixables ; **Alerte** sur `MEDIUM`/`LOW` |
| **Gate 7 — Supply Chain** | **Trivy SBOM** | Inventaire logiciel complet (**CycloneDX JSON**) archivé 30 jours | Traçabilité CVE & conformité (**NIS2 / CRA**) |

---

## Sécurité applicative, Base de données & Infrastructure IaC

### 1. Application & IAM (`src/`)
* **Authentification JWT HS256 (natif `node:crypto`) :** tokens courte durée (`15 min`), rejet explicite des attaques `alg: none`, des tokens futurs (`iat > now + 30s`) et de confusion d'algorithme, vérification en temps constant (`timingSafeEqual`), `JWT_SECRET` obligatoire par variable d'environnement (fail-closed).
* **Contrôle d'accès RBAC :** `GET /health` public ; `GET`/`POST /api/v1/incidents` et `GET /api/v1/incidents/:id` réservés aux utilisateurs authentifiés (`ANALYST` ou `ADMIN`, sinon `401`) ; `DELETE /api/v1/incidents/:id` strictement réservé au rôle **`ADMIN`** (`403 Forbidden` pour `ANALYST`).
* **Persistance PostgreSQL 16 (`src/repository.ts`, `db/init.sql`) :** driver officiel `pg`, requêtes **100 % paramétrées (`$1..$5`)** contre les injections SQL, gestion des déconnexions inactives (`pool.on("error")`), support TLS (`DATABASE_SSL`), repli mémoire borné pour tests rapides.
* **En-têtes OWASP, CORS strict & Anti-Abus :** `CSP`, `HSTS`, `X-Frame-Options: DENY`, `nosniff`, `Permissions-Policy`, **CORS par liste blanche exacte** (`ALLOWED_ORIGINS`, sans wildcard `*`), rejet `415` (`Content-Type`), `405` (`Allow`), `413` (> 10 Ko), rejet CRLF/NUL/Prototype Pollution, Rate Limiting borné (`100 req/min` global + **`10 req/min` anti-bruteforce sur `/api/v1/auth/token`** → `429` + `Retry-After`), timeouts anti-Slowloris et arrêt propre `SIGTERM`/`SIGINT`.

### 2. Infrastructure as Code (`infra/terraform/`) & Conteneur (`Dockerfile`, `docker-compose.yml`)
* **Module Terraform AWS (`eu-west-3` Paris) :** VPC cloisonné en 3 tiers (*Public ALB* / *Privé App* / *Isolé DB*), Security Group par défaut verrouillé, **VPC Flow Logs chiffrés KMS**, **RDS PostgreSQL 16 Multi-AZ** sans IP publique (`publicly_accessible = false`), `rds.force_ssl = 1`, chiffrement **KMS avec rotation annuelle**, mot de passe géré par **AWS Secrets Manager** (`manage_master_user_password = true`), authentification IAM activée.
* **Docker Multi-Stage durci :** stage `verify` (`npm ci`, `npm test`, `npm prune --omit=dev`) → stage `runtime` Alpine minimal sans `npm`/`yarn`/`corepack`/`curl`, `USER 10001:10001`, `read_only: true`, `cap_drop: [ALL]`, réseau `backend-net` `internal: true` isolant PostgreSQL.

---

## Démarrage rapide au quotidien (Local & Docker)

```bash
# 1. Installer les dépendances verrouillées et lancer les tests de sécurité (mémoire)
npm ci
npm test

# 2. Démarrer l'API directement avec Node.js 24 (charge automatiquement .env)
cp .env.example .env   # puis définir un JWT_SECRET (>= 32 caractères) et des mots de passe forts
npm start

# 3. (Optionnel, avec Docker) Lancer la stack complète API durcie + PostgreSQL 16 isolé
docker compose up --build
```

---

## Réutiliser cette usine DevSecOps dans un autre dépôt (ex. `SAE403_website`)

Ce dépôt expose un **workflow réutilisable** (`.github/workflows/reusable-devsecops.yml`) que tu peux appeler en 10 lignes depuis n'importe quel autre projet Node.js / TypeScript / Vue / React :

```yaml
name: DevSecOps Security Gates
on: [push, pull_request]
permissions:
  contents: read

jobs:
  security-api:
    uses: Ilan971/devsecops-pipeline-lab/.github/workflows/reusable-devsecops.yml@main
    with:
      working-directory: mon-api
      sast-path: mon-api
      audit-level: high
```

---

## Preuves d'exécution CI/CD vérifiées (GitHub Actions)

* **Branche `main` (100 % verte — 7/7 portes validées) :**
  * Image durcie **`247 MB`** (`uid=10001(appuser)`, `CapEff=0000000000000000`, `read-only rootfs`, sans `npm/yarn/curl`), tests d'intégration réels sur **PostgreSQL 16**, validation **Terraform 1.9** + **Trivy IaC**, **DAST OWASP ZAP** (`dast-owasp-zap-report`), **0 CVE `CRITICAL/HIGH` fixable**, et **SBOM CycloneDX** (`sbom-cyclonedx`) archivé.
  * Voir les runs : [GitHub Actions — `main`](https://github.com/Ilan971/devsecops-pipeline-lab/actions)
* **Pull Request #1 de démonstration (blocage prouvé en rouge) :**
  * Branche `demo/security-gate-test` contenant volontairement un secret synthétique et des failles SAST (`eval`, `child_process.exec`, `md5`, `RegExp` dynamique) — voir [`docs/demo-pr-scenario.md`](./docs/demo-pr-scenario.md).
  * Résultat vérifié sur [Run PR #1 (échec attendu)](https://github.com/Ilan971/devsecops-pipeline-lab/actions/runs/48967011620) : **Gate 1 (Gitleaks)** ❌ et **Gate 3 (Semgrep OWASP)** ❌ coupent net le pipeline et **annulent automatiquement le build Docker, le DAST et le SBOM** 🚫.
* **Adoption réelle sur un 2e dépôt applicatif ([`Ilan971/SAE403_website`](https://github.com/Ilan971/SAE403_website)) :**
  * Cette usine réutilisable (`reusable-devsecops.yml`) protège désormais mon projet full-stack **Express / Prisma / Vue 3** (`mon-api` + `mon-front-backoffice`), après remédiation complète de l'audit de sécurité (suppression fallback JWT en dur, correction IDOR notes/documents & dashboard enseignant, filtrage strict des uploads anti-Stored XSS, CORS par liste blanche exacte, en-têtes OWASP + rate-limiting, et **46 → 0 vulnérabilité npm `HIGH/CRITICAL` en prod**).
  * Résultat vérifié : [**8/8 portes vertes en 29 s** sur Run #1 (`SAE403_website`)](https://github.com/Ilan971/SAE403_website/actions/runs/48985292588) ✅.

---

## Arbitrages d'architecture

L'ensemble des choix techniques et compromis (JWT HS256, RBAC, PostgreSQL paramétré, Terraform cloisonné, seuils CVE, outils open-source, SBOM CycloneDX, DAST ZAP) est documenté dans [`ADR.md`](./ADR.md).

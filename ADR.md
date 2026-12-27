# Architecture Decision Records (ADR)

Ce document recense les décisions d'architecture et d'arbitrage sécurité prises sur `devsecops-pipeline-lab`, avec leurs justifications et leurs limites assumées.

---

## ADR-001 — Dépendances minimales (`pg` uniquement) & TypeScript natif Node.js 24

* **Contexte :** Une grande partie des incidents *Supply Chain* provient d'arbres de dépendances `npm` surchargés (centaines de paquets transitifs exposés aux CVE).
* **Décision :** Limiter strictement les dépendances runtime au driver officiel PostgreSQL (`pg`), implémenter HTTP/crypto/JWT/tests via les modules standards Node.js (`node:http`, `node:crypto`, `node:test`), et supprimer les `devDependencies` (`@types/pg`) avant le packaging Docker (`npm prune --omit=dev`).
* **Avantages :** Surface d'attaque *Supply Chain* minimale, `npm audit --omit=dev` lisible et maîtrisé, SBOM CycloneDX auditable en quelques secondes.

---

## ADR-002 — Conteneurisation Multi-Stage `node:24-alpine` en utilisateur non-root

* **Contexte :** Une image `node:24` Debian complète dépasse ~1 Go, embarque des outils exploitables après compromission (`npm`, `yarn`, `curl`, compilateurs) et s'exécute en `root` par défaut.
* **Décision :** Utiliser un build **multi-stage** (`verify` → `runtime`) basé sur `node:24-alpine`, exécuter `apk upgrade --no-cache`, supprimer `npm`, `npx`, `yarn` et `corepack`, créer un utilisateur dédié `appuser` (`UID 10001`), verrouiller `/app` en lecture seule et vérifier en CI que `CapEff = 0000000000000000` et que le rootfs est non inscriptible.
* **Limites :** Une alternative encore plus minimale en production serait une image *Distroless* (`gcr.io/distroless/nodejs`).

---

## ADR-003 — Arbitrage des seuils CVE : bloquer `CRITICAL/HIGH` fixables, alerter sur `MEDIUM/LOW`

* **Contexte :** Bloquer une pipeline CI/CD sur toutes les CVE (y compris `LOW` ou sans correctif éditeur) paralyse les équipes de développement et encourage le contournement.
* **Décision :**
  * `Gate 6a` : `exit-code: 1` (bloquant) sur `CRITICAL` et `HIGH` avec `--ignore-unfixed`.
  * `Gate 6b` : `exit-code: 0` (rapport non bloquant) sur `MEDIUM` et `LOW` pour suivi en backlog sécurité.
* **Justification :** Coupe immédiatement les vulnérabilités graves réellement corrigeables tout en gardant une visibilité complète sur le risque résiduel.

---

## ADR-004 — Outils Open-Source (Gitleaks, Semgrep, Trivy, OWASP ZAP) & SBOM CycloneDX

* **Contexte :** Dans les environnements souverains (Défense, OIV, secteur public), l'auditabilité, l'absence de *vendor lock-in* et l'exécutabilité sur runner interne déconnecté (*air-gapped*) sont primordiales.
* **Décision :** Utiliser uniquement des scanners open-source conteneurisés (**Gitleaks**, **Semgrep**, **Trivy**, **OWASP ZAP**), scanner l'archive `image.tar` sans jamais monter `/var/run/docker.sock`, et produire systématiquement un **SBOM CycloneDX** (`sbom.cdx.json`) + un rapport **DAST OWASP ZAP**.

---

## ADR-005 — Moindre privilège CI (`GITHUB_TOKEN`) et isolation réseau Docker

* **Décision :**
  * `permissions: contents: read` en tête du workflow GitHub Actions.
  * Dans `docker-compose.yml`, PostgreSQL est isolé sur un réseau `backend-net` marqué `internal: true` (aucune sortie Internet, aucun port `5432` exposé sur l'hôte).
  * Conteneur API lancé en `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges:true`, limites RAM/CPU/PID et exposition limitée à `127.0.0.1` (reverse proxy TLS requis en production).

---

## ADR-006 — Authentification JWT HS256 durcie & Contrôle d'accès RBAC (`ANALYST` / `ADMIN`)

* **Contexte :** Une API de suivi d'incidents sécurité ne doit jamais exposer ses endpoints métier sans authentification forte ni séparation des privilèges.
* **Décision :** Émission de JWT **HS256** courte durée (`15 min`) signés via `node:crypto`, vérification en temps constant (`timingSafeEqual`), rejet strict des attaques `alg: none` et d'algorithm confusion, `JWT_SECRET` obligatoire par variable d'environnement (fail-closed), et contrôle RBAC différencié (`ANALYST` limité à lecture/création, `ADMIN` requis pour `DELETE`).
* **Limites :** En production multi-services ou fédérée (ex. SSO ministériel / Entra ID / Keycloak), le passage à **OIDC / OAuth2 avec clés asymétriques RS256/EdDSA (JWKS)** remplacerait le secret partagé HS256.

---

## ADR-007 — Persistance PostgreSQL 16 & Requêtes 100 % paramétrées

* **Décision :** Persistance sur **PostgreSQL 16** via requêtes strictement paramétrées (`$1..$5`), contraintes d'intégrité SQL (`CHECK` sur `severity`, clé primaire `UUID`), pooling borné (`max: 10`), option TLS (`DATABASE_SSL=true`) et tests d'intégration réels sur conteneur `postgres:16-alpine` dans GitHub Actions (incluant un test de non-régression contre l'injection SQL).

---

## ADR-008 — Infrastructure as Code Terraform cloisonnée (3 tiers) & Validation IaC en CI

* **Contexte :** Le provisionnement manuel en console Cloud est source d'erreurs critiques (base de données exposée publiquement, groupes de sécurité trop permissifs, chiffrement oublié).
* **Décision :** Modéliser l'infrastructure cible (`infra/terraform/`, région `eu-west-3` Paris) avec séparation stricte en 3 tiers (*Public ALB* / *Privé App* / *Isolé DB*), verrouillage du Security Group par défaut, **VPC Flow Logs chiffrés KMS**, **RDS PostgreSQL 16** non public (`publicly_accessible = false`), `rds.force_ssl = 1`, chiffrement KMS avec rotation et gestion du mot de passe maître par **AWS Secrets Manager**.
* **Validation CI :** Chaque push/PR exécute `terraform fmt -check`, `terraform validate` et **Trivy Config** (`CRITICAL/HIGH` bloquants) sans coût Cloud (0 €).

---

## ADR-009 — Console Web d'Audit DevSecOps zéro-dépendance (`public/`), CSP différenciée & Anti-SSRF

* **Contexte :** Vérifier directement si un dépôt GitHub est protégé par la chaîne DevSecOps et démontrer le contrôle d'accès RBAC en direct nécessitait une interface visuelle, sans pour autant alourdir l'arbre `npm` ni casser `ADR-001`.
* **Décision :**
  * Implémenter la console (`public/index.html`, `public/styles.css`, `public/app.js`, `public/favicon.svg`) en HTML/CSS/JS natifs (**0 nouvelle dépendance npm**, aucun CDN ni police externe) servie via une **liste blanche statique fixe** (zéro concaténation de chemin utilisateur, prévention absolue du *Path Traversal*).
  * Appliquer une **CSP différenciée** : `default-src 'none'` sur `/api/*` et `/health`, et `default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'` (sans `'unsafe-inline'` ni `'unsafe-eval'`) + isolation cross-origin (`COOP`/`COEP`/`CORP`) sur la console web.
  * Conserver le jeton JWT exclusivement en **mémoire vive JavaScript** (jamais en `localStorage`) et rendre le DOM sans jamais appeler `innerHTML`.
  * Exposer `GET /api/v1/audit` et `GET /api/v1/audit/repos` derrière authentification JWT avec validation anti-SSRF stricte (`owner/repo`, origine figée `https://api.github.com`, `redirect: "error"`, timeout 8 s) et support optionnel d'un `GITHUB_TOKEN` côté serveur en lecture seule pour les dépôts privés.
* **Impact CI :** **Gate 3 (Semgrep)** couvre désormais aussi `public/` et **Gate 5c (OWASP ZAP Baseline)** audite directement la surface web `/` en plus de l'API.


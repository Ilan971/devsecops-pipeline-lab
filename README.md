# Usine Logicielle DevSecOps « Zéro Confiance » (`devsecops-pipeline-lab`)

Projet d'ingénierie **DevSecOps & Supply Chain Security** démontrant l'industrialisation sécurisée d'une API REST TypeScript / Node.js : **zéro dépendance externe runtime**, conteneurisation **Docker multi-stage durcie non-root**, pipeline CI/CD **GitHub Actions à 6 verrous automatisés** (*Shift Left*) et génération d'un **SBOM CycloneDX**.

---

## Architecture du pipeline DevSecOps

```mermaid
flowchart LR
    Dev["Commit / Pull Request"] --> G1["Gate 1: Gitleaks (Secrets)"]
    Dev --> G2["Gate 2: Tests Unitaires & Sécu (Node 24)"]
    Dev --> G3["Gate 3: Semgrep SAST (OWASP)"]
    Dev --> G4["Gate 4: Trivy Config (Dockerfile & Compose)"]

    G1 --> Build["Gate 5: Docker Multi-Stage Build + Smoke Test Non-Root"]
    G2 --> Build
    G3 --> Build
    G4 --> Build

    Build --> ScanImg["Gate 5a/5b: Trivy Image (Bloque CRITICAL/HIGH fixables)"]
    ScanImg --> SBOM["Gate 6: SBOM CycloneDX (Artifact CI)"]
```

---

## Les 6 verrous de sécurité automatisés

| Porte (Gate) | Outil | Ce qui est vérifié | Politique d'arbitrage |
| :--- | :--- | :--- | :--- |
| **Gate 1 — Secrets** | **Gitleaks** | Clés API, tokens, mots de passe dans le code et l'historique Git | **Bloquant** dès la moindre fuite détectée |
| **Gate 2 — Tests** | **Node.js `node:test`** | Fonctionnel + en-têtes OWASP, validation stricte, rejet payload > 10 Ko | **Bloquant** si un test échoue |
| **Gate 3 — SAST** | **Semgrep** | Failles OWASP Top 10 & sécurité TypeScript (`p/security-audit`) | **Bloquant** sur toute règle en erreur |
| **Gate 4 — IaC / Docker** | **Trivy Config** | Mauvaises configurations dans `Dockerfile` et `docker-compose.yml` | **Bloquant** sur `CRITICAL` / `HIGH` |
| **Gate 5 — Image & Runtime** | **Docker + Trivy Image** | Build multi-stage non-root, smoke test `--read-only --cap-drop ALL`, scan CVE | **Bloquant** sur `CRITICAL` / `HIGH` fixables ; **Avertissement** sur `MEDIUM` / `LOW` |
| **Gate 6 — Supply Chain** | **Trivy SBOM** | Inventaire logiciel complet (**CycloneDX JSON**) archivé 30 jours | Conformité & traçabilité (NIS2 / CRA) |

---

## Sécurité applicative & durcissement conteneur

### 1. Application (`src/`)
* **Zéro dépendance runtime tierce** (`dependencies: {}`) : surface d'attaque *Supply Chain* réduite au minimum vital.
* **En-têtes HTTP OWASP :** `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, suppression de `X-Powered-By`.
* **Résilience & AppSec :** limite stricte de payload (`10 Ko`, rejet `413`), vérification `Content-Type: application/json` (`415` anti-CSRF), contrôle des méthodes HTTP (`405` + `Allow`), rejet des injections CRLF/NUL et prototype pollution (`__proto__`), rate-limiting borné par IP (`100 req/min` → `429` + `Retry-After`), timeouts anti-Slowloris, aucune fuite de stack trace.

### 2. Conteneur (`Dockerfile` & `docker-compose.yml`)
* **Multi-stage build `node:24-alpine` :** tests exécutés dans le stage `verify` ; image finale `runtime` de **`245 Mo`** *(vs ~1,1 Go pour `node:24` Debian standard)* avec suppression de `npm`, `npx`, `yarn` et `corepack`.
* **Moindre privilège vérifié en CI :** utilisateur dédié `appuser` (`uid=10001`), `CapEff: 0000000000000000` (`cap_drop: ALL`), système de fichiers racine en lecture seule (`--read-only` + `chmod -R a-w /app`), `no-new-privileges:true`, limites RAM (`128m`), CPU (`0.5`) et PID (`64`).
* **Healthcheck natif Node.js :** aucune installation de `curl` ou `wget` dans l'image finale.

---

## Démarrage rapide en local

```bash
# 1. Lancer les 16 tests automatisés (fonctionnel, AppSec, charge & concurrence)
npm test

# 2. Démarrer l'API en local (http://127.0.0.1:3000/health)
npm start

# 3. (Optionnel, si Docker est installé) Lancer le conteneur durci
docker compose up --build
```

---

## Preuves d'exécution CI/CD vérifiées (GitHub Actions)

* **Branche `main` (100 % verte — 6/6 portes validées) :**
  * Image finale durcie : **`245 Mo`** | Runtime : **`uid=10001(appuser)`** | **`CapEff: 0000000000000000`** | **0 CVE `CRITICAL/HIGH` fixable** | Artifact **SBOM CycloneDX** (`sbom-cyclonedx`) généré.
  * Voir les runs : [GitHub Actions — `main`](https://github.com/Ilan971/devsecops-pipeline-lab/actions)
* **Pull Request #1 de démonstration (blocage prouvé en rouge) :**
  * Branche `demo/security-gate-test` contenant volontairement un secret factice et des failles SAST (`eval`, `child_process.exec`, `md5`, `RegExp` dynamique) — voir [`docs/demo-pr-scenario.md`](./docs/demo-pr-scenario.md).
  * Résultat vérifié sur [Run PR #1 (échec attendu)](https://github.com/Ilan971/devsecops-pipeline-lab/actions/runs/48967011620) : **Gate 1 (Gitleaks)** ❌ et **Gate 3 (Semgrep OWASP)** ❌ coupent net le pipeline et **annulent automatiquement Gate 5 & 6 (Build Docker & SBOM)** 🚫.

---

## Arbitrages d'architecture

L'ensemble des choix techniques et compromis (taille d'image, arbitrage CVE `CRITICAL/HIGH` vs `MEDIUM/LOW`, choix d'outils open-source, SBOM CycloneDX, moindre privilège) est documenté dans [`ADR.md`](./ADR.md).

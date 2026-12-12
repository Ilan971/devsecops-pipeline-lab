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
* **En-têtes HTTP OWASP :** `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, suppression de `X-Powered-By`.
* **Résilience & anti-abus :** limite stricte de payload (`10 Ko`), validation typée des entrées, rate-limiting par IP, timeouts HTTP (`headersTimeout`, `requestTimeout` contre Slowloris), aucune fuite de stack trace en erreur `500`.

### 2. Conteneur (`Dockerfile` & `docker-compose.yml`)
* **Multi-stage build `node:24-alpine` :** les tests tournent dans le stage `verify` ; l'image finale `runtime` ne contient ni tests ni outils superflus.
* **Moindre privilège :** utilisateur dédié `appuser` (`UID 10001`), fichiers applicatifs en lecture seule (`chmod -R a-w /app`), `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, limites RAM (`128m`), CPU (`0.5`) et PID (`64`).
* **Healthcheck natif Node.js :** aucune installation de `curl` ou `wget` dans l'image finale.

---

## Démarrage rapide en local

```bash
# 1. Lancer la suite de tests unitaires et de sécurité (Node.js >= 22.18 / 24)
npm test

# 2. Démarrer l'API en local (http://127.0.0.1:3000/health)
npm start

# 3. (Optionnel, si Docker est installé) Lancer le conteneur durci
docker compose up --build
```

---

## Preuve de blocage (Pull Request de démonstration)

Pour valider en conditions réelles que la pipeline coupe net une mise en production non conforme, suivre le scénario documenté dans [`docs/demo-pr-scenario.md`](./docs/demo-pr-scenario.md) :
1. Introduction volontaire d'un faux secret + faille SAST sur une branche `demo/security-gate-test`.
2. Vérification dans l'onglet **GitHub Actions** : `Gate 1 (Gitleaks)` et `Gate 3 (Semgrep)` passent en échec et empêchent le build de l'image (`Gate 5` automatiquement annulée).
3. *(À compléter après votre premier run GitHub Actions : ajouter ici vos captures d'écran de la PR bloquée en rouge, puis du run `main` 100 % vert et de la taille finale de l'image Docker.)*

---

## Arbitrages d'architecture

L'ensemble des choix techniques et compromis (taille d'image, arbitrage CVE `CRITICAL/HIGH` vs `MEDIUM/LOW`, choix d'outils open-source, SBOM CycloneDX, moindre privilège) est documenté dans [`ADR.md`](./ADR.md).

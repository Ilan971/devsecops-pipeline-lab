# Contrôle Automatique de Sécurité — Usine DevSecOps (`devsecops-pipeline-lab`)

[![DevSecOps CI/CD Pipeline](https://github.com/Ilan971/devsecops-pipeline-lab/actions/workflows/devsecops.yml/badge.svg?branch=main)](https://github.com/Ilan971/devsecops-pipeline-lab/actions/workflows/devsecops.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

> **En une phrase simple :** ce projet est un **contrôle technique automatique de sécurité** pour les applications web. Avant qu'un développeur puisse mettre son code en ligne, **7 vérifications automatiques** le passent au scanner : s'il y a un mot de passe oublié, une faille ou un mauvais réglage, la mise en ligne est **bloquée tout de suite**.

---

## Comment ça fonctionne ? (Vue simple)

```mermaid
flowchart LR
    Code["1. Un développeur\nmodifie le code"] --> Check1["2. Recherche de mots de passe\noubliés (Gitleaks)"]
    Code --> Check2["3. Tests de l'application\n& des droits d'accès"]
    Code --> Check3["4. Relecture automatique\ndu code (Semgrep)"]
    Code --> Check4["5. Vérification des briques\nexternes & du serveur"]

    Check1 --> Box["6. Mise en boîte verrouillée\n+ simulation d'attaque web"]
    Check2 --> Box
    Check3 --> Box
    Check4 --> Box

    Box --> OK["7. Vérification finale\n+ liste des composants (SBOM)"]
```

---

## Les 7 contrôles automatiques (expliqués simplement)

| Étape | Ce que le robot vérifie concrètement | Outil technique | Si un problème est trouvé |
| :---: | :--- | :--- | :--- |
| **1** | Vérifie qu'aucun **mot de passe ou clé secrète** n'a été oublié dans le code | **Gitleaks** | **Bloque** la mise en ligne |
| **2** | Vérifie que seuls les bons profils (`Analyste` ou `Admin`) peuvent lire ou supprimer des données dans la base | **Tests Node.js + PostgreSQL 16** | **Bloque** la mise en ligne |
| **3** | Relit tout le code pour repérer les **erreurs de programmation dangereuses** | **Semgrep (OWASP)** | **Bloque** la mise en ligne |
| **4** | Vérifie que les **librairies externes** et le **plan serveur Cloud** n'ont pas de faille connue | **`npm audit` + Terraform + Trivy** | **Bloque** sur faille grave |
| **5** | Enferme l'appli dans une **boîte isolée sans droits administrateur** et lance un **faux pirate web** dessus | **Docker durci + OWASP ZAP** | **Bloque** + rapport archivé |
| **6** | Scanne l'intérieur de la boîte finale pour traquer les failles système connues | **Trivy Image** | **Bloque** sur faille corrigeable |
| **7** | Crée la **liste complète des ingrédients logiciels** (utile si une nouvelle faille sort demain) | **SBOM CycloneDX** | Fichier archivé 30 jours |

---

## Les 3 preuves concrètes (à voir en 30 secondes)

1. **Quand le code est propre (tout passe au vert) :**
   * Les 7 contrôles réussissent de bout en bout sur la branche protégée `main` (`0` erreur, rapport d'attaque web et liste SBOM téléchargeables).
   * Voir les exécutions : [GitHub Actions — `main`](https://github.com/Ilan971/devsecops-pipeline-lab/actions)
2. **Quand un développeur fait une erreur (le blocage fonctionne vraiment) :**
   * J'ai volontairement ouvert la **[Pull Request #1](https://github.com/Ilan971/devsecops-pipeline-lab/actions/runs/48967011620)** avec un faux secret et du code vulnérable : les contrôles **1 et 3 passent immédiatement au rouge** et **empêchent la fabrication et la mise en ligne** de l'application.
3. **Utilisé sur un vrai site web universitaire ([`SAE403_website` — Bostocampus](https://github.com/Ilan971/SAE403_website)) :**
   * J'ai branché cette chaîne réutilisable sur mon vrai site étudiant (**Express / Prisma / Vue 3**) : cela a permis de repérer et corriger **46 vulnérabilités dans les dépendances** ainsi que des failles de contrôle d'accès, d'upload et de session.
   * Résultat vérifié : **[8/8 contrôles passés au vert en 29 s](https://github.com/Ilan971/SAE403_website/actions/runs/48985292588)** ✅.

---

## Ce que contient ce projet (pour les profils techniques)

* **Console web d'audit & SOC zéro-dépendance (`public/`, `src/auditor.ts`) :** interface locale servie sur `http://localhost:3000/` permettant d'auditer en direct la posture DevSecOps de n'importe quel dépôt GitHub (détection de `reusable-devsecops.yml`, statut réel du dernier pipeline gate par gate, hygiène sécurité, snippet YAML prêt à copier) et de tester le RBAC sur les incidents — **0 dépendance npm ajoutée**, CSP stricte sans `unsafe-inline`, JWT en mémoire uniquement.
* **Application exemple sécurisée (`src/`, `db/`) :** API REST TypeScript / Node.js 24 + PostgreSQL 16 (requêtes paramétrées anti-injection SQL), authentification par jetons **JWT HS256**, séparation des rôles **RBAC**, anti-bruteforce (`10 essais/min`), protection anti-SSRF sur l'audit GitHub, CORS par liste blanche stricte et en-têtes OWASP.
* **Infrastructure Cloud sécurisée (`infra/terraform/`) :** plan réseau AWS cloisonné en 3 couches (*Public / Applicatif privé / Base de données isolée et chiffrée KMS*).
* **Boîte conteneurisée durcie (`Dockerfile`, `docker-compose.yml`) :** image Alpine minimale, utilisateur non-root (`uid=10001`), système de fichiers en lecture seule, zéro privilège Linux (`CapEff=0`).
* **Chaîne réutilisable (`.github/workflows/reusable-devsecops.yml`) :** s'intègre en 10 lignes sur n'importe quel autre projet (Node.js, site statique ou autre).

---

## Démarrer ou réutiliser le projet

```bash
# Lancer les 22 tests de sécurité en local
npm ci
npm test

# Démarrer l'API et la console web en local (après avoir copié .env.example vers .env)
npm start
# Puis ouvrir http://localhost:3000 dans votre navigateur
```

> **Astuce :** pour auditer aussi vos **dépôts privés** (et passer le quota GitHub de 60 à 5 000 req/h), ajoutez un `GITHUB_TOKEN` en lecture seule dans votre `.env` local (jamais commité).

Pour protéger un autre dépôt GitHub avec cette chaîne :

```yaml
jobs:
  security:
    uses: Ilan971/devsecops-pipeline-lab/.github/workflows/reusable-devsecops.yml@main
```

*Pour les détails d'ingénierie et les choix techniques justifiés : voir [`ADR.md`](./ADR.md).*

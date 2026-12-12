# Scénario de démonstration — Prouver le blocage CI/CD sur une Pull Request

Ce scénario (5 minutes) permet de créer une **Pull Request de démonstration** sur GitHub pour prouver visuellement — en entretien technique ou dans votre `README.md` — que votre pipeline DevSecOps bloque automatiquement une fuite de secret ou une faille de code **avant** toute fusion sur `main`.

> **Important :** Ne fusionnez JAMAIS cette branche dans `main`. Laissez la Pull Request ouverte (ou fermée sans merge) comme preuve consultable sur GitHub.

---

## Étapes à suivre (une fois `main` poussée et 100 % verte)

1. **Créer une branche dédiée de démonstration :**
   ```bash
   git checkout -b demo/security-gate-test
   ```

2. **Simuler une faille SAST + une fausse clé API (factice) dans un fichier temporaire `src/demo-vuln.ts` :**
   ```ts
   // Fichier volontairement vulnérable pour démontrer le blocage CI/CD (NE PAS MERGER)
   export function unsafeEval(userInput: string): unknown {
     // Faux jeton au format AWS factice pour tester Gitleaks (Gate 1)
     // Concaténez le préfixe A-K-I-A avec 16 caractères majuscules/chiffres (ex. IOSFODNN7EXAMPLE)
     const fakeAwsKey = "REMPLACER_PAR_FAUSSE_CLE_AWS";
     console.log(fakeAwsKey);
     // Exécution dynamique dangereuse pour tester Semgrep SAST (Gate 3)
     return eval(userInput);
   }
   ```

3. **Commiter et pousser la branche, puis ouvrir une Pull Request vers `main` sur GitHub :**
   ```bash
   git add src/demo-vuln.ts
   git commit -m "test(security): simulate leaked secret and eval vulnerability"
   git push -u origin demo/security-gate-test
   ```

4. **Observer le blocage automatique dans GitHub Actions :**
   * **Gate 1 (Gitleaks)** échoue en rouge en détectant le motif de clé AWS (et masque la valeur grâce à `--redact`).
   * **Gate 3 (Semgrep SAST)** échoue en rouge sur l'usage de `eval()` (faille d'injection de code).
   * **Gate 5 & 6 (Docker Build & SBOM)** sont **automatiquement annulées** (`needs:`), empêchant l'image vulnérable d'être construite ou livrée.

5. **Capturer la preuve et revenir sur `main` :**
   * Fais une capture d'écran de l'onglet **Checks** de la PR (montrant les croix rouges Gitleaks/Semgrep et le blocage du build Docker) et ajoute-la dans ton `README.md`.
   * Reviens sur ta branche propre :
     ```bash
     git checkout main
     ```

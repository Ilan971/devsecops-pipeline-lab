import { exec } from "node:child_process";

/**
 * DEMO ONLY — NE PAS MERGER DANS main.
 * Fichier volontairement vulnérable créé pour démontrer en Pull Request
 * le blocage automatique de la pipeline DevSecOps :
 * - Gate 1 (Gitleaks) : détection de fuite de secret factice
 * - Gate 3 (Semgrep SAST) : détection d'injection de code (eval) et de commande (exec)
 */
export function unsafeDemoHandler(userInput: string): unknown {
  // Clé d'exemple publique officielle AWS (100 % factice) pour déclencher Gitleaks
  const fakeAwsAccessKey = "AKIAIOSFODNN7EXAMPLE";
  const fakeApiSecret = "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

  exec(`echo ${userInput}`);
  void fakeAwsAccessKey;
  void fakeApiSecret;

  // Vulnérabilité volontaire pour déclencher Semgrep SAST
  return eval(userInput);
}

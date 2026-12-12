import { exec } from "child_process";
import { createHash } from "crypto";

/**
 * DEMO ONLY — NE PAS MERGER DANS main.
 * Fichier volontairement vulnérable pour prouver en Pull Request
 * que les portes DevSecOps bloquent réellement une livraison non conforme :
 * - Gate 1 (Gitleaks) : fuite de clé API générique + JWT factice (sans mot-clé allowlisté)
 * - Gate 3 (Semgrep SAST) : eval(), child_process.exec(), RegExp dynamique, MD5 faible
 */
export function unsafeDemoHandler(userInput: string): unknown {
  // Secrets 100 % synthétiques / factices pour tester Gitleaks (Gate 1)
  const api_key = "a9f4c2e8b7d10394f6a2e5c8d1b4a7f3e9c2d5a8";
  const jwt_token =
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwicm9sZSI6ImFkbWluIiwiaWF0IjoxNzE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

  // Vulnérabilités volontaires pour tester Semgrep SAST (Gate 3)
  const weakHash = createHash("md5").update(userInput).digest("hex");
  const dynamicRegex = new RegExp(userInput);
  exec("ls " + userInput);

  void api_key;
  void jwt_token;
  void weakHash;
  void dynamicRegex;

  return eval(userInput);
}

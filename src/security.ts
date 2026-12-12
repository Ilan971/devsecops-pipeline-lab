import type { IncomingMessage, ServerResponse } from "node:http";

export const MAX_BODY_BYTES = 10 * 1024; // 10 KB max payload (anti-DoS)
const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX_REQUESTS = 100;

interface RateEntry {
  count: number;
  resetAt: number;
}

const rateStore = new Map<string, RateEntry>();

/**
 * Applique des en-têtes HTTP de sécurité stricts (OWASP / ANSSI).
 */
export function applySecurityHeaders(res: ServerResponse): void {
  res.removeHeader("X-Powered-By");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
  );
  res.setHeader(
    "Strict-Transport-Security",
    "max-age=63072000; includeSubDomains; preload"
  );
  res.setHeader(
    "Permissions-Policy",
    "geolocation=(), microphone=(), camera=()"
  );
  res.setHeader("Cache-Control", "no-store");
}

/**
 * Rate limiting léger en mémoire par adresse IP (protection anti-abus / brute-force).
 */
export function checkRateLimit(clientIp: string): {
  allowed: boolean;
  remaining: number;
} {
  const now = Date.now();
  const current = rateStore.get(clientIp);

  if (!current || now > current.resetAt) {
    rateStore.set(clientIp, {
      count: 1,
      resetAt: now + RATE_LIMIT_WINDOW_MS,
    });
    return { allowed: true, remaining: RATE_LIMIT_MAX_REQUESTS - 1 };
  }

  if (current.count >= RATE_LIMIT_MAX_REQUESTS) {
    return { allowed: false, remaining: 0 };
  }

  current.count += 1;
  return { allowed: true, remaining: RATE_LIMIT_MAX_REQUESTS - current.count };
}

export function resetRateLimitStore(): void {
  rateStore.clear();
}

export class PayloadTooLargeError extends Error {
  constructor() {
    super("Payload exceeds maximum allowed size");
    this.name = "PayloadTooLargeError";
  }
}

export class InvalidJsonError extends Error {
  constructor() {
    super("Invalid JSON payload");
    this.name = "InvalidJsonError";
  }
}

/**
 * Lit et parse un corps JSON avec une limite stricte en octets.
 */
export async function readJsonBody(req: IncomingMessage): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;

    req.on("data", (chunk: Buffer) => {
      totalBytes += chunk.length;
      if (totalBytes > MAX_BODY_BYTES) {
        req.destroy();
        reject(new PayloadTooLargeError());
        return;
      }
      chunks.push(chunk);
    });

    req.on("end", () => {
      if (chunks.length === 0) {
        resolve({});
        return;
      }
      try {
        const raw = Buffer.concat(chunks).toString("utf8");
        resolve(JSON.parse(raw));
      } catch {
        reject(new InvalidJsonError());
      }
    });

    req.on("error", (err) => reject(err));
  });
}

export type IncidentSeverity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface IncidentInput {
  title: string;
  severity: IncidentSeverity;
  source: string;
}

const VALID_SEVERITIES: ReadonlySet<string> = new Set([
  "LOW",
  "MEDIUM",
  "HIGH",
  "CRITICAL",
]);

/**
 * Valide strictement les entrées utilisateur avant traitement (prévention injections / données malformées).
 */
export function validateIncidentInput(
  payload: unknown
): { ok: true; data: IncidentInput } | { ok: false; error: string } {
  if (typeof payload !== "object" || payload === null || Array.isArray(payload)) {
    return { ok: false, error: "Le corps de la requête doit être un objet JSON." };
  }

  const record = payload as Record<string, unknown>;
  const title = typeof record.title === "string" ? record.title.trim() : "";
  const severity =
    typeof record.severity === "string" ? record.severity.trim().toUpperCase() : "";
  const source = typeof record.source === "string" ? record.source.trim() : "";

  if (title.length < 3 || title.length > 120) {
    return {
      ok: false,
      error: "Le champ 'title' doit contenir entre 3 et 120 caractères.",
    };
  }

  if (!VALID_SEVERITIES.has(severity)) {
    return {
      ok: false,
      error: "Le champ 'severity' doit être LOW, MEDIUM, HIGH ou CRITICAL.",
    };
  }

  if (source.length < 2 || source.length > 60) {
    return {
      ok: false,
      error: "Le champ 'source' doit contenir entre 2 et 60 caractères.",
    };
  }

  return {
    ok: true,
    data: {
      title,
      severity: severity as IncidentSeverity,
      source,
    },
  };
}

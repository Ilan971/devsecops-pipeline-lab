import type { IncomingMessage, ServerResponse } from "node:http";

export const MAX_BODY_BYTES = 10 * 1024; // 10 Ko max (anti-DoS)
export const MAX_INCIDENTS = 1_000; // Borne mémoire anti-OOM (conteneur 128 Mo)
export const RATE_LIMIT_WINDOW_MS = 60_000;
export const RATE_LIMIT_MAX_REQUESTS = 100;
export const AUTH_RATE_LIMIT_MAX_REQUESTS = 10; // Anti-bruteforce strict sur /auth/token
export const AUDIT_RATE_LIMIT_MAX_REQUESTS = 30; // Protection quota API GitHub
const MAX_RATE_KEYS = 10_000;

interface RateEntry {
  count: number;
  resetAt: number;
}

const rateStore = new Map<string, RateEntry>();

// Caractères de contrôle ASCII (prévention log injection / CRLF injection)
export const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/;
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export type SecurityHeaderMode = "api" | "web";

/**
 * Applique des en-têtes HTTP de sécurité stricts (OWASP / ANSSI).
 * - mode "api" : CSP default-src 'none' (endpoints JSON)
 * - mode "web" : CSP stricte 'self' sans unsafe-inline/unsafe-eval + isolation cross-origin
 */
export function applySecurityHeaders(
  res: ServerResponse,
  mode: SecurityHeaderMode = "api"
): void {
  res.removeHeader("X-Powered-By");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  if (mode === "web") {
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    );
    res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
    res.setHeader("Cross-Origin-Embedder-Policy", "require-corp");
    res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
  } else {
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
    );
  }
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
 * CORS strict par liste blanche exacte (jamais de wildcard *, jamais de endsWith('.vercel.app')).
 * Retourne false si l'en-tête Origin est présent mais non autorisé.
 */
export function applyStrictCors(
  req: IncomingMessage,
  res: ServerResponse,
  allowedOrigins: ReadonlySet<string>
): boolean {
  const requestOrigin = req.headers.origin;
  if (!requestOrigin) return true;

  // Sélectionne la chaîne issue de la configuration serveur (ne jamais refléter directement req.headers.origin)
  let trustedOrigin: string | undefined;
  for (const configured of allowedOrigins) {
    if (configured === requestOrigin) {
      trustedOrigin = configured;
      break;
    }
  }
  if (!trustedOrigin) {
    return false;
  }

  res.setHeader("Access-Control-Allow-Origin", trustedOrigin);
  res.setHeader("Vary", "Origin");
  res.setHeader("Access-Control-Allow-Methods", "GET, HEAD, POST, DELETE, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  res.setHeader("Access-Control-Max-Age", "600");
  return true;
}

export function parseAllowedOrigins(raw: string | undefined): Set<string> {
  if (!raw || raw.trim().length === 0) return new Set();
  const origins = new Set<string>();
  for (const part of raw.split(",")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol === "http:" || parsed.protocol === "https:") {
        origins.add(parsed.origin);
      }
    } catch {
      // Ignore les origines malformées
    }
  }
  return origins;
}

/**
 * Rate limiting borné en mémoire par clé (IP ou IP + scope auth).
 */
export function checkRateLimit(
  bucketKey: string,
  maxRequests = RATE_LIMIT_MAX_REQUESTS
): {
  allowed: boolean;
  remaining: number;
  retryAfterSeconds: number;
} {
  const now = Date.now();

  if (rateStore.size >= MAX_RATE_KEYS && !rateStore.has(bucketKey)) {
    for (const [key, entry] of rateStore) {
      if (now > entry.resetAt) rateStore.delete(key);
    }
    if (rateStore.size >= MAX_RATE_KEYS) {
      const oldestKey = rateStore.keys().next().value;
      if (oldestKey !== undefined) rateStore.delete(oldestKey);
    }
  }

  const current = rateStore.get(bucketKey);

  if (!current || now > current.resetAt) {
    rateStore.set(bucketKey, {
      count: 1,
      resetAt: now + RATE_LIMIT_WINDOW_MS,
    });
    return {
      allowed: true,
      remaining: maxRequests - 1,
      retryAfterSeconds: 0,
    };
  }

  if (current.count >= maxRequests) {
    return {
      allowed: false,
      remaining: 0,
      retryAfterSeconds: Math.max(1, Math.ceil((current.resetAt - now) / 1000)),
    };
  }

  current.count += 1;
  return {
    allowed: true,
    remaining: maxRequests - current.count,
    retryAfterSeconds: 0,
  };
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

export class UnsupportedMediaTypeError extends Error {
  constructor() {
    super("Content-Type must be application/json");
    this.name = "UnsupportedMediaTypeError";
  }
}

/**
 * Vérifie strictement l'en-tête Content-Type (bloque les requêtes text/plain / formulaires).
 */
export function assertJsonContentType(req: IncomingMessage): void {
  const contentType = req.headers["content-type"] ?? "";
  const mediaType = contentType.split(";")[0]?.trim().toLowerCase();
  if (mediaType !== "application/json") {
    throw new UnsupportedMediaTypeError();
  }
}

/**
 * Lit et parse un corps JSON avec pré-vérification Content-Length et limite stricte en octets.
 */
export async function readJsonBody(req: IncomingMessage): Promise<unknown> {
  const declaredLength = Number(req.headers["content-length"] ?? 0);
  if (Number.isFinite(declaredLength) && declaredLength > MAX_BODY_BYTES) {
    throw new PayloadTooLargeError();
  }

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
 * Valide strictement les entrées utilisateur (types, tailles, anti-CRLF/log injection, anti prototype pollution).
 */
export function validateIncidentInput(
  payload: unknown
): { ok: true; data: IncidentInput } | { ok: false; error: string } {
  if (typeof payload !== "object" || payload === null || Array.isArray(payload)) {
    return { ok: false, error: "Le corps de la requête doit être un objet JSON." };
  }

  const record = payload as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (FORBIDDEN_KEYS.has(key)) {
      return { ok: false, error: "Clé JSON interdite détectée." };
    }
  }

  if (
    typeof record.title !== "string" ||
    typeof record.severity !== "string" ||
    typeof record.source !== "string"
  ) {
    return {
      ok: false,
      error: "Les champs 'title', 'severity' et 'source' sont obligatoires (chaînes).",
    };
  }

  if (CONTROL_CHARS_RE.test(record.title) || CONTROL_CHARS_RE.test(record.source)) {
    return {
      ok: false,
      error: "Les caractères de contrôle (CRLF, NUL, etc.) sont interdits.",
    };
  }

  const title = record.title.trim();
  const severity = record.severity.trim().toUpperCase();
  const source = record.source.trim();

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

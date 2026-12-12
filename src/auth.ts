import { createHash, createHmac, timingSafeEqual } from "node:crypto";

export type UserRole = "ANALYST" | "ADMIN";

export interface JwtClaims {
  sub: string;
  role: UserRole;
  iss: string;
  aud: string;
  iat: number;
  exp: number;
}

export interface AuthUser {
  username: string;
  password: string;
  role: UserRole;
}

export interface AuthConfig {
  jwtSecret: string;
  users: AuthUser[];
  tokenTtlSeconds?: number;
}

const JWT_ISSUER = "devsecops-pipeline-lab";
const JWT_AUDIENCE = "incident-api";
const DEFAULT_TTL_SECONDS = 900; // 15 minutes (short-lived access token)
const MAX_CLOCK_SKEW_SECONDS = 30;
const VALID_ROLES: ReadonlySet<string> = new Set(["ANALYST", "ADMIN"]);

function base64UrlEncode(input: string | Buffer): string {
  return Buffer.from(input).toString("base64url");
}

function base64UrlDecode(input: string): string {
  return Buffer.from(input, "base64url").toString("utf8");
}

/**
 * Comparaison en temps constant sur empreinte SHA-256 (prévient les attaques par canal auxiliaire / timing).
 */
export function safeEqual(a: string, b: string): boolean {
  const hashA = createHash("sha256").update(a, "utf8").digest();
  const hashB = createHash("sha256").update(b, "utf8").digest();
  return timingSafeEqual(hashA, hashB);
}

function signHmacSha256(data: string, secret: string): string {
  return createHmac("sha256", secret).update(data, "utf8").digest("base64url");
}

export function createJwt(
  subject: string,
  role: UserRole,
  secret: string,
  ttlSeconds = DEFAULT_TTL_SECONDS
): { token: string; expiresIn: number } {
  if (secret.length < 32) {
    throw new Error("JWT_SECRET doit contenir au moins 32 caractères.");
  }

  const now = Math.floor(Date.now() / 1000);
  const header = base64UrlEncode(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payload = base64UrlEncode(
    JSON.stringify({
      sub: subject,
      role,
      iss: JWT_ISSUER,
      aud: JWT_AUDIENCE,
      iat: now,
      exp: now + ttlSeconds,
    } satisfies JwtClaims)
  );

  const signingInput = `${header}.${payload}`;
  const signature = signHmacSha256(signingInput, secret);
  return { token: `${signingInput}.${signature}`, expiresIn: ttlSeconds };
}

/**
 * Vérifie strictement un JWT HS256 :
 * - Rejette alg=none ou tout algorithme différent de HS256
 * - Vérifie la signature HMAC-SHA256 en temps constant
 * - Vérifie exp, iat (rejet des tokens antidatés dans le futur), iss, aud et rôle RBAC
 */
export function verifyJwt(token: string, secret: string): JwtClaims | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;

  const [encodedHeader, encodedPayload, providedSig] = parts;
  if (!encodedHeader || !encodedPayload || !providedSig) return null;

  let header: unknown;
  try {
    header = JSON.parse(base64UrlDecode(encodedHeader));
  } catch {
    return null;
  }

  if (
    typeof header !== "object" ||
    header === null ||
    (header as Record<string, unknown>).alg !== "HS256" ||
    (header as Record<string, unknown>).typ !== "JWT"
  ) {
    return null;
  }

  const expectedSig = signHmacSha256(`${encodedHeader}.${encodedPayload}`, secret);
  if (!safeEqual(providedSig, expectedSig)) {
    return null;
  }

  let payload: unknown;
  try {
    payload = JSON.parse(base64UrlDecode(encodedPayload));
  } catch {
    return null;
  }

  if (typeof payload !== "object" || payload === null) return null;
  const claims = payload as Record<string, unknown>;

  const now = Math.floor(Date.now() / 1000);
  if (
    typeof claims.sub !== "string" ||
    claims.sub.length < 2 ||
    claims.sub.length > 64 ||
    typeof claims.role !== "string" ||
    !VALID_ROLES.has(claims.role) ||
    claims.iss !== JWT_ISSUER ||
    claims.aud !== JWT_AUDIENCE ||
    typeof claims.iat !== "number" ||
    !Number.isFinite(claims.iat) ||
    claims.iat > now + MAX_CLOCK_SKEW_SECONDS ||
    typeof claims.exp !== "number" ||
    !Number.isFinite(claims.exp) ||
    claims.exp <= now
  ) {
    return null;
  }

  return {
    sub: claims.sub,
    role: claims.role as UserRole,
    iss: claims.iss,
    aud: claims.aud,
    iat: claims.iat,
    exp: claims.exp,
  };
}

export function extractBearerToken(authHeader: string | undefined): string | null {
  if (!authHeader) return null;
  const match = /^Bearer\s+([A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+)$/.exec(
    authHeader.trim()
  );
  return match ? match[1] : null;
}

export function authenticateUser(
  username: string,
  password: string,
  users: AuthUser[]
): AuthUser | null {
  let matched: AuthUser | null = null;
  for (const user of users) {
    const userOk = safeEqual(username, user.username);
    const passOk = safeEqual(password, user.password);
    if (userOk && passOk) {
      matched = user;
    }
  }
  return matched;
}

export function loadAuthConfigFromEnv(): AuthConfig {
  const jwtSecret = process.env.JWT_SECRET ?? "";
  if (jwtSecret.length < 32) {
    throw new Error(
      "Variable d'environnement JWT_SECRET manquante ou trop courte (minimum 32 caractères requis)."
    );
  }

  const users: AuthUser[] = [];
  if (process.env.DEMO_ANALYST_PASSWORD) {
    users.push({
      username: process.env.DEMO_ANALYST_USER ?? "analyst",
      password: process.env.DEMO_ANALYST_PASSWORD,
      role: "ANALYST",
    });
  }
  if (process.env.DEMO_ADMIN_PASSWORD) {
    users.push({
      username: process.env.DEMO_ADMIN_USER ?? "admin",
      password: process.env.DEMO_ADMIN_PASSWORD,
      role: "ADMIN",
    });
  }

  return { jwtSecret, users, tokenTtlSeconds: DEFAULT_TTL_SECONDS };
}

import { readFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import {
  AuditError,
  auditGitHubRepository,
  listOwnerRepositories,
  type AuditClientOptions,
} from "./auditor.ts";
import {
  authenticateUser,
  createJwt,
  extractBearerToken,
  verifyJwt,
  type AuthConfig,
} from "./auth.ts";
import { InMemoryIncidentRepository, type IncidentRepository } from "./repository.ts";
import {
  applySecurityHeaders,
  applyStrictCors,
  assertJsonContentType,
  AUDIT_RATE_LIMIT_MAX_REQUESTS,
  AUTH_RATE_LIMIT_MAX_REQUESTS,
  checkRateLimit,
  CONTROL_CHARS_RE,
  InvalidJsonError,
  PayloadTooLargeError,
  readJsonBody,
  UnsupportedMediaTypeError,
  validateIncidentInput,
} from "./security.ts";

export interface AppOptions {
  auth: AuthConfig;
  repository?: IncidentRepository;
  allowedOrigins?: ReadonlySet<string>;
  audit?: AuditClientOptions;
}

interface StaticAsset {
  contentType: string;
  body: Buffer;
}

const UUID_V4_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Charge en mémoire la liste blanche stricte des fichiers statiques de la console web.
 * Aucun chemin n'est dérivé des entrées utilisateur (prévention absolue du Path Traversal).
 */
function loadStaticAssets(): ReadonlyMap<string, StaticAsset> {
  const assets = new Map<string, StaticAsset>();
  const entries: Array<[string[], URL, string]> = [
    [["/", "/index.html"], new URL("../public/index.html", import.meta.url), "text/html; charset=utf-8"],
    [["/styles.css"], new URL("../public/styles.css", import.meta.url), "text/css; charset=utf-8"],
    [
      ["/app.js"],
      new URL("../public/app.js", import.meta.url),
      "application/javascript; charset=utf-8",
    ],
    [["/favicon.svg"], new URL("../public/favicon.svg", import.meta.url), "image/svg+xml; charset=utf-8"],
  ];

  for (const [routes, fileUrl, contentType] of entries) {
    try {
      const body = readFileSync(fileUrl);
      for (const route of routes) {
        assets.set(route, { contentType, body });
      }
    } catch {
      // Fallback gracieux si le dossier public/ est absent dans un contexte minimal
    }
  }
  return assets;
}

function sendJson(res: ServerResponse, statusCode: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.statusCode = statusCode;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Content-Length", Buffer.byteLength(payload));
  res.end(payload);
}

function logEvent(
  level: "INFO" | "WARN" | "ERROR",
  event: string,
  meta: Record<string, unknown>
): void {
  if (process.env.NODE_ENV === "test") return;
  const entry = {
    timestamp: new Date().toISOString(),
    level,
    event,
    ...meta,
  };
  process.stdout.write(`${JSON.stringify(entry)}\n`);
}

export function createApp(options: AppOptions): Server {
  const repository = options.repository ?? new InMemoryIncidentRepository();
  const { auth } = options;
  const allowedOrigins: ReadonlySet<string> = options.allowedOrigins ?? new Set();
  const auditOptions: AuditClientOptions = options.audit ?? {};
  const staticAssets = loadStaticAssets();

  const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(req.url ?? "/", "http://localhost");
    } catch {
      applySecurityHeaders(res, "api");
      sendJson(res, 400, { error: "URL malformée." });
      return;
    }

    const pathname = parsedUrl.pathname;
    const staticAsset = staticAssets.get(pathname);
    applySecurityHeaders(res, staticAsset ? "web" : "api");
    const corsAllowed = applyStrictCors(req, res, allowedOrigins);

    const clientIp = req.socket.remoteAddress ?? "unknown";
    const rate = checkRateLimit(clientIp);
    res.setHeader("X-RateLimit-Remaining", String(rate.remaining));

    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSeconds));
      logEvent("WARN", "rate_limit_exceeded", { clientIp, path: pathname });
      sendJson(res, 429, { error: "Trop de requêtes. Réessayez plus tard." });
      return;
    }

    const method = req.method ?? "GET";
    if (method === "OPTIONS") {
      if (!req.headers.origin || !corsAllowed) {
        logEvent("WARN", "cors_preflight_rejected", {
          clientIp,
          origin: req.headers.origin ?? "missing",
        });
        sendJson(res, 403, { error: "Origine CORS non autorisée." });
        return;
      }
      res.statusCode = 204;
      res.end();
      return;
    }

    try {
      // -----------------------------------------------------------------------
      // Public : Console web statique (liste blanche stricte, CSP web dédiée)
      // -----------------------------------------------------------------------
      if (staticAsset) {
        if (method !== "GET" && method !== "HEAD") {
          res.setHeader("Allow", "GET, HEAD");
          sendJson(res, 405, { error: "Méthode HTTP non autorisée." });
          return;
        }
        res.statusCode = 200;
        res.setHeader("Content-Type", staticAsset.contentType);
        res.setHeader("Content-Length", staticAsset.body.byteLength);
        if (method === "HEAD") {
          res.end();
          return;
        }
        res.end(staticAsset.body);
        return;
      }

      // -----------------------------------------------------------------------
      // Public : /health (GET / HEAD)
      // -----------------------------------------------------------------------
      if (pathname === "/health") {
        if (method !== "GET" && method !== "HEAD") {
          res.setHeader("Allow", "GET, HEAD");
          sendJson(res, 405, { error: "Méthode HTTP non autorisée." });
          return;
        }
        const dbHealthy = await repository.healthCheck();
        const statusCode = dbHealthy ? 200 : 503;
        if (method === "HEAD") {
          res.statusCode = statusCode;
          res.setHeader("Content-Type", "application/json; charset=utf-8");
          res.end();
          return;
        }
        sendJson(res, statusCode, {
          status: dbHealthy ? "ok" : "degraded",
          service: "devsecops-pipeline-lab",
          storage: repository.backend,
          uptimeSeconds: Math.floor(process.uptime()),
          githubTokenConfigured: Boolean(
            auditOptions.githubToken && auditOptions.githubToken.trim().length > 0
          ),
        });
        return;
      }

      // -----------------------------------------------------------------------
      // Public : POST /api/v1/auth/token (émission JWT HS256 courte durée)
      // -----------------------------------------------------------------------
      if (pathname === "/api/v1/auth/token") {
        if (method !== "POST") {
          res.setHeader("Allow", "POST");
          sendJson(res, 405, { error: "Méthode HTTP non autorisée." });
          return;
        }

        const authRate = checkRateLimit(`auth:${clientIp}`, AUTH_RATE_LIMIT_MAX_REQUESTS);
        res.setHeader("X-RateLimit-Remaining", String(authRate.remaining));
        if (!authRate.allowed) {
          res.setHeader("Retry-After", String(authRate.retryAfterSeconds));
          logEvent("WARN", "auth_rate_limit_exceeded", { clientIp });
          sendJson(res, 429, {
            error: "Trop de tentatives d'authentification. Réessayez plus tard.",
          });
          return;
        }

        assertJsonContentType(req);
        const rawBody = await readJsonBody(req);
        if (typeof rawBody !== "object" || rawBody === null || Array.isArray(rawBody)) {
          sendJson(res, 400, { error: "Identifiants JSON invalides." });
          return;
        }
        const { username, password } = rawBody as Record<string, unknown>;
        if (
          typeof username !== "string" ||
          typeof password !== "string" ||
          username.length === 0 ||
          password.length === 0 ||
          username.length > 128 ||
          password.length > 128 ||
          CONTROL_CHARS_RE.test(username) ||
          CONTROL_CHARS_RE.test(password)
        ) {
          sendJson(res, 400, { error: "Champs 'username' et 'password' invalides." });
          return;
        }

        const user = authenticateUser(username, password, auth.users);
        if (!user) {
          logEvent("WARN", "auth_failed", { clientIp });
          sendJson(res, 401, { error: "Identifiants invalides." });
          return;
        }

        const issued = createJwt(
          user.username,
          user.role,
          auth.jwtSecret,
          auth.tokenTtlSeconds
        );
        logEvent("INFO", "auth_token_issued", { sub: user.username, role: user.role });
        sendJson(res, 200, {
          access_token: issued.token,
          token_type: "Bearer",
          expires_in: issued.expiresIn,
          role: user.role,
        });
        return;
      }

      // -----------------------------------------------------------------------
      // Protégé par JWT + RBAC : /api/v1/incidents et /api/v1/incidents/:id
      // -----------------------------------------------------------------------
      const isIncidentsCollection = pathname === "/api/v1/incidents";
      const incidentIdSegment = pathname.startsWith("/api/v1/incidents/")
        ? pathname.slice("/api/v1/incidents/".length)
        : "";
      const isIncidentItem =
        incidentIdSegment.length > 0 && !incidentIdSegment.includes("/");

      if (isIncidentsCollection || isIncidentItem) {
        const token = extractBearerToken(req.headers.authorization);
        const claims = token ? verifyJwt(token, auth.jwtSecret) : null;

        if (!claims) {
          res.setHeader("WWW-Authenticate", 'Bearer realm="incident-api"');
          logEvent("WARN", "unauthorized_access", { clientIp, method, path: pathname });
          sendJson(res, 401, { error: "Authentification Bearer JWT valide requise." });
          return;
        }

        if (isIncidentsCollection) {
          if (method === "GET") {
            const items = await repository.list();
            sendJson(res, 200, { count: items.length, items });
            return;
          }

          if (method === "POST") {
            assertJsonContentType(req);
            const rawBody = await readJsonBody(req);
            const validation = validateIncidentInput(rawBody);

            if (!validation.ok) {
              logEvent("WARN", "invalid_incident_payload", {
                sub: claims.sub,
                reason: validation.error,
              });
              sendJson(res, 400, { error: validation.error });
              return;
            }

            const created = await repository.create(validation.data, claims.sub);
            logEvent("INFO", "incident_created", {
              id: created.id,
              severity: created.severity,
              source: created.source,
              createdBy: claims.sub,
            });
            sendJson(res, 201, created);
            return;
          }

          res.setHeader("Allow", "GET, POST");
          sendJson(res, 405, { error: "Méthode HTTP non autorisée." });
          return;
        }

        // GET /api/v1/incidents/:id (ANALYST ou ADMIN) et DELETE (ADMIN uniquement)
        if (method === "GET") {
          if (!UUID_V4_RE.test(incidentIdSegment)) {
            sendJson(res, 400, { error: "Identifiant UUID invalide." });
            return;
          }
          const found = await repository.getById(incidentIdSegment);
          if (!found) {
            sendJson(res, 404, { error: "Incident introuvable." });
            return;
          }
          sendJson(res, 200, found);
          return;
        }

        if (method === "DELETE") {
          if (claims.role !== "ADMIN") {
            logEvent("WARN", "rbac_forbidden", {
              sub: claims.sub,
              role: claims.role,
              action: "DELETE_INCIDENT",
            });
            sendJson(res, 403, { error: "Accès refusé : rôle ADMIN requis." });
            return;
          }

          if (!UUID_V4_RE.test(incidentIdSegment)) {
            sendJson(res, 400, { error: "Identifiant UUID invalide." });
            return;
          }

          const deleted = await repository.deleteById(incidentIdSegment);
          if (!deleted) {
            sendJson(res, 404, { error: "Incident introuvable." });
            return;
          }

          logEvent("INFO", "incident_deleted", { id: incidentIdSegment, deletedBy: claims.sub });
          res.statusCode = 204;
          res.end();
          return;
        }

        res.setHeader("Allow", "GET, DELETE");
        sendJson(res, 405, { error: "Méthode HTTP non autorisée." });
        return;
      }

      // -----------------------------------------------------------------------
      // Protégé par JWT : Audit de posture DevSecOps (/api/v1/audit & /repos)
      // -----------------------------------------------------------------------
      if (pathname === "/api/v1/audit" || pathname === "/api/v1/audit/repos") {
        if (method !== "GET") {
          res.setHeader("Allow", "GET");
          sendJson(res, 405, { error: "Méthode HTTP non autorisée." });
          return;
        }

        const token = extractBearerToken(req.headers.authorization);
        const claims = token ? verifyJwt(token, auth.jwtSecret) : null;
        if (!claims) {
          res.setHeader("WWW-Authenticate", 'Bearer realm="incident-api"');
          logEvent("WARN", "unauthorized_access", { clientIp, method, path: pathname });
          sendJson(res, 401, { error: "Authentification Bearer JWT valide requise." });
          return;
        }

        const auditRate = checkRateLimit(`audit:${clientIp}`, AUDIT_RATE_LIMIT_MAX_REQUESTS);
        res.setHeader("X-RateLimit-Remaining", String(auditRate.remaining));
        if (!auditRate.allowed) {
          res.setHeader("Retry-After", String(auditRate.retryAfterSeconds));
          logEvent("WARN", "audit_rate_limit_exceeded", { clientIp, sub: claims.sub });
          sendJson(res, 429, { error: "Trop de requêtes d'audit. Réessayez plus tard." });
          return;
        }

        if (pathname === "/api/v1/audit") {
          const repoParam = parsedUrl.searchParams.get("repo") ?? "";
          const refresh = parsedUrl.searchParams.get("refresh") === "1";
          const report = await auditGitHubRepository(repoParam, auditOptions, refresh);
          logEvent("INFO", "repo_audited", {
            sub: claims.sub,
            repo: report.repo.fullName,
            verdict: report.verdict,
            score: report.score,
            cached: report.meta.cached,
          });
          sendJson(res, 200, report);
          return;
        }

        const ownerParam = parsedUrl.searchParams.get("owner") ?? "";
        const result = await listOwnerRepositories(ownerParam, auditOptions);
        logEvent("INFO", "owner_repos_listed", {
          sub: claims.sub,
          owner: result.owner,
          count: result.items.length,
        });
        sendJson(res, 200, result);
        return;
      }

      sendJson(res, 404, { error: "Ressource introuvable." });
    } catch (error: unknown) {
      if (error instanceof AuditError) {
        logEvent("WARN", "audit_error", {
          clientIp,
          path: pathname,
          statusCode: error.statusCode,
        });
        sendJson(res, error.statusCode, { error: error.message });
        return;
      }
      if (error instanceof UnsupportedMediaTypeError) {
        logEvent("WARN", "unsupported_media_type", { clientIp, path: pathname });
        sendJson(res, 415, { error: "Content-Type 'application/json' requis." });
        return;
      }
      if (error instanceof PayloadTooLargeError) {
        logEvent("WARN", "payload_too_large", { clientIp, path: pathname });
        sendJson(res, 413, { error: "Charge utile trop volumineuse (max 10 Ko)." });
        return;
      }
      if (error instanceof InvalidJsonError) {
        logEvent("WARN", "invalid_json", { clientIp, path: pathname });
        sendJson(res, 400, { error: "Format JSON invalide." });
        return;
      }
      // Ne jamais exposer la stack trace côté client en production
      logEvent("ERROR", "unhandled_error", { path: pathname });
      sendJson(res, 500, { error: "Erreur interne du serveur." });
    }
  });

  // Durcissement contre les attaques lentes (Slowloris)
  server.headersTimeout = 10_000;
  server.requestTimeout = 15_000;
  server.keepAliveTimeout = 5_000;

  return server;
}

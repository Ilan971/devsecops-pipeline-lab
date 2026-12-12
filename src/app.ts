import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { randomUUID } from "node:crypto";
import {
  applySecurityHeaders,
  checkRateLimit,
  InvalidJsonError,
  PayloadTooLargeError,
  readJsonBody,
  validateIncidentInput,
  type IncidentSeverity,
} from "./security.ts";

export interface SecurityIncident {
  id: string;
  title: string;
  severity: IncidentSeverity;
  source: string;
  createdAt: string;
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

export function createApp(): Server {
  const incidents: SecurityIncident[] = [
    {
      id: "inc-0001",
      title: "Scan de ports détecté sur interface DMZ",
      severity: "MEDIUM",
      source: "opnsense-fw",
      createdAt: "2026-12-12T10:00:00.000Z",
    },
  ];

  const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    applySecurityHeaders(res);

    const clientIp = req.socket.remoteAddress ?? "unknown";
    const rate = checkRateLimit(clientIp);
    res.setHeader("X-RateLimit-Remaining", String(rate.remaining));

    if (!rate.allowed) {
      logEvent("WARN", "rate_limit_exceeded", { clientIp, path: req.url });
      sendJson(res, 429, { error: "Trop de requêtes. Réessayez plus tard." });
      return;
    }

    const method = req.method ?? "GET";
    const pathname = new URL(req.url ?? "/", "http://localhost").pathname;

    try {
      if ((method === "GET" || method === "HEAD") && pathname === "/health") {
        const body = {
          status: "ok",
          service: "devsecops-pipeline-lab",
          uptimeSeconds: Math.floor(process.uptime()),
        };
        if (method === "HEAD") {
          res.statusCode = 200;
          res.setHeader("Content-Type", "application/json; charset=utf-8");
          res.end();
          return;
        }
        sendJson(res, 200, body);
        return;
      }

      if (method === "GET" && pathname === "/api/v1/incidents") {
        sendJson(res, 200, { count: incidents.length, items: incidents });
        return;
      }

      if (method === "POST" && pathname === "/api/v1/incidents") {
        const rawBody = await readJsonBody(req);
        const validation = validateIncidentInput(rawBody);

        if (!validation.ok) {
          logEvent("WARN", "invalid_incident_payload", {
            clientIp,
            reason: validation.error,
          });
          sendJson(res, 400, { error: validation.error });
          return;
        }

        const created: SecurityIncident = {
          id: randomUUID(),
          title: validation.data.title,
          severity: validation.data.severity,
          source: validation.data.source,
          createdAt: new Date().toISOString(),
        };

        incidents.push(created);
        logEvent("INFO", "incident_created", {
          id: created.id,
          severity: created.severity,
          source: created.source,
        });
        sendJson(res, 201, created);
        return;
      }

      sendJson(res, 404, { error: "Ressource introuvable." });
    } catch (error: unknown) {
      if (error instanceof PayloadTooLargeError) {
        logEvent("WARN", "payload_too_large", { clientIp, path: pathname });
        sendJson(res, 413, { error: "Charge utile trop volumineuse (max 10 Ko)." });
        return;
      }
      if (error instanceof InvalidJsonError) {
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

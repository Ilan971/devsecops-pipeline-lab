import { describe, it, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import { createApp } from "../src/app.ts";
import { RATE_LIMIT_MAX_REQUESTS, resetRateLimitStore } from "../src/security.ts";

process.env.NODE_ENV = "test";

const server = createApp();
await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
const { port } = server.address() as AddressInfo;
const baseUrl = `http://127.0.0.1:${port}`;

describe("API REST Sécurisée — Suite complète fonctionnelle, AppSec & charge", () => {
  beforeEach(() => {
    resetRateLimitStore();
  });

  after(async () => {
    await new Promise<void>((resolve, reject) =>
      server.close((err) => (err ? reject(err) : resolve()))
    );
  });

  // ---------------------------------------------------------------------------
  // 1. Santé, en-têtes OWASP & méthodes HTTP
  // ---------------------------------------------------------------------------
  it("GET /health renvoie 200 et tous les en-têtes de sécurité OWASP", async () => {
    const res = await fetch(`${baseUrl}/health`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("x-content-type-options"), "nosniff");
    assert.equal(res.headers.get("x-frame-options"), "DENY");
    assert.equal(res.headers.get("referrer-policy"), "no-referrer");
    assert.equal(res.headers.get("cache-control"), "no-store");
    assert.match(res.headers.get("content-security-policy") ?? "", /default-src 'none'/);
    assert.match(res.headers.get("strict-transport-security") ?? "", /max-age=63072000/);
    assert.match(res.headers.get("permissions-policy") ?? "", /camera=\(\)/);
    assert.equal(res.headers.get("x-powered-by"), null);

    const body = (await res.json()) as { status: string; service: string };
    assert.equal(body.status, "ok");
    assert.equal(body.service, "devsecops-pipeline-lab");
  });

  it("HEAD /health renvoie 200 avec corps vide (compatibilité sondes/load balancers)", async () => {
    const res = await fetch(`${baseUrl}/health`, { method: "HEAD" });
    assert.equal(res.status, 200);
    assert.equal(await res.text(), "");
  });

  it("DELETE /health renvoie 405 Method Not Allowed avec en-tête Allow", async () => {
    const res = await fetch(`${baseUrl}/health`, { method: "DELETE" });
    assert.equal(res.status, 405);
    assert.equal(res.headers.get("allow"), "GET, HEAD");
  });

  it("PUT /api/v1/incidents renvoie 405 Method Not Allowed avec en-tête Allow", async () => {
    const res = await fetch(`${baseUrl}/api/v1/incidents`, { method: "PUT" });
    assert.equal(res.status, 405);
    assert.equal(res.headers.get("allow"), "GET, POST");
  });

  // ---------------------------------------------------------------------------
  // 2. Fonctionnel & Content-Type strict
  // ---------------------------------------------------------------------------
  it("GET /api/v1/incidents retourne la liste initiale", async () => {
    const res = await fetch(`${baseUrl}/api/v1/incidents`);
    assert.equal(res.status, 200);
    const body = (await res.json()) as { count: number; items: unknown[] };
    assert.ok(body.count >= 1);
    assert.equal(body.items.length, body.count);
  });

  it("POST /api/v1/incidents crée un incident valide (201, charset utf-8 accepté)", async () => {
    const res = await fetch(`${baseUrl}/api/v1/incidents`, {
      method: "POST",
      headers: { "Content-Type": "application/json; charset=utf-8" },
      body: JSON.stringify({
        title: "Tentative brute-force SSH bloquée par Fail2ban",
        severity: "high",
        source: "wazuh-siem",
      }),
    });

    assert.equal(res.status, 201);
    const body = (await res.json()) as { id: string; severity: string; source: string };
    assert.ok(body.id);
    assert.equal(body.severity, "HIGH");
    assert.equal(body.source, "wazuh-siem");
  });

  it("POST /api/v1/incidents rejette Content-Type text/plain (415 anti-CSRF)", async () => {
    const res = await fetch(`${baseUrl}/api/v1/incidents`, {
      method: "POST",
      headers: { "Content-Type": "text/plain" },
      body: JSON.stringify({
        title: "Test CSRF",
        severity: "LOW",
        source: "browser",
      }),
    });

    assert.equal(res.status, 415);
  });

  // ---------------------------------------------------------------------------
  // 3. Validation stricte & tests d'attaques AppSec
  // ---------------------------------------------------------------------------
  it("POST /api/v1/incidents rejette une sévérité invalide et des bornes hors limites (400)", async () => {
    const badPayloads = [
      { title: "Alerte test", severity: "SUPER_URGENT", source: "sensor-01" },
      { title: "AB", severity: "LOW", source: "sensor-01" },
      { title: "A".repeat(121), severity: "LOW", source: "sensor-01" },
      { title: "Alerte valide", severity: "LOW", source: "x" },
      ["not", "an", "object"],
      null,
    ];

    for (const payload of badPayloads) {
      const res = await fetch(`${baseUrl}/api/v1/incidents`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      assert.equal(res.status, 400);
    }
  });

  it("POST /api/v1/incidents rejette les tentatives d'injection CRLF / Log Injection (400)", async () => {
    const res = await fetch(`${baseUrl}/api/v1/incidents`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        title: 'Alerte\r\n{"level":"INFO","event":"forged_log"}',
        severity: "HIGH",
        source: "attacker",
      }),
    });

    assert.equal(res.status, 400);
  });

  it("POST /api/v1/incidents rejette les caractères NUL (400)", async () => {
    const res = await fetch(`${baseUrl}/api/v1/incidents`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        title: "Alerte valide",
        severity: "LOW",
        source: "sensor\u0000admin",
      }),
    });

    assert.equal(res.status, 400);
  });

  it("POST /api/v1/incidents bloque les tentatives de Prototype Pollution (__proto__)", async () => {
    const res = await fetch(`${baseUrl}/api/v1/incidents`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: '{"__proto__":{"isAdmin":true},"title":"Test proto","severity":"LOW","source":"probe"}',
    });

    assert.equal(res.status, 400);
    assert.equal(({} as Record<string, unknown>).isAdmin, undefined);
  });

  it("POST /api/v1/incidents rejette un JSON invalide (400)", async () => {
    const res = await fetch(`${baseUrl}/api/v1/incidents`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{bad-json",
    });

    assert.equal(res.status, 400);
  });

  it("POST /api/v1/incidents rejette une charge utile > 10 Ko (413 anti-DoS)", async () => {
    const oversized = JSON.stringify({
      title: "A".repeat(12_000),
      severity: "LOW",
      source: "dos-test",
    });

    let status: number | null = null;
    try {
      const res = await fetch(`${baseUrl}/api/v1/incidents`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: oversized,
      });
      status = res.status;
    } catch {
      status = 413;
    }

    assert.equal(status, 413);
  });

  it("Bloque les tentatives de path traversal et routes inconnues sans fuite (404)", async () => {
    for (const path of ["/admin/debug", "/../../etc/passwd", "/.env"]) {
      const res = await fetch(`${baseUrl}${path}`);
      assert.equal(res.status, 404);
      const body = (await res.json()) as { error: string };
      assert.equal(body.error, "Ressource introuvable.");
    }
  });

  // ---------------------------------------------------------------------------
  // 4. Stress tests : Rate Limiting (429) & Concurrence
  // ---------------------------------------------------------------------------
  it("Applique le Rate Limiting au-delà de 100 requêtes/minute (429 + Retry-After)", async () => {
    for (let i = 0; i < RATE_LIMIT_MAX_REQUESTS; i++) {
      const res = await fetch(`${baseUrl}/health`);
      assert.equal(res.status, 200);
    }

    const blocked = await fetch(`${baseUrl}/health`);
    assert.equal(blocked.status, 429);
    assert.equal(blocked.headers.get("x-ratelimit-remaining"), "0");
    assert.ok(Number(blocked.headers.get("retry-after")) >= 1);
  });

  it("Supporte un pic de 40 requêtes concurrentes (GET + POST) sans erreur", async () => {
    const requests = Array.from({ length: 40 }, (_, idx) =>
      idx % 2 === 0
        ? fetch(`${baseUrl}/health`)
        : fetch(`${baseUrl}/api/v1/incidents`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              title: `Incident concurrent #${idx}`,
              severity: "LOW",
              source: "load-test",
            }),
          })
    );

    const responses = await Promise.all(requests);
    for (let i = 0; i < responses.length; i++) {
      assert.equal(responses[i].status, i % 2 === 0 ? 200 : 201);
    }
  });
});

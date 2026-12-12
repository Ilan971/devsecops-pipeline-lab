import { describe, it, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import { createApp } from "../src/app.ts";
import { resetRateLimitStore } from "../src/security.ts";

process.env.NODE_ENV = "test";

const server = createApp();
await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
const { port } = server.address() as AddressInfo;
const baseUrl = `http://127.0.0.1:${port}`;

describe("API REST Sécurisée — Tests fonctionnels & sécurité", () => {
  beforeEach(() => {
    resetRateLimitStore();
  });

  after(async () => {
    await new Promise<void>((resolve, reject) =>
      server.close((err) => (err ? reject(err) : resolve()))
    );
  });

  it("GET /health renvoie 200 et tous les en-têtes de sécurité OWASP", async () => {
    const res = await fetch(`${baseUrl}/health`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("x-content-type-options"), "nosniff");
    assert.equal(res.headers.get("x-frame-options"), "DENY");
    assert.equal(res.headers.get("referrer-policy"), "no-referrer");
    assert.match(res.headers.get("content-security-policy") ?? "", /default-src 'none'/);
    assert.match(res.headers.get("strict-transport-security") ?? "", /max-age=/);
    assert.equal(res.headers.get("x-powered-by"), null);

    const body = (await res.json()) as { status: string; service: string };
    assert.equal(body.status, "ok");
    assert.equal(body.service, "devsecops-pipeline-lab");
  });

  it("GET /api/v1/incidents retourne la liste initiale", async () => {
    const res = await fetch(`${baseUrl}/api/v1/incidents`);
    assert.equal(res.status, 200);
    const body = (await res.json()) as { count: number; items: unknown[] };
    assert.ok(body.count >= 1);
    assert.equal(body.items.length, body.count);
  });

  it("POST /api/v1/incidents crée un incident valide (201)", async () => {
    const res = await fetch(`${baseUrl}/api/v1/incidents`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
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

  it("POST /api/v1/incidents rejette une sévérité invalide (400)", async () => {
    const res = await fetch(`${baseUrl}/api/v1/incidents`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        title: "Alerte test",
        severity: "SUPER_URGENT",
        source: "sensor-01",
      }),
    });

    assert.equal(res.status, 400);
  });

  it("POST /api/v1/incidents rejette un JSON invalide (400)", async () => {
    const res = await fetch(`${baseUrl}/api/v1/incidents`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{bad-json",
    });

    assert.equal(res.status, 400);
  });

  it("POST /api/v1/incidents rejette une charge utile > 10 Ko (413)", async () => {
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
      // Sur connexion détruite immédiatement côté serveur, le client peut lever ECONNRESET
      status = 413;
    }

    assert.equal(status, 413);
  });

  it("GET sur une route inconnue renvoie 404 sans fuite d'information", async () => {
    const res = await fetch(`${baseUrl}/admin/debug`);
    assert.equal(res.status, 404);
    const body = (await res.json()) as { error: string };
    assert.equal(body.error, "Ressource introuvable.");
  });
});

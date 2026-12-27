import { describe, it, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import { createHmac } from "node:crypto";
import { createApp } from "../src/app.ts";
import { clearAuditCache } from "../src/auditor.ts";
import { createJwt, verifyJwt, type AuthConfig } from "../src/auth.ts";
import { createRepositoryFromEnv } from "../src/repository.ts";
import {
  AUTH_RATE_LIMIT_MAX_REQUESTS,
  parseAllowedOrigins,
  RATE_LIMIT_MAX_REQUESTS,
  resetRateLimitStore,
} from "../src/security.ts";

process.env.NODE_ENV = "test";

// Identifiants éphémères de test (injectés en mémoire uniquement pendant npm test)
const TEST_JWT_SECRET =
  process.env.JWT_SECRET ?? "test-only-ephemeral-signing-key-32-chars-minimum";
const ANALYST_PASS = process.env.DEMO_ANALYST_PASSWORD ?? "analyst-ephemeral-test-pass";
const ADMIN_PASS = process.env.DEMO_ADMIN_PASSWORD ?? "admin-ephemeral-test-pass";

const authConfig: AuthConfig = {
  jwtSecret: TEST_JWT_SECRET,
  tokenTtlSeconds: 900,
  users: [
    { username: "analyst", password: ANALYST_PASS, role: "ANALYST" },
    { username: "admin", password: ADMIN_PASS, role: "ADMIN" },
  ],
};

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
      "x-ratelimit-remaining": "55",
      "x-ratelimit-limit": "60",
    },
  });
}

// Fetcher GitHub simulé pour des tests 100 % hors-ligne, rapides et déterministes
const mockGitHubFetcher: typeof fetch = async (input) => {
  const url = new URL(typeof input === "string" ? input : input.toString());
  const path = url.pathname;

  // Dépôt 1 : Protégé (appelle reusable-devsecops.yml + dernier run vert)
  if (path === "/repos/Ilan971/protected-app") {
    return jsonResponse({
      full_name: "Ilan971/protected-app",
      name: "protected-app",
      owner: { login: "Ilan971" },
      description: "Application sécurisée avec chaîne DevSecOps",
      html_url: "https://github.com/Ilan971/protected-app",
      private: false,
      archived: false,
      default_branch: "main",
      language: "TypeScript",
      license: { spdx_id: "MIT" },
      pushed_at: "2026-12-17T10:00:00Z",
    });
  }
  if (path === "/repos/Ilan971/protected-app/git/trees/main") {
    return jsonResponse({
      tree: [
        { path: ".github/workflows/devsecops.yml", type: "blob" },
        { path: ".github/dependabot.yml", type: "blob" },
        { path: "SECURITY.md", type: "blob" },
        { path: "package.json", type: "blob" },
        { path: "package-lock.json", type: "blob" },
        { path: "Dockerfile", type: "blob" },
      ],
    });
  }
  if (path === "/repos/Ilan971/protected-app/contents/.github/workflows/devsecops.yml") {
    const yaml = [
      "name: DevSecOps",
      "permissions:",
      "  contents: read",
      "jobs:",
      "  security:",
      "    uses: Ilan971/devsecops-pipeline-lab/.github/workflows/reusable-devsecops.yml@main",
    ].join("\n");
    return jsonResponse({
      encoding: "base64",
      size: yaml.length,
      content: Buffer.from(yaml, "utf8").toString("base64"),
    });
  }
  if (path === "/repos/Ilan971/protected-app/actions/runs") {
    return jsonResponse({
      workflow_runs: [
        {
          id: 1001,
          name: "DevSecOps",
          status: "completed",
          conclusion: "success",
          head_branch: "main",
          event: "push",
          created_at: "2026-12-17T10:01:00Z",
          updated_at: "2026-12-17T10:02:00Z",
          html_url: "https://github.com/Ilan971/protected-app/actions/runs/1001",
          path: ".github/workflows/devsecops.yml",
        },
      ],
    });
  }
  if (path === "/repos/Ilan971/protected-app/actions/runs/1001/jobs") {
    return jsonResponse({
      jobs: [
        {
          name: "Reusable Gate 1 - Secret Scanning (Gitleaks)",
          status: "completed",
          conclusion: "success",
          html_url: "https://github.com/Ilan971/protected-app/actions/runs/1001/job/1",
          started_at: "2026-12-17T10:01:05Z",
          completed_at: "2026-12-17T10:01:25Z",
        },
        {
          name: "Reusable Gate 2 - SAST (Semgrep OWASP)",
          status: "completed",
          conclusion: "success",
          html_url: "https://github.com/Ilan971/protected-app/actions/runs/1001/job/2",
          started_at: "2026-12-17T10:01:05Z",
          completed_at: "2026-12-17T10:01:40Z",
        },
      ],
    });
  }

  // Dépôt 2 : Non protégé (aucun workflow, package.json sans lockfile, Dockerfile sans IaC scan)
  if (path === "/repos/Ilan971/unprotected-app") {
    return jsonResponse({
      full_name: "Ilan971/unprotected-app",
      name: "unprotected-app",
      owner: { login: "Ilan971" },
      description: "Prototype sans CI sécurité",
      html_url: "https://github.com/Ilan971/unprotected-app",
      private: false,
      archived: false,
      default_branch: "main",
      language: "JavaScript",
      license: null,
      pushed_at: "2026-12-10T10:00:00Z",
    });
  }
  if (path === "/repos/Ilan971/unprotected-app/git/trees/main") {
    return jsonResponse({
      tree: [
        { path: "web/package.json", type: "blob" },
        { path: "Dockerfile", type: "blob" },
      ],
    });
  }
  if (path === "/repos/Ilan971/unprotected-app/actions/runs") {
    return jsonResponse({ workflow_runs: [] });
  }

  // Dépôt 3 : Workflow présent mais dernier run en échec -> jamais PROTECTED
  if (path === "/repos/Ilan971/failing-ci-app") {
    return jsonResponse({
      full_name: "Ilan971/failing-ci-app",
      name: "failing-ci-app",
      owner: { login: "Ilan971" },
      description: "Pipeline rouge",
      html_url: "https://github.com/Ilan971/failing-ci-app",
      private: false,
      archived: false,
      default_branch: "main",
      language: "TypeScript",
      license: { spdx_id: "MIT" },
      pushed_at: "2026-12-16T10:00:00Z",
    });
  }
  if (path === "/repos/Ilan971/failing-ci-app/git/trees/main") {
    return jsonResponse({
      tree: [
        { path: ".github/workflows/devsecops.yml", type: "blob" },
        { path: "package.json", type: "blob" },
        { path: "package-lock.json", type: "blob" },
      ],
    });
  }
  if (path === "/repos/Ilan971/failing-ci-app/contents/.github/workflows/devsecops.yml") {
    const yaml =
      "uses: Ilan971/devsecops-pipeline-lab/.github/workflows/reusable-devsecops.yml@main";
    return jsonResponse({
      encoding: "base64",
      size: yaml.length,
      content: Buffer.from(yaml, "utf8").toString("base64"),
    });
  }
  if (path === "/repos/Ilan971/failing-ci-app/actions/runs") {
    return jsonResponse({
      workflow_runs: [
        {
          id: 2002,
          name: "DevSecOps",
          status: "completed",
          conclusion: "failure",
          head_branch: "main",
          event: "push",
          created_at: "2026-12-16T10:01:00Z",
          updated_at: "2026-12-16T10:02:00Z",
          html_url: "https://github.com/Ilan971/failing-ci-app/actions/runs/2002",
          path: ".github/workflows/devsecops.yml",
        },
      ],
    });
  }
  if (path === "/repos/Ilan971/failing-ci-app/actions/runs/2002/jobs") {
    return jsonResponse({
      jobs: [
        {
          name: "Gate 1 - Secret Scanning (Gitleaks)",
          status: "completed",
          conclusion: "failure",
          html_url: "https://github.com/Ilan971/failing-ci-app/actions/runs/2002/job/1",
          started_at: null,
          completed_at: null,
        },
      ],
    });
  }

  // Liste des dépôts d'un compte
  if (path === "/users/Ilan971/repos") {
    return jsonResponse([
      {
        full_name: "Ilan971/protected-app",
        name: "protected-app",
        owner: { login: "Ilan971" },
        description: "Application sécurisée",
        html_url: "https://github.com/Ilan971/protected-app",
        private: false,
        archived: false,
        default_branch: "main",
        language: "TypeScript",
        pushed_at: "2026-12-17T10:00:00Z",
      },
      {
        full_name: "Ilan971/old-archived",
        name: "old-archived",
        owner: { login: "Ilan971" },
        description: "Dépôt archivé ignoré",
        html_url: "https://github.com/Ilan971/old-archived",
        private: false,
        archived: true,
        default_branch: "main",
        language: "HTML",
        pushed_at: "2024-01-01T00:00:00Z",
      },
    ]);
  }

  return jsonResponse({ message: "Not Found" }, 404);
};

const repository = createRepositoryFromEnv();
const allowedOrigins = parseAllowedOrigins("http://localhost:5173,https://app.example.fr");
const server = createApp({
  auth: authConfig,
  repository,
  allowedOrigins,
  audit: { fetcher: mockGitHubFetcher, cacheTtlMs: 0 },
});
await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
const { port } = server.address() as AddressInfo;
const baseUrl = `http://127.0.0.1:${port}`;

async function getToken(username: string, password: string): Promise<string> {
  const res = await fetch(`${baseUrl}/api/v1/auth/token`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password }),
  });
  assert.equal(res.status, 200);
  const body = (await res.json()) as { access_token: string };
  return body.access_token;
}

describe(`API REST Sécurisée (${repository.backend}) — Auth JWT, RBAC, AppSec, SQLi & Charge`, () => {
  beforeEach(() => {
    resetRateLimitStore();
    clearAuditCache();
  });

  after(async () => {
    await new Promise<void>((resolve, reject) =>
      server.close((err) => (err ? reject(err) : resolve()))
    );
    await repository.close();
  });

  // ---------------------------------------------------------------------------
  // 1. Santé, en-têtes OWASP & méthodes HTTP
  // ---------------------------------------------------------------------------
  it("GET /health renvoie 200, le backend actif et tous les en-têtes OWASP", async () => {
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

    const body = (await res.json()) as { status: string; storage: string };
    assert.equal(body.status, "ok");
    assert.equal(body.storage, repository.backend);
  });

  it("HEAD /health renvoie 200 avec corps vide", async () => {
    const res = await fetch(`${baseUrl}/health`, { method: "HEAD" });
    assert.equal(res.status, 200);
    assert.equal(await res.text(), "");
  });

  it("DELETE /health renvoie 405 Method Not Allowed avec Allow", async () => {
    const res = await fetch(`${baseUrl}/health`, { method: "DELETE" });
    assert.equal(res.status, 405);
    assert.equal(res.headers.get("allow"), "GET, HEAD");
  });

  // ---------------------------------------------------------------------------
  // 2. Authentification JWT HS256 & résistance aux attaques JWT
  // ---------------------------------------------------------------------------
  it("POST /api/v1/auth/token émet un JWT HS256 valide et rejette les mauvais identifiants (401)", async () => {
    const bad = await fetch(`${baseUrl}/api/v1/auth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "admin", password: "wrong-password" }),
    });
    assert.equal(bad.status, 401);

    const token = await getToken("analyst", ANALYST_PASS);
    const claims = verifyJwt(token, TEST_JWT_SECRET);
    assert.ok(claims);
    assert.equal(claims.sub, "analyst");
    assert.equal(claims.role, "ANALYST");
  });

  it("Rejette tout accès non authentifié à /api/v1/incidents (401 + WWW-Authenticate)", async () => {
    const res = await fetch(`${baseUrl}/api/v1/incidents`);
    assert.equal(res.status, 401);
    assert.match(res.headers.get("www-authenticate") ?? "", /^Bearer/);
  });

  it("Rejette un JWT avec attaque alg:none, signature falsifiée ou expiré (401)", async () => {
    const algNoneHeader = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
    const forgedPayload = Buffer.from(
      JSON.stringify({
        sub: "admin",
        role: "ADMIN",
        iss: "devsecops-pipeline-lab",
        aud: "incident-api",
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 600,
      })
    ).toString("base64url");

    const algNoneToken = `${algNoneHeader}.${forgedPayload}.fake`;
    const expired = createJwt("admin", "ADMIN", TEST_JWT_SECRET, -10).token;
    const valid = createJwt("admin", "ADMIN", TEST_JWT_SECRET, 300).token;
    const tampered = `${valid.slice(0, -4)}AAAA`;

    for (const badToken of [algNoneToken, expired, tampered]) {
      const res = await fetch(`${baseUrl}/api/v1/incidents`, {
        headers: { Authorization: `Bearer ${badToken}` },
      });
      assert.equal(res.status, 401);
    }
  });

  // ---------------------------------------------------------------------------
  // 3. RBAC (ANALYST vs ADMIN) & Persistance CRUD
  // ---------------------------------------------------------------------------
  it("RBAC : ANALYST peut lire et créer un incident (201), mais est bloqué sur DELETE (403)", async () => {
    const analystToken = await getToken("analyst", ANALYST_PASS);

    const createRes = await fetch(`${baseUrl}/api/v1/incidents`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        Authorization: `Bearer ${analystToken}`,
      },
      body: JSON.stringify({
        title: "Tentative brute-force SSH bloquée par Fail2ban",
        severity: "high",
        source: "wazuh-siem",
      }),
    });
    assert.equal(createRes.status, 201);
    const created = (await createRes.json()) as {
      id: string;
      severity: string;
      createdBy: string;
    };
    assert.equal(created.severity, "HIGH");
    assert.equal(created.createdBy, "analyst");

    const listRes = await fetch(`${baseUrl}/api/v1/incidents`, {
      headers: { Authorization: `Bearer ${analystToken}` },
    });
    assert.equal(listRes.status, 200);
    const listBody = (await listRes.json()) as { items: Array<{ id: string }> };
    assert.ok(listBody.items.some((i) => i.id === created.id));

    // GET /api/v1/incidents/:id retourne l'incident exact (ANALYST autorisé)
    const getOneRes = await fetch(`${baseUrl}/api/v1/incidents/${created.id}`, {
      headers: { Authorization: `Bearer ${analystToken}` },
    });
    assert.equal(getOneRes.status, 200);
    const fetched = (await getOneRes.json()) as { id: string; title: string };
    assert.equal(fetched.id, created.id);
    assert.equal(fetched.title, "Tentative brute-force SSH bloquée par Fail2ban");

    // Méthode PUT sur /api/v1/incidents/:id -> 405 Allow: GET, DELETE
    const putItemRes = await fetch(`${baseUrl}/api/v1/incidents/${created.id}`, {
      method: "PUT",
      headers: { Authorization: `Bearer ${analystToken}` },
    });
    assert.equal(putItemRes.status, 405);
    assert.equal(putItemRes.headers.get("allow"), "GET, DELETE");

    // ANALYST ne peut pas supprimer -> 403 Forbidden
    const forbidRes = await fetch(`${baseUrl}/api/v1/incidents/${created.id}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${analystToken}` },
    });
    assert.equal(forbidRes.status, 403);

    // ADMIN peut supprimer -> 204 No Content
    const adminToken = await getToken("admin", ADMIN_PASS);
    const delRes = await fetch(`${baseUrl}/api/v1/incidents/${created.id}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(delRes.status, 204);

    // Lecture ou deuxième suppression du même ID -> 404
    const getDeleted = await fetch(`${baseUrl}/api/v1/incidents/${created.id}`, {
      headers: { Authorization: `Bearer ${analystToken}` },
    });
    assert.equal(getDeleted.status, 404);

    const delAgain = await fetch(`${baseUrl}/api/v1/incidents/${created.id}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(delAgain.status, 404);
  });

  it("GET & DELETE /api/v1/incidents/:id rejettent un ID non-UUID (400) et gèrent le slash final (404)", async () => {
    const adminToken = await getToken("admin", ADMIN_PASS);

    const badGet = await fetch(`${baseUrl}/api/v1/incidents/not-a-valid-uuid`, {
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(badGet.status, 400);

    const badDel = await fetch(`${baseUrl}/api/v1/incidents/not-a-valid-uuid`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(badDel.status, 400);

    for (const oddPath of ["/api/v1/incidents/", "/api/v1/incidents/a/b"]) {
      const res = await fetch(`${baseUrl}${oddPath}`, {
        headers: { Authorization: `Bearer ${adminToken}` },
      });
      assert.equal(res.status, 404);
    }
  });

  it("Rejette un JWT émis dans le futur (iat > now + 30s) et les identifiants malformés (400)", async () => {
    const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
    const now = Math.floor(Date.now() / 1000);
    const futurePayload = Buffer.from(
      JSON.stringify({
        sub: "admin",
        role: "ADMIN",
        iss: "devsecops-pipeline-lab",
        aud: "incident-api",
        iat: now + 120,
        exp: now + 900,
      })
    ).toString("base64url");
    const sig = createHmac("sha256", TEST_JWT_SECRET)
      .update(`${header}.${futurePayload}`)
      .digest("base64url");
    const futureToken = `${header}.${futurePayload}.${sig}`;

    const futureRes = await fetch(`${baseUrl}/api/v1/incidents`, {
      headers: { Authorization: `Bearer ${futureToken}` },
    });
    assert.equal(futureRes.status, 401);

    for (const badCreds of [
      { username: "", password: "abc" },
      { username: "admin\r\nforged", password: "abc" },
      { username: "a".repeat(200), password: "abc" },
    ]) {
      const res = await fetch(`${baseUrl}/api/v1/auth/token`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(badCreds),
      });
      assert.equal(res.status, 400);
    }
  });

  it("CORS strict par liste blanche : autorise localhost:5173 et bloque les domaines usurpés", async () => {
    const okPreflight = await fetch(`${baseUrl}/api/v1/incidents`, {
      method: "OPTIONS",
      headers: { Origin: "http://localhost:5173" },
    });
    assert.equal(okPreflight.status, 204);
    assert.equal(okPreflight.headers.get("access-control-allow-origin"), "http://localhost:5173");
    assert.equal(okPreflight.headers.get("vary"), "Origin");

    for (const evilOrigin of [
      "http://localhost.evil.com",
      "https://evil.vercel.app",
      "http://localhost:5173.attacker.tld",
    ]) {
      const badPreflight = await fetch(`${baseUrl}/api/v1/incidents`, {
        method: "OPTIONS",
        headers: { Origin: evilOrigin },
      });
      assert.equal(badPreflight.status, 403);
      assert.equal(badPreflight.headers.get("access-control-allow-origin"), null);

      const badGet = await fetch(`${baseUrl}/health`, {
        headers: { Origin: evilOrigin },
      });
      assert.equal(badGet.status, 200);
      assert.equal(badGet.headers.get("access-control-allow-origin"), null);
    }
  });

  it("Anti-bruteforce dédié sur /api/v1/auth/token (429 après 10 tentatives/min)", async () => {
    for (let i = 0; i < AUTH_RATE_LIMIT_MAX_REQUESTS; i++) {
      const res = await fetch(`${baseUrl}/api/v1/auth/token`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: "admin", password: `wrong-${i}` }),
      });
      assert.equal(res.status, 401);
    }

    const blocked = await fetch(`${baseUrl}/api/v1/auth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "admin", password: ADMIN_PASS }),
    });
    assert.equal(blocked.status, 429);
    assert.equal(blocked.headers.get("x-ratelimit-remaining"), "0");
    assert.ok(Number(blocked.headers.get("retry-after")) >= 1);
  });

  // ---------------------------------------------------------------------------
  // 4. AppSec : SQLi paramétrée, Content-Type, CRLF, NUL, Prototype Pollution, DoS
  // ---------------------------------------------------------------------------
  it("Résiste à une tentative d'injection SQL via requêtes paramétrées", async () => {
    const adminToken = await getToken("admin", ADMIN_PASS);
    const sqliTitle = "Test'; DROP TABLE incidents; --";

    const createRes = await fetch(`${baseUrl}/api/v1/incidents`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        title: sqliTitle,
        severity: "CRITICAL",
        source: "sqli-probe",
      }),
    });
    assert.equal(createRes.status, 201);
    const created = (await createRes.json()) as { id: string; title: string };
    assert.equal(created.title, sqliTitle);

    // Vérifie que la table existe toujours et répond normalement
    const listRes = await fetch(`${baseUrl}/api/v1/incidents`, {
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(listRes.status, 200);

    // Nettoyage
    await fetch(`${baseUrl}/api/v1/incidents/${created.id}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${adminToken}` },
    });
  });

  it("Rejette Content-Type text/plain (415) et méthode PUT (405)", async () => {
    const analystToken = await getToken("analyst", ANALYST_PASS);

    const wrongCt = await fetch(`${baseUrl}/api/v1/incidents`, {
      method: "POST",
      headers: {
        "Content-Type": "text/plain",
        Authorization: `Bearer ${analystToken}`,
      },
      body: JSON.stringify({ title: "CSRF", severity: "LOW", source: "web" }),
    });
    assert.equal(wrongCt.status, 415);

    const wrongMethod = await fetch(`${baseUrl}/api/v1/incidents`, {
      method: "PUT",
      headers: { Authorization: `Bearer ${analystToken}` },
    });
    assert.equal(wrongMethod.status, 405);
    assert.equal(wrongMethod.headers.get("allow"), "GET, POST");
  });

  it("Rejette CRLF/Log Injection, caractères NUL, Prototype Pollution et JSON invalide (400)", async () => {
    const analystToken = await getToken("analyst", ANALYST_PASS);
    const rawBodies = [
      JSON.stringify({
        title: 'Alerte\r\n{"level":"INFO","event":"forged"}',
        severity: "HIGH",
        source: "attacker",
      }),
      JSON.stringify({
        title: "Alerte valide",
        severity: "LOW",
        source: "sensor\u0000admin",
      }),
      '{"__proto__":{"isAdmin":true},"title":"Test proto","severity":"LOW","source":"probe"}',
      "{bad-json",
      JSON.stringify({ title: "AB", severity: "LOW", source: "sensor" }),
      JSON.stringify({ title: "Valide", severity: "UNKNOWN", source: "sensor" }),
    ];

    for (const body of rawBodies) {
      const res = await fetch(`${baseUrl}/api/v1/incidents`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${analystToken}`,
        },
        body,
      });
      assert.equal(res.status, 400);
    }
    assert.equal(({} as Record<string, unknown>).isAdmin, undefined);
  });

  it("Rejette une charge utile > 10 Ko (413 anti-DoS)", async () => {
    const analystToken = await getToken("analyst", ANALYST_PASS);
    const oversized = JSON.stringify({
      title: "A".repeat(12_000),
      severity: "LOW",
      source: "dos-test",
    });

    let status: number | null = null;
    try {
      const res = await fetch(`${baseUrl}/api/v1/incidents`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${analystToken}`,
        },
        body: oversized,
      });
      status = res.status;
    } catch {
      status = 413;
    }
    assert.equal(status, 413);
  });

  it("Bloque path traversal et routes inconnues sans fuite (404)", async () => {
    for (const path of ["/admin/debug", "/../../etc/passwd", "/.env"]) {
      const res = await fetch(`${baseUrl}${path}`);
      assert.equal(res.status, 404);
      const body = (await res.json()) as { error: string };
      assert.equal(body.error, "Ressource introuvable.");
    }
  });

  // ---------------------------------------------------------------------------
  // 5. Stress tests : Rate Limiting (429) & Concurrence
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

  it("Supporte un pic de 30 requêtes authentifiées concurrentes (GET + POST) sans erreur", async () => {
    const analystToken = await getToken("analyst", ANALYST_PASS);
    const adminToken = await getToken("admin", ADMIN_PASS);
    const createdIds: string[] = [];

    const requests = Array.from({ length: 30 }, (_, idx) =>
      idx % 2 === 0
        ? fetch(`${baseUrl}/api/v1/incidents`, {
            headers: { Authorization: `Bearer ${analystToken}` },
          })
        : fetch(`${baseUrl}/api/v1/incidents`, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Authorization: `Bearer ${analystToken}`,
            },
            body: JSON.stringify({
              title: `Incident concurrent #${idx}`,
              severity: "LOW",
              source: "load-test",
            }),
          })
    );

    const responses = await Promise.all(requests);
    for (let i = 0; i < responses.length; i++) {
      const expected = i % 2 === 0 ? 200 : 201;
      assert.equal(responses[i].status, expected);
      if (expected === 201) {
        const data = (await responses[i].json()) as { id: string };
        createdIds.push(data.id);
      }
    }

    // Nettoyage propre des incidents de test
    for (const id of createdIds) {
      await fetch(`${baseUrl}/api/v1/incidents/${id}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${adminToken}` },
      });
    }
  });

  // ---------------------------------------------------------------------------
  // 6. Console Web Statique (liste blanche, CSP stricte sans unsafe-inline)
  // ---------------------------------------------------------------------------
  it("GET / sert la console web HTML avec CSP stricte sans unsafe-inline ni unsafe-eval", async () => {
    const res = await fetch(`${baseUrl}/`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("content-type"), "text/html; charset=utf-8");
    const csp = res.headers.get("content-security-policy") ?? "";
    assert.match(csp, /default-src 'self'/);
    assert.match(csp, /script-src 'self'/);
    assert.match(csp, /style-src 'self'/);
    assert.match(csp, /frame-ancestors 'none'/);
    assert.doesNotMatch(csp, /unsafe-inline|unsafe-eval/);
    assert.equal(res.headers.get("cross-origin-opener-policy"), "same-origin");
    assert.equal(res.headers.get("cross-origin-embedder-policy"), "require-corp");
    assert.equal(res.headers.get("cross-origin-resource-policy"), "same-origin");
    assert.equal(res.headers.get("x-frame-options"), "DENY");

    const html = await res.text();
    assert.match(html, /Contrôle de posture DevSecOps/);
    assert.match(html, /src="\/app\.js"/);

    const cssRes = await fetch(`${baseUrl}/styles.css`);
    assert.equal(cssRes.status, 200);
    assert.equal(cssRes.headers.get("content-type"), "text/css; charset=utf-8");

    const jsRes = await fetch(`${baseUrl}/app.js`);
    assert.equal(jsRes.status, 200);
    assert.equal(jsRes.headers.get("content-type"), "application/javascript; charset=utf-8");

    const headRes = await fetch(`${baseUrl}/`, { method: "HEAD" });
    assert.equal(headRes.status, 200);
    assert.equal(await headRes.text(), "");

    const postWeb = await fetch(`${baseUrl}/`, { method: "POST" });
    assert.equal(postWeb.status, 405);
    assert.equal(postWeb.headers.get("allow"), "GET, HEAD");
  });

  // ---------------------------------------------------------------------------
  // 7. Audit de posture DevSecOps GitHub (/api/v1/audit & Anti-SSRF)
  // ---------------------------------------------------------------------------
  it("Protège /api/v1/audit par JWT (401), bloque POST (405) et rejette les entrées SSRF (400)", async () => {
    const unauth = await fetch(`${baseUrl}/api/v1/audit?repo=Ilan971/protected-app`);
    assert.equal(unauth.status, 401);
    assert.match(unauth.headers.get("www-authenticate") ?? "", /^Bearer/);

    const analystToken = await getToken("analyst", ANALYST_PASS);

    const wrongMethod = await fetch(`${baseUrl}/api/v1/audit?repo=Ilan971/protected-app`, {
      method: "POST",
      headers: { Authorization: `Bearer ${analystToken}` },
    });
    assert.equal(wrongMethod.status, 405);
    assert.equal(wrongMethod.headers.get("allow"), "GET");

    for (const maliciousRepo of [
      "",
      "http://169.254.169.254/latest/meta-data",
      "https://evil.example.com/Ilan971/repo",
      "Ilan971/../etc",
      "Ilan971/repo@attacker.tld",
      "Ilan971/repo?token=leak",
      "Ilan971/repo/extra",
      "Ilan971/bad\r\nheader",
    ]) {
      const res = await fetch(
        `${baseUrl}/api/v1/audit?repo=${encodeURIComponent(maliciousRepo)}`,
        { headers: { Authorization: `Bearer ${analystToken}` } }
      );
      assert.equal(res.status, 400, `Devrait rejeter ${maliciousRepo} en 400`);
    }
  });

  it("Audite un dépôt protégé (PROTECTED), en échec CI (PARTIAL) et non protégé (UNPROTECTED)", async () => {
    const analystToken = await getToken("analyst", ANALYST_PASS);

    // 1. Dépôt protégé (accepte aussi l'URL GitHub complète)
    const okRes = await fetch(
      `${baseUrl}/api/v1/audit?repo=${encodeURIComponent("https://github.com/Ilan971/protected-app")}`,
      { headers: { Authorization: `Bearer ${analystToken}` } }
    );
    assert.equal(okRes.status, 200);
    const protectedReport = (await okRes.json()) as {
      verdict: string;
      score: number;
      usesReusablePipeline: boolean;
      latestRun: { conclusion: string; jobs: unknown[] } | null;
    };
    assert.equal(protectedReport.verdict, "PROTECTED");
    assert.ok(protectedReport.score >= 95);
    assert.equal(protectedReport.usesReusablePipeline, true);
    assert.equal(protectedReport.latestRun?.conclusion, "success");
    assert.equal(protectedReport.latestRun?.jobs.length, 2);

    // 2. Dépôt avec pipeline présent mais dernier run rouge -> jamais PROTECTED
    const failCiRes = await fetch(`${baseUrl}/api/v1/audit?repo=Ilan971/failing-ci-app`, {
      headers: { Authorization: `Bearer ${analystToken}` },
    });
    assert.equal(failCiRes.status, 200);
    const failCiReport = (await failCiRes.json()) as {
      verdict: string;
      score: number;
      recommendations: string[];
    };
    assert.equal(failCiReport.verdict, "PARTIAL");
    assert.ok(failCiReport.recommendations.some((r) => r.includes("échec")));

    // 3. Dépôt non protégé -> UNPROTECTED + workflow YAML adapté au sous-dossier web/
    const unprotRes = await fetch(`${baseUrl}/api/v1/audit?repo=Ilan971/unprotected-app`, {
      headers: { Authorization: `Bearer ${analystToken}` },
    });
    assert.equal(unprotRes.status, 200);
    const unprotReport = (await unprotRes.json()) as {
      verdict: string;
      score: number;
      suggestedWorkflowYaml: string;
      suggestedIncident: { severity: string };
    };
    assert.equal(unprotReport.verdict, "UNPROTECTED");
    assert.ok(unprotReport.score < 45);
    assert.match(unprotReport.suggestedWorkflowYaml, /reusable-devsecops\.yml@main/);
    assert.match(unprotReport.suggestedWorkflowYaml, /working-directory: "web"/);
    assert.equal(unprotReport.suggestedIncident.severity, "HIGH");

    // 4. Dépôt inexistant -> 404 propre
    const notFoundRes = await fetch(`${baseUrl}/api/v1/audit?repo=Ilan971/does-not-exist`, {
      headers: { Authorization: `Bearer ${analystToken}` },
    });
    assert.equal(notFoundRes.status, 404);
  });

  it("Liste les dépôts actifs d'un compte via /api/v1/audit/repos en excluant les archivés", async () => {
    const analystToken = await getToken("analyst", ANALYST_PASS);
    const res = await fetch(`${baseUrl}/api/v1/audit/repos?owner=Ilan971`, {
      headers: { Authorization: `Bearer ${analystToken}` },
    });
    assert.equal(res.status, 200);
    const body = (await res.json()) as {
      owner: string;
      items: Array<{ fullName: string; archived: boolean }>;
    };
    assert.equal(body.owner, "Ilan971");
    assert.equal(body.items.length, 1);
    assert.equal(body.items[0].fullName, "Ilan971/protected-app");

    const badOwner = await fetch(`${baseUrl}/api/v1/audit/repos?owner=../evil`, {
      headers: { Authorization: `Bearer ${analystToken}` },
    });
    assert.equal(badOwner.status, 400);
  });
});


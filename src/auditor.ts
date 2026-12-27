import { CONTROL_CHARS_RE } from "./security.ts";

const GITHUB_API_ORIGIN = "https://api.github.com";
const USER_AGENT = "devsecops-pipeline-lab/1.2";
const REQUEST_TIMEOUT_MS = 8_000;
const CACHE_TTL_MS = 60_000;
const MAX_CACHE_ENTRIES = 100;
const MAX_WORKFLOW_FILES_TO_INSPECT = 5;
const MAX_WORKFLOW_BYTES = 128 * 1024;

const OWNER_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/;
const REPO_RE = /^[A-Za-z0-9_.-]{1,100}$/;

export type CheckStatus = "pass" | "warn" | "fail";
export type PostureStatus = "PROTECTED" | "PARTIAL" | "UNPROTECTED";

export interface AuditCheck {
  id: string;
  label: string;
  category: "pipeline" | "scanners" | "hygiene";
  status: CheckStatus;
  points: number;
  maxPoints: number;
  detail: string;
}

export interface AuditJobSummary {
  name: string;
  status: string;
  conclusion: string | null;
  htmlUrl: string;
  startedAt: string | null;
  completedAt: string | null;
}

export interface AuditRunSummary {
  id: number;
  name: string;
  status: string;
  conclusion: string | null;
  branch: string;
  event: string;
  createdAt: string;
  updatedAt: string;
  htmlUrl: string;
  jobs: AuditJobSummary[];
}

export interface RepoAuditReport {
  repo: {
    fullName: string;
    owner: string;
    name: string;
    description: string | null;
    htmlUrl: string;
    private: boolean;
    archived: boolean;
    defaultBranch: string;
    language: string | null;
    license: string | null;
    pushedAt: string | null;
  };
  verdict: PostureStatus;
  verdictLabel: string;
  score: number;
  maxScore: number;
  usesReusablePipeline: boolean;
  detectedStack: {
    hasPackageJson: boolean;
    hasLockfile: boolean;
    hasDockerfile: boolean;
    hasTerraform: boolean;
    workflows: string[];
  };
  checks: AuditCheck[];
  latestRun: AuditRunSummary | null;
  recommendations: string[];
  suggestedWorkflowYaml: string;
  suggestedIncident: {
    title: string;
    severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
    source: string;
  };
  meta: {
    auditedAt: string;
    cached: boolean;
    authenticatedWithToken: boolean;
    rateLimitRemaining: number | null;
    rateLimitLimit: number | null;
  };
}

export interface OwnerRepoSummary {
  fullName: string;
  name: string;
  owner: string;
  description: string | null;
  language: string | null;
  private: boolean;
  archived: boolean;
  defaultBranch: string;
  pushedAt: string | null;
  htmlUrl: string;
}

export interface OwnerReposResult {
  owner: string;
  items: OwnerRepoSummary[];
  meta: {
    fetchedAt: string;
    authenticatedWithToken: boolean;
    includesPrivate: boolean;
    rateLimitRemaining: number | null;
    rateLimitLimit: number | null;
  };
}

export class AuditError extends Error {
  public readonly statusCode: number;

  constructor(statusCode: number, message: string) {
    super(message);
    this.name = "AuditError";
    this.statusCode = statusCode;
  }
}

export interface AuditClientOptions {
  githubToken?: string;
  fetcher?: typeof fetch;
  cacheTtlMs?: number;
}

interface CacheEntry {
  expiresAt: number;
  report: RepoAuditReport;
}

const auditCache = new Map<string, CacheEntry>();

export function clearAuditCache(): void {
  auditCache.clear();
}

/**
 * Valide strictement une référence de dépôt GitHub (owner/repo ou URL https://github.com/owner/repo).
 * Bloque toute tentative de SSRF, traversal ou injection de caractères de contrôle.
 */
export function parseGitHubRepo(
  raw: string
): { owner: string; repo: string; fullName: string } | null {
  if (!raw || raw.length > 200 || CONTROL_CHARS_RE.test(raw)) return null;
  let cleaned = raw.trim();

  if (cleaned.startsWith("https://github.com/")) {
    cleaned = cleaned.slice("https://github.com/".length);
  } else if (cleaned.startsWith("github.com/")) {
    cleaned = cleaned.slice("github.com/".length);
  } else if (cleaned.includes("://") || cleaned.includes("@") || cleaned.includes("?")) {
    return null;
  }

  cleaned = cleaned.replace(/^\/+|\/+$/g, "");
  if (cleaned.endsWith(".git")) {
    cleaned = cleaned.slice(0, -4);
  }

  const parts = cleaned.split("/");
  if (parts.length !== 2) return null;

  const [owner, repo] = parts;
  if (
    !OWNER_RE.test(owner) ||
    !REPO_RE.test(repo) ||
    repo === "." ||
    repo === ".." ||
    repo.includes("..")
  ) {
    return null;
  }

  return { owner, repo, fullName: `${owner}/${repo}` };
}

/**
 * Valide strictement un nom de compte ou d'organisation GitHub.
 */
export function parseGitHubOwner(raw: string): string | null {
  if (!raw || raw.length > 100 || CONTROL_CHARS_RE.test(raw)) return null;
  let cleaned = raw.trim();
  if (cleaned.startsWith("https://github.com/")) {
    cleaned = cleaned.slice("https://github.com/".length);
  } else if (cleaned.startsWith("github.com/")) {
    cleaned = cleaned.slice("github.com/".length);
  } else if (cleaned.includes("://") || cleaned.includes("@") || cleaned.includes("?")) {
    return null;
  }
  cleaned = cleaned.replace(/^\/+|\/+$/g, "");
  if (!OWNER_RE.test(cleaned)) return null;
  return cleaned;
}

interface GitHubResponse<T> {
  ok: boolean;
  status: number;
  data: T | null;
  rateLimitRemaining: number | null;
  rateLimitLimit: number | null;
}

function parseHeaderInt(value: string | null): number | null {
  if (!value) return null;
  const parsed = Number.parseInt(value, 10);
  return Number.isFinite(parsed) ? parsed : null;
}

async function githubApiGet<T>(
  segments: string[],
  query: Record<string, string> | undefined,
  options: AuditClientOptions
): Promise<GitHubResponse<T>> {
  const safePath = segments.map((seg) => encodeURIComponent(seg)).join("/");
  const url = new URL(`/${safePath}`, GITHUB_API_ORIGIN);
  if (url.origin !== GITHUB_API_ORIGIN) {
    throw new AuditError(400, "URL GitHub invalide.");
  }
  if (query) {
    for (const [k, v] of Object.entries(query)) {
      url.searchParams.set(k, v);
    }
  }

  const headers: Record<string, string> = {
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
    "User-Agent": USER_AGENT,
  };
  if (options.githubToken && options.githubToken.trim().length > 0) {
    headers.Authorization = `Bearer ${options.githubToken.trim()}`;
  }

  const doFetch = options.fetcher ?? fetch;
  let response: Response;
  try {
    response = await doFetch(url.toString(), {
      method: "GET",
      headers,
      redirect: "error",
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
  } catch (err: unknown) {
    if (err instanceof Error && err.name === "TimeoutError") {
      throw new AuditError(504, "Délai dépassé lors de la connexion à l'API GitHub.");
    }
    throw new AuditError(502, "Impossible de joindre l'API GitHub pour le moment.");
  }

  const rateLimitRemaining = parseHeaderInt(response.headers.get("x-ratelimit-remaining"));
  const rateLimitLimit = parseHeaderInt(response.headers.get("x-ratelimit-limit"));

  if (!response.ok) {
    return {
      ok: false,
      status: response.status,
      data: null,
      rateLimitRemaining,
      rateLimitLimit,
    };
  }

  let data: T | null = null;
  try {
    data = (await response.json()) as T;
  } catch {
    data = null;
  }

  return {
    ok: true,
    status: response.status,
    data,
    rateLimitRemaining,
    rateLimitLimit,
  };
}

interface GitHubRepoApi {
  full_name: string;
  name: string;
  owner: { login: string };
  description: string | null;
  html_url: string;
  private: boolean;
  archived: boolean;
  default_branch: string;
  language: string | null;
  license: { spdx_id?: string | null; name?: string | null } | null;
  pushed_at: string | null;
}

interface GitHubTreeApi {
  tree?: Array<{ path?: string; type?: string }>;
}

interface GitHubContentApi {
  content?: string;
  encoding?: string;
  size?: number;
}

interface GitHubRunsApi {
  workflow_runs?: Array<{
    id: number;
    name: string;
    status: string;
    conclusion: string | null;
    head_branch: string;
    event: string;
    created_at: string;
    updated_at: string;
    html_url: string;
    path?: string;
  }>;
}

interface GitHubJobsApi {
  jobs?: Array<{
    name: string;
    status: string;
    conclusion: string | null;
    html_url: string;
    started_at: string | null;
    completed_at: string | null;
  }>;
}

interface WorkflowSignals {
  usesReusablePipeline: boolean;
  hasSecretScan: boolean;
  hasSast: boolean;
  hasSca: boolean;
  hasIacAudit: boolean;
  hasDast: boolean;
  hasSbom: boolean;
  hasTests: boolean;
  hasLeastPrivilegePermissions: boolean;
}

function inspectWorkflowContents(contents: string[]): WorkflowSignals {
  const joined = contents.join("\n");
  const lower = joined.toLowerCase();

  const usesReusablePipeline =
    /devsecops-pipeline-lab\/\.github\/workflows\/reusable-devsecops\.yml/i.test(joined);

  const hasSecretScan =
    usesReusablePipeline ||
    /(gitleaks|trufflehog|detect-secrets|secret[-_ ]?scan)/i.test(lower);
  const hasSast =
    usesReusablePipeline ||
    /(semgrep|codeql|sonarcloud|sonarqube|bandit|eslint-plugin-security|\bsast\b)/i.test(lower);
  const hasSca =
    usesReusablePipeline ||
    /(npm audit|yarn audit|pnpm audit|trivy[^\n]{0,80}(?:\bfs\b|vuln)|snyk|osv-scanner|pip-audit|cargo audit|dependency-review)/i.test(
      lower
    );
  const hasIacAudit =
    usesReusablePipeline ||
    /(trivy[^\n]{0,80}(?:config|image)|checkov|tfsec|hadolint|terraform\s+validate|dockle)/i.test(
      lower
    );
  const hasDast = /(zaproxy|zap-baseline|zap-full|nuclei|\bdast\b)/i.test(lower);
  const hasSbom = /(cyclonedx|syft|spdx|\bsbom\b)/i.test(lower);
  const hasTests =
    /(npm test|npm run test|vitest|jest|pytest|go test|cargo test|phpunit|mvn test)/i.test(lower);
  const hasLeastPrivilegePermissions =
    usesReusablePipeline || /permissions:[ \t]*\r?\n[ \t]{1,8}contents:[ \t]*read/i.test(joined);

  return {
    usesReusablePipeline,
    hasSecretScan,
    hasSast,
    hasSca,
    hasIacAudit,
    hasDast,
    hasSbom,
    hasTests,
    hasLeastPrivilegePermissions,
  };
}

function buildSuggestedWorkflowYaml(
  hasPackageJson: boolean,
  packageDir: string,
  hasTestsHint: boolean
): string {
  const lines = [
    "name: DevSecOps Security Gate",
    "",
    "on:",
    "  push:",
    "    branches: [main]",
    "  pull_request:",
    "    branches: [main]",
    "",
    "permissions:",
    "  contents: read",
    "",
    "jobs:",
    "  devsecops:",
    "    uses: Ilan971/devsecops-pipeline-lab/.github/workflows/reusable-devsecops.yml@main",
  ];

  if (hasPackageJson || packageDir !== ".") {
    lines.push("    with:");
    if (packageDir !== ".") {
      lines.push(`      working-directory: "${packageDir}"`);
      lines.push(`      sast-path: "${packageDir}"`);
    }
    lines.push('      audit-level: "high"');
    lines.push(`      run-tests: ${hasTestsHint ? "true" : "false"}`);
  }

  return lines.join("\n");
}

function isSecurityWorkflowPath(pathOrName: string): boolean {
  return /(devsecops|security|secops|codeql|semgrep|gitleaks|trivy|audit)/i.test(pathOrName);
}

/**
 * Audite la posture DevSecOps d'un dépôt GitHub via l'API REST officielle (lecture seule).
 */
export async function auditGitHubRepository(
  rawRepo: string,
  options: AuditClientOptions = {},
  bypassCache = false
): Promise<RepoAuditReport> {
  const parsed = parseGitHubRepo(rawRepo);
  if (!parsed) {
    throw new AuditError(
      400,
      "Format de dépôt invalide. Utilisez 'owner/repo' ou une URL https://github.com/owner/repo."
    );
  }

  const hasToken = Boolean(options.githubToken && options.githubToken.trim().length > 0);
  const cacheKey = `${hasToken ? "auth" : "anon"}:${parsed.fullName.toLowerCase()}`;
  const cacheTtl = options.cacheTtlMs ?? CACHE_TTL_MS;

  if (!bypassCache && cacheTtl > 0) {
    const cached = auditCache.get(cacheKey);
    if (cached && cached.expiresAt > Date.now()) {
      return {
        ...cached.report,
        meta: { ...cached.report.meta, cached: true },
      };
    }
  }

  // 1. Métadonnées du dépôt
  const repoRes = await githubApiGet<GitHubRepoApi>(
    ["repos", parsed.owner, parsed.repo],
    undefined,
    options
  );

  let rateRemaining = repoRes.rateLimitRemaining;
  let rateLimit = repoRes.rateLimitLimit;

  if (!repoRes.ok || !repoRes.data) {
    if (repoRes.status === 404) {
      throw new AuditError(
        404,
        hasToken
          ? `Dépôt '${parsed.fullName}' introuvable ou inaccessible avec le GITHUB_TOKEN configuré.`
          : `Dépôt '${parsed.fullName}' introuvable (s'il est privé, configurez GITHUB_TOKEN dans .env).`
      );
    }
    if (repoRes.status === 403 || repoRes.status === 429) {
      throw new AuditError(
        429,
        hasToken
          ? "Quota de l'API GitHub temporairement atteint. Réessayez dans quelques instants."
          : "Quota anonyme de l'API GitHub atteint (60 req/h). Ajoutez un GITHUB_TOKEN en lecture seule dans .env."
      );
    }
    if (repoRes.status === 401) {
      throw new AuditError(
        502,
        "Le GITHUB_TOKEN configuré côté serveur a été refusé par GitHub (401)."
      );
    }
    throw new AuditError(502, `Erreur API GitHub (HTTP ${repoRes.status}).`);
  }

  const repoData = repoRes.data;
  const defaultBranch = repoData.default_branch || "main";

  // 2. Arborescence du dépôt (1 seul appel) + derniers runs GitHub Actions (en parallèle)
  const [treeRes, runsRes] = await Promise.all([
    githubApiGet<GitHubTreeApi>(
      ["repos", parsed.owner, parsed.repo, "git", "trees", defaultBranch],
      { recursive: "1" },
      options
    ),
    githubApiGet<GitHubRunsApi>(
      ["repos", parsed.owner, parsed.repo, "actions", "runs"],
      { per_page: "10" },
      options
    ),
  ]);

  if (treeRes.rateLimitRemaining !== null) rateRemaining = treeRes.rateLimitRemaining;
  if (runsRes.rateLimitRemaining !== null) rateRemaining = runsRes.rateLimitRemaining;
  if (runsRes.rateLimitLimit !== null) rateLimit = runsRes.rateLimitLimit;

  const treePaths = (treeRes.ok && treeRes.data?.tree ? treeRes.data.tree : [])
    .filter((item) => item.type === "blob" && typeof item.path === "string")
    .map((item) => item.path as string);

  const workflowPaths = treePaths
    .filter((p) => /^\.github\/workflows\/[^/]+\.ya?ml$/i.test(p))
    .sort((a, b) => {
      const aSec = isSecurityWorkflowPath(a) ? 0 : 1;
      const bSec = isSecurityWorkflowPath(b) ? 0 : 1;
      return aSec - bSec || a.localeCompare(b);
    });

  const packageJsonPaths = treePaths.filter((p) => /(^|\/)package\.json$/.test(p));
  const hasPackageJson = packageJsonPaths.length > 0;
  const primaryPackageDir = packageJsonPaths.includes("package.json")
    ? "."
    : packageJsonPaths[0]
      ? packageJsonPaths[0].replace(/\/package\.json$/, "")
      : ".";

  const hasLockfile = treePaths.some((p) =>
    /(^|\/)(package-lock\.json|pnpm-lock\.yaml|yarn\.lock|requirements\.txt|poetry\.lock|uv\.lock|Cargo\.lock|go\.sum|composer\.lock|Gemfile\.lock)$/.test(
      p
    )
  );
  const hasDockerfile = treePaths.some((p) => /(^|\/)Dockerfile(\.[^/]+)?$/i.test(p));
  const hasTerraform = treePaths.some((p) => /\.tf$/i.test(p));
  const hasDependabot = treePaths.some((p) => /^\.github\/dependabot\.ya?ml$/i.test(p));
  const hasSecurityPolicy = treePaths.some((p) =>
    /^(\.github\/)?SECURITY\.md$/i.test(p)
  );
  const hasLicense = Boolean(repoData.license?.spdx_id && repoData.license.spdx_id !== "NOASSERTION");
  const hasTestsDir = treePaths.some((p) => /(^|\/)(tests?|__tests__|spec)\//i.test(p));

  // 3. Lecture du contenu des workflows GitHub Actions (max 5 fichiers)
  const workflowsToFetch = workflowPaths.slice(0, MAX_WORKFLOW_FILES_TO_INSPECT);
  const workflowContents: string[] = [];

  if (workflowsToFetch.length > 0) {
    const contentResponses = await Promise.all(
      workflowsToFetch.map((wfPath) => {
        const fileName = wfPath.slice(".github/workflows/".length);
        return githubApiGet<GitHubContentApi>(
          ["repos", parsed.owner, parsed.repo, "contents", ".github", "workflows", fileName],
          { ref: defaultBranch },
          options
        );
      })
    );

    for (const res of contentResponses) {
      if (res.rateLimitRemaining !== null) rateRemaining = res.rateLimitRemaining;
      if (
        res.ok &&
        res.data?.encoding === "base64" &&
        typeof res.data.content === "string" &&
        (res.data.size ?? 0) <= MAX_WORKFLOW_BYTES
      ) {
        workflowContents.push(Buffer.from(res.data.content, "base64").toString("utf8"));
      }
    }
  }

  const signals = inspectWorkflowContents(workflowContents);

  // 4. Sélection du dernier run pertinent + récupération de ses jobs (gates)
  const allRuns = runsRes.ok && runsRes.data?.workflow_runs ? runsRes.data.workflow_runs : [];
  const defaultBranchRuns = allRuns.filter((r) => r.head_branch === defaultBranch);
  const candidateRuns = defaultBranchRuns.length > 0 ? defaultBranchRuns : allRuns;
  const selectedRun =
    candidateRuns.find((r) => isSecurityWorkflowPath(`${r.name} ${r.path ?? ""}`)) ??
    candidateRuns[0] ??
    null;

  let latestRun: AuditRunSummary | null = null;
  if (selectedRun) {
    const jobsRes = await githubApiGet<GitHubJobsApi>(
      ["repos", parsed.owner, parsed.repo, "actions", "runs", String(selectedRun.id), "jobs"],
      { per_page: "30" },
      options
    );
    if (jobsRes.rateLimitRemaining !== null) rateRemaining = jobsRes.rateLimitRemaining;

    const jobs: AuditJobSummary[] = (jobsRes.ok && jobsRes.data?.jobs ? jobsRes.data.jobs : []).map(
      (j) => ({
        name: j.name,
        status: j.status,
        conclusion: j.conclusion,
        htmlUrl: j.html_url,
        startedAt: j.started_at,
        completedAt: j.completed_at,
      })
    );

    latestRun = {
      id: selectedRun.id,
      name: selectedRun.name,
      status: selectedRun.status,
      conclusion: selectedRun.conclusion,
      branch: selectedRun.head_branch,
      event: selectedRun.event,
      createdAt: selectedRun.created_at,
      updatedAt: selectedRun.updated_at,
      htmlUrl: selectedRun.html_url,
      jobs,
    };
  }

  // 5. Calcul des contrôles et du score / 100
  const activeSecurityScannersCount = [
    signals.hasSecretScan,
    signals.hasSast,
    signals.hasSca,
    signals.hasIacAudit,
  ].filter(Boolean).length;

  const checks: AuditCheck[] = [];

  // Contrôle 1 : Chaîne DevSecOps configurée (20 pts)
  if (signals.usesReusablePipeline) {
    checks.push({
      id: "devsecops-pipeline",
      label: "Chaîne DevSecOps configurée",
      category: "pipeline",
      status: "pass",
      points: 20,
      maxPoints: 20,
      detail: "Appelle directement la chaîne réutilisable reusable-devsecops.yml.",
    });
  } else if (activeSecurityScannersCount >= 3) {
    checks.push({
      id: "devsecops-pipeline",
      label: "Chaîne DevSecOps configurée",
      category: "pipeline",
      status: "pass",
      points: 20,
      maxPoints: 20,
      detail: `Pipeline sécurité dédié détecté (${activeSecurityScannersCount}/4 contrôles fondamentaux actifs).`,
    });
  } else if (workflowPaths.length > 0) {
    checks.push({
      id: "devsecops-pipeline",
      label: "Chaîne DevSecOps configurée",
      category: "pipeline",
      status: "warn",
      points: activeSecurityScannersCount > 0 ? 10 : 5,
      maxPoints: 20,
      detail: `${workflowPaths.length} workflow(s) GitHub Actions détecté(s), mais couverture DevSecOps incomplète (${activeSecurityScannersCount}/4).`,
    });
  } else {
    checks.push({
      id: "devsecops-pipeline",
      label: "Chaîne DevSecOps configurée",
      category: "pipeline",
      status: "fail",
      points: 0,
      maxPoints: 20,
      detail: "Aucun workflow GitHub Actions trouvé dans .github/workflows/.",
    });
  }

  // Contrôle 2 : Dernier pipeline au vert (25 pts)
  const hasSecurityPipeline = signals.usesReusablePipeline || activeSecurityScannersCount >= 2;
  if (latestRun && latestRun.conclusion === "success" && hasSecurityPipeline) {
    const passedJobs = latestRun.jobs.filter((j) => j.conclusion === "success").length;
    checks.push({
      id: "latest-ci-run",
      label: "Dernier contrôle CI au vert",
      category: "pipeline",
      status: "pass",
      points: 25,
      maxPoints: 25,
      detail:
        latestRun.jobs.length > 0
          ? `Workflow « ${latestRun.name} » réussi (${passedJobs}/${latestRun.jobs.length} gates verts sur ${latestRun.branch}).`
          : `Workflow « ${latestRun.name} » réussi sur ${latestRun.branch}.`,
    });
  } else if (latestRun && latestRun.conclusion === "success" && !hasSecurityPipeline) {
    checks.push({
      id: "latest-ci-run",
      label: "Dernier contrôle CI au vert",
      category: "pipeline",
      status: "warn",
      points: 10,
      maxPoints: 25,
      detail: `Dernier run « ${latestRun.name} » vert, mais sans gates DevSecOps complets.`,
    });
  } else if (latestRun && (latestRun.status === "in_progress" || latestRun.status === "queued")) {
    checks.push({
      id: "latest-ci-run",
      label: "Dernier contrôle CI au vert",
      category: "pipeline",
      status: "warn",
      points: 10,
      maxPoints: 25,
      detail: `Workflow « ${latestRun.name} » actuellement en cours d'exécution.`,
    });
  } else if (latestRun) {
    const failedJobs = latestRun.jobs
      .filter((j) => j.conclusion === "failure")
      .map((j) => j.name);
    checks.push({
      id: "latest-ci-run",
      label: "Dernier contrôle CI au vert",
      category: "pipeline",
      status: "fail",
      points: 0,
      maxPoints: 25,
      detail:
        failedJobs.length > 0
          ? `Dernier run « ${latestRun.name} » en échec (${latestRun.conclusion}) : ${failedJobs.join(", ")}.`
          : `Dernier run « ${latestRun.name} » terminé en statut « ${latestRun.conclusion ?? latestRun.status} ».`,
    });
  } else {
    checks.push({
      id: "latest-ci-run",
      label: "Dernier contrôle CI au vert",
      category: "pipeline",
      status: "fail",
      points: 0,
      maxPoints: 25,
      detail: "Aucune exécution GitHub Actions enregistrée sur ce dépôt.",
    });
  }

  // Contrôle 3 : Secret Scanning (12 pts)
  checks.push({
    id: "secret-scanning",
    label: "Détection de secrets (Gitleaks)",
    category: "scanners",
    status: signals.hasSecretScan ? "pass" : "fail",
    points: signals.hasSecretScan ? 12 : 0,
    maxPoints: 12,
    detail: signals.hasSecretScan
      ? "Analyse automatique anti-fuite de mots de passe / clés API détectée."
      : "Aucun scanner de secrets (Gitleaks, TruffleHog) détecté en CI.",
  });

  // Contrôle 4 : SAST (12 pts)
  checks.push({
    id: "sast",
    label: "Analyse statique SAST (Semgrep / CodeQL)",
    category: "scanners",
    status: signals.hasSast ? "pass" : "fail",
    points: signals.hasSast ? 12 : 0,
    maxPoints: 12,
    detail: signals.hasSast
      ? "Relecture statique automatique du code (SAST) configurée."
      : "Aucun scanner SAST (Semgrep OWASP ou CodeQL) détecté en CI.",
  });

  // Contrôle 5 : SCA Dépendances (10 pts)
  checks.push({
    id: "sca",
    label: "Audit des dépendances SCA",
    category: "scanners",
    status: signals.hasSca ? "pass" : "fail",
    points: signals.hasSca ? 10 : 0,
    maxPoints: 10,
    detail: signals.hasSca
      ? "Contrôle des CVE sur les dépendances (npm audit / Trivy FS) détecté."
      : "Aucun contrôle SCA des dépendances tierces détecté en CI.",
  });

  // Contrôle 6 : IaC & Conteneurs (8 pts)
  if (signals.hasIacAudit) {
    checks.push({
      id: "iac-containers",
      label: "Audit IaC & Conteneurs (Trivy)",
      category: "scanners",
      status: "pass",
      points: 8,
      maxPoints: 8,
      detail: "Vérification des configurations Docker / Terraform / IaC détectée.",
    });
  } else if (!hasDockerfile && !hasTerraform) {
    checks.push({
      id: "iac-containers",
      label: "Audit IaC & Conteneurs (Trivy)",
      category: "scanners",
      status: "warn",
      points: 4,
      maxPoints: 8,
      detail: "Aucun Dockerfile ni Terraform détecté ; un contrôle Trivy Config reste recommandé.",
    });
  } else {
    checks.push({
      id: "iac-containers",
      label: "Audit IaC & Conteneurs (Trivy)",
      category: "scanners",
      status: "fail",
      points: 0,
      maxPoints: 8,
      detail: "Dockerfile ou Terraform présent sans audit IaC automatique (Trivy Config).",
    });
  }

  // Contrôle 7 : Verrouillage des dépendances (5 pts)
  if (hasLockfile) {
    checks.push({
      id: "lockfile",
      label: "Dépendances verrouillées (Lockfile)",
      category: "hygiene",
      status: "pass",
      points: 5,
      maxPoints: 5,
      detail: "Fichier de verrouillage présent (installation reproductible garantie).",
    });
  } else if (!hasPackageJson) {
    checks.push({
      id: "lockfile",
      label: "Dépendances verrouillées (Lockfile)",
      category: "hygiene",
      status: "pass",
      points: 5,
      maxPoints: 5,
      detail: "Aucun manifeste npm non verrouillé détecté dans le dépôt.",
    });
  } else {
    checks.push({
      id: "lockfile",
      label: "Dépendances verrouillées (Lockfile)",
      category: "hygiene",
      status: "fail",
      points: 0,
      maxPoints: 5,
      detail: "package.json présent sans package-lock.json / pnpm-lock.yaml / yarn.lock.",
    });
  }

  // Contrôle 8 : Moindre privilège GITHUB_TOKEN (4 pts)
  if (signals.hasLeastPrivilegePermissions) {
    checks.push({
      id: "ci-least-privilege",
      label: "Moindre privilège CI (GITHUB_TOKEN)",
      category: "hygiene",
      status: "pass",
      points: 4,
      maxPoints: 4,
      detail: "Bloc 'permissions: contents: read' appliqué dans le workflow.",
    });
  } else if (workflowPaths.length > 0) {
    checks.push({
      id: "ci-least-privilege",
      label: "Moindre privilège CI (GITHUB_TOKEN)",
      category: "hygiene",
      status: "warn",
      points: 1,
      maxPoints: 4,
      detail: "Restreindre explicitement GITHUB_TOKEN avec 'permissions: contents: read'.",
    });
  } else {
    checks.push({
      id: "ci-least-privilege",
      label: "Moindre privilège CI (GITHUB_TOKEN)",
      category: "hygiene",
      status: "fail",
      points: 0,
      maxPoints: 4,
      detail: "Aucun workflow CI configuré avec restriction de permissions.",
    });
  }

  // Contrôle 9 : Hygiène sécurité dépôt (4 pts)
  const hygieneHits = [hasDependabot, hasSecurityPolicy, hasLicense].filter(Boolean).length;
  const hygieneParts: string[] = [];
  if (hasDependabot) hygieneParts.push("Dependabot");
  if (hasSecurityPolicy) hygieneParts.push("SECURITY.md");
  if (hasLicense) hygieneParts.push(`Licence ${repoData.license?.spdx_id ?? ""}`.trim());

  checks.push({
    id: "repo-hygiene",
    label: "Hygiène dépôt (Dependabot, SECURITY.md, Licence)",
    category: "hygiene",
    status: hygieneHits >= 2 ? "pass" : hygieneHits === 1 ? "warn" : "fail",
    points: hygieneHits >= 2 ? 4 : hygieneHits === 1 ? 2 : 0,
    maxPoints: 4,
    detail:
      hygieneParts.length > 0
        ? `Détecté : ${hygieneParts.join(", ")}.`
        : "Aucun fichier Dependabot, SECURITY.md ni licence détecté.",
  });

  const score = checks.reduce((sum, c) => sum + c.points, 0);
  const maxScore = checks.reduce((sum, c) => sum + c.maxPoints, 0);

  let verdict: PostureStatus;
  let verdictLabel: string;
  if (
    score >= 80 &&
    hasSecurityPipeline &&
    latestRun?.conclusion === "success"
  ) {
    verdict = "PROTECTED";
    verdictLabel = "Protégé";
  } else if (score >= 45 || (workflowPaths.length > 0 && activeSecurityScannersCount >= 1)) {
    verdict = "PARTIAL";
    verdictLabel = "Partiellement protégé";
  } else {
    verdict = "UNPROTECTED";
    verdictLabel = "Non protégé";
  }

  // 6. Recommandations actionnables
  const recommendations: string[] = [];
  if (!signals.usesReusablePipeline && activeSecurityScannersCount < 4) {
    recommendations.push(
      "Ajouter le workflow .github/workflows/devsecops.yml appelant reusable-devsecops.yml pour activer en 10 lignes Gitleaks, Semgrep, SCA et Trivy."
    );
  }
  if (latestRun && latestRun.conclusion && latestRun.conclusion !== "success") {
    recommendations.push(
      `Corriger l'échec du dernier pipeline « ${latestRun.name} » (${latestRun.conclusion}) avant toute mise en ligne.`
    );
  }
  if (hasPackageJson && !hasLockfile) {
    recommendations.push(
      "Commiter un fichier package-lock.json (npm install --package-lock-only) pour verrouiller les dépendances et débloquer npm audit."
    );
  }
  if (!signals.hasLeastPrivilegePermissions && workflowPaths.length > 0) {
    recommendations.push(
      "Déclarer 'permissions: contents: read' en tête de chaque workflow GitHub Actions."
    );
  }
  if (!hasDependabot) {
    recommendations.push(
      "Ajouter .github/dependabot.yml pour recevoir automatiquement les correctifs de sécurité."
    );
  }
  if (!hasSecurityPolicy) {
    recommendations.push(
      "Ajouter un fichier SECURITY.md documentant la procédure de signalement de vulnérabilité."
    );
  }
  if (recommendations.length === 0) {
    recommendations.push(
      "Posture DevSecOps solide : maintenir la branche par défaut protégée avec les checks requis avant fusion."
    );
  }

  const incidentSeverity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" =
    verdict === "UNPROTECTED"
      ? "HIGH"
      : latestRun?.conclusion === "failure"
        ? "HIGH"
        : verdict === "PARTIAL"
          ? "MEDIUM"
          : "LOW";

  const incidentTitle =
    verdict === "PROTECTED"
      ? `Audit DevSecOps conforme : ${repoData.full_name} (${score}/100)`
      : `Posture ${verdictLabel.toLowerCase()} sur ${repoData.full_name} (${score}/100)`;

  const report: RepoAuditReport = {
    repo: {
      fullName: repoData.full_name,
      owner: repoData.owner.login,
      name: repoData.name,
      description: repoData.description,
      htmlUrl: repoData.html_url,
      private: repoData.private,
      archived: repoData.archived,
      defaultBranch,
      language: repoData.language,
      license:
        repoData.license?.spdx_id && repoData.license.spdx_id !== "NOASSERTION"
          ? repoData.license.spdx_id
          : null,
      pushedAt: repoData.pushed_at,
    },
    verdict,
    verdictLabel,
    score,
    maxScore,
    usesReusablePipeline: signals.usesReusablePipeline,
    detectedStack: {
      hasPackageJson,
      hasLockfile,
      hasDockerfile,
      hasTerraform,
      workflows: workflowPaths,
    },
    checks,
    latestRun,
    recommendations,
    suggestedWorkflowYaml: buildSuggestedWorkflowYaml(
      hasPackageJson,
      primaryPackageDir,
      hasTestsDir
    ),
    suggestedIncident: {
      title: incidentTitle.slice(0, 120),
      severity: incidentSeverity,
      source: "devsecops-audit",
    },
    meta: {
      auditedAt: new Date().toISOString(),
      cached: false,
      authenticatedWithToken: hasToken,
      rateLimitRemaining: rateRemaining,
      rateLimitLimit: rateLimit,
    },
  };

  if (cacheTtl > 0) {
    if (auditCache.size >= MAX_CACHE_ENTRIES) {
      const oldestKey = auditCache.keys().next().value;
      if (oldestKey !== undefined) auditCache.delete(oldestKey);
    }
    auditCache.set(cacheKey, { expiresAt: Date.now() + cacheTtl, report });
  }

  return report;
}

/**
 * Liste les dépôts récents d'un compte GitHub pour permettre un audit rapide en un clic.
 */
export async function listOwnerRepositories(
  rawOwner: string,
  options: AuditClientOptions = {}
): Promise<OwnerReposResult> {
  const owner = parseGitHubOwner(rawOwner);
  if (!owner) {
    throw new AuditError(400, "Nom de compte GitHub invalide.");
  }

  const hasToken = Boolean(options.githubToken && options.githubToken.trim().length > 0);
  let includesPrivate = false;
  let reposRes: GitHubResponse<GitHubRepoApi[]>;

  // Si GITHUB_TOKEN est configuré et correspond au compte demandé, inclure les dépôts privés
  if (hasToken) {
    const meRes = await githubApiGet<{ login?: string }>(["user"], undefined, options);
    if (meRes.ok && meRes.data?.login?.toLowerCase() === owner.toLowerCase()) {
      includesPrivate = true;
      reposRes = await githubApiGet<GitHubRepoApi[]>(
        ["user", "repos"],
        { affiliation: "owner", sort: "updated", direction: "desc", per_page: "20" },
        options
      );
    } else {
      reposRes = await githubApiGet<GitHubRepoApi[]>(
        ["users", owner, "repos"],
        { type: "owner", sort: "updated", direction: "desc", per_page: "20" },
        options
      );
    }
  } else {
    reposRes = await githubApiGet<GitHubRepoApi[]>(
      ["users", owner, "repos"],
      { type: "owner", sort: "updated", direction: "desc", per_page: "20" },
      options
    );
  }

  if (!reposRes.ok || !Array.isArray(reposRes.data)) {
    if (reposRes.status === 404) {
      throw new AuditError(404, `Compte GitHub '${owner}' introuvable.`);
    }
    if (reposRes.status === 403 || reposRes.status === 429) {
      throw new AuditError(
        429,
        "Quota de l'API GitHub atteint. Ajoutez un GITHUB_TOKEN en lecture seule dans .env."
      );
    }
    throw new AuditError(502, `Erreur API GitHub (HTTP ${reposRes.status}).`);
  }

  const items: OwnerRepoSummary[] = reposRes.data
    .filter((r) => !r.archived)
    .map((r) => ({
      fullName: r.full_name,
      name: r.name,
      owner: r.owner.login,
      description: r.description,
      language: r.language,
      private: r.private,
      archived: r.archived,
      defaultBranch: r.default_branch || "main",
      pushedAt: r.pushed_at,
      htmlUrl: r.html_url,
    }));

  return {
    owner,
    items,
    meta: {
      fetchedAt: new Date().toISOString(),
      authenticatedWithToken: hasToken,
      includesPrivate,
      rateLimitRemaining: reposRes.rateLimitRemaining,
      rateLimitLimit: reposRes.rateLimitLimit,
    },
  };
}

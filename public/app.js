"use strict";

(() => {
  // État en mémoire vive uniquement (aucun stockage persistant du JWT)
  let session = null; // { token, username, role, expiresAtMs }
  let ttlTimerId = null;
  let activeTab = "audit";
  let activeSeverityFilter = "ALL";
  let incidentsCache = [];
  const auditedReports = new Map(); // fullName (lowercase) -> RepoAuditReport
  let currentReportKey = null;
  let ownerReposCache = [];
  const activityLog = [];

  // Raccourci DOM sécurisé
  const $ = (id) => document.getElementById(id);

  function safeGitHubUrl(raw) {
    if (typeof raw !== "string") return null;
    try {
      const parsed = new URL(raw);
      if (parsed.protocol === "https:" && parsed.hostname === "github.com") {
        return parsed.toString();
      }
    } catch {
      return null;
    }
    return null;
  }

  function formatDate(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "—";
    return d.toLocaleString("fr-FR", {
      day: "2-digit",
      month: "2-digit",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  function setFeedback(el, message, kind) {
    if (!el) return;
    if (!message) {
      el.className = "feedback hidden";
      el.textContent = "";
      return;
    }
    el.className = `feedback feedback-${kind}`;
    el.textContent = message;
  }

  function createBadge(text, variant, extraClass) {
    const span = document.createElement("span");
    span.className = `badge badge-${variant}${extraClass ? ` ${extraClass}` : ""}`;
    span.textContent = text;
    return span;
  }

  function verdictVariant(verdict) {
    if (verdict === "PROTECTED") return "pass";
    if (verdict === "PARTIAL") return "warn";
    return "fail";
  }

  function severityVariant(severity) {
    if (severity === "CRITICAL" || severity === "HIGH") return "fail";
    if (severity === "MEDIUM") return "warn";
    return "neutral";
  }

  function conclusionBadge(status, conclusion) {
    if (status === "in_progress" || status === "queued") {
      return createBadge("En cours", "warn");
    }
    if (conclusion === "success") return createBadge("Succès", "pass");
    if (conclusion === "failure" || conclusion === "timed_out") {
      return createBadge("Échec", "fail");
    }
    if (conclusion === "cancelled") return createBadge("Annulé", "warn");
    if (conclusion === "skipped") return createBadge("Ignoré", "neutral");
    return createBadge(conclusion || status || "Inconnu", "neutral");
  }

  // ---------------------------------------------------------------------------
  // Journal AppSec en direct
  // ---------------------------------------------------------------------------
  function pushActivity(method, path, status, durationMs) {
    const now = new Date().toLocaleTimeString("fr-FR", {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
    activityLog.unshift({ now, method, path, status, durationMs });
    if (activityLog.length > 15) activityLog.pop();
    renderActivityLog();
  }

  function renderActivityLog() {
    const list = $("activity-list");
    const countEl = $("activity-count");
    countEl.textContent = `${activityLog.length} appel${activityLog.length > 1 ? "s" : ""}`;
    const rows = activityLog.map((entry) => {
      const li = document.createElement("li");
      li.className = "activity-row";

      const timeSpan = document.createElement("span");
      timeSpan.className = "activity-time";
      timeSpan.textContent = entry.now;

      const methodSpan = document.createElement("strong");
      methodSpan.textContent = entry.method;

      const pathSpan = document.createElement("span");
      pathSpan.className = "activity-path";
      pathSpan.textContent = entry.path;

      const statusVariant =
        entry.status >= 200 && entry.status < 300
          ? "pass"
          : entry.status >= 400 && entry.status < 500
            ? "warn"
            : "fail";
      const statusBadge = createBadge(String(entry.status), statusVariant);

      const latencySpan = document.createElement("span");
      latencySpan.className = "activity-latency";
      latencySpan.textContent = `${entry.durationMs} ms`;

      li.append(timeSpan, methodSpan, pathSpan, statusBadge, latencySpan);
      return li;
    });
    list.replaceChildren(...rows);
  }

  // ---------------------------------------------------------------------------
  // Client HTTP API (same-origin uniquement)
  // ---------------------------------------------------------------------------
  async function apiRequest(path, options = {}) {
    const method = options.method || "GET";
    const headers = { Accept: "application/json" };
    if (options.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    if (options.auth !== false && session && session.token) {
      headers.Authorization = `Bearer ${session.token}`;
    }

    const start = performance.now();
    const response = await fetch(path, {
      method,
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      credentials: "same-origin",
    });
    const durationMs = Math.max(1, Math.round(performance.now() - start));
    pushActivity(method, path, response.status, durationMs);

    let data = null;
    if (response.status !== 204) {
      try {
        data = await response.json();
      } catch {
        data = null;
      }
    }

    if (response.status === 401 && options.auth !== false && session) {
      logout("Session expirée ou jeton invalide. Veuillez vous reconnecter.");
    }

    return { ok: response.ok, status: response.status, data };
  }

  // ---------------------------------------------------------------------------
  // Santé API /health
  // ---------------------------------------------------------------------------
  async function checkHealth() {
    const chip = $("health-chip");
    const text = $("health-text");
    const ghHint = $("github-mode-hint");
    try {
      const res = await apiRequest("/health", { auth: false });
      if (res.ok && res.data && res.data.status === "ok") {
        chip.className = "status-chip is-ok";
        text.textContent = `API OK · ${res.data.storage}`;
        if (ghHint) {
          ghHint.textContent = res.data.githubTokenConfigured
            ? "Mode authentifié (GITHUB_TOKEN actif : dépôts publics & privés, 5 000 req/h)."
            : "Mode public (60 req/h). Ajoutez GITHUB_TOKEN dans .env pour vos dépôts privés.";
        }
      } else {
        chip.className = "status-chip is-error";
        text.textContent = `API dégradée (${res.status})`;
      }
    } catch {
      chip.className = "status-chip is-error";
      text.textContent = "API injoignable";
    }
  }

  // ---------------------------------------------------------------------------
  // Authentification & Navigation
  // ---------------------------------------------------------------------------
  function updateTtlLabel() {
    const ttlEl = $("session-ttl");
    if (!session) {
      ttlEl.textContent = "";
      return;
    }
    const remainingSec = Math.max(0, Math.floor((session.expiresAtMs - Date.now()) / 1000));
    if (remainingSec === 0) {
      logout("Votre jeton JWT (15 min) a expiré. Reconnectez-vous.");
      return;
    }
    const mins = Math.floor(remainingSec / 60);
    const secs = String(remainingSec % 60).padStart(2, "0");
    ttlEl.textContent = `${mins}:${secs}`;
  }

  function switchTab(tab) {
    activeTab = tab;
    const isAudit = tab === "audit";
    $("tab-audit").setAttribute("aria-selected", String(isAudit));
    $("tab-incidents").setAttribute("aria-selected", String(!isAudit));
    $("view-audit").classList.toggle("hidden", !isAudit);
    $("view-incidents").classList.toggle("hidden", isAudit);
    if (!isAudit && session) {
      void loadIncidents();
    }
  }

  function applySessionUi() {
    const loggedIn = Boolean(session);
    $("view-auth").classList.toggle("hidden", loggedIn);
    $("main-tabs").classList.toggle("hidden", !loggedIn);
    $("session-pill").classList.toggle("hidden", !loggedIn);

    if (loggedIn) {
      $("session-user-label").textContent = `${session.username} · ${session.role}`;
      const rbacHint = $("rbac-hint");
      rbacHint.textContent =
        session.role === "ADMIN"
          ? "Connecté en ADMIN : vous pouvez lire, créer et supprimer (204) des incidents."
          : "Connecté en ANALYST : lecture et création autorisées ; cliquez sur Supprimer pour observer le blocage RBAC (403).";
      updateTtlLabel();
      switchTab(activeTab);
    } else {
      $("view-audit").classList.add("hidden");
      $("view-incidents").classList.add("hidden");
    }
  }

  function clearSessionFeedbacks() {
    for (const id of [
      "audit-feedback",
      "owner-feedback",
      "report-action-feedback",
      "incident-feedback",
      "incidents-list-feedback",
    ]) {
      setFeedback($(id), "", "info");
    }
  }

  function logout(reasonMessage) {
    session = null;
    if (ttlTimerId !== null) {
      clearInterval(ttlTimerId);
      ttlTimerId = null;
    }
    clearSessionFeedbacks();
    applySessionUi();
    if (reasonMessage) {
      setFeedback($("login-feedback"), reasonMessage, "info");
    }
  }

  async function handleLogin(event) {
    event.preventDefault();
    const feedback = $("login-feedback");
    const submitBtn = $("login-submit");
    const username = $("login-username").value.trim();
    const password = $("login-password").value;

    setFeedback(feedback, "", "info");
    submitBtn.disabled = true;
    submitBtn.textContent = "Authentification…";

    try {
      const res = await apiRequest("/api/v1/auth/token", {
        method: "POST",
        auth: false,
        body: { username, password },
      });

      if (!res.ok || !res.data || !res.data.access_token) {
        const msg =
          res.data && res.data.error
            ? `${res.data.error} (HTTP ${res.status})`
            : `Échec de connexion (HTTP ${res.status}).`;
        setFeedback(feedback, msg, "error");
        return;
      }

      session = {
        token: res.data.access_token,
        username,
        role: res.data.role,
        expiresAtMs: Date.now() + Number(res.data.expires_in || 900) * 1000,
      };
      $("login-password").value = "";

      if (ttlTimerId !== null) clearInterval(ttlTimerId);
      ttlTimerId = setInterval(updateTtlLabel, 1000);

      applySessionUi();
      if (activeTab === "audit") {
        void loadIncidents();
      }
    } catch {
      setFeedback(feedback, "Erreur réseau lors de l'authentification.", "error");
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = "Ouvrir une session JWT";
    }
  }

  // ---------------------------------------------------------------------------
  // Audit de posture DevSecOps GitHub
  // ---------------------------------------------------------------------------
  function renderSessionSummary() {
    const panel = $("session-summary-panel");
    const tbody = $("session-summary-tbody");
    $("audit-count-badge").textContent = String(auditedReports.size);

    if (auditedReports.size === 0) {
      panel.classList.add("hidden");
      return;
    }

    panel.classList.remove("hidden");
    const rows = Array.from(auditedReports.entries()).map(([key, report]) => {
      const tr = document.createElement("tr");
      if (key === currentReportKey) tr.className = "is-active";

      const tdRepo = document.createElement("td");
      tdRepo.className = "mono";
      tdRepo.textContent = report.repo.fullName;

      const tdVerdict = document.createElement("td");
      tdVerdict.append(createBadge(report.verdictLabel, verdictVariant(report.verdict)));

      const tdScore = document.createElement("td");
      tdScore.className = "mono";
      tdScore.textContent = `${report.score} / ${report.maxScore}`;

      const tdReusable = document.createElement("td");
      tdReusable.append(
        report.usesReusablePipeline
          ? createBadge("Oui", "pass")
          : createBadge("Non", "neutral")
      );

      const tdRun = document.createElement("td");
      if (report.latestRun) {
        tdRun.append(conclusionBadge(report.latestRun.status, report.latestRun.conclusion));
      } else {
        tdRun.append(createBadge("Aucun run", "fail"));
      }

      const tdAction = document.createElement("td");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-secondary btn-sm";
      btn.textContent = "Détails";
      btn.addEventListener("click", () => {
        currentReportKey = key;
        renderAuditReport(report);
        renderSessionSummary();
      });
      tdAction.append(btn);

      tr.append(tdRepo, tdVerdict, tdScore, tdReusable, tdRun, tdAction);
      return tr;
    });

    tbody.replaceChildren(...rows);
  }

  function renderAuditReport(report) {
    const panel = $("audit-report-panel");
    panel.classList.remove("hidden");
    setFeedback($("report-action-feedback"), "", "info");

    const link = $("report-repo-link");
    link.textContent = report.repo.fullName;
    const safeRepoUrl = safeGitHubUrl(report.repo.htmlUrl);
    if (safeRepoUrl) {
      link.href = safeRepoUrl;
    } else {
      link.removeAttribute("href");
    }

    const vVariant = verdictVariant(report.verdict);
    const verdictBadge = $("report-verdict-badge");
    verdictBadge.className = `badge badge-lg badge-${vVariant}`;
    verdictBadge.textContent = report.verdictLabel;

    const visBadge = $("report-visibility-badge");
    visBadge.textContent = report.repo.private ? "Privé" : "Public";

    $("report-description").textContent =
      report.repo.description || "Aucune description renseignée sur ce dépôt GitHub.";

    // Métadonnées dépôt
    const metaItems = [
      `Branche : ${report.repo.defaultBranch}`,
      report.repo.language ? `Langage : ${report.repo.language}` : null,
      report.repo.license ? `Licence : ${report.repo.license}` : "Licence : absente",
      `Dernier push : ${formatDate(report.repo.pushedAt)}`,
      report.usesReusablePipeline ? "Chaîne reusable-devsecops.yml détectée" : null,
    ].filter(Boolean);

    const metaNodes = metaItems.map((txt) => {
      const span = document.createElement("span");
      span.textContent = txt;
      return span;
    });
    $("report-meta-row").replaceChildren(...metaNodes);

    // Score + barre progress native (zéro style inline)
    $("report-score-value").textContent = String(report.score);
    const progress = $("report-score-progress");
    progress.max = report.maxScore;
    progress.value = report.score;
    progress.className = `score-progress is-${vVariant}`;

    // Quota GitHub
    const quotaParts = [
      report.meta.cached ? "Résultat en cache (60 s)" : `Audité à ${formatDate(report.meta.auditedAt)}`,
      report.meta.authenticatedWithToken ? "GITHUB_TOKEN actif" : "Mode public",
    ];
    if (report.meta.rateLimitRemaining !== null && report.meta.rateLimitLimit !== null) {
      quotaParts.push(
        `Quota GitHub : ${report.meta.rateLimitRemaining}/${report.meta.rateLimitLimit}`
      );
    }
    $("report-quota-hint").textContent = quotaParts.join(" · ");

    // Liste des 9 contrôles
    const checkNodes = report.checks.map((chk) => {
      const li = document.createElement("li");
      li.className = "check-item";

      const badgeLabel =
        chk.status === "pass" ? "OK" : chk.status === "warn" ? "Partiel" : "Manquant";
      const badge = createBadge(badgeLabel, chk.status);

      const content = document.createElement("div");
      const title = document.createElement("div");
      title.className = "check-label";
      title.textContent = chk.label;
      const detail = document.createElement("div");
      detail.className = "check-detail";
      detail.textContent = chk.detail;
      content.append(title, detail);

      const pts = document.createElement("span");
      pts.className = "check-points";
      pts.textContent = `${chk.points}/${chk.maxPoints}`;

      li.append(badge, content, pts);
      return li;
    });
    $("report-checks-list").replaceChildren(...checkNodes);

    // Dernier pipeline GitHub Actions + jobs
    const runLink = $("report-run-link");
    const runSummary = $("report-run-summary");
    const jobsList = $("report-jobs-list");

    if (report.latestRun) {
      const safeRunUrl = safeGitHubUrl(report.latestRun.htmlUrl);
      if (safeRunUrl) {
        runLink.href = safeRunUrl;
        runLink.classList.remove("hidden");
      } else {
        runLink.classList.add("hidden");
      }

      const summaryWrap = document.createElement("div");
      summaryWrap.className = "report-meta-row";
      summaryWrap.append(
        conclusionBadge(report.latestRun.status, report.latestRun.conclusion)
      );
      const runInfo = document.createElement("span");
      runInfo.textContent = `${report.latestRun.name} · branche ${report.latestRun.branch} · ${formatDate(report.latestRun.updatedAt)}`;
      summaryWrap.append(runInfo);
      runSummary.replaceChildren(summaryWrap);

      if (report.latestRun.jobs.length > 0) {
        const jobNodes = report.latestRun.jobs.map((job) => {
          const li = document.createElement("li");
          li.className = "job-row";

          const safeJobUrl = safeGitHubUrl(job.htmlUrl);
          if (safeJobUrl) {
            const a = document.createElement("a");
            a.className = "job-name";
            a.href = safeJobUrl;
            a.target = "_blank";
            a.rel = "noopener noreferrer";
            a.textContent = job.name;
            li.append(a);
          } else {
            const span = document.createElement("span");
            span.className = "job-name";
            span.textContent = job.name;
            li.append(span);
          }

          li.append(conclusionBadge(job.status, job.conclusion));
          return li;
        });
        jobsList.replaceChildren(...jobNodes);
      } else {
        const emptyJob = document.createElement("li");
        emptyJob.className = "job-row";
        emptyJob.textContent = "Aucun détail de job disponible pour cette exécution.";
        jobsList.replaceChildren(emptyJob);
      }
    } else {
      runLink.classList.add("hidden");
      const noRun = document.createElement("div");
      noRun.className = "empty-state";
      noRun.textContent = "Aucune exécution GitHub Actions détectée sur ce dépôt.";
      runSummary.replaceChildren(noRun);
      jobsList.replaceChildren();
    }

    // Recommandations
    const recoNodes = report.recommendations.map((rec) => {
      const li = document.createElement("li");
      li.textContent = rec;
      return li;
    });
    $("report-reco-list").replaceChildren(...recoNodes);

    // YAML suggéré
    $("report-yaml-code").textContent = report.suggestedWorkflowYaml;
  }

  async function runAudit(repoInput, refresh = false) {
    const feedback = $("audit-feedback");
    const submitBtn = $("audit-repo-submit");
    const trimmed = repoInput.trim();
    if (!trimmed) return null;

    setFeedback(feedback, "", "info");
    submitBtn.disabled = true;
    submitBtn.textContent = "Audit en cours…";

    try {
      const params = new URLSearchParams({ repo: trimmed });
      if (refresh) params.set("refresh", "1");
      const res = await apiRequest(`/api/v1/audit?${params.toString()}`);

      if (!res.ok || !res.data) {
        const msg =
          res.data && res.data.error
            ? res.data.error
            : `Impossible d'auditer ce dépôt (HTTP ${res.status}).`;
        setFeedback(feedback, msg, "error");
        return null;
      }

      const report = res.data;
      const key = report.repo.fullName.toLowerCase();
      auditedReports.set(key, report);
      currentReportKey = key;

      $("audit-repo-input").value = report.repo.fullName;
      renderSessionSummary();
      renderAuditReport(report);
      renderOwnerReposList();
      return report;
    } catch {
      setFeedback(feedback, "Erreur réseau lors de l'audit du dépôt.", "error");
      return null;
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = "Auditer le dépôt";
    }
  }

  function renderOwnerReposList() {
    const list = $("owner-repos-list");
    if (ownerReposCache.length === 0) return;

    const cards = ownerReposCache.map((repo) => {
      const card = document.createElement("div");
      card.className = "owner-repo-card";

      const top = document.createElement("div");
      const head = document.createElement("div");
      head.className = "owner-repo-head";

      const nameEl = document.createElement("span");
      nameEl.className = "owner-repo-name";
      nameEl.textContent = repo.name;
      nameEl.title = repo.fullName;

      const audited = auditedReports.get(repo.fullName.toLowerCase());
      const badge = audited
        ? createBadge(`${audited.verdictLabel} (${audited.score})`, verdictVariant(audited.verdict))
        : createBadge(repo.private ? "Privé" : "Public", "neutral");

      head.append(nameEl, badge);
      top.append(head);

      const desc = document.createElement("p");
      desc.className = "owner-repo-desc";
      desc.textContent = repo.description || "Pas de description.";
      top.append(desc);

      const foot = document.createElement("div");
      foot.className = "owner-repo-foot";

      const meta = document.createElement("span");
      meta.textContent = repo.language || "Multi-stack";

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-secondary btn-sm";
      btn.textContent = audited ? "Voir / Re-tester" : "Auditer";
      btn.addEventListener("click", () => {
        void runAudit(repo.fullName, false);
      });

      foot.append(meta, btn);
      card.append(top, foot);
      return card;
    });

    list.replaceChildren(...cards);
  }

  async function handleListOwnerRepos(event) {
    event.preventDefault();
    const feedback = $("owner-feedback");
    const submitBtn = $("owner-repos-submit");
    const owner = $("owner-input").value.trim();
    if (!owner) return;

    setFeedback(feedback, "", "info");
    submitBtn.disabled = true;
    submitBtn.textContent = "Chargement…";

    try {
      const params = new URLSearchParams({ owner });
      const res = await apiRequest(`/api/v1/audit/repos?${params.toString()}`);

      if (!res.ok || !res.data) {
        const msg =
          res.data && res.data.error
            ? res.data.error
            : `Impossible de lister les dépôts (HTTP ${res.status}).`;
        setFeedback(feedback, msg, "error");
        return;
      }

      ownerReposCache = res.data.items || [];
      $("owner-repos-panel").classList.remove("hidden");
      $("owner-repos-title").textContent = `Projets de ${res.data.owner} (${ownerReposCache.length})`;
      $("owner-repos-subtitle").textContent = res.data.meta.includesPrivate
        ? "Dépôts publics et privés triés par mise à jour récente."
        : "Dépôts publics triés par mise à jour récente (ajoutez GITHUB_TOKEN dans .env pour inclure les privés).";

      if (ownerReposCache.length === 0) {
        const empty = document.createElement("div");
        empty.className = "empty-state";
        empty.textContent = "Aucun dépôt actif trouvé pour ce compte.";
        $("owner-repos-list").replaceChildren(empty);
      } else {
        renderOwnerReposList();
      }
    } catch {
      setFeedback(feedback, "Erreur réseau lors du chargement des dépôts.", "error");
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = "Lister les projets";
    }
  }

  async function handleBatchAudit() {
    const batchBtn = $("audit-batch-btn");
    const targets = ownerReposCache.slice(0, 5);
    if (targets.length === 0) return;

    batchBtn.disabled = true;
    for (let i = 0; i < targets.length; i++) {
      batchBtn.textContent = `Audit ${i + 1}/${targets.length}…`;
      const result = await runAudit(targets[i].fullName, false);
      if (!result) break;
    }
    batchBtn.disabled = false;
    batchBtn.textContent = "Auditer les 5 plus récents";
  }

  async function handleCreateIncidentFromReport() {
    if (!currentReportKey) return;
    const report = auditedReports.get(currentReportKey);
    if (!report) return;

    const btn = $("report-create-incident-btn");
    const feedback = $("report-action-feedback");
    btn.disabled = true;

    try {
      const res = await apiRequest("/api/v1/incidents", {
        method: "POST",
        body: report.suggestedIncident,
      });

      if (!res.ok) {
        const msg =
          res.data && res.data.error
            ? res.data.error
            : `Création impossible (HTTP ${res.status}).`;
        setFeedback(feedback, msg, "error");
        return;
      }

      setFeedback(
        feedback,
        `Incident créé (${report.suggestedIncident.severity}) dans l'API SOC : « ${report.suggestedIncident.title} ».`,
        "success"
      );
      void loadIncidents();
    } catch {
      setFeedback(feedback, "Erreur réseau lors de la création de l'incident.", "error");
    } finally {
      btn.disabled = false;
    }
  }

  async function handleCopyYaml() {
    const code = $("report-yaml-code").textContent || "";
    const btn = $("copy-yaml-btn");
    if (!code) return;
    try {
      await navigator.clipboard.writeText(code);
      btn.textContent = "YAML copié";
      setTimeout(() => {
        btn.textContent = "Copier le YAML";
      }, 1800);
    } catch {
      setFeedback(
        $("report-action-feedback"),
        "Copie presse-papiers indisponible dans ce navigateur : sélectionnez le bloc YAML manuellement.",
        "info"
      );
    }
  }

  // ---------------------------------------------------------------------------
  // Incidents & Démonstration RBAC
  // ---------------------------------------------------------------------------
  function renderIncidentsList() {
    const list = $("incidents-list");
    $("incidents-count-badge").textContent = String(incidentsCache.length);

    const filtered =
      activeSeverityFilter === "ALL"
        ? incidentsCache
        : incidentsCache.filter((item) => item.severity === activeSeverityFilter);

    if (filtered.length === 0) {
      const li = document.createElement("li");
      li.className = "empty-state";
      li.textContent = "Aucun incident pour ce filtre.";
      list.replaceChildren(li);
      return;
    }

    const nodes = filtered.map((item) => {
      const li = document.createElement("li");
      li.className = "incident-item";

      const main = document.createElement("div");
      main.className = "incident-main";

      const title = document.createElement("div");
      title.className = "incident-title";
      title.textContent = item.title;

      const meta = document.createElement("div");
      meta.className = "incident-meta";
      meta.append(createBadge(item.severity, severityVariant(item.severity)));

      const sourceSpan = document.createElement("span");
      sourceSpan.className = "mono";
      sourceSpan.textContent = `source: ${item.source}`;

      const bySpan = document.createElement("span");
      bySpan.textContent = `par ${item.createdBy}`;

      const dateSpan = document.createElement("span");
      dateSpan.textContent = formatDate(item.createdAt);

      meta.append(sourceSpan, bySpan, dateSpan);
      main.append(title, meta);

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn btn-danger btn-sm";
      delBtn.textContent = "Supprimer";
      delBtn.addEventListener("click", () => {
        void handleDeleteIncident(item.id, delBtn);
      });

      li.append(main, delBtn);
      return li;
    });

    list.replaceChildren(...nodes);
  }

  async function loadIncidents() {
    if (!session) return;
    const res = await apiRequest("/api/v1/incidents");
    if (res.ok && res.data && Array.isArray(res.data.items)) {
      incidentsCache = res.data.items;
      renderIncidentsList();
    }
  }

  async function handleCreateIncident(event) {
    event.preventDefault();
    const feedback = $("incident-feedback");
    const submitBtn = $("incident-submit");
    const title = $("incident-title").value.trim();
    const severity = $("incident-severity").value;
    const source = $("incident-source").value.trim();

    setFeedback(feedback, "", "info");
    submitBtn.disabled = true;

    try {
      const res = await apiRequest("/api/v1/incidents", {
        method: "POST",
        body: { title, severity, source },
      });

      if (!res.ok) {
        const msg =
          res.data && res.data.error
            ? `${res.data.error} (HTTP ${res.status})`
            : `Création refusée (HTTP ${res.status}).`;
        setFeedback(feedback, msg, "error");
        return;
      }

      $("incident-title").value = "";
      setFeedback(feedback, `Incident enregistré (HTTP 201 · ID ${res.data.id}).`, "success");
      await loadIncidents();
    } catch {
      setFeedback(feedback, "Erreur réseau lors de la création.", "error");
    } finally {
      submitBtn.disabled = false;
    }
  }

  async function handleDeleteIncident(id, buttonEl) {
    const feedback = $("incidents-list-feedback");
    setFeedback(feedback, "", "info");
    buttonEl.disabled = true;

    try {
      const res = await apiRequest(`/api/v1/incidents/${encodeURIComponent(id)}`, {
        method: "DELETE",
      });

      if (res.status === 204) {
        setFeedback(feedback, "Incident supprimé avec succès (HTTP 204 · rôle ADMIN).", "success");
        await loadIncidents();
        return;
      }

      if (res.status === 403) {
        setFeedback(
          feedback,
          `Blocage RBAC vérifié (HTTP 403) : ${(res.data && res.data.error) || "Rôle ADMIN requis."}`,
          "error"
        );
        return;
      }

      setFeedback(
        feedback,
        `${(res.data && res.data.error) || "Suppression impossible"} (HTTP ${res.status}).`,
        "error"
      );
    } catch {
      setFeedback(feedback, "Erreur réseau lors de la suppression.", "error");
    } finally {
      buttonEl.disabled = false;
    }
  }

  // ---------------------------------------------------------------------------
  // Initialisation des événements
  // ---------------------------------------------------------------------------
  function init() {
    $("login-form").addEventListener("submit", (e) => void handleLogin(e));
    $("logout-btn").addEventListener("click", () => logout("Vous êtes déconnecté."));

    $("preset-analyst").addEventListener("click", () => {
      $("login-username").value = "analyst";
      $("login-password").focus();
    });
    $("preset-admin").addEventListener("click", () => {
      $("login-username").value = "admin";
      $("login-password").focus();
    });

    $("tab-audit").addEventListener("click", () => switchTab("audit"));
    $("tab-incidents").addEventListener("click", () => switchTab("incidents"));

    $("audit-repo-form").addEventListener("submit", (e) => {
      e.preventDefault();
      void runAudit($("audit-repo-input").value, false);
    });

    for (const quickBtnId of ["quick-lab-btn", "quick-sae-btn"]) {
      const btn = $(quickBtnId);
      btn.addEventListener("click", () => {
        const repo = btn.getAttribute("data-repo") || "";
        $("audit-repo-input").value = repo;
        void runAudit(repo, false);
      });
    }

    $("owner-repos-form").addEventListener("submit", (e) => void handleListOwnerRepos(e));
    $("audit-batch-btn").addEventListener("click", () => void handleBatchAudit());
    $("report-refresh-btn").addEventListener("click", () => {
      if (currentReportKey) {
        const report = auditedReports.get(currentReportKey);
        if (report) void runAudit(report.repo.fullName, true);
      }
    });
    $("report-create-incident-btn").addEventListener(
      "click",
      () => void handleCreateIncidentFromReport()
    );
    $("copy-yaml-btn").addEventListener("click", () => void handleCopyYaml());

    $("incident-form").addEventListener("submit", (e) => void handleCreateIncident(e));
    $("incidents-refresh-btn").addEventListener("click", () => void loadIncidents());

    $("severity-filters").addEventListener("click", (event) => {
      const target = event.target;
      if (!(target instanceof HTMLButtonElement)) return;
      const sev = target.getAttribute("data-severity");
      if (!sev) return;
      activeSeverityFilter = sev;
      for (const pill of $("severity-filters").querySelectorAll(".filter-pill")) {
        pill.classList.toggle("is-active", pill === target);
      }
      renderIncidentsList();
    });

    applySessionUi();
    void checkHealth();
  }

  document.addEventListener("DOMContentLoaded", init);
})();

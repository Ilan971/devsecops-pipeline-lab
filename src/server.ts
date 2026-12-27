import { createApp } from "./app.ts";
import { loadAuthConfigFromEnv, type AuthConfig } from "./auth.ts";
import { createRepositoryFromEnv, type IncidentRepository } from "./repository.ts";
import { parseAllowedOrigins } from "./security.ts";

const rawPort = process.env.PORT ?? "3000";
const PORT = Number(rawPort);
if (!Number.isInteger(PORT) || PORT < 1 || PORT > 65535) {
  process.stderr.write(
    `${JSON.stringify({
      timestamp: new Date().toISOString(),
      level: "ERROR",
      event: "invalid_port_config",
      port: rawPort,
    })}\n`
  );
  process.exit(1);
}

const HOST = process.env.HOST ?? "0.0.0.0";
const allowedOrigins = parseAllowedOrigins(process.env.ALLOWED_ORIGINS);

let auth: AuthConfig;
let repository: IncidentRepository;

try {
  auth = loadAuthConfigFromEnv();
  repository = createRepositoryFromEnv();
} catch (error: unknown) {
  process.stderr.write(
    `${JSON.stringify({
      timestamp: new Date().toISOString(),
      level: "ERROR",
      event: "startup_config_error",
      message: error instanceof Error ? error.message : "Configuration invalide.",
    })}\n`
  );
  process.exit(1);
}

const githubToken = process.env.GITHUB_TOKEN?.trim() || undefined;

const server = createApp({
  auth,
  repository,
  allowedOrigins,
  audit: { githubToken },
});

server.listen(PORT, HOST, () => {
  process.stdout.write(
    `${JSON.stringify({
      timestamp: new Date().toISOString(),
      level: "INFO",
      event: "server_started",
      host: HOST,
      port: PORT,
      storage: repository.backend,
      corsAllowedOriginsCount: allowedOrigins.size,
      githubTokenConfigured: Boolean(githubToken),
    })}\n`
  );
});

let isShuttingDown = false;

async function shutdown(signal: string): Promise<void> {
  if (isShuttingDown) return;
  isShuttingDown = true;

  process.stdout.write(
    `${JSON.stringify({
      timestamp: new Date().toISOString(),
      level: "INFO",
      event: "server_shutdown",
      signal,
    })}\n`
  );

  const forceExitTimer = setTimeout(() => {
    process.exit(1);
  }, 5_000);
  forceExitTimer.unref();

  server.close(async () => {
    try {
      await repository.close();
    } finally {
      clearTimeout(forceExitTimer);
      process.exit(0);
    }
  });
}

process.on("SIGTERM", () => void shutdown("SIGTERM"));
process.on("SIGINT", () => void shutdown("SIGINT"));

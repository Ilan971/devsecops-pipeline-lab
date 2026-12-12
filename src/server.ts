import { createApp } from "./app.ts";
import { loadAuthConfigFromEnv } from "./auth.ts";
import { createRepositoryFromEnv } from "./repository.ts";

const PORT = Number(process.env.PORT ?? 3000);
const HOST = process.env.HOST ?? "0.0.0.0";

const auth = loadAuthConfigFromEnv();
const repository = createRepositoryFromEnv();
const server = createApp({ auth, repository });

server.listen(PORT, HOST, () => {
  process.stdout.write(
    `${JSON.stringify({
      timestamp: new Date().toISOString(),
      level: "INFO",
      event: "server_started",
      host: HOST,
      port: PORT,
      storage: repository.backend,
    })}\n`
  );
});

async function shutdown(signal: string): Promise<void> {
  process.stdout.write(
    `${JSON.stringify({
      timestamp: new Date().toISOString(),
      level: "INFO",
      event: "server_shutdown",
      signal,
    })}\n`
  );
  server.close(async () => {
    await repository.close();
    process.exit(0);
  });
}

process.on("SIGTERM", () => void shutdown("SIGTERM"));
process.on("SIGINT", () => void shutdown("SIGINT"));

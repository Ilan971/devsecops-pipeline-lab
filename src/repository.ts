import { randomUUID } from "node:crypto";
import { Pool } from "pg";
import { MAX_INCIDENTS, type IncidentInput, type IncidentSeverity } from "./security.ts";

export interface SecurityIncident {
  id: string;
  title: string;
  severity: IncidentSeverity;
  source: string;
  createdBy: string;
  createdAt: string;
}

export interface IncidentRepository {
  readonly backend: "postgresql" | "memory";
  list(): Promise<SecurityIncident[]>;
  create(input: IncidentInput, createdBy: string): Promise<SecurityIncident>;
  deleteById(id: string): Promise<boolean>;
  healthCheck(): Promise<boolean>;
  close(): Promise<void>;
}

const SEED_INCIDENT: SecurityIncident = {
  id: "00000000-0000-4000-8000-000000000001",
  title: "Scan de ports détecté sur interface DMZ",
  severity: "MEDIUM",
  source: "opnsense-fw",
  createdBy: "system",
  createdAt: "2026-12-12T10:00:00.000Z",
};

/**
 * Dépôt en mémoire borné (tests unitaires rapides sans dépendance externe).
 */
export class InMemoryIncidentRepository implements IncidentRepository {
  public readonly backend = "memory" as const;
  private readonly items: SecurityIncident[] = [{ ...SEED_INCIDENT }];

  async list(): Promise<SecurityIncident[]> {
    return [...this.items].reverse();
  }

  async create(input: IncidentInput, createdBy: string): Promise<SecurityIncident> {
    if (this.items.length >= MAX_INCIDENTS) {
      this.items.shift();
    }
    const created: SecurityIncident = {
      id: randomUUID(),
      title: input.title,
      severity: input.severity,
      source: input.source,
      createdBy,
      createdAt: new Date().toISOString(),
    };
    this.items.push(created);
    return created;
  }

  async deleteById(id: string): Promise<boolean> {
    const idx = this.items.findIndex((item) => item.id === id);
    if (idx === -1) return false;
    this.items.splice(idx, 1);
    return true;
  }

  async healthCheck(): Promise<boolean> {
    return true;
  }

  async close(): Promise<void> {
    // Rien à libérer
  }
}

interface IncidentRow {
  id: string;
  title: string;
  severity: IncidentSeverity;
  source: string;
  created_by: string;
  created_at: Date | string;
}

/**
 * Dépôt PostgreSQL 16 avec requêtes 100 % paramétrées ($1..$5) contre les injections SQL.
 */
export class PostgresIncidentRepository implements IncidentRepository {
  public readonly backend = "postgresql" as const;
  private readonly pool: Pool;

  constructor(connectionString: string, useSsl = false) {
    this.pool = new Pool({
      connectionString,
      max: 10,
      idleTimeoutMillis: 15_000,
      connectionTimeoutMillis: 5_000,
      ssl: useSsl ? { rejectUnauthorized: true } : false,
    });
  }

  async list(): Promise<SecurityIncident[]> {
    const result = await this.pool.query<IncidentRow>(
      `SELECT id, title, severity, source, created_by, created_at
       FROM incidents
       ORDER BY created_at DESC
       LIMIT $1`,
      [MAX_INCIDENTS]
    );

    return result.rows.map((row) => ({
      id: row.id,
      title: row.title,
      severity: row.severity,
      source: row.source,
      createdBy: row.created_by,
      createdAt:
        row.created_at instanceof Date
          ? row.created_at.toISOString()
          : String(row.created_at),
    }));
  }

  async create(input: IncidentInput, createdBy: string): Promise<SecurityIncident> {
    const id = randomUUID();
    const result = await this.pool.query<IncidentRow>(
      `INSERT INTO incidents (id, title, severity, source, created_by)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING id, title, severity, source, created_by, created_at`,
      [id, input.title, input.severity, input.source, createdBy]
    );

    const row = result.rows[0];
    return {
      id: row.id,
      title: row.title,
      severity: row.severity,
      source: row.source,
      createdBy: row.created_by,
      createdAt:
        row.created_at instanceof Date
          ? row.created_at.toISOString()
          : String(row.created_at),
    };
  }

  async deleteById(id: string): Promise<boolean> {
    const result = await this.pool.query("DELETE FROM incidents WHERE id = $1", [id]);
    return (result.rowCount ?? 0) > 0;
  }

  async healthCheck(): Promise<boolean> {
    try {
      await this.pool.query("SELECT 1");
      return true;
    } catch {
      return false;
    }
  }

  async close(): Promise<void> {
    await this.pool.end();
  }
}

export function createRepositoryFromEnv(): IncidentRepository {
  const databaseUrl = process.env.DATABASE_URL;
  if (databaseUrl && databaseUrl.trim().length > 0) {
    const useSsl = process.env.DATABASE_SSL === "true";
    return new PostgresIncidentRepository(databaseUrl, useSsl);
  }
  return new InMemoryIncidentRepository();
}

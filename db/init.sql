-- Schéma PostgreSQL 16 pour l'API de suivi d'incidents sécurité
CREATE TABLE IF NOT EXISTS incidents (
    id UUID PRIMARY KEY,
    title VARCHAR(120) NOT NULL,
    severity VARCHAR(16) NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    source VARCHAR(60) NOT NULL,
    created_by VARCHAR(60) NOT NULL DEFAULT 'system',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_incidents_created_at ON incidents (created_at DESC);

-- Donnée d'amorçage idempotente
INSERT INTO incidents (id, title, severity, source, created_by, created_at)
VALUES (
    '00000000-0000-4000-8000-000000000001',
    'Scan de ports détecté sur interface DMZ',
    'MEDIUM',
    'opnsense-fw',
    'system',
    '2026-12-12T10:00:00.000Z'
)
ON CONFLICT (id) DO NOTHING;

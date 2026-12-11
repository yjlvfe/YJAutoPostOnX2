'use strict';

const crypto = require('node:crypto');
const pgStorage = require('./pgStorage');
const {
  SCHEMA_VERSION,
  BASELINE_SCHEMA_VERSION,
  CORE_REQUIRED_TABLES,
  REQUIRED_SESSION_LEASE_COLUMNS,
  PG_SCHEMA_DDL,
  assertPgMutationAllowed,
  createPool,
  withClient,
  validIdentifier,
  verifyPgSchemaCompatibility,
  canRollbackClient
} = pgStorage;

function computeChecksum(sql) {
  return crypto.createHash('sha256').update(String(sql).replace(/\r\n/g, '\n').trim()).digest('hex');
}

const FORBIDDEN_CONTRACT_DDL_RE = /\b(?:DROP\s+TABLE|DROP\s+COLUMN|TRUNCATE\s+TABLE|RENAME\s+COLUMN|RENAME\s+TO)\b/i;

function assertExpandOnlyMigration(migration) {
  if (!migration || migration.expandOnly !== true) {
    throw Object.assign(
      new Error(`NON_EXPAND_MIGRATION_FORBIDDEN: ${migration?.id || 'unknown'}`),
      { code: 'NON_EXPAND_MIGRATION_FORBIDDEN' }
    );
  }
  if (FORBIDDEN_CONTRACT_DDL_RE.test(migration.sql)) {
    throw Object.assign(
      new Error(`DESTRUCTIVE_DDL_FORBIDDEN_IN_EXPAND_MIGRATION: ${migration.id}`),
      { code: 'DESTRUCTIVE_DDL_FORBIDDEN_IN_EXPAND_MIGRATION', migrationId: migration.id }
    );
  }
}

const MIGRATION_002_SQL = `
  CREATE TABLE IF NOT EXISTS control_commands (
    command_id UUID PRIMARY KEY,
    idempotency_key TEXT NOT NULL UNIQUE,
    action TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    actor_user_id TEXT,
    actor_chat_id TEXT,
    schema_version INTEGER NOT NULL DEFAULT 1,
    state TEXT NOT NULL CHECK (state IN ('queued', 'claimed', 'applied', 'rejected', 'failed')),
    claimed_by TEXT,
    lease_until TIMESTAMPTZ,
    result_json TEXT,
    error_code TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ
  );
  CREATE INDEX IF NOT EXISTS control_commands_state_created_idx
    ON control_commands(state, created_at ASC)
    WHERE state IN ('queued', 'claimed');
  CREATE INDEX IF NOT EXISTS control_commands_expires_idx
    ON control_commands(expires_at)
    WHERE state = 'queued' AND expires_at IS NOT NULL;

  CREATE TABLE IF NOT EXISTS telegram_cooldowns (
    cooldown_key TEXT PRIMARY KEY,
    scope TEXT NOT NULL CHECK (scope IN ('chat', 'bot', 'unknown')),
    chat_id TEXT,
    bot_id TEXT,
    method TEXT NOT NULL,
    canonical_method TEXT NOT NULL,
    until_ms BIGINT NOT NULL,
    raw_until_ms BIGINT,
    is_long BOOLEAN NOT NULL DEFAULT FALSE,
    request_id TEXT,
    request_started_at TEXT,
    observed_at_ms BIGINT,
    retry_after DOUBLE PRECISION,
    scope_evidence TEXT,
    excluded_chat_ids_json TEXT NOT NULL DEFAULT '[]',
    payload_json TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
  );
  CREATE INDEX IF NOT EXISTS telegram_cooldowns_until_idx
    ON telegram_cooldowns(until_ms);
`;

const MIGRATION_003_SQL = `
  CREATE TABLE IF NOT EXISTS maintenance_events (
    event_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    cycle_reason TEXT,
    delivery_id TEXT,
    outbox_id TEXT,
    day TEXT,
    chat_id TEXT,
    content_hash TEXT,
    message_id BIGINT,
    decision TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
  );
  CREATE UNIQUE INDEX IF NOT EXISTS maintenance_events_run_delivery_unique
    ON maintenance_events(run_id, delivery_id)
    WHERE delivery_id IS NOT NULL;
  CREATE INDEX IF NOT EXISTS maintenance_events_run_idx
    ON maintenance_events(run_id, created_at DESC);

  CREATE TABLE IF NOT EXISTS maintenance_runs (
    maintenance_run_id UUID PRIMARY KEY,
    event_id TEXT NOT NULL REFERENCES maintenance_events(event_id) ON DELETE CASCADE,
    mode TEXT NOT NULL CHECK (mode IN ('dry_run', 'apply')),
    status TEXT NOT NULL CHECK (status IN ('evaluated', 'running', 'completed', 'deferred', 'blocked', 'failed', 'aborted')),
    approved_by TEXT,
    approval_token_digest TEXT,
    allowlist_json TEXT NOT NULL DEFAULT '[]',
    plan_json TEXT NOT NULL DEFAULT '[]',
    results_json TEXT NOT NULL DEFAULT '[]',
    metrics_before_json TEXT NOT NULL DEFAULT '{}',
    metrics_after_json TEXT NOT NULL DEFAULT '{}',
    started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ,
    error_code TEXT,
    error_message TEXT
  );
  CREATE INDEX IF NOT EXISTS maintenance_runs_event_started_idx
    ON maintenance_runs(event_id, started_at DESC);
`;

const RAW_MIGRATIONS = [
  {
    version: BASELINE_SCHEMA_VERSION,
    id: '001_baseline_v3',
    description: 'Adopt or install baseline PostgreSQL v3 operational schema',
    expandOnly: true,
    sql: PG_SCHEMA_DDL,
    async apply(client, targetSchema) {
      const tblRes = await client.query(
        `SELECT table_name FROM information_schema.tables
         WHERE table_schema = $1 AND table_name = ANY($2::text[])`,
        [targetSchema, CORE_REQUIRED_TABLES]
      );
      const present = new Set((tblRes.rows || []).map(r => r.table_name));
      const missingTables = CORE_REQUIRED_TABLES.filter(t => !present.has(t));
      let missingLeaseCols = [];
      if (present.has('session_leases')) {
        const colRes = await client.query(
          `SELECT column_name FROM information_schema.columns
           WHERE table_schema = $1 AND table_name = 'session_leases'`,
          [targetSchema]
        );
        const presentCols = new Set((colRes.rows || []).map(r => r.column_name));
        missingLeaseCols = REQUIRED_SESSION_LEASE_COLUMNS.filter(c => !presentCols.has(c));
      }
      if (missingTables.length > 0 || missingLeaseCols.length > 0) {
        try {
          await client.query(PG_SCHEMA_DDL);
        } catch (err) {
          if (String(err?.message || '').includes('SESSION_SCHEMA_DRAIN_REQUIRED')) {
            err.code = 'SESSION_SCHEMA_DRAIN_REQUIRED';
          }
          throw err;
        }
      }
    }
  },
  {
    version: 4,
    id: '002_control_commands_and_cooldowns',
    description: 'Add durable control_commands IPC queue and telegram_cooldowns table',
    expandOnly: true,
    sql: MIGRATION_002_SQL
  },
  {
    version: 5,
    id: '003_maintenance_coordinator',
    description: 'Add maintenance_events and maintenance_runs tables for post-cycle coordinator',
    expandOnly: true,
    sql: MIGRATION_003_SQL
  }
];

const MIGRATIONS = Object.freeze(
  RAW_MIGRATIONS.map(entry => {
    assertExpandOnlyMigration(entry);
    return Object.freeze({
      ...entry,
      checksum: computeChecksum(entry.sql)
    });
  })
);

function getMigrationById(id) {
  return MIGRATIONS.find(m => m.id === id) || null;
}

async function resolveTargetSchema(client, poolOrClient, explicitSchema) {
  const candidate = explicitSchema || client._yjConfig?.schema || poolOrClient?._yjConfig?.schema || process.env.PGSCHEMA;
  if (candidate) return validIdentifier(candidate, 'schema');
  const res = await client.query('SELECT current_schema() AS schema_name');
  return validIdentifier(res.rows[0]?.schema_name || 'public', 'schema');
}

async function inspectSchemaState(client, targetSchema) {
  const safeSchema = validIdentifier(targetSchema, 'schema');
  const regRes = await client.query(
    `SELECT table_name FROM information_schema.tables
     WHERE table_schema = $1 AND table_name IN ('meta', 'schema_migrations')`,
    [safeSchema]
  );
  const present = new Set((regRes.rows || []).map(r => r.table_name));
  let metaVersion = null;
  if (present.has('meta')) {
    const metaRes = await client.query(`SELECT value FROM "${safeSchema}".meta WHERE key = 'schema'`);
    const raw = metaRes.rows[0]?.value;
    if (raw != null && String(raw).trim() !== '') {
      const parsed = Number(raw);
      if (Number.isFinite(parsed)) metaVersion = parsed;
    }
  }
  const appliedRows = present.has('schema_migrations')
    ? (await client.query(`SELECT version, id, checksum, applied_at, applied_by, description FROM "${safeSchema}".schema_migrations ORDER BY version ASC`)).rows
    : [];
  const maxAppliedVersion = appliedRows.reduce((max, r) => Math.max(max, Number(r.version || 0)), 0);
  const effectiveVersion = Math.max(metaVersion ?? 0, maxAppliedVersion);
  if (effectiveVersion > SCHEMA_VERSION) {
    throw Object.assign(
      new Error(`SCHEMA_VERSION_TOO_NEW: database schema ${effectiveVersion} exceeds supported ${SCHEMA_VERSION}`),
      { code: 'SCHEMA_VERSION_TOO_NEW', dbVersion: effectiveVersion, supportedVersion: SCHEMA_VERSION }
    );
  }
  return {
    hasMetaTable: present.has('meta'),
    hasMigrationsTable: present.has('schema_migrations'),
    metaVersion,
    appliedRows,
    maxAppliedVersion
  };
}

function verifyAppliedChecksums(appliedRows = [], migrations = MIGRATIONS) {
  const byId = new Map(migrations.map(m => [m.id, m]));
  const byVersion = new Map(migrations.map(m => [m.version, m]));
  const mismatches = [];
  for (const row of appliedRows) {
    const expected = byId.get(row.id) || byVersion.get(Number(row.version));
    if (!expected) {
      if (Number(row.version) > SCHEMA_VERSION) {
        throw Object.assign(
          new Error(`SCHEMA_VERSION_TOO_NEW: unknown applied migration ${row.id} (v${row.version})`),
          { code: 'SCHEMA_VERSION_TOO_NEW', dbVersion: Number(row.version), supportedVersion: SCHEMA_VERSION }
        );
      }
      continue;
    }
    if (expected.id !== row.id || expected.checksum !== row.checksum) {
      mismatches.push({
        version: Number(row.version),
        expectedId: expected.id,
        actualId: row.id,
        expectedChecksum: expected.checksum,
        actualChecksum: row.checksum
      });
    }
  }
  if (mismatches.length > 0) {
    throw Object.assign(
      new Error(`MIGRATION_CHECKSUM_MISMATCH: ${mismatches.map(m => m.expectedId).join(', ')}`),
      { code: 'MIGRATION_CHECKSUM_MISMATCH', mismatches }
    );
  }
  return { ok: true, checkedCount: appliedRows.length };
}

async function listMigrationStatus(poolOrClient, { schema } = {}) {
  return await withClient(poolOrClient, async client => {
    const targetSchema = await resolveTargetSchema(client, poolOrClient, schema);
    if (targetSchema !== 'public' && !client._searchPathSet) {
      await client.query(`SET search_path TO "${targetSchema}", public`);
      client._searchPathSet = true;
    }
    const state = await inspectSchemaState(client, targetSchema);
    verifyAppliedChecksums(state.appliedRows, MIGRATIONS);
    const appliedById = new Map(state.appliedRows.map(r => [r.id, r]));
    const items = MIGRATIONS.map(m => {
      const applied = appliedById.get(m.id);
      return {
        version: m.version,
        id: m.id,
        description: m.description,
        checksum: m.checksum,
        expandOnly: m.expandOnly,
        applied: Boolean(applied),
        appliedAt: applied?.applied_at ? new Date(applied.applied_at).toISOString() : null,
        appliedBy: applied?.applied_by || null
      };
    });
    return {
      schema: targetSchema,
      supportedVersion: SCHEMA_VERSION,
      metaVersion: state.metaVersion,
      maxAppliedVersion: state.maxAppliedVersion,
      pendingCount: items.filter(i => !i.applied).length,
      appliedCount: items.filter(i => i.applied).length,
      migrations: items
    };
  });
}

async function runMigrations(
  poolOrClient,
  {
    schema,
    allowProductionMigration = false,
    dryRun = false,
    targetVersion = SCHEMA_VERSION,
    logger = null
  } = {}
) {
  const effectiveCfg = poolOrClient?._yjConfig
    ? { ...poolOrClient._yjConfig, ...(schema ? { schema } : {}), allowProductionMigration }
    : {
        database: poolOrClient?.options?.database || poolOrClient?.database || process.env.PGDATABASE || 'yj_autopost',
        schema: schema || process.env.PGSCHEMA || 'public',
        allowProductionMigration
      };
  if (!dryRun) {
    assertPgMutationAllowed(effectiveCfg, { migration: true });
  }

  const maxTarget = Number.isInteger(Number(targetVersion)) ? Number(targetVersion) : SCHEMA_VERSION;
  if (maxTarget > SCHEMA_VERSION) {
    throw Object.assign(
      new Error(`UNSUPPORTED_TARGET_SCHEMA_VERSION: ${maxTarget} exceeds ${SCHEMA_VERSION}`),
      { code: 'UNSUPPORTED_TARGET_SCHEMA_VERSION', targetVersion: maxTarget, supportedVersion: SCHEMA_VERSION }
    );
  }

  return await withClient(poolOrClient, async (client, guard) => {
    const targetSchema = await resolveTargetSchema(client, poolOrClient, schema);
    const lockKey = `yj_autopost_migrations:${targetSchema}`;
    await client.query('SELECT pg_advisory_lock(hashtext($1))', [lockKey]);
    try {
      if (!dryRun && targetSchema !== 'public') {
        await client.query(`CREATE SCHEMA IF NOT EXISTS "${targetSchema}"`);
      }
      if (targetSchema !== 'public' && !client._searchPathSet) {
        const checkSchema = await client.query('SELECT 1 FROM information_schema.schemata WHERE schema_name = $1', [targetSchema]);
        if (checkSchema.rowCount > 0) {
          await client.query(`SET search_path TO "${targetSchema}"`);
          client._searchPathSet = true;
        }
      }

      const initialState = await inspectSchemaState(client, targetSchema);
      verifyAppliedChecksums(initialState.appliedRows, MIGRATIONS);

      const appliedIds = new Set(initialState.appliedRows.map(r => r.id));
      const pending = MIGRATIONS.filter(m => m.version <= maxTarget && !appliedIds.has(m.id));
      const needsMetaRepair = Boolean(
        initialState.hasMetaTable &&
        initialState.maxAppliedVersion > 0 &&
        initialState.maxAppliedVersion > (initialState.metaVersion ?? 0)
      );
      if (dryRun || (pending.length === 0 && !needsMetaRepair)) {
        return {
          schema: targetSchema,
          dryRun: Boolean(dryRun),
          supportedVersion: SCHEMA_VERSION,
          metaVersionBefore: initialState.metaVersion,
          metaVersionAfter: initialState.metaVersion,
          applied: [],
          pending: pending.map(m => ({ version: m.version, id: m.id, checksum: m.checksum, description: m.description })),
          alreadyUpToDate: pending.length === 0 && !needsMetaRepair,
          ...(needsMetaRepair ? { metaRepairNeeded: true } : {})
        };
      }

      if (pending.length === 0 && needsMetaRepair) {
        await client.query('BEGIN');
        client._inYjTx = true;
        let committed = false;
        try {
          await client.query(`SET LOCAL search_path TO "${targetSchema}"`);
          await client.query("SET LOCAL lock_timeout = '5000ms'");
          await client.query("SET LOCAL statement_timeout = '60000ms'");
          await client.query(
            `INSERT INTO "${targetSchema}".meta(key, value) VALUES('schema', $1)
             ON CONFLICT(key) DO UPDATE SET value = EXCLUDED.value
             WHERE CASE WHEN "${targetSchema}".meta.value ~ '^\\d+$' THEN "${targetSchema}".meta.value::int < $1::int ELSE TRUE END`,
            [String(initialState.maxAppliedVersion)]
          );
          if (guard) guard.throwIfFailed();
          await client.query('COMMIT');
          committed = true;
        } catch (err) {
          if (!committed && (guard ? guard.canRollback(err) : canRollbackClient(client, err))) {
            try { await client.query('ROLLBACK'); } catch {}
          }
          throw err;
        } finally {
          client._inYjTx = false;
        }
        const finalState = await inspectSchemaState(client, targetSchema);
        return {
          schema: targetSchema,
          dryRun: false,
          supportedVersion: SCHEMA_VERSION,
          metaVersionBefore: initialState.metaVersion,
          metaVersionAfter: finalState.metaVersion,
          applied: [],
          pending: [],
          alreadyUpToDate: false,
          repairedMeta: true
        };
      }

      if (targetSchema !== 'public') {
        await client.query(`SET search_path TO "${targetSchema}"`);
        client._searchPathSet = true;
      }

      await client.query(`
        CREATE TABLE IF NOT EXISTS "${targetSchema}".schema_migrations (
          version INTEGER PRIMARY KEY,
          id TEXT NOT NULL UNIQUE,
          checksum TEXT NOT NULL,
          applied_at TIMESTAMPTZ NOT NULL DEFAULT now(),
          applied_by TEXT NOT NULL DEFAULT current_user,
          description TEXT
        )
      `);

      const appliedNow = [];
      for (const migration of pending) {
        assertExpandOnlyMigration(migration);
        await client.query('BEGIN');
        client._inYjTx = true;
        let committed = false;
        try {
          await client.query(`SET LOCAL search_path TO "${targetSchema}"`);
          await client.query("SET LOCAL lock_timeout = '5000ms'");
          await client.query("SET LOCAL statement_timeout = '60000ms'");
          const preCheck = await inspectSchemaState(client, targetSchema);
          verifyAppliedChecksums(preCheck.appliedRows, MIGRATIONS);

          if (typeof migration.apply === 'function') {
            await migration.apply(client, targetSchema);
          } else {
            await client.query(migration.sql);
          }

          await client.query(
            `INSERT INTO "${targetSchema}".schema_migrations(version, id, checksum, description)
             VALUES($1, $2, $3, $4)
             ON CONFLICT(version) DO NOTHING`,
            [migration.version, migration.id, migration.checksum, migration.description]
          );

          await client.query(
            `INSERT INTO "${targetSchema}".meta(key, value) VALUES('schema', $1)
             ON CONFLICT(key) DO UPDATE SET value = EXCLUDED.value
             WHERE CASE WHEN "${targetSchema}".meta.value ~ '^\\d+$' THEN "${targetSchema}".meta.value::int < $1::int ELSE TRUE END`,
            [String(migration.version)]
          );

          if (guard) guard.throwIfFailed();
          await client.query('COMMIT');
          committed = true;
          appliedNow.push({
            version: migration.version,
            id: migration.id,
            checksum: migration.checksum,
            description: migration.description
          });
          if (logger && typeof logger.log === 'function') {
            logger.log(JSON.stringify({
              event: 'pg_migration_applied',
              schema: targetSchema,
              version: migration.version,
              id: migration.id,
              checksum: migration.checksum
            }));
          }
        } catch (err) {
          if (!committed && (guard ? guard.canRollback(err) : canRollbackClient(client, err))) {
            try { await client.query('ROLLBACK'); } catch {}
          }
          throw err;
        } finally {
          client._inYjTx = false;
        }
      }

      const finalState = await inspectSchemaState(client, targetSchema);
      return {
        schema: targetSchema,
        dryRun: false,
        supportedVersion: SCHEMA_VERSION,
        metaVersionBefore: initialState.metaVersion,
        metaVersionAfter: finalState.metaVersion,
        applied: appliedNow,
        pending: [],
        alreadyUpToDate: false
      };
    } finally {
      await client.query('SELECT pg_advisory_unlock(hashtext($1))', [lockKey]).catch(() => {});
    }
  });
}

module.exports = {
  SCHEMA_VERSION,
  MIGRATIONS,
  computeChecksum,
  assertExpandOnlyMigration,
  getMigrationById,
  verifyAppliedChecksums,
  verifyPgSchemaCompatibility,
  listMigrationStatus,
  runMigrations,
  createPool
};

'use strict';

const fs = require('node:fs');
const os = require('node:os');
const crypto = require('node:crypto');
const pgStorage = require('./pgStorage');
const { nextRiyadhDaily, isDue } = require('./scheduling');
const { logStructured, sanitizeError, extractErrorCode } = require('./structuredLogger');
const {
  assertPgMutationAllowed,
  isTestEnvironment,
  withCheckedOutClient,
  validIdentifier,
  parse,
  json,
  sha256
} = pgStorage;

const VETTED_MAINTENANCE_ALLOWLIST = Object.freeze([
  'posts',
  'post_cache_changes',
  'protected_state_checks',
  'outbox',
  'control_commands',
  'file_import_jobs'
]);

const CLASSIFIER_STATUSES = Object.freeze([
  'SKIP_NOT_NEEDED',
  'SKIP_AUTO_VACUUM_HEALTHY',
  'DEFER_BUSY',
  'DEFER_COOLDOWN',
  'DEFER_RESOURCE',
  'BLOCKED_APPROVAL',
  'ELIGIBLE_FOR_APPROVED_MAINTENANCE'
]);

const LEGITIMATE_CYCLE_COMPLETION_REASONS = new Set([
  'انتهت الدورة',
  'daily_quota_exhausted'
]);

const MANUAL_OR_ABORT_REASON_RE = /تم إيقاف الدورة|abort|cancel|stopped_by_user|إيقاف|إعادة التشغيل|غير محسومة|تعذر/i;

function toDate(value = new Date()) {
  if (value instanceof Date) return value;
  const d = new Date(value);
  if (!Number.isFinite(d.getTime())) throw new TypeError('INVALID_TIMESTAMP');
  return d;
}

function defaultResourceProbe(diskPath) {
  const totalMemBytes = os.totalmem();
  const freeMemBytes = os.freemem();
  const loadavg = os.loadavg();
  const cpus = os.cpus();
  const cpuCount = Array.isArray(cpus) ? cpus.length : 0;
  let freeDiskBytes = null;
  let totalDiskBytes = null;
  try {
    if (typeof fs.statfsSync === 'function') {
      const stat = fs.statfsSync(diskPath || '/');
      if (stat && Number.isFinite(stat.bsize) && Number.isFinite(stat.blocks) && Number.isFinite(stat.bavail)) {
        totalDiskBytes = Number(stat.blocks) * Number(stat.bsize);
        freeDiskBytes = Number(stat.bavail) * Number(stat.bsize);
      }
    }
  } catch {
    freeDiskBytes = null;
    totalDiskBytes = null;
  }
  return {
    freeMemBytes,
    totalMemBytes,
    freeDiskBytes,
    totalDiskBytes,
    load1m: Array.isArray(loadavg) ? loadavg[0] : null,
    cpuCount
  };
}

function evaluateResourceHeadroom(
  rawMetrics,
  {
    minFreeMemRatio = 0.15,
    minFreeDiskRatio = 0.15,
    maxLoadPerCpu = 2.0
  } = {}
) {
  if (!rawMetrics || typeof rawMetrics !== 'object') {
    return { ok: false, status: 'DEFER_RESOURCE', reason: 'OBSERVED_RESOURCE_METRICS_MISSING', metrics: null };
  }
  const freeMemBytes = Number(rawMetrics.freeMemBytes);
  const totalMemBytes = Number(rawMetrics.totalMemBytes);
  const freeDiskBytes = Number(rawMetrics.freeDiskBytes);
  const totalDiskBytes = Number(rawMetrics.totalDiskBytes);
  const load1m = Number(rawMetrics.load1m);
  const cpuCount = Number(rawMetrics.cpuCount);

  const missingOrInvalid =
    rawMetrics.freeMemBytes == null ||
    rawMetrics.totalMemBytes == null ||
    rawMetrics.freeDiskBytes == null ||
    rawMetrics.totalDiskBytes == null ||
    rawMetrics.load1m == null ||
    rawMetrics.cpuCount == null ||
    !Number.isFinite(freeMemBytes) || freeMemBytes < 0 ||
    !Number.isFinite(totalMemBytes) || totalMemBytes <= 0 ||
    !Number.isFinite(freeDiskBytes) || freeDiskBytes < 0 ||
    !Number.isFinite(totalDiskBytes) || totalDiskBytes <= 0 ||
    !Number.isFinite(load1m) || load1m < 0 ||
    !Number.isFinite(cpuCount) || cpuCount <= 0;

  if (missingOrInvalid) {
    return {
      ok: false,
      status: 'DEFER_RESOURCE',
      reason: 'OBSERVED_RESOURCE_METRICS_MISSING',
      metrics: rawMetrics
    };
  }

  const freeMemRatio = freeMemBytes / totalMemBytes;
  const freeDiskRatio = freeDiskBytes / totalDiskBytes;
  const loadPerCpu = load1m / cpuCount;
  const metrics = {
    freeMemBytes,
    totalMemBytes,
    freeMemRatio: Number(freeMemRatio.toFixed(4)),
    freeDiskBytes,
    totalDiskBytes,
    freeDiskRatio: Number(freeDiskRatio.toFixed(4)),
    load1m: Number(load1m.toFixed(4)),
    cpuCount,
    loadPerCpu: Number(loadPerCpu.toFixed(4))
  };

  if (freeMemRatio < minFreeMemRatio) {
    return { ok: false, status: 'DEFER_RESOURCE', reason: 'LOW_RAM_HEADROOM', metrics };
  }
  if (freeDiskRatio < minFreeDiskRatio) {
    return { ok: false, status: 'DEFER_RESOURCE', reason: 'LOW_DISK_HEADROOM', metrics };
  }
  if (loadPerCpu > maxLoadPerCpu) {
    return { ok: false, status: 'DEFER_RESOURCE', reason: 'HIGH_LOADAVG', metrics };
  }
  return { ok: true, status: 'OK', reason: null, metrics };
}

class PgMaintenanceCoordinator {
  constructor({
    pool,
    pgConfig = null,
    schema = 'public',
    dataDir = '/',
    clock = () => new Date(),
    logger = null,
    resourceProbe = null,
    isDraining = null,
    autoEnabled = process.env.MAINTENANCE_AUTO_ENABLED === 'true',
    approvedBy = process.env.MAINTENANCE_APPROVED_BY || null,
    approvedTables = null,
    approvalToken = null,
    allowProductionMaintenance = false,
    schedulerSafetyWindowMs = 15 * 60 * 1000,
    autovacuumHealthyGraceMs = 30 * 60 * 1000,
    analyzeCooldownMs = 30 * 60 * 1000,
    vacuumCooldownMs = 6 * 60 * 60 * 1000,
    analyzeModMinTuples = 100,
    analyzeModRatioThreshold = 0.05,
    vacuumDeadMinTuples = 500,
    vacuumDeadRatioThreshold = 0.05,
    toastDeadMinTuples = 200,
    longXactThresholdMs = 5000,
    minFreeMemRatio = 0.15,
    minFreeDiskRatio = 0.15,
    maxLoadPerCpu = 2.0,
    statementTimeoutMs = 120_000,
    lockTimeoutMs = 1000
  } = {}) {
    if (!pool) throw new TypeError('PgMaintenanceCoordinator requires pool');
    this.pool = pool;
    this.pgConfig = pgConfig || pool._yjConfig || {};
    this.schema = validIdentifier(schema || this.pgConfig.schema || 'public', 'schema');
    this.dataDir = dataDir;
    this.clock = clock;
    this.logger = logger;
    this.resourceProbe = typeof resourceProbe === 'function' ? resourceProbe : () => defaultResourceProbe(this.dataDir);
    this.isDraining = typeof isDraining === 'function' ? isDraining : () => false;
    this.autoEnabled = autoEnabled === true;
    this.approvedBy = approvedBy ? String(approvedBy).trim() : null;
    this.approvedTables = Array.isArray(approvedTables) ? [...approvedTables] : null;
    this.approvalToken = approvalToken ? String(approvalToken) : null;
    this.allowProductionMaintenance = allowProductionMaintenance === true;
    this.schedulerSafetyWindowMs = schedulerSafetyWindowMs;
    this.autovacuumHealthyGraceMs = autovacuumHealthyGraceMs;
    this.analyzeCooldownMs = analyzeCooldownMs;
    this.vacuumCooldownMs = vacuumCooldownMs;
    this.analyzeModMinTuples = analyzeModMinTuples;
    this.analyzeModRatioThreshold = analyzeModRatioThreshold;
    this.vacuumDeadMinTuples = vacuumDeadMinTuples;
    this.vacuumDeadRatioThreshold = vacuumDeadRatioThreshold;
    this.toastDeadMinTuples = toastDeadMinTuples;
    this.longXactThresholdMs = longXactThresholdMs;
    this.minFreeMemRatio = minFreeMemRatio;
    this.minFreeDiskRatio = minFreeDiskRatio;
    this.maxLoadPerCpu = maxLoadPerCpu;
    this.statementTimeoutMs = Math.max(1000, Math.trunc(Number(statementTimeoutMs) || 120_000));
    this.lockTimeoutMs = Math.max(100, Math.trunc(Number(lockTimeoutMs) || 1000));
  }

  _validateAllowlist(requestedTables, approvedAllowlist) {
    const requested = Array.isArray(requestedTables) && requestedTables.length > 0
      ? requestedTables.map(String)
      : [...VETTED_MAINTENANCE_ALLOWLIST];
    const vettedSet = new Set(VETTED_MAINTENANCE_ALLOWLIST);
    for (const tbl of requested) {
      if (!vettedSet.has(tbl)) {
        throw Object.assign(
          new Error(`UNVETTED_MAINTENANCE_TABLE: ${tbl}`),
          { code: 'UNVETTED_MAINTENANCE_TABLE', table: tbl }
        );
      }
    }
    if (Array.isArray(approvedAllowlist)) {
      for (const tbl of approvedAllowlist) {
        if (!vettedSet.has(String(tbl))) {
          throw Object.assign(
            new Error(`UNVETTED_MAINTENANCE_TABLE_IN_ALLOWLIST: ${tbl}`),
            { code: 'UNVETTED_MAINTENANCE_TABLE', table: String(tbl) }
          );
        }
      }
    }
    return requested;
  }

  _resolveApproval({
    mode,
    dryRun,
    autoEnabled = this.autoEnabled,
    approvedBy = this.approvedBy,
    approvedTables = this.approvedTables,
    approvalToken = this.approvalToken
  } = {}) {
    const requestedApply = dryRun === false || mode === 'apply';
    const hasApprovedActor = typeof approvedBy === 'string' && approvedBy.trim().length > 0;
    const explicitApprovedSet = Array.isArray(approvedTables) && approvedTables.length > 0
      ? new Set(approvedTables.map(String))
      : null;
    const authorized = Boolean(autoEnabled && requestedApply && hasApprovedActor && explicitApprovedSet);
    const effectiveMode = authorized ? 'apply' : 'dry_run';
    return {
      requestedApply,
      autoEnabled: Boolean(autoEnabled),
      hasApprovedActor,
      approvedBy: hasApprovedActor ? approvedBy.trim() : null,
      approvalTokenDigest: approvalToken ? sha256(approvalToken) : null,
      explicitApprovedSet,
      authorized,
      effectiveMode
    };
  }

  async evaluateCycleCompletionAndDelivery(client, { runId = null } = {}) {
    const cycleRes = await client.query(
      'SELECT state, run_id, started_at, updated_at, reason, source_json FROM cycle_state WHERE id = 1'
    );
    const cycle = cycleRes.rows[0];
    if (!cycle) {
      return { eligible: false, reason: 'CYCLE_STATE_MISSING' };
    }
    if (['running', 'stopping'].includes(cycle.state) || cycle.run_id != null) {
      return { eligible: false, reason: 'CYCLE_STILL_ACTIVE', cycleState: cycle.state, activeRunId: cycle.run_id };
    }
    if (cycle.state !== 'stopped') {
      return { eligible: false, reason: 'CYCLE_NOT_COMPLETED_CLEANLY', cycleState: cycle.state, cycleReason: cycle.reason };
    }
    const cycleSource = parse(cycle.source_json, {}) || {};
    const cycleReason = cycle.reason ?? cycleSource.reason ?? null;
    if (!cycleReason || MANUAL_OR_ABORT_REASON_RE.test(String(cycleReason)) || !LEGITIMATE_CYCLE_COMPLETION_REASONS.has(String(cycleReason))) {
      return { eligible: false, reason: 'CYCLE_MANUALLY_STOPPED_OR_UNVERIFIED', cycleReason };
    }

    const pendingRes = await client.query(
      "SELECT key, value_json FROM operational_state WHERE key IN ('telegramUi.pendingReport', 'linkExportLease')"
    );
    for (const r of pendingRes.rows) {
      if (r.key === 'linkExportLease') {
        return { eligible: false, reason: 'LINK_EXPORT_LEASE_ACTIVE' };
      }
      if (r.key === 'telegramUi.pendingReport') {
        const pr = parse(r.value_json, null);
        if (!runId || pr?.runId === runId) {
          return { eligible: false, reason: 'PENDING_REPORT_NOT_YET_ENQUEUED', pendingRunId: pr?.runId || null };
        }
      }
    }

    let targetRunId = runId;
    if (!targetRunId) {
      const termRes = await client.query(
        `SELECT run_id
         FROM link_terminal_events
         WHERE run_id IS NOT NULL AND run_id <> '' AND run_id NOT LIKE 'daily:%'
         ORDER BY sequence_no DESC
         LIMIT 1`
      );
      targetRunId = termRes.rows[0]?.run_id || null;
      if (!targetRunId) {
        const delivRes = await client.query(
          `SELECT run_id
           FROM link_deliveries
           WHERE ok = 1 AND run_id IS NOT NULL AND run_id <> '' AND run_id NOT LIKE 'daily:%'
           ORDER BY sequence_no DESC
           LIMIT 1`
        );
        targetRunId = delivRes.rows[0]?.run_id || null;
      }
    }
    if (!targetRunId) {
      return { eligible: false, reason: 'CORRELATED_RUN_ID_NOT_FOUND' };
    }

    const termCheck = await client.query(
      `SELECT event_id, run_id, chat_id, day, reconciled, suppressed, content_hash
       FROM link_terminal_events
       WHERE run_id = $1
       ORDER BY sequence_no DESC`,
      [targetRunId]
    );
    if (!termCheck.rows.length || !termCheck.rows.some(r => Number(r.reconciled) === 1)) {
      return { eligible: false, reason: 'TERMINAL_EVENT_NOT_RECONCILED', runId: targetRunId };
    }

    const outboxRes = await client.query(
      `SELECT id, kind, status, delivered_at, payload_json, source_json
       FROM outbox
       WHERE COALESCE(source_json::jsonb->>'runId', payload_json::jsonb->>'runId') = $1`,
      [targetRunId]
    );
    if (!outboxRes.rows.length) {
      return { eligible: false, reason: 'CORRELATED_OUTBOX_MISSING', runId: targetRunId };
    }
    const undelivered = outboxRes.rows.filter(r => r.status !== 'delivered');
    if (undelivered.length > 0) {
      return {
        eligible: false,
        reason: 'CORRELATED_OUTBOX_NOT_DELIVERED',
        runId: targetRunId,
        pendingStatuses: undelivered.map(u => u.status)
      };
    }

    const deliveryRes = await client.query(
      `SELECT delivery_id, outbox_id, run_id, day, kind, chat_id, content_hash, message_id, delivered_at
       FROM link_deliveries
       WHERE run_id = $1
         AND ok = 1
         AND attempted = 1
         AND message_id IS NOT NULL
         AND message_id > 0
         AND kind IN ('document', 'empty')
       ORDER BY sequence_no DESC`,
      [targetRunId]
    );
    if (!deliveryRes.rows.length) {
      return { eligible: false, reason: 'CONFIRMED_TELEGRAM_RECEIPT_MISSING', runId: targetRunId };
    }

    const outboxById = new Map(outboxRes.rows.map(o => [o.id, o]));
    let matchedDelivery = null;
    for (const deliv of deliveryRes.rows) {
      const ob = deliv.outbox_id ? outboxById.get(deliv.outbox_id) : outboxRes.rows[0];
      if (!ob) continue;
      const obMeta = { ...parse(ob.payload_json, {}), ...parse(ob.source_json, {}) };
      if (String(obMeta.chatId ?? deliv.chat_id ?? '') !== String(deliv.chat_id ?? '')) continue;
      if (deliv.kind === 'document') {
        if (!deliv.content_hash || (obMeta.contentHash && obMeta.contentHash !== deliv.content_hash)) continue;
      }
      matchedDelivery = deliv;
      break;
    }

    if (!matchedDelivery) {
      return { eligible: false, reason: 'OUTBOX_DELIVERY_CORRELATION_MISMATCH', runId: targetRunId };
    }

    return {
      eligible: true,
      runId: targetRunId,
      cycleReason,
      deliveryId: matchedDelivery.delivery_id,
      outboxId: matchedDelivery.outbox_id,
      day: matchedDelivery.day,
      chatId: matchedDelivery.chat_id,
      kind: matchedDelivery.kind,
      contentHash: matchedDelivery.content_hash || null,
      messageId: Number(matchedDelivery.message_id),
      deliveredAt: matchedDelivery.delivered_at || null
    };
  }

  async checkDynamicBusyGates(client, targetTables, { now = new Date() } = {}) {
    const nowDate = toDate(now);

    const cycleRes = await client.query('SELECT state, run_id FROM cycle_state WHERE id = 1');
    const cy = cycleRes.rows[0];
    if (cy && (['running', 'stopping'].includes(cy.state) || cy.run_id != null)) {
      return { ok: false, reason: 'CYCLE_ACTIVE' };
    }

    const resCount = await client.query('SELECT COUNT(*)::int AS n FROM reservations');
    if (Number(resCount.rows[0]?.n || 0) > 0) {
      return { ok: false, reason: 'ACTIVE_RESERVATIONS' };
    }

    const inFlightRes = await client.query(
      "SELECT 1 FROM posts WHERE state IN ('processing', 'dispatch_started') LIMIT 1"
    );
    if (inFlightRes.rowCount > 0) {
      return { ok: false, reason: 'IN_FLIGHT_POSTS' };
    }

    const outboxSending = await client.query("SELECT 1 FROM outbox WHERE status = 'sending' LIMIT 1");
    if (outboxSending.rowCount > 0) {
      return { ok: false, reason: 'OUTBOX_SENDING' };
    }

    const opBusy = await client.query(
      "SELECT key FROM operational_state WHERE key IN ('linkExportLease', 'telegramUi.pendingReport')"
    );
    if (opBusy.rowCount > 0) {
      return { ok: false, reason: 'PENDING_EXPORT_OR_REPORT' };
    }

    const cmdBusy = await client.query(
      `SELECT 1 FROM control_commands
       WHERE state = 'claimed'
          OR (state = 'queued' AND (expires_at IS NULL OR expires_at > $1::timestamptz))
       LIMIT 1`,
      [nowDate.toISOString()]
    );
    if (cmdBusy.rowCount > 0) {
      return { ok: false, reason: 'PENDING_CONTROL_COMMANDS' };
    }

    if (this.isDraining()) {
      return { ok: false, reason: 'PROCESS_DRAINING' };
    }

    const importBusy = await client.query(
      "SELECT 1 FROM file_import_jobs WHERE status IN ('receiving', 'processing') LIMIT 1"
    );
    if (importBusy.rowCount > 0) {
      return { ok: false, reason: 'ACTIVE_IMPORT_JOBS' };
    }

    const uploadBusy = await client.query(
      "SELECT 1 FROM text_upload_inbox WHERE status = 'receiving' LIMIT 1"
    );
    if (uploadBusy.rowCount > 0) {
      return { ok: false, reason: 'ACTIVE_TEXT_UPLOAD' };
    }

    const vacProg = await client.query(
      'SELECT pid, relid::regclass::text AS rel FROM pg_stat_progress_vacuum WHERE datid = (SELECT oid FROM pg_database WHERE datname = current_database()) LIMIT 1'
    );
    if (vacProg.rowCount > 0) {
      return { ok: false, reason: 'VACUUM_IN_PROGRESS' };
    }

    const actRes = await client.query(
      `SELECT pid, application_name, backend_type, state,
              EXTRACT(EPOCH FROM (now() - xact_start)) * 1000 AS xact_age_ms,
              query
       FROM pg_stat_activity
       WHERE datname = current_database()
         AND pid <> pg_backend_pid()`
    );
    for (const row of actRes.rows) {
      if (row.backend_type === 'autovacuum worker') {
        return { ok: false, reason: 'AUTOVACUUM_ACTIVE' };
      }
      if (/pg_dump|pg_basebackup|pg_restore|migrate_pg|backup/i.test(String(row.application_name || ''))) {
        return { ok: false, reason: 'BACKUP_OR_MIGRATION_ACTIVE' };
      }
      if (row.state === 'active' && /^\s*(?:vacuum|analyze|alter\s+table|create\s+index|reindex|pg_backup_start)/i.test(String(row.query || ''))) {
        return { ok: false, reason: 'DDL_OR_MAINTENANCE_ACTIVE' };
      }
      if (row.xact_start != null || (row.xact_age_ms != null && Number(row.xact_age_ms) > this.longXactThresholdMs)) {
        if (Number(row.xact_age_ms) > this.longXactThresholdMs) {
          return { ok: false, reason: 'LONG_RUNNING_TRANSACTION_ACTIVE' };
        }
      }
    }

    const lockRes = await client.query(
      `SELECT l.mode, l.granted, c.relname
       FROM pg_locks l
       JOIN pg_class c ON c.oid = l.relation
       JOIN pg_namespace n ON n.oid = c.relnamespace
       WHERE l.database = (SELECT oid FROM pg_database WHERE datname = current_database())
         AND l.pid <> pg_backend_pid()
         AND n.nspname = $1
         AND (
           NOT l.granted
           OR (
             c.relname = ANY($2::text[])
             AND l.mode IN ('ShareUpdateExclusiveLock', 'ShareLock', 'ShareRowExclusiveLock', 'ExclusiveLock', 'AccessExclusiveLock')
           )
         )
       LIMIT 1`,
      [this.schema, [...targetTables, 'schema_migrations']]
    );
    if (lockRes.rowCount > 0) {
      return { ok: false, reason: 'CONFLICTING_PG_LOCKS', detail: lockRes.rows[0].relname };
    }

    // Scheduler safety window
    const schedRes = await client.query("SELECT enabled, hour, minute FROM schedules WHERE id = 'daily'");
    let schedule = schedRes.rows[0];
    if (!schedule) {
      const setRes = await client.query("SELECT value_json FROM settings WHERE key = 'schedule'");
      if (setRes.rows[0]) schedule = parse(setRes.rows[0].value_json, null);
    }
    if (schedule && Boolean(schedule.enabled)) {
      const hour = Number(schedule.hour ?? 9);
      const minute = Number(schedule.minute ?? 0);
      if (isDue({ hour, minute }, nowDate)) {
        return { ok: false, reason: 'SCHEDULER_SAFETY_WINDOW' };
      }
      const nextAt = nextRiyadhDaily({ hour, minute }, nowDate);
      const untilNextMs = nextAt.getTime() - nowDate.getTime();
      if (untilNextMs >= 0 && untilNextMs <= this.schedulerSafetyWindowMs) {
        return { ok: false, reason: 'SCHEDULER_SAFETY_WINDOW', untilNextMs };
      }
    }

    return { ok: true, reason: null };
  }

  async fetchTableMetrics(client, tableName) {
    await client.query('SELECT pg_stat_clear_snapshot()').catch(() => {});
    const res = await client.query(
      `SELECT
         c.oid,
         c.relname AS table_name,
         c.relpages,
         c.reltuples,
         pg_total_relation_size(c.oid) AS total_bytes,
         pg_table_size(c.oid) AS table_bytes,
         pg_indexes_size(c.oid) AS index_bytes,
         c.reltoastrelid,
         CASE WHEN c.reltoastrelid <> 0 THEN pg_total_relation_size(c.reltoastrelid) ELSE 0 END AS toast_total_bytes,
         COALESCE(s.n_live_tup, 0)::bigint AS n_live_tup,
         COALESCE(s.n_dead_tup, 0)::bigint AS n_dead_tup,
         COALESCE(s.n_mod_since_analyze, 0)::bigint AS n_mod_since_analyze,
         COALESCE(s.n_ins_since_vacuum, 0)::bigint AS n_ins_since_vacuum,
         s.last_vacuum,
         s.last_autovacuum,
         s.last_analyze,
         s.last_autoanalyze,
         COALESCE(s.autovacuum_count, 0)::bigint AS autovacuum_count,
         COALESCE(ts.n_dead_tup, 0)::bigint AS toast_dead_tup,
         COALESCE(ts.n_live_tup, 0)::bigint AS toast_live_tup,
         ts.last_autovacuum AS toast_last_autovacuum
       FROM pg_class c
       JOIN pg_namespace n ON n.oid = c.relnamespace
       LEFT JOIN pg_stat_all_tables s ON s.relid = c.oid
       LEFT JOIN pg_stat_all_tables ts ON ts.relid = c.reltoastrelid AND c.reltoastrelid <> 0
       WHERE n.nspname = $1 AND c.relname = $2`,
      [this.schema, tableName]
    );
    const r = res.rows[0];
    if (!r) return null;
    return {
      tableName: r.table_name,
      totalBytes: Number(r.total_bytes || 0),
      tableBytes: Number(r.table_bytes || 0),
      indexBytes: Number(r.index_bytes || 0),
      toastTotalBytes: Number(r.toast_total_bytes || 0),
      relPages: Number(r.relpages || 0),
      relTuples: Number(r.reltuples || 0),
      nLiveTup: Number(r.n_live_tup || 0),
      nDeadTup: Number(r.n_dead_tup || 0),
      nModSinceAnalyze: Number(r.n_mod_since_analyze || 0),
      nInsSinceVacuum: Number(r.n_ins_since_vacuum || 0),
      toastLiveTup: Number(r.toast_live_tup || 0),
      toastDeadTup: Number(r.toast_dead_tup || 0),
      autovacuumCount: Number(r.autovacuum_count || 0),
      lastVacuum: r.last_vacuum ? new Date(r.last_vacuum).toISOString() : null,
      lastAutovacuum: r.last_autovacuum ? new Date(r.last_autovacuum).toISOString() : null,
      lastAnalyze: r.last_analyze ? new Date(r.last_analyze).toISOString() : null,
      lastAutoanalyze: r.last_autoanalyze ? new Date(r.last_autoanalyze).toISOString() : null,
      toastLastAutovacuum: r.toast_last_autovacuum ? new Date(r.toast_last_autovacuum).toISOString() : null
    };
  }

  async getLastTableMaintenanceMap(client) {
    const res = await client.query(
      `SELECT results_json, finished_at
       FROM maintenance_runs
       WHERE mode = 'apply' AND status = 'completed'
       ORDER BY finished_at DESC NULLS LAST
       LIMIT 50`
    );
    const lastByTable = new Map();
    for (const row of res.rows) {
      const results = parse(row.results_json, []);
      if (!Array.isArray(results)) continue;
      for (const entry of results) {
        if (!entry?.tableName || !entry.executed || !entry.executedAt) continue;
        const ts = Date.parse(entry.executedAt);
        if (!Number.isFinite(ts)) continue;
        const prev = lastByTable.get(entry.tableName);
        if (!prev || ts > prev.ts) {
          lastByTable.set(entry.tableName, { ts, operation: entry.operation });
        }
      }
    }
    return lastByTable;
  }

  classifyTableFromMetrics(
    metrics,
    {
      nowMs = Date.now(),
      lastMaintained = null,
      busyCheck = { ok: true },
      resourceCheck = { ok: true },
      approval = { authorized: false, explicitApprovedSet: null }
    } = {}
  ) {
    if (!metrics) {
      return { tableName: null, status: 'SKIP_NOT_NEEDED', operation: 'NONE', reason: 'TABLE_NOT_FOUND' };
    }
    const deadRatio = metrics.nDeadTup / Math.max(1, metrics.nLiveTup + metrics.nDeadTup);
    const modRatio = metrics.nModSinceAnalyze / Math.max(1, metrics.nLiveTup);

    const needsVacuumAnalyze =
      (metrics.nDeadTup >= this.vacuumDeadMinTuples &&
        (deadRatio >= this.vacuumDeadRatioThreshold || metrics.nDeadTup >= 5000)) ||
      metrics.toastDeadTup >= this.toastDeadMinTuples;

    const neverAnalyzedWithRows = metrics.nLiveTup > 0 && !metrics.lastAnalyze && !metrics.lastAutoanalyze;
    const needsAnalyze =
      !needsVacuumAnalyze &&
      (neverAnalyzedWithRows ||
        (metrics.nModSinceAnalyze >= this.analyzeModMinTuples && modRatio >= this.analyzeModRatioThreshold));

    const lastAutoVacMs = metrics.lastAutovacuum ? Date.parse(metrics.lastAutovacuum) : NaN;
    const lastAutoAnaMs = metrics.lastAutoanalyze ? Date.parse(metrics.lastAutoanalyze) : NaN;
    const recentlyAutovacuumed = Number.isFinite(lastAutoVacMs) && (nowMs - lastAutoVacMs) <= this.autovacuumHealthyGraceMs;
    const recentlyAutoanalyzed = Number.isFinite(lastAutoAnaMs) && (nowMs - lastAutoAnaMs) <= this.autovacuumHealthyGraceMs;

    if (!needsVacuumAnalyze && !needsAnalyze) {
      if ((recentlyAutovacuumed || recentlyAutoanalyzed) && metrics.autovacuumCount > 0) {
        return {
          tableName: metrics.tableName,
          status: 'SKIP_AUTO_VACUUM_HEALTHY',
          operation: 'NONE',
          reason: 'AUTOVACUUM_RECENT_AND_HEALTHY',
          metrics
        };
      }
      return {
        tableName: metrics.tableName,
        status: 'SKIP_NOT_NEEDED',
        operation: 'NONE',
        reason: 'DEAD_TUPLES_AND_MODS_BELOW_THRESHOLD',
        metrics
      };
    }

    const operation = needsVacuumAnalyze ? 'VACUUM_ANALYZE' : 'ANALYZE';
    if (lastMaintained) {
      const cooldown = operation === 'VACUUM_ANALYZE' ? this.vacuumCooldownMs : this.analyzeCooldownMs;
      if ((nowMs - lastMaintained.ts) < cooldown) {
        return {
          tableName: metrics.tableName,
          status: 'DEFER_COOLDOWN',
          operation,
          reason: 'PER_TABLE_COOLDOWN_ACTIVE',
          metrics
        };
      }
    }

    if (!busyCheck.ok) {
      return {
        tableName: metrics.tableName,
        status: 'DEFER_BUSY',
        operation,
        reason: busyCheck.reason || 'SYSTEM_BUSY',
        metrics
      };
    }

    if (!resourceCheck.ok) {
      return {
        tableName: metrics.tableName,
        status: 'DEFER_RESOURCE',
        operation,
        reason: resourceCheck.reason || 'INSUFFICIENT_HEADROOM',
        metrics
      };
    }

    const tableExplicitlyApproved =
      approval.authorized &&
      approval.explicitApprovedSet &&
      approval.explicitApprovedSet.has(metrics.tableName);

    if (!tableExplicitlyApproved) {
      return {
        tableName: metrics.tableName,
        status: 'BLOCKED_APPROVAL',
        operation,
        reason: 'EXPLICIT_APPROVAL_REQUIRED',
        metrics
      };
    }

    return {
      tableName: metrics.tableName,
      status: 'ELIGIBLE_FOR_APPROVED_MAINTENANCE',
      operation,
      reason: 'APPROVED_AND_GATES_PASSED',
      metrics
    };
  }

  async classifyTable(client, tableName, options = {}) {
    this._validateAllowlist([tableName]);
    const metrics = await this.fetchTableMetrics(client, tableName);
    return this.classifyTableFromMetrics(metrics, options);
  }

  async _recordEventAndRun(
    client,
    {
      eventId,
      correlation,
      decision,
      details,
      mode,
      status,
      approval,
      allowlist,
      plan,
      results,
      metricsBefore,
      metricsAfter,
      startedAt,
      finishedAt,
      errorCode = null,
      errorMessage = null
    }
  ) {
    await client.query(
      `INSERT INTO maintenance_events(
         event_id, run_id, cycle_reason, delivery_id, outbox_id, day, chat_id,
         content_hash, message_id, decision, details_json, created_at, updated_at
       ) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
       ON CONFLICT(event_id) DO UPDATE SET
         decision = EXCLUDED.decision,
         details_json = EXCLUDED.details_json,
         updated_at = EXCLUDED.updated_at`,
      [
        eventId,
        correlation.runId || 'uncorrelated',
        correlation.cycleReason || null,
        correlation.deliveryId || null,
        correlation.outboxId || null,
        correlation.day || null,
        correlation.chatId || null,
        correlation.contentHash || null,
        correlation.messageId ?? null,
        decision,
        json(details || {}),
        startedAt.toISOString(),
        (finishedAt || startedAt).toISOString()
      ]
    );
    const maintenanceRunId = crypto.randomUUID();
    await client.query(
      `INSERT INTO maintenance_runs(
         maintenance_run_id, event_id, mode, status, approved_by, approval_token_digest,
         allowlist_json, plan_json, results_json, metrics_before_json, metrics_after_json,
         started_at, finished_at, error_code, error_message
       ) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
      [
        maintenanceRunId,
        eventId,
        mode,
        status,
        approval.approvedBy || null,
        approval.approvalTokenDigest || null,
        json(allowlist),
        json(plan || []),
        json(results || []),
        json(metricsBefore || {}),
        json(metricsAfter || {}),
        startedAt.toISOString(),
        (finishedAt || startedAt).toISOString(),
        errorCode,
        errorMessage
      ]
    );
    return maintenanceRunId;
  }

  async runPostCycleMaintenance({
    runId = null,
    tables = null,
    mode = null,
    dryRun = null,
    autoEnabled = this.autoEnabled,
    approvedBy = this.approvedBy,
    approvedTables = this.approvedTables,
    approvalToken = this.approvalToken,
    allowProductionMaintenance = this.allowProductionMaintenance,
    forceReevaluate = false
  } = {}) {
    const dbName = this.pgConfig?.database || this.pool?._yjConfig?.database || this.pool?.options?.database || process.env.PGDATABASE || 'yj_autopost';
    const approval = this._resolveApproval({
      mode,
      dryRun,
      autoEnabled,
      approvedBy,
      approvedTables,
      approvalToken
    });
    if (approval.authorized) {
      assertPgMutationAllowed(
        { database: dbName, schema: this.schema, allowProductionMigration: allowProductionMaintenance },
        { migration: false }
      );
      if (dbName === 'yj_autopost' && (!allowProductionMaintenance || isTestEnvironment())) {
        throw Object.assign(
          new Error('MAINTENANCE_PRODUCTION_OPT_IN_REQUIRED'),
          { code: 'MAINTENANCE_PRODUCTION_OPT_IN_REQUIRED' }
        );
      }
    }

    const targetTables = this._validateAllowlist(tables, approval.explicitApprovedSet ? [...approval.explicitApprovedSet] : null);
    const startedAt = toDate(this.clock());

    return await withCheckedOutClient(this.pool, async client => {
      if (this.schema !== 'public' && !client._searchPathSet) {
        await client.query(`SET search_path TO "${this.schema}", public`);
        client._searchPathSet = true;
      }

      const lockKey = `yj_pg_maintenance_coordinator:${this.schema}`;
      const lockRes = await client.query('SELECT pg_try_advisory_lock(hashtext($1)) AS locked', [lockKey]);
      if (lockRes.rows[0]?.locked !== true) {
        return {
          triggered: false,
          status: 'deferred',
          decision: 'DEFER_BUSY',
          reason: 'ADVISORY_LOCK_CONTENDED',
          plan: [],
          results: []
        };
      }

      try {
        const correlation = await this.evaluateCycleCompletionAndDelivery(client, { runId });
        if (!correlation.eligible) {
          return {
            triggered: false,
            status: 'skipped',
            decision: 'SKIP_TRIGGER_UNMET',
            reason: correlation.reason,
            correlation,
            plan: [],
            results: []
          };
        }

        const eventId = `post_cycle:${correlation.runId}:${correlation.deliveryId}`;
        const existingEventRes = await client.query(
          'SELECT event_id, decision FROM maintenance_events WHERE event_id = $1',
          [eventId]
        );
        const existingEvent = existingEventRes.rows[0];
        if (existingEvent && !forceReevaluate && existingEvent.decision === 'EXECUTED') {
          return {
            triggered: false,
            deduped: true,
            eventId,
            status: 'skipped',
            decision: 'SKIP_ALREADY_HANDLED',
            reason: 'DUPLICATE_MAINTENANCE_EVENT',
            correlation,
            plan: [],
            results: []
          };
        }
        if (existingEvent && !forceReevaluate && approval.effectiveMode === 'dry_run' && existingEvent.decision === 'BLOCKED_APPROVAL') {
          return {
            triggered: false,
            deduped: true,
            eventId,
            status: 'blocked',
            decision: 'BLOCKED_APPROVAL',
            reason: 'DUPLICATE_MAINTENANCE_EVENT',
            correlation,
            plan: [],
            results: []
          };
        }

        const busyCheck = await this.checkDynamicBusyGates(client, targetTables, { now: startedAt });
        const resourceCheck = evaluateResourceHeadroom(this.resourceProbe(), {
          minFreeMemRatio: this.minFreeMemRatio,
          minFreeDiskRatio: this.minFreeDiskRatio,
          maxLoadPerCpu: this.maxLoadPerCpu
        });
        const lastMap = await this.getLastTableMaintenanceMap(client);

        const metricsBefore = {};
        const plan = [];
        for (const tbl of targetTables) {
          const m = await this.fetchTableMetrics(client, tbl);
          if (m) metricsBefore[tbl] = m;
          const classification = this.classifyTableFromMetrics(m, {
            nowMs: startedAt.getTime(),
            lastMaintained: lastMap.get(tbl) || null,
            busyCheck,
            resourceCheck,
            approval
          });
          plan.push({
            tableName: tbl,
            status: classification.status,
            operation: classification.operation,
            reason: classification.reason
          });
        }

        const eligibleItems = plan.filter(p => p.status === 'ELIGIBLE_FOR_APPROVED_MAINTENANCE');
        const blockedItems = plan.filter(p => p.status === 'BLOCKED_APPROVAL');
        const deferredBusyItems = plan.filter(p => p.status === 'DEFER_BUSY');
        const deferredResourceItems = plan.filter(p => p.status === 'DEFER_RESOURCE');
        const deferredCooldownItems = plan.filter(p => p.status === 'DEFER_COOLDOWN');

        if (!approval.authorized || eligibleItems.length === 0) {
          let decision = 'SKIP_NOT_NEEDED';
          let runStatus = 'completed';
          if (blockedItems.length > 0) {
            decision = 'BLOCKED_APPROVAL';
            runStatus = 'blocked';
          } else if (deferredBusyItems.length > 0) {
            decision = 'DEFER_BUSY';
            runStatus = 'deferred';
          } else if (deferredResourceItems.length > 0) {
            decision = 'DEFER_RESOURCE';
            runStatus = 'deferred';
          } else if (deferredCooldownItems.length > 0) {
            decision = 'DEFER_COOLDOWN';
            runStatus = 'deferred';
          }
          const finishedAt = toDate(this.clock());
          const maintenanceRunId = await this._recordEventAndRun(client, {
            eventId,
            correlation,
            decision,
            details: { reason: decision, mode: approval.effectiveMode },
            mode: approval.effectiveMode,
            status: runStatus,
            approval,
            allowlist: targetTables,
            plan,
            results: [],
            metricsBefore,
            metricsAfter: metricsBefore,
            startedAt,
            finishedAt
          });
          return {
            triggered: true,
            executed: false,
            eventId,
            maintenanceRunId,
            mode: approval.effectiveMode,
            status: runStatus,
            decision,
            correlation,
            resourceHeadroom: resourceCheck,
            plan,
            results: []
          };
        }

        // Execute approved per-table maintenance OUTSIDE transactions, re-checking gates before EACH table!
        const results = [];
        const metricsAfter = { ...metricsBefore };
        let abortedReason = null;

        for (const item of eligibleItems) {
          const preTableNow = toDate(this.clock());
          const preBusy = await this.checkDynamicBusyGates(client, [item.tableName], { now: preTableNow });
          if (!preBusy.ok) {
            abortedReason = preBusy.reason || 'CONTENTION_DETECTED';
            results.push({
              tableName: item.tableName,
              operation: item.operation,
              executed: false,
              status: 'DEFER_BUSY',
              reason: abortedReason
            });
            break;
          }
          const preRes = evaluateResourceHeadroom(this.resourceProbe(), {
            minFreeMemRatio: this.minFreeMemRatio,
            minFreeDiskRatio: this.minFreeDiskRatio,
            maxLoadPerCpu: this.maxLoadPerCpu
          });
          if (!preRes.ok) {
            abortedReason = preRes.reason || 'RESOURCE_HEADROOM_LOST';
            results.push({
              tableName: item.tableName,
              operation: item.operation,
              executed: false,
              status: 'DEFER_RESOURCE',
              reason: abortedReason
            });
            break;
          }

          const opStarted = Date.now();
          const qualifiedTable = `"${this.schema}"."${validIdentifier(item.tableName, 'table')}"`;
          const sql = item.operation === 'VACUUM_ANALYZE'
            ? `VACUUM (ANALYZE) ${qualifiedTable}`
            : `ANALYZE ${qualifiedTable}`;

          try {
            await client.query(`SET lock_timeout = '${this.lockTimeoutMs}ms'`);
            await client.query(`SET statement_timeout = '${this.statementTimeoutMs}ms'`);
            await client.query(sql);
          } catch (err) {
            const code = extractErrorCode(err);
            abortedReason = `TABLE_MAINTENANCE_FAILED:${code}`;
            results.push({
              tableName: item.tableName,
              operation: item.operation,
              executed: false,
              status: 'FAILED',
              reason: abortedReason,
              errorCode: code,
              sanitizedError: sanitizeError(err)
            });
            break;
          } finally {
            await client.query('RESET lock_timeout').catch(() => {});
            await client.query('RESET statement_timeout').catch(() => {});
          }

          const afterMetrics = await this.fetchTableMetrics(client, item.tableName);
          if (afterMetrics) metricsAfter[item.tableName] = afterMetrics;
          results.push({
            tableName: item.tableName,
            operation: item.operation,
            executed: true,
            status: 'EXECUTED',
            durationMs: Date.now() - opStarted,
            executedAt: toDate(this.clock()).toISOString(),
            before: metricsBefore[item.tableName] || null,
            after: afterMetrics || null
          });
        }

        const anyExecuted = results.some(r => r.executed);
        const finalStatus = abortedReason ? (anyExecuted ? 'aborted' : 'deferred') : 'completed';
        const finalDecision = abortedReason ? (anyExecuted ? 'PARTIAL_ABORTED' : 'DEFER_BUSY') : 'EXECUTED';
        const finishedAt = toDate(this.clock());
        const maintenanceRunId = await this._recordEventAndRun(client, {
          eventId,
          correlation,
          decision: finalDecision,
          details: { abortedReason, executedCount: results.filter(r => r.executed).length },
          mode: 'apply',
          status: finalStatus,
          approval,
          allowlist: targetTables,
          plan,
          results,
          metricsBefore,
          metricsAfter,
          startedAt,
          finishedAt,
          errorCode: abortedReason || null
        });

        logStructured(this.logger, {
          level: abortedReason ? 'warn' : 'info',
          component: 'pg_maintenance_coordinator',
          event: 'post_cycle_maintenance_finished',
          runId: correlation.runId,
          deliveryId: correlation.deliveryId,
          decision: finalDecision,
          status: finalStatus,
          executedTables: results.filter(r => r.executed).map(r => r.tableName)
        });

        return {
          triggered: true,
          executed: anyExecuted,
          eventId,
          maintenanceRunId,
          mode: 'apply',
          status: finalStatus,
          decision: finalDecision,
          abortedReason,
          correlation,
          resourceHeadroom: resourceCheck,
          plan,
          results,
          metricsBefore,
          metricsAfter
        };
      } finally {
        await client.query('SELECT pg_advisory_unlock(hashtext($1))', [lockKey]).catch(() => {});
      }
    });
  }

  async runScheduledOrManualCheck(options = {}) {
    return this.runPostCycleMaintenance(options);
  }
}

module.exports = {
  VETTED_MAINTENANCE_ALLOWLIST,
  CLASSIFIER_STATUSES,
  LEGITIMATE_CYCLE_COMPLETION_REASONS,
  defaultResourceProbe,
  evaluateResourceHeadroom,
  PgMaintenanceCoordinator
};

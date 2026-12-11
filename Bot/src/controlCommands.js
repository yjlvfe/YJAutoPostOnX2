'use strict';

const crypto = require('node:crypto');
const { Client } = require('pg');
const pgStorage = require('./pgStorage');
const { logStructured, sanitizeError, extractErrorCode } = require('./structuredLogger');
const { withClient, withTransaction, parse, json, sha256, stableValue, getPgConfig } = pgStorage;

const CONTROL_COMMAND_SCHEMA_VERSION = 1;
const SUPPORTED_CONTROL_SCHEMA_VERSIONS = Object.freeze([1]);
const CONTROL_COMMAND_CHANNEL = 'yj_control_commands';
const CONTROL_COMMAND_STATES = Object.freeze(['queued', 'claimed', 'applied', 'rejected', 'failed']);
const TERMINAL_CONTROL_STATES = new Set(['applied', 'rejected', 'failed']);
const READ_ONLY_CONTROL_ACTIONS = Object.freeze(['check_vpn']);
const ALLOWED_CONTROL_ACTIONS = Object.freeze([
  'start_cycle',
  'stop_cycle',
  'verify_account',
  'refresh_accounts',
  'check_vpn',
  'drain_workers',
  'release_vpn',
  'reconcile_vpn',
  'verify_tweet'
]);
const MAX_PAYLOAD_BYTES = 65536;

function toDate(value = new Date()) {
  if (value instanceof Date) return value;
  const d = new Date(value);
  if (!Number.isFinite(d.getTime())) throw new TypeError('INVALID_TIMESTAMP');
  return d;
}

function assertAuthGate(auth) {
  if (!auth || typeof auth.isAllowed !== 'function') {
    throw Object.assign(
      new Error('CONTROL_COMMAND_AUTH_REQUIRED: AuthorizationGate is required'),
      { code: 'CONTROL_COMMAND_AUTH_REQUIRED' }
    );
  }
}

function assertActorAuthorized(auth, { userId, chatId }) {
  assertAuthGate(auth);
  if (userId == null || chatId == null || !auth.isAllowed({ userId: String(userId), chatId: String(chatId) })) {
    throw Object.assign(
      new Error('UNAUTHORIZED: Actor is not authorized for control commands'),
      { code: 'UNAUTHORIZED' }
    );
  }
}

function validateSchemaVersion(schemaVersion) {
  const ver = Number(schemaVersion);
  if (!Number.isInteger(ver) || !SUPPORTED_CONTROL_SCHEMA_VERSIONS.includes(ver)) {
    throw Object.assign(
      new Error(`UNSUPPORTED_PROTOCOL_VERSION: ${String(schemaVersion)}`),
      { code: 'UNSUPPORTED_PROTOCOL_VERSION', schemaVersion }
    );
  }
  return ver;
}

function validateAction(action, allowedActions = ALLOWED_CONTROL_ACTIONS) {
  const allowed = allowedActions instanceof Set ? allowedActions : new Set(allowedActions);
  if (typeof action !== 'string' || !allowed.has(action)) {
    throw Object.assign(
      new Error(`UNKNOWN_CONTROL_ACTION: ${String(action)}`),
      { code: 'UNKNOWN_CONTROL_ACTION', action }
    );
  }
  return action;
}

function validatePayload(payload = {}) {
  const obj = payload == null ? {} : payload;
  if (typeof obj !== 'object' || Array.isArray(obj)) {
    throw Object.assign(
      new Error('INVALID_CONTROL_PAYLOAD: payload must be a plain object'),
      { code: 'INVALID_CONTROL_PAYLOAD' }
    );
  }
  const encoded = json(obj);
  if (Buffer.byteLength(encoded, 'utf8') > MAX_PAYLOAD_BYTES) {
    throw Object.assign(
      new Error('CONTROL_PAYLOAD_TOO_LARGE'),
      { code: 'CONTROL_PAYLOAD_TOO_LARGE' }
    );
  }
  return encoded;
}

function rowToCommand(row) {
  if (!row) return null;
  return {
    commandId: row.command_id,
    idempotencyKey: row.idempotency_key,
    action: row.action,
    payload: parse(row.payload_json, {}),
    actorUserId: row.actor_user_id,
    actorChatId: row.actor_chat_id,
    schemaVersion: Number(row.schema_version),
    state: row.state,
    claimedBy: row.claimed_by || null,
    leaseUntil: row.lease_until ? new Date(row.lease_until).toISOString() : null,
    result: row.result_json != null ? parse(row.result_json, null) : null,
    errorCode: row.error_code || null,
    createdAt: row.created_at ? new Date(row.created_at).toISOString() : null,
    updatedAt: row.updated_at ? new Date(row.updated_at).toISOString() : null,
    expiresAt: row.expires_at ? new Date(row.expires_at).toISOString() : null
  };
}

async function emitCommandNotify(client, row) {
  const payload = json({
    commandId: row.command_id,
    action: row.action,
    state: row.state,
    schemaVersion: Number(row.schema_version)
  });
  await client.query('SELECT pg_notify($1, $2)', [CONTROL_COMMAND_CHANNEL, payload]);
}

async function enqueueCommand(
  poolOrClient,
  {
    action,
    payload = {},
    idempotencyKey,
    actorUserId,
    actorChatId,
    auth,
    schemaVersion = CONTROL_COMMAND_SCHEMA_VERSION,
    ttlMs = 300_000,
    now = new Date(),
    notify = true,
    allowedActions = ALLOWED_CONTROL_ACTIONS
  } = {}
) {
  assertActorAuthorized(auth, { userId: actorUserId, chatId: actorChatId });
  const validAction = validateAction(action, allowedActions);
  const validVersion = validateSchemaVersion(schemaVersion);
  if (typeof idempotencyKey !== 'string' || !idempotencyKey.trim()) {
    throw Object.assign(new TypeError('idempotencyKey must be a non-empty string'), { code: 'INVALID_IDEMPOTENCY_KEY' });
  }
  const payloadJson = validatePayload(payload);
  const createdAt = toDate(now);
  const expiresAt = ttlMs == null ? null : new Date(createdAt.getTime() + Math.max(1000, Number(ttlMs)));
  const commandId = crypto.randomUUID();

  return await withTransaction(poolOrClient, async client => {
    const insertRes = await client.query(
      `INSERT INTO control_commands(
         command_id, idempotency_key, action, payload_json, actor_user_id, actor_chat_id,
         schema_version, state, created_at, updated_at, expires_at
       ) VALUES($1, $2, $3, $4, $5, $6, $7, 'queued', $8, $8, $9)
       ON CONFLICT(idempotency_key) DO NOTHING
       RETURNING *`,
      [
        commandId,
        idempotencyKey.trim(),
        validAction,
        payloadJson,
        String(actorUserId),
        String(actorChatId),
        validVersion,
        createdAt.toISOString(),
        expiresAt ? expiresAt.toISOString() : null
      ]
    );

    if (insertRes.rows[0]) {
      if (notify) await emitCommandNotify(client, insertRes.rows[0]);
      return { command: rowToCommand(insertRes.rows[0]), deduplicated: false };
    }

    const existingRes = await client.query(
      'SELECT * FROM control_commands WHERE idempotency_key = $1',
      [idempotencyKey.trim()]
    );
    const existing = existingRes.rows[0];
    if (!existing) {
      throw Object.assign(new Error('CONTROL_COMMAND_CONFLICT'), { code: 'CONTROL_COMMAND_CONFLICT' });
    }
    const reqDigest = sha256(json(stableValue({
      action: validAction,
      actorUserId: String(actorUserId),
      actorChatId: String(actorChatId),
      schemaVersion: validVersion,
      payload: parse(payloadJson, {})
    })));
    const existingDigest = sha256(json(stableValue({
      action: existing.action,
      actorUserId: existing.actor_user_id,
      actorChatId: existing.actor_chat_id,
      schemaVersion: Number(existing.schema_version),
      payload: parse(existing.payload_json, {})
    })));
    if (reqDigest !== existingDigest) {
      throw Object.assign(
        new Error('CONTROL_COMMAND_IDEMPOTENCY_CONFLICT'),
        { code: 'CONTROL_COMMAND_IDEMPOTENCY_CONFLICT', commandId: existing.command_id }
      );
    }
    return { command: rowToCommand(existing), deduplicated: true };
  });
}

async function getCommand(poolOrClient, commandId) {
  if (!commandId) return null;
  return await withClient(poolOrClient, async client => {
    const res = await client.query('SELECT * FROM control_commands WHERE command_id = $1', [String(commandId)]);
    return rowToCommand(res.rows[0] || null);
  });
}

async function recoverExpiredCommandLeasesInTx(client, { now = new Date(), notify = true } = {}) {
  const nowIso = toDate(now).toISOString();

  const expiredQueuedRes = await client.query(
    `UPDATE control_commands
     SET state = 'rejected',
         error_code = 'CONTROL_COMMAND_EXPIRED',
         lease_until = NULL,
         updated_at = $1
     WHERE state = 'queued'
       AND expires_at IS NOT NULL
       AND expires_at <= $1::timestamptz
     RETURNING *`,
    [nowIso]
  );

  const expiredClaimedTtlRes = await client.query(
    `UPDATE control_commands
     SET state = 'rejected',
         error_code = 'CONTROL_COMMAND_LEASE_EXPIRED_AND_TTL_EXCEEDED',
         lease_until = NULL,
         updated_at = $1
     WHERE state = 'claimed'
       AND lease_until IS NOT NULL
       AND lease_until <= $1::timestamptz
       AND expires_at IS NOT NULL
       AND expires_at <= $1::timestamptz
     RETURNING *`,
    [nowIso]
  );

  const requeuedRes = await client.query(
    `UPDATE control_commands
     SET state = 'queued',
         claimed_by = NULL,
         lease_until = NULL,
         updated_at = $1
     WHERE state = 'claimed'
       AND lease_until IS NOT NULL
       AND lease_until <= $1::timestamptz
       AND (expires_at IS NULL OR expires_at > $1::timestamptz)
     RETURNING *`,
    [nowIso]
  );

  if (notify) {
    for (const row of [...expiredQueuedRes.rows, ...expiredClaimedTtlRes.rows, ...requeuedRes.rows]) {
      await emitCommandNotify(client, row);
    }
  }

  return {
    requeued: requeuedRes.rows.map(r => r.command_id),
    expired: [...expiredQueuedRes.rows, ...expiredClaimedTtlRes.rows].map(r => r.command_id)
  };
}

async function recoverExpiredCommandLeases(poolOrClient, options = {}) {
  return await withTransaction(poolOrClient, client => recoverExpiredCommandLeasesInTx(client, options));
}

function validateRowForClaim(row, { auth, allowedActions, nowMs }) {
  if (row.expires_at != null && Date.parse(row.expires_at) <= nowMs) {
    return 'CONTROL_COMMAND_EXPIRED';
  }
  const version = Number(row.schema_version);
  if (!Number.isInteger(version) || !SUPPORTED_CONTROL_SCHEMA_VERSIONS.includes(version)) {
    return 'UNSUPPORTED_PROTOCOL_VERSION';
  }
  const allowed = allowedActions instanceof Set ? allowedActions : new Set(allowedActions);
  if (typeof row.action !== 'string' || !allowed.has(row.action)) {
    return 'UNKNOWN_CONTROL_ACTION';
  }
  if (row.actor_user_id == null || row.actor_chat_id == null ||
      !auth.isAllowed({ userId: String(row.actor_user_id), chatId: String(row.actor_chat_id) })) {
    return 'UNAUTHORIZED_ACTOR';
  }
  let parsedPayload;
  try {
    parsedPayload = typeof row.payload_json === 'string' ? JSON.parse(row.payload_json) : row.payload_json;
  } catch {
    return 'INVALID_CONTROL_PAYLOAD';
  }
  if (!parsedPayload || typeof parsedPayload !== 'object' || Array.isArray(parsedPayload)) {
    return 'INVALID_CONTROL_PAYLOAD';
  }
  return null;
}

async function claimNextCommand(
  poolOrClient,
  {
    workerId,
    auth,
    leaseMs = 30_000,
    now = new Date(),
    allowedActions = ALLOWED_CONTROL_ACTIONS,
    actions = null,
    recoverExpired = true,
    notify = true,
    maxScan = 25
  } = {}
) {
  if (typeof workerId !== 'string' || !workerId.trim()) {
    throw new TypeError('workerId must be a non-empty string');
  }
  assertAuthGate(auth);
  const nowDate = toDate(now);
  const nowMs = nowDate.getTime();
  const nowIso = nowDate.toISOString();
  const leaseUntilIso = new Date(nowMs + Math.max(1000, Number(leaseMs))).toISOString();
  const filterActions = Array.isArray(actions) && actions.length > 0 ? actions.map(String) : null;

  return await withTransaction(poolOrClient, async client => {
    if (recoverExpired) {
      await recoverExpiredCommandLeasesInTx(client, { now: nowDate, notify });
    }
    const rejected = [];
    for (let i = 0; i < maxScan; i++) {
      const res = filterActions
        ? await client.query(
          `SELECT *
           FROM control_commands
           WHERE state = 'queued'
             AND action = ANY($1::text[])
           ORDER BY created_at ASC, command_id ASC
           FOR UPDATE SKIP LOCKED
           LIMIT 1`,
          [filterActions]
        )
        : await client.query(
          `SELECT *
           FROM control_commands
           WHERE state = 'queued'
           ORDER BY created_at ASC, command_id ASC
           FOR UPDATE SKIP LOCKED
           LIMIT 1`
        );
      const row = res.rows[0];
      if (!row) {
        return { command: null, rejected };
      }
      const rejectCode = validateRowForClaim(row, { auth, allowedActions, nowMs });
      if (rejectCode) {
        const rejRes = await client.query(
          `UPDATE control_commands
           SET state = 'rejected',
               error_code = $1,
               lease_until = NULL,
               updated_at = $2
           WHERE command_id = $3
           RETURNING *`,
          [rejectCode, nowIso, row.command_id]
        );
        const rejRow = rejRes.rows[0] || row;
        if (notify) await emitCommandNotify(client, rejRow);
        rejected.push(rowToCommand(rejRow));
        continue;
      }

      const claimedRes = await client.query(
        `UPDATE control_commands
         SET state = 'claimed',
             claimed_by = $1,
             lease_until = $2,
             updated_at = $3
         WHERE command_id = $4 AND state = 'queued'
         RETURNING *`,
        [workerId.trim(), leaseUntilIso, nowIso, row.command_id]
      );
      const claimedRow = claimedRes.rows[0];
      if (claimedRow && notify) {
        await emitCommandNotify(client, claimedRow);
      }
      return { command: rowToCommand(claimedRow), rejected };
    }
    return { command: null, rejected };
  }, { skipStoreLock: true });
}

async function renewCommandLease(
  poolOrClient,
  { commandId, workerId, leaseMs = 30_000, now = new Date() } = {}
) {
  if (!commandId || !workerId) throw new TypeError('commandId and workerId are required');
  const nowDate = toDate(now);
  const nowIso = nowDate.toISOString();
  const leaseUntilIso = new Date(nowDate.getTime() + Math.max(1000, Number(leaseMs))).toISOString();
  return await withClient(poolOrClient, async client => {
    const res = await client.query(
      `UPDATE control_commands
       SET lease_until = $1,
           updated_at = $2
       WHERE command_id = $3
         AND state = 'claimed'
         AND claimed_by = $4
       RETURNING command_id`,
      [leaseUntilIso, nowIso, String(commandId), String(workerId)]
    );
    return res.rowCount === 1;
  });
}

async function completeCommand(
  poolOrClient,
  { commandId, workerId, state, result = null, errorCode = null, now = new Date(), notify = true } = {}
) {
  if (!commandId || !workerId) throw new TypeError('commandId and workerId are required');
  if (!TERMINAL_CONTROL_STATES.has(state)) {
    throw Object.assign(new TypeError(`Invalid terminal state: ${String(state)}`), { code: 'INVALID_CONTROL_STATE' });
  }
  const nowIso = toDate(now).toISOString();
  const resultJson = result == null ? null : json(result);

  return await withTransaction(poolOrClient, async client => {
    const res = await client.query(
      `UPDATE control_commands
       SET state = $1,
           result_json = $2,
           error_code = $3,
           lease_until = NULL,
           updated_at = $4
       WHERE command_id = $5
         AND state = 'claimed'
         AND claimed_by = $6
       RETURNING *`,
      [state, resultJson, errorCode == null ? null : String(errorCode), nowIso, String(commandId), String(workerId)]
    );
    if (res.rowCount !== 1) {
      const existing = await client.query(
        'SELECT command_id, state, claimed_by FROM control_commands WHERE command_id = $1',
        [String(commandId)]
      );
      if (!existing.rows[0]) {
        throw Object.assign(new Error('CONTROL_COMMAND_NOT_FOUND'), { code: 'CONTROL_COMMAND_NOT_FOUND' });
      }
      throw Object.assign(
        new Error(`CONTROL_COMMAND_LEASE_LOST: state=${existing.rows[0].state} claimed_by=${existing.rows[0].claimed_by}`),
        { code: 'CONTROL_COMMAND_LEASE_LOST' }
      );
    }
    if (notify) await emitCommandNotify(client, res.rows[0]);
    return rowToCommand(res.rows[0]);
  });
}

function buildListenClientConfig(poolOrClient, pgConfigOverride) {
  if (pgConfigOverride) return getPgConfig(pgConfigOverride);
  if (poolOrClient?._yjConfig) return getPgConfig(poolOrClient._yjConfig);
  if (poolOrClient?.options && (poolOrClient.options.database || poolOrClient.options.host)) {
    return getPgConfig(poolOrClient.options);
  }
  return null;
}

async function openListenClient(cfg, onNotification, onError) {
  if (!cfg) return null;
  const client = new Client({
    host: cfg.host,
    port: cfg.port,
    user: cfg.user,
    database: cfg.database,
    password: cfg.password,
    connectionTimeoutMillis: cfg.connectionTimeoutMillis ?? 5000,
    options: cfg.options
  });
  client.on('error', err => { try { onError?.(err); } catch {} });
  client.on('notification', msg => { try { onNotification?.(msg); } catch {} });
  await client.connect();
  await client.query(`LISTEN ${CONTROL_COMMAND_CHANNEL}`);
  return client;
}

async function waitForCommandResult(
  poolOrClient,
  commandId,
  {
    timeoutMs = 15_000,
    pollIntervalMs = 150,
    signal = null,
    pgConfig = null,
    useListen = true
  } = {}
) {
  const initial = await getCommand(poolOrClient, commandId);
  if (!initial) {
    throw Object.assign(new Error('CONTROL_COMMAND_NOT_FOUND'), { code: 'CONTROL_COMMAND_NOT_FOUND' });
  }
  if (TERMINAL_CONTROL_STATES.has(initial.state)) return initial;

  const deadline = Date.now() + Math.max(10, Number(timeoutMs));
  let listenClient = null;
  let wakeResolve = null;
  const triggerWake = () => {
    if (wakeResolve) {
      const r = wakeResolve;
      wakeResolve = null;
      r();
    }
  };
  const onAbort = () => triggerWake();
  if (signal) {
    if (signal.aborted) {
      throw Object.assign(new Error('CONTROL_COMMAND_WAIT_ABORTED'), { code: 'CONTROL_COMMAND_WAIT_ABORTED' });
    }
    signal.addEventListener('abort', onAbort, { once: true });
  }

  try {
    if (useListen) {
      const cfg = buildListenClientConfig(poolOrClient, pgConfig);
      if (cfg) {
        listenClient = await openListenClient(
          cfg,
          msg => {
            if (msg?.channel !== CONTROL_COMMAND_CHANNEL) return;
            const parsed = parse(msg.payload, null);
            if (!parsed || parsed.commandId === commandId) triggerWake();
          },
          () => {}
        ).catch(() => null);
      }
    }

    while (true) {
      const current = await getCommand(poolOrClient, commandId);
      if (!current) {
        throw Object.assign(new Error('CONTROL_COMMAND_NOT_FOUND'), { code: 'CONTROL_COMMAND_NOT_FOUND' });
      }
      if (TERMINAL_CONTROL_STATES.has(current.state)) return current;
      if (signal?.aborted) {
        throw Object.assign(new Error('CONTROL_COMMAND_WAIT_ABORTED'), { code: 'CONTROL_COMMAND_WAIT_ABORTED' });
      }
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw Object.assign(
          new Error(`CONTROL_COMMAND_WAIT_TIMEOUT: ${commandId}`),
          { code: 'CONTROL_COMMAND_WAIT_TIMEOUT', commandId, lastState: current.state }
        );
      }
      const waitMs = Math.min(remaining, Math.max(10, Number(pollIntervalMs)));
      await new Promise(resolve => {
        wakeResolve = resolve;
        const timer = setTimeout(() => {
          if (wakeResolve === resolve) wakeResolve = null;
          resolve();
        }, waitMs);
        timer.unref?.();
      });
    }
  } finally {
    if (signal) signal.removeEventListener('abort', onAbort);
    if (listenClient) {
      try { await listenClient.query(`UNLISTEN ${CONTROL_COMMAND_CHANNEL}`); } catch {}
      try { await listenClient.end(); } catch {}
    }
  }
}

class ControlCommandProducer {
  constructor({ pool, auth, defaultTtlMs = 300_000, pgConfig = null, clock = () => new Date() } = {}) {
    if (!pool) throw new TypeError('ControlCommandProducer requires pool');
    assertAuthGate(auth);
    this.pool = pool;
    this.auth = auth;
    this.defaultTtlMs = defaultTtlMs;
    this.pgConfig = pgConfig;
    this.clock = clock;
  }

  enqueue({ action, payload = {}, idempotencyKey, actorUserId, actorChatId, ttlMs = this.defaultTtlMs, schemaVersion = CONTROL_COMMAND_SCHEMA_VERSION } = {}) {
    return enqueueCommand(this.pool, {
      action,
      payload,
      idempotencyKey,
      actorUserId,
      actorChatId,
      auth: this.auth,
      schemaVersion,
      ttlMs,
      now: this.clock()
    });
  }

  get(commandId) {
    return getCommand(this.pool, commandId);
  }

  waitForResult(commandId, options = {}) {
    return waitForCommandResult(this.pool, commandId, { pgConfig: this.pgConfig, ...options });
  }

  async enqueueAndWait({ waitTimeoutMs = 15_000, pollIntervalMs = 150, signal = null, ...enqueueOpts } = {}) {
    const { command, deduplicated } = await this.enqueue(enqueueOpts);
    if (TERMINAL_CONTROL_STATES.has(command.state)) {
      return { command, deduplicated };
    }
    const terminal = await this.waitForResult(command.commandId, {
      timeoutMs: waitTimeoutMs,
      pollIntervalMs,
      signal
    });
    return { command: terminal, deduplicated };
  }
}

class ControlCommandConsumer {
  constructor({
    pool,
    auth,
    workerId = `engine-${process.pid}`,
    handlers = {},
    leaseMs = 30_000,
    pollIntervalMs,
    pgConfig = null,
    clock = () => new Date(),
    logger = null,
    onError = null,
    useListen = true,
    readOnlyActions = READ_ONLY_CONTROL_ACTIONS,
    maxReadOnlyConcurrency = 5
  } = {}) {
    if (!pool) throw new TypeError('ControlCommandConsumer requires pool');
    assertAuthGate(auth);
    this.pool = pool;
    this.auth = auth;
    this.workerId = workerId;
    this.handlers = handlers;
    this.leaseMs = leaseMs;
    this._explicitPollIntervalMs = pollIntervalMs !== undefined
      ? Math.max(25, Number(pollIntervalMs) || 500)
      : null;
    this.useListen = useListen !== false;
    this.pollIntervalMs = this._explicitPollIntervalMs ?? 500;
    this.pgConfig = pgConfig;
    this.clock = clock;
    this.logger = logger;
    this.onError = onError;
    this.readOnlyActions = new Set(Array.isArray(readOnlyActions) ? readOnlyActions : READ_ONLY_CONTROL_ACTIONS);
    this.maxReadOnlyConcurrency = Math.max(1, Number(maxReadOnlyConcurrency) || 5);
    this.running = false;
    this.stopping = false;
    this._pollTimer = null;
    this._listenClient = null;
    this._activePoll = null;
    this._pendingKick = false;
    this._wakePoll = null;
    this._activeHandlerController = null;
    this._activeControllers = new Set();
    this._activeWork = null;
    this._serialWork = null;
    this._readOnlyInFlight = new Set();
    this._reconnectTimer = null;
  }

  _effectivePollIntervalMs() {
    if (this._explicitPollIntervalMs != null) return this._explicitPollIntervalMs;
    return this._listenClient ? 5000 : 500;
  }

  _syncPollIntervalTimer() {
    const targetMs = this._effectivePollIntervalMs();
    if (targetMs === this.pollIntervalMs && this._pollTimer) return;
    this.pollIntervalMs = targetMs;
    if (!this.running || this.stopping) return;
    if (this._pollTimer) {
      clearInterval(this._pollTimer);
      this._pollTimer = null;
    }
    this._pollTimer = setInterval(() => {
      if (this.running && !this.stopping) {
        this.pollOnce().catch(err => this._reportError('reconcile_poll_failed', err));
      }
    }, this.pollIntervalMs);
    this._pollTimer.unref?.();
  }

  async _connectListener() {
    if (!this.useListen || this.stopping || !this.running) return;
    const cfg = buildListenClientConfig(this.pool, this.pgConfig);
    if (!cfg) return;
    try {
      const client = await openListenClient(
        cfg,
        msg => {
          if (msg?.channel === CONTROL_COMMAND_CHANNEL && this.running && !this.stopping) {
            this.pollOnce().catch(err => this._reportError('listen_poll_failed', err));
          }
        },
        err => {
          this._reportError('listen_client_error', err);
          if (this._listenClient === client) {
            this._listenClient = null;
            this._syncPollIntervalTimer();
            try { client.end().catch(() => {}); } catch {}
            this._scheduleReconnect();
          }
        }
      );
      if (this.stopping || !this.running) {
        try { await client?.query(`UNLISTEN ${CONTROL_COMMAND_CHANNEL}`); } catch {}
        try { await client?.end(); } catch {}
        return;
      }
      this._listenClient = client;
      this._syncPollIntervalTimer();
    } catch (err) {
      this._reportError('listen_connect_failed', err);
      if (this._listenClient) {
        this._listenClient = null;
      }
      this._syncPollIntervalTimer();
      this._scheduleReconnect();
    }
  }

  _scheduleReconnect() {
    if (!this.useListen || this.stopping || !this.running || this._reconnectTimer) return;
    this._reconnectTimer = setTimeout(() => {
      this._reconnectTimer = null;
      this._connectListener().catch(() => {});
    }, Math.min(5000, Math.max(250, this.pollIntervalMs * 2)));
    this._reconnectTimer.unref?.();
  }

  _reportError(event, err) {
    logStructured(this.logger, {
      level: 'warn',
      component: 'control_commands',
      event,
      workerId: this.workerId,
      errorCode: extractErrorCode(err),
      sanitizedError: sanitizeError(err)
    });
    if (typeof this.onError === 'function') {
      try { this.onError(err, event); } catch {}
    }
  }

  async start() {
    if (this.running) return;
    this.stopping = false;
    this.running = true;
    await this._connectListener();
    this._syncPollIntervalTimer();
    await this.pollOnce();
  }

  pollOnce() {
    if (this.stopping) return this._activePoll || Promise.resolve({ processed: 0, rejected: 0 });
    if (this._activePoll) {
      this._pendingKick = true;
      this._wakePoll?.();
      return this._activePoll;
    }
    const run = (async () => {
      let processed = 0;
      let rejectedCount = 0;
      const launchReadOnly = command => {
        const task = this._executeClaimedCommand(command, { readOnly: true }).finally(() => {
          this._readOnlyInFlight.delete(task);
          this._pendingKick = true;
          this._wakePoll?.();
        });
        this._readOnlyInFlight.add(task);
      };
      const drainReadOnlyWhileSerialBusy = async () => {
        if (this.readOnlyActions.size === 0) return;
        while (!this.stopping && this._readOnlyInFlight.size < this.maxReadOnlyConcurrency) {
          const { command, rejected } = await claimNextCommand(this.pool, {
            workerId: this.workerId,
            auth: this.auth,
            leaseMs: this.leaseMs,
            now: this.clock(),
            actions: [...this.readOnlyActions]
          });
          rejectedCount += rejected.length;
          if (!command) break;
          processed++;
          launchReadOnly(command);
        }
      };

      do {
        this._pendingKick = false;
        while (!this.stopping) {
          if (this._serialWork) {
            await drainReadOnlyWhileSerialBusy();
            break;
          }
          if (this._readOnlyInFlight.size >= this.maxReadOnlyConcurrency) {
            break;
          }
          const { command, rejected } = await claimNextCommand(this.pool, {
            workerId: this.workerId,
            auth: this.auth,
            leaseMs: this.leaseMs,
            now: this.clock()
          });
          rejectedCount += rejected.length;
          if (!command) break;
          processed++;
          if (this.readOnlyActions.has(command.action)) {
            launchReadOnly(command);
            continue;
          }
          const serial = this._executeClaimedCommand(command, { readOnly: false }).finally(() => {
            if (this._serialWork === serial) this._serialWork = null;
            this._pendingKick = true;
            this._wakePoll?.();
          });
          this._serialWork = serial;
          await drainReadOnlyWhileSerialBusy();
        }

        if (!this.stopping && (this._serialWork || this._readOnlyInFlight.size > 0) && !this._pendingKick) {
          const waits = [];
          if (this._serialWork) waits.push(this._serialWork);
          for (const t of this._readOnlyInFlight) waits.push(t);
          if (waits.length > 0) {
            await new Promise(resolve => {
              let done = false;
              const finish = () => {
                if (done) return;
                done = true;
                if (this._wakePoll === finish) this._wakePoll = null;
                resolve();
              };
              this._wakePoll = finish;
              Promise.race(waits).finally(finish);
            });
          }
        }
      } while ((this._pendingKick || this._serialWork || this._readOnlyInFlight.size > 0) && !this.stopping);
      return { processed, rejected: rejectedCount };
    })().finally(() => {
      this._wakePoll = null;
      if (this._activePoll === run) this._activePoll = null;
    });
    this._activePoll = run;
    return run;
  }

  async _executeClaimedCommand(command, { readOnly = false } = {}) {
    const handler = this.handlers?.[command.action];
    if (typeof handler !== 'function') {
      await completeCommand(this.pool, {
        commandId: command.commandId,
        workerId: this.workerId,
        state: 'rejected',
        errorCode: 'CONTROL_ACTION_HANDLER_MISSING',
        now: this.clock()
      }).catch(err => this._reportError('complete_missing_handler_failed', err));
      return;
    }

    const controller = new AbortController();
    this._activeControllers.add(controller);
    if (!readOnly) this._activeHandlerController = controller;
    const heartbeatMs = Math.max(500, Math.floor(Math.max(1000, Number(this.leaseMs)) / 3));
    const heartbeat = setInterval(() => {
      if (controller.signal.aborted) return;
      renewCommandLease(this.pool, {
        commandId: command.commandId,
        workerId: this.workerId,
        leaseMs: this.leaseMs,
        now: this.clock()
      }).catch(() => {});
    }, heartbeatMs);
    heartbeat.unref?.();

    const execWork = (async () => {
      try {
        const result = await handler(command, {
          signal: controller.signal,
          renewLease: () => renewCommandLease(this.pool, {
            commandId: command.commandId,
            workerId: this.workerId,
            leaseMs: this.leaseMs,
            now: this.clock()
          })
        });
        await completeCommand(this.pool, {
          commandId: command.commandId,
          workerId: this.workerId,
          state: 'applied',
          result: result === undefined ? { ok: true } : result,
          now: this.clock()
        });
      } catch (err) {
        const code = err?.code || 'CONTROL_COMMAND_EXECUTION_FAILED';
        const terminalState = code === 'UNAUTHORIZED' ? 'rejected' : 'failed';
        await completeCommand(this.pool, {
          commandId: command.commandId,
          workerId: this.workerId,
          state: terminalState,
          result: { error: sanitizeError(err) },
          errorCode: String(code),
          now: this.clock()
        }).catch(compErr => this._reportError('complete_failed_command_error', compErr));
      } finally {
        clearInterval(heartbeat);
        this._activeControllers.delete(controller);
        if (this._activeHandlerController === controller) this._activeHandlerController = null;
      }
    })();

    if (!readOnly) this._activeWork = execWork;
    try {
      await execWork;
    } finally {
      if (!readOnly && this._activeWork === execWork) this._activeWork = null;
    }
  }

  async stop({ timeoutMs = 5000 } = {}) {
    this.stopping = true;
    this.running = false;
    if (this._pollTimer) {
      clearInterval(this._pollTimer);
      this._pollTimer = null;
    }
    if (this._reconnectTimer) {
      clearTimeout(this._reconnectTimer);
      this._reconnectTimer = null;
    }
    for (const c of this._activeControllers) {
      try { c.abort(); } catch {}
    }
    this._activeHandlerController?.abort();
    this._wakePoll?.();

    const waitTargets = [this._activePoll, this._activeWork, this._serialWork, ...this._readOnlyInFlight].filter(Boolean);
    if (waitTargets.length > 0) {
      let timer = null;
      try {
        await Promise.race([
          Promise.allSettled(waitTargets),
          new Promise(resolve => {
            timer = setTimeout(resolve, Math.max(10, Number(timeoutMs) || 5000));
            timer.unref?.();
          })
        ]);
      } finally {
        if (timer) clearTimeout(timer);
      }
    }

    const client = this._listenClient;
    this._listenClient = null;
    if (client) {
      try { await client.query(`UNLISTEN ${CONTROL_COMMAND_CHANNEL}`); } catch {}
      try { await client.end(); } catch {}
    }
  }
}

module.exports = {
  CONTROL_COMMAND_SCHEMA_VERSION,
  SUPPORTED_CONTROL_SCHEMA_VERSIONS,
  CONTROL_COMMAND_CHANNEL,
  CONTROL_COMMAND_STATES,
  TERMINAL_CONTROL_STATES,
  READ_ONLY_CONTROL_ACTIONS,
  ALLOWED_CONTROL_ACTIONS,
  enqueueCommand,
  getCommand,
  recoverExpiredCommandLeases,
  claimNextCommand,
  renewCommandLease,
  completeCommand,
  waitForCommandResult,
  ControlCommandProducer,
  ControlCommandConsumer
};

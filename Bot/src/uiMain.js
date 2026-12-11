'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs/promises');
const path = require('node:path');

const { config, assertValidEnv } = require('./env');
const { getPgConfig, createPool } = require('./pgStorage');
const { PgStore } = require('./pgStore');
const { AuthorizationGate } = require('./auth');
const { SingleInstanceLock, isConflict409 } = require('./singleInstance');
const { createTelegramApi } = require('./telegramApi');
const { TelegramTransport, formatStatus } = require('./telegram');
const { SettingsManager, formatReport } = require('./settings');
const { Queue, CycleState } = require('./queue');
const { AccountManager, CookieStore, isBannedStatus, MAX_COOKIE_FILE_BYTES } = require('./accounts');
const { ForensicLogger } = require('./forensicLogger');
const { createLinkExports } = require('./linkExports');
const { PgDashboardReader } = require('./pgDashboard');
const { ControlCommandProducer } = require('./controlCommands');
const { TemplateRegistry, resolveDefaultTemplatePath } = require('./templateRegistry');
const { TelegramUi } = require('./telegramUi');
const { logStructured, sanitizeError, extractErrorCode } = require('./structuredLogger');

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

function isAmbiguousTelegramError(error) {
  return Boolean(error?.ambiguous || ['TELEGRAM_TIMEOUT', 'TELEGRAM_INVALID_RESPONSE', 'ECONNRESET', 'ECONNREFUSED', 'ETIMEDOUT', 'EPIPE', 'ENOTFOUND', 'EAI_AGAIN', 'ECONNABORTED'].includes(error?.code));
}

function parseIdList(raw) {
  if (raw == null || raw === '') return [];
  if (Array.isArray(raw)) return raw.map(v => String(v).trim()).filter(Boolean);
  return String(raw).trim().split(/[,\s]+/).map(v => v.trim()).filter(Boolean);
}

function buildAuthFromEnvOrOptions(options = {}, cfg = {}) {
  if (options.auth instanceof AuthorizationGate) return options.auth;
  if (options.auth && typeof options.auth.isAllowed === 'function') return options.auth;
  const userIds = Array.from(new Set([
    ...parseIdList(options.allowedUserIds ?? options.userId),
    ...parseIdList(cfg.BOT_OWNER_ID),
    ...parseIdList(cfg.BOT_ALLOWED_USER_IDS ?? cfg.BOT_ALLOWED_USERS)
  ]));
  const chatIds = Array.from(new Set([
    ...parseIdList(options.allowedChatIds ?? options.chatId),
    ...parseIdList(cfg.BOT_OWNER_CHAT_ID),
    ...parseIdList(cfg.BOT_ALLOWED_CHAT_IDS)
  ]));
  return new AuthorizationGate({
    allowedUserIds: userIds.length ? userIds : ['__bot_unconfigured__'],
    allowedChatIds: chatIds.length ? chatIds : ['__bot_unconfigured__']
  });
}

function defaultActorFromAuth(auth, cfg = {}) {
  const user = parseIdList(cfg.BOT_OWNER_ID)[0] || [...(auth?.users || [])].find(v => v && v !== '__bot_unconfigured__') || null;
  const chat = parseIdList(cfg.BOT_OWNER_CHAT_ID)[0] || [...(auth?.chats || [])].find(v => v && v !== '__bot_unconfigured__') || user;
  return { userId: user, chatId: chat };
}

function parsePositiveTimeoutMs(raw, fallback) {
  const parsed = Number(raw);
  return Number.isFinite(parsed) && parsed >= 100 ? Math.floor(parsed) : fallback;
}

function parseJsonSafe(raw, fallback = null) {
  if (raw == null) return fallback;
  if (typeof raw === 'object') return raw;
  try { return JSON.parse(raw); } catch { return fallback; }
}

function isAdmissionFenceError(err) {
  if (!err) return false;
  const code = String(err.code || '').trim();
  const msg = String(err.message || '');
  return (
    code === 'CUTOVER_FENCE_ACTIVE' ||
    code === 'YJ_CUTOVER_ADMISSION_FENCED' ||
    ((code === '55000' || code === 'P0001') && /YJ_CUTOVER_ADMISSION_FENCED|CUTOVER_FENCE_ACTIVE|yj_cutover_fence_guard/i.test(msg)) ||
    /YJ_CUTOVER_ADMISSION_FENCED|CUTOVER_FENCE_ACTIVE|yj_cutover_fence_guard/i.test(msg)
  );
}

const DETERMINISTIC_START_REJECTION_CODES = new Set([
  'UNAUTHORIZED',
  'UNAUTHORIZED_ACTOR',
  'UNSUPPORTED_PROTOCOL_VERSION',
  'UNKNOWN_CONTROL_ACTION',
  'INVALID_CONTROL_PAYLOAD',
  'CONTROL_PAYLOAD_TOO_LARGE',
  'CONTROL_COMMAND_IDEMPOTENCY_CONFLICT',
  'CONTROL_COMMAND_EXPIRED',
  'CONTROL_COMMAND_LEASE_EXPIRED_AND_TTL_EXCEEDED',
  'CONTROL_ACTION_HANDLER_MISSING',
  'INVALID_IDEMPOTENCY_KEY',
  'CUTOVER_FENCE_ACTIVE',
  'YJ_CUTOVER_ADMISSION_FENCED'
]);

function mapStartRejectionReasons(code, result = null, err = null) {
  const explicitReasons = Array.isArray(result?.reasons)
    ? result.reasons.filter(r => typeof r === 'string' && r.trim()).map(r => r.trim())
    : [];
  if (explicitReasons.length > 0) return explicitReasons;
  if (isAdmissionFenceError(err) || code === 'CUTOVER_FENCE_ACTIVE' || code === 'YJ_CUTOVER_ADMISSION_FENCED') {
    return ['تم تعليق بدء الدورات مؤقتاً بسبب نافذة صيانة/تحديث نشطة'];
  }
  if (code === 'CONTROL_COMMAND_EXPIRED' || code === 'CONTROL_COMMAND_LEASE_EXPIRED_AND_TTL_EXCEEDED') {
    return ['انتهت مهلة أمر بدء الدورة قبل تنفيذه'];
  }
  if (code === 'UNSUPPORTED_PROTOCOL_VERSION' || code === 'UNKNOWN_CONTROL_ACTION' || code === 'CONTROL_ACTION_HANDLER_MISSING') {
    return ['عدم توافق إصدار أوامر التشغيل بين الواجهة والمحرك'];
  }
  if (code === 'UNAUTHORIZED' || code === 'UNAUTHORIZED_ACTOR') {
    return ['غير مصرح بتنفيذ أمر بدء الدورة'];
  }
  if (code === 'CONTROL_COMMAND_IDEMPOTENCY_CONFLICT') {
    return ['تعارض في معرّف طلب بدء الدورة؛ يرجى تحديث اللوحة ثم إعادة المحاولة'];
  }
  if (code === 'INVALID_CONTROL_PAYLOAD' || code === 'CONTROL_PAYLOAD_TOO_LARGE' || code === 'INVALID_IDEMPOTENCY_KEY') {
    return ['تعذر إرسال بيانات أمر بدء الدورة بشكل صالح'];
  }
  if (typeof result?.error === 'string' && /[\u0600-\u06ff]/.test(result.error)) {
    return [result.error.trim()];
  }
  return ['تم رفض بدء الدورة من محرك النشر'];
}

function createControlCommandBridge({
  producer,
  auth,
  cfg,
  store,
  logger,
  defaultWaitTimeoutMs = 15_000,
  startWaitTimeoutMs = 60_000,
  verifyWaitTimeoutMs = 45_000
}) {
  if (!producer) return null;
  const fallbackActor = defaultActorFromAuth(auth, cfg);
  const effectiveStartWaitTimeoutMs = parsePositiveTimeoutMs(startWaitTimeoutMs, 60_000);
  const effectiveVerifyWaitTimeoutMs = parsePositiveTimeoutMs(verifyWaitTimeoutMs, 45_000);

  const enqueueAndWait = async ({ action, payload = {}, idempotencyKey, actorUserId, actorChatId, waitTimeoutMs = defaultWaitTimeoutMs, signal = null, ttlMs } = {}) => {
    const user = actorUserId != null ? String(actorUserId) : fallbackActor.userId;
    const chat = actorChatId != null ? String(actorChatId) : fallbackActor.chatId;
    const { command, deduplicated } = await producer.enqueueAndWait({
      action,
      payload,
      idempotencyKey: idempotencyKey || `${action}:${crypto.randomUUID()}`,
      actorUserId: user,
      actorChatId: chat,
      ttlMs,
      waitTimeoutMs,
      signal
    });
    return { command, deduplicated, result: command?.result || {} };
  };

  const readCycleState = async () => {
    try {
      if (typeof store?.section === 'function') {
        return { ok: true, cycle: await store.section('cycle') };
      }
      if (typeof store?.load === 'function') {
        const loaded = await store.load();
        return { ok: true, cycle: loaded?.cycle || null };
      }
      return { ok: false, cycle: null, error: null };
    } catch (error) {
      return { ok: false, cycle: null, error };
    }
  };

  const findActiveStartCommand = async () => {
    const pool = producer?.pool || store?.pool || null;
    if (!pool || typeof pool.query !== 'function') return null;
    try {
      const res = await pool.query(
        `SELECT command_id, idempotency_key, action, state, claimed_by, lease_until,
                result_json, error_code, created_at, updated_at, expires_at
         FROM control_commands
         WHERE action = 'start_cycle'
           AND state IN ('queued', 'claimed')
           AND (expires_at IS NULL OR expires_at > now())
         ORDER BY created_at DESC
         LIMIT 1`
      );
      const row = res?.rows?.[0];
      if (!row) return null;
      return {
        commandId: row.command_id,
        idempotencyKey: row.idempotency_key,
        action: row.action,
        state: row.state,
        claimedBy: row.claimed_by || null,
        leaseUntil: row.lease_until ? new Date(row.lease_until).toISOString() : null,
        result: row.result_json != null ? parseJsonSafe(row.result_json, null) : null,
        errorCode: row.error_code || null,
        createdAt: row.created_at ? new Date(row.created_at).toISOString() : null,
        updatedAt: row.updated_at ? new Date(row.updated_at).toISOString() : null,
        expiresAt: row.expires_at ? new Date(row.expires_at).toISOString() : null
      };
    } catch (err) {
      logStructured(logger, {
        level: 'warn',
        component: 'ui_main',
        event: 'control_active_start_lookup_failed',
        operation: 'start_cycle',
        result: 'suppressed',
        errorCode: extractErrorCode(err),
        sanitizedError: sanitizeError(err)
      });
      return null;
    }
  };

  const classifyTerminalStartCommand = (command, cycleState = null) => {
    const res = command?.result && typeof command.result === 'object' ? command.result : {};
    if (cycleState?.state === 'running') {
      if (res.code === 'CYCLE_ALREADY_RUNNING') {
        return {
          outcome: 'already_running',
          started: true,
          alreadyRunning: true,
          code: 'CYCLE_ALREADY_RUNNING',
          runId: cycleState.runId ?? res.runId ?? null,
          commandId: command?.commandId ?? null
        };
      }
      return {
        outcome: 'accepted_persisted',
        started: true,
        ...res,
        runId: cycleState.runId ?? res.runId ?? null,
        commandId: command?.commandId ?? null,
        ...(command && command.state !== 'applied' ? { reconciledFromCycleState: true } : {})
      };
    }
    if (!command) return null;
    if (command.state === 'applied') {
      if (res.code === 'CYCLE_ALREADY_RUNNING') {
        return {
          outcome: 'already_running',
          started: true,
          alreadyRunning: true,
          ...res,
          commandId: command.commandId
        };
      }
      if (res.started !== false) {
        return {
          outcome: 'accepted_persisted',
          started: true,
          ...res,
          commandId: command.commandId
        };
      }
      const code = res.code || command.errorCode || 'START_REJECTED';
      return {
        outcome: 'durably_rejected',
        started: false,
        ...res,
        errorCode: code,
        reasons: mapStartRejectionReasons(code, res),
        commandId: command.commandId
      };
    }
    if (command.state === 'rejected' || command.state === 'failed') {
      const code = command.errorCode || res.code || 'CONTROL_COMMAND_FAILED';
      return {
        outcome: 'durably_rejected',
        started: false,
        errorCode: code,
        reasons: mapStartRejectionReasons(code, res),
        commandId: command.commandId
      };
    }
    return null;
  };

  /**
   * Reconciles start_cycle command status against durable DB command and cycle states.
   */
  const reconcileStartCommand = async (commandId = null) => {
    const [cmdSettled, cycleSettled] = await Promise.allSettled([
      commandId && typeof producer?.get === 'function' ? producer.get(commandId) : Promise.resolve(null),
      readCycleState()
    ]);
    const cmdOk = cmdSettled.status === 'fulfilled';
    const cmd = cmdOk ? cmdSettled.value : null;
    const cycleRes = cycleSettled.status === 'fulfilled' ? cycleSettled.value : { ok: false, cycle: null };
    const cycle = cycleRes?.ok ? cycleRes.cycle : null;

    const terminal = classifyTerminalStartCommand(cmd, cycle);
    if (terminal) return terminal;

    if (cmd && cmd.state === 'claimed') {
      return {
        outcome: 'outcome_unknown_in_flight',
        started: false,
        inFlight: true,
        commandPersisted: true,
        commandId: cmd.commandId || commandId,
        commandState: 'claimed',
        claimedBy: cmd.claimedBy || null,
        expiresAt: cmd.expiresAt || null
      };
    }
    if (cmd && cmd.state === 'queued') {
      const expMs = cmd.expiresAt ? Date.parse(cmd.expiresAt) : NaN;
      if (Number.isFinite(expMs) && expMs <= Date.now()) {
        return {
          outcome: 'durably_rejected',
          started: false,
          commandId: cmd.commandId || commandId,
          errorCode: 'CONTROL_COMMAND_EXPIRED',
          reasons: mapStartRejectionReasons('CONTROL_COMMAND_EXPIRED')
        };
      }
      return {
        outcome: 'engine_unreachable',
        started: false,
        inFlight: true,
        commandPersisted: true,
        commandId: cmd.commandId || commandId,
        commandState: 'queued',
        claimedBy: null,
        expiresAt: cmd.expiresAt || null,
        reasons: ['محرك النشر لم يستلم أمر البدء بعد؛ قد يكون المحرك متوقفاً أو مشغولاً — سيتم تحديث اللوحة تلقائياً فور استجابته']
      };
    }
    if (!cmdOk || (commandId && typeof producer?.get !== 'function')) {
      return {
        outcome: 'outcome_unknown_in_flight',
        started: false,
        inFlight: true,
        commandPersisted: Boolean(commandId),
        commandId,
        commandState: 'unknown',
        claimedBy: null
      };
    }
    return {
      outcome: 'durably_rejected',
      started: false,
      commandId,
      errorCode: 'CONTROL_COMMAND_NOT_FOUND',
      reasons: ['تعذر العثور على أمر بدء الدورة؛ يرجى تحديث اللوحة ثم إعادة المحاولة']
    };
  };

  const resolveAccountCallArgs = (accountOrOpts, extraOpts = {}) => {
    const extra = extraOpts && typeof extraOpts === 'object' && !Array.isArray(extraOpts) ? extraOpts : {};
    const isWrapper = Boolean(
      accountOrOpts &&
      typeof accountOrOpts === 'object' &&
      !Array.isArray(accountOrOpts) &&
      (
        Object.hasOwn(accountOrOpts, 'account') ||
        Object.hasOwn(accountOrOpts, 'accountId') ||
        (
          !Object.hasOwn(accountOrOpts, 'id') &&
          !Object.hasOwn(accountOrOpts, 'cookieFile') &&
          (
            Object.hasOwn(accountOrOpts, 'persistResult') ||
            Object.hasOwn(accountOrOpts, 'isDraft') ||
            Object.hasOwn(accountOrOpts, 'checkGeneration') ||
            Object.hasOwn(accountOrOpts, 'refresh') ||
            Object.hasOwn(accountOrOpts, 'signal') ||
            Object.hasOwn(accountOrOpts, 'allowFallback')
          )
        )
      )
    );
    if (isWrapper) {
      const opts = { ...accountOrOpts, ...extra };
      const targetAccount = opts.account && typeof opts.account === 'object' ? opts.account : null;
      const targetAccountId = targetAccount?.id || opts.accountId || null;
      return { targetAccount, targetAccountId, opts };
    }
    const targetAccount = accountOrOpts && typeof accountOrOpts === 'object' && !Array.isArray(accountOrOpts)
      ? accountOrOpts
      : null;
    const targetAccountId = targetAccount?.id
      || (typeof accountOrOpts === 'string' || typeof accountOrOpts === 'number' ? String(accountOrOpts) : null)
      || extra.accountId
      || null;
    return { targetAccount, targetAccountId, opts: extra };
  };

  const checkVpn = async (accountIdOrOpts = {}, extraOpts = {}) => {
    const { targetAccountId, opts } = resolveAccountCallArgs(accountIdOrOpts, extraOpts);
    const accountId = targetAccountId || null;
    const accountIds = Array.isArray(opts.accountIds) ? opts.accountIds : null;
    const signal = opts.signal || null;
    const { command, result } = await enqueueAndWait({
      action: 'check_vpn',
      idempotencyKey: opts.idempotencyKey || `ui:check_vpn:${accountId || 'all'}:${crypto.randomUUID()}`,
      signal,
      ...(opts.waitTimeoutMs != null ? { waitTimeoutMs: opts.waitTimeoutMs } : {}),
      payload: {
        accountId,
        accountIds,
        ...(opts.allowFallback !== undefined ? { allowFallback: Boolean(opts.allowFallback) } : {}),
        ...(opts.persist !== undefined ? { persist: Boolean(opts.persist) } : {}),
        ...(opts.force !== undefined ? { force: Boolean(opts.force) } : {}),
        ...(Number.isInteger(opts.expectedSlot) ? { expectedSlot: opts.expectedSlot } : {}),
        ...(Object.hasOwn(opts, 'expectedCheckGeneration') ? { expectedCheckGeneration: opts.expectedCheckGeneration } : {}),
        ...(opts.timeoutMs != null ? { timeoutMs: opts.timeoutMs } : {})
      }
    });
    if (command?.state !== 'applied') {
      throw Object.assign(new Error(result?.error || result?.reason || 'VPN check failed'), {
        code: command?.errorCode || result?.errorCode || 'CHECK_VPN_FAILED',
        reason: result?.reason || command?.errorCode || 'vpn_check_failed'
      });
    }
    return result;
  };

  const vpnManager = {
    check: checkVpn,
    async acquireReadRoute(accountIdOrOpts = {}, extraOpts = {}) {
      const result = await checkVpn(accountIdOrOpts, extraOpts);
      const exitIp = result?.exitIp || result?.ip || null;
      const healthy = Boolean(result?.healthy !== false && exitIp);
      const slot = Number.isInteger(result?.slot) ? result.slot : null;
      const reason = result?.reason || (healthy ? null : 'vpn_route_not_ready');
      return {
        healthy,
        exitIp,
        ip: exitIp,
        slot,
        reason,
        ...(result?.cancelled ? { cancelled: true } : {}),
        ...(result?.persisted ? { persisted: true } : {}),
        ...(Object.hasOwn(result || {}, 'checkGeneration') ? { checkGeneration: result.checkGeneration } : {}),
        ...(result?.checkedAt ? { checkedAt: result.checkedAt } : {}),
        ...(result?.errorCode ? { errorCode: result.errorCode } : {}),
        release: () => {}
      };
    },
    async health(accountIdOrOpts = {}, extraOpts = {}) {
      const { opts } = resolveAccountCallArgs(accountIdOrOpts, extraOpts);
      try {
        const result = await checkVpn(accountIdOrOpts, extraOpts);
        const exitIp = result?.exitIp || result?.ip || null;
        const healthy = Boolean(result?.healthy !== false && exitIp);
        const slot = Number.isInteger(result?.slot) ? result.slot : null;
        return {
          healthy,
          isolated: healthy,
          vpnHealthy: healthy,
          exitIp,
          ip: exitIp,
          slot,
          reason: result?.reason || (healthy ? null : 'vpn_route_not_ready')
        };
      } catch (err) {
        if (opts.signal?.aborted) throw err;
        if (['VPN_NOT_READY', 'VPN_ROUTE_UNHEALTHY', 'VPN_CONTAINER_UNHEALTHY', 'CHECK_VPN_FAILED'].includes(err?.code)) {
          return {
            healthy: false,
            isolated: false,
            vpnHealthy: false,
            exitIp: null,
            ip: null,
            slot: null,
            reason: err?.reason || err?.code || 'vpn_route_not_ready'
          };
        }
        throw err;
      }
    },
    async release(accountIdOrOpts = {}, extraOpts = {}) {
      const { targetAccountId, opts } = resolveAccountCallArgs(accountIdOrOpts, extraOpts);
      const accountId = targetAccountId || null;
      const reason = opts.reason || 'ui_release';
      const signal = opts.signal || null;
      const p = require('./vpnReleaseProtocol');
      const expected = opts.expected || (reason === 'release_draft' ? null : await p.snapshot(store?.pool, accountId, { allowIdle: Boolean(opts.allowIdle) }));
      if (!p.valid(expected) || expected.accountId !== accountId) return p.unknown();
      const leaseKey = expected.mode === 'idle' ? 'idle' : expected.leaseId;
      const key = opts.idempotencyKey || `ui:release_vpn:${expected.bindingId}:${leaseKey}:${expected.generation}:${reason}`;
      try {
        const { command,result } = await enqueueAndWait({action:'release_vpn',idempotencyKey:key,signal,
          ...(opts.waitTimeoutMs != null ? {waitTimeoutMs:opts.waitTimeoutMs}:{}),payload:{accountId,reason,expected}});
        return command?.state==='applied' && p.matches(result,command.commandId,expected) ? {released:true,receipt:result} : p.unknown(command?.commandId);
      } catch (err) { if(signal?.aborted)throw err; return p.unknown(err?.commandId); }
    },
    async reconcile({ accountIds = [], dryRun = false, signal = null } = {}) {
      try {
        const { result } = await enqueueAndWait({
          action: 'reconcile_vpn',
          idempotencyKey: `ui:reconcile_vpn:${[...accountIds].sort().join(',')}:${dryRun ? 'dry' : 'live'}:${Math.floor(Date.now() / 2000)}`,
          signal,
          payload: { accountIds, dryRun: Boolean(dryRun) }
        });
        return result;
      } catch (err) {
        logStructured(logger, {
          level: 'warn',
          component: 'ui_main',
          event: 'control_reconcile_vpn_failed',
          operation: 'reconcile_vpn',
          result: 'suppressed',
          errorCode: extractErrorCode(err),
          sanitizedError: sanitizeError(err)
        });
        return { reconciled: false };
      }
    }
  };

  const isolatedVerifier = {
    _serialIpc: true,
    async verify(accountOrOpts, extraOpts = {}) {
      const { targetAccount, targetAccountId, opts } = resolveAccountCallArgs(accountOrOpts, extraOpts);
      const gen = opts.checkGeneration || targetAccount?.checkGeneration || crypto.randomUUID();
      const persistResult = opts.persistResult !== false;
      const isDraft = Boolean(opts.isDraft);
      const refresh = Boolean(opts.refresh);
      const signal = opts.signal || null;
      const includeAccount = Boolean(targetAccount && (isDraft || targetAccount.cookieFile));
      const payloadAccount = includeAccount ? {
        id: targetAccount.id || targetAccountId,
        ...(targetAccount.username != null ? { username: targetAccount.username } : {}),
        ...(targetAccount.handle != null ? { handle: targetAccount.handle } : {}),
        ...(targetAccount.userId != null ? { userId: targetAccount.userId } : {}),
        ...(targetAccount.cookieFile != null ? { cookieFile: targetAccount.cookieFile } : {}),
        ...(targetAccount.checkGeneration != null ? { checkGeneration: targetAccount.checkGeneration } : {}),
        ...(targetAccount.enabled !== undefined ? { enabled: targetAccount.enabled } : {}),
        ...(targetAccount.status != null ? { status: targetAccount.status } : {}),
        ...(targetAccount.label != null ? { label: targetAccount.label } : {})
      } : null;
      const { command, result } = await enqueueAndWait({
        action: 'verify_account',
        idempotencyKey: opts.idempotencyKey || `ui:verify_account:${targetAccountId || 'unknown'}:${crypto.randomUUID()}`,
        signal,
        waitTimeoutMs: opts.waitTimeoutMs != null ? opts.waitTimeoutMs : effectiveVerifyWaitTimeoutMs,
        payload: {
          accountId: targetAccountId,
          ...(payloadAccount ? { account: payloadAccount } : {}),
          username: targetAccount?.username || opts.username || null,
          checkGeneration: gen,
          persistResult,
          isDraft,
          refresh
        }
      });
      if (command?.state !== 'applied') {
        throw Object.assign(new Error(result?.error || 'Isolated account verification failed'), {
          code: command?.errorCode || 'VERIFY_ACCOUNT_FAILED',
          ...(result && typeof result === 'object' && result.reason ? { reason: result.reason } : {})
        });
      }
      return result;
    },
    health(accountOrOpts, extraOpts = {}) {
      return vpnManager.health(accountOrOpts, extraOpts);
    },
    captureDraftRelease(accountId,userKey,flowToken) {
      return require('./vpnReleaseProtocol').snapshot(store?.pool,accountId,{draftKey:userKey,draftToken:flowToken});
    },
    async releaseDraft(accountId, expected) {
      const targetId = typeof accountId === 'object' ? accountId?.id || accountId?.accountId : accountId;
      if (!targetId) return { released: false };
      if (store) {
        const current = typeof store.section === 'function'
          ? {
              accounts: await store.section('accounts').catch(() => []),
              telegramUi: await store.section('telegramUi').catch(() => ({}))
            }
          : await store.load().catch(() => null);
        if (current && (
          (current.accounts || []).some(a => a.id === targetId) ||
          Object.values(current.telegramUi?.users || {}).some(u => u?.draft?.id === targetId)
        )) {
          return { released: false, skipped: true };
        }
      }
      return vpnManager.release(targetId, { reason: 'release_draft', expected });
    }
  };

  return {
    enqueueAndWait,
    findActiveStartCommand,
    reconcileStartCommand,
    async runnerStart(startCtx = {}) {
      const id = startCtx.id || {};
      const actorUserId = id.user != null ? String(id.user) : fallbackActor.userId;
      const actorChatId = id.chat != null ? String(id.chat) : fallbackActor.chatId;
      const taskKey = startCtx.taskId || `${Date.now()}:${crypto.randomUUID()}`;
      const signal = startCtx.signal || null;
      const waitTimeoutMs = parsePositiveTimeoutMs(startCtx.waitTimeoutMs, effectiveStartWaitTimeoutMs);

      // 1. Pre-enqueue check: if cycle is already running, return idempotent already_running.
      const preCycle = await readCycleState();
      if (preCycle.ok && preCycle.cycle?.state === 'running') {
        return {
          outcome: 'already_running',
          started: true,
          alreadyRunning: true,
          code: 'CYCLE_ALREADY_RUNNING',
          runId: preCycle.cycle.runId ?? null
        };
      }

      if (signal?.aborted) {
        return { outcome: 'cancelled', started: false, cancelled: true };
      }

      const payload = {
        source: startCtx.source || 'manual',
        value: startCtx.value ?? null,
        taskId: startCtx.taskId ?? null,
        taskGeneration: startCtx.taskGeneration ?? null,
        preparingGeneration: startCtx.preparingGeneration ?? null,
        entryStopGeneration: startCtx.entryStopGeneration ?? null,
        panel: startCtx.callbackPanel ? {
          messageId: startCtx.callbackPanel.messageId ?? null,
          token: startCtx.callbackPanel.token ?? null,
          generation: startCtx.callbackPanel.generation ?? null,
          chatId: startCtx.callbackPanel.chatId ?? null
        } : null
      };

      // 2. Pre-enqueue deduplication: attach to an existing unexpired queued/claimed start_cycle.
      let command = await findActiveStartCommand();
      let attachedExisting = Boolean(command);

      if (!command) {
        if (typeof producer.enqueue === 'function' && typeof producer.waitForResult === 'function') {
          try {
            const enqueued = await producer.enqueue({
              action: 'start_cycle',
              idempotencyKey: `ui:start_cycle:${actorChatId || 'global'}:${taskKey}`,
              actorUserId,
              actorChatId,
              payload
            });
            command = enqueued?.command || null;
          } catch (err) {
            const errCode = extractErrorCode(err);
            const fenced = isAdmissionFenceError(err);
            if (fenced || DETERMINISTIC_START_REJECTION_CODES.has(errCode)) {
              const code = fenced ? 'CUTOVER_FENCE_ACTIVE' : errCode;
              logStructured(logger, {
                level: 'warn',
                component: 'ui_main',
                event: 'control_start_cycle_rejected',
                operation: 'start_cycle',
                result: 'rejected',
                errorCode: code,
                sanitizedError: sanitizeError(err)
              });
              return {
                outcome: 'durably_rejected',
                started: false,
                errorCode: code,
                reasons: mapStartRejectionReasons(code, null, err)
              };
            }
            logStructured(logger, {
              level: 'warn',
              component: 'ui_main',
              event: 'control_start_cycle_failed',
              operation: 'start_cycle',
              result: 'failed',
              errorCode: errCode,
              sanitizedError: sanitizeError(err)
            });
            return {
              outcome: 'engine_unreachable',
              started: false,
              inFlight: false,
              commandPersisted: false,
              errorCode: errCode,
              reasons: ['تعذر التواصل مع محرك النشر لبدء الدورة']
            };
          }
        } else {
          // Compatibility fallback for simplified mock producers exposing only enqueueAndWait.
          try {
            const { command: doneCmd } = await enqueueAndWait({
              action: 'start_cycle',
              idempotencyKey: `ui:start_cycle:${actorChatId || 'global'}:${taskKey}`,
              actorUserId,
              actorChatId,
              waitTimeoutMs,
              signal,
              payload
            });
            const postCycle = (doneCmd?.state !== 'applied' || doneCmd?.result?.started === false)
              ? (await readCycleState()).cycle
              : null;
            return classifyTerminalStartCommand(doneCmd, postCycle) || {
              outcome: 'durably_rejected',
              started: false,
              reasons: ['تم رفض بدء الدورة من محرك النشر'],
              commandId: doneCmd?.commandId ?? null
            };
          } catch (err) {
            if (signal?.aborted || err?.code === 'CONTROL_COMMAND_WAIT_ABORTED') {
              return { outcome: 'cancelled', started: false, cancelled: true, commandId: err?.commandId ?? null };
            }
            const errCode = extractErrorCode(err);
            const fenced = isAdmissionFenceError(err);
            if (fenced || DETERMINISTIC_START_REJECTION_CODES.has(errCode)) {
              const code = fenced ? 'CUTOVER_FENCE_ACTIVE' : errCode;
              return {
                outcome: 'durably_rejected',
                started: false,
                errorCode: code,
                reasons: mapStartRejectionReasons(code, null, err),
                commandId: err?.commandId ?? null
              };
            }
            if (err?.commandId) {
              return reconcileStartCommand(err.commandId);
            }
            logStructured(logger, {
              level: 'warn',
              component: 'ui_main',
              event: 'control_start_cycle_failed',
              operation: 'start_cycle',
              result: 'failed',
              errorCode: errCode,
              sanitizedError: sanitizeError(err)
            });
            return {
              outcome: 'engine_unreachable',
              started: false,
              inFlight: false,
              commandPersisted: false,
              errorCode: errCode,
              reasons: ['تعذر التواصل مع محرك النشر لبدء الدورة']
            };
          }
        }
      }

      const commandId = command?.commandId || null;
      const immediateTerminal = classifyTerminalStartCommand(command, null);
      if (immediateTerminal) {
        return immediateTerminal;
      }

      // 3. Wait for terminal result with dedicated start timeout & cancellation signal.
      try {
        const terminal = await producer.waitForResult(commandId, {
          timeoutMs: waitTimeoutMs,
          signal
        });
        const needsCycleCheck = !terminal || terminal.state !== 'applied' || terminal.result?.started === false;
        const postCycle = needsCycleCheck ? (await readCycleState()).cycle : null;
        return classifyTerminalStartCommand(terminal, postCycle) || await reconcileStartCommand(commandId);
      } catch (err) {
        if (signal?.aborted || err?.code === 'CONTROL_COMMAND_WAIT_ABORTED') {
          return {
            outcome: 'cancelled',
            started: false,
            cancelled: true,
            commandId
          };
        }
        logStructured(logger, {
          level: 'warn',
          component: 'ui_main',
          event: 'control_start_cycle_wait_unresolved',
          operation: 'start_cycle',
          result: 'reconciling',
          errorCode: extractErrorCode(err),
          sanitizedError: sanitizeError(err),
          details: { commandId, attachedExisting, lastState: err?.lastState || null }
        });
        return reconcileStartCommand(commandId);
      }
    },
    onCycleStop(snapshot = null, id = null, opts = {}) {
      const actorUserId = id?.user != null ? String(id.user) : fallbackActor.userId;
      const actorChatId = id?.chat != null ? String(id.chat) : fallbackActor.chatId;
      const runId = snapshot?.runId || 'active';
      if (!actorUserId || !actorChatId) return Promise.resolve(null);
      const stopGen = opts && opts.stopGeneration != null ? `g${opts.stopGeneration}` : Math.floor(Date.now() / 1000);
      const idempotencyKey = opts?.idempotencyKey || `ui:stop_cycle:${runId}:${stopGen}`;
      return producer.enqueue({
        action: 'stop_cycle',
        idempotencyKey,
        actorUserId,
        actorChatId,
        payload: {
          runId: snapshot?.runId ?? null,
          reason: opts?.reason || 'ui_stop'
        }
      }).catch(err => {
        logStructured(logger, {
          level: 'warn',
          component: 'ui_main',
          event: 'control_stop_cycle_enqueue_failed',
          operation: 'stop_cycle',
          result: 'failed',
          errorCode: extractErrorCode(err),
          sanitizedError: sanitizeError(err)
        });
        return null;
      });
    },
    isolatedVerifier,
    vpnManager,
    async drainWorkers(idsOrOpts = {}, extraOpts = {}) {
      const extra = extraOpts && typeof extraOpts === 'object' && !Array.isArray(extraOpts) ? extraOpts : {};
      let accountIds = null;
      let opts = extra;
      if (Array.isArray(idsOrOpts)) {
        accountIds = idsOrOpts.map(v => String(v || '').trim()).filter(Boolean);
        if (accountIds.length === 0) return { drained: [] };
      } else if (typeof idsOrOpts === 'string' || typeof idsOrOpts === 'number') {
        const single = String(idsOrOpts).trim();
        accountIds = single ? [single] : [];
        if (accountIds.length === 0) return { drained: [] };
      } else if (idsOrOpts && typeof idsOrOpts === 'object') {
        opts = { ...idsOrOpts, ...extra };
        if (Array.isArray(opts.accountIds)) {
          accountIds = opts.accountIds.map(v => String(v || '').trim()).filter(Boolean);
          if (accountIds.length === 0) return { drained: [] };
        }
      }
      const reason = opts.reason || 'ui_drain';
      const timeoutMs = opts.timeoutMs ?? 10_000;
      const signal = opts.signal || null;
      const { result } = await enqueueAndWait({
        action: 'drain_workers',
        idempotencyKey: opts.idempotencyKey || `ui:drain_workers:${crypto.randomUUID()}`,
        signal,
        waitTimeoutMs: timeoutMs,
        payload: {
          ...(accountIds ? { accountIds } : {}),
          reason,
          timeoutMs
        }
      });
      return result;
    },
    async verifyTweet({ accountId, url, tweetId, signal = null } = {}) {
      const { result } = await enqueueAndWait({
        action: 'verify_tweet',
        idempotencyKey: `ui:verify_tweet:${tweetId || url || crypto.randomUUID()}`,
        signal,
        payload: { accountId: accountId || null, url: url || null, tweetId: tweetId || null }
      });
      return result;
    }
  };
}

function createUiBot({
  dataDir,
  store,
  auth,
  transport,
  forensicLogger,
  logger = console,
  clock = () => new Date()
}) {
  return {
    store,
    queue: new Queue(store),
    cycle: new CycleState(store),
    accounts: new AccountManager(store),
    settings: new SettingsManager(store),
    cookies: new CookieStore(dataDir),
    transport,
    auth,
    forensicLogger: forensicLogger || new ForensicLogger({ store, dataDir, clock }),
    logger
  };
}

function buildExtraActions({ bot, ui, api, linkExports, dashboardReader, logger }) {
  return {
    report: async (_request, raw) => {
      const id = ui.identity(raw);
      const [snap, accounts, settings] = await Promise.all([
        dashboardReader ? dashboardReader.read().catch(() => null) : bot.store.load(),
        bot.accounts.list(),
        bot.settings.get()
      ]);
      const items = snap?.items || [];
      const counts = snap?.counts || {
        pending: items.filter(i => i.state === 'pending').length,
        published: items.filter(i => i.state === 'published').length,
        done: items.filter(i => i.state === 'done').length,
        failed: items.filter(i => i.state === 'failed').length
      };
      const status = {
        cycleState: snap?.cycle?.state || 'stopped',
        queueLength: snap?.claimablePending ?? counts.pending ?? 0,
        counts
      };
      return bot.transport.sendMessage(id.chat, formatReport({ status, accounts, settings }));
    },
    status: async (_request, raw) => {
      const id = ui.identity(raw);
      const snap = dashboardReader ? await dashboardReader.read() : await bot.store.load();
      const state = snap?.cycle?.state || 'stopped';
      const pending = snap?.claimablePending ?? snap?.counts?.pending ?? (snap?.items || []).filter(i => i.state === 'pending').length;
      const text = formatStatus({ cycleState: state, queueLength: pending });
      return bot.transport.sendMessage(id.chat, text);
    },
    accountAdd: async (request, raw) => {
      const args = request?.command?.args || [];
      if (args[0]) {
        const account = await bot.accounts.add({ id: args[0], label: args.slice(1).join(' ') });
        return bot.transport.sendMessage(raw.message.chat.id, `تمت إضافة الحساب: ${account.id}`);
      }
      return ui.accountAdd ? ui.accountAdd(request, raw) : ui.flows.account(request, raw);
    },
    accountRemove: async (request, raw) => {
      const args = request?.command?.args || [];
      if (args[0]) {
        await bot.accounts.remove(args[0]);
        return bot.transport.sendMessage(raw.message.chat.id, 'تم حذف الحساب.');
      }
      return ui.accountRemove ? ui.accountRemove(request, raw) : ui.accountsBrowse(request, raw);
    },
    accountUsername: async (request, raw) => {
      const [accId, username] = request?.command?.args || [];
      if (accId) {
        if (!/^[A-Za-z0-9_]{1,15}$/.test(String(username || '').replace(/^@/, ''))) {
          return bot.transport.sendMessage(raw.message.chat.id, 'أرسل /account_username ثم معرّف الحساب واسم مستخدم X الصحيح.');
        }
        await bot.accounts.update(accId, { username });
        return bot.transport.sendMessage(raw.message.chat.id, 'تم حفظ هوية الحساب المتوقعة.');
      }
      return ui.accountUsername ? ui.accountUsername(request, raw) : ui.flows.account(request, raw);
    },
    accountsCsv: async (request, raw) => {
      let csv = request?.command?.rawArgs;
      if (raw?.message?.document && typeof api?.getFile === 'function' && typeof api?.downloadFile === 'function') {
        const file = await api.getFile({ file_id: raw.message.document.file_id });
        csv = (await api.downloadFile(file.file_path)).toString('utf8');
      }
      if (typeof csv === 'string' && csv.trim()) {
        try {
          const accounts = await bot.accounts.replaceFromCsv(csv);
          return bot.transport.sendMessage(raw.message.chat.id, `تم استبدال الحسابات (${accounts.length}).`);
        } catch (err) {
          if (err?.message && err.message.includes('EMPTY_ACCOUNTS_CSV')) {
            return bot.transport.sendMessage(raw.message.chat.id, '⚠️ تم رفض استبدال الحسابات: ملف CSV فارغ أو لا يحتوي على أي حسابات.');
          }
          throw err;
        }
      }
      return ui.flows.document(request, raw);
    },
    cookie: async (request, raw) => {
      const accountId = request?.command?.args?.[0];
      if (!accountId && !raw?.message?.document) {
        return ui.flows.document(request, raw);
      }
      const destination = raw.message.chat.id;
      let result;
      if (raw?.message?.document && typeof api?.getFile === 'function' && typeof api?.downloadFile === 'function') {
        const file = await api.getFile({ file_id: raw.message.document.file_id });
        if (file.file_size != null && file.file_size > MAX_COOKIE_FILE_BYTES) {
          throw Object.assign(new Error('COOKIE_FILE_TOO_LARGE: حجم ملف الكوكيز يتجاوز 1 ميجابايت.'), { code: 'COOKIE_FILE_TOO_LARGE' });
        }
        const content = await api.downloadFile(file.file_path, { maxBytes: MAX_COOKIE_FILE_BYTES });
        result = await bot.cookies.storeContent(`cred-${crypto.randomUUID()}`, content.toString('utf8'));
      } else {
        const candidateName = String(request?.command?.args?.[1] || '').trim();
        const isSafeBasename = candidateName &&
          !candidateName.includes('/') && !candidateName.includes('\\') && !candidateName.includes('..') &&
          candidateName === path.basename(candidateName) &&
          /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\.(?:cookies|json|txt)$/i.test(candidateName);
        if (!isSafeBasename) {
          return bot.transport.sendMessage(destination, '⚠️ مسار غير مسموح: يجب تحديد اسم ملف صالح محفوظ داخل مجلد الكوكيز الخاص فقط، أو إرسال ملف الكوكيز كمستند.');
        }
        const cookiesDir = bot.cookies.directory;
        const target = path.join(cookiesDir, candidateName);
        const lstat = await fs.lstat(target).catch(() => null);
        if (!lstat || lstat.isSymbolicLink() || !lstat.isFile()) {
          return bot.transport.sendMessage(destination, '⚠️ ملف الكوكيز المحدد غير موجود أو غير صالح داخل المجلد المحمي.');
        }
        const real = await fs.realpath(target).catch(() => null);
        if (!real || real !== target || path.dirname(real) !== cookiesDir) {
          return bot.transport.sendMessage(destination, '⚠️ مسار غير مسموح خارج المجلد المحمي.');
        }
        result = await bot.cookies.store(`cred-${crypto.randomUUID()}`, target);
      }
      await bot.accounts.update(accountId, { cookieFile: result.path });
      return bot.transport.sendMessage(destination, `تم حفظ ملف جلسة الحساب ${accountId} (${result.format}). استخدم /cookie_verify ${accountId} للتحقق الآمن.`);
    },
    cookieVerify: async (request, raw) => {
      const accountId = request?.command?.args?.[0];
      if (!accountId) {
        return ui.accountManage ? ui.accountManage(request, raw) : ui.accountsBrowse(request, raw);
      }
      const account = (await bot.accounts.list()).find(entry => entry.id === accountId);
      if (!account) throw Object.assign(new Error('Account not found'), { code: 'ACCOUNT_NOT_FOUND' });
      const destination = raw.message.chat.id;
      if (typeof ui.isolatedVerifier?.verify === 'function') {
        void Promise.resolve().then(async () => {
          const result = await ui.isolatedVerifier.verify({ account });
          await bot.transport.sendMessage(destination, result?.authenticated ? 'جلسة X صالحة.' : 'جلسة X غير صالحة أو لم تثبت هوية الحساب.');
        }).catch(err => {
          logStructured(logger, {
            level: 'warn', component: 'ui_main', event: 'cookie_verify_failed',
            operation: 'cookieVerify', result: 'failed',
            errorCode: extractErrorCode(err), sanitizedError: sanitizeError(err)
          });
        });
        return { verifying: true };
      }
      return ui.accountsBrowse(request, raw);
    },
    delay: async (request, raw) => {
      const val = request?.command?.args?.[0];
      if (val != null) {
        const settings = await bot.settings.setDelay(val);
        return bot.transport.sendMessage(raw.message.chat.id, `تم ضبط التأخير: ${settings.delayMs}ms.`);
      }
      return ui.delayMenu(request, raw);
    },
    quota: async (request, raw) => {
      const val = request?.command?.args?.[0];
      if (val != null) {
        const settings = await bot.settings.setQuota(val);
        return bot.transport.sendMessage(raw.message.chat.id, `تم ضبط الحصة اليومية: ${settings.dailyQuota}.`);
      }
      return ui.quotaMenu(request, raw);
    },
    schedule: async (request, raw) => {
      const args = request?.command?.args || [];
      if (args[0]) {
        const [time, enabled = 'on'] = args;
        const [hour, minute] = String(time || '09:00').split(':').map(Number);
        const settings = await bot.settings.setSchedule({ hour, minute, enabled: enabled !== 'off' });
        return bot.transport.sendMessage(raw.message.chat.id, `تم ضبط الجدولة: ${settings.schedule.enabled ? `${settings.schedule.hour}:${String(settings.schedule.minute).padStart(2, '0')}` : 'متوقفة'}.`);
      }
      return ui.scheduleMenu(request, raw);
    }
  };
}

async function startUi(options = {}) {
  const cfg = options.config || config();
  const isProduction = options.isProduction ?? process.env.NODE_ENV === 'production';
  if (options.validateEnv === true || (isProduction && !options.api && !options.store)) {
    assertValidEnv(cfg, {
      isProduction: true,
      requiredKeys: ['TELEGRAM_BOT_TOKEN', 'BOT_OWNER_ID', 'BOT_OWNER_CHAT_ID', 'BOT_DATA_DIR']
    });
  }

  const logger = options.logger || console;
  const clock = typeof options.clock === 'function' ? options.clock : () => new Date();
  const dataDir = path.resolve(options.dataDir || cfg.BOT_DATA_DIR || path.join(process.cwd(), 'data'));
  const auth = buildAuthFromEnvOrOptions(options, cfg);

  const botToken = options.botToken ?? cfg.TELEGRAM_BOT_TOKEN ?? '';
  if (!options.api && !botToken) {
    throw Object.assign(new Error('UI_BOT_TOKEN_REQUIRED: TELEGRAM_BOT_TOKEN is required'), { code: 'UI_BOT_TOKEN_REQUIRED' });
  }

  let lock = null;
  let ownsLock = false;
  if (options.lock !== false) {
    if (options.lock) {
      lock = options.lock;
    } else {
      const lockPath = options.lockPath || path.join(dataDir, 'bot-ui.lock');
      lock = new SingleInstanceLock(lockPath, options.lockOptions || {});
    }
    if (typeof lock.acquire === 'function') {
      await lock.acquire();
      ownsLock = true;
    }
  }

  let ownedPool = null;
  let store = options.store || null;
  let dashboardReader = options.dashboardReader === false ? false : (options.dashboardReader || null);
  let api = options.api || null;
  let templateRegistry = options.templateRegistry || null;
  let ui = null;
  let transport = options.transport || null;
  let controlProducer = null;
  let linkExports = options.linkExports || null;
  let pollController = null;
  let pollLoopPromise = null;
  let outboxTimer = null;
  let dailyTimer = null;
  let cycleWatchTimer = null;
  let metricsTimer = null;
  let loopDelay = null;
  let stopPromise = null;
  let signalCleanup = null;

  try {
    if (options.enableResourceMetrics !== false && typeof logger?.log === 'function') {
      const { monitorEventLoopDelay } = require('node:perf_hooks');
      loopDelay = monitorEventLoopDelay({ resolution: 20 });
      loopDelay.enable();
      let previousUsage = process.cpuUsage();
      let previousMetricAt = Date.now();
      const metricsIntervalMs = Math.max(1000, Number(options.resourceMetricsIntervalMs) || 30_000);
      metricsTimer = setInterval(() => {
        const elapsed = Date.now() - previousMetricAt;
        const usage = process.cpuUsage(previousUsage);
        previousUsage = process.cpuUsage();
        previousMetricAt = Date.now();
        try {
          logger.log(JSON.stringify({
            event: 'control_plane_resources',
            windowMs: elapsed,
            eventLoopP50Ms: +(loopDelay.percentile(50) / 1e6).toFixed(2),
            eventLoopP95Ms: +(loopDelay.percentile(95) / 1e6).toFixed(2),
            eventLoopMaxMs: +(loopDelay.max / 1e6).toFixed(2),
            cpuMs: +((usage.user + usage.system) / 1000).toFixed(2),
            rssBytes: process.memoryUsage().rss
          }));
        } catch {}
        loopDelay.reset();
      }, metricsIntervalMs);
      metricsTimer.unref?.();
    }
    if (!store) {
      const pgConfig = options.pgConfig || (options.pool ? null : getPgConfig(cfg));
      store = new PgStore({
        dataDir,
        pool: options.pool || undefined,
        pgConfig: pgConfig || undefined,
        role: 'ui',
        dashboardTimeoutMs: options.dashboardReadTimeoutMs ?? 900,
        verifySchemaOnly: options.verifySchemaOnly ?? true,
        closeDrainTimeoutMs: options.closeDrainTimeoutMs ?? 5000,
        logger
      });
    }
    if (typeof store.init === 'function') {
      await store.init();
    }

    const pgPool = options.pool || store.pool || (options.pgConfig ? (ownedPool = createPool(options.pgConfig)) : null);

    if (!api) {
      api = createTelegramApi(botToken, {
        baseUrl: options.apiBase || cfg.TELEGRAM_API_BASE || undefined,
        dataDir,
        cooldownFile: options.cooldownFile || path.join(dataDir, 'telegram-cooldowns.json'),
        timeoutMs: options.telegramTimeoutMs || 35_000,
        request: options.telegramRequest,
        sleep: options.sleep,
        logger
      });
    }
    if (api?.cooldowns) {
      if (typeof api.cooldowns.attachStore === 'function') {
        await api.cooldowns.attachStore(store);
      } else if (typeof api.cooldowns.init === 'function') {
        await api.cooldowns.init();
      }
    }

    if (!transport) {
      transport = new TelegramTransport({
        api,
        send: params => api.sendMessage(params),
        sendRichMessage: params => api.sendRichMessage(params),
        editMessageText: params => api.editMessageText(params),
        deleteMessage: params => api.deleteMessage(params),
        answerCallback: params => api.answerCallbackQuery(params),
        inlineStyles: options.inlineStyles !== false
      });
    }

    const forensicLogger = options.forensicLogger || new ForensicLogger({ store, dataDir, clock });
    const bot = createUiBot({
      dataDir,
      store,
      auth,
      transport,
      forensicLogger,
      logger,
      clock
    });

    if (!templateRegistry) {
      templateRegistry = new TemplateRegistry({
        filePath: options.templatePath || cfg.BOT_TEMPLATE_PATH || resolveDefaultTemplatePath(),
        logger
      });
    }
    if (options.watchTemplates !== false && typeof templateRegistry.startWatch === 'function') {
      templateRegistry.startWatch({
        watchFile: options.watchTemplateFile !== false,
        sighup: options.sighupTemplates ?? true,
        debounceMs: options.templateDebounceMs ?? 150
      });
    }

    // Prefer Track A's sub-ms PgDashboardReader whenever a PG pool with connect()
    // is available; use store.getLightDashboardSnapshot() only as fallback when
    // pgPool is absent (or a query-only test stub without connect()).
    const makePgDashboardReader = () => {
      const pgReader = new PgDashboardReader(pgPool, {
        clock: () => new Date(clock()).getTime(),
        timeoutMs: options.dashboardReadTimeoutMs ?? 900
      });
      return {
        kind: 'pg_dashboard_reader',
        pgReader,
        async read(day = null) {
          const snap = await pgReader.read(day);
          if (snap && snap.burnedSubnets === undefined && typeof pgPool.query === 'function') {
            try {
              const res = await pgPool.query('SELECT subnet FROM burned_subnets ORDER BY position ASC');
              snap.burnedSubnets = (res?.rows || []).map(r => r.subnet).filter(Boolean);
            } catch {
              snap.burnedSubnets = [];
            }
          }
          return snap;
        },
        close: () => pgReader.close()
      };
    };
    const hasConnectablePgPool = Boolean(pgPool && typeof pgPool.connect === 'function');
    if (dashboardReader === null && hasConnectablePgPool) {
      dashboardReader = makePgDashboardReader();
    } else if (dashboardReader === null && typeof store.getLightDashboardSnapshot === 'function') {
      dashboardReader = {
        kind: 'light_store_snapshot',
        read: (day = null) => store.getLightDashboardSnapshot({ day, now: new Date(clock()).toISOString() })
      };
    } else if (dashboardReader === null && pgPool) {
      dashboardReader = makePgDashboardReader();
    }

    if (options.controlProducer !== false) {
      if (options.controlProducer) {
        controlProducer = options.controlProducer;
      } else if (pgPool) {
        controlProducer = new ControlCommandProducer({
          pool: pgPool,
          auth,
          pgConfig: options.pgConfig || (store?.pgConfig || null),
          defaultTtlMs: options.commandTtlMs ?? 300_000,
          clock
        });
      }
    }

    const bridge = createControlCommandBridge({
      producer: controlProducer,
      auth,
      cfg,
      store,
      logger,
      defaultWaitTimeoutMs: options.commandWaitTimeoutMs ?? 15_000,
      startWaitTimeoutMs: options.startCommandWaitTimeoutMs ?? parsePositiveTimeoutMs(cfg.YJ_CONTROL_START_WAIT_TIMEOUT_MS ?? process.env.YJ_CONTROL_START_WAIT_TIMEOUT_MS, 60_000),
      verifyWaitTimeoutMs: options.verifyCommandWaitTimeoutMs ?? parsePositiveTimeoutMs(cfg.YJ_CONTROL_VERIFY_WAIT_TIMEOUT_MS ?? process.env.YJ_CONTROL_VERIFY_WAIT_TIMEOUT_MS, 45_000)
    });

    const resolvedVpnManager = options.vpnManager || bridge?.vpnManager || null;
    const resolvedDrainWorkers = options.drainWorkers || bridge?.drainWorkers || null;
    if (resolvedVpnManager && !bot.vpnManager) bot.vpnManager = resolvedVpnManager;
    if (resolvedDrainWorkers && !bot.drainWorkers) bot.drainWorkers = resolvedDrainWorkers;

    if (!linkExports && store && api) {
      const configuredChats = [...(auth.chats || [])].filter(c => c && c !== '__bot_unconfigured__');
      const dailyChatId = parseIdList(cfg.BOT_OWNER_CHAT_ID)[0] || configuredChats[0];
      linkExports = createLinkExports({
        store,
        dataDir,
        api,
        chatIds: configuredChats,
        dailyChatId,
        logger,
        clock
      });
    }

    const resolvedExportTodayLinks = options.exportTodayLinks || (linkExports?.exportToday
      ? async ({ chatId, at }) => {
        const res = await linkExports.exportToday({ at });
        if (res.empty) {
          return bot.transport.sendMessage(chatId, 'لا توجد روابط منشورات مؤكدة لهذا اليوم.');
        }
        if (typeof api?.sendDocument === 'function') {
          return api.sendDocument({ chat_id: chatId, filename: res.filename, content: res.content, caption: res.filename });
        }
        return bot.transport.sendMessage(chatId, res.content);
      }
      : undefined);

    const resolvedDownloadDocument = options.downloadDocument || (typeof api?.getFile === 'function' && typeof api?.downloadFile === 'function'
      ? async document => {
        const file = await api.getFile({ file_id: document.file_id });
        if (file.file_size > 2 * 1024 * 1024) throw new Error('الملف أكبر من 2 ميجابايت.');
        return api.downloadFile(file.file_path, { maxBytes: 2 * 1024 * 1024 });
      }
      : undefined);
    const resolvedDownloadDocumentToFile = options.downloadDocumentToFile || (typeof api?.getFile === 'function' && typeof api?.downloadFileTo === 'function'
      ? async (document, target, dlOptions = {}) => {
        const file = await api.getFile({ file_id: document.file_id });
        const maxBytes = dlOptions.maxBytes || 20 * 1024 * 1024;
        if (file.file_size > maxBytes) throw Object.assign(new Error('FILE_TOO_LARGE'), { code: 'FILE_TOO_LARGE' });
        return api.downloadFileTo(file.file_path, target, dlOptions);
      }
      : undefined);

    ui = new TelegramUi({
      bot,
      clock,
      templateRegistry,
      normalizedDashboardReader: dashboardReader || null,
      autoStartTicker: options.autoStartTicker ?? false,
      downloadDocument: resolvedDownloadDocument,
      downloadDocumentToFile: resolvedDownloadDocumentToFile,
      exportTodayLinks: resolvedExportTodayLinks,
      isolatedVerifier: options.isolatedVerifier || bridge?.isolatedVerifier || null,
      vpnManager: options.vpnManager || bridge?.vpnManager || null,
      drainWorkers: options.drainWorkers || bridge?.drainWorkers || null,
      prepareCycle: options.prepareCycle || null,
      launch: options.launch || (async () => {
        throw Object.assign(new Error('LOCAL_ENGINE_DISABLED_IN_UI_SERVICE'), { code: 'LOCAL_ENGINE_DISABLED_IN_UI_SERVICE' });
      }),
      notify: options.notify || (async (text, { targetChatIds, notificationKey, critical = false, category = null } = {}) => {
        if (critical !== true) {
          logStructured(logger, {
            level: 'info',
            component: 'ui_main',
            event: 'operational_notification_suppressed',
            operation: 'notify',
            result: 'suppressed',
            suppressionReason: category || 'non_critical_operational',
            notificationId: notificationKey || null,
            category: category || null,
            notificationKey: notificationKey || null
          });
          return [];
        }
        const effectiveChats = [...(auth.chats || [])].filter(c => c && c !== '__bot_unconfigured__');
        const rawTargets = Array.isArray(targetChatIds) && targetChatIds.length > 0 ? targetChatIds : effectiveChats;
        const targets = Array.from(new Set(rawTargets.map(c => String(c).trim()).filter(Boolean)));
        return Promise.allSettled(targets.map(async targetChatId => {
          const response = typeof api?.sendMessage === 'function'
            ? await api.sendMessage({ chat_id: targetChatId, text, _background: true })
            : await transport.sendMessage(targetChatId, text, { _background: true });
          if (response && typeof response === 'object') {
            return {
              ok: response.ok !== false,
              ...response,
              chat_id: String(response.chat_id || response.result?.chat?.id || targetChatId)
            };
          }
          return { ok: Boolean(response), chat_id: targetChatId, response };
        }));
      }),
      ...options.uiOptions
    });

    if (linkExports) ui.links = linkExports;

    if (bridge) {
      ui.runnerStart = options.runnerStart || bridge.runnerStart;
      const originalOnCycleStop = options.onCycleStop;
      ui.onCycleStop = (snapshot, id, stopOpts) => {
        void bridge.onCycleStop(snapshot, id, stopOpts);
        return originalOnCycleStop?.(snapshot, id, stopOpts);
      };
      ui.controlBridge = bridge;
    }

    // Wire SettingsManager initial cache into UI before panel initialization
    if (typeof bot.settings?.get === 'function') {
      await bot.settings.get().catch(() => {});
    }

    await ui.restore({ uiOnly: true });
    await ui.initializeFastNavigation();
    if (bridge && typeof bridge.findActiveStartCommand === 'function' && typeof ui.hydratePendingStartCommand === 'function') {
      const bootCycle = typeof store?.section === 'function' ? await store.section('cycle').catch(() => null) : null;
      if (bootCycle?.state !== 'running') {
        const activeStart = await bridge.findActiveStartCommand().catch(() => null);
        if (activeStart?.commandId) {
          ui.hydratePendingStartCommand({
            commandId: activeStart.commandId,
            commandState: activeStart.state,
            expiresAt: activeStart.expiresAt
          });
        }
      }
    }
    const bootVpnMgr = ui._getVpnManager?.() || ui.vpnManager || bot.vpnManager;
    if (options.autoProbeOnBoot !== false && typeof bootVpnMgr?.acquireReadRoute === 'function') {
      void ui.ensureEnabledAccountIpProbes(null, { reason: 'boot', maxAgeMs: 55_000 }).catch(() => {});
    }
    if (options.recoverImports !== false && typeof store?.importTransaction === 'function' && typeof ui?.flows?.imports?.recover === 'function') {
      await ui.flows.imports.recover();
    }

    if (typeof options.verifyBotIdentity === 'boolean' ? options.verifyBotIdentity : Boolean(api?.getMe && options.startPolling !== false)) {
      await api.getMe().catch(err => {
        logStructured(logger, {
          level: 'warn',
          component: 'ui_main',
          event: 'telegram_getme_failed',
          operation: 'getMe',
          result: 'suppressed',
          errorCode: extractErrorCode(err),
          sanitizedError: sanitizeError(err)
        });
      });
    }

    // Filter notifications / updates from banned or disabled accounts happens cleanly in UI layer
    void isBannedStatus;

    const actions = ui.actions(buildExtraActions({ bot, ui, api, linkExports, dashboardReader: dashboardReader || null, logger }));

    const isNotificationDelivered = res => {
      if (res === null || res === false) return false;
      if (res && typeof res === 'object' && !Array.isArray(res)) {
        if (res.suppressed === true || res.ok === false) return false;
        return true;
      }
      if (Array.isArray(res)) {
        return res.some(item => Boolean(item && (item.status
          ? item.status === 'fulfilled' && item.value && (item.value.ok === true || item.value.message_id != null || item.value.result?.message_id != null)
          : (item.ok === true || item.message_id != null || item.result?.message_id != null))));
      }
      return Boolean(res);
    };

    let notificationDrainInFlight = false;
    const drainNotificationOutbox = async () => {
      if (ui.destroyed || notificationDrainInFlight || typeof ui?.notify !== 'function') return { drained: 0 };
      notificationDrainInFlight = true;
      let drained = 0;
      try {
        let entries = null;
        if (typeof store?.section === 'function') {
          try {
            entries = await store.section('notificationOutbox');
          } catch (err) {
            if (err?.message === 'INVALID_SECTION' && typeof store?.load === 'function') {
              const loaded = await store.load().catch(() => null);
              entries = loaded?.notificationOutbox;
            } else {
              throw err;
            }
          }
        } else if (typeof store?.load === 'function') {
          const loaded = await store.load().catch(() => null);
          entries = loaded?.notificationOutbox;
        }
        const pending = (Array.isArray(entries) ? entries : []).filter(
          e => e && e.status === 'pending' && typeof e.text === 'string' && e.text.trim()
        );
        if (pending.length === 0) return { drained: 0 };

        const deliveredIds = [];
        const deliveredIncidents = new Map();
        for (const entry of pending.slice(0, 20)) {
          if (ui.destroyed) break;
          const entryKey = entry.id || (entry.incidentId ? `isolation:${entry.incidentId}` : null);
          const notifyRes = await ui.notify(entry.text, {
            critical: entry.critical !== false,
            category: entry.category || 'captcha',
            notificationKey: entryKey
          });
          if (isNotificationDelivered(notifyRes)) {
            if (entry.id) deliveredIds.push(entry.id);
            if (entry.incidentId) {
              deliveredIncidents.set(entry.incidentId, entry.accountId || null);
            }
            drained += 1;
          }
        }

        if ((deliveredIds.length > 0 || deliveredIncidents.size > 0) && typeof store?.update === 'function' && !store.closed) {
          const sentAt = new Date().toISOString();
          await store.update(s => {
            if (Array.isArray(s.notificationOutbox)) {
              for (const item of s.notificationOutbox) {
                if (!item) continue;
                const matched = (item.id && deliveredIds.includes(item.id)) ||
                  (item.incidentId && deliveredIncidents.has(item.incidentId));
                if (matched && item.status === 'pending') {
                  item.status = 'sent';
                  item.sentAt = sentAt;
                }
              }
              if (s.notificationOutbox.length > 200) {
                const cutoffMs = Date.now() - 7 * 24 * 60 * 60 * 1000;
                s.notificationOutbox = s.notificationOutbox.filter(item =>
                  item?.status !== 'sent' || (item.sentAt && Date.parse(item.sentAt) >= cutoffMs)
                );
              }
            }
            for (const [incId, accId] of deliveredIncidents.entries()) {
              const liveAcc = (s.accounts || []).find(a =>
                (accId && a.id === accId) || a.captchaIncidentId === incId
              );
              if (liveAcc && liveAcc.captchaIncidentId === incId && !liveAcc.lastNotifiedCaptchaIncidentId) {
                liveAcc.lastNotifiedCaptchaIncidentId = incId;
                liveAcc.lastCaptchaAlertAt = Date.now();
              }
            }
            return s;
          });
        }
        return { drained };
      } finally {
        notificationDrainInFlight = false;
      }
    };

    const outboxEnabled = options.reconcileOutbox !== false && options.enableOutboxLoop !== false;
    if (outboxEnabled && (linkExports?.flush || linkExports?.reconcile || (store && typeof ui?.notify === 'function'))) {
      const intervalMs = Math.max(1000, Number(options.outboxIntervalMs) || 5000);
      outboxTimer = setInterval(() => {
        if (!ui.destroyed) {
          if (linkExports?.flush || linkExports?.reconcile) {
            const drainFn = linkExports.flush || (() => linkExports.reconcile({ deliver: true }));
            void drainFn().catch(err => {
              logStructured(logger, {
                level: 'warn',
                component: 'ui_main',
                event: 'ui_outbox_drain_failed',
                operation: 'outboxFlush',
                result: 'suppressed',
                errorCode: extractErrorCode(err),
                sanitizedError: sanitizeError(err)
              });
            });
          }
          void drainNotificationOutbox().catch(err => {
            logStructured(logger, {
              level: 'warn',
              component: 'ui_main',
              event: 'ui_notification_outbox_drain_failed',
              operation: 'notificationOutboxDrain',
              result: 'suppressed',
              errorCode: extractErrorCode(err),
              sanitizedError: sanitizeError(err)
            });
          });
        }
      }, intervalMs);
      outboxTimer.unref?.();
    }

    const dailyEnabled = options.enableDailyReports !== false && typeof linkExports?.daily === 'function';
    if (dailyEnabled) {
      const dailyIntervalMs = Math.max(250, Number(options.dailyIntervalMs) || 5000);
      let dailyInFlight = false;
      const dailyTick = () => {
        if (ui.destroyed || dailyInFlight) return;
        dailyInFlight = true;
        Promise.resolve()
          .then(() => linkExports.daily())
          .catch(err => {
            logStructured(logger, {
              level: 'warn',
              component: 'ui_main',
              event: 'daily_links_failed',
              operation: 'linkExports.daily',
              result: 'suppressed',
              errorCode: extractErrorCode(err),
              sanitizedError: sanitizeError(err)
            });
          })
          .finally(() => { dailyInFlight = false; });
      };
      dailyTick();
      dailyTimer = setInterval(dailyTick, dailyIntervalMs);
      dailyTimer.unref?.();
    }

    const cycleWatchEnabled = options.enableCycleWatch !== false && typeof store?.section === 'function';
    if (cycleWatchEnabled) {
      const cycleWatchIntervalMs = Math.max(250, Number(options.cycleWatchIntervalMs) || 3000);
      let cycleWatchInFlight = false;
      let lastObservedCycleState = ui.fastNavigation?.snapshot?.cycle?.state || 'stopped';
      let initialRestoredPanelSynced = false;
      let stoppedReconciliationPending = false;
      const livePanels = () => (typeof ui._collectSyncActivePanelTargets === 'function' ? ui._collectSyncActivePanelTargets() : [])
        .flatMap(({ chat } = {}) => {
          const panel = ui.currentPanel(chat, 'dashboard');
          return ui.isLiveDashboard(chat, panel) ? [panel] : [];
        });
      const isRunningState = state => state === 'running' || state === 'stopping';
      const needsPanelSync = (panels, state) => panels.some(panel => {
        if (panel.signature == null) return true;
        if (isRunningState(state)) return false;
        try { return JSON.parse(panel.discreteSignature)?.cycleState !== state; }
        catch { return true; }
      });
      const enableStoppedTelemetry = options.enableStoppedTelemetry === true ||
        (options.enableStoppedTelemetry !== false && process.env.NODE_ENV !== 'test');
      const stoppedTelemetryIntervalMs = Math.max(5_000, Number(options.stoppedTelemetryIntervalMs) || 60_000);
      let lastStoppedTelemetryAt = 0;
      const cycleWatchTick = () => {
        if (ui.destroyed || cycleWatchInFlight) return;
        const hasPendingStart = Boolean(ui.pendingStartCommand);
        const sampledState = ui.fastNavigation?.snapshot?.cycle?.state || lastObservedCycleState;
        const stoppedPanelsActive = sampledState === 'stopped' && livePanels().length > 0;
        const stoppedTelemetryDue = Boolean(
          enableStoppedTelemetry &&
          stoppedPanelsActive &&
          typeof bootVpnMgr?.acquireReadRoute === 'function' &&
          (Date.now() - lastStoppedTelemetryAt) >= stoppedTelemetryIntervalMs
        );
        if (!hasPendingStart && ui.isDashboardActive() && !needsPanelSync(livePanels(), sampledState) && !stoppedReconciliationPending && !stoppedTelemetryDue) {
          lastObservedCycleState = sampledState;
          return;
        }
        cycleWatchInFlight = true;
        Promise.resolve().then(async () => {
          if (stoppedTelemetryDue) {
            lastStoppedTelemetryAt = Date.now();
            await ui.ensureEnabledAccountIpProbes(null, { reason: 'stopped_periodic', maxAgeMs: 55_000 }).catch(() => {});
          }
          if (ui.pendingStartCommand && bridge && typeof bridge.reconcileStartCommand === 'function') {
            const pending = ui.pendingStartCommand;
            const reconciled = await bridge.reconcileStartCommand(pending.commandId);
            if (ui.destroyed) return;
            const stillPending = Boolean(
              reconciled?.inFlight ||
              reconciled?.outcome === 'outcome_unknown_in_flight' ||
              (reconciled?.outcome === 'engine_unreachable' && reconciled?.commandPersisted)
            );
            if (!stillPending && typeof ui.settlePendingStartCommand === 'function') {
              await ui.settlePendingStartCommand(pending.commandId, reconciled);
              lastObservedCycleState = ui.fastNavigation?.snapshot?.cycle?.state || lastObservedCycleState;
              initialRestoredPanelSynced = true;
              return;
            }
          }
          const cycleSnap = await store.section('cycle');
          if (ui.destroyed) return;
          const nextState = cycleSnap?.state || 'stopped';
          const running = isRunningState(nextState);
          if (!running && nextState === lastObservedCycleState && !needsPanelSync(livePanels(), nextState) && !stoppedReconciliationPending && !stoppedTelemetryDue) return;

          stoppedReconciliationPending = !running;
          const fresh = await ui.readFreshDashboard();
          if (ui.destroyed || (fresh?.cycle?.state || 'stopped') !== nextState
            || (ui.fastNavigation?.snapshot?.cycle?.state || 'stopped') !== nextState) return;
          initialRestoredPanelSynced = true;
          lastObservedCycleState = nextState;
          if (running) ui.evaluateDashboardPolling();
          try {
            await ui.refreshPanels(true);
          } finally {
            if (!running && !ui.destroyed) ui.evaluateDashboardPolling();
          }
          if (!running) {
            // A resolved refresh may have been deferred or superseded. Only a
            // signature committed for the live owner's requested state confirms it.
            stoppedReconciliationPending = needsPanelSync(livePanels(), nextState);
          }
        }).catch(err => {
          logStructured(logger, {
            level: 'warn',
            component: 'ui_main',
            event: 'ui_cycle_watch_failed',
            operation: 'cycleWatch',
            result: 'suppressed',
            errorCode: extractErrorCode(err),
            sanitizedError: sanitizeError(err)
          });
        }).finally(() => { cycleWatchInFlight = false; });
      };
      cycleWatchTimer = setInterval(cycleWatchTick, cycleWatchIntervalMs);
      cycleWatchTimer.unref?.();
    }

    if (options.startPolling !== false && typeof api?.getUpdates === 'function') {
      pollController = new AbortController();
      const pollTimeoutSeconds = Number.isFinite(options.pollTimeoutSeconds)
        ? options.pollTimeoutSeconds
        : Number.isFinite(options.pollTimeout)
          ? options.pollTimeout
          : 25;
      const pollGapMs = Number.isFinite(options.pollMs) && options.pollMs > 0 ? options.pollMs : 0;
      const maxPollConflictRetries = Number.isFinite(options.maxConflictRetries) ? options.maxConflictRetries : 8;
      let initialTelegram = null;
      if (typeof store?.section === 'function') {
        initialTelegram = await store.section('telegram').catch(() => null);
      }
      if (!initialTelegram && typeof store?.load === 'function') {
        initialTelegram = (await store.load().catch(() => null))?.telegram || null;
      }
      let offset = Number.isSafeInteger(options.initialOffset)
        ? options.initialOffset
        : Number.isSafeInteger(initialTelegram?.offset)
          ? initialTelegram.offset
          : 0;
      const processed = new Set(Array.isArray(initialTelegram?.processedUpdates) ? initialTelegram.processedUpdates : []);
      const persistTelegramProgress = async (nextOffset, nextProcessed) => {
        if (typeof store?.telegramProgress === 'function') {
          await store.telegramProgress({ offset: nextOffset, processedUpdates: [...nextProcessed] });
        }
        offset = nextOffset;
        processed.clear();
        for (const uid of nextProcessed) processed.add(uid);
      };
      let conflictAttempts = 0;

      pollLoopPromise = (async () => {
        while (!pollController.signal.aborted && !ui.destroyed) {
          try {
            const updates = await api.getUpdates({
              offset,
              timeout: pollTimeoutSeconds,
              allowed_updates: ['message', 'callback_query']
            }, { signal: pollController.signal });
            conflictAttempts = 0;
            const list = Array.isArray(updates) ? updates : [];
            if (!list.length && pollGapMs > 0 && !pollController.signal.aborted && !ui.destroyed) {
              await sleep(pollGapMs);
            }
            const batchReceivedAt = Date.now();
            if (typeof transport?.prepareUpdate === 'function') {
              for (const update of list) {
                try { transport.prepareUpdate(update, { auth, logger, receivedAt: batchReceivedAt }); } catch {}
              }
            }
            let retryFromAmbiguous = false;
            for (const update of list) {
              if (pollController.signal.aborted || ui.destroyed || retryFromAmbiguous) break;
              const uid = Number.isSafeInteger(update?.update_id) ? update.update_id : null;
              if (uid === null) continue;
              if (uid < offset || processed.has(uid)) continue;
              const advanceProgress = async () => {
                const nextOffset = Math.max(offset, uid + 1);
                const nextProcessed = new Set(processed);
                nextProcessed.add(uid);
                while (nextProcessed.size > 100) nextProcessed.delete(nextProcessed.values().next().value);
                await persistTelegramProgress(nextOffset, nextProcessed);
              };
              try {
                await transport.dispatchUpdate(update, {
                  auth,
                  actions,
                  deferNavigation: options.deferNavigation !== false,
                  logger
                });
                await advanceProgress();
              } catch (dispatchErr) {
                if (isAmbiguousTelegramError(dispatchErr)) {
                  retryFromAmbiguous = true;
                } else {
                  await advanceProgress().catch(() => {});
                }
                logStructured(logger, {
                  level: 'warn',
                  component: 'ui_main',
                  event: 'telegram_update_dispatch_failed',
                  operation: 'dispatchUpdate',
                  result: retryFromAmbiguous ? 'retry' : 'suppressed',
                  updateId: update?.update_id,
                  errorCode: extractErrorCode(dispatchErr),
                  sanitizedError: sanitizeError(dispatchErr)
                });
              }
            }
          } catch (err) {
            if (pollController.signal.aborted || ui.destroyed || err?.name === 'AbortError' || err?.code === 'TELEGRAM_CLOSED') {
              break;
            }
            if (isConflict409(err)) {
              conflictAttempts += 1;
              logStructured(logger, {
                level: 'error',
                component: 'ui_main',
                event: 'telegram_polling_conflict_409',
                operation: 'getUpdates',
                result: 'backoff',
                details: { attempt: conflictAttempts },
                errorCode: extractErrorCode(err),
                sanitizedError: sanitizeError(err)
              });
              if (conflictAttempts > maxPollConflictRetries) {
                throw err;
              }
              const backoffMs = Math.min(30_000, (options.conflictBackoffMs || 1000) * Math.pow(2, conflictAttempts - 1));
              await sleep(backoffMs);
              continue;
            }
            logStructured(logger, {
              level: 'warn',
              component: 'ui_main',
              event: 'telegram_polling_error',
              operation: 'getUpdates',
              result: 'retry',
              errorCode: extractErrorCode(err),
              sanitizedError: sanitizeError(err)
            });
            await sleep(Math.min(5000, Number(options.pollErrorBackoffMs) || 500));
          }
        }
      })();
    }

    const stop = async (reason = 'stop') => {
      if (stopPromise) return stopPromise;
      stopPromise = (async () => {
        if (signalCleanup) {
          signalCleanup();
          signalCleanup = null;
        }
        if (outboxTimer) {
          clearInterval(outboxTimer);
          outboxTimer = null;
        }
        if (dailyTimer) {
          clearInterval(dailyTimer);
          dailyTimer = null;
        }
        if (cycleWatchTimer) {
          clearInterval(cycleWatchTimer);
          cycleWatchTimer = null;
        }
        if (metricsTimer) {
          clearInterval(metricsTimer);
          metricsTimer = null;
        }
        if (loopDelay) {
          try { loopDelay.disable(); } catch {}
          loopDelay = null;
        }
        if (pollController && !pollController.signal.aborted) {
          try { pollController.abort(); } catch {}
        }
        if (pollLoopPromise) {
          await pollLoopPromise.catch(() => {});
        }
        if (ui?.flows?.imports?.shutdown) {
          await ui.flows.imports.shutdown().catch(err => {
            logStructured(logger, {
              level: 'warn',
              component: 'ui_main',
              event: 'imports_shutdown_failed',
              operation: 'stop',
              result: 'suppressed',
              errorCode: extractErrorCode(err),
              sanitizedError: sanitizeError(err)
            });
          });
        }
        if (ui && !ui.destroyed) {
          await ui.destroy().catch(err => {
            logStructured(logger, {
              level: 'warn',
              component: 'ui_main',
              event: 'ui_destroy_failed',
              operation: 'stop',
              result: 'suppressed',
              errorCode: extractErrorCode(err),
              sanitizedError: sanitizeError(err)
            });
          });
        }
        await templateRegistry?.close?.().catch(() => {});
        await api?.cooldowns?.flush?.().catch(() => {});
        await api?.cooldowns?.close?.().catch(() => {});
        await api?.close?.();
        await dashboardReader?.close?.().catch(() => {});
        await store?.close?.({ timeoutMs: options.closeDrainTimeoutMs ?? 5000 }).catch(() => {});
        if (ownedPool && typeof ownedPool.end === 'function') {
          await ownedPool.end().catch(() => {});
        }
        if (ownsLock && lock && typeof lock.release === 'function') {
          await lock.release().catch(() => {});
        }
        return { stopped: true, reason };
      })();
      return stopPromise;
    };

    const wait = async () => {
      if (pollLoopPromise) return pollLoopPromise;
      return stopPromise || undefined;
    };

    if (options.registerSignalHandlers) {
      const onSigTerm = () => { void stop('SIGTERM'); };
      const onSigInt = () => { void stop('SIGINT'); };
      process.on('SIGTERM', onSigTerm);
      process.on('SIGINT', onSigInt);
      signalCleanup = () => {
        process.removeListener('SIGTERM', onSigTerm);
        process.removeListener('SIGINT', onSigInt);
      };
    }

    return {
      ready: true,
      role: 'ui',
      auth,
      store,
      bot,
      ui,
      api,
      transport,
      actions,
      controlProducer,
      dashboardReader: dashboardReader || null,
      templateRegistry,
      linkExports,
      drainNotificationOutbox,
      lock,
      stop,
      wait
    };
  } catch (err) {
    if (signalCleanup) signalCleanup();
    if (outboxTimer) clearInterval(outboxTimer);
    if (dailyTimer) clearInterval(dailyTimer);
    if (cycleWatchTimer) clearInterval(cycleWatchTimer);
    if (metricsTimer) clearInterval(metricsTimer);
    if (loopDelay) try { loopDelay.disable(); } catch {}
    if (pollController && !pollController.signal.aborted) try { pollController.abort(); } catch {}
    await pollLoopPromise?.catch(() => {});
    await ui?.flows?.imports?.shutdown?.().catch(() => {});
    await ui?.destroy?.().catch(() => {});
    await templateRegistry?.close?.().catch(() => {});
    await api?.cooldowns?.close?.().catch(() => {});
    await api?.close?.();
    await dashboardReader?.close?.().catch(() => {});
    await store?.close?.().catch(() => {});
    if (ownedPool && typeof ownedPool.end === 'function') await ownedPool.end().catch(() => {});
    if (ownsLock && lock && typeof lock.release === 'function') await lock.release().catch(() => {});
    throw err;
  }
}

module.exports = {
  startUi,
  runUi: startUi,
  createUiBot,
  createControlCommandBridge
};

if (require.main === module) {
  startUi({ registerSignalHandlers: true })
    .then(handle => handle.wait())
    .catch(err => {
      console.error(sanitizeError(err) || 'UI service startup failed');
      process.exitCode = 1;
    });
}

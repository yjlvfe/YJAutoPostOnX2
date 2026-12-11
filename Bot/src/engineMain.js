'use strict';

/**
 * Dedicated X Engine entrypoint (role = 'engine').
 * Owns queue claims/settlement, DirectXAdapter & Python bridge workers,
 * AccountWorkerPool, SessionGuard leases, VpnSlotManager, publication scheduler,
 * control_commands consumer, and single-owner ShutdownStateMachine.
 *
 * Strictly isolated from Telegram Bot API polling (zero getUpdates / telegram*.js imports).
 */

const fs = require('node:fs/promises');
const path = require('node:path');
const crypto = require('node:crypto');
const { performance } = require('node:perf_hooks');

const { config, assertValidEnv } = require('./env');
const { AuthorizationGate } = require('./auth');
const { PgStore } = require('./pgStore');
const {
  Queue,
  CycleState,
  moveItemToQueueTail,
  isClaimableInState,
  protectedTextKeys,
  isProvenPreDispatch,
  recoverPreDispatchItem,
  isChallengeOrLockedResult,
  MAX_PRE_DISPATCH_RETRIES
} = require('./queue');
const {
  AccountManager,
  isCaptchaStatus,
  isBannedStatus,
  isUnverifiedStatus,
  isAccountInactive,
  isConfirmedBanned,
  occupiesActiveSlot,
  evaluateAccountUse
} = require('./accounts');
const { SettingsManager } = require('./settings');
const { ForensicLogger, normalizeSubnet } = require('./forensicLogger');
const { ForensicOutboxPump } = require('./forensicOutboxPump');
const { DirectXAdapter } = require('./directX');
const { AccountWorkerPool, MAX_PROJECT_SESSIONS } = require('./accountWorkerPool');
const { VpnSlotManager } = require('./dockerVpn');
const { SessionGuardRegistry } = require('./sessionGuard');
const { ShutdownStateMachine, SHUTDOWN_STATES } = require('./shutdownStateMachine');
const { createPublicationScheduler, matchesScheduleOccurrence, sameOccurrence } = require('./scheduling');
const { riyadhDay, accountCapacity, quotaAdmission } = require('./quota');
const { isPublicIp } = require('./publicIp');
const { logStructured, sanitizeError, extractErrorCode } = require('./structuredLogger');
const { isKnownTwikitParserFailure } = require('./knownTwikitParserFailure');
const { isXContentRejection } = require('./xFailureClassification');
const { recordUnsuccessfulAttempt, recordRunAttemptOutcome } = require('./attemptOutcomes');
const { classifyPublishOutcome, buildOwnerAssistedIntent } = require('./publishOutcome');
const { createLinkExports } = require('./linkExports');
const { SingleInstanceLock } = require('./singleInstance');

const MAX_WEIGHTED_TWEET_CHARS = 280;
const TCO_URL_WEIGHT = 23;

const sleep = (ms, signal) => new Promise(resolve => {
  if (signal?.aborted) return resolve();
  let done = false;
  let timer = null;
  const finish = () => {
    if (done) return;
    done = true;
    if (timer) clearTimeout(timer);
    signal?.removeEventListener('abort', finish);
    resolve();
  };
  timer = setTimeout(finish, Math.max(0, Number(ms) || 0));
  timer.unref?.();
  signal?.addEventListener('abort', finish, { once: true });
});

async function runBounded(items, limit, fn) {
  const list = Array.isArray(items) ? items : [];
  if (!list.length) return [];
  const workers = Math.max(1, Math.min(limit, list.length));
  const out = new Array(list.length);
  let nextIdx = 0;
  await Promise.all(Array.from({ length: workers }, async () => {
    while (true) {
      const idx = nextIdx++;
      if (idx >= list.length) break;
      out[idx] = await fn(list[idx], idx);
    }
  }));
  return out;
}

function computeWeightedTweetLength(text) {
  if (typeof text !== 'string' || !text) return 0;
  const normalized = text.normalize('NFC');
  let urlWeight = 0;
  const withoutUrls = normalized.replace(/https?:\/\/\S+/gi, () => {
    urlWeight += TCO_URL_WEIGHT;
    return '';
  });
  let charWeight = 0;
  for (const ch of withoutUrls) {
    const cp = ch.codePointAt(0);
    const isSingleWeight =
      (cp >= 0x0000 && cp <= 0x10ff) ||
      (cp >= 0x2000 && cp <= 0x200d) ||
      (cp >= 0x2010 && cp <= 0x201f) ||
      (cp >= 0x2032 && cp <= 0x2037);
    charWeight += isSingleWeight ? 1 : 2;
  }
  return urlWeight + charWeight;
}

function accountRevision(account) {
  return JSON.stringify(['cookieFile', 'enabled', 'needsOwnerCaptcha', 'checkGeneration'].map(k => account?.[k]));
}

function readAccountCooling(state, account) {
  if (!account) return null;
  const entry = state.posting?.cooling?.[account.id];
  return entry?.revision === accountRevision(account) && Number.isFinite(entry.until) ? entry : null;
}

function mergeSettlementCooling(state, accountId, entry) {
  const live = (state.accounts || []).find(a => a.id === accountId);
  if (!live) return null;
  const validCurrent = readAccountCooling(state, live);
  if (accountRevision(live) !== entry.revision || validCurrent?.until >= entry.until) return validCurrent;
  state.posting ||= {};
  state.posting.cooling ||= {};
  state.posting.cooling[accountId] = entry;
  return entry;
}

function dispatchRevision(account) {
  return crypto.createHash('sha256').update(accountRevision(account)).digest('hex');
}

function markArchivedDispatch(item, field, value) {
  const archived = { ...item.archivedAttempt, [field]: value };
  item.archivedAttempt = archived;
  item.archivedAttempts = (item.archivedAttempts || []).map(a => a?.token === archived.token ? archived : a);
}

function isQuarantinedDispatch(item, token) {
  return item?.state === 'ambiguous' && !item.attempt && item.reason === 'shutdown_drain_timeout' &&
    item.archivedAttempt?.token === token && item.archivedAttempt?.reason === item.reason;
}

function provenIdentity(identity, account) {
  return identity?.authenticated === true &&
    /^[A-Za-z0-9_]{1,15}$/.test(identity.username || '') &&
    typeof identity.userId === 'string' &&
    /^\d+$/.test(identity.userId) &&
    (!account.username || account.username.toLowerCase() === identity.username.toLowerCase()) &&
    (!account.userId || account.userId === identity.userId);
}

function archiveAttemptRecord(item, extra = {}) {
  if (!item?.attempt) return;
  const archived = { ...structuredClone(item.attempt), ...extra };
  item.archivedAttempt = archived;
  item.archivedAttempts = Array.isArray(item.archivedAttempts) ? item.archivedAttempts : [];
  item.archivedAttempts.push(archived);
  if (item.archivedAttempts.length > 10) {
    item.archivedAttempts = item.archivedAttempts.slice(-10);
  }
}

function isNonPenalizingPreDispatchError(err, { signal } = {}) {
  if (signal?.aborted) return true;
  const code = String(err?.code || '').toUpperCase();
  if ([
    'ATTEMPT_ABORTED', 'BORROW_ABORTED', 'POOL_FENCED', 'POOL_CLOSED',
    'PREPARATION_ABORTED', 'ACCOUNT_WORKER_DRAINING', 'MAX_PROJECT_SESSIONS_EXCEEDED',
    'DIRECT_X_STOPPED', 'ECONNRESET', 'ECONNREFUSED', 'ETIMEDOUT', 'EPIPE',
    'ENOTFOUND', 'EAI_AGAIN', 'ECONNABORTED', 'DIRECT_X_IDENTITY_READ_UNAVAILABLE',
    'WORKER_POOL_DRAINING'
  ].includes(code)) return true;
  if (/^(VPN_|PROXY_|SOCKS_)/.test(code)) return true;
  const diagText = `${err?.reason || ''} ${err?.message || ''}`;
  if (/container_not_healthy|proxy_unreachable|ip_leak_detected|server_ip_unavailable|no_slot_allocated|readiness deadline/i.test(diagText)) {
    return true;
  }
  return err?.transientError === true;
}

function isVpnRouteError(err) {
  const code = String(err?.code || '').toUpperCase();
  if (/^(VPN_|PROXY_|SOCKS_)/.test(code)) return true;
  const diagText = `${err?.reason || ''} ${err?.message || ''}`;
  return /container_not_healthy|proxy_unreachable|ip_leak_detected|server_ip_unavailable|no_slot_allocated|readiness deadline|vpn/i.test(diagText);
}

const DETERMINISTIC_VPN_ERROR_CODES = new Set([
  'VPN_CONTAINER_UNHEALTHY',
  'VPN_CONTAINER_NOT_FOUND',
  'VPN_CONTAINER_NOT_RUNNING',
  'VPN_CONTAINER_CREATE_FORBIDDEN',
  'VPN_IMAGE_MIGRATION_REQUIRED',
  'VPN_IP_LEAK_DETECTED',
  'VPN_MAPPING_CONFLICT',
  'VPN_VOLUME_MISSING',
  'VPN_SLOTS_EXHAUSTED',
  'VPN_CONTAINER_CAP_EXCEEDED',
  'VPN_UNIQUENESS_FAILED'
]);

function isDeterministicUnhealthyVpnError(err) {
  const code = String(err?.code || err?.errorCode || '').toUpperCase();
  if (DETERMINISTIC_VPN_ERROR_CODES.has(code)) return true;
  const diagText = `${err?.reason || ''} ${err?.message || ''}`;
  return /container_not_healthy|ip_leak_detected|image_migration_required/i.test(diagText);
}

const POOL_CONTENTION_ERROR_CODES = new Set([
  'ATTEMPT_ABORTED',
  'BORROW_ABORTED',
  'PREPARATION_ABORTED',
  'POOL_FENCED',
  'POOL_CLOSED',
  'ACCOUNT_WORKER_DRAINING',
  'MAX_PROJECT_SESSIONS_EXCEEDED',
  'WORKER_POOL_DRAINING',
  'DIRECT_X_STOPPED'
]);

function isPoolContentionError(err) {
  const code = String(err?.code || '').toUpperCase();
  return POOL_CONTENTION_ERROR_CODES.has(code);
}

const RATE_LIMIT_CODES = new Set([88, 185, 344]);
const MAX_RATE_LIMIT_COOLDOWN_MS = 3_600_000;

function isRateLimitSignal(res) {
  if (!res || typeof res !== 'object') return false;
  if (res.rateLimit === true) return true;
  if (res.accountFailure === 'rate_limit' || res.rejectionReason === 'rate_limit') return true;
  if (res.reason === 'rejected_rate_limit' || res.reason === 'rate_limit' || res.status === 'rate_limit') return true;
  if (res.httpStatus === 429 || res.readDiagnostic?.httpStatus === 429) return true;
  const code = Number(res.xErrorCode ?? res.code);
  return Number.isSafeInteger(code) && RATE_LIMIT_CODES.has(code);
}

function isGraphQlRateLimitSignal(res) {
  if (!res || typeof res !== 'object') return false;
  const code = Number(res.xErrorCode ?? res.code);
  if (Number.isSafeInteger(code) && RATE_LIMIT_CODES.has(code)) return true;
  return res.rejectionReason === 'rate_limit' || res.reason === 'rejected_rate_limit' || res.xResponseKind === 'graphql_errors';
}

function computeRateLimitCoolingEntry({ account, res, prevFailures = 0, nowMs }) {
  const failures = (Number.isSafeInteger(prevFailures) && prevFailures > 0 ? prevFailures : 0) + 1;
  const isGraphQl = isGraphQlRateLimitSignal(res);
  const upstreamSeconds = Number(res?.retryAfterSeconds || res?.readDiagnostic?.retryAfterSeconds || 0);
  const backoffMs = isGraphQl
    ? Math.min(MAX_RATE_LIMIT_COOLDOWN_MS, 300_000 * (2 ** Math.min(failures - 1, 4)))
    : Math.min(900_000, 60_000 * (2 ** Math.min(failures - 1, 4)));
  const delayMs = upstreamSeconds > 60
    ? Math.min(MAX_RATE_LIMIT_COOLDOWN_MS, Math.max(upstreamSeconds * 1000, isGraphQl ? backoffMs : 60_000))
    : backoffMs;
  return {
    failures,
    until: nowMs + delayMs,
    revision: accountRevision(account),
    retryAfterMs: delayMs
  };
}

function preserveUnresolvedDispatchCooling(clock) {
  const at = clock();
  return (state, item, recovered) => {
    const a = item.archivedAttempt;
    if (item.state !== 'ambiguous' || item.attempt || !a?.token || a.phase !== 'dispatching' || a.returnedSettlement || a.recoveryCoolingApplied) return;
    if (!recovered.recovered && !isQuarantinedDispatch(item, a.token)) return;
    const account = (state.accounts || []).find(x => x.id === (a.accountId || item.accountId));
    if (!account || (a.dispatchRevision && a.dispatchRevision !== dispatchRevision(account))) return;
    const observed = recovered.recovered ? at.getTime() : Date.parse(a.failedAt || a.dispatchStartedAt || '');
    if (!Number.isFinite(observed) || observed + MAX_RATE_LIMIT_COOLDOWN_MS <= at.getTime()) return;
    // A crash can lose the X response before any DB settlement. Use the
    // existing maximum bounded account hold; never infer an actual X code.
    const current = readAccountCooling(state, account);
    mergeSettlementCooling(state, account.id, {
      failures: current?.failures || 0,
      until: observed + MAX_RATE_LIMIT_COOLDOWN_MS,
      revision: accountRevision(account), retryAfterMs: MAX_RATE_LIMIT_COOLDOWN_MS
    });
    markArchivedDispatch(item, 'recoveryCoolingApplied', true);
  };
}

function buildFailureDiagnostic({ observedAt, dispatchEntered, result = null, err = null, defaultKind = null } = {}) {
  const src = err || result || {};
  const rawMsg = src.xErrorMessage || src.rawError || src.reason || src.message || src.code || null;
  return {
    observedAt,
    dispatchEntered: Boolean(dispatchEntered),
    rejectionReason: src.rejectionReason || null,
    xResponseKind: src.xResponseKind || defaultKind || null,
    xErrorCode: src.xErrorCode ?? (err ? (err.code ?? null) : null),
    xErrorMessage: rawMsg ? sanitizeError(rawMsg).slice(0, 512) : null,
    httpStatus: Number.isInteger(src.httpStatus)
      ? src.httpStatus
      : (Number.isInteger(src.readDiagnostic?.httpStatus) ? src.readDiagnostic.httpStatus : null),
    transactionDegraded: typeof src.transactionDegraded === 'boolean' ? src.transactionDegraded : null,
    verificationError: src.verificationError ? sanitizeError(src.verificationError).slice(0, 512) : null,
    timelineChecks: Number.isInteger(src.timelineChecks) ? src.timelineChecks : 0
  };
}

function isAccountIsolationSignal(res) {
  if (!res || typeof res !== 'object') return false;
  if (isChallengeOrLockedResult(res)) return true;
  if (res.banned === true || res.suspended === true) return true;
  if (['account_locked', 'account_suspended', 'auth_rejected'].includes(res.rejectionReason)) return true;
  if (['rejected_account_locked', 'rejected_account_suspended'].includes(res.reason)) return true;
  return ['banned', 'captcha', 'cookie_expired', 'auth_rejected', 'auth_session_unverified', 'auth'].includes(res.accountFailure);
}

function formatRouteDiagnostic(errOrRes, fallbackSlot = null) {
  const code = String(errOrRes?.code || errOrRes?.errorCode || 'VPN_ROUTE_UNHEALTHY').trim() || 'VPN_ROUTE_UNHEALTHY';
  const reason = String(errOrRes?.reason || errOrRes?.message || code).trim() || code;
  const lastError = reason.includes(code) ? reason : `${code}:${reason}`;
  const slot = Number.isInteger(errOrRes?.slot) ? errOrRes.slot : (Number.isInteger(fallbackSlot) ? fallbackSlot : null);
  return { code, reason, lastError, slot };
}

function applyVpnAccountCheck(s, accountId, diag, { checkedAt, source = 'engine-precheck' } = {}) {
  s.telegramUi ||= {};
  s.telegramUi.accountChecks ||= {};
  const checks = s.telegramUi.accountChecks[accountId] ||= {};
  const acc = (s.accounts || []).find(a => a.id === accountId);
  const oldVpn = checks.vpn;
  const slot = Number.isInteger(diag?.slot)
    ? diag.slot
    : (Number.isInteger(s.vpnSlots?.[accountId]) ? s.vpnSlots[accountId] : (Number.isInteger(oldVpn?.slot) ? oldVpn.slot : null));
  const lastSuccess = oldVpn?.lastSuccess || (
    oldVpn?.healthy && oldVpn?.isolated && isPublicIp(oldVpn.ip) && Number.isInteger(oldVpn.slot)
      ? { ...oldVpn }
      : null
  );

  if (diag?.healthy === true) {
    const publicIp = isPublicIp(diag.exitIp) ? diag.exitIp : null;
    const retainedIp = publicIp || (isPublicIp(oldVpn?.ip) && oldVpn?.slot === slot ? oldVpn.ip : null);
    const successEntry = publicIp ? {
      checkedAt,
      source,
      isolated: true,
      healthy: true,
      ip: publicIp,
      slot,
      checkGeneration: acc?.checkGeneration || null
    } : lastSuccess;
    checks.vpn = {
      checkedAt,
      source,
      isolated: true,
      healthy: true,
      ip: retainedIp,
      slot,
      checkGeneration: acc?.checkGeneration || null,
      reason: null,
      errorCode: null,
      lastSuccess: successEntry
    };
    if (publicIp) {
      if (acc) acc.exitIp = publicIp;
      if (Number.isInteger(slot) && slot >= 0 && slot < 5) {
        s.telegramUi.slotIps ||= {};
        s.telegramUi.slotIps[slot] = publicIp;
      }
    }
    if (checks.lastError && /^(VPN_|DAILY_QUOTA_EXHAUSTED|container_not_healthy|proxy_unreachable|vpn_)/i.test(String(checks.lastError))) {
      delete checks.lastError;
    }
    if (acc?.lastError && /^(VPN_|DAILY_QUOTA_EXHAUSTED|container_not_healthy|proxy_unreachable|vpn_)/i.test(String(acc.lastError))) {
      delete acc.lastError;
      delete acc.lastErrorAt;
    }
    if (diag.quotaCleared && checks.quota) {
      delete checks.quota;
    }
    return;
  }

  if (diag?.quotaExhausted) {
    checks.quota = {
      day: diag.day || riyadhDay(new Date(checkedAt)),
      used: diag.used,
      limit: diag.limit,
      remaining: 0,
      exhausted: true,
      checkedAt
    };
    checks.lastError = diag.lastError || 'DAILY_QUOTA_EXHAUSTED:daily_quota_exhausted';
    if (acc) {
      acc.lastError = checks.lastError;
      acc.lastErrorAt = checkedAt;
    }
    return;
  }

  const reason = diag?.reason || diag?.code || 'vpn_not_ready';
  const errorCode = diag?.code || 'VPN_ROUTE_UNHEALTHY';
  const lastError = diag?.lastError || (reason.includes(errorCode) ? reason : `${errorCode}:${reason}`);
  checks.vpn = {
    checkedAt,
    source,
    isolated: false,
    healthy: false,
    ip: null,
    slot,
    checkGeneration: acc?.checkGeneration || null,
    reason,
    errorCode,
    lastSuccess
  };
  checks.lastError = lastError;
  if (acc) {
    acc.lastError = lastError;
    acc.lastErrorAt = checkedAt;
  }
}

const TRANSIENT_PG_OR_NET_CODES = new Set([
  'ECONNRESET', 'ECONNREFUSED', 'ETIMEDOUT', 'EPIPE', 'EAI_AGAIN', 'ENOTFOUND',
  '55P03', '25P03', '57P01', '57P02', '57P03', '40001', '40P01', '53300',
  '08006', '08003', '08001'
]);

const TRANSIENT_PG_OR_NET_MESSAGE_RE = /connection terminated due to connection timeout|client has encountered a connection error|canceling statement due to (?:statement|lock) timeout|terminating connection|connection.*terminated|deadlock|serialization failure|econnreset|etimedout|connection refused/i;

function isTransientPgOrConnectionError(err) {
  if (!err || typeof err !== 'object') return false;
  const code = String(err.code || '').trim().toUpperCase();
  const message = String(err.message || '');
  if (TRANSIENT_PG_OR_NET_CODES.has(code) || /^08[0-9A-Z]{3}$/.test(code)) return true;
  // SQLSTATE 57014 also represents explicit operator cancel; only retry identifiable statement timeouts.
  if (code === '57014') return /\bstatement timeout\b/i.test(message);
  return TRANSIENT_PG_OR_NET_MESSAGE_RE.test(message);
}

function isTransientSettlementError(err) {
  return isTransientPgOrConnectionError(err);
}

function isTransientSchedulerError(err) {
  return isTransientPgOrConnectionError(err);
}

function toClockMs(val) {
  if (val instanceof Date) return val.getTime();
  const n = typeof val === 'number' ? val : Date.parse(val);
  return Number.isFinite(n) ? n : Date.now();
}

function occurrenceKey(occurrence) {
  if (!occurrence || typeof occurrence !== 'object') return '__default__';
  return JSON.stringify({
    day: occurrence.day ?? null,
    hour: occurrence.hour ?? null,
    minute: occurrence.minute ?? null,
    revision: occurrence.revision ?? 0
  });
}

function createScheduledStartWithRetry({
  startCycle,
  canClaim = () => true,
  getSettings = null,
  getDurableCycleState = null,
  clock = () => new Date(),
  sleepFn = sleep,
  onRetry = null,
  maxTransientRetries = 2,
  graceWindowMs = 180_000,
  retryDelayMs = 5_000
} = {}) {
  if (typeof startCycle !== 'function') {
    throw new TypeError('createScheduledStartWithRetry requires startCycle function');
  }
  const maxAttempts = 1 + Math.max(0, Number.isFinite(Number(maxTransientRetries)) ? Math.floor(Number(maxTransientRetries)) : 2);
  const effectiveGraceMs = Math.max(0, Number.isFinite(Number(graceWindowMs)) ? Number(graceWindowMs) : 180_000);
  const effectiveRetryDelayMs = Math.max(0, Number.isFinite(Number(retryDelayMs)) ? Number(retryDelayMs) : 5_000);

  let stopped = false;
  let activeAbortController = null;
  const inFlightByKey = new Map();
  const settledByKey = new Map();

  const rememberSettled = (key, result) => {
    settledByKey.set(key, result);
    if (settledByKey.size > 32) {
      const oldest = settledByKey.keys().next().value;
      settledByKey.delete(oldest);
    }
  };

  const sleepBounded = async waitMs => {
    const ctrl = new AbortController();
    activeAbortController = ctrl;
    try {
      await sleepFn(waitMs, ctrl.signal);
    } finally {
      if (activeAbortController === ctrl) activeAbortController = null;
    }
    return ctrl.signal.aborted;
  };

  const runOccurrence = async occurrence => {
    const key = occurrenceKey(occurrence);
    if (settledByKey.has(key)) {
      const prev = settledByKey.get(key);
      return {
        ...(prev && typeof prev === 'object' ? prev : { started: false }),
        deduplicated: true
      };
    }
    if (inFlightByKey.has(key)) {
      return inFlightByKey.get(key);
    }

    const startedWallMs = toClockMs(clock());
    const deadlineMs = startedWallMs + effectiveGraceMs;

    const work = (async () => {
      let attempt = 0;
      let lastErr = null;
      while (attempt < maxAttempts) {
        if (stopped) {
          return { started: false, code: 'SCHEDULER_STOPPED' };
        }
        if (!canClaim()) {
          return { started: false, code: 'ENGINE_QUIESCING' };
        }

        if (attempt > 0) {
          if (typeof getSettings === 'function') {
            let latestSettings;
            try {
              latestSettings = await getSettings({ forceRefresh: true });
            } catch (settingsErr) {
              lastErr = settingsErr;
              if (stopped || !isTransientSchedulerError(settingsErr) || attempt >= maxAttempts) {
                throw settingsErr;
              }
              const nowMs = toClockMs(clock());
              if (nowMs >= deadlineMs) throw settingsErr;
              const waitMs = Math.min(effectiveRetryDelayMs, Math.max(0, deadlineMs - nowMs));
              const aborted = await sleepBounded(waitMs);
              if (stopped || aborted) return { started: false, code: 'SCHEDULER_STOPPED' };
              attempt += 1;
              continue;
            }
            if (stopped) return { started: false, code: 'SCHEDULER_STOPPED' };
            if (occurrence && !matchesScheduleOccurrence(latestSettings, occurrence)) {
              const res = { started: false, code: 'SCHEDULE_CHANGED_OR_DISABLED' };
              rememberSettled(key, res);
              return res;
            }
          }

          if (typeof getDurableCycleState === 'function') {
            let durable;
            try {
              durable = await getDurableCycleState();
            } catch (durableErr) {
              lastErr = durableErr;
              if (stopped || !isTransientSchedulerError(durableErr) || attempt >= maxAttempts) {
                throw durableErr;
              }
              const nowMs = toClockMs(clock());
              if (nowMs >= deadlineMs) throw durableErr;
              const waitMs = Math.min(effectiveRetryDelayMs, Math.max(0, deadlineMs - nowMs));
              const aborted = await sleepBounded(waitMs);
              if (stopped || aborted) return { started: false, code: 'SCHEDULER_STOPPED' };
              attempt += 1;
              continue;
            }
            if (stopped) return { started: false, code: 'SCHEDULER_STOPPED' };
            if (durable && ['running', 'stopping'].includes(durable.state)) {
              const res = {
                started: false,
                alreadyStarted: true,
                code: 'CYCLE_ALREADY_RUNNING',
                runId: durable.runId || durable.run?.runId || null
              };
              rememberSettled(key, res);
              return res;
            }
            if (durable?.run?.source === 'scheduled' && occurrence && sameOccurrence(durable.run.occurrence, occurrence)) {
              const res = {
                started: false,
                alreadyStarted: true,
                code: 'OCCURRENCE_ALREADY_COMMITTED',
                runId: durable.run.runId || durable.runId || null
              };
              rememberSettled(key, res);
              return res;
            }
          }
        }

        attempt += 1;
        try {
          const res = await startCycle({ source: 'scheduled', occurrence });
          rememberSettled(key, res);
          return res;
        } catch (err) {
          lastErr = err;
          if (stopped || !isTransientSchedulerError(err) || attempt >= maxAttempts) {
            throw err;
          }
          const nowMs = toClockMs(clock());
          if (nowMs >= deadlineMs) {
            throw err;
          }
          const waitMs = Math.min(effectiveRetryDelayMs, Math.max(0, deadlineMs - nowMs));
          try {
            onRetry?.({
              attempt,
              nextAttempt: attempt + 1,
              maxAttempts,
              waitMs,
              occurrence,
              error: err,
              errorCode: extractErrorCode(err)
            });
          } catch {}
          const aborted = await sleepBounded(waitMs);
          if (stopped || aborted) {
            return { started: false, code: 'SCHEDULER_STOPPED' };
          }
          if (toClockMs(clock()) >= deadlineMs) {
            throw err;
          }
        }
      }
      throw lastErr || new Error('SCHEDULED_START_RETRY_EXHAUSTED');
    })().finally(() => {
      if (inFlightByKey.get(key) === work) inFlightByKey.delete(key);
    });

    inFlightByKey.set(key, work);
    return work;
  };

  runOccurrence.stop = () => {
    stopped = true;
    try { activeAbortController?.abort(); } catch {}
  };

  return runOccurrence;
}

function withBoundedTimeout(promise, ms, code = 'OPERATION_TIMEOUT') {
  let timer = null;
  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => {
      reject(Object.assign(new Error(`Operation timed out after ${ms}ms`), { code }));
    }, Math.max(1, Number(ms) || 1));
    timer.unref?.();
  });
  return Promise.race([Promise.resolve(promise), timeoutPromise]).finally(() => {
    if (timer) clearTimeout(timer);
  });
}

function attemptScope(parentSignal, timeoutMs) {
  const controller = new AbortController();
  let timedOut = false;
  const abort = () => controller.abort();
  const timer = setTimeout(() => { timedOut = true; abort(); }, Math.max(1, Number(timeoutMs) || 1));
  timer.unref?.();
  parentSignal?.addEventListener('abort', abort, { once: true });
  if (parentSignal?.aborted) abort();
  const error = () => Object.assign(new Error('Attempt ended'), { code: timedOut ? 'ATTEMPT_TIMEOUT' : 'ATTEMPT_ABORTED' });
  return {
    signal: controller.signal,
    async wait(work) {
      if (controller.signal.aborted) throw error();
      let rejectAbort;
      const aborted = new Promise((_, reject) => {
        rejectAbort = () => reject(error());
        controller.signal.addEventListener('abort', rejectAbort, { once: true });
      });
      try { return await Promise.race([Promise.resolve().then(work), aborted]); }
      finally { controller.signal.removeEventListener('abort', rejectAbort); }
    },
    dispose() { clearTimeout(timer); parentSignal?.removeEventListener('abort', abort); controller.abort(); }
  };
}

function parseIdList(val) {
  if (!val) return [];
  if (Array.isArray(val)) return val.flatMap(parseIdList);
  return String(val).split(/[,\s]+/).map(s => s.trim()).filter(Boolean);
}

/**
 * Isolated PUB-006 challenge/lock & failure persistence + deduplicated owner alert emitter.
 * Produces at most one actionable owner alert per captchaIncidentId without routine spam.
 */
function createIsolationAlertEmitter({ store, onIsolationAlert, logger = console } = {}) {
  const notifiedIncidents = new Set();
  const inFlight = new Set();

  return async function emitIsolationAlert({ account, reason = 'captcha', otherActiveCount = 0 } = {}) {
    if (!account) return { delivered: false, reason: 'missing_account' };
    const isChallenge = reason === 'captcha' || account.needsOwnerCaptcha || isCaptchaStatus(account.status) || isChallengeOrLockedResult(account);
    if (!isChallenge) {
      // Only actionable critical isolation alerts (captcha/challenge/locked/banned) emit owner alerts.
      return { delivered: false, suppressed: true, reason: 'non_captcha_suppressed' };
    }
    const incidentId = account.captchaIncidentId || `${account.id}:${account.captchaDetectedAt || 'current'}`;
    if (notifiedIncidents.has(incidentId) || account.lastNotifiedCaptchaIncidentId === incidentId || inFlight.has(incidentId)) {
      return { delivered: false, suppressed: true, incidentId, reason: 'already_notified' };
    }

    if (store && typeof store.load === 'function' && !store.closed) {
      try {
        const latest = await store.load();
        const liveAcc = (latest?.accounts || []).find(a => a.id === account.id);
        if (liveAcc && liveAcc.captchaIncidentId === incidentId && liveAcc.lastNotifiedCaptchaIncidentId === incidentId) {
          notifiedIncidents.add(incidentId);
          return { delivered: false, suppressed: true, incidentId, reason: 'already_notified_persisted' };
        }
      } catch {}
    }

    if (notifiedIncidents.has(incidentId) || inFlight.has(incidentId)) {
      return { delivered: false, suppressed: true, incidentId, reason: 'in_flight' };
    }
    inFlight.add(incidentId);

    const username = account.username || account.label || account.id;
    const text = `تم عزل الحساب @${String(username).replace(/^@/, '')} تلقائياً (السبب: تحدي أمني / كابتشا) (حل التحقق من X بنفسك عبر الموقع/التطبيق الرسمي ثم اضغط تم الحل)${otherActiveCount > 0 ? ` ومواصلة الدورة عبر بقية الحسابات (${otherActiveCount}).` : '. لا توجد حسابات مؤهلة متبقية؛ توقفت الدورة.'}`;
    const alertPayload = {
      id: `isolation:${incidentId}`,
      kind: 'isolation_alert',
      category: 'captcha',
      critical: true,
      incidentId,
      accountId: account.id,
      username,
      reason: account.captchaReason || reason,
      otherActiveCount,
      text,
      createdAt: new Date().toISOString()
    };

    try {
      let delivered = false;
      if (typeof onIsolationAlert === 'function') {
        const res = await onIsolationAlert(alertPayload);
        delivered = res !== false;
      } else if (store && typeof store.update === 'function' && !store.closed) {
        await store.update(s => {
          s.notificationOutbox ||= [];
          const exists = s.notificationOutbox.some(e => e && e.incidentId === incidentId);
          if (!exists) {
            s.notificationOutbox.push({ ...alertPayload, status: 'pending' });
          }
          const live = (s.accounts || []).find(a => a.id === account.id);
          if (live && live.captchaIncidentId === incidentId) {
            live.lastNotifiedCaptchaIncidentId = incidentId;
            live.lastCaptchaAlertAt = Date.now();
          }
          return s;
        });
        delivered = true;
      }
      if (delivered) {
        notifiedIncidents.add(incidentId);
        if (store && typeof store.update === 'function' && !store.closed) {
          await store.update(s => {
            const live = (s.accounts || []).find(a => a.id === account.id);
            if (live && live.captchaIncidentId === incidentId && !live.lastNotifiedCaptchaIncidentId) {
              live.lastNotifiedCaptchaIncidentId = incidentId;
              live.lastCaptchaAlertAt = Date.now();
            }
            return s;
          }).catch(() => {});
        }
      }
      return { delivered, incidentId, alert: alertPayload };
    } catch (err) {
      logStructured(logger, {
        level: 'error',
        component: 'engine_main',
        event: 'isolation_alert_failed',
        accountId: account.id,
        incidentId,
        errorCode: extractErrorCode(err),
        sanitizedError: sanitizeError(err)
      });
      return { delivered: false, incidentId, error: sanitizeError(err) };
    } finally {
      inFlight.delete(incidentId);
    }
  };
}

function buildEngineHandlers({
  store,
  queue,
  cycle,
  accounts,
  settings,
  vpnSlots,
  workerPool,
  links,
  forensicLogger,
  forensicOutboxPump,
  shutdownMachine,
  emitIsolationAlert,
  publishAdapterFactory,
  verifyAdapterFactory,
  maintenanceCoordinator,
  trackedAdapters,
  clock,
  sleepFn,
  randomInt,
  logger,
  attemptTimeoutMs,
  closeTimeoutMs,
  onPostPersisted,
  startupInterrupted = false
}) {
  let mappingsSafe = true;
  let activeCycleJob = null;
  let activeCycleController = null;
  // If the stop transaction also fails, do not admit a new cycle while this
  // process still knows of an unpersisted upstream posting restriction.
  let unpersistedCooldownUntil = 0;
  let activeCycleRunId = null;
  let activeCycleStopRequested = false;
  let startCycleInFlight = null;
  let startCycleController = null;
  let activeVerifySessions = 0;
  let verifyAdmissionQueue = Promise.resolve();
  const verifySlotWaiters = new Set();
  const notifyVerifySlotFreed = () => {
    for (const resolve of verifySlotWaiters) {
      try { resolve(); } catch {}
    }
    verifySlotWaiters.clear();
  };

  const trackAdapter = adapter => {
    if (adapter && trackedAdapters) trackedAdapters.add(adapter);
    return adapter;
  };

  const makePublishAdapter = () => {
    const adapter = publishAdapterFactory
      ? publishAdapterFactory()
      : new DirectXAdapter({ allowPublish: true, sessionGuardRegistry: workerPool?.sessionGuardRegistry || null });
    return trackAdapter(adapter);
  };

  const makeVerifyAdapter = () => {
    const adapter = verifyAdapterFactory
      ? verifyAdapterFactory()
      : new DirectXAdapter({ allowPublish: false, sessionGuardRegistry: workerPool?.sessionGuardRegistry || null });
    return trackAdapter(adapter);
  };

  const reconcileResourcesInternal = async ({ state = null, signal } = {}) => {
    const startedAt = performance.now();
    if (signal?.aborted || shutdownMachine.isStopping()) {
      return { safe: mappingsSafe, changed: false, durationMs: 0 };
    }
    if (!vpnSlots?.reconcile) {
      return { safe: true, changed: false, durationMs: 0 };
    }
    let changed = false;
    try {
      let currentSettings = state?.settings;
      let currentAccounts = state?.accounts;
      if (!state) {
        if (typeof store.section === 'function') {
          const [secSettings, secAccounts] = await Promise.all([
            store.section('settings'),
            store.section('accounts')
          ]);
          currentSettings = secSettings;
          currentAccounts = secAccounts;
        } else {
          const loaded = await store.load();
          currentSettings = loaded?.settings;
          currentAccounts = loaded?.accounts;
        }
      }
      if (signal?.aborted || shutdownMachine.isStopping()) {
        return { safe: mappingsSafe, changed: false, durationMs: Math.max(0, Math.round(performance.now() - startedAt)) };
      }
      if (currentSettings?.publishMode === 'dry_run') {
        mappingsSafe = true;
        return { safe: true, changed: false, durationMs: Math.max(0, Math.round(performance.now() - startedAt)) };
      }
      const accountIds = [...new Set((currentAccounts || []).filter(a => a.enabled !== false && !isConfirmedBanned(a) && a.status !== 'معزول (3 إخفاقات)').map(a => a.id))];
      const plan = await vpnSlots.reconcile({ accountIds, dryRun: true, signal });
      if (plan?.conflicts?.length) throw Object.assign(new Error('Unsafe VPN mappings'), { code: 'VPN_MAPPING_CONFLICT' });
      const needsApply = !Array.isArray(plan?.stale) || plan.stale.length > 0 ||
        !state?.vpnSlots || accountIds.some(id => !Object.hasOwn(state.vpnSlots, id));
      if (needsApply) {
        const applied = await vpnSlots.reconcile({ accountIds, dryRun: false, signal });
        changed = Boolean(
          (applied?.released?.length || 0) > 0 ||
          (applied?.allocated?.length || 0) > 0 ||
          (plan?.stale?.length || 0) > 0
        );
      }
      mappingsSafe = true;
    } catch (err) {
      mappingsSafe = false;
      logStructured(logger, {
        level: 'error',
        component: 'engine_main',
        event: 'vpn_reconcile_failed',
        errorCode: extractErrorCode(err),
        sanitizedError: sanitizeError(err)
      });
    }
    return {
      safe: mappingsSafe,
      changed,
      durationMs: Math.max(0, Math.round(performance.now() - startedAt))
    };
  };

  const reconcileResources = async ({ state = null, signal } = {}) => {
    const res = await reconcileResourcesInternal({ state, signal });
    return res.safe;
  };

  const persistAccountObservation = async (accountId, result = {}, { expectedAccount = null, source = 'x-session', otherActiveCount = 0 } = {}) => {
    const checkedAt = new Date(clock()).toISOString();
    const isChallenge = isChallengeOrLockedResult(result) ||
      result.rejectionReason === 'account_locked' ||
      result.reason === 'rejected_account_locked';
    const structuredFailure = String(result.accountFailure || result.state || '').trim().toLowerCase();
    const isBanned = result.suspended === true || result.banned === true ||
      ['suspended_confirmed', 'suspended', 'banned'].includes(structuredFailure) ||
      result.rejectionReason === 'account_suspended' ||
      result.reason === 'rejected_account_suspended';
    const failure = isBanned ? 'banned' : isChallenge ? 'captcha' : (result.accountFailure || null);
    let updatedAccount = null;

    await store.update(s => {
      const acc = (s.accounts || []).find(a => a.id === accountId);
      if (!acc) return s;
      if (expectedAccount) {
        if (acc.checkGeneration !== expectedAccount.checkGeneration) return s;
        const cookieMismatch = expectedAccount.cookieFile != null && acc.cookieFile != null && acc.cookieFile !== expectedAccount.cookieFile;
        const userIdMismatch = expectedAccount.userId != null && acc.userId != null && String(acc.userId) !== String(expectedAccount.userId);
        const usernameMismatch = expectedAccount.username != null && acc.username != null && String(acc.username).toLowerCase() !== String(expectedAccount.username).toLowerCase();
        if (cookieMismatch || userIdMismatch || usernameMismatch) return s;
        if (!isBanned && !isChallenge && expectedAccount.enabled !== undefined && acc.enabled !== expectedAccount.enabled) return s;
      }
      if (failure === 'banned') {
        acc.enabled = false;
        acc.status = 'محظور';
        delete acc.needsOwnerCaptcha;
        delete acc.captchaIncidentId;
        delete acc.captchaDeliveredIncidentId;
        delete acc.lastNotifiedCaptchaIncidentId;
        delete acc.captchaDetectedAt;
        delete acc.captchaCode;
        delete acc.captchaReason;
        acc.captchaDeliveredChats = [];
        acc.checkGeneration = crypto.randomUUID();
      } else if (failure === 'captcha') {
        if (isConfirmedBanned(acc)) {
          acc.enabled = false;
          acc.status = 'محظور';
          delete acc.needsOwnerCaptcha;
        } else {
          const alreadyPending = Boolean(acc.needsOwnerCaptcha && acc.captchaIncidentId && isCaptchaStatus(acc.status));
          acc.enabled = acc.enabled !== false;
          acc.status = 'كابتشا (مطلوب حل يدوي)';
          acc.needsOwnerCaptcha = true;
          if (!alreadyPending) {
            acc.captchaDetectedAt = new Date(clock()).getTime();
            acc.captchaIncidentId = crypto.randomUUID();
            acc.captchaDeliveredIncidentId = acc.captchaIncidentId;
            acc.captchaDeliveredChats = [];
            delete acc.lastNotifiedCaptchaIncidentId;
            acc.checkGeneration = crypto.randomUUID();
          }
          acc.captchaCode = result.xErrorCode || 326;
          acc.captchaReason = result.rejectionReason || result.reason || (result.locked ? 'locked' : 'security_challenge_detected');
        }
      } else if (result.authenticated === true && !failure && !result.transientError) {
        if (!acc.needsOwnerCaptcha && !isCaptchaStatus(acc.status) && !isBannedStatus(acc.status) &&
            acc.status !== 'معزول (3 إخفاقات)' && (acc.failures || 0) < 3) {
          acc.status = acc.enabled === false ? 'غير مفعل' : 'مفعل';
          delete acc.unverifiedReason;
          if (!acc.username && /^[A-Za-z0-9_]{1,15}$/.test(result.username || '')) acc.username = result.username;
          if (!acc.userId && result.userId != null && /^\d+$/.test(String(result.userId))) acc.userId = String(result.userId);
        }
      } else if (!result.transientError && ['auth_session_unverified', 'cookie_expired', 'auth_rejected', 'auth', 'unknown'].includes(failure)) {
        if (!isBannedStatus(acc.status) && !acc.needsOwnerCaptcha && !isCaptchaStatus(acc.status)) {
          acc.unverifiedReason = failure || result.reason || 'auth_session_unverified';
          acc.status = 'غير محقق (جلسة غير مؤكدة)';
          acc.checkGeneration = crypto.randomUUID();
        }
      }

      s.telegramUi ||= {};
      s.telegramUi.accountChecks ||= {};
      const checks = s.telegramUi.accountChecks[accountId] ||= {};
      if (['isolated', 'vpnHealthy', 'exitIp', 'ip', 'slot'].some(key => Object.hasOwn(result, key))) {
        const vpnHealthy = result.vpnHealthy !== false && result.isolated !== false && !result.vpnError;
        const exitIp = result.exitIp || result.ip || null;
        if (vpnHealthy) {
          applyVpnAccountCheck(s, accountId, {
            healthy: true,
            exitIp,
            slot: result.slot
          }, { checkedAt, source: 'x-session' });
        } else {
          applyVpnAccountCheck(s, accountId, {
            healthy: false,
            slot: result.slot,
            code: result.errorCode || 'VPN_ROUTE_UNHEALTHY',
            reason: result.reason || 'vpn_not_ready',
            lastError: result.lastError
          }, { checkedAt, source: 'x-session' });
        }
      }
      if (source === 'x-session' && !result.transientError) {
        checks.session = {
          checkedAt,
          source,
          authenticated: result.authenticated === true,
          username: /^[A-Za-z0-9_]{1,15}$/.test(result.username || '') ? result.username : null,
          userId: result.userId != null ? String(result.userId) : null,
          cookieFile: acc.cookieFile || null,
          checkGeneration: acc.checkGeneration || null,
          accountFailure: failure,
          reason: result.reason || null,
          challenge: Boolean(result.challenge),
          locked: Boolean(result.locked),
          captcha: Boolean(result.captcha || failure === 'captcha'),
          suspended: Boolean(result.suspended),
          banned: Boolean(result.banned)
        };
      }
      if (failure === 'banned') {
        const hasInFlightAttempt = (s.items || []).some(i =>
          ['processing', 'dispatch_started'].includes(i.state) &&
          (i.attempt?.accountId === accountId || i.accountId === accountId)
        );
        if (checks.vpn) checks.vpn.checkGeneration = acc.checkGeneration;
        if (!hasInFlightAttempt) {
          // This observation revokes eligibility, not ownership of the worker or its route.
          delete acc.exitIp;
          if (s.cycle?.state === 'running' && s.telegramUi?.run && Array.isArray(s.telegramUi.run.accountIds)) {
            s.telegramUi.run.accountIds = s.telegramUi.run.accountIds.filter(id => id !== accountId);
            if (s.telegramUi.run.accountIds.length === 0 || (typeof s.telegramUi.run.cursor === 'number' && s.telegramUi.run.cursor >= s.telegramUi.run.accountIds.length)) {
              s.telegramUi.run.cursor = 0;
            }
          }
        }
      }
      updatedAccount = structuredClone(acc);
      return s;
    });

    if (updatedAccount && (failure === 'captcha' || isChallenge)) {
      await emitIsolationAlert({ account: updatedAccount, reason: 'captcha', otherActiveCount });
    }
    return updatedAccount;
  };

  const acquireVerifySlot = async (account, { signal = null } = {}) => {
    const runGate = verifyAdmissionQueue.then(async () => {
      signal?.throwIfAborted();
      const poolCapacity = Number.isInteger(workerPool?.maxWorkers) ? Math.min(MAX_PROJECT_SESSIONS, workerPool.maxWorkers) : MAX_PROJECT_SESSIONS;
      while (true) {
        signal?.throwIfAborted();
        if (!shutdownMachine.canAcceptCommands()) {
          throw Object.assign(new Error('Engine is shutting down'), { code: 'ENGINE_QUIESCING' });
        }
        const allocated = typeof workerPool?.totalAllocated === 'number'
          ? workerPool.totalAllocated
          : (workerPool?.workers?.size ?? 0);
        const needYieldForAccount = Boolean(workerPool?.hasWorker?.(account.id));
        const atCapacity = (allocated + activeVerifySessions) >= poolCapacity;
        if (needYieldForAccount || atCapacity) {
          let yielded = false;
          if (workerPool && typeof workerPool.yieldIdleWorker === 'function') {
            yielded = await workerPool.yieldIdleWorker({
              preferredAccountId: account.id,
              preferredUserId: account.userId || null
            }).catch(() => false);
          }
          if (yielded) continue;
          if (atCapacity && activeVerifySessions > 0) {
            await abortableWaitForSlot(verifySlotWaiters, signal);
            continue;
          }
          if (atCapacity) {
            throw Object.assign(
              new Error(`Project session ceiling (${poolCapacity}) reached`),
              { code: 'MAX_PROJECT_SESSIONS_EXCEEDED' }
            );
          }
        }
        activeVerifySessions += 1;
        return () => {
          activeVerifySessions = Math.max(0, activeVerifySessions - 1);
          notifyVerifySlotFreed();
        };
      }
    });
    verifyAdmissionQueue = runGate.catch(() => {});
    return runGate;
  };

  const abortableWaitForSlot = (waiters, signal) => {
    if (signal?.aborted) return Promise.reject(signal.reason || Object.assign(new Error('Aborted'), { code: 'ATTEMPT_ABORTED' }));
    return new Promise((resolve, reject) => {
      let timer = null;
      const cleanup = () => {
        if (timer) clearTimeout(timer);
        waiters.delete(onSlot);
        signal?.removeEventListener('abort', onAbort);
      };
      const onSlot = () => { cleanup(); resolve(); };
      const onAbort = () => { cleanup(); reject(signal.reason || Object.assign(new Error('Aborted'), { code: 'ATTEMPT_ABORTED' })); };
      timer = setTimeout(onSlot, 50);
      timer.unref?.();
      waiters.add(onSlot);
      signal?.addEventListener('abort', onAbort, { once: true });
    });
  };

  const verifyAccount = async ({ accountId, account: suppliedAccount, persistResult = true, isDraft = false, signal = null } = {}) => {
    if (!shutdownMachine.canAcceptCommands()) {
      throw Object.assign(new Error('Engine is shutting down'), { code: 'ENGINE_SHUTTING_DOWN' });
    }
    signal?.throwIfAborted();
    let account = suppliedAccount;
    if (!account) {
      const targetId = accountId;
      if (typeof store.section === 'function') {
        const accountsList = await store.section('accounts');
        account = (accountsList || []).find(a => a.id === targetId);
      } else {
        const snap = await store.load();
        account = (snap.accounts || []).find(a => a.id === targetId);
      }
    }
    if (!account) throw Object.assign(new Error('Account not found'), { code: 'ACCOUNT_NOT_FOUND' });

    const releaseVerifySlot = await acquireVerifySlot(account, { signal });
    let route = null;
    const adapter = makeVerifyAdapter();
    try {
      const allowFallback = Boolean(isDraft || account.enabled === false);
      if (typeof vpnSlots?.acquireReadRoute === 'function') {
        route = await vpnSlots.acquireReadRoute(account.id, { signal, allowFallback });
      } else if (typeof vpnSlots?.ensure === 'function') {
        route = await vpnSlots.ensure(account.id, { signal });
      }
      const routeExitIp = route?.exitIp || route?.ip || null;
      const routeHealthy = Boolean(!route || (route.healthy !== false && (routeExitIp || route.proxy || Number.isInteger(route.slot))));
      const routeSlot = Number.isInteger(route?.slot) ? route.slot : null;
      if (route && !routeHealthy) {
        const diag = formatRouteDiagnostic(route, routeSlot);
        if (persistResult) {
          const checkedAt = new Date(clock()).toISOString();
          await store.update(s => {
            applyVpnAccountCheck(s, account.id, { healthy: false, ...diag }, { checkedAt, source: 'vpn-health' });
            return s;
          }).catch(() => {});
        }
        return {
          verified: false,
          authenticated: false,
          isolated: false,
          vpnHealthy: false,
          exitIp: null,
          ip: null,
          slot: diag.slot,
          errorCode: diag.code,
          reason: diag.reason,
          transientError: true
        };
      }
      const res = await adapter.verifyAccount({ account, proxy: route?.proxy, signal,
        expectedVpnBinding: route?.bindingId ? { slot: route.slot, bindingId: route.bindingId } : null });
      const enriched = {
        ...res,
        isolated: Boolean(route ? routeHealthy : true),
        vpnHealthy: Boolean(route ? routeHealthy : true),
        exitIp: routeExitIp,
        ip: routeExitIp,
        slot: routeSlot,
        ...(route?.name ? { resourceId: route.name } : {})
      };
      if (persistResult) {
        await persistAccountObservation(account.id, enriched, { expectedAccount: account, source: 'x-session' });
      }
      return enriched;
    } catch (err) {
      if (signal?.aborted) throw err;
      if (isVpnRouteError(err)) {
        const diag = formatRouteDiagnostic(err);
        if (persistResult) {
          const checkedAt = new Date(clock()).toISOString();
          await store.update(s => {
            applyVpnAccountCheck(s, account.id, { healthy: false, ...diag }, { checkedAt, source: 'vpn-health' });
            return s;
          }).catch(() => {});
        }
        return {
          verified: false,
          authenticated: false,
          isolated: false,
          vpnHealthy: false,
          exitIp: null,
          ip: null,
          slot: diag.slot,
          errorCode: diag.code,
          reason: diag.reason,
          transientError: true
        };
      }
      throw err;
    } finally {
      try { await route?.release?.(); } catch {}
      releaseVerifySlot();
    }
  };

  const verifyTweet = async ({ tweetId, accountId, expectedText, signal = null } = {}) => {
    if (!shutdownMachine.canAcceptCommands()) {
      return { verified: false, reason: 'engine_shutting_down' };
    }
    const snap = await store.load();
    const account = (snap.accounts || []).find(a => a.id === accountId);
    if (!account) return { verified: false, reason: 'account_not_found' };
    let route = null;
    try {
      if (typeof vpnSlots?.acquireReadRoute === 'function') {
        route = await vpnSlots.acquireReadRoute(account.id, { signal });
      } else if (typeof vpnSlots?.ensure === 'function') {
        route = await vpnSlots.ensure(account.id, { signal });
      }
      if (!route?.proxy) return { verified: false, reason: 'vpn_not_ready' };
      const adapter = makeVerifyAdapter();
      return await adapter.verifyPublishedTweet({ account, proxy: route.proxy, tweetId, expectedText, signal,
        expectedVpnBinding: route.bindingId ? { slot: route.slot, bindingId: route.bindingId } : null });
    } finally {
      try { route?.release?.(); } catch {}
    }
  };

  const selectAccount = (state, run, item, now = new Date(), excluded = new Set()) => {
    const ids = run.accountIds || [];
    const available = id => {
      const acc = (state.accounts || []).find(a => a.id === id && a.enabled !== false);
      if (!acc || excluded.has(id) || readAccountCooling(state, acc)?.until > now.getTime()) return false;
      if (!evaluateAccountUse(state, acc, { nowMs: now.getTime(), requireOwnerEnabled: true }).allowed) return false;
      if (acc.needsOwnerCaptcha || isCaptchaStatus(acc.status) || isBannedStatus(acc.status) ||
          isUnverifiedStatus(acc.status) || isAccountInactive(acc.status) ||
          acc.status === 'معزول (3 إخفاقات)' || (acc.failures || 0) >= 3) return false;
      return accountCapacity(state, acc, now).remaining > 0;
    };
    if (item.payload?.account) return ids.includes(item.payload.account) && available(item.payload.account) ? item.payload.account : null;
    const cursor = state.telegramUi?.run?.cursor || 0;
    for (let n = 0; n < ids.length; n++) {
      const id = ids[(cursor + n) % ids.length];
      if (available(id)) return id;
    }
    return null;
  };

  const claimCycleItem = async ({ itemId, accountId, runId, signal }) => {
    const claimToken = crypto.randomUUID();
    let result = { claimed: false, reason: 'item_unavailable', token: claimToken };
    if (!shutdownMachine.canClaim()) {
      return { claimed: false, reason: 'engine_quiescing', token: claimToken };
    }
    await store.update(state => {
      result = { claimed: false, reason: 'item_unavailable', token: claimToken };
      if (!shutdownMachine.canClaim()) { result.reason = 'engine_quiescing'; return state; }
      if (state.cycle?.state !== 'running' || state.cycle.runId !== runId) { result.reason = 'cycle_stopped'; return state; }
      if (signal?.aborted) { result.reason = 'aborted'; return state; }
      const item = (state.items || []).find(entry => entry.id === itemId);
      if (!isClaimableInState(item, state)) return state;
      const acc = (state.accounts || []).find(entry =>
        entry.id === accountId &&
        entry.enabled !== false &&
        evaluateAccountUse(state, entry, { nowMs: new Date(clock()).getTime(), requireOwnerEnabled: true }).allowed &&
        !entry.needsOwnerCaptcha &&
        !isCaptchaStatus(entry.status) &&
        !isBannedStatus(entry.status) &&
        !isUnverifiedStatus(entry.status) &&
        entry.status !== 'معزول (3 إخفاقات)' &&
        (entry.failures || 0) < 3
      );
      if (!acc || readAccountCooling(state, acc)?.until > clock().getTime()) {
        result.reason = 'account_unavailable';
        return state;
      }
      if (item.payload?.account && item.payload.account !== accountId) return state;
      if (accountCapacity(state, acc, clock()).remaining <= 0) { result.reason = 'quota_exhausted'; return state; }
      item.state = 'processing';
      item.claimedAt = new Date(clock()).toISOString();
      state.posting ||= {};
      state.posting.publishingAt = item.claimedAt;
      state.posting.nextPostAt = null;
      item.attempt = { phase: 'claimed', token: result.token, runId: state.cycle.runId, accountId, startedAt: item.claimedAt };
      const run = state.telegramUi?.run;
      if (run?.runId === state.cycle.runId && !item.payload?.account && run.accountIds?.includes(accountId)) {
        run.cursor = (run.accountIds.indexOf(accountId) + 1) % run.accountIds.length;
      }
      result.claimed = true;
      result.reason = null;
      return state;
    });
    return result;
  };

  const executeCycle = async run => {
    if (!shutdownMachine.canClaim() || activeCycleStopRequested) return;
    const cycleWaitController = new AbortController();
    activeCycleController = cycleWaitController;
    activeCycleRunId = run.runId;

    const signal = cycleWaitController.signal;
    if (workerPool?.fenced && !workerPool.closed && typeof workerPool.rearm === 'function') {
      await workerPool.rearm({ drain: true, signal });
    }

    const itemIds = new Set(run.itemIds || []);
    const cooling = new Map();
    const coolingStreaks = new Map();
    const runPreDispatchRetries = new Map();
    const runExcludedAccounts = new Map();
    const [initPosting, initAccounts] = typeof store.section === 'function'
      ? await Promise.all([store.section('posting'), store.section('accounts')])
      : await store.load().then(s => [s.posting, s.accounts]);
    if (initPosting?.cooling) {
      const orphanedCoolingIds = [];
      for (const [id, value] of Object.entries(initPosting.cooling)) {
        const initAcc = initAccounts?.find(a => a.id === id);
        const initRev = accountRevision(initAcc);
        if (!initAcc || !value || !Number.isFinite(Number(value.until)) || initRev !== value.revision) {
          orphanedCoolingIds.push(id);
          continue;
        }
        if (Number.isSafeInteger(value.failures) && value.failures > 0) {
          coolingStreaks.set(id, { failures: value.failures, revision: value.revision });
        }
        if (value.until > clock().getTime()) {
          cooling.set(id, value);
        }
      }
      if (orphanedCoolingIds.length > 0 && typeof store.update === 'function') {
        await store.update(s => {
          if (!s.posting?.cooling) return s;
          for (const id of orphanedCoolingIds) {
            const cur = s.posting.cooling[id];
            const acc = s.accounts?.find(a => a.id === id);
            if (!acc || !cur || !Number.isFinite(Number(cur.until)) || accountRevision(acc) !== cur.revision) {
              delete s.posting.cooling[id];
            }
          }
          return s;
        }).catch(() => {});
      }
    }

    const getPrevCoolingFailures = acc => {
      const streak = coolingStreaks.get(acc?.id);
      if (!streak || streak.revision !== accountRevision(acc)) return 0;
      return streak.failures || 0;
    };

    const isRunExcluded = (id, state) => {
      const entry = runExcludedAccounts.get(id);
      if (!entry) return false;
      const rev = accountRevision(state?.accounts?.find(a => a.id === id));
      if (rev !== entry.revision) {
        runExcludedAccounts.delete(id);
        runPreDispatchRetries.delete(id);
        return false;
      }
      return true;
    };

    const recordRunPreDispatchFailure = (acc, { deterministic = false, reason = 'pre_dispatch_retry' } = {}) => {
      if (!acc?.id) return { count: 0, excluded: false };
      const rev = accountRevision(acc);
      const prev = runPreDispatchRetries.get(acc.id);
      const count = (prev && prev.revision === rev ? prev.count : 0) + 1;
      runPreDispatchRetries.set(acc.id, { count, revision: rev });
      const shouldExclude = Boolean(deterministic || count >= MAX_PRE_DISPATCH_RETRIES);
      if (shouldExclude) {
        runExcludedAccounts.set(acc.id, { revision: rev, reason });
      }
      return { count, excluded: shouldExclude };
    };

    const countOtherEligibleAccounts = (state, excludedAccountId, { excludeCooling = false } = {}) => {
      const nowDate = clock();
      const nowMs = nowDate.getTime();
      return (state.accounts || []).filter(a => {
        if (!a || a.id === excludedAccountId || a.enabled === false) return false;
        if (!(run.accountIds || []).includes(a.id)) return false;
        if (isRunExcluded(a.id, state)) return false;
        if (a.needsOwnerCaptcha || isCaptchaStatus(a.status) || isBannedStatus(a.status) ||
            isUnverifiedStatus(a.status) || isAccountInactive(a.status) ||
            a.status === 'معزول (3 إخفاقات)' || (a.failures || 0) >= 3) return false;
        if (!evaluateAccountUse(state, a, { nowMs, requireOwnerEnabled: true }).allowed) return false;
        if (accountCapacity(state, a, nowDate).remaining <= 0) return false;
        if (excludeCooling) {
          const c = cooling.get(a.id);
          if (c && c.until > nowMs && c.revision === accountRevision(a)) return false;
        }
        return true;
      }).length;
    };

    const excluded = state => {
      const nowMs = clock().getTime();
      for (const [id, value] of cooling) {
        const rev = accountRevision(state.accounts?.find(a => a.id === id));
        if (rev !== value.revision || value.until <= nowMs) {
          cooling.delete(id);
          if (rev !== value.revision) coolingStreaks.delete(id);
        }
      }
      for (const [id, streak] of coolingStreaks) {
        if (accountRevision(state.accounts?.find(a => a.id === id)) !== streak.revision) {
          coolingStreaks.delete(id);
        }
      }
      // A concurrent store writer can install a fresh-generation hold mid-cycle.
      // Synchronize the wait map from the same durable snapshot used for selection.
      for (const account of state.accounts || []) {
        const persisted = readAccountCooling(state, account);
        if (persisted?.until > nowMs) cooling.set(account.id, persisted);
        if (Number.isSafeInteger(persisted?.failures) && persisted.failures > 0) {
          coolingStreaks.set(account.id, { failures: persisted.failures, revision: persisted.revision });
        }
      }
      const out = new Set();
      for (const [id, value] of cooling) {
        if (value.until > nowMs) out.add(id);
      }
      for (const id of [...runExcludedAccounts.keys()]) {
        if (isRunExcluded(id, state)) out.add(id);
      }
      return out;
    };

    let settlementPersistenceFailed = false;
    let unsettledRateLimit = null;
    try {
      cycleLoop: while (!signal.aborted && shutdownMachine.canClaim() && !activeCycleStopRequested) {
        let claimedInPass = false;
        let passSnapshot = await store.load();
        if (passSnapshot.cycle?.state !== 'running' || passSnapshot.cycle.runId !== run.runId) break;
        if (passSnapshot.telegramUi?.run?.accountIds) {
          run.accountIds = [...passSnapshot.telegramUi.run.accountIds];
        }
        let protectedTexts = protectedTextKeys(passSnapshot.items || [], passSnapshot);
        let itemsById = new Map((passSnapshot.items || []).map(i => [i.id, i]));
        let snapshotDirty = false;
        let noUnpinnedAccountsThisPass = false;

        const itemIdsList = Array.from(itemIds);
        for (let idx = 0; idx < itemIdsList.length; idx++) {
          if (signal.aborted || !shutdownMachine.canClaim() || activeCycleStopRequested) break cycleLoop;
          const itemId = itemIdsList[idx];

          if (snapshotDirty) {
            passSnapshot = await store.load();
            if (passSnapshot.cycle?.state !== 'running' || passSnapshot.cycle.runId !== run.runId) break cycleLoop;
            if (passSnapshot.telegramUi?.run?.accountIds) {
              run.accountIds = [...passSnapshot.telegramUi.run.accountIds];
            }
            protectedTexts = protectedTextKeys(passSnapshot.items || [], passSnapshot);
            itemsById = new Map((passSnapshot.items || []).map(i => [i.id, i]));
            snapshotDirty = false;
            noUnpinnedAccountsThisPass = false;
          }

          // Wait out nextPostAt BEFORE claiming
          const nextPostMs = Date.parse(passSnapshot.posting?.nextPostAt || '');
          let waitedForNextPost = false;
          while (Number.isFinite(nextPostMs) && clock().getTime() < nextPostMs && !signal.aborted && shutdownMachine.canClaim() && !activeCycleStopRequested) {
            waitedForNextPost = true;
            await sleepFn(Math.min(1000, nextPostMs - clock().getTime()), signal);
          }
          if (signal.aborted || !shutdownMachine.canClaim() || activeCycleStopRequested) break cycleLoop;
          if (waitedForNextPost) {
            passSnapshot = await store.load();
            if (passSnapshot.cycle?.state !== 'running' || passSnapshot.cycle.runId !== run.runId) break cycleLoop;
            if (passSnapshot.telegramUi?.run?.accountIds) {
              run.accountIds = [...passSnapshot.telegramUi.run.accountIds];
            }
            protectedTexts = protectedTextKeys(passSnapshot.items || [], passSnapshot);
            itemsById = new Map((passSnapshot.items || []).map(i => [i.id, i]));
            noUnpinnedAccountsThisPass = false;
          }

          const current = passSnapshot;
          const item = itemsById.get(itemId);
          if (!item) {
            itemIds.delete(itemId);
            continue;
          }
          if (!['pending', 'queued', 'scheduled'].includes(item.state)) {
            if (['published', 'failed', 'cancelled', 'ambiguous', 'quarantined'].includes(item.state)) {
              itemIds.delete(itemId);
            }
            continue;
          }
          if (!isClaimableInState(item, current, protectedTexts)) continue;
          if (!item.payload?.account && noUnpinnedAccountsThisPass) continue;
          const accountId = selectAccount(current, run, item, clock(), excluded(current));
          if (!accountId) {
            if (!item.payload?.account) noUnpinnedAccountsThisPass = true;
            continue;
          }
          const account = (current.accounts || []).find(a => a.id === accountId);
          if (!account) continue;

          const claim = await claimCycleItem({ itemId, accountId, runId: run.runId, signal });
          if (!claim.claimed) {
            if (claim.reason === 'cycle_stopped') break cycleLoop;
            if (['item_unavailable', 'account_unavailable', 'quota_exhausted'].includes(claim.reason)) {
              snapshotDirty = true;
            }
            continue;
          }
          claimedInPass = true;
          snapshotDirty = true;

          const dispatchGuard = shutdownMachine.registerInFlightDispatch({
            itemId: item.id,
            accountId,
            attemptToken: claim.token,
            postDispatch: false
          });
          let dispatchEntered = false;
          let workerLease = null;
          let adapter = null;
          let session = null;
          let route = null;
          let poisonedWorker = false;
          let halt = false;
          let preDispatchFailed = false;
          let itemPreDispatchRetries = item.preDispatchRetries || 0;

          try {
            const weightedLen = computeWeightedTweetLength(item.payload?.text || '');
            if (weightedLen > MAX_WEIGHTED_TWEET_CHARS) {
              const rejectedAt = new Date(clock()).toISOString();
              await store.update(s => {
                const i = (s.items || []).find(x => x.id === itemId);
                if (i?.state === 'processing' && i.attempt?.token === claim.token) {
                  archiveAttemptRecord(i, { failedAt: rejectedAt, outcomeState: 'failed', reason: 'tweet_text_too_long' });
                  delete i.attempt;
                  i.state = 'cancelled';
                  i.reason = 'tweet_text_too_long';
                  i.failureDiagnostic = buildFailureDiagnostic({
                    observedAt: rejectedAt,
                    dispatchEntered: false,
                    result: {
                      rejectionReason: 'tweet_text_too_long',
                      xResponseKind: 'pre_dispatch_validation',
                      xErrorCode: 186,
                      xErrorMessage: `Tweet text weighted length (${weightedLen}) exceeds ${MAX_WEIGHTED_TWEET_CHARS} limit`
                    }
                  });
                  if (s.posting) s.posting.publishingAt = null;
                }
                return s;
              });
              continue;
            }

            const publishMode = current.settings?.publishMode || 'direct_x';
            if (publishMode === 'dry_run') {
              await store.update(s => {
                const i = (s.items || []).find(x => x.id === itemId);
                if (i?.state === 'processing' && i.attempt?.token === claim.token) {
                  i.state = 'pending';
                  delete i.attempt;
                  if (s.posting) s.posting.publishingAt = null;
                }
                return s;
              });
              halt = true;
              break;
            }

            if (workerPool) {
              await workerPool.getOrOpenWorker({ account, state: current, signal });
              workerLease = await workerPool.borrow(accountId, { signal, expectedRevision: workerPool.accountRevision?.(account) });
              adapter = workerLease.adapter;
              session = workerLease.session;
              route = workerLease.route;
            } else {
              route = typeof vpnSlots?.acquireRoute === 'function'
                ? await vpnSlots.acquireRoute(accountId, { signal })
                : await vpnSlots?.ensure?.(accountId, { signal });
              adapter = makePublishAdapter();
              session = await adapter.open({ account, proxy: route?.proxy, signal });
            }

            if (!session?.identity?.authenticated) {
              poisonedWorker = true;
              const identSnap = await store.load();
              const otherActiveCount = countOtherEligibleAccounts(identSnap, accountId, { excludeCooling: true });
              const updatedAcc = await persistAccountObservation(accountId, session?.identity || { accountFailure: 'auth_session_unverified' }, { expectedAccount: account, otherActiveCount });
              const identErr = session?.identity || { reason: 'unauthenticated' };
              const isIdentRateLimit = isRateLimitSignal(identErr);
              let identCoolingEntry = null;
              if (isIdentRateLimit) {
                identCoolingEntry = computeRateLimitCoolingEntry({
                  account,
                  res: identErr,
                  prevFailures: getPrevCoolingFailures(account),
                  nowMs: clock().getTime()
                });
              } else if (!updatedAcc || (!updatedAcc.needsOwnerCaptcha && !isBannedStatus(updatedAcc.status) && !isUnverifiedStatus(updatedAcc.status))) {
                const prevF = getPrevCoolingFailures(account);
                const failures = prevF + 1;
                const delayMs = Math.min(300_000, 30_000 * (2 ** Math.min(failures - 1, 4)));
                identCoolingEntry = { failures, until: clock().getTime() + delayMs, revision: accountRevision(account), retryAfterMs: delayMs };
                recordRunPreDispatchFailure(account, {
                  deterministic: isDeterministicUnhealthyVpnError(identErr),
                  reason: identErr.reason || 'unauthenticated'
                });
              }
              await store.update(s => {
                const i = (s.items || []).find(x => x.id === itemId);
                if (i?.state === 'processing' && i.attempt?.token === claim.token) {
                  const pre = recoverPreDispatchItem(s, i, { maxRetries: MAX_PRE_DISPATCH_RETRIES, reason: session?.identity?.reason || 'unauthenticated', at: clock() });
                  if (!pre.recovered) {
                    i.state = 'ambiguous';
                    i.requeueApproved = false;
                    delete i.attempt;
                  } else if (pre.exhausted) {
                    itemPreDispatchRetries = pre.preDispatchRetries || MAX_PRE_DISPATCH_RETRIES;
                    preDispatchFailed = true;
                  }
                  i.failureDiagnostic = buildFailureDiagnostic({
                    observedAt: new Date(clock()).toISOString(),
                    dispatchEntered: false,
                    result: identErr,
                    defaultKind: 'identity_unverified'
                  });
                  if (identCoolingEntry) {
                    s.posting ||= {};
                    s.posting.cooling ||= {};
                    s.posting.cooling[accountId] = identCoolingEntry;
                  } else if (updatedAcc && (updatedAcc.needsOwnerCaptcha || isBannedStatus(updatedAcc.status) || isUnverifiedStatus(updatedAcc.status))) {
                    if (s.posting?.cooling) delete s.posting.cooling[accountId];
                  }
                  if (s.posting) s.posting.publishingAt = null;
                }
                return s;
              });
              if (preDispatchFailed && itemPreDispatchRetries >= MAX_PRE_DISPATCH_RETRIES) {
                itemIds.delete(itemId);
              }
              if (identCoolingEntry) {
                cooling.set(accountId, identCoolingEntry);
                coolingStreaks.set(accountId, { failures: identCoolingEntry.failures, revision: identCoolingEntry.revision });
              } else if (updatedAcc && (updatedAcc.needsOwnerCaptcha || isBannedStatus(updatedAcc.status) || isUnverifiedStatus(updatedAcc.status))) {
                cooling.delete(accountId);
                coolingStreaks.delete(accountId);
                const postSnap = await store.load();
                if (countOtherEligibleAccounts(postSnap, accountId, { excludeCooling: false }) === 0) halt = true;
              }
              continue;
            }

            const onDispatch = async ({ accountId: reportedAccountId } = {}) => {
              if (!shutdownMachine.canClaim() && !activeCycleRunId) {
                throw Object.assign(new Error('Dispatch not admitted: engine quiescing'), { code: 'DISPATCH_REJECTED' });
              }
              if (reportedAccountId != null && reportedAccountId !== accountId) {
                throw Object.assign(new Error('Dispatch not admitted: account mismatch'), { code: 'DISPATCH_REJECTED' });
              }
              let admitted = false;
              await store.update(s => {
                admitted = false;
                if (shutdownMachine.isStopping() || signal.aborted || activeCycleStopRequested) return s;
                const i = (s.items || []).find(x => x.id === itemId);
                const a = (s.accounts || []).find(x =>
                  x.id === accountId && x.enabled !== false && !x.needsOwnerCaptcha &&
                  !isCaptchaStatus(x.status) && !isBannedStatus(x.status) && !isUnverifiedStatus(x.status) &&
                  !isAccountInactive(x.status) && evaluateAccountUse(s, x, { nowMs: clock().getTime(), requireOwnerEnabled: true }).allowed
                );
                const now = clock();
                if (a && s.cycle?.state === 'running' && s.cycle.runId === run.runId &&
                    i?.state === 'processing' && i.attempt?.phase === 'claimed' && i.attempt?.token === claim.token &&
                    accountRevision(a) === accountRevision(account) && !(readAccountCooling(s, a)?.until > now.getTime()) &&
                    accountCapacity(s, a, now).remaining > 0) {
                  i.attempt.phase = 'dispatching';
                  i.attempt.dispatchStartedAt = now.toISOString();
                  i.attempt.dispatchRevision = dispatchRevision(a);
                  admitted = true;
                }
                return s;
              });
              if (!admitted) throw Object.assign(new Error('Dispatch not admitted: DISPATCH_REJECTED'), { code: 'DISPATCH_REJECTED' });
              dispatchEntered = true;
              dispatchGuard.markPostDispatch();
              return true;
            };

            const directPayload = { ...item.payload };
            delete directPayload.account;
            if (!directPayload.media || (typeof directPayload.media === 'string' && !directPayload.media.trim())) delete directPayload.media;

            const result = publishMode === 'owner_assisted'
              ? buildOwnerAssistedIntent({ item, account })
              : await (typeof workerLease?.publish === 'function'
                ? workerLease.publish({ payload: directPayload, confirmPublish: true, signal, onDispatch })
                : adapter.publish({ session, payload: directPayload, confirmPublish: true, signal, onDispatch }));

            const rateLimitedResult = isRateLimitSignal(result);
            const isolatedResult = isAccountIsolationSignal(result);
            if (rateLimitedResult || isolatedResult || result?.ambiguous || result?.reason === 'worker_poisoned' || session?.poisoned || session?.dead || session?.closed) {
              poisonedWorker = true;
            }
            if (result.published && !dispatchEntered) {
              throw Object.assign(new Error('Missing dispatch fence'), { code: 'DISPATCH_FENCE_MISSING' });
            }

            let newState = classifyPublishOutcome(result, dispatchEntered);
            const settledAt = new Date(clock()).toISOString();
            const settlementForensicId = `settlement:${claim.token}`;
            let pendingCoolingEntry = null;
            let preDispatchNeedsRunCount = false;
            let settlementConfirmed = false;
            const settlementAttempts = 4;
            const writeForensicOutcome = (s, eventType, details) => {
              const failure = eventType !== 'post_success';
              forensicLogger?.enqueue?.(s, {
                id: settlementForensicId, eventType, accountId, username: account.username,
                slot: session?.slot, port: session?.port, containerName: session?.containerName,
                subnet: session?.exitIp ? normalizeSubnet(session.exitIp) : null, exitIp: session?.exitIp,
                ...(failure ? {
                  xErrorCode: result.xErrorCode ?? null,
                  xErrorMessage: result.xErrorMessage || result.rawError || result.reason || null,
                  httpStatus: Number.isInteger(result.httpStatus) ? result.httpStatus : null
                } : {}),
                details: { itemId: item.id, ...details }
              });
            };
            const makeRateLimitHold = () => computeRateLimitCoolingEntry({
              account, res: result, prevFailures: getPrevCoolingFailures(account), nowMs: clock().getTime()
            });

            // Retry only the fenced DB transaction, never the X request.
            for (let attemptIdx = 1; attemptIdx <= settlementAttempts; attemptIdx++) {
              try {
                pendingCoolingEntry = null;
                preDispatchNeedsRunCount = false;
                preDispatchFailed = false;
                settlementConfirmed = false;
                await store.update(s => {
                  const i = (s.items || []).find(x => x.id === item.id);
                  if (!i || i.state !== 'processing' || i.attempt?.token !== claim.token) {
                    if (isQuarantinedDispatch(i, claim.token)) {
                      // The shutdown owner keeps its quarantine. Attach the late
                      // observation once, without upgrading the outcome or quota.
                      if (!i.archivedAttempt.lateReturnedSettlement) {
                        i.failureDiagnostic = buildFailureDiagnostic({ observedAt: settledAt, dispatchEntered: true, result });
                        if (rateLimitedResult) mergeSettlementCooling(s, accountId, makeRateLimitHold());
                        writeForensicOutcome(s, 'post_ambiguous', {
                          reason: i.reason, observedOutcome: newState, observedReason: result.reason || null
                        });
                        markArchivedDispatch(i, 'lateReturnedSettlement', true);
                      }
                      return s;
                    }
                    // Token/state alone also match recovery archives. Require the
                    // receipt written inside our outcome-and-quota transaction.
                    const preDispatchExhausted = newState === 'pending' && i?.state === 'failed' && i.reason === 'pre_dispatch_retry_limit_exceeded';
                    if (i?.archivedAttempt?.token === claim.token && i.archivedAttempt.returnedSettlement === true && (i.state === newState || preDispatchExhausted)) {
                      settlementConfirmed = true;
                      const recoveredPreDispatch = newState === 'pending' && (i.archivedAttempt.preDispatchRetry === true || preDispatchExhausted);
                      const live = (s.accounts || []).find(a => a.id === accountId);
                      pendingCoolingEntry = readAccountCooling(s, live);
                      if (recoveredPreDispatch) {
                        preDispatchFailed = true;
                        itemPreDispatchRetries = i.preDispatchRetries || 0;
                        preDispatchNeedsRunCount = !rateLimitedResult && !isolatedResult && !signal.aborted && !shutdownMachine.isStopping();
                      }
                    }
                    return s;
                  }
                  settlementConfirmed = true;
                  const isPostDispatch = dispatchEntered || !isProvenPreDispatch(i);
                  if (isPostDispatch && !['published', 'failed'].includes(newState)) {
                    newState = 'ambiguous';
                  }
                  s.posting ||= {};
                  s.posting.publishingAt = null;
                  if (!isPostDispatch && newState === 'pending') {
                    if ((shutdownMachine.isStopping() || signal.aborted) &&
                        (result.reason === 'stopped' || /DISPATCH_REJECTED|stopped/i.test(String(result.rawError || '')))) {
                      archiveAttemptRecord(i, { failedAt: settledAt, outcomeState: 'failed', reason: 'stopped', returnedSettlement: true });
                      i.state = 'pending';
                      delete i.attempt;
                      delete i.claimedAt;
                      moveItemToQueueTail(s, i.id);
                      return s;
                    }
                    const pre = recoverPreDispatchItem(s, i, {
                      maxRetries: MAX_PRE_DISPATCH_RETRIES,
                      reason: result.reason || 'pre_dispatch_retry',
                      at: clock()
                    });
                    if (pre.archivedAttempt) markArchivedDispatch(i, 'returnedSettlement', true);
                    i.failureDiagnostic = buildFailureDiagnostic({ observedAt: settledAt, dispatchEntered: false, result });
                    itemPreDispatchRetries = pre.preDispatchRetries || i.preDispatchRetries || 0;
                    preDispatchFailed = true;
                    if (rateLimitedResult) {
                      pendingCoolingEntry = mergeSettlementCooling(s, accountId, makeRateLimitHold());
                    } else if (!isolatedResult && !signal.aborted && !shutdownMachine.isStopping()) {
                      const prevF = getPrevCoolingFailures(account);
                      const failures = prevF + 1;
                      const delayMs = Math.min(300_000, 30_000 * (2 ** Math.min(failures - 1, 4)));
                      pendingCoolingEntry = mergeSettlementCooling(s, accountId, {
                        failures, until: clock().getTime() + delayMs, revision: accountRevision(account), retryAfterMs: delayMs
                      });
                      preDispatchNeedsRunCount = pendingCoolingEntry?.revision === accountRevision(account);
                    }
                    return s;
                  }
                  archiveAttemptRecord(i, {
                    settledAt, returnedSettlement: true,
                    outcomeState: newState === 'published' ? 'published' : (newState === 'ambiguous' ? 'ambiguous' : 'failed')
                  });
                  delete i.attempt;
                  i.state = newState;
                  i.outcome = newState;
                  i.reason = result.reason || null;
                  if (newState === 'ambiguous') i.requeueApproved = false;
                  if (['published', 'ambiguous'].includes(newState)) {
                    i.accountId = accountId;
                    i.accountUsername = account.username;
                    const minSeconds = Number.isSafeInteger(s.settings?.delayMinSeconds) ? s.settings.delayMinSeconds : 15;
                    const maxSeconds = Number.isSafeInteger(s.settings?.delayMaxSeconds) ? Math.max(minSeconds, s.settings.delayMaxSeconds) : minSeconds;
                    const delaySeconds = Math.max(15, randomInt(minSeconds, maxSeconds + 1));
                    s.posting.nextPostAt = new Date(new Date(settledAt).getTime() + delaySeconds * 1000).toISOString();
                  }
                  if (newState === 'published') {
                    i.publishedAt = settledAt;
                    i.url = result.url;
                    if (result.tweetId != null) i.tweetId = String(result.tweetId);
                    delete i.failureDiagnostic;
                    const liveAcc = (s.accounts || []).find(a => a.id === accountId);
                    const currentCooling = readAccountCooling(s, liveAcc);
                    // Dispatch admission excluded active holds. A still-active
                    // durable hold now belongs to a newer observation, even if
                    // credentials/generation stayed the same across the retry.
                    if (currentCooling?.until > Date.parse(settledAt)) {
                      pendingCoolingEntry = currentCooling;
                    } else if (liveAcc && accountRevision(liveAcc) === accountRevision(account)) {
                      if (s.posting?.cooling) delete s.posting.cooling[accountId];
                      liveAcc.failures = 0;
                    } else {
                      pendingCoolingEntry = currentCooling;
                    }
                    s.posting.quota ||= {};
                    const day = riyadhDay(new Date(settledAt));
                    s.posting.quota[day] ||= {};
                    s.posting.quota[day][accountId] = (s.posting.quota[day][accountId] || 0) + 1;
                    writeForensicOutcome(s, 'post_success', { url: result.url, tweetId: result.tweetId ?? null });
                    recordRunAttemptOutcome(s, { runId: run.runId, accountId, itemId: item.id, attemptToken: claim.token, outcome: 'succeeded', at: new Date(settledAt) });
                  } else {
                    i.failureDiagnostic = buildFailureDiagnostic({ observedAt: settledAt, dispatchEntered: isPostDispatch, result });
                    if (rateLimitedResult) {
                      pendingCoolingEntry = mergeSettlementCooling(s, accountId, makeRateLimitHold());
                    }
                    writeForensicOutcome(s, newState === 'ambiguous' ? 'post_ambiguous' : 'post_failure', { reason: result.reason || null });
                    recordUnsuccessfulAttempt(s, { accountId, outcome: newState === 'ambiguous' ? 'ambiguous' : 'failed', runId: run.runId, itemId: item.id, attemptToken: claim.token, at: clock() });
                  }
                  return s;
                });
                break;
              } catch (settleErr) {
                if (attemptIdx < settlementAttempts && isTransientSettlementError(settleErr)) {
                  await sleepFn(25 * (2 ** (attemptIdx - 1)), null);
                  continue;
                }
                // Do not turn a persistence failure into a transport error or
                // admit more work without the outcome and any restriction saved.
                settlementPersistenceFailed = true;
                if (rateLimitedResult) {
                  unsettledRateLimit = { itemId, token: claim.token, accountId, entry: makeRateLimitHold() };
                  unpersistedCooldownUntil = unsettledRateLimit.entry.until;
                }
                logStructured(logger, {
                  level: 'error', component: 'engine_main', event: 'settlement_persistence_error',
                  runId: run.runId, queueItemId: itemId, operation: 'settle_dispatch',
                  errorCode: extractErrorCode(settleErr), retryCount: attemptIdx - 1
                });
                break cycleLoop;
              }
            }
            // Delivery failures never enter the publish/retry decision path.
            void forensicOutboxPump?.kick?.();
            if (!settlementConfirmed) continue;

            if (pendingCoolingEntry) {
              cooling.set(accountId, pendingCoolingEntry);
              coolingStreaks.set(accountId, { failures: pendingCoolingEntry.failures, revision: pendingCoolingEntry.revision });
              if (preDispatchNeedsRunCount && pendingCoolingEntry.revision === accountRevision(account)) {
                recordRunPreDispatchFailure(account, {
                  deterministic: isDeterministicUnhealthyVpnError(result),
                  reason: result?.reason || 'pre_dispatch_retry'
                });
              }
            } else if (newState === 'published') {
              cooling.delete(accountId);
              coolingStreaks.delete(accountId);
              runPreDispatchRetries.delete(accountId);
              runExcludedAccounts.delete(accountId);
            }

            if (newState === 'published' && onPostPersisted) {
              await onPostPersisted({ itemId: item.id, accountId, publishedAt: settledAt, url: result.url });
            }
            if (isolatedResult) {
              const postCheckSnap = await store.load();
              const otherActiveCount = countOtherEligibleAccounts(postCheckSnap, accountId, { excludeCooling: true });
              const updatedAcc = await persistAccountObservation(accountId, result, { expectedAccount: account, source: 'x-session', otherActiveCount });
              if (updatedAcc && (updatedAcc.needsOwnerCaptcha || isBannedStatus(updatedAcc.status) || isUnverifiedStatus(updatedAcc.status))) {
                cooling.delete(accountId);
                coolingStreaks.delete(accountId);
                await store.update(s => {
                  if (s.posting?.cooling) delete s.posting.cooling[accountId];
                  return s;
                }).catch(() => {});
                const afterIsolationSnap = await store.load();
                if (countOtherEligibleAccounts(afterIsolationSnap, accountId, { excludeCooling: false }) === 0) {
                  halt = true;
                }
              }
            }
            if (newState === 'published' && run.stopAfterSuccess) {
              halt = true;
            }
          } catch (err) {
            if (err?.code === 'DIRECT_X_CLEANUP_UNVERIFIED' || session?.dead || session?.poisoned) poisonedWorker = true;
            const isRateLimitErr = isRateLimitSignal(err);
            const isContention = isPoolContentionError(err);
            const isDeterministicVpn = isDeterministicUnhealthyVpnError(err);
            const isVpnFailure = isVpnRouteError(err);
            const isIsolatedErr = isAccountIsolationSignal(err);
            const retryAfterSeconds = Number(err?.retryAfterSeconds || err?.readDiagnostic?.retryAfterSeconds || 0);
            const retryAfterMs = (err?.httpStatus === 429 || err?.readDiagnostic?.httpStatus === 429 || retryAfterSeconds > 0)
              ? Math.min(900_000, Math.max(60_000, (retryAfterSeconds || 60) * 1000))
              : 0;
            const isCoolingError = isRateLimitErr || retryAfterMs > 0 || isNonPenalizingPreDispatchError(err, { signal });
            let catchCoolingEntry = null;
            let catchPreDispatchCountable = false;
            let catchPreDispatch = false;
            let catchSettlementConfirmed = false;
            const observedAt = new Date(clock()).toISOString();
            const settlementForensicId = `settlement:${claim.token}`;
            const settlementAttempts = 4;
            const writeCatchForensicOutcome = (s, eventType, details) => {
              const errMsg = err?.xErrorMessage || err?.rawError || err?.reason || err?.message || err?.code || null;
              forensicLogger?.enqueue?.(s, {
                id: settlementForensicId,
                eventType,
                accountId,
                username: account.username,
                slot: session?.slot,
                port: session?.port,
                containerName: session?.containerName,
                subnet: session?.exitIp ? normalizeSubnet(session.exitIp) : null,
                exitIp: session?.exitIp,
                xErrorCode: err?.xErrorCode ?? (err?.code ?? null),
                xErrorMessage: errMsg ? sanitizeError(errMsg).slice(0, 512) : null,
                httpStatus: Number.isInteger(err?.httpStatus)
                  ? err.httpStatus
                  : (Number.isInteger(err?.readDiagnostic?.httpStatus) ? err.readDiagnostic.httpStatus : null),
                details: { itemId: item.id, ...details }
              });
            };
            const makeCatchRateLimitHold = () => computeRateLimitCoolingEntry({
              account,
              res: err,
              prevFailures: getPrevCoolingFailures(account),
              nowMs: clock().getTime()
            });

            // Retry only the fenced DB settlement transaction, never the X request.
            for (let attemptIdx = 1; attemptIdx <= settlementAttempts; attemptIdx++) {
              try {
                catchCoolingEntry = null;
                catchPreDispatchCountable = false;
                catchPreDispatch = false;
                preDispatchFailed = false;
                catchSettlementConfirmed = false;
                await store.update(s => {
                  const i = (s.items || []).find(x => x.id === item.id);
                  if (!i || i.state !== 'processing' || i.attempt?.token !== claim.token) {
                    if (isQuarantinedDispatch(i, claim.token)) {
                      // The shutdown owner keeps its quarantine. Attach the late
                      // throw observation once without overwriting quarantine state.
                      if (!i.archivedAttempt.lateReturnedSettlement) {
                        i.failureDiagnostic = buildFailureDiagnostic({
                          observedAt,
                          dispatchEntered: true,
                          err,
                          defaultKind: isVpnFailure ? 'vpn_route_error' : 'exception'
                        });
                        if (isRateLimitErr) mergeSettlementCooling(s, accountId, makeCatchRateLimitHold());
                        writeCatchForensicOutcome(s, 'post_ambiguous', {
                          reason: i.reason,
                          observedOutcome: 'ambiguous',
                          observedReason: err?.code || 'post_dispatch_error'
                        });
                        markArchivedDispatch(i, 'lateReturnedSettlement', true);
                      }
                      return s;
                    }
                    // Idempotency receipt for lost-COMMIT-reply retries.
                    const preDispatchExhausted = !dispatchEntered && i?.state === 'failed' && i.reason === 'pre_dispatch_retry_limit_exceeded';
                    const expectedStateMatch = dispatchEntered
                      ? i?.state === 'ambiguous'
                      : (i?.state === 'pending' || preDispatchExhausted || i?.state === 'ambiguous');
                    if (i?.archivedAttempt?.token === claim.token && i.archivedAttempt.returnedSettlement === true && expectedStateMatch) {
                      catchSettlementConfirmed = true;
                      const live = (s.accounts || []).find(a => a.id === accountId);
                      catchCoolingEntry = readAccountCooling(s, live);
                      catchPreDispatch = !dispatchEntered && i.state !== 'ambiguous';
                      if (catchPreDispatch) {
                        itemPreDispatchRetries = i.preDispatchRetries || 0;
                        if (preDispatchExhausted || i.preDispatchRetries > 0) preDispatchFailed = true;
                        catchPreDispatchCountable = !isRateLimitErr && !isIsolatedErr && !isContention && !signal.aborted && !shutdownMachine.isStopping() &&
                          catchCoolingEntry?.revision === accountRevision(account);
                      }
                    }
                    return s;
                  }
                  catchSettlementConfirmed = true;
                  const isPostDispatch = dispatchEntered || !isProvenPreDispatch(i);
                  catchPreDispatch = !isPostDispatch;
                  i.failureDiagnostic = buildFailureDiagnostic({
                    observedAt,
                    dispatchEntered: isPostDispatch,
                    err,
                    defaultKind: isVpnFailure ? 'vpn_route_error' : 'exception'
                  });
                  if (!isPostDispatch) {
                    if (isVpnFailure && !signal.aborted && !shutdownMachine.isStopping()) {
                      const diag = formatRouteDiagnostic(err, s.vpnSlots?.[accountId]);
                      applyVpnAccountCheck(s, accountId, { healthy: false, ...diag }, {
                        checkedAt: observedAt,
                        source: 'engine-dispatch'
                      });
                    }
                    if (isNonPenalizingPreDispatchError(err, { signal })) {
                      const recordRetry = !signal.aborted && !shutdownMachine.isStopping() && !isContention;
                      archiveAttemptRecord(i, {
                        failedAt: observedAt,
                        outcomeState: 'failed',
                        returnedSettlement: true,
                        ...(recordRetry ? { preDispatchRetry: true } : {}),
                        reason: err?.code || 'pre_dispatch_abort'
                      });
                      i.state = 'pending';
                      delete i.attempt;
                      delete i.claimedAt;
                      moveItemToQueueTail(s, i.id);
                      if (recordRetry) {
                        recordUnsuccessfulAttempt(s, {
                          accountId,
                          outcome: 'failed',
                          runId: run.runId,
                          itemId: item.id,
                          attemptToken: claim.token,
                          at: clock(),
                          preDispatchRetry: true
                        });
                      }
                    } else {
                      const pre = recoverPreDispatchItem(s, i, { maxRetries: MAX_PRE_DISPATCH_RETRIES, reason: err?.code || 'pre_dispatch_error', at: clock() });
                      if (pre.archivedAttempt) markArchivedDispatch(i, 'returnedSettlement', true);
                      itemPreDispatchRetries = pre.preDispatchRetries || i.preDispatchRetries || 0;
                      preDispatchFailed = true;
                    }
                  } else {
                    archiveAttemptRecord(i, {
                      failedAt: observedAt,
                      settledAt: observedAt,
                      returnedSettlement: true,
                      outcomeState: 'ambiguous',
                      reason: err?.code || 'post_dispatch_error'
                    });
                    i.state = 'ambiguous';
                    i.outcome = 'ambiguous';
                    i.requeueApproved = false;
                    i.reason = err?.code || 'post_dispatch_error';
                    i.accountId = accountId;
                    i.accountUsername = account.username;
                    const minSeconds = Number.isSafeInteger(s.settings?.delayMinSeconds) ? s.settings.delayMinSeconds : 15;
                    const maxSeconds = Number.isSafeInteger(s.settings?.delayMaxSeconds) ? Math.max(minSeconds, s.settings.delayMaxSeconds) : minSeconds;
                    const delaySeconds = Math.max(15, randomInt(minSeconds, maxSeconds + 1));
                    s.posting ||= {};
                    s.posting.nextPostAt = new Date(clock().getTime() + delaySeconds * 1000).toISOString();
                    delete i.attempt;
                    delete i.claimedAt;
                    writeCatchForensicOutcome(s, 'post_ambiguous', { reason: err?.code || 'post_dispatch_error' });
                    recordUnsuccessfulAttempt(s, { accountId, outcome: 'ambiguous', runId: run.runId, itemId: item.id, attemptToken: claim.token, at: clock() });
                  }
                  if (isRateLimitErr && (isPostDispatch || (!signal.aborted && !shutdownMachine.isStopping() && !isIsolatedErr))) {
                    catchCoolingEntry = mergeSettlementCooling(s, accountId, makeCatchRateLimitHold());
                  } else if (!signal.aborted && !shutdownMachine.isStopping() && !isIsolatedErr && (isCoolingError || catchPreDispatch)) {
                    const failures = getPrevCoolingFailures(account) + 1;
                    const delayMs = Math.max(retryAfterMs, Math.min(300_000, 30_000 * (2 ** Math.min(failures - 1, 4))));
                    catchCoolingEntry = mergeSettlementCooling(s, accountId, {
                      failures,
                      until: clock().getTime() + delayMs,
                      revision: accountRevision(account),
                      retryAfterMs: delayMs
                    });
                    if (catchPreDispatch && !isContention && catchCoolingEntry?.revision === accountRevision(account)) {
                      catchPreDispatchCountable = true;
                    }
                  }
                  if (s.posting) s.posting.publishingAt = null;
                  return s;
                });
                break;
              } catch (settleErr) {
                if (attemptIdx < settlementAttempts && isTransientSettlementError(settleErr)) {
                  await sleepFn(25 * (2 ** (attemptIdx - 1)), null);
                  continue;
                }
                settlementPersistenceFailed = true;
                if (isRateLimitErr) {
                  unsettledRateLimit = { itemId, token: claim.token, accountId, entry: makeCatchRateLimitHold() };
                  unpersistedCooldownUntil = unsettledRateLimit.entry.until;
                }
                logStructured(logger, {
                  level: 'error',
                  component: 'engine_main',
                  event: 'settlement_persistence_error',
                  runId: run.runId,
                  queueItemId: itemId,
                  operation: 'settle_dispatch_throw',
                  errorCode: extractErrorCode(settleErr),
                  retryCount: attemptIdx - 1
                });
                break cycleLoop;
              }
            }
            void forensicOutboxPump?.kick?.();
            if (!catchSettlementConfirmed) continue;

            if (catchCoolingEntry) {
              cooling.set(accountId, catchCoolingEntry);
              coolingStreaks.set(accountId, { failures: catchCoolingEntry.failures, revision: catchCoolingEntry.revision });
            }
            if (catchPreDispatchCountable && !signal.aborted && !shutdownMachine.isStopping()) {
              recordRunPreDispatchFailure(account, {
                deterministic: isDeterministicVpn,
                reason: err?.code || err?.reason || 'pre_dispatch_error'
              });
            }
            if (isIsolatedErr && !signal.aborted && !shutdownMachine.isStopping()) {
              poisonedWorker = true;
              const postCheckSnap = await store.load();
              const otherActiveCount = countOtherEligibleAccounts(postCheckSnap, accountId, { excludeCooling: true });
              const updatedAcc = await persistAccountObservation(accountId, err, { expectedAccount: account, source: 'x-session', otherActiveCount });
              if (updatedAcc && (updatedAcc.needsOwnerCaptcha || isBannedStatus(updatedAcc.status) || isUnverifiedStatus(updatedAcc.status))) {
                cooling.delete(accountId);
                coolingStreaks.delete(accountId);
                await store.update(s => {
                  if (s.posting?.cooling) delete s.posting.cooling[accountId];
                  return s;
                }).catch(() => {});
                const afterIsolationSnap = await store.load();
                if (countOtherEligibleAccounts(afterIsolationSnap, accountId, { excludeCooling: false }) === 0) {
                  halt = true;
                }
              }
            }
          } finally {
            dispatchGuard.release();
            if (workerLease) {
              try {
                if (poisonedWorker || session?.dead || session?.poisoned || session?.closed) {
                  await (workerLease.retire ? workerLease.retire() : workerPool.drain(accountId));
                } else {
                  await workerLease.release();
                }
              } catch {}
            } else if (adapter && session) {
              await adapter.close({ session, timeoutMs: closeTimeoutMs }).catch(() => {});
              try { route?.release?.(); } catch {}
            }
          }

          if (preDispatchFailed && itemPreDispatchRetries >= MAX_PRE_DISPATCH_RETRIES) {
            itemIds.delete(itemId);
          }
          if (halt || signal.aborted || !shutdownMachine.canClaim() || activeCycleStopRequested) break cycleLoop;
        }

        const next = await store.load();
        if (signal.aborted || !shutdownMachine.canClaim() || activeCycleStopRequested || next.cycle?.state !== 'running' || next.cycle.runId !== run.runId) break;
        const nextProtectedTexts = protectedTextKeys(next.items || [], next);
        const remaining = (next.items || []).filter(i => itemIds.has(i.id) && isClaimableInState(i, next, nextProtectedTexts));
        if (!remaining.length) break;
        if (!claimedInPass) {
          const activeExclusions = excluded(next);
          const nowDate = clock();
          const nowMs = nowDate.getTime();
          const targetIds = new Set();
          for (const remItem of remaining) {
            if (remItem.payload?.account) targetIds.add(remItem.payload.account);
            else {
              for (const id of run.accountIds || []) targetIds.add(id);
            }
          }
          const activeCoolingIds = [...cooling.entries()]
            .filter(([id, v]) => v.until > nowMs && !isRunExcluded(id, next) && targetIds.has(id))
            .map(([id]) => id);
          const anyWaitingOnCooling = activeCoolingIds.some(id => {
            const acc = (next.accounts || []).find(a => a.id === id);
            return acc && acc.enabled !== false && !acc.needsOwnerCaptcha &&
              !isCaptchaStatus(acc.status) && !isBannedStatus(acc.status) &&
              !isUnverifiedStatus(acc.status) && !isAccountInactive(acc.status) &&
              acc.status !== 'معزول (3 إخفاقات)' && (acc.failures || 0) < 3 &&
              evaluateAccountUse(next, acc, { nowMs, requireOwnerEnabled: true }).allowed &&
              accountCapacity(next, acc, nowDate).remaining > 0;
          });
          if (!anyWaitingOnCooling) {
            const servable = remaining.some(i => selectAccount(next, run, i, nowDate, activeExclusions) !== null);
            if (!servable) {
              const allDefinitelyUnavailable = targetIds.size === 0 || [...targetIds].every(id => {
                if (isRunExcluded(id, next)) return true;
                const acc = (next.accounts || []).find(a => a.id === id);
                return !acc || acc.enabled === false || acc.needsOwnerCaptcha ||
                  isCaptchaStatus(acc.status) || isBannedStatus(acc.status) ||
                  isUnverifiedStatus(acc.status) || isAccountInactive(acc.status) ||
                  acc.status === 'معزول (3 إخفاقات)' || (acc.failures || 0) >= 3 ||
                  !evaluateAccountUse(next, acc, { nowMs, requireOwnerEnabled: true }).allowed ||
                  accountCapacity(next, acc, nowDate).remaining <= 0;
              });
              if (allDefinitelyUnavailable) break;
            }
          }
          const coolingWaits = [...cooling.entries()]
            .filter(([id, v]) => v.until > nowMs && !isRunExcluded(id, next))
            .map(([, v]) => v.until - nowMs);
          const waitMs = coolingWaits.length ? Math.min(1000, Math.min(...coolingWaits)) : 500;
          await sleepFn(waitMs, signal);
        }
      }

      // During service drain we may still persist a known restriction, but
      // the shutdown coordinator owns the cycle transition and report.
      if (!shutdownMachine.isStopping() || unsettledRateLimit) {
        await store.update(s => {
          // Operator Stop may clear the cycle first. The dispatch token and
          // account generation, not the cycle's running flag, own this hold.
          if (unsettledRateLimit) {
            const { itemId, token, accountId, entry } = unsettledRateLimit;
            const i = (s.items || []).find(x => x.id === itemId);
            if ((i?.state === 'processing' && i.attempt?.token === token) || isQuarantinedDispatch(i, token)) {
              mergeSettlementCooling(s, accountId, entry);
            }
          }
          if (!shutdownMachine.isStopping() && s.cycle?.state === 'running' && s.cycle.runId === run.runId) {
            s.telegramUi ||= {};
            s.telegramUi.pendingReport = { ...structuredClone(s.telegramUi.run || run), endedAt: new Date(clock()).toISOString() };
            s.cycle = {
              ...s.cycle, state: 'stopped', runId: null, updatedAt: new Date(clock()).toISOString(),
              ...(settlementPersistenceFailed ? { reason: 'settlement_persistence_error' } : {})
            };
          }
          return s;
        });
        if (unsettledRateLimit) unpersistedCooldownUntil = 0;
        await links?.enqueue?.(run, { emptyMessage: false }).catch(() => {});
        await links?.enqueueTerminal?.(run).catch(() => {});
        if (typeof maintenanceCoordinator?.onCycleCompleted === 'function') {
          await maintenanceCoordinator.onCycleCompleted({ runId: run.runId, source: run.source || 'engine' }).catch(() => {});
        }
      }
      if (typeof workerPool?.drainAll === 'function' && !shutdownMachine.isStopping()) {
        await workerPool.drainAll({ timeoutMs: closeTimeoutMs }).catch(() => {});
      }
    } finally {
      void forensicOutboxPump?.kick?.();
      if (activeCycleController === cycleWaitController) activeCycleController = null;
      if (activeCycleRunId === run.runId) activeCycleRunId = null;
      activeCycleStopRequested = false;
    }
  };

  const probeAccountRoute = async (account, state, { signal } = {}) => {
    const fallbackSlot = Number.isInteger(state?.vpnSlots?.[account.id]) ? state.vpnSlots[account.id] : null;
    if (!vpnSlots || state?.settings?.publishMode === 'dry_run') {
      return { healthy: true, slot: fallbackSlot, exitIp: null, source: 'engine-precheck' };
    }
    const serverIp = state?.serverIp || null;
    if (typeof vpnSlots.validateRoute === 'function') {
      try {
        const v = await vpnSlots.validateRoute(account.id, { signal, state });
        const slot = Number.isInteger(v?.slot) ? v.slot : fallbackSlot;
        const exitIp = v?.exitIp || v?.ip || null;
        if (serverIp && exitIp && exitIp === serverIp) {
          return { healthy: false, code: 'VPN_IP_LEAK_DETECTED', reason: 'ip_leak_detected', slot };
        }
        if (v?.healthy === false || v?.ok === false) {
          return { healthy: false, ...formatRouteDiagnostic(v, slot) };
        }
        return { healthy: true, slot, exitIp, source: 'engine-precheck' };
      } catch (err) {
        if (signal?.aborted) throw err;
        return { healthy: false, ...formatRouteDiagnostic(err, fallbackSlot) };
      }
    }
    if (typeof vpnSlots.acquireReadRoute === 'function') {
      let route = null;
      try {
        route = await vpnSlots.acquireReadRoute(account.id, { allowFallback: false, signal });
        const slot = Number.isInteger(route?.slot) ? route.slot : fallbackSlot;
        const exitIp = route?.exitIp || route?.ip || null;
        if (serverIp && exitIp && exitIp === serverIp) {
          return { healthy: false, code: 'VPN_IP_LEAK_DETECTED', reason: 'ip_leak_detected', slot };
        }
        const healthy = route?.healthy !== false && (
          route?.healthy === true ||
          route?.ok === true ||
          Boolean(exitIp || route?.proxy || Number.isInteger(route?.slot))
        );
        if (!healthy) {
          return { healthy: false, ...formatRouteDiagnostic(route, slot) };
        }
        return { healthy: true, slot, exitIp, source: 'engine-precheck' };
      } catch (err) {
        if (signal?.aborted) throw err;
        return { healthy: false, ...formatRouteDiagnostic(err, fallbackSlot) };
      } finally {
        try { await route?.release?.(); } catch {}
      }
    }
    if (typeof vpnSlots.health === 'function') {
      try {
        const h = await vpnSlots.health(account.id, { signal });
        const slot = Number.isInteger(h?.slot) ? h.slot : fallbackSlot;
        const exitIp = h?.exitIp || h?.ip || null;
        if (serverIp && exitIp && exitIp === serverIp) {
          return { healthy: false, code: 'VPN_IP_LEAK_DETECTED', reason: 'ip_leak_detected', slot };
        }
        if (h?.healthy === false || h?.ok === false) {
          return { healthy: false, ...formatRouteDiagnostic(h, slot) };
        }
        return { healthy: true, slot, exitIp, source: 'engine-precheck' };
      } catch (err) {
        if (signal?.aborted) throw err;
        return { healthy: false, ...formatRouteDiagnostic(err, fallbackSlot) };
      }
    }
    return { healthy: true, slot: fallbackSlot, exitIp: null, source: 'engine-precheck' };
  };

  const roundMs = started => Math.max(0, Math.round((performance.now() - started) * 100) / 100);

  const startCycle = async (payload = {}) => {
    if (startupInterrupted && payload.source === 'scheduled') {
      return { started: false, code: 'INTERRUPTED_CYCLE_REQUIRES_MANUAL_START', reasons: ['تتطلب الدورة المنقطعة بدءاً يدوياً'] };
    }
    if (unpersistedCooldownUntil > clock().getTime()) {
      return { started: false, reasons: ['تعذر حفظ مهلة تقييد النشر؛ أُوقف بدء دورة جديدة مؤقتاً'], code: 'SETTLEMENT_PERSISTENCE_ERROR' };
    }
    if (!shutdownMachine.canClaim()) {
      return { started: false, reasons: ['المشغل في حالة إيقاف'], code: 'ENGINE_QUIESCING' };
    }
    if (activeCycleJob) {
      return { started: false, reasons: ['الدورة تعمل بالفعل'], code: 'CYCLE_ALREADY_RUNNING' };
    }
    if (startCycleInFlight) {
      const prev = await startCycleInFlight.catch(() => null);
      if (activeCycleJob) {
        return { started: false, reasons: ['الدورة قيد التشغيل حالياً'], code: 'CYCLE_ALREADY_RUNNING' };
      }
      if (prev && prev.started === false) return prev;
    }

    if (typeof store.section === 'function') {
      const [fastCycle, fastAccounts] = await Promise.all([
        store.section('cycle'),
        store.section('accounts').catch(() => null)
      ]);
      if (['running', 'stopping'].includes(fastCycle?.state)) {
        return { started: false, reasons: ['الدورة قيد التشغيل حالياً'], code: 'CYCLE_ALREADY_RUNNING' };
      }
      if (payload.source === 'scheduled' && payload.occurrence) {
        const fastUi = await store.section('telegramUi').catch(() => null);
        if (fastUi?.run?.source === 'scheduled' && sameOccurrence(fastUi.run.occurrence, payload.occurrence)) {
          return {
            started: false,
            alreadyStarted: true,
            runId: fastUi.run.runId || null,
            reasons: ['تم تنفيذ الدورة المجدولة لهذا التوقيت مسبقاً'],
            code: 'OCCURRENCE_ALREADY_COMMITTED'
          };
        }
      }
      if (Array.isArray(fastAccounts)) {
        const hasBasicEligible = fastAccounts.some(a =>
          a &&
          a.enabled !== false &&
          !a.needsOwnerCaptcha &&
          !isCaptchaStatus(a.status) &&
          !isBannedStatus(a.status) &&
          !isUnverifiedStatus(a.status) &&
          !isAccountInactive(a.status) &&
          a.status !== 'معزول (3 إخفاقات)' &&
          (a.failures || 0) < 3 &&
          !['challenge', 'locked', 'captcha', 'suspended', 'banned', 'accountFailure'].some(k => Boolean(a[k])) &&
          typeof a.cookieFile === 'string' &&
          a.cookieFile.trim()
        );
        if (!hasBasicEligible) {
          return { started: false, reasons: ['لا يوجد حساب مفعل باسم مستخدم وملف جلسة'] };
        }
      }
    }

    const totalStartedAt = performance.now();
    activeCycleStopRequested = false;
    const controller = new AbortController();
    startCycleController = controller;
    const signal = controller.signal;

    const runStart = (async () => {
      const timings = { stateLoadMs: 0, vpnReconcileMs: 0, routePrecheckMs: 0, admissionPersistMs: 0, totalMs: 0 };
      const loadStartedAt = performance.now();
      const state = await store.load();
      timings.stateLoadMs = roundMs(loadStartedAt);

      if (['running', 'stopping'].includes(state.cycle?.state)) {
        timings.totalMs = roundMs(totalStartedAt);
        return { started: false, reasons: ['الدورة قيد التشغيل حالياً'], code: 'CYCLE_ALREADY_RUNNING', timings };
      }
      if (payload.source === 'scheduled' && payload.occurrence &&
          state.telegramUi?.run?.source === 'scheduled' &&
          sameOccurrence(state.telegramUi.run.occurrence, payload.occurrence)) {
        timings.totalMs = roundMs(totalStartedAt);
        return {
          started: false,
          alreadyStarted: true,
          runId: state.telegramUi.run.runId || null,
          reasons: ['تم تنفيذ الدورة المجدولة لهذا التوقيت مسبقاً'],
          code: 'OCCURRENCE_ALREADY_COMMITTED',
          timings
        };
      }
      if (signal.aborted || activeCycleStopRequested || !shutdownMachine.canClaim()) {
        timings.totalMs = roundMs(totalStartedAt);
        return { started: false, reasons: ['تم إيقاف التشغيل أثناء الإعداد'], code: 'START_ABORTED', timings };
      }

      const rec = await reconcileResourcesInternal({ state, signal });
      timings.vpnReconcileMs = rec.durationMs;
      if (rec.changed && typeof store.section === 'function') {
        state.vpnSlots = await store.section('vpnSlots').catch(() => state.vpnSlots);
      }
      await workerPool?.invalidateAccounts?.(state.accounts || [])?.catch(() => {});

      if (signal.aborted || activeCycleStopRequested || !shutdownMachine.canClaim()) {
        timings.totalMs = roundMs(totalStartedAt);
        return { started: false, reasons: ['تم إيقاف التشغيل أثناء الإعداد'], code: 'START_ABORTED', timings };
      }

      const nowDate = clock();
      const nowMs = nowDate.getTime();
      const eligibleAccounts = (state.accounts || []).filter(a =>
        a.enabled !== false &&
        !a.needsOwnerCaptcha &&
        !isCaptchaStatus(a.status) &&
        !isBannedStatus(a.status) &&
        !isUnverifiedStatus(a.status) &&
        !isAccountInactive(a.status) &&
        a.status !== 'معزول (3 إخفاقات)' &&
        (a.failures || 0) < 3 &&
        !['challenge', 'locked', 'captcha', 'suspended', 'banned', 'accountFailure'].some(k => Boolean(a[k])) &&
        typeof a.cookieFile === 'string' &&
        a.cookieFile.trim() &&
        evaluateAccountUse(state, a, { nowMs, requireOwnerEnabled: true }).allowed
      );
      const protectedTexts = protectedTextKeys(state.items || [], state);
      const pendingItems = (state.items || []).filter(x => isClaimableInState(x, state, protectedTexts));
      if (!eligibleAccounts.length) {
        timings.totalMs = roundMs(totalStartedAt);
        return { started: false, reasons: ['لا يوجد حساب مفعل باسم مستخدم وملف جلسة'], timings };
      }
      if (!pendingItems.length) {
        timings.totalMs = roundMs(totalStartedAt);
        return { started: false, reasons: ['لا توجد منشورات في الانتظار'], timings };
      }
      if (!rec.safe) {
        timings.totalMs = roundMs(totalStartedAt);
        logStructured(logger, {
          level: 'warn',
          component: 'engine_main',
          event: 'cycle_start_timings',
          started: false,
          code: 'VPN_MAPPING_CONFLICT',
          timings
        });
        return { started: false, reasons: ['خرائط VPN غير آمنة أو متعارضة'], code: 'VPN_MAPPING_CONFLICT', timings };
      }

      const candidateAccounts = [];
      const diagnosticUpdates = [];
      const blockedAccounts = [];
      for (const acc of eligibleAccounts) {
        const cap = accountCapacity(state, acc, nowDate);
        if (cap.remaining <= 0) {
          const lastError = `DAILY_QUOTA_EXHAUSTED:${cap.used}/${cap.limit}`;
          diagnosticUpdates.push({
            accountId: acc.id,
            diag: {
              quotaExhausted: true,
              day: cap.day,
              used: cap.used,
              limit: cap.limit,
              lastError
            }
          });
          blockedAccounts.push({
            accountId: acc.id,
            username: acc.username || null,
            code: 'DAILY_QUOTA_EXHAUSTED',
            reason: 'daily_quota_exhausted',
            lastError,
            slot: Number.isInteger(state.vpnSlots?.[acc.id]) ? state.vpnSlots[acc.id] : null,
            healthy: false
          });
        } else {
          candidateAccounts.push(acc);
        }
      }

      const healthyAccounts = [];
      const precheckStartedAt = performance.now();
      if (candidateAccounts.length > 0) {
        const probeLimit = Math.min(MAX_PROJECT_SESSIONS, candidateAccounts.length);
        const probeResults = await runBounded(candidateAccounts, probeLimit, async acc => {
          const diag = await probeAccountRoute(acc, state, { signal });
          return { acc, diag };
        });
        for (const { acc, diag } of probeResults) {
          if (diag?.healthy) {
            healthyAccounts.push(acc);
            diagnosticUpdates.push({
              accountId: acc.id,
              diag: { ...diag, quotaCleared: true }
            });
          } else {
            const formatted = formatRouteDiagnostic(diag, state.vpnSlots?.[acc.id]);
            diagnosticUpdates.push({
              accountId: acc.id,
              diag: { healthy: false, ...formatted }
            });
            blockedAccounts.push({
              accountId: acc.id,
              username: acc.username || null,
              code: formatted.code,
              reason: formatted.reason,
              lastError: formatted.lastError,
              slot: formatted.slot,
              healthy: false
            });
          }
        }
      }
      timings.routePrecheckMs = roundMs(precheckStartedAt);

      if (signal.aborted || activeCycleStopRequested || !shutdownMachine.canClaim()) {
        timings.totalMs = roundMs(totalStartedAt);
        return { started: false, reasons: ['تم إيقاف التشغيل أثناء الإعداد'], code: 'START_ABORTED', blockedAccounts, timings };
      }

      const maxItems = Number.isSafeInteger(payload.maxItems) && payload.maxItems > 0 ? payload.maxItems : null;
      const chosenItems = maxItems ? pendingItems.slice(0, maxItems) : pendingItems;
      const healthyIds = new Set(healthyAccounts.map(a => a.id));
      const pinnedUnavailable = chosenItems.filter(i => i.payload?.account && !healthyIds.has(i.payload.account));

      const persistStartedAt = performance.now();
      const checkedAt = new Date(clock()).toISOString();

      if (!healthyAccounts.length || pinnedUnavailable.length > 0) {
        if (diagnosticUpdates.length > 0) {
          await store.update(s => {
            for (const entry of diagnosticUpdates) {
              applyVpnAccountCheck(s, entry.accountId, entry.diag, { checkedAt, source: 'engine-precheck' });
            }
            return s;
          });
        }
        timings.admissionPersistMs = roundMs(persistStartedAt);
        timings.totalMs = roundMs(totalStartedAt);
        if (pinnedUnavailable.length > 0) {
          const targetIds = [...new Set(pinnedUnavailable.map(i => i.payload.account))];
          logStructured(logger, {
            level: 'warn',
            component: 'engine_main',
            event: 'cycle_start_timings',
            started: false,
            code: 'PINNED_ACCOUNT_UNAVAILABLE',
            pinnedTargets: targetIds,
            blockedCount: blockedAccounts.length,
            timings
          });
          return {
            started: false,
            reasons: [`الحساب المحدد للمنشور غير متاح (${targetIds.join(', ')})`],
            code: 'PINNED_ACCOUNT_UNAVAILABLE',
            blockedAccounts,
            timings
          };
        }
        const onlyQuota = candidateAccounts.length === 0 && blockedAccounts.some(b => b.code === 'DAILY_QUOTA_EXHAUSTED');
        const code = onlyQuota ? 'DAILY_QUOTA_EXHAUSTED' : 'NO_HEALTHY_VPN_ROUTE';
        const reason = onlyQuota
          ? 'استُنفدت الحصة اليومية لجميع الحسابات المفعلة'
          : 'لا يوجد حساب متصل بمسار VPN سليم حالياً';
        logStructured(logger, {
          level: 'warn',
          component: 'engine_main',
          event: 'cycle_start_timings',
          started: false,
          code,
          blockedCount: blockedAccounts.length,
          timings
        });
        return { started: false, reasons: [reason], code, blockedAccounts, timings };
      }

      const runId = payload.runId || crypto.randomUUID();
      const run = {
        runId,
        source: payload.source || 'control',
        startedAt: checkedAt,
        ...(payload.occurrence ? { occurrence: payload.occurrence } : {}),
        itemIds: chosenItems.map(i => i.id),
        accountIds: healthyAccounts.map(a => a.id),
        stopAfterSuccess: payload.stopAfterSuccess === true,
        cursor: 0
      };

      let committed = false;
      let commitReject = null;
      await store.update(s => {
        for (const entry of diagnosticUpdates) {
          applyVpnAccountCheck(s, entry.accountId, entry.diag, { checkedAt, source: 'engine-precheck' });
        }
        if (signal.aborted || activeCycleStopRequested || !shutdownMachine.canClaim()) {
          commitReject = { started: false, reasons: ['تم إيقاف التشغيل أثناء الإعداد'], code: 'START_ABORTED' };
          return s;
        }
        if (['running', 'stopping'].includes(s.cycle?.state)) {
          commitReject = { started: false, reasons: ['الدورة قيد التشغيل حالياً'], code: 'CYCLE_ALREADY_RUNNING' };
          return s;
        }
        if (payload.source === 'scheduled' && payload.occurrence &&
            s.telegramUi?.run?.source === 'scheduled' &&
            sameOccurrence(s.telegramUi.run.occurrence, payload.occurrence)) {
          commitReject = {
            started: false,
            alreadyStarted: true,
            runId: s.telegramUi.run.runId || null,
            reasons: ['تم تنفيذ الدورة المجدولة لهذا التوقيت مسبقاً'],
            code: 'OCCURRENCE_ALREADY_COMMITTED'
          };
          return s;
        }
        s.cycle = { state: 'running', runId, startedAt: run.startedAt, updatedAt: run.startedAt };
        s.telegramUi ||= {};
        s.telegramUi.run = structuredClone(run);
        committed = true;
        return s;
      });
      timings.admissionPersistMs = roundMs(persistStartedAt);
      timings.totalMs = roundMs(totalStartedAt);

      if (!committed) {
        return { ...(commitReject || { started: false, code: 'START_ABORTED', reasons: ['تعذر بدء الدورة'] }), blockedAccounts, timings };
      }

      // Only durable fresh manual admission acknowledges the startup interruption.
      // Preparation failures and rejected/failed admission writes must keep the fence.
      if (run.source === 'control' || run.source === 'manual') startupInterrupted = false;

      const job = executeCycle(run).finally(() => {
        if (activeCycleJob === job) activeCycleJob = null;
      });
      activeCycleJob = job;
      shutdownMachine.trackTask(job);
      logStructured(logger, {
        level: 'info',
        component: 'engine_main',
        event: 'cycle_start_timings',
        started: true,
        runId,
        itemCount: chosenItems.length,
        accountCount: healthyAccounts.length,
        blockedCount: blockedAccounts.length,
        timings
      });
      return {
        started: true,
        runId,
        itemCount: chosenItems.length,
        accountCount: healthyAccounts.length,
        blockedAccounts,
        timings
      };
    })();

    startCycleInFlight = runStart;
    try {
      return await runStart;
    } finally {
      if (startCycleController === controller) startCycleController = null;
      if (startCycleInFlight === runStart) startCycleInFlight = null;
    }
  };

  const stopCycle = async ({ reason = 'control_stop' } = {}) => {
    activeCycleStopRequested = true;
    startCycleController?.abort();
    activeCycleController?.abort();
    workerPool?.fenceAdmission?.();
    if (startCycleInFlight) await startCycleInFlight.catch(() => {});
    await store.update(s => {
      if (s.cycle && ['running', 'stopping'].includes(s.cycle.state)) {
        s.cycle = { ...s.cycle, state: 'stopped', runId: null, reason, updatedAt: new Date(clock()).toISOString() };
      }
      return s;
    });
    if (activeCycleJob) await activeCycleJob.catch(() => {});
    activeCycleStopRequested = false;
    return { stopped: true, reason };
  };

  const handlers = {
    start_cycle: async cmd => startCycle(cmd?.payload || cmd || {}),
    stop_cycle: async cmd => stopCycle({ reason: cmd?.payload?.reason || 'control_stop' }),
    verify_account: async cmd => verifyAccount({ ...(cmd?.payload || {}), persistResult: cmd?.payload?.persistResult !== false }),
    refresh_accounts: async cmd => {
      const accounts = typeof store.section === 'function'
        ? await store.section('accounts')
        : (await store.load())?.accounts;
      const seenIds = new Set();
      const targets = [];
      for (const acc of accounts || []) {
        if (!acc?.id || seenIds.has(acc.id)) continue;
        seenIds.add(acc.id);
        if (acc.enabled === false || acc.needsOwnerCaptcha || isCaptchaStatus(acc.status) || isBannedStatus(acc.status)) continue;
        targets.push(acc);
      }
      const requested = Number.isSafeInteger(cmd?.payload?.concurrency) && cmd.payload.concurrency > 0
        ? cmd.payload.concurrency
        : MAX_PROJECT_SESSIONS;
      const limit = targets.length > 0 ? Math.max(1, Math.min(MAX_PROJECT_SESSIONS, requested, targets.length)) : 1;
      const results = await runBounded(targets, limit, async acc => {
        if (!shutdownMachine.canAcceptCommands()) {
          return { accountId: acc.id, verified: false, skipped: true, reason: 'engine_shutting_down' };
        }
        try {
          const res = await verifyAccount({ account: acc, persistResult: true });
          return { accountId: acc.id, ...res };
        } catch (e) {
          return {
            accountId: acc.id,
            verified: false,
            error: e?.code || e?.message,
            errorCode: e?.code || null,
            reason: e?.reason || e?.message || null
          };
        }
      });
      return { refreshed: results.length, concurrency: limit, results };
    },
    check_vpn: async cmd => {
      const payload = cmd?.payload || {};
      const targetIds = Array.isArray(payload.accountIds) && payload.accountIds.length > 0
        ? payload.accountIds.filter(Boolean).map(String)
        : (payload.accountId ? [String(payload.accountId)] : []);
      if (targetIds.length === 0) return { healthy: false, reason: 'account_id_required' };

      const timeoutMs = Math.max(1000, Math.min(10_000, Number(payload.timeoutMs) || 5000));
      const hasExpectedSlot = Number.isInteger(payload.expectedSlot);
      const hasExpectedGen = Object.hasOwn(payload, 'expectedCheckGeneration');
      const shouldPersist = payload.persist === true;

      const probeOne = async accountId => {
        const [secAccounts, secSlots, secBurned] = typeof store.section === 'function'
          ? await Promise.all([
              store.section('accounts'),
              store.section('vpnSlots'),
              store.pool?.query
                ? store.pool.query('SELECT subnet FROM burned_subnets ORDER BY position ASC, subnet ASC')
                    .then(r => r.rows.map(x => x.subnet))
                    .catch(() => [])
                : Promise.resolve([])
            ])
          : await store.load().then(s => [s.accounts || [], s.vpnSlots || {}, s.burnedSubnets || []]);

        const currentAccount = (secAccounts || []).find(a => a.id === accountId) || null;
        const mappedSlot = Object.hasOwn(secSlots || {}, accountId) ? Number(secSlots[accountId]) : null;
        if (hasExpectedSlot && mappedSlot !== payload.expectedSlot) {
          return {
            healthy: false,
            isolated: false,
            cancelled: true,
            reason: 'slot_ownership_changed',
            exitIp: null,
            slot: mappedSlot
          };
        }
        if (hasExpectedGen && currentAccount && (currentAccount.checkGeneration || null) !== (payload.expectedCheckGeneration || null)) {
          return {
            healthy: false,
            isolated: false,
            cancelled: true,
            reason: 'check_generation_changed',
            exitIp: null,
            slot: mappedSlot
          };
        }

        const allowFallback = mappedSlot == null && payload.allowFallback === true;
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(Object.assign(new Error('VPN_PROBE_TIMEOUT'), { code: 'VPN_PROBE_TIMEOUT' })), timeoutMs);
        timer.unref?.();

        let route = null;
        let probeErr = null;
        try {
          if (typeof vpnSlots?.acquireReadRoute === 'function') {
            route = await vpnSlots.acquireReadRoute(accountId, {
              allowFallback,
              burnedSubnets: secBurned,
              force: payload.force === true,
              overallTimeoutMs: Math.max(1000, timeoutMs - 500),
              timeoutSec: Math.max(1, Math.min(4, Math.floor(timeoutMs / 1000) - 1 || 3)),
              maxAttempts: 1,
              signal: controller.signal
            });
          } else {
            route = await vpnSlots?.health?.(accountId);
          }
        } catch (err) {
          probeErr = err;
        } finally {
          clearTimeout(timer);
        }

        try {
          const rawIp = route?.exitIp || route?.ip || null;
          const validIp = rawIp && isPublicIp(rawIp) ? rawIp : null;
          const slot = Number.isInteger(route?.slot) ? route.slot : (Number.isInteger(probeErr?.slot) ? probeErr.slot : mappedSlot);
          const subnet = validIp ? normalizeSubnet(validIp) : null;
          const burnedSet = new Set((secBurned || []).map(b => normalizeSubnet(typeof b === 'string' ? b : b?.subnet)).filter(Boolean));
          const isBurned = Boolean(subnet && burnedSet.has(subnet));
          const isHealthy = !probeErr && route?.healthy !== false && Boolean(validIp) && !isBurned && Number.isInteger(slot);
          const exitIp = isHealthy ? validIp : null;
          const reason = isBurned
            ? 'subnet_blacklisted'
            : (isHealthy ? null : (probeErr?.reason || route?.reason || (probeErr?.code === 'VPN_PROBE_TIMEOUT' ? 'vpn_probe_timeout' : 'vpn_route_not_ready')));
          const errorCode = isBurned
            ? 'VPN_SUBNET_BLACKLISTED'
            : (isHealthy ? null : (probeErr?.errorCode || probeErr?.code || route?.errorCode || route?.code || (controller.signal.aborted ? 'VPN_PROBE_TIMEOUT' : null)));

          let checkGeneration = currentAccount?.checkGeneration || null;
          let persisted = false;
          const checkedAt = new Date(clock()).toISOString();

          if (shouldPersist && currentAccount) {
            await store.update(s => {
              const acc = (s.accounts || []).find(a => a.id === accountId);
              if (!acc) return s;
              const liveSlot = Object.hasOwn(s.vpnSlots || {}, accountId) ? Number(s.vpnSlots[accountId]) : null;
              if (hasExpectedSlot && liveSlot !== payload.expectedSlot) return s;
              if (hasExpectedGen && (acc.checkGeneration || null) !== (payload.expectedCheckGeneration || null)) return s;
              if (!acc.checkGeneration) {
                acc.checkGeneration = crypto.randomUUID();
              }
              checkGeneration = acc.checkGeneration;
              const effectiveSlot = Number.isInteger(slot) ? slot : liveSlot;
              s.telegramUi ||= {};
              s.telegramUi.accountChecks ||= {};
              const checks = s.telegramUi.accountChecks[accountId] ||= {};
              const oldVpn = checks.vpn;
              const obsOrder = Math.max(Date.now(), Number(oldVpn?.observationOrder || 0) + 1);
              const validBound = Boolean(isHealthy && exitIp && Number.isInteger(effectiveSlot) && (liveSlot === effectiveSlot || liveSlot == null));
              const lastSuccess = validBound
                ? { checkedAt, source: 'vpn-health', isolated: true, healthy: true, ip: exitIp, slot: effectiveSlot, checkGeneration, observationOrder: obsOrder }
                : (oldVpn?.lastSuccess && oldVpn.lastSuccess.slot === effectiveSlot && oldVpn.lastSuccess.checkGeneration === checkGeneration
                    ? oldVpn.lastSuccess
                    : null);
              checks.vpn = {
                checkedAt,
                source: 'vpn-health',
                isolated: validBound,
                healthy: validBound,
                ip: validBound ? exitIp : null,
                slot: Number.isInteger(effectiveSlot) ? effectiveSlot : null,
                checkGeneration,
                ...(errorCode && !validBound ? { errorCode: String(errorCode) } : {}),
                ...(reason && !validBound ? { reason: String(reason) } : {}),
                observationOrder: obsOrder,
                lastSuccess
              };
              if (validBound) {
                acc.exitIp = exitIp;
                s.telegramUi.slotIps ||= {};
                s.telegramUi.slotIps[effectiveSlot] = exitIp;
              } else {
                delete acc.exitIp;
              }
              persisted = true;
              return s;
            });
          }

          return {
            healthy: isHealthy,
            isolated: isHealthy,
            exitIp,
            slot: Number.isInteger(slot) ? slot : null,
            checkGeneration,
            checkedAt,
            persisted,
            ...(reason ? { reason } : {}),
            ...(errorCode ? { errorCode } : {})
          };
        } finally {
          try { route?.release?.(); } catch {}
        }
      };

      if (targetIds.length === 1 && !Array.isArray(payload.accountIds)) {
        return await probeOne(targetIds[0]);
      }
      const results = await runBounded(targetIds, 5, async accountId => ({
        accountId,
        ...(await probeOne(accountId))
      }));
      return { results };
    },
    drain_workers: async cmd => {
      const ids = Array.isArray(cmd?.payload?.accountIds) ? cmd.payload.accountIds : null;
      if (ids && ids.length > 0) {
        await Promise.all(ids.map(id => workerPool?.drain?.(id)));
        return { drained: ids };
      }
      await workerPool?.drainAll?.({ timeoutMs: closeTimeoutMs });
      return { drained: 'all' };
    },
    release_vpn: async cmd => {
      const registry = workerPool?.sessionGuardRegistry || shutdownMachine?.sessionGuardRegistry || null;
      const procId = require('./processIdentity');
      const scanProcessesFn = typeof procId?.scanProcesses === 'function'
        ? () => procId.scanProcesses()
        : null;
      const hostIdentity = typeof procId?.hostIdentity === 'function'
        ? () => procId.hostIdentity()
        : undefined;
      return require('./vpnReleaseProtocol').execute({
        store,
        vpnSlots,
        workerPool,
        sessionGuardRegistry: registry,
        scanProcessesFn,
        hostIdentity
      }, cmd);
    },
    reconcile_vpn: async () => ({ safe: await reconcileResources() }),
    verify_tweet: async cmd => verifyTweet(cmd?.payload || {})
  };

  return {
    handlers,
    reconcileResources,
    startCycle,
    stopCycle,
    verifyAccount,
    verifyTweet,
    persistAccountObservation,
    getActiveCycleJob: () => activeCycleJob,
    getActiveCycleRunId: () => activeCycleRunId,
    retireInterruptedCycle: async (expected, reason) => {
      if (!expected || !['running', 'stopping'].includes(expected.state)) return false;
      // Startup must never retire a job owned by this runtime. Shutdown awaits
      // that job first; exact cycle CAS protects any replacement run.
      if (activeCycleJob) return false;
      let retired = false;
      await store.update(s => {
        retired = false;
        if (JSON.stringify(s.cycle) !== JSON.stringify(expected)) return s;
        s.cycle = { ...s.cycle, state: 'stopped', reason, updatedAt: new Date(clock()).toISOString() };
        retired = true;
        return s;
      });
      return retired;
    },
    quiesceCycle: () => {
      activeCycleStopRequested = true;
      activeCycleController?.abort();
    }
  };
}

async function startEngine(options = {}) {
  const envCfg = config();
  if (options.validateEnv !== false && process.env.NODE_ENV === 'production') {
    assertValidEnv(envCfg, { isProduction: true, requiredKeys: ['BOT_DATA_DIR'] });
  }

  const logger = options.logger || console;
  const clock = typeof options.clock === 'function' ? options.clock : () => new Date();
  const sleepFn = options.sleepFn || sleep;
  const randomInt = options.randomInt || ((min, max) => min + Math.floor(Math.random() * (max - min)));
  const dataDir = options.dataDir || envCfg.BOT_DATA_DIR || path.join(__dirname, '..', 'data');
  const attemptTimeoutMs = options.attemptTimeoutMs || 180_000;
  const closeTimeoutMs = options.closeTimeoutMs || 5_000;
  const timeoutStopSec = options.timeoutStopSec || 90;

  let releaseLock = null;
  let engineLock = null;
  if (options.skipLock !== true && options.lockPath !== false) {
    const lock = new SingleInstanceLock(options.lockPath || path.join(dataDir, 'x-engine.lock'), {
      timeoutMs: options.lockTimeoutMs || 15_000
    });
    releaseLock = await lock.acquire();
    engineLock = lock;
  }

  const store = options.store || new PgStore({
    dataDir,
    pool: options.pgPool,
    pgConfig: options.pgConfig,
    role: 'engine',
    verifySchemaOnly: options.verifySchemaOnly !== false,
    logger
  });

  const sessionGuardRegistry = options.sessionGuardRegistry !== undefined
    ? options.sessionGuardRegistry
    : (options.pgPool || options.pgConfig ? new SessionGuardRegistry({ pool: options.pgPool, pgConfig: options.pgConfig }) : null);

  const queue = new Queue(store);
  const cycle = new CycleState(store);
  const accounts = new AccountManager(store);
  const settings = new SettingsManager(store);
  const forensicLogger = options.forensicLogger || new ForensicLogger({ store, dataDir, clock });
  const forensicOutboxPump = new ForensicOutboxPump({ forensicLogger, logger, retryMinMs: options.forensicRetryMinMs, retryMaxMs: options.forensicRetryMaxMs });
  const chatIds = Array.from(new Set([...parseIdList(options.chatId ?? envCfg.BOT_OWNER_CHAT_ID), ...parseIdList(options.allowedChatIds ?? envCfg.BOT_ALLOWED_CHAT_IDS)]));
  const effectiveUserIds = Array.from(new Set([
    ...parseIdList(options.userId ?? envCfg.BOT_OWNER_ID),
    ...parseIdList(options.allowedUserIds ?? envCfg.BOT_ALLOWED_USER_IDS ?? envCfg.BOT_ALLOWED_USERS)
  ]));
  const authGate = options.auth || new AuthorizationGate({
    allowedUserIds: effectiveUserIds.length ? effectiveUserIds : ['__bot_unconfigured__'],
    allowedChatIds: chatIds.length ? chatIds : ['__bot_unconfigured__']
  });
  const links = createLinkExports({ store, dataDir, api: null, chatIds, logger, clock });
  const trackedAdapters = new Set();
  const wrappedPoolAdapterFactory = () => {
    const adapter = options.publishAdapterFactory
      ? options.publishAdapterFactory()
      : new DirectXAdapter({ allowPublish: true, sessionGuardRegistry });
    if (adapter) trackedAdapters.add(adapter);
    return adapter;
  };
  const vpnSlots = options.vpnManager || new VpnSlotManager({ store, logger: msg => logger.log?.(JSON.stringify({ event: 'vpn', message: msg })) });
  const workerPool = options.workerPool || new AccountWorkerPool({
    maxWorkers: 5,
    adapterFactory: wrappedPoolAdapterFactory,
    vpnSlots,
    logger,
    closeTimeoutMs,
    sessionGuardRegistry
  });
  const compositeAdapterDrain = {
    async drainAll(opts = {}) {
      const results = await Promise.all([...trackedAdapters].map(a => a.drainAll?.(opts)));
      const quarantined = results.flatMap(r => r?.quarantined || []);
      return {
        drained: quarantined.length === 0,
        timedOut: quarantined.length > 0,
        quarantined
      };
    },
    async close(opts = {}) {
      await Promise.allSettled([...trackedAdapters].map(a => a.close?.(opts)));
    }
  };

  let engineRuntime = null;
  let scheduler = null;
  let accountSyncTimer = null;
  let stoppedVpnTelemetryTimer = null;
  const stoppedVpnTelemetryAbort = new AbortController();
  let controlConsumer = options.controlConsumer || null;
  let shutdownCycle = null;
  const ownsSingleton = async () => {
    if (!engineLock?.locked) return false;
    try {
      const receipt = JSON.parse(await fs.readFile(engineLock.lockPath, 'utf8'));
      return receipt.token === engineLock.token && receipt.pid === process.pid;
    } catch { return false; }
  };
  const resourcesIdle = async () => {
    const registry = sessionGuardRegistry || workerPool.sessionGuardRegistry;
    // A successful orphan cleanup does not prove retained/unknown leases absent.
    // Use the default registry only for the real pool, never for injected pools.
    const auditRegistry = registry || (!options.workerPool && sessionGuardRegistry !== false
      ? require('./sessionGuard').getRegistry() : null);
    if (!auditRegistry?.getAudit) return false;
    try {
      const audit = await auditRegistry.getAudit();
      return audit?.activeCount === 0 && audit.dbLeaseCount === 0 && audit.untrackedProcessCount === 0;
    } catch { return false; }
  };

  const shutdownMachine = new ShutdownStateMachine({
    timeoutStopSec,
    totalBudgetMs: options.shutdownTimeoutMs,
    drainTimeoutMs: options.drainTimeoutMs,
    flushTimeoutMs: options.flushTimeoutMs,
    closeTimeoutMs,
    logger,
    clock,
    store,
    forensicLogger,
    forensicOutboxPump,
    workerPool,
    directXAdapter: options.directXAdapter || compositeAdapterDrain,
    sessionGuardRegistry,
    sessionGuard: options.sessionGuard || null,
    forensicMutexPool: options.forensicMutexPool || null,
    forensicMutex: options.forensicMutex || null,
    vpnSlots,
    releaseLock,
    onQuiesce: async () => {
      const ownedRunId = engineRuntime?.getActiveCycleRunId?.();
      engineRuntime?.quiesceCycle?.();
      if (ownedRunId) {
        const current = await store.section?.('cycle') || (await store.load()).cycle;
        if (current?.runId === ownedRunId) shutdownCycle = current;
      }
      if (accountSyncTimer) {
        clearInterval(accountSyncTimer);
        accountSyncTimer = null;
      }
      if (stoppedVpnTelemetryTimer) {
        clearInterval(stoppedVpnTelemetryTimer);
        stoppedVpnTelemetryTimer = null;
      }
      try { stoppedVpnTelemetryAbort.abort(); } catch {}
      scheduler?.stop?.();
      engineRuntime?.quiesceCycle?.();
    },
    onCommitSettlements: async () => {
      const job = engineRuntime?.getActiveCycleJob?.();
      if (job) await job.catch(() => {});
      if (shutdownCycle && await ownsSingleton() && await resourcesIdle()) {
        await engineRuntime.retireInterruptedCycle(shutdownCycle, 'engine_shutdown_interrupted');
      }
    },
    onFlush: options.onFlush,
    onClose: options.onClose
  });
  shutdownMachine.scheduler = { stop: () => scheduler?.stop?.() };

  const emitIsolationAlert = createIsolationAlertEmitter({
    store,
    onIsolationAlert: options.onIsolationAlert,
    logger
  });

  let startupCycle;
  try {
    startupCycle = typeof store.section === 'function' ? await store.section('cycle') : (await store.load()).cycle;
  } catch (err) {
    await shutdownMachine.shutdown({ reason: 'startup_failed' }).catch(() => {});
    throw err;
  }
  engineRuntime = buildEngineHandlers({
    store,
    queue,
    cycle,
    accounts,
    settings,
    vpnSlots,
    workerPool,
    links,
    forensicLogger,
    forensicOutboxPump,
    shutdownMachine,
    emitIsolationAlert,
    publishAdapterFactory: options.publishAdapterFactory,
    verifyAdapterFactory: options.verifyAdapterFactory,
    maintenanceCoordinator: options.maintenanceCoordinator,
    trackedAdapters,
    clock,
    sleepFn,
    randomInt,
    logger,
    attemptTimeoutMs,
    closeTimeoutMs,
    onPostPersisted: options.onPostPersisted,
    startupInterrupted: ['running', 'stopping'].includes(startupCycle?.state)
  });

  // Boot recovery: PUB-005 & SessionGuard orphan reconciliation
  try {
    await workerPool.startupReady;
    const mappingsSafe = await engineRuntime.reconcileResources();
    const interrupted = ['running', 'stopping'].includes(startupCycle?.state);
    const recoverySafe = mappingsSafe && await ownsSingleton() && await resourcesIdle();
    if (!interrupted || recoverySafe) {
      const preserveCooling = preserveUnresolvedDispatchCooling(clock);
      await queue.recoverProcessing({
        state: 'ambiguous', reason: 'engine_startup_recovery', at: clock(),
        onItemRecovery: (s, item, result) => {
          // Abort the recovery transaction rather than touch a replacement run.
          if (interrupted && JSON.stringify(s.cycle) !== JSON.stringify(startupCycle)) {
            throw Object.assign(new Error('Startup cycle changed'), { code: 'STARTUP_CYCLE_CHANGED' });
          }
          preserveCooling(s, item, result);
        }
      });
      if (interrupted) await engineRuntime.retireInterruptedCycle(startupCycle, 'engine_startup_interrupted');
    }
    // The pump owns this post-commit I/O and shutdown joins it. A hung disk
    // sync must not prevent registering the control and shutdown paths.
    void forensicOutboxPump.kick();

    // Control commands consumer (durable PG IPC from uiMain)
    if (!controlConsumer && options.enableControlCommands !== false && (store.pool || options.pgPool || options.pgConfig)) {
      try {
        const { ControlCommandConsumer } = require('./controlCommands');
        if (typeof ControlCommandConsumer === 'function') {
          controlConsumer = new ControlCommandConsumer({
            pool: store.pool || options.pgPool,
            pgConfig: options.pgConfig,
            auth: authGate,
            workerId: options.workerId || `engine-${process.pid}`,
            handlers: engineRuntime.handlers,
            ...(options.controlCommandPollMs !== undefined ? { pollIntervalMs: options.controlCommandPollMs } : {}),
            clock,
            logger
          });
          shutdownMachine.controlConsumer = controlConsumer;
          await controlConsumer.start?.();
        }
      } catch (err) {
        logStructured(logger, {
          level: 'warn',
          component: 'engine_main',
          event: 'control_commands_unavailable',
          errorCode: extractErrorCode(err),
          sanitizedError: sanitizeError(err)
        });
      }
    } else if (controlConsumer) {
      shutdownMachine.controlConsumer = controlConsumer;
      if (typeof controlConsumer.setHandlers === 'function') {
        controlConsumer.setHandlers(engineRuntime.handlers);
      }
      await controlConsumer.start?.();
    }

    // Publication scheduler (never polls Telegram getUpdates)
    if (options.enableScheduler !== false) {
      let scheduleSettings = null;
      let hasLoadedSettings = false;
      const settingsSyncIntervalMs = Math.max(0, Number(options.settingsSyncIntervalMs ?? 2000));
      let lastSettingsSyncWallMs = 0;
      let lastSettingsSyncClockMs = 0;
      try {
        const initialSettings = await settings.get();
        if (initialSettings && typeof initialSettings === 'object') {
          scheduleSettings = initialSettings;
          hasLoadedSettings = true;
          lastSettingsSyncWallMs = Date.now();
          lastSettingsSyncClockMs = new Date(clock()).getTime();
        }
      } catch (err) {
        logStructured(logger, {
          level: 'error',
          component: 'engine_main',
          event: 'scheduler_error',
          operation: 'scheduler_boot_settings',
          errorCode: extractErrorCode(err),
          sanitizedError: sanitizeError(err)
        });
      }
      const unsub = store.onMutation?.(s => {
        if (s?.accounts) workerPool?.invalidateAccounts?.(s.accounts)?.catch(() => {});
        if (s?.settings && typeof s.settings === 'object') {
          scheduleSettings = s.settings;
          hasLoadedSettings = true;
          lastSettingsSyncWallMs = Date.now();
          lastSettingsSyncClockMs = new Date(clock()).getTime();
        }
      });
      const scheduledStartWithRetry = createScheduledStartWithRetry({
        startCycle: payload => engineRuntime.startCycle(payload),
        canClaim: () => shutdownMachine.canClaim(),
        getSettings: async () => {
          const fresh = await settings.get();
          if (fresh && typeof fresh === 'object') {
            scheduleSettings = fresh;
            hasLoadedSettings = true;
            lastSettingsSyncWallMs = Date.now();
            lastSettingsSyncClockMs = new Date(clock()).getTime();
          }
          return fresh;
        },
        getDurableCycleState: async () => {
          if (typeof store.section === 'function') {
            const [durableCycle, durableUi] = await Promise.all([
              store.section('cycle'),
              store.section('telegramUi')
            ]);
            return {
              state: durableCycle?.state || 'stopped',
              runId: durableCycle?.runId || null,
              startedAt: durableCycle?.startedAt || null,
              run: durableUi?.run || null
            };
          }
          const snap = await store.load();
          return {
            state: snap?.cycle?.state || 'stopped',
            runId: snap?.cycle?.runId || null,
            startedAt: snap?.cycle?.startedAt || null,
            run: snap?.telegramUi?.run || null
          };
        },
        clock,
        sleepFn,
        maxTransientRetries: options.schedulerMaxTransientRetries ?? 2,
        graceWindowMs: options.schedulerGraceWindowMs ?? 180_000,
        retryDelayMs: options.schedulerRetryDelayMs ?? 5_000,
        onRetry: info => logStructured(logger, {
          level: 'warn',
          component: 'engine_main',
          event: 'scheduler_transient_retry',
          errorCode: info?.errorCode || null,
          sanitizedError: sanitizeError(info?.error),
          retryCount: info?.attempt ?? null,
          details: {
            nextAttempt: info?.nextAttempt ?? null,
            maxAttempts: info?.maxAttempts ?? null,
            waitMs: info?.waitMs ?? null,
            occurrence: info?.occurrence || null
          }
        })
      });
      scheduler = createPublicationScheduler({
        settings: {
          get: async () => {
            const nowWall = Date.now();
            const nowClock = new Date(clock()).getTime();
            const shouldRefresh = !hasLoadedSettings ||
              settingsSyncIntervalMs === 0 ||
              (nowWall - lastSettingsSyncWallMs >= settingsSyncIntervalMs) ||
              (Math.abs(nowClock - lastSettingsSyncClockMs) >= settingsSyncIntervalMs);
            if (shouldRefresh) {
              const freshSettings = await settings.get();
              if (freshSettings && typeof freshSettings === 'object') {
                scheduleSettings = freshSettings;
                hasLoadedSettings = true;
                lastSettingsSyncWallMs = Date.now();
                lastSettingsSyncClockMs = new Date(clock()).getTime();
              } else {
                scheduleSettings = freshSettings;
              }
            }
            return scheduleSettings;
          }
        },
        clock,
        retryStartOnError: false,
        maxTransientRetries: options.schedulerMaxTransientRetries,
        graceWindowMs: options.schedulerGraceWindowMs,
        retryDelayMs: options.schedulerRetryDelayMs,
        canRetry: async () => {
          if (!shutdownMachine.canClaim()) return false;
          if (engineRuntime.getActiveCycleJob?.()) return false;
          const currentCycle = typeof store.section === 'function'
            ? await store.section('cycle')
            : (await store.load())?.cycle;
          return !currentCycle || currentCycle.state === 'stopped';
        },
        start: occurrence => scheduledStartWithRetry(occurrence),
        onError: err => logStructured(logger, {
          level: 'error',
          component: 'engine_main',
          event: 'scheduler_error',
          errorCode: extractErrorCode(err),
          sanitizedError: sanitizeError(err)
        }),
        ...(typeof options.schedulerSetInterval === 'function' ? { setIntervalFn: options.schedulerSetInterval } : {}),
        ...(typeof options.schedulerClearInterval === 'function' ? { clearIntervalFn: options.schedulerClearInterval } : {})
      });
      const origStop = scheduler.stop;
      scheduler.stop = () => {
        try { scheduledStartWithRetry.stop(); } catch {}
        try { unsub?.(); } catch {}
        return origStop();
      };
    }

    // Cross-process account invalidation sync (UI-side account/cookie edits in PG)
    if (options.enableAccountSync !== false && typeof store?.section === 'function' && typeof workerPool?.invalidateAccounts === 'function') {
      const accountSyncIntervalMs = Math.max(250, Number(options.accountSyncIntervalMs) || 5000);
      let accountSyncInFlight = false;
      const accountSyncTick = () => {
        if (accountSyncInFlight || !shutdownMachine.canAcceptCommands()) return;
        accountSyncInFlight = true;
        Promise.resolve()
          .then(async () => {
            const latestAccounts = await store.section('accounts');
            if (Array.isArray(latestAccounts)) {
              await workerPool.invalidateAccounts(latestAccounts);
            }
          })
          .catch(() => {})
          .finally(() => { accountSyncInFlight = false; });
      };
      accountSyncTimer = setInterval(accountSyncTick, accountSyncIntervalMs);
      accountSyncTimer.unref?.();
    }

    // Bounded read-only VPN Exit IP telemetry while cycle_state === 'stopped' (boot + periodic).
    // Strictly read-only VPN health checks: never opens X sessions, admits jobs, or changes cycle state.
    const enableVpnTelemetry = options.enableVpnTelemetry === true ||
      (options.enableVpnTelemetry !== false && process.env.NODE_ENV !== 'test' && typeof vpnSlots?.acquireReadRoute === 'function');
    if (enableVpnTelemetry && typeof vpnSlots?.acquireReadRoute === 'function') {
      const telemetryIntervalMs = Math.max(100, Number(options.stoppedVpnTelemetryIntervalMs) || 60_000);
      let telemetryInFlight = false;
      const runStoppedVpnTelemetryPass = async () => {
        if (telemetryInFlight || stoppedVpnTelemetryAbort.signal.aborted || !shutdownMachine.canAcceptCommands()) return;
        if (engineRuntime?.getActiveCycleJob?.()) return;
        telemetryInFlight = true;
        try {
          const currentCycle = typeof store.section === 'function'
            ? await store.section('cycle')
            : (await store.load())?.cycle;
          if (currentCycle && currentCycle.state !== 'stopped') return;
          if (stoppedVpnTelemetryAbort.signal.aborted || !shutdownMachine.canAcceptCommands()) return;
          const [secAccounts, secSlots, secBurned] = typeof store.section === 'function'
            ? await Promise.all([
                store.section('accounts'),
                store.section('vpnSlots'),
                store.pool?.query
                  ? store.pool.query('SELECT subnet FROM burned_subnets ORDER BY position ASC, subnet ASC')
                      .then(r => r.rows.map(x => x.subnet))
                      .catch(() => [])
                  : Promise.resolve([])
              ])
            : await store.load().then(s => [s.accounts || [], s.vpnSlots || {}, s.burnedSubnets || []]);
          const targets = (secAccounts || []).filter(acc => {
            if (!acc || !acc.id || !occupiesActiveSlot(acc)) return false;
            const slot = Object.hasOwn(secSlots || {}, acc.id) ? Number(secSlots[acc.id]) : null;
            return Number.isInteger(slot) && slot >= 0 && slot < 5;
          });
          if (!targets.length) return;
          const results = await runBounded(targets, 5, async acc => {
            if (stoppedVpnTelemetryAbort.signal.aborted) return null;
            const expectedSlot = Number(secSlots[acc.id]);
            let route = null;
            let probeErr = null;
            try {
              route = await vpnSlots.acquireReadRoute(acc.id, {
                allowFallback: false,
                force: false,
                burnedSubnets: secBurned,
                timeoutSec: 4,
                maxAttempts: 1,
                overallTimeoutMs: 5000,
                signal: stoppedVpnTelemetryAbort.signal
              });
            } catch (err) {
              probeErr = err;
            }
            try {
              if (stoppedVpnTelemetryAbort.signal.aborted) return null;
              const rawIp = route?.exitIp || route?.ip || null;
              const validIp = rawIp && isPublicIp(rawIp) ? rawIp : null;
              const resolvedSlot = Number.isInteger(route?.slot) ? route.slot : expectedSlot;
              const isHealthy = Boolean(!probeErr && route?.healthy !== false && validIp && resolvedSlot === expectedSlot);
              return {
                accountId: acc.id,
                expectedSlot,
                expectedGen: acc.checkGeneration ?? null,
                diag: isHealthy
                  ? { healthy: true, exitIp: validIp, slot: expectedSlot }
                  : {
                      healthy: false,
                      slot: expectedSlot,
                      code: probeErr?.errorCode || probeErr?.code || route?.errorCode || 'VPN_NOT_READY',
                      reason: probeErr?.reason || route?.reason || 'vpn_route_not_ready'
                    }
              };
            } finally {
              try { route?.release?.(); } catch {}
            }
          });
          const updates = results.filter(Boolean);
          if (!updates.length || stoppedVpnTelemetryAbort.signal.aborted || !shutdownMachine.canAcceptCommands()) return;
          const checkedAt = new Date(clock()).toISOString();
          await store.update(s => {
            if (s.cycle && s.cycle.state !== 'stopped') return s;
            for (const entry of updates) {
              const acc = (s.accounts || []).find(a => a.id === entry.accountId);
              if (!acc || isConfirmedBanned(acc)) continue;
              const liveSlot = Object.hasOwn(s.vpnSlots || {}, entry.accountId) ? Number(s.vpnSlots[entry.accountId]) : null;
              if (liveSlot !== entry.expectedSlot) continue;
              if ((acc.checkGeneration ?? null) !== entry.expectedGen) continue;
              applyVpnAccountCheck(s, entry.accountId, entry.diag, { checkedAt, source: 'vpn-health' });
            }
            return s;
          }).catch(() => {});
        } catch (err) {
          if (!stoppedVpnTelemetryAbort.signal.aborted) {
            logStructured(logger, {
              level: 'warn',
              component: 'engine_main',
              event: 'stopped_vpn_telemetry_failed',
              errorCode: extractErrorCode(err),
              sanitizedError: sanitizeError(err)
            });
          }
        } finally {
          telemetryInFlight = false;
        }
      };
      const bootTelemetryTask = runStoppedVpnTelemetryPass();
      shutdownMachine.trackTask(bootTelemetryTask);
      stoppedVpnTelemetryTimer = setInterval(() => {
        const tickTask = runStoppedVpnTelemetryPass();
        shutdownMachine.trackTask(tickTask);
      }, telemetryIntervalMs);
      stoppedVpnTelemetryTimer.unref?.();
    }
  } catch (startupErr) {
    if (accountSyncTimer) {
      clearInterval(accountSyncTimer);
      accountSyncTimer = null;
    }
    if (stoppedVpnTelemetryTimer) {
      clearInterval(stoppedVpnTelemetryTimer);
      stoppedVpnTelemetryTimer = null;
    }
    try { stoppedVpnTelemetryAbort.abort(); } catch {}
    await shutdownMachine.shutdown({ reason: 'startup_failed' }).catch(() => {});
    throw startupErr;
  }

  let closedResolve;
  const closedPromise = new Promise(resolve => { closedResolve = resolve; });

  const shutdown = (shutdownOpts = {}) => {
    const promise = shutdownMachine.shutdown(shutdownOpts);
    promise.then(res => { closedResolve(res); }, () => {});
    return promise;
  };

  const registerSignals = options.registerSignalHandlers ?? (require.main === module);
  let onSigTerm = null;
  let onSigInt = null;
  if (registerSignals) {
    onSigTerm = () => { void shutdown({ reason: 'SIGTERM', signal: 'SIGTERM' }); };
    onSigInt = () => { void shutdown({ reason: 'SIGINT', signal: 'SIGINT' }); };
    process.once('SIGTERM', onSigTerm);
    process.once('SIGINT', onSigInt);
    closedPromise.finally(() => {
      if (onSigTerm) process.removeListener('SIGTERM', onSigTerm);
      if (onSigInt) process.removeListener('SIGINT', onSigInt);
    }).catch(() => {});
  }

  const handle = {
    role: 'engine',
    store,
    queue,
    cycle,
    accounts,
    settings,
    workerPool,
    vpnSlots,
    forensicLogger,
    forensicOutboxPump,
    controlConsumer,
    scheduler,
    stateMachine: shutdownMachine,
    handlers: engineRuntime.handlers,
    startCycle: engineRuntime.startCycle,
    stopCycle: engineRuntime.stopCycle,
    verifyAccount: engineRuntime.verifyAccount,
    verifyTweet: engineRuntime.verifyTweet,
    persistAccountObservation: engineRuntime.persistAccountObservation,
    emitIsolationAlert,
    stop: reason => shutdown({ reason: typeof reason === 'string' ? reason : (reason?.reason || 'stop') }),
    shutdown,
    wait: () => closedPromise,
    getState: () => shutdownMachine.state
  };
  handle.ready = Promise.resolve(handle);

  if (typeof options.onRuntimeReady === 'function') {
    await options.onRuntimeReady(handle);
  }

  return handle;
}

if (require.main === module) {
  startEngine({ registerSignalHandlers: true })
    .then(engine => engine.wait())
    .catch(err => {
      console.error(sanitizeError(err) || 'X engine failed');
      process.exitCode = 1;
    });
}

module.exports = {
  startEngine,
  runEngine: startEngine,
  createIsolationAlertEmitter,
  createScheduledStartWithRetry,
  isTransientSchedulerError,
  isTransientSettlementError,
  SHUTDOWN_STATES,
  computeWeightedTweetLength,
  MAX_WEIGHTED_TWEET_CHARS
};

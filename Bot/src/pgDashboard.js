'use strict';

const { createPool, getDashboardSnapshot } = require('./pgStorage');
const { DashboardDeliveryLoop } = require('./normalizedDashboard');
const { accountCapacity, coolingRevision, estimateProjectedCycle, riyadhDay } = require('./quota');
const { evaluateAccountUse, isAccountInactive, isUnverifiedStatus } = require('./accounts');

const RESTRICTION_FLAG_KEYS = Object.freeze([
  'challenge',
  'locked',
  'captcha',
  'suspended',
  'banned',
  'accountFailure'
]);

const SUPPRESSED_NEXT_AT_REASONS = new Set([
  'not_running',
  'scheduled_not_running',
  'unresolved_publish',
  'no_remaining',
  'no_capacity',
  'external_wait',
  'quota_day_mismatch',
  'invalid_account_binding',
  'unknown_next'
]);

const SUPPLEMENTAL_DASHBOARD_SQL = `
SELECT
  (SELECT COALESCE(jsonb_object_agg(key, CASE
      WHEN key = 'posting' THEN (value_json::jsonb - 'attemptOutcomes' - 'quota')
      ELSE value_json::jsonb
    END), '{}'::jsonb)
   FROM operational_state
   WHERE key IN ('posting', 'nextPostAt', 'publishingAt', 'cooling', 'telegramUi.run', 'burnedSubnets')) AS op_state,
  EXISTS (
    SELECT 1 FROM operational_state WHERE key = 'telegramUi.run.itemIds'
  ) AS has_run_item_ids,
  (SELECT COALESCE(jsonb_object_agg(key, value_json::jsonb), '{}'::jsonb)
   FROM settings) AS settings_json,
  (SELECT COALESCE(json_agg(b.source_json ORDER BY b.position ASC, b.subnet ASC), '[]'::json)
   FROM burned_subnets b) AS burned_rows,
  (SELECT COALESCE(json_agg(json_build_object(
      'id', a.id,
      'user_id', COALESCE(a.user_id, a.source_json::jsonb->>'userId'),
      'source_json', a.source_json
    ) ORDER BY a.position ASC, a.id ASC), '[]'::json)
   FROM accounts a) AS accounts_extra,
  CASE
    WHEN EXISTS (
      SELECT 1 FROM posts
      WHERE state = 'pending' AND claimable = 1 AND payload_json LIKE '%"account"%'
    ) THEN EXISTS (
      SELECT 1 FROM posts
      WHERE state = 'pending' AND claimable = 1 AND pre_dispatch_retries > 0
    )
    ELSE false
  END AS has_predispatch_retries,
  (SELECT COALESCE(json_agg(b ORDER BY b.position ASC, b.id ASC), '[]'::json)
   FROM (
     SELECT id, position, pre_dispatch_retries, (payload_json::jsonb -> 'account') AS account_json
     FROM posts
     WHERE state = 'pending' AND claimable = 1 AND payload_json LIKE '%"account"%'
     ORDER BY position ASC, id ASC
     LIMIT 257
   ) b) AS bound_pending_rows
`;

function parseJson(value, fallback = null) {
  if (value == null || value === '') return fallback;
  if (typeof value === 'object') return value;
  try {
    return JSON.parse(value);
  } catch {
    return fallback;
  }
}

function computeRunTotals(runMeta) {
  const ledger = Array.isArray(runMeta?.attemptLedger) ? runMeta.attemptLedger : [];
  let succeeded = 0;
  let failed = 0;
  for (const entry of ledger) {
    if (!entry || typeof entry !== 'object') continue;
    const isPreDispatchRetry = Boolean(
      entry.preDispatchRetry !== undefined &&
      entry.preDispatchRetry !== null &&
      entry.preDispatchRetry !== false &&
      entry.preDispatchRetry !== 0 &&
      entry.preDispatchRetry !== ''
    );
    if (isPreDispatchRetry) continue;
    if (entry.outcome === 'succeeded' || entry.outcome === 'published') {
      succeeded += 1;
    } else if (entry.outcome === 'failed' || entry.outcome === 'confirmed_send_failure') {
      failed += 1;
    }
  }
  return { succeeded, failed };
}

function buildUnavailableEta(cycleState, posting, settings) {
  const isStoppedScheduled = cycleState === 'stopped' && settings?.schedule?.enabled === true;
  const reason = cycleState === 'running'
    ? 'projection_unavailable'
    : (isStoppedScheduled ? 'scheduled_not_running' : 'not_running');
  const nextAtMs = Date.parse(posting?.nextPostAt || '');
  return {
    remaining: null,
    seconds: null,
    nextAt: cycleState === 'running' && Number.isFinite(nextAtMs) ? nextAtMs : null,
    finishAt: null,
    bounds: null,
    meanDelay: null,
    reason
  };
}

function buildEtaProjection({ snapshot, scopeKnown, hasPredispatchRetries, boundPendingRows }) {
  const candidateCount = Math.max(0, Number(snapshot?.claimablePending ?? snapshot?.counts?.pending ?? 0));
  const unresolvedPublish = Boolean(
    snapshot?.posting?.publishingAt ||
    Number(snapshot?.active || 0) > 0 ||
    Number(snapshot?.counts?.processing || 0) > 0 ||
    Number(snapshot?.counts?.dispatch_started || 0) > 0
  );
  const rawBoundRows = Array.isArray(boundPendingRows) ? boundPendingRows : [];
  const truncated = rawBoundRows.length > 256;
  const boundedRows = truncated ? rawBoundRows.slice(0, 256) : rawBoundRows;

  let invalidBinding = false;
  let retryFromBound = false;
  let pinnedTotal = 0;
  const pinnedBlocks = [];

  for (const row of boundedRows) {
    if (!row || typeof row !== 'object') continue;
    if (Number(row.pre_dispatch_retries || 0) > 0) retryFromBound = true;
    const rawAccount = row.account_json !== undefined ? parseJson(row.account_json, row.account_json) : row.account;
    if (rawAccount == null || rawAccount === false || rawAccount === 0 || rawAccount === '') {
      continue;
    }
    if (typeof rawAccount !== 'string') {
      invalidBinding = true;
      continue;
    }
    pinnedTotal += 1;
    const prev = pinnedBlocks[pinnedBlocks.length - 1];
    if (prev && prev.account === rawAccount) {
      prev.count += 1;
    } else {
      pinnedBlocks.push({ account: rawAccount, count: 1 });
    }
  }

  let blocks = [];
  if (candidateCount > 0) {
    if (pinnedBlocks.length === 0) {
      blocks = [{ account: null, count: candidateCount }];
    } else {
      const clampedPinned = Math.min(candidateCount, pinnedTotal);
      const sharedCount = Math.max(0, candidateCount - clampedPinned);
      let remainingBudget = clampedPinned;
      for (const blk of pinnedBlocks) {
        if (remainingBudget <= 0) break;
        const cnt = Math.min(blk.count, remainingBudget);
        if (cnt > 0) {
          blocks.push({ account: blk.account, count: cnt });
          remainingBudget -= cnt;
        }
      }
      if (sharedCount > 0) {
        blocks.push({ account: null, count: sharedCount });
      }
    }
  }

  return {
    scopeKnown: Boolean(scopeKnown),
    candidateCount,
    retryOrderUnknown: Boolean(hasPredispatchRetries || retryFromBound),
    duplicateOrderUnknown: false,
    invalidBinding,
    unresolvedPublish,
    truncated,
    blocks
  };
}

function shouldSuppressNextAt(reason) {
  if (!reason) return false;
  if (SUPPRESSED_NEXT_AT_REASONS.has(reason)) return true;
  if (typeof reason === 'string' && reason.startsWith('account_')) return true;
  return false;
}

function computeDashboardEta({ cycle, settings, accounts, accountChecks, posting, runMeta, etaProjection, quotaDay, now }) {
  const nowDate = now instanceof Date ? now : new Date(now);
  const nowMs = +nowDate;
  const coolingMap = posting?.cooling && typeof posting.cooling === 'object'
    ? structuredClone(posting.cooling)
    : {};

  const normalizedAccounts = (accounts || []).map(a => {
    const cookieFile = a.cookieFile ?? a.cookie_file ?? null;
    const checkGeneration = a.checkGeneration ?? a.check_generation ?? null;
    const userId = a.userId ?? a.user_id ?? null;
    const quota = a.quota !== undefined ? a.quota : a.quota_limit;
    const acc = {
      ...a,
      userId,
      cookieFile,
      checkGeneration,
      quota
    };
    const pause = coolingMap[acc.id];
    if (pause && typeof pause === 'object' && !acc.needsOwnerCaptcha) {
      const revFalse = coolingRevision({ ...acc, needsOwnerCaptcha: false });
      const revUndef = coolingRevision({ ...acc, needsOwnerCaptcha: undefined });
      if (pause.revision === revFalse) {
        acc.needsOwnerCaptcha = false;
      } else if (pause.revision === revUndef) {
        delete acc.needsOwnerCaptcha;
      } else if (pause.revision === undefined) {
        pause.revision = coolingRevision(acc);
      }
    }
    return acc;
  });

  const etaState = {
    cycle,
    settings,
    accounts: normalizedAccounts,
    posting: {
      ...posting,
      cooling: coolingMap,
      quota: {
        [quotaDay]: Object.fromEntries(normalizedAccounts.map(a => [a.id, Number(a.quota_used || 0)]))
      }
    },
    telegramUi: { run: runMeta, accountChecks }
  };

  const policies = new Map(
    etaState.accounts.map(a => {
      const rawPolicy = evaluateAccountUse(etaState, a, { nowMs, requireOwnerEnabled: true });
      if (rawPolicy.allowed && isUnverifiedStatus(a.status)) {
        return [a.id, { allowed: false, reason: 'status_unverified' }];
      }
      if (rawPolicy.allowed && isAccountInactive(a.status)) {
        return [a.id, { allowed: false, reason: 'owner_disabled' }];
      }
      return [a.id, rawPolicy];
    })
  );

  const runAccountIds = Array.isArray(runMeta?.accountIds) ? runMeta.accountIds : [];
  const unavailable = etaState.accounts.find(a =>
    runAccountIds.includes(a.id) && a.enabled && a.quotaRemaining > 0 && !policies.get(a.id)?.allowed
  ) || etaState.accounts.find(a =>
    runAccountIds.includes(a.id) &&
    a.quotaRemaining > 0 &&
    !policies.get(a.id)?.allowed &&
    policies.get(a.id)?.reason &&
    policies.get(a.id)?.reason !== 'owner_disabled'
  );
  const eligibleAccounts = etaState.accounts.filter(a =>
    runAccountIds.includes(a.id) && policies.get(a.id)?.allowed === true && (Number(a.failures) || 0) < 3
  );

  let accountReason = null;
  if (quotaDay !== riyadhDay(nowDate)) {
    accountReason = 'quota_day_mismatch';
  } else if (eligibleAccounts.length === 0 && unavailable) {
    accountReason = 'account_' + policies.get(unavailable.id).reason;
  }

  const eta = estimateProjectedCycle(etaState, etaProjection, {
    now: nowDate,
    eligible: a => policies.get(a.id)?.allowed === true,
    accountReason
  });

  if (shouldSuppressNextAt(eta.reason)) {
    return { ...eta, nextAt: null };
  }
  return eta;
}

function enrichDashboardSnapshot(snapshot, suppRow = {}, { day = null, nowIso = new Date().toISOString() } = {}) {
  if (!snapshot || typeof snapshot !== 'object') return snapshot;
  const quotaDay = snapshot.quota?.day || day || riyadhDay(new Date(nowIso));
  const opState = parseJson(suppRow.op_state, {}) || {};
  const rawSettings = parseJson(suppRow.settings_json, {}) || {};
  const settings = {
    ...(snapshot.quota?.dailyQuota !== undefined ? { dailyQuota: snapshot.quota.dailyQuota } : {}),
    ...(snapshot.settings && typeof snapshot.settings === 'object' ? snapshot.settings : {}),
    ...Object.fromEntries(Object.entries(rawSettings).map(([k, v]) => [k, parseJson(v, v)]))
  };

  const burnedRows = parseJson(suppRow.burned_rows, []) || [];
  const burnedFromTable = Array.isArray(burnedRows)
    ? burnedRows.map(entry => {
        const parsed = parseJson(entry, entry);
        return typeof parsed === 'string' ? parsed : (parsed?.subnet || null);
      }).filter(Boolean)
    : [];
  const burnedFromOp = parseJson(opState.burnedSubnets, null);
  const burnedSubnets = burnedFromTable.length > 0
    ? burnedFromTable
    : (Array.isArray(burnedFromOp) ? burnedFromOp : (Array.isArray(snapshot.burnedSubnets) ? snapshot.burnedSubnets : []));

  const accountsExtra = parseJson(suppRow.accounts_extra, []) || [];
  const extraById = new Map(
    (Array.isArray(accountsExtra) ? accountsExtra : [])
      .filter(item => item && item.id != null)
      .map(item => [String(item.id), item])
  );

  const accounts = (snapshot.accounts || []).map(acc => {
    const extra = extraById.get(String(acc.id)) || {};
    const src = parseJson(extra.source_json, {}) || {};
    const quotaLimit = acc.quota_limit !== undefined ? acc.quota_limit : (acc.quota !== undefined ? acc.quota : src.quota ?? null);
    const quotaUsed = Number(acc.quota_used || 0);
    const cap = accountCapacity(
      { settings, posting: { quota: { [quotaDay]: { [acc.id]: quotaUsed } } } },
      { id: acc.id, quota: quotaLimit },
      new Date(`${quotaDay}T12:00:00Z`)
    );
    const restrictionFlags = {};
    for (const key of RESTRICTION_FLAG_KEYS) {
      if (acc[key] !== undefined) restrictionFlags[key] = acc[key];
      else if (src[key] !== undefined) restrictionFlags[key] = src[key];
    }
    const userId = extra.user_id ?? acc.user_id ?? acc.userId ?? src.userId ?? null;
    const cookieFile = acc.cookie_file ?? acc.cookieFile ?? src.cookieFile ?? null;
    const checkGeneration = acc.check_generation ?? acc.checkGeneration ?? src.checkGeneration ?? null;
    const status = acc.status ?? src.status ?? null;
    const hasCaptchaFlag = acc.needsOwnerCaptcha !== undefined || acc.needs_owner_captcha !== undefined || src.needsOwnerCaptcha !== undefined;
    const needsOwnerCaptcha = acc.needsOwnerCaptcha ?? acc.needs_owner_captcha ?? src.needsOwnerCaptcha;

    return {
      ...acc,
      ...restrictionFlags,
      ...(status != null ? { status } : {}),
      ...(userId != null ? { user_id: userId, userId } : {}),
      ...(cookieFile != null ? { cookie_file: cookieFile, cookieFile } : {}),
      ...(checkGeneration != null ? { check_generation: checkGeneration, checkGeneration } : {}),
      ...(hasCaptchaFlag && needsOwnerCaptcha != null ? { needsOwnerCaptcha: Boolean(needsOwnerCaptcha), needs_owner_captcha: Boolean(needsOwnerCaptcha) } : {}),
      enabled: Boolean(acc.enabled),
      failures: Number(acc.failures || 0),
      quota_used: quotaUsed,
      quota_limit: quotaLimit,
      quotaRemaining: cap.remaining
    };
  });

  const rawPosting = parseJson(opState.posting, {}) || {};
  const basePosting = {
    ...(snapshot.posting && typeof snapshot.posting === 'object' ? snapshot.posting : {}),
    ...(rawPosting && typeof rawPosting === 'object' ? rawPosting : {})
  };
  if (opState.nextPostAt !== undefined) basePosting.nextPostAt = parseJson(opState.nextPostAt, opState.nextPostAt);
  if (opState.publishingAt !== undefined) basePosting.publishingAt = parseJson(opState.publishingAt, opState.publishingAt);
  if (opState.cooling !== undefined) {
    const parsedCooling = parseJson(opState.cooling, {});
    basePosting.cooling = parsedCooling && typeof parsedCooling === 'object' ? parsedCooling : {};
  } else if (!basePosting.cooling || typeof basePosting.cooling !== 'object') {
    basePosting.cooling = {};
  }

  const rawRun = parseJson(opState['telegramUi.run'], null);
  const hasExplicitRun = Boolean(rawRun && typeof rawRun === 'object' && Object.keys(rawRun).length > 0);
  let runMeta = {};
  let scopeKnown = false;
  if (hasExplicitRun) {
    runMeta = { ...rawRun };
    if (!Array.isArray(runMeta.accountIds) && runMeta.runId && runMeta.runId === snapshot.cycle?.runId) {
      runMeta.accountIds = accounts.filter(a => a.enabled).map(a => a.id);
    }
    if (typeof runMeta.scopeKnown === 'boolean') {
      scopeKnown = runMeta.scopeKnown;
    } else {
      scopeKnown = Boolean(
        runMeta.runId &&
        (Array.isArray(runMeta.itemIds) || Boolean(suppRow.has_run_item_ids) || Array.isArray(runMeta.accountIds))
      );
    }
  } else if (snapshot.cycle?.state === 'running' && snapshot.cycle?.runId) {
    runMeta = {
      runId: snapshot.cycle.runId,
      accountIds: accounts.map(a => a.id),
      cursor: 0,
      stopAfterSuccess: false
    };
    scopeKnown = true;
  }

  const runTotals = (snapshot.cycle?.runId && runMeta.runId === snapshot.cycle.runId && Array.isArray(runMeta.attemptLedger))
    ? computeRunTotals(runMeta)
    : (snapshot.runTotals ?? null);

  const enriched = {
    ...snapshot,
    accounts,
    active: Number(snapshot.active || 0),
    settings,
    ...(settings.schedule ? { schedule: settings.schedule } : {}),
    quota: {
      ...(snapshot.quota || {}),
      day: quotaDay,
      dailyQuota: settings.dailyQuota ?? snapshot.quota?.dailyQuota
    },
    burnedSubnets,
    posting: basePosting,
    runTotals
  };

  const etaProjection = buildEtaProjection({
    snapshot: enriched,
    scopeKnown,
    hasPredispatchRetries: Boolean(suppRow.has_predispatch_retries),
    boundPendingRows: parseJson(suppRow.bound_pending_rows, [])
  });

  enriched.eta = computeDashboardEta({
    cycle: enriched.cycle || { state: 'stopped', runId: null },
    settings,
    accounts,
    accountChecks: enriched.accountChecks || {},
    posting: basePosting,
    runMeta,
    etaProjection,
    quotaDay,
    now: nowIso
  });

  return enriched;
}

class PgDashboardReader {
  constructor(poolOrConfig = {}, { clock = () => Date.now(), timeoutMs = 900 } = {}) {
    if (poolOrConfig && typeof poolOrConfig.query === 'function') {
      this.pool = poolOrConfig;
      this.ownsPool = false;
    } else {
      this.pool = createPool(poolOrConfig || {});
      this.ownsPool = true;
    }
    this.clock = clock;
    this.timeoutMs = timeoutMs;
    this.closed = false;
    this.pending = new Set();
    this._postCountsCache = { clockKey: null, rows: null };
  }

  _cancelBackend(pid) {
    if (!Number.isInteger(pid) || pid <= 0 || !this.pool || typeof this.pool.query !== 'function') {
      return Promise.resolve();
    }
    return this.pool.query('SELECT pg_cancel_backend($1)', [pid]).catch(() => {});
  }

  async _readSupplemental(snapshot, { day, nowIso, entry }) {
    if (!snapshot || typeof snapshot !== 'object') return snapshot;
    if (this.closed || entry?.aborted || !this.pool || typeof this.pool.query !== 'function') {
      return enrichDashboardSnapshot(snapshot, {}, { day, nowIso });
    }
    try {
      const res = await this.pool.query(SUPPLEMENTAL_DASHBOARD_SQL);
      const suppRow = res?.rows?.[0];
      if (!suppRow || typeof suppRow !== 'object') {
        return enrichDashboardSnapshot(snapshot, {}, { day, nowIso });
      }
      return enrichDashboardSnapshot(snapshot, suppRow, { day, nowIso });
    } catch {
      const fallback = enrichDashboardSnapshot(snapshot, {}, { day, nowIso });
      fallback.eta = buildUnavailableEta(fallback.cycle?.state, fallback.posting, fallback.settings);
      return fallback;
    }
  }

  read(day = null) {
    if (this.closed) {
      return Promise.reject(
        Object.assign(new Error('PG_DASHBOARD_READER_CLOSED'), { code: 'PG_DASHBOARD_READER_CLOSED' })
      );
    }
    const nowIso = new Date(this.clock()).toISOString();
    let timer = null;
    const entry = { reject: null, timer: null, pid: null, aborted: false };

    const timeoutPromise = new Promise((_, reject) => {
      entry.reject = reject;
      timer = setTimeout(() => {
        entry.aborted = true;
        this.pending.delete(entry);
        if (entry.pid) this._cancelBackend(entry.pid);
        reject(Object.assign(new Error('PG_DASHBOARD_READ_TIMEOUT'), { code: 'PG_DASHBOARD_READ_TIMEOUT' }));
      }, this.timeoutMs);
      timer.unref?.();
      entry.timer = timer;
    });

    this.pending.add(entry);
    const snapshotPromise = getDashboardSnapshot(this.pool, {
      day,
      now: nowIso,
      statementTimeoutMs: this.timeoutMs,
      postCountsCache: this._postCountsCache,
      onBackendPid: pid => {
        entry.pid = pid;
        if (entry.aborted) {
          this._cancelBackend(pid);
        }
      }
    })
      .then(snapshot => this._readSupplemental(snapshot, { day, nowIso, entry }))
      .finally(() => {
        if (timer) clearTimeout(timer);
        this.pending.delete(entry);
      });

    return Promise.race([snapshotPromise, timeoutPromise]);
  }

  async close() {
    if (this.closed) return;
    this.closed = true;
    const cancelPromises = [];
    for (const entry of this.pending) {
      entry.aborted = true;
      if (entry.timer) clearTimeout(entry.timer);
      if (entry.pid) cancelPromises.push(this._cancelBackend(entry.pid));
      if (entry.reject) {
        entry.reject(Object.assign(new Error('PG_DASHBOARD_READER_CLOSED'), { code: 'PG_DASHBOARD_READER_CLOSED' }));
      }
    }
    this.pending.clear();
    if (cancelPromises.length > 0) {
      await Promise.allSettled(cancelPromises);
    }
    if (this.ownsPool && this.pool && typeof this.pool.end === 'function') {
      await this.pool.end();
    }
  }
}

module.exports = {
  PgDashboardReader,
  NormalizedDashboardReader: PgDashboardReader,
  DashboardDeliveryLoop,
  SUPPLEMENTAL_DASHBOARD_SQL,
  enrichDashboardSnapshot,
  computeDashboardEta
};

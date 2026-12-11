'use strict';

const { isPublicIp } = require('./publicIp');
const { accountCapacity, riyadhDay } = require('./quota');
const { escapeHtml, clean, richTable, preTable } = require('./tableUtils');
const { getDefaultTemplateRegistry } = require('./templateRegistry');
const { isConfirmedBanned, isCaptchaPending, isSelectedAccountVisible, isUnverifiedStatus } = require('./accounts');

function normalizeSubnet24(value) {
  if (typeof value !== 'string') return null;
  const parts = value.split('/')[0].trim().split('.');
  if (parts.length < 3) return null;
  const [a, b, c] = parts;
  if (![a, b, c].every(p => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255)) return null;
  return `${Number(a)}.${Number(b)}.${Number(c)}.0/24`;
}

function riyadhDayBoundsMs(day) {
  const startMs = Date.parse(`${day}T00:00:00.000+03:00`);
  if (!Number.isFinite(startMs)) return { startMs: -Infinity, endMs: Infinity };
  return { startMs, endMs: startMs + 86_400_000 };
}

const NON_VPN_CONTROL_ERRORS = new Set([
  'ACCOUNT_NOT_FOUND',
  'VERIFY_ACCOUNT_FAILED',
  'CONTROL_COMMAND_WAIT_TIMEOUT',
  'CONTROL_COMMAND_NOT_FOUND',
  'CONTROL_COMMAND_EXPIRED',
  'ATTEMPT_ABORTED',
  'ATTEMPT_TIMEOUT',
  'ENGINE_SHUTTING_DOWN',
  'ENGINE_QUIESCING',
  'DAILY_QUOTA_EXHAUSTED',
  'MAX_PROJECT_SESSIONS_EXCEEDED',
  'DUPLICATE_SESSION_LEASE',
  'DIRECT_X_IDENTITY_READ_UNAVAILABLE',
  'DIRECT_X_CAPTCHA',
  'DIRECT_X_BANNED',
  'AUTH_REJECTED',
  'UNAUTHORIZED'
]);
const VPN_ROUTE_SOURCES = new Set(['vpn-health', 'engine-precheck', 'engine-dispatch']);

function isVpnRouteFailureObservation(vpn) {
  if (!vpn || vpn.healthy !== false) return false;
  const errCode = String(vpn.errorCode || '').trim().toUpperCase();
  const reasonText = String(vpn.reason || '').trim().toLowerCase();
  if (errCode && NON_VPN_CONTROL_ERRORS.has(errCode)) return false;
  if (!errCode && ['account_not_found', 'attempt_aborted', 'attempt_timeout', 'daily_quota_exhausted'].includes(reasonText)) {
    return false;
  }
  if (
    /^(VPN_|PROXY_|SOCKS_|SUBNET_)/.test(errCode) ||
    [
      'vpn_container_unhealthy', 'container_not_healthy', 'ip_leak_detected', 'subnet_blacklisted',
      'proxy_unreachable', 'proxy_unreachable_after_connect', 'vpn_not_ready', 'vpn_route_not_ready',
      'vpn_route_unhealthy', 'server_ip_unavailable', 'no_slot_allocated', 'vpn_readiness_timeout',
      'vpn_mapping_conflict'
    ].includes(reasonText) ||
    /vpn|proxy|socks|subnet|ip_leak|container_not_healthy/i.test(`${errCode} ${reasonText}`)
  ) {
    return true;
  }
  return VPN_ROUTE_SOURCES.has(String(vpn.source || '').trim());
}

function isLedgerPreDispatchRetry(entry) {
  return Boolean(entry && (entry.preDispatchRetry === true || entry.outcome === 'pre_dispatch_retry'));
}

function isAttemptPreDispatchRetry(attempt) {
  return Boolean(
    attempt &&
    attempt.phase !== 'dispatching' &&
    !attempt.dispatchStartedAt &&
    (attempt.preDispatchRetry === true || attempt.outcomeState === 'pre_dispatch_retry' || attempt.outcome === 'pre_dispatch_retry') &&
    (!attempt.outcomeState || attempt.outcomeState === 'failed' || attempt.outcomeState === 'pre_dispatch_retry')
  );
}

function resolveAccountTableTemplates(options = {}) {
  if (options?.templates?.accountTable) return options.templates.accountTable;
  if (options?.templates?.statuses && options?.templates?.headers) return options.templates;
  const registry = options?.templateRegistry || getDefaultTemplateRegistry();
  return registry.getTemplates().accountTable;
}

function formatRiyadhHm(isoOrMs) {
  const ms = typeof isoOrMs === 'number' ? isoOrMs : Date.parse(String(isoOrMs || ''));
  if (!Number.isFinite(ms)) return null;
  const d = new Date(ms + 3 * 3_600_000);
  const hh = String(d.getUTCHours()).padStart(2, '0');
  const mm = String(d.getUTCMinutes()).padStart(2, '0');
  return `${hh}:${mm}`;
}

function getValidHealthyVpnObservation(observation, { slot, checkGeneration, burnedSubnets, nowMs }) {
  if (!observation || observation.slot !== slot) return false;
  if (observation.checkGeneration !== checkGeneration) return false;
  if (observation.healthy !== true || observation.isolated !== true || !isPublicIp(observation.ip)) return false;
  if (isIpBurned(observation.ip, burnedSubnets)) return false;
  if (typeof observation.checkedAt !== 'string' || !observation.checkedAt.trim()) return false;
  const checkedMs = Date.parse(observation.checkedAt);
  return Number.isFinite(checkedMs) && checkedMs <= nowMs;
}

function getActiveVpnRouteFailure(account, state = {}, { now = new Date() } = {}) {
  if (!account || !account.id || !state || !Object.hasOwn(state.vpnSlots || {}, account.id)) return null;
  const slot = state.vpnSlots[account.id];
  if (!Number.isInteger(slot) || slot < 0 || slot >= 5) return null;
  if (!account.checkGeneration || typeof account.checkGeneration !== 'string') return null;
  const vpn = state.telegramUi?.accountChecks?.[account.id]?.vpn;
  if (!vpn || vpn.slot !== slot || vpn.checkGeneration !== account.checkGeneration) return null;
  if (!isVpnRouteFailureObservation(vpn)) return null;
  const nowMs = new Date(now).getTime();
  if (!Number.isFinite(nowMs)) return null;
  const vpnMs = parseTimestampMs(vpn.checkedAt);
  if (Number.isFinite(vpnMs) && vpnMs > nowMs) return null;
  const burnedSubnets = buildBurnedSubnetSet(state);
  const ls = getValidHealthyVpnObservation(vpn.lastSuccess, {
    slot, checkGeneration: account.checkGeneration, burnedSubnets, nowMs
  }) ? vpn.lastSuccess : null;
  if (!ls) return { vpn, lastSuccess: null };
  const lsMs = Date.parse(ls.checkedAt);
  if (!Number.isFinite(vpnMs) || vpnMs > lsMs) return { vpn, lastSuccess: ls };
  if (vpnMs === lsMs) {
    const vpnOrder = Number(vpn.observationOrder);
    const lsOrder = Number(ls.observationOrder);
    if (!Number.isFinite(vpnOrder) || !Number.isFinite(lsOrder) || vpnOrder >= lsOrder) {
      return { vpn, lastSuccess: ls };
    }
  }
  return null;
}

function accountStatus(account, options = {}) {
  const statuses = resolveAccountTableTemplates(options).statuses;
  if (isConfirmedBanned(account)) return statuses.banned;
  if (isCaptchaPending(account)) return statuses.captcha;
  const status = String(account?.status || '').trim();
  if (account?.enabled === false || status === 'معزول (3 إخفاقات)') return statuses.disabled;
  if (options?.state) {
    const vpnFail = getActiveVpnRouteFailure(account, options.state, { now: options.now || new Date() });
    if (vpnFail) {
      const lsHm = vpnFail.lastSuccess?.checkedAt ? formatRiyadhHm(vpnFail.lastSuccess.checkedAt) : null;
      if (lsHm) return `VPN غير متاح (آخر نجاح ${lsHm})`;
      const failHm = vpnFail.vpn?.checkedAt ? formatRiyadhHm(vpnFail.vpn.checkedAt) : null;
      return failHm ? `VPN غير متاح (${failHm})` : 'VPN غير متاح';
    }
  }
  if (isUnverifiedStatus(status)) return 'غير محقق';
  return statuses.enabled;
}

function getVisibleAccounts(state, { all = false } = {}) {
  const allAccounts = Array.isArray(state?.accounts) ? state.accounts : [];
  return all ? allAccounts : allAccounts.filter(isSelectedAccountVisible);
}

function getItemArchivedAttempts(item) {
  if (!item) return [];
  const list = Array.isArray(item.archivedAttempts) ? item.archivedAttempts.filter(Boolean) : [];
  if (item.archivedAttempt && !list.includes(item.archivedAttempt)) {
    return [...list, item.archivedAttempt];
  }
  return list;
}

function resolveAttemptBucket(attempt) {
  if (!attempt || typeof attempt !== 'object') return null;
  if (isAttemptPreDispatchRetry(attempt)) return 'preDispatchRetries';
  const stateVal = attempt.outcomeState || attempt.outcome;
  if (stateVal === 'published' || stateVal === 'succeeded') return 'succeeded';
  if (stateVal === 'ambiguous') return 'ambiguous';
  if (stateVal === 'failed') return 'failed';
  if (attempt.phase === 'dispatching' && (attempt.failedAt || attempt.failure || attempt.errorCode)) return 'ambiguous';
  if (attempt.failedAt || attempt.failure || attempt.errorCode) return 'failed';
  return null;
}

function getCurrentRunStats(state) {
  const run = state?.telegramUi?.run;
  const result = new Map();
  if (!run?.runId) return result;
  const addStat = (accountId, bucket) => {
    if (!accountId || !['succeeded', 'failed', 'ambiguous', 'preDispatchRetries'].includes(bucket)) return;
    const stats = result.get(accountId) || { succeeded: 0, failed: 0, ambiguous: 0, preDispatchRetries: 0 };
    stats[bucket]++;
    result.set(accountId, stats);
  };
  const seenTokens = new Set();
  const itemsWithRunAttempts = new Set();
  const itemsWithTerminalRunAttempt = new Set();
  const unmatchedTokenlessLedger = new Map();
  const retryTokens = new Set();
  const retryItems = new Set();
  // Register exclusions before counting either source. A marked receipt must
  // suppress its unmarked mirror too, without suppressing a later terminal attempt.
  const excludeRetry = (itemId, token) => {
    if (itemId != null) retryItems.add(itemId);
    if (token) retryTokens.add(token);
  };
  for (const entry of Array.isArray(run.attemptLedger) ? run.attemptLedger : []) {
    if (entry && (!entry.runId || entry.runId === run.runId) && isLedgerPreDispatchRetry(entry)) {
      excludeRetry(entry.itemId, entry.attemptToken);
    }
  }
  for (const item of state?.items || []) {
    for (const attempt of getItemArchivedAttempts(item)) {
      if (attempt?.runId === run.runId && isAttemptPreDispatchRetry(attempt)) {
        excludeRetry(item.id, attempt.token);
      }
    }
  }

  for (const entry of Array.isArray(run.attemptLedger) ? run.attemptLedger : []) {
    if (!entry || (entry.runId && entry.runId !== run.runId)) continue;
    const isRetry = isLedgerPreDispatchRetry(entry) || (entry.attemptToken && retryTokens.has(entry.attemptToken));
    const bucket = isRetry ? 'preDispatchRetries' : (entry.outcome === 'published' ? 'succeeded' : entry.outcome);
    if (!['succeeded', 'failed', 'ambiguous', 'preDispatchRetries'].includes(bucket) || !entry.accountId) continue;
    if (isRetry) excludeRetry(entry.itemId, entry.attemptToken);
    if (entry.attemptToken) {
      if (seenTokens.has(entry.attemptToken)) continue;
      seenTokens.add(entry.attemptToken);
    } else {
      const key = `${entry.itemId || ''}:${entry.accountId}:${bucket}`;
      unmatchedTokenlessLedger.set(key, (unmatchedTokenlessLedger.get(key) || 0) + 1);
    }
    if (!isRetry && entry.itemId) {
      itemsWithRunAttempts.add(entry.itemId);
      if (bucket === 'succeeded' || bucket === 'ambiguous') {
        itemsWithTerminalRunAttempt.add(entry.itemId);
      }
    }
    addStat(entry.accountId, bucket);
  }

  for (const item of state?.items || []) {
    if (!item) continue;
    for (const attempt of getItemArchivedAttempts(item)) {
      if (!attempt || attempt.runId !== run.runId) continue;
      const isRetry = (attempt.token && retryTokens.has(attempt.token)) || isAttemptPreDispatchRetry(attempt);
      const bucket = isRetry ? 'preDispatchRetries' : resolveAttemptBucket(attempt);
      if (!bucket) continue;
      if (isRetry) excludeRetry(item.id, attempt.token);
      const accountId = attempt.accountId || item.accountId;
      if (!accountId) continue;
      const markItemProgress = () => {
        if (!isRetry && item.id != null) {
          itemsWithRunAttempts.add(item.id);
          if (bucket === 'succeeded' || bucket === 'ambiguous') {
            itemsWithTerminalRunAttempt.add(item.id);
          }
        }
      };
      if (attempt.token) {
        if (seenTokens.has(attempt.token)) {
          markItemProgress();
          continue;
        }
        seenTokens.add(attempt.token);
      } else {
        const key = `${item.id || ''}:${accountId}:${bucket}`;
        const prev = unmatchedTokenlessLedger.get(key) || 0;
        if (prev > 0) {
          unmatchedTokenlessLedger.set(key, prev - 1);
          markItemProgress();
          continue;
        }
      }
      markItemProgress();
      addStat(accountId, bucket);
    }
  }

  const ids = new Set(Array.isArray(run.itemIds) ? run.itemIds : []);
  const seenItems = new Set();
  for (const item of state?.items || []) {
    if (!item || !ids.has(item.id) || seenItems.has(item.id)) continue;
    seenItems.add(item.id);
    const hasPriorRunAttempt = itemsWithRunAttempts.has(item.id);
    if (hasPriorRunAttempt && (itemsWithTerminalRunAttempt.has(item.id) || !['published', 'ambiguous'].includes(item.state))) {
      continue;
    }
    if (!hasPriorRunAttempt && item.archivedAttempt?.runId && item.archivedAttempt.runId !== run.runId) continue;
    if (Array.isArray(item.archivedAttempts) && item.archivedAttempts.length > 0 && item.archivedAttempts.every(a => a?.runId && a.runId !== run.runId)) continue;
    if (run.startedAt && item.publishedAt && Date.parse(item.publishedAt) < Date.parse(run.startedAt)) continue;
    const contentRejected = item.state === 'cancelled' && (
      item.archivedAttempt?.failure === 'content_rejected' ||
      ['tweet_text_too_long', 'text_too_long', 'tweet_too_long', 'rejected_length_exceeded'].includes(item.reason)
    );
    if (retryItems.has(item.id) && !contentRejected && !['published', 'ambiguous'].includes(item.state)) continue;
    const bucket = contentRejected ? 'failed' : { published: 'succeeded', failed: 'failed', ambiguous: 'ambiguous' }[item.state];
    if (!bucket) continue;
    const accountId = hasPriorRunAttempt
      ? (item.accountId || item.payload?.account)
      : (item.accountId || item.archivedAttempt?.accountId || item.payload?.account);
    if (!accountId) continue;
    addStat(accountId, bucket);
  }
  return result;
}

// Current-run totals across all accounts. The internal 'ambiguous' bucket is
// intentionally NOT part of the displayed totals.
function getCurrentRunTotals(state) {
  const totals = { succeeded: 0, failed: 0, preDispatchRetries: 0 };
  for (const stats of getCurrentRunStats(state).values()) {
    totals.succeeded += stats.succeeded;
    totals.failed += stats.failed;
    totals.preDispatchRetries += stats.preDispatchRetries;
  }
  return totals;
}

function parseTimestampMs(ts) {
  if (typeof ts === 'number') return Number.isFinite(ts) ? ts : NaN;
  if (typeof ts !== 'string' || !ts.trim()) return NaN;
  return Date.parse(ts);
}

// Compute Riyadh-day dashboard counters matching PostgreSQL's publish_results +
// post_attempts semantics without double-counting ledger/archived/item/outcome views.
function getTodayDashboardTotals(state = {}, { now = new Date() } = {}) {
  const day = riyadhDay(now);
  const { startMs, endMs } = riyadhDayBoundsMs(day);
  const inToday = ts => {
    const ms = parseTimestampMs(ts);
    return Number.isFinite(ms) && ms >= startMs && ms < endMs;
  };
  const run = state?.telegramUi?.run;
  const runStartedToday = run?.startedAt ? inToday(run.startedAt) : true;
  const runItemIds = new Set(Array.isArray(run?.itemIds) ? run.itemIds : []);

  const totals = { todaySuccess: 0, todayFailed: 0, todayPreDispatchRetries: 0 };
  const byAccount = new Map();
  const addToday = (accountId, bucket) => {
    if (bucket === 'succeeded') totals.todaySuccess++;
    else if (bucket === 'failed') totals.todayFailed++;
    else if (bucket === 'preDispatchRetries') totals.todayPreDispatchRetries++;
    else return;
    if (!accountId) return;
    const stats = byAccount.get(accountId) || { succeeded: 0, failed: 0, preDispatchRetries: 0 };
    stats[bucket]++;
    byAccount.set(accountId, stats);
  };

  const retryTokens = new Set();
  const legacyRetryByAccount = new Map();
  const seenLegacyTokens = new Set();
  const noteLegacyRetry = (accountId, token) => {
    if (!accountId) return;
    if (token) {
      if (seenLegacyTokens.has(token)) return;
      seenLegacyTokens.add(token);
    }
    legacyRetryByAccount.set(accountId, (legacyRetryByAccount.get(accountId) || 0) + 1);
  };

  const ledgerEntries = Array.isArray(run?.attemptLedger) ? run.attemptLedger : [];
  for (const entry of ledgerEntries) {
    if (!entry) continue;
    const entryToday = entry.at != null ? inToday(entry.at) : runStartedToday;
    if (!entryToday) continue;
    if (isLedgerPreDispatchRetry(entry)) {
      if (entry.attemptToken) retryTokens.add(entry.attemptToken);
      if (entry.outcome === 'failed') noteLegacyRetry(entry.accountId, entry.attemptToken);
    }
  }
  for (const item of state?.items || []) {
    for (const attempt of getItemArchivedAttempts(item)) {
      const attTs = attempt.completedAt ?? attempt.failedAt ?? attempt.publishedAt ?? attempt.at ?? attempt.startedAt ?? attempt.claimedAt;
      const attToday = attTs != null
        ? inToday(attTs)
        : ((!attempt.runId || attempt.runId === run?.runId) ? runStartedToday : false);
      if (!attToday) continue;
      if (isAttemptPreDispatchRetry(attempt)) {
        if (attempt.token) retryTokens.add(attempt.token);
        if (attempt.outcomeState === 'failed' || !attempt.outcomeState) {
          noteLegacyRetry(attempt.accountId || item.accountId, attempt.token);
        }
      }
    }
  }

  const seenTokens = new Set();
  const unmatchedTokenlessLedger = new Map();
  const itemsPublishedToday = new Set();
  const itemsFailedToday = new Set();
  const itemsAmbiguousToday = new Set();
  const markItemOutcome = (itemId, bucket) => {
    if (itemId == null) return;
    if (bucket === 'succeeded') itemsPublishedToday.add(itemId);
    else if (bucket === 'failed') itemsFailedToday.add(itemId);
    else if (bucket === 'ambiguous') itemsAmbiguousToday.add(itemId);
  };

  for (const entry of ledgerEntries) {
    if (!entry) continue;
    const entryToday = entry.at != null ? inToday(entry.at) : runStartedToday;
    if (!entryToday) continue;
    const isRetry = isLedgerPreDispatchRetry(entry) || (entry.attemptToken && retryTokens.has(entry.attemptToken));
    const bucket = isRetry ? 'preDispatchRetries' : (entry.outcome === 'published' ? 'succeeded' : entry.outcome);
    if (!['succeeded', 'failed', 'ambiguous', 'preDispatchRetries'].includes(bucket)) continue;
    if (entry.attemptToken) {
      if (seenTokens.has(entry.attemptToken)) continue;
      seenTokens.add(entry.attemptToken);
    } else {
      const key = `${entry.itemId || ''}:${entry.accountId || ''}:${bucket}`;
      unmatchedTokenlessLedger.set(key, (unmatchedTokenlessLedger.get(key) || 0) + 1);
    }
    markItemOutcome(entry.itemId, bucket);
    if (bucket !== 'ambiguous') addToday(entry.accountId || '', bucket);
  }

  for (const item of state?.items || []) {
    if (!item) continue;
    for (const attempt of getItemArchivedAttempts(item)) {
      const attTs = attempt.completedAt ?? attempt.failedAt ?? attempt.publishedAt ?? attempt.at ?? attempt.startedAt ?? attempt.claimedAt;
      const attToday = attTs != null
        ? inToday(attTs)
        : ((!attempt.runId || attempt.runId === run?.runId) ? runStartedToday : false);
      if (!attToday) continue;
      const isRetry = (attempt.token && retryTokens.has(attempt.token)) || isAttemptPreDispatchRetry(attempt);
      const bucket = isRetry ? 'preDispatchRetries' : resolveAttemptBucket(attempt);
      if (!bucket) continue;
      const accountId = attempt.accountId || item.accountId || '';
      if (attempt.token) {
        if (seenTokens.has(attempt.token)) {
          markItemOutcome(item.id, bucket);
          continue;
        }
        seenTokens.add(attempt.token);
      } else {
        const key = `${item.id || ''}:${accountId}:${bucket}`;
        const prev = unmatchedTokenlessLedger.get(key) || 0;
        if (prev > 0) {
          unmatchedTokenlessLedger.set(key, prev - 1);
          markItemOutcome(item.id, bucket);
          continue;
        }
      }
      markItemOutcome(item.id, bucket);
      if (bucket !== 'ambiguous') addToday(accountId, bucket);
    }
  }

  const seenItems = new Set();
  for (const item of state?.items || []) {
    if (!item || (item.id != null && seenItems.has(item.id))) continue;
    if (item.id != null) seenItems.add(item.id);
    const accountId = item.accountId || item.archivedAttempt?.accountId || item.payload?.account || '';
    if (item.state === 'published') {
      if (itemsPublishedToday.has(item.id)) continue;
      const ts = item.publishedAt ?? item.completedAt;
      const isToday = ts != null ? inToday(ts) : (runItemIds.has(item.id) && runStartedToday);
      if (isToday) {
        itemsPublishedToday.add(item.id);
        addToday(accountId, 'succeeded');
      }
    } else if (item.state === 'failed') {
      if (itemsFailedToday.has(item.id) || itemsAmbiguousToday.has(item.id)) continue;
      const ts = item.completedAt ?? item.failedAt ?? item.archivedAttempt?.failedAt;
      const isToday = ts != null ? inToday(ts) : (runItemIds.has(item.id) && runStartedToday);
      if (isToday) {
        itemsFailedToday.add(item.id);
        addToday(accountId, 'failed');
      }
    } else if (item.state === 'cancelled') {
      const contentRejected = item.archivedAttempt?.failure === 'content_rejected' ||
        ['tweet_text_too_long', 'text_too_long', 'tweet_too_long', 'rejected_length_exceeded'].includes(item.reason);
      if (!contentRejected || itemsFailedToday.has(item.id)) continue;
      const ts = item.completedAt ?? item.cancelledAt ?? item.archivedAttempt?.failedAt;
      const isToday = ts != null ? inToday(ts) : (runItemIds.has(item.id) && runStartedToday);
      if (isToday) {
        itemsFailedToday.add(item.id);
        addToday(accountId, 'failed');
      }
    }
  }

  const dayOutcomes = state?.posting?.attemptOutcomes?.[day];
  if (dayOutcomes && typeof dayOutcomes === 'object') {
    for (const [accountId, counters] of Object.entries(dayOutcomes)) {
      if (!counters || typeof counters !== 'object') continue;
      const accStats = byAccount.get(accountId) || { succeeded: 0, failed: 0, preDispatchRetries: 0 };
      const rawRetries = counters.preDispatchRetries ?? counters.pre_dispatch_retry;
      const outcomeRetries = Number.isSafeInteger(rawRetries) && rawRetries > 0 ? rawRetries : 0;
      if (outcomeRetries > accStats.preDispatchRetries) {
        totals.todayPreDispatchRetries += (outcomeRetries - accStats.preDispatchRetries);
      }
      const rawFailed = Number.isSafeInteger(counters.failed) && counters.failed > 0 ? counters.failed : 0;
      const hasExplicitRetryBucket = Object.hasOwn(counters, 'preDispatchRetries') || Object.hasOwn(counters, 'pre_dispatch_retry');
      const legacyRetrySubtract = hasExplicitRetryBucket ? 0 : (legacyRetryByAccount.get(accountId) || 0);
      const confirmedFailed = Math.max(0, rawFailed - legacyRetrySubtract);
      if (confirmedFailed > accStats.failed) {
        totals.todayFailed += (confirmedFailed - accStats.failed);
      }
    }
  }

  return totals;
}

function buildBurnedSubnetSet(state = {}) {
  const burned = new Set();
  for (const entry of Array.isArray(state?.burnedSubnets) ? state.burnedSubnets : []) {
    const raw = typeof entry === 'string' ? entry : entry?.subnet;
    const norm = normalizeSubnet24(raw);
    if (norm) burned.add(norm);
  }
  return burned;
}

function isIpBurned(ip, burnedSubnets) {
  if (!burnedSubnets || burnedSubnets.size === 0) return false;
  const subnet = normalizeSubnet24(ip);
  return !subnet || burnedSubnets.has(subnet);
}

function getAccountExitIp(account, state = {}) {
  // Only an observed route bound to this account's current explicit slot is
  // evidence. Legacy IP fields, host IPs and list order cannot prove a route.
  if (!account || account.enabled === false || accountStatus(account) === 'غير مفعل') return '-';
  if (!Object.hasOwn(state.vpnSlots || {}, account.id)) return '-';
  const slot = state.vpnSlots[account.id];
  const observation = state.telegramUi?.accountChecks?.[account.id]?.vpn;
  if (!Number.isInteger(slot) || slot < 0 || slot >= 5 || observation?.slot !== slot) return '-';
  if (observation.checkGeneration !== account.checkGeneration) return '-';
  if (observation.healthy !== true || observation.isolated !== true || !isPublicIp(observation.ip)) return '-';
  if (isIpBurned(observation.ip, buildBurnedSubnetSet(state))) return '-';
  return observation.ip;
}

// Presentation only: a past successful observation is not a live route check.
// Keep getAccountExitIp strict for callers making current-route decisions.
function getAccountIpDisplay(account, state = {}, { now = new Date() } = {}) {
  if (!account || !account.id) return '-';
  if (!Object.hasOwn(state?.vpnSlots || {}, account.id)) return '-';
  const slot = state.vpnSlots[account.id];
  if (!Number.isInteger(slot) || slot < 0 || slot >= 5) return '-';
  if (!account.checkGeneration || typeof account.checkGeneration !== 'string') return '-';
  const vpn = state.telegramUi?.accountChecks?.[account.id]?.vpn;
  if (!vpn) return '-';
  const nowMs = new Date(now).getTime();
  if (!Number.isFinite(nowMs)) return '-';

  const burnedSubnets = buildBurnedSubnetSet(state);
  const isValidHealthyObs = observation => getValidHealthyVpnObservation(observation, {
    slot, checkGeneration: account.checkGeneration, burnedSubnets, nowMs
  });

  if (getActiveVpnRouteFailure(account, state, { now: nowMs })) {
    return '-';
  }

  const candidates = [vpn.lastSuccess, vpn].filter(isValidHealthyObs);
  if (!candidates.length) return '-';
  candidates.sort((a, b) => {
    const diff = Date.parse(b.checkedAt) - Date.parse(a.checkedAt);
    if (diff !== 0) return diff;
    return (Number(b.observationOrder) || 0) - (Number(a.observationOrder) || 0);
  });
  return candidates[0].ip;
}

function formatAccountTable(state, { now = new Date(), refreshingIds, all = false, mode = 'rich', templates = null, templateRegistry = null } = {}) {
  const tpl = resolveAccountTableTemplates({ templates, templateRegistry });
  const accounts = getVisibleAccounts(state, { all });
  const rows = accounts.map((account, i) => {
    const capacity = accountCapacity(state, account, now);
    const ip = getAccountIpDisplay(account, state, { now });
    const cleanUser = account.username ? clean(account.username).replace(/^@+/, '').trim() : '';
    const accountCell = cleanUser ? `<a href="https://x.com/${encodeURIComponent(cleanUser)}">@${cleanUser}</a>` : tpl.unverifiedUsername;
    return [
      String(i + 1),
      accountCell,
      `${Number.isFinite(capacity.used) ? capacity.used : '?'} / ${capacity.limit === Infinity ? '∞' : capacity.limit}`.replace(/ /g, ''),
      ip,
      refreshingIds?.has(account.id) ? tpl.statuses.refreshing : accountStatus(account, { templates: tpl, state, now })
    ];
  });
  const table = mode === 'box'
    ? preTable(tpl.headers, rows, tpl.caption)
    : richTable(tpl.headers, rows, tpl.caption);
  return [table, ...(!rows.length ? [`\n${tpl.emptyMessage}`] : [])].join('\n');
}

module.exports = { formatAccountTable, getAccountExitIp, getAccountIpDisplay, getCurrentRunStats, getCurrentRunTotals, getTodayDashboardTotals, getVisibleAccounts, accountStatus, escapeHtml, clean, preTable, richTable };

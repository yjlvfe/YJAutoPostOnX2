'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs/promises');
const { accountCapacity, quotaAdmission, estimateCycle, evaluateForecastAccount, riyadhDay } = require('./quota');
const { DEFAULT_SETTINGS, DEFAULT_UI_REFRESH_INTERVAL_MS, DEFAULT_NORMALIZED_DASHBOARD_INTERVAL_MS, boundUiInterval, parseDuration, formatDuration } = require('./settings');
const { riyadhDateParts, scheduleOccurrence, sameOccurrence, matchesScheduleOccurrence } = require('./scheduling');
const { TelegramFlows } = require('./telegramFlows');
const { preTable, richTable, formatAccountTable, getVisibleAccounts, getAccountIpDisplay, getCurrentRunTotals, getTodayDashboardTotals, clean, escapeHtml } = require('./accountTable');
const { isConflict409 } = require('./singleInstance');
const {
  moveItemToQueueTail,
  isProvenPreDispatch,
  isClaimableInState,
  protectedTextKeys,
  MAX_PRE_DISPATCH_RETRIES = 3,
  recoverPreDispatchItem: queueRecoverPreDispatchItem,
  recoverInFlightItem: queueRecoverInFlightItem,
  isChallengeOrLockedResult: queueIsChallengeOrLockedResult
} = require('./queue');
const { getDefaultTemplateRegistry, formatTemplate } = require('./templateRegistry');
const { logStructured, sanitizeError, extractErrorCode } = require('./structuredLogger');
const {
  isCaptchaStatus,
  isBannedStatus,
  isUnverifiedStatus,
  isAccountInactive,
  isConfirmedBanned,
  evaluateAccountUse,
  applyOwnerEnabled,
  resolveLegacyCookiePath
} = require('./accounts');
const { isPublicIp } = require('./publicIp');

const CALLBACK_SCHEMA_VERSION = 1;
const SUPPORTED_CALLBACK_SCHEMA_VERSIONS = Object.freeze([1]);
const MAX_CALLBACK_DATA_BYTES = 128;
const FORBIDDEN_CALLBACK_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
// A persisted binding is a reservation, including disabled/unconfirmed drains.
// Only the VPN resource owner may release it; activation never garbage-collects.
function reservedActivationSlot(state, accountId) {
  const slots = state.vpnSlots || {};
  const used = new Set();
  for (const raw of Object.values(slots)) {
    const slot = Number(raw);
    if (!Number.isInteger(slot) || slot < 0 || slot >= 5 || used.has(slot)) return null;
    used.add(slot);
  }
  if (Object.hasOwn(slots, accountId)) return Number(slots[accountId]);
  return [0, 1, 2, 3, 4].find(slot => !used.has(slot)) ?? null;
}
const CHALLENGE_OR_LOCKED_VALUES = new Set(['captcha', 'challenge', 'locked', 'challenge_required']);
const SAFE_NAV_ACTIONS = new Set(['main', 'refresh', 'menu', 'work', 'settings', 'accounts', 'back', 'delay', 'schedule', 'quota', 'browse', 'toggle']);
const SAFE_ACC_ACTIONS = new Set(['list', 'browse', 'toggle_menu', 'select', 'details', 'check_session', 'check_vpn', 'refresh', 'enable', 'disable', 'delete', 'toggle', 'all_disable']);
const SAFE_CYCLE_ACTIONS = new Set(['start', 'stop', 'refresh']);

// G3 legacy callback compatibility matrix. Pre-V3.2 inline buttons carried NO version
// segment; unversioned payloads are accepted ONLY when namespace, action and value shape
// exactly match what the pre-V3.2 panels emitted. Panel token/owner/chat proof is still
// enforced afterwards by the handlers (callbackPanel/_verifyAnyPanelCallback) and
// idempotency receipts are claimed before any side effect. Anything else fails closed.
// Sunset: the adapter may be removed once every persisted telegram_panels /
// telegram_interface_panels row has been republished by V3.2 (all rows carry
// callbackSchema>=1 or are retired) AND LEGACY_CALLBACK_SUNSET_MS has elapsed since
// deployment; until then tokens rotate naturally and current panels are never invalidated.
const LEGACY_CALLBACK_SUNSET_MS = 30 * 24 * 60 * 60 * 1000;
const LEGACY_PANEL_TOKEN = /^[A-Za-z0-9_-]{1,64}$/;
const LEGACY_OWNER_INDEX = /^[A-Za-z0-9_-]{1,64}:(?:\d{1,3}|all)$/;
const LEGACY_CALLBACK_MATRIX = Object.freeze({
  cycle: { actions: ['start', 'stop', 'refresh'], value: v => LEGACY_PANEL_TOKEN.test(v || '') },
  flow: { actions: ['confirm', 'cancel'], value: v => LEGACY_PANEL_TOKEN.test(v || '') },
  acctoggle: { actions: ['toggle', 'all_disable'], value: v => LEGACY_OWNER_INDEX.test(v || '') },
  accmanage: {
    actions: ['select', 'enable', 'disable', 'verify_captcha', 'delete_prompt', 'delete_confirm', 'check_session', 'check_vpn', 'list'],
    value: v => LEGACY_OWNER_INDEX.test(v || '')
  },
  delay: { actions: ['set_min', 'set_max'], value: v => v === 'prompt' },
  schedule_btn: {
    actions: ['toggle', 'set_time'],
    value: (v, action) => action === 'toggle' ? (v === 'enable' || v === 'disable') : v === 'prompt'
  }
});

function isLegacyCallbackShapeValid(namespace, action, value) {
  const rule = LEGACY_CALLBACK_MATRIX[namespace];
  if (!rule) return true; // nav/acc are V3.2-native and keep their own validation
  return rule.actions.includes(action) && rule.value(value, action);
}

function isChallengeOrLockedResultSafe(result) {
  if (typeof queueIsChallengeOrLockedResult === 'function') {
    return queueIsChallengeOrLockedResult(result);
  }
  if (!result || typeof result !== 'object') return false;
  if (result.captcha === true || result.challenge === true || result.locked === true) return true;
  const norm = v => (typeof v === 'string' ? v.trim().toLowerCase() : '');
  return CHALLENGE_OR_LOCKED_VALUES.has(norm(result.accountFailure))
    || CHALLENGE_OR_LOCKED_VALUES.has(norm(result.state))
    || CHALLENGE_OR_LOCKED_VALUES.has(norm(result.status))
    || CHALLENGE_OR_LOCKED_VALUES.has(norm(result.reason));
}

function recoverPreDispatchItemSafe(state, item, options = {}) {
  if (typeof queueRecoverPreDispatchItem === 'function') {
    return queueRecoverPreDispatchItem(state, item, options);
  }
  if (!item || (item.state !== 'processing' && item.state !== 'dispatch_started')) return { recovered: false, preDispatch: false };
  if (!isProvenPreDispatch(item)) return { recovered: false, preDispatch: false };
  const nextRetries = (Number.isSafeInteger(item.preDispatchRetries) ? item.preDispatchRetries : 0) + 1;
  item.preDispatchRetries = nextRetries;
  delete item.attempt;
  delete item.claimedAt;
  if (nextRetries >= (options.maxRetries || MAX_PRE_DISPATCH_RETRIES)) {
    item.state = 'failed';
    item.outcome = 'failed';
    item.reason = 'pre_dispatch_retry_limit_exceeded';
    return { recovered: true, preDispatch: true, exhausted: true, state: 'failed', preDispatchRetries: nextRetries };
  }
  item.state = 'pending';
  moveItemToQueueTail(state, item);
  return { recovered: true, preDispatch: true, exhausted: false, state: 'pending', preDispatchRetries: nextRetries };
}

function recoverInFlightItemSafe(state, item, options = {}) {
  if (typeof queueRecoverInFlightItem === 'function') {
    return queueRecoverInFlightItem(state, item, options);
  }
  if (!item || (item.state !== 'processing' && item.state !== 'dispatch_started')) return { recovered: false, preDispatch: false };
  const pre = recoverPreDispatchItemSafe(state, item, options);
  if (pre.recovered) return pre;
  item.state = options.targetOutcome === 'failed' ? 'failed' : 'ambiguous';
  item.outcome = item.state;
  item.reason = options.reason || 'restart';
  return { recovered: true, preDispatch: false, exhausted: false, state: item.state };
}

function parseVersionToken(segment) {
  const m = /^v(?:=)?(\d+)$/i.exec(String(segment || '').trim());
  return m ? Number(m[1]) : null;
}

function resolveHandlerForCallback(namespace, action) {
  if (namespace === 'cycle') {
    if (!SAFE_CYCLE_ACTIONS.has(action)) return null;
    return 'cycleControl';
  }
  if (namespace === 'nav') {
    if (!SAFE_NAV_ACTIONS.has(action)) return null;
    return 'navControl';
  }
  if (namespace === 'acc') {
    if (!SAFE_ACC_ACTIONS.has(action)) return null;
    return 'accountControl';
  }
  if (namespace === 'acctoggle') return 'accountToggle';
  if (namespace === 'accmanage') return 'accountManage';
  if (namespace === 'delay') return 'delayControl';
  if (namespace === 'schedule_btn') return 'scheduleControl';
  if (namespace === 'flow') return 'flowControl';
  return null;
}

function parseVersionedCallbackPayload(request = {}, raw = null) {
  const rawData = typeof raw?.callback_query?.data === 'string'
    ? raw.callback_query.data
    : typeof request?.parsed?.data === 'string'
      ? request.parsed.data
      : null;

  if (rawData == null) {
    // Direct programmatic calls in internal tests without raw callback_query.data
    if (request?.parsed && typeof request.parsed === 'object') {
      const explicitV = request.parsed.v ?? request.parsed.version ?? request.parsed.schemaVersion;
      if (explicitV != null && Number(explicitV) !== CALLBACK_SCHEMA_VERSION) {
        return {
          ok: false,
          version: Number(explicitV),
          incompatibleVersion: true,
          reason: 'unsupported_callback_version'
        };
      }
      const namespace = request.parsed.namespace || null;
      const action = request.parsed.action || null;
      const handlerName = request.action || (namespace ? resolveHandlerForCallback(namespace, action) : null);
      return {
        ok: true,
        version: CALLBACK_SCHEMA_VERSION,
        handlerName,
        namespace,
        action,
        value: request.parsed.value ?? null,
        parsed: { ...request.parsed, schemaVersion: CALLBACK_SCHEMA_VERSION }
      };
    }
    return { ok: false, invalidSchema: true, reason: 'missing_callback_payload' };
  }

  const trimmed = rawData.trim();
  if (!trimmed || Buffer.byteLength(rawData, 'utf8') > MAX_CALLBACK_DATA_BYTES || /[\0\r\n]/.test(rawData)) {
    return { ok: false, invalidSchema: true, reason: 'invalid_callback_format', data: rawData };
  }

  if (trimmed.startsWith('{')) {
    let obj;
    try {
      obj = JSON.parse(trimmed);
    } catch {
      return { ok: false, invalidSchema: true, reason: 'invalid_callback_json', data: rawData };
    }
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
      return { ok: false, invalidSchema: true, reason: 'invalid_callback_object', data: rawData };
    }
    for (const key of Object.keys(obj)) {
      if (FORBIDDEN_CALLBACK_KEYS.has(key)) {
        return { ok: false, invalidSchema: true, reason: 'forbidden_callback_key', data: rawData };
      }
    }
    const rawVersion = obj.v ?? obj.version ?? obj.schemaVersion;
    const version = typeof rawVersion === 'string' ? (parseVersionToken(rawVersion) ?? Number(rawVersion)) : rawVersion;
    if (!Number.isInteger(version) || !SUPPORTED_CALLBACK_SCHEMA_VERSIONS.includes(version)) {
      return {
        ok: false,
        version: rawVersion ?? null,
        incompatibleVersion: true,
        reason: rawVersion == null ? 'missing_callback_version' : 'unsupported_callback_version',
        data: rawData
      };
    }
    let namespace = typeof obj.ns === 'string' ? obj.ns : typeof obj.namespace === 'string' ? obj.namespace : '';
    let action = typeof obj.action === 'string' ? obj.action : '';
    if (!namespace && action.includes(':')) {
      const [nsPart, actPart] = action.split(':', 2);
      namespace = nsPart;
      action = actPart;
    }
    const handlerName = resolveHandlerForCallback(namespace, action);
    if (!handlerName) {
      return {
        ok: false,
        version,
        incompatibleAction: true,
        namespace,
        action,
        reason: 'unsupported_callback_action',
        data: rawData
      };
    }
    const valParts = [];
    if (obj.token != null) valParts.push(String(obj.token));
    else if (obj.generation != null) valParts.push(String(obj.generation));
    if (obj.index != null) valParts.push(String(obj.index));
    else if (obj.value != null && obj.token == null && obj.generation == null) valParts.push(String(obj.value));
    const value = valParts.length ? valParts.join(':') : (obj.value != null ? String(obj.value) : null);
    return {
      ok: true,
      version,
      handlerName,
      namespace,
      action,
      value,
      expectedChatId: obj.chatId ?? obj.chat ?? null,
      expectedUserId: obj.userId ?? obj.user ?? null,
      expectedMessageId: obj.messageId ?? obj.msgId ?? null,
      parsed: { namespace, action, value, data: rawData, schemaVersion: version }
    };
  }

  let parts = rawData.split(':');
  let explicitVersion = null;
  const leadVersion = parseVersionToken(parts[0]);
  if (leadVersion !== null) {
    if (!SUPPORTED_CALLBACK_SCHEMA_VERSIONS.includes(leadVersion)) {
      return {
        ok: false,
        version: leadVersion,
        incompatibleVersion: true,
        reason: 'unsupported_callback_version',
        data: rawData
      };
    }
    explicitVersion = leadVersion;
    parts = parts.slice(1);
  }

  const [namespace = '', action = '', ...rest] = parts;
  if (!namespace || !action) {
    return { ok: false, invalidSchema: true, incompatibleAction: true, reason: 'incomplete_callback_payload', data: rawData };
  }

  let effectiveRest = rest;
  if (effectiveRest.length > 0) {
    const inlineVersion = parseVersionToken(effectiveRest[0]);
    if (inlineVersion !== null) {
      if (!SUPPORTED_CALLBACK_SCHEMA_VERSIONS.includes(inlineVersion)) {
        return {
          ok: false,
          version: inlineVersion,
          incompatibleVersion: true,
          namespace,
          action,
          reason: 'unsupported_callback_version',
          data: rawData
        };
      }
      explicitVersion = inlineVersion;
      if (effectiveRest.length > 1 || !(namespace === 'nav' && action === 'refresh')) {
        effectiveRest = effectiveRest.slice(1);
      }
    }
  }

  const handlerName = resolveHandlerForCallback(namespace, action);
  if (!handlerName) {
    return {
      ok: false,
      version: explicitVersion ?? CALLBACK_SCHEMA_VERSION,
      incompatibleAction: true,
      namespace,
      action,
      reason: 'unsupported_callback_action',
      data: rawData
    };
  }

  const value = effectiveRest.length ? effectiveRest.join(':') : null;
  if (!isLegacyCallbackShapeValid(namespace, action, value)) {
    return {
      ok: false,
      version: explicitVersion ?? CALLBACK_SCHEMA_VERSION,
      invalidSchema: true,
      incompatibleAction: true,
      namespace,
      action,
      reason: 'invalid_callback_value_shape',
      data: rawData
    };
  }
  return {
    ok: true,
    version: explicitVersion ?? CALLBACK_SCHEMA_VERSION,
    explicitVersion,
    handlerName,
    namespace,
    action,
    value,
    parsed: { namespace, action, value, data: rawData, schemaVersion: explicitVersion ?? CALLBACK_SCHEMA_VERSION }
  };
}

const MAX_ACTIVE_ACCOUNTS = 5;
const MAX_SCHEDULE_PREP_LAG_MS = 30 * 60 * 1000;

function isNotifyResultSuppressed(res) {
  const isDeliveredItem = item => Boolean(item && (item.status
    ? item.status === 'fulfilled' && item.value && (item.value.ok === true || item.value.message_id != null || item.value.result?.message_id != null)
    : (item.ok === true || item.message_id != null || item.result?.message_id != null)));
  return res === null || res === false || (Array.isArray(res) && !res.some(isDeliveredItem));
}

const PENDING_VPN_RELEASES = new WeakMap();
function trackVpnRelease(store, accountId, promise) {
  if (!store || !accountId || !promise || typeof promise.then !== 'function') return promise;
  let map = PENDING_VPN_RELEASES.get(store);
  if (!map) { map = new Map(); PENDING_VPN_RELEASES.set(store, map); }
  map.set(String(accountId), promise);
  promise.finally(() => { if (map.get(String(accountId)) === promise) map.delete(String(accountId)); }).catch(() => {});
  return promise;
}
async function awaitVpnRelease(store, accountId) {
  if (!store || !accountId) return;
  const map = PENDING_VPN_RELEASES.get(store);
  const pending = map?.get(String(accountId));
  if (pending) await pending.catch(() => {});
}

const ISOLATION_REASONS = {
  BANNED: 'محظور قطعي (Permanent Ban)',
  CAPTCHA: 'تحدي أمني / كابتشا (Security Challenge / CAPTCHA)',
  STRIKES_EXCEEDED: 'تجاوز 3 إخفاقات طبيعية (Exceeded 3 qualified strikes)',
  COOKIE_REJECTED: 'رفض جلسة الكوكيز (Session rejected / invalid cookies)'
};

function formatIsolationReason(reason) {
  if (!reason) return ISOLATION_REASONS.STRIKES_EXCEEDED;
  const str = String(reason).toLowerCase().trim();
  if (/banned|محظور|suspended|permanent/i.test(str)) {
    return ISOLATION_REASONS.BANNED;
  }
  if (/captcha|كابتشا|challenge|security/i.test(str)) {
    return ISOLATION_REASONS.CAPTCHA;
  }
  if (/cookie|جلسة|session|auth_rejected|token|كوكيز/i.test(str)) {
    return ISOLATION_REASONS.COOKIE_REJECTED;
  }
  if (/strike|failure|إخفاق|3|three/i.test(str)) {
    return ISOLATION_REASONS.STRIKES_EXCEEDED;
  }
  return reason;
}

function buildIsolationMessage({ username, reason, otherActiveCount = 0 }) {
  const cleanUsername = username ? `@${String(username).replace(/^@/, '')}` : 'الحساب';
  const formattedReason = formatIsolationReason(reason);
  const captchaInstruction = ' (حل التحقق من X بنفسك عبر الموقع/التطبيق الرسمي ثم اضغط تم الحل)';
  const extra = formattedReason === ISOLATION_REASONS.CAPTCHA ? captchaInstruction : '';

  if (reason === 'auth_session_unverified' || String(reason).includes('غير محقق')) {
    if (otherActiveCount > 0) {
      return `⚠️ تنبيه للحساب ${cleanUsername}: جلسة غير مؤكدة / السبب غير محدد (auth_session_unverified). تم إيقاف الحساب، ومواصلة الدورة عبر بقية الحسابات (${otherActiveCount}). يرجى فحص الحساب عبر الموقع الرسمي لـ X.`;
    }
    return `⚠️ تنبيه للحساب ${cleanUsername}: جلسة غير مؤكدة / السبب غير محدد (auth_session_unverified). تم إيقاف الحساب وتوقفت الدورة. يرجى فحص الحساب عبر الموقع الرسمي لـ X.`;
  }

  if (otherActiveCount > 0) {
    return `تم عزل الحساب ${cleanUsername} تلقائياً (السبب: ${formattedReason})${extra} ومواصلة الدورة عبر بقية الحسابات (${otherActiveCount}).`;
  }
  return `تم عزل الحساب ${cleanUsername} تلقائياً (السبب: ${formattedReason})${extra}. لا توجد حسابات مؤهلة متبقية؛ توقفت الدورة.`;
}

const formatDurationAdaptive = seconds => {
  if (!Number.isFinite(seconds)) return '-';
  const n = Math.max(0, Math.ceil(seconds));
  if (n < 3600) {
    const mins = Math.floor(n / 60);
    const secs = n % 60;
    return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
  }
  const hours = Math.floor(n / 3600);
  const mins = Math.floor((n % 3600) / 60);
  return `${String(hours).padStart(2, '0')}:${String(mins).padStart(2, '0')}`;
};
const formatElapsedHms = seconds => {
  if (!Number.isFinite(seconds) || seconds < 0) return '00:00:00';
  const total = Math.floor(seconds);
  const hours = Math.floor(total / 3600);
  const mins = Math.floor((total % 3600) / 60);
  const secs = total % 60;
  return `${String(hours).padStart(2, '0')}:${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
};
const riyadhClockFormatter = new Intl.DateTimeFormat('en-GB', {
  timeZone: 'Asia/Riyadh', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23'
});
function formatRiyadhClock(ms) {
  if (!Number.isFinite(ms) || !Number.isFinite(new Date(ms).getTime())) return '-';
  return riyadhClockFormatter.format(new Date(ms));
}
const durationText = seconds => formatDurationAdaptive(seconds);
// A pacing deadline can survive the last eligible item/account. It is not a
// scheduled post in that case. ETA-only uncertainty need not erase a real wait.
function hasScheduledPost(view, now) {
  const { eta } = view;
  return (view.cycleState === 'running' || (view.cycleState == null && view.running)) &&
    Number.isFinite(eta?.nextAt) && eta.nextAt >= now && eta.remaining !== 0 &&
    !eta.reason?.startsWith('account_') &&
    !['not_running', 'quota_day_mismatch', 'run_scope_unknown', 'unresolved_publish', 'external_wait'].includes(eta.reason);
}
const token = () => crypto.randomBytes(12).toString('hex');
const cycleRunning = state => ['running', 'stopping'].includes(state?.cycle?.state);
const validText = value => typeof value === 'string' && value.trim() && true;
const eligible = account =>
  Boolean(account) &&
  account.enabled !== false &&
  !account.needsOwnerCaptcha &&
  !isCaptchaStatus(account.status) &&
  !isBannedStatus(account.status) &&
  !account.banned &&
  !account.suspended &&
  account.status !== 'معزول (3 إخفاقات)' &&
  typeof account.cookieFile === 'string' &&
  account.cookieFile.trim();
const validSettings = settings => Number.isSafeInteger(settings.delayMs) && settings.delayMs >= 0 && (settings.dailyQuota == null || (Number.isSafeInteger(settings.dailyQuota) && settings.dailyQuota > 0));

class TelegramUi {
  constructor({ bot, vpnManager, runtimeReady = async () => ({ ready: false, reasons: ['مكونات النشر الفعلي غير جاهزة'] }), launch, clock = () => new Date(), inlineStyles = true, downloadDocument, downloadDocumentToFile, isolatedVerifier, onCycleFinished, onCycleStop, onPanelTask, notify, accountRefreshRetryMs = 2000, autoStartTicker = true, exportTodayLinks, normalizedDashboardReader = null, normalizedDashboardIntervalMs: explicitNormalizedDashboardIntervalMs = undefined, uiRefreshIntervalMs: explicitUiRefreshIntervalMs = undefined, backgroundClockEditIntervalMs, panelTransientRetryBaseMs = 2000, panelTransientRetryMaxAttempts = 5, prepareCycle = null, drainWorkers = null, workerPool = null, templateRegistry = null, ...rest }) {
    this.exportTodayLinks = exportTodayLinks;
    this.bot = bot; this.vpnManager = vpnManager || null; this.runtimeReady = runtimeReady; this.launch = launch; this.clock = clock; this.inlineStyles = inlineStyles;
    this.isolatedVerifier = isolatedVerifier;
    this.accountRefreshJob = null; this.accountRefreshRetryMs = accountRefreshRetryMs; this.destroyed = false;
    this.prepareCycle = prepareCycle || rest.prepareWorkers || null;
    this.drainWorkers = drainWorkers || null;
    this.workerPool = workerPool || rest.workerPool || null;
    this.templateRegistry = templateRegistry || getDefaultTemplateRegistry();
    this.controlFlights = new Map();
    this.controlTasks = new Set();
    this.controlTaskGeneration = 0;
    this.stopGeneration = 0;
    this.pendingStartAbortController = null;
    this.pendingStartAbortControllers = new Set();
    this.pendingStartCommand = null;
    this._notifiedPendingStartIds = new Set();
    this.activeStartFlight = null;
    this.isPreparing = false;
    this.preparingGeneration = 0;
    this.normalizedDashboardReader = normalizedDashboardReader;
    this._explicitNormalizedDashboardInterval = Number.isFinite(explicitNormalizedDashboardIntervalMs);
    this._explicitUiRefreshInterval = Number.isFinite(explicitUiRefreshIntervalMs);
    this.uiRefreshIntervalMs = this._explicitUiRefreshInterval
      ? boundUiInterval(explicitUiRefreshIntervalMs, DEFAULT_UI_REFRESH_INTERVAL_MS)
      : boundUiInterval(this.bot?.settings?.cache?.uiRefreshIntervalMs, DEFAULT_UI_REFRESH_INTERVAL_MS);
    this.normalizedDashboardIntervalMs = this._explicitNormalizedDashboardInterval
      ? explicitNormalizedDashboardIntervalMs
      : 1000;
    this._normalizedLoopIntervalMs = (this._explicitNormalizedDashboardInterval && explicitNormalizedDashboardIntervalMs >= 1000)
      ? explicitNormalizedDashboardIntervalMs
      : boundUiInterval(this.bot?.settings?.cache?.normalizedDashboardIntervalMs, DEFAULT_NORMALIZED_DASHBOARD_INTERVAL_MS);
    this._explicitBackgroundClockInterval = Number.isFinite(backgroundClockEditIntervalMs) && backgroundClockEditIntervalMs >= 0;
    this.backgroundClockEditIntervalMs = this._explicitBackgroundClockInterval ? backgroundClockEditIntervalMs : 30000;
    this._processedCallbackReceipts = new Set();
    this._templateRerenderTimer = null;
    this._pendingTemplateRerenderPromise = null;
    this._pendingTemplateRerenderSettle = null;
    this._inFlightTemplateRerender = null;
    this._unsubscribeSettings = null;
    this._unsubscribeTemplates = null;
    this.normalizedDashboardLoop = null;
    this.normalizedPanelSnapshot = null;
    this.normalizedPanelSignature = null;
    this.panelBlockedUntil = new Map();
    this.panelLastEdit = new Map();
    this.panelLastDiscreteSignature = new Map();
    this._inFlightPanelEdits = new Set();
    this.lastTelegram429At = 0;
    this.pendingPanelDeliveries = new Set();
    this.panelRetryTimers = new Map();
    this.coalescedPanelTimers = new Map();
    this._pendingCoalescedForce = new Set();
    this.chatEditBudgetMs = Number.isFinite(rest.chatEditBudgetMs) && rest.chatEditBudgetMs >= 0 ? rest.chatEditBudgetMs : 2000;
    this.enableAutoIpProbe = rest.enableAutoIpProbe !== false;
    this.ipProbeTimeoutMs = Number.isFinite(rest.ipProbeTimeoutMs) && rest.ipProbeTimeoutMs > 0 ? rest.ipProbeTimeoutMs : 5000;
    this.maxIpProbeConcurrency = Number.isInteger(rest.maxIpProbeConcurrency) && rest.maxIpProbeConcurrency > 0 ? Math.min(5, rest.maxIpProbeConcurrency) : 5;
    this.ipProbeRetryBaseMs = Number.isFinite(rest.ipProbeRetryBaseMs) && rest.ipProbeRetryBaseMs > 0 ? rest.ipProbeRetryBaseMs : 30_000;
    this.ipProbeRetryMaxMs = Number.isFinite(rest.ipProbeRetryMaxMs) && rest.ipProbeRetryMaxMs > 0 ? rest.ipProbeRetryMaxMs : 300_000;
    this._ipProbeInFlight = new Map();
    this._ipProbeQueue = [];
    this._ipProbeActiveCount = 0;
    this._ipProbeBackoff = new Map();
    this.panelTransientRetryBaseMs = Number.isFinite(panelTransientRetryBaseMs) ? panelTransientRetryBaseMs : 2000;
    this.panelTransientRetryMaxAttempts = Number.isInteger(panelTransientRetryMaxAttempts) && panelTransientRetryMaxAttempts >= 0 ? panelTransientRetryMaxAttempts : 5;
    this.panelTransientRetryCounts = new Map();
    this.transitionalBubbles = new Map();
    this.onPanelTask = typeof onPanelTask === 'function' ? onPanelTask : null;
    this.stallAlertSent = false;
    this.rawNotify = notify;
    this.notify = async (text, options) => {
      if (!this.rawNotify) return null;
      if (typeof text === 'string') {
        if (text.includes('جميع الحسابات غير مؤهلة أو في فترة انتظار')) {
          if (this.stallAlertSent) {
            logStructured(this.bot?.logger, {
              level: 'info',
              component: 'telegram_ui',
              event: 'notification_suppressed',
              operation: 'notify',
              result: 'suppressed',
              suppressionReason: 'stall_alert_already_sent'
            });
            return null;
          }
          const out = await this.rawNotify(text, options);
          if (!isNotifyResultSuppressed(out)) this.stallAlertSent = true;
          return out;
        }
        if (/إخفاق مؤقت|محاولة (1|2) من 3|strike [12]\b/i.test(text)) {
          logStructured(this.bot?.logger, {
            level: 'info',
            component: 'telegram_ui',
            event: 'notification_suppressed',
            operation: 'notify',
            result: 'suppressed',
            suppressionReason: 'transient_strike_suppressed'
          });
          return null;
        }
        if (text.includes('تم عزل الحساب') && !text.includes('(السبب:')) {
          text = text
            .replace(/\(كابتشا\)/g, `(السبب: ${ISOLATION_REASONS.CAPTCHA})`)
            .replace(/\(محظور\)/g, `(السبب: ${ISOLATION_REASONS.BANNED})`)
            .replace(/\(معزول \(3 إخفاقات\)\)/g, `(السبب: ${ISOLATION_REASONS.STRIKES_EXCEEDED})`)
            .replace(/\(جلسة مرفوضة\)/g, `(السبب: ${ISOLATION_REASONS.COOKIE_REJECTED})`);
        }
      }
      return this.rawNotify(text, options);
    };
    this.onCycleFinished = onCycleFinished; this.onCycleStop = onCycleStop; this.job = null; this.activeRun = null; this.panelLocks = new Map(); this.actionLocks = new Map(); this.refreshTask = null;
    this.flows = new TelegramFlows(this, { downloadDocument, downloadDocumentToFile, isolatedVerifier });
    const { TransientNotices } = require('./transientNotices');
    if (this.bot?.store?.load && this.bot?.store?.update && this.bot?.transport?.deleteMessage) {
      this.transientNotices = new TransientNotices({
        store: this.bot.store, transport: this.bot.transport,
        clock: () => new Date(this.clock()).getTime(), logger: this.bot.logger
      });
    }
    this._subscribeSettingsMutation();
    this._subscribeTemplateRegistry();
    if (autoStartTicker) this.startTicker();
  }
  _tpl(dotPath, fallback = '') {
    return typeof this.templateRegistry?.get === 'function' ? this.templateRegistry.get(dotPath, fallback) : fallback;
  }
  _tplFormat(dotPath, vars = {}, fallback = '') {
    if (typeof this.templateRegistry?.format === 'function') {
      return this.templateRegistry.format(dotPath, vars, fallback);
    }
    return formatTemplate(fallback, vars);
  }
  _refreshStaticMenusFromTemplates() {
    if (!this.bot?.transport?.keyboard) return;
    const mainTitle = this._tpl('menus.main', 'القائمة الرئيسية');
    const settingsTitle = this._tpl('menus.settings', 'الإعدادات');
    this.staticMenus = { main: { text: mainTitle, reply_markup: this.bot.transport.keyboard('main') } };
    this.settingsMenus = [false, true].map(enabled => ({
      text: settingsTitle,
      reply_markup: this.bot.transport.keyboard('settings', null, { styles: { 'الجدولة': enabled ? 'success' : 'danger' } })
    }));
    this.accountsMenu = this.bot.transport.keyboard('accounts', [['الحسابات', 'تفعيل / إلغاء تفعيل', 'رجوع']]);
  }
  refreshNoticeKeyboard() {
    const label = this._tpl('notices.staleRefreshButton', '🔄 تحديث اللوحة');
    return {
      inline_keyboard: [[
        { text: label, callback_data: 'nav:refresh:v1', ...(this.inlineStyles ? { style: 'primary' } : {}) }
      ]]
    };
  }
  _subscribeSettingsMutation() {
    if (this._unsubscribeSettings || typeof this.bot?.settings?.onMutation !== 'function') return;
    this._unsubscribeSettings = this.bot.settings.onMutation((nextSettings, meta) => {
      this._applySettingsIntervals(nextSettings, meta);
    }, { emitInitial: true });
  }
  _applySettingsIntervals(nextSettings = {}, meta = {}) {
    if (this.destroyed || !nextSettings || typeof nextSettings !== 'object') return;
    const isInitial = meta?.reason === 'initial';
    let uiChanged = false;
    let normChanged = false;

    if (!this._explicitUiRefreshInterval && nextSettings.uiRefreshIntervalMs != null) {
      const nextUi = boundUiInterval(nextSettings.uiRefreshIntervalMs, DEFAULT_UI_REFRESH_INTERVAL_MS);
      if (nextUi !== this.uiRefreshIntervalMs) {
        this.uiRefreshIntervalMs = nextUi;
        uiChanged = true;
      }
      if (!this._explicitNormalizedDashboardInterval && !isInitial && nextSettings.normalizedDashboardIntervalMs == null) {
        this.normalizedDashboardIntervalMs = nextUi;
      }
    }

    if (!this._explicitNormalizedDashboardInterval && nextSettings.normalizedDashboardIntervalMs != null) {
      const nextNorm = boundUiInterval(nextSettings.normalizedDashboardIntervalMs, DEFAULT_NORMALIZED_DASHBOARD_INTERVAL_MS);
      if (nextNorm !== this._normalizedLoopIntervalMs) {
        this._normalizedLoopIntervalMs = nextNorm;
        normChanged = true;
      }
      if (!isInitial || nextNorm !== DEFAULT_SETTINGS.normalizedDashboardIntervalMs) {
        this.normalizedDashboardIntervalMs = nextNorm;
      }
    }

    if (uiChanged && this.ticker) {
      clearInterval(this.ticker);
      this.ticker = null;
      this.syncPanelClock();
    }
    if (normChanged && this.normalizedDashboardLoop?.running) {
      this.normalizedDashboardLoop.intervalMs = this._normalizedLoopIntervalMs;
      if (typeof this.normalizedDashboardLoop.setIntervalMs === 'function') {
        this.normalizedDashboardLoop.setIntervalMs(this._normalizedLoopIntervalMs);
      } else {
        this.stopNormalizedDashboardLoop()
          .then(() => {
            if (!this.destroyed && (this.isDashboardActive() || this.hasPendingPanelDelivery())) {
              this.startNormalizedDashboardLoop();
            }
          })
          .catch(err => this._logWarn('normalized_loop_reschedule_failed', '_applySettingsIntervals', err));
      }
    }
  }
  _subscribeTemplateRegistry() {
    if (this._unsubscribeTemplates || typeof this.templateRegistry?.onReload !== 'function') return;
    this._unsubscribeTemplates = this.templateRegistry.onReload(info => this._scheduleTemplateRerender(info));
  }
  _scheduleTemplateRerender(info = {}) {
    if (this.destroyed) return Promise.resolve({ skipped: true });
    if (this._templateRerenderTimer) {
      clearTimeout(this._templateRerenderTimer);
      this._templateRerenderTimer = null;
    }
    if (!this._pendingTemplateRerenderPromise) {
      this._pendingTemplateRerenderPromise = new Promise(resolve => {
        this._pendingTemplateRerenderSettle = resolve;
      });
    }
    this._templateRerenderTimer = setTimeout(() => {
      this._templateRerenderTimer = null;
      const finish = this._pendingTemplateRerenderSettle;
      this._pendingTemplateRerenderPromise = null;
      this._pendingTemplateRerenderSettle = null;
      const run = this.rerenderActivePanelsOnTemplateReload(info)
        .then(res => {
          finish?.(res);
          return res;
        })
        .catch(err => {
          this._logWarn('template_reload_rerender_failed', '_scheduleTemplateRerender', err);
          const out = { ok: false, errorCode: extractErrorCode(err) };
          finish?.(out);
          return out;
        })
        .finally(() => {
          if (this._inFlightTemplateRerender === run) this._inFlightTemplateRerender = null;
        });
      this._inFlightTemplateRerender = run;
    }, 25);
    this._templateRerenderTimer.unref?.();
    return this._pendingTemplateRerenderPromise;
  }
  async rerenderActivePanelsOnTemplateReload(info = {}) {
    if (this.destroyed) return { skipped: true };
    this._refreshStaticMenusFromTemplates();
    this.normalizedPanelSignature = null;
    const nav = this.fastNavigation;
    if (nav) {
      if (this.normalizedPanelSnapshot) {
        const projection = this.normalizedProjectionState(this.normalizedPanelSnapshot);
        const accountsHtml = formatAccountTable(projection, {
          now: this.clock(),
          refreshingIds: this.accountRefreshJob?.pending,
          mode: 'rich',
          templateRegistry: this.templateRegistry
        });
        if (nav.panelView) {
          nav.panelView = { ...nav.panelView, mode: 'rich', accounts: accountsHtml };
          nav.html = this.renderPanelView(nav.panelView);
        }
      } else {
        const state = nav.lastObservedState || await this.bot.store.load().catch(() => null);
        if (state) {
          await nav.build(state);
          nav.accountsHtml = formatAccountTable(state, {
            now: this.clock(),
            all: true,
            refreshingIds: this.accountRefreshJob?.pending,
            mode: 'rich',
            templateRegistry: this.templateRegistry
          });
        }
      }
    }
    // Always honor 429 cooldowns & edit-busy guards; panel() coalesces retries when cooling down.
    let refreshed = 0;
    const targets = this._collectSyncActivePanelTargets();
    if (targets.length > 0) {
      for (const target of targets) {
        await this.panel(target.identity, true).catch(err => {
          if (!this._isLocalBudgetError(err) && err?.telegramCode !== 429) {
            this._logWarn('template_reload_panel_refresh_failed', 'rerenderActivePanelsOnTemplateReload', err, { chatId: target.chatKey });
          }
        });
        refreshed += 1;
      }
    } else if (!nav && this.bot?.store) {
      await this.refreshPanels(true).catch(err => {
        if (!this._isLocalBudgetError(err) && err?.telegramCode !== 429) {
          this._logWarn('template_reload_refresh_panels_failed', 'rerenderActivePanelsOnTemplateReload', err);
        }
      });
    }
    return { ok: true, templateVersion: info.version ?? this.templateRegistry?.version, refreshed };
  }
  async initializeFastNavigation() {
    const state=await this.bot.store.load();
    this._burnedSubnets = Array.isArray(state?.burnedSubnets) ? structuredClone(state.burnedSubnets) : [];
    const {FastNavigation}=require('./fastNavigation');
    this.fastNavigation=new FastNavigation(this,state);
    this.dashboardDelivery = structuredClone(state.telegramUi?.dashboardDelivery || { epoch: 0, owner: null });
    this.dashboardIntentSequence = Math.max(this.dashboardIntentSequence || 0, this.dashboardDelivery.epoch || 0);
    this.bot.store.navigationUi=this.fastNavigation;
    this.fastNavigation.unsubscribe=this.bot.store.onMutation?.(s=>this.fastNavigation.observe(s));
    this._refreshStaticMenusFromTemplates();
    // Evaluate polling from initial store state before normalized seeding so
    // an idle store performs zero normalized DB reads at boot (uxLifecycleAndCadence P2-F5/F6)
    // and an active cycle immediately seeds normalized projections on recovery.
    this.evaluateDashboardPolling();
    if (this.normalizedDashboardReader && this.isDashboardActive()) {
      try {
        const seeded = await this.readFreshDashboard();
        if (!seeded || !this.fastNavigation.panelView) {
          await this.fastNavigation.build(state);
        }
      } catch (err) {
        this._logWarn('initialize_fast_navigation_read_failed', 'initializeFastNavigation', err);
        await this.fastNavigation.build(state);
      }
    } else {
      await this.fastNavigation.build(state);
    }
    const bootPanelIds = this.getActivePanelChatIds();
    const hasAnyBootPanels = bootPanelIds.length > 0 || Object.keys(state?.telegramUi?.activePanelsByChatId || state?.telegramUi?.dashboards || {}).length > 0;
    if (bootPanelIds.length > 0) {
      const renderedAccountsHtml = String(this.fastNavigation?.panelView?.accounts || this.fastNavigation?.accountsHtml || '');
      const freshDashCount = (renderedAccountsHtml.match(/>-</g) || []).length;
      const hasStaleDashIp = bootPanelIds.some(chatKey => {
        const curSig = String(this.currentPanel(chatKey)?.signature || '');
        const renderedDashCount = (curSig.match(/>-</g) || []).length;
        return renderedDashCount > freshDashCount;
      });
      if (hasStaleDashIp) {
        void this.requestCoalescedPanelRefresh({ bypassCacheInvalidate: true, reason: 'boot_stale_ip_reconcile' }).catch(() => {});
      }
    }
    if (hasAnyBootPanels && typeof this._getVpnManager()?.acquireReadRoute === 'function') {
      void this.ensureEnabledAccountIpProbes(state, { reason: 'boot' }).catch(() => {});
    }
  }
  isDashboardActive() {
    const snapshotState = this.fastNavigation?.snapshot?.cycle?.state;
    const isPosting = ['running', 'stopping'].includes(snapshotState);
    const isChecking = Boolean(this.accountRefreshJob || (this.accountCheckTasks && this.accountCheckTasks.size > 0));
    const isPreparing = Boolean(this.isPreparing);
    return isPosting || isChecking || isPreparing;
  }
  evaluateDashboardPolling() {
    if (this.isDashboardActive() || this.hasPendingPanelDelivery()) {
      this.startNormalizedDashboardLoop();
      return;
    }
    if (this.normalizedDashboardLoop) {
      this.stopNormalizedDashboardLoop().catch(err => this._logWarn('stop_normalized_loop_failed', 'evaluateDashboardPolling', err));
    }
  }
  startNormalizedDashboardLoop() {
    if (!this.normalizedDashboardReader || this.normalizedDashboardLoop?.running || this.destroyed) return;
    const { DashboardDeliveryLoop } = require('./normalizedDashboard');
    const intervalMs = this._normalizedLoopIntervalMs
      ?? (this._explicitNormalizedDashboardInterval && this.normalizedDashboardIntervalMs >= 1000 ? this.normalizedDashboardIntervalMs : null)
      ?? DEFAULT_SETTINGS.normalizedDashboardIntervalMs
      ?? 6000;
    this.normalizedDashboardLoop = new DashboardDeliveryLoop({
      reader: { read: () => this.readDashboardSnapshot() }, intervalMs, ui: this
    });
    this.normalizedDashboardLoop.start();
  }
  async stopNormalizedDashboardLoop() {
    if (!this.normalizedDashboardLoop) return;
    const loop = this.normalizedDashboardLoop;
    this.normalizedDashboardLoop = null;
    await loop.stop().catch(err => this._logWarn('stop_normalized_loop_failed', 'stopNormalizedDashboardLoop', err));
  }
  async _finishAbortedPreparing(prepGen, panel = null) {
    if (prepGen == null || this.preparingGeneration !== prepGen) return;
    this.isPreparing = false;
    this.evaluateDashboardPolling();
    if (this.destroyed) return;
    const refreshTask = (this.normalizedDashboardReader ? this.readFreshDashboard().catch(err => this._logWarn('dashboard_read_after_abort_failed', '_finishAbortedPreparing', err)) : Promise.resolve())
      .then(() => {
        if (!this.destroyed) return this.refreshPanels(true).catch(err => this._logWarn('panel_refresh_after_abort_failed', '_finishAbortedPreparing', err));
      });
    if (panel?.deferNavigation) {
      this.trackNavigationDelivery?.(refreshTask);
      return;
    }
    await refreshTask;
  }
  async readFreshDashboard() {
    if (this.normalizedDashboardReader) {
      const snapshot = await this.readDashboardSnapshot();
      if (snapshot) {
        await this.applyNormalizedDashboardSnapshot(snapshot, { fromLoop: true });
        return snapshot;
      }
    }
    const state = await this.bot.store.load();
    if (this.fastNavigation) {
      await this.fastNavigation.build(state);
    }
    return state;
  }
  readDashboardSnapshot({ minReadAtPerf = 0 } = {}) {
    if (this.dashboardReadTask) {
      if (!(minReadAtPerf > 0) || (this.dashboardReadStartedPerf || 0) >= minReadAtPerf) {
        return this.dashboardReadTask;
      }
      const prev = this.dashboardReadTask;
      return prev.catch(() => null).then(() => this.readDashboardSnapshot({ minReadAtPerf }));
    }
    const uiSourceGeneration = this.fastNavigation?.generation || 0;
    const uiReadSequence = (this.dashboardReadSequence || 0) + 1;
    this.dashboardReadSequence = uiReadSequence;
    const started = performance.now();
    this.dashboardReadStartedPerf = started;
    const work = Promise.resolve().then(() => this.normalizedDashboardReader.read()).then(snapshot => {
      logStructured(this.bot?.logger, { component: 'telegram_ui', event: 'dashboard_snapshot_timing',
        durationMs: Math.round(performance.now() - started), operation: 'dashboard.read', result: 'confirmed',
        details: { sequence: uiReadSequence, intervalMs: this.normalizedDashboardIntervalMs || 1000 } });
      return { ...snapshot, uiSourceGeneration, uiReadSequence };
    }).catch(error => {
      this.invalidateDashboardEstimate({ uiSourceGeneration, uiReadSequence });
      throw error;
    }).finally(() => { if (this.dashboardReadTask === work) this.dashboardReadTask = null; });
    this.dashboardReadTask = work;
    return work;
  }
  invalidateDashboardEstimate({ uiSourceGeneration, uiReadSequence }) {
    const nav = this.fastNavigation;
    if (this.destroyed || !nav || nav.closed || nav.generation !== uiSourceGeneration ||
      (this.appliedDashboardSequence || 0) > uiReadSequence) return;
    // Fence older full builds, but keep the last committed counters and controls.
    nav.projectionVersion = (nav.projectionVersion || 0) + 1;
    const view = nav.panelView;
    // A missed read invalidates a forecast; it cannot clear a known hold.
    if (!view?.eta || view.eta.reason) return;
    nav.panelView = { ...view, mode: 'rich', eta: { ...view.eta, seconds: null, finishAt: null, reason: 'projection_unavailable' } };
    this.normalizedPanelSignature = null; // An identical successful read restores reliability.
    nav.html = this.renderPanelView(nav.panelView);
    // One changed render enters the existing paced delivery lane; no new timer.
    this.refreshPanels(false).catch(error => this._logWarn('panel_refresh_after_read_failure', 'dashboard.read', error));
  }
  async applyNormalizedDashboardSnapshot(snapshot, options = {}) {
    if (this.destroyed || !snapshot || !this.fastNavigation) return;
    const fromLoop = Boolean(
      options?.fromLoop ||
      options?.polling ||
      options?.isTick ||
      options?.tick ||
      options?.deliver === false ||
      (options?.generation != null && options?.forceDelivery !== true)
    );
    const nav = this.fastNavigation;
    if (!nav) return;
    if (snapshot.uiSourceGeneration != null && snapshot.uiSourceGeneration !== nav.generation) {
      if (nav.dirty && !nav.closed && !this.destroyed) {
        nav.scheduleCoalescedRefresh?.();
      }
      return;
    }
    if (snapshot.uiReadSequence != null && snapshot.uiReadSequence <= (this.appliedDashboardSequence || 0)) return;
    if (snapshot.uiReadSequence != null) this.appliedDashboardSequence = snapshot.uiReadSequence;
    // Fence full builds started before this committed small projection.
    nav.projectionVersion = (nav.projectionVersion || 0) + 1;
    nav.dirty = false;
    nav._supersededRefreshCount = 0;
    nav.eventBuild = false;
    nav.validUntil = Date.now() + (this.normalizedDashboardIntervalMs || 1000);
    const signature = JSON.stringify({
      cycle: snapshot.cycle,
      counts: snapshot.counts,
      claimablePending: snapshot.claimablePending,
      active: snapshot.active,
      accounts: snapshot.accounts,
      quota: snapshot.quota,
      vpnSlots: snapshot.vpnSlots,
      burnedSubnets: snapshot.burnedSubnets ?? snapshot.burned_subnets ?? this._burnedSubnets ?? null,
      accountChecks: snapshot.accountChecks,
      posting: snapshot.posting,
      runTotals: snapshot.runTotals,
      eta: snapshot.eta,
      dailyCounters: snapshot.dailyCounters || snapshot.daily_counters || null,
      settings: snapshot.settings ? {
        delayMinSeconds: snapshot.settings.delayMinSeconds,
        delayMaxSeconds: snapshot.settings.delayMaxSeconds,
        dailyQuota: snapshot.settings.dailyQuota
      } : null,
      preparing: Boolean(this.isPreparing),
      activeCheckCount: this.accountCheckTasks?.size || 0,
      refreshingIds: [...(this.accountRefreshJob?.pending || [])]
    });
    if (Array.isArray(snapshot.burnedSubnets) || Array.isArray(snapshot.burned_subnets)) {
      this._burnedSubnets = structuredClone(snapshot.burnedSubnets || snapshot.burned_subnets);
    }
    if (typeof this._getVpnManager()?.acquireReadRoute === 'function') {
      void this.ensureEnabledAccountIpProbes(this.normalizedProjectionState(snapshot), { reason: 'normalized_snapshot' }).catch(() => {});
    }
    this.normalizedPanelSnapshot = snapshot;
    this.fastNavigation.snapshot = { ...(this.fastNavigation.snapshot || {}), cycle: snapshot.cycle };
    const running = ['running', 'stopping'].includes(snapshot.cycle?.state);

    if (signature === this.normalizedPanelSignature) {
      if (options.skipRefreshPanels) return;
      // A projection is not a delivery receipt. Revisit undelivered/429-blocked
      // panels; panel() suppresses identical received text and honors retry_after.
      if (!fromLoop) {
        await this.refreshPanels(true);
      } else if (this.isDashboardActive() || this.hasPendingPanelDelivery()) {
        await this.refreshPanels(false);
      }
      return;
    }
    const state = this.normalizedProjectionState(snapshot);
    const nextAtMs = Date.parse(snapshot.posting?.nextPostAt || '');
    const publishingAtMs = Date.parse(snapshot.posting?.publishingAt || '');
    const eta = snapshot.eta || { seconds: null, nextAt: Number.isFinite(nextAtMs) ? nextAtMs : null,
      finishAt: null, reason: running ? 'projection_unavailable' : 'not_running' };
    const dailyCounters = snapshot.dailyCounters || snapshot.daily_counters || {};
    const countersUnavailable = snapshot.projection?.counters === 'unavailable';
    const resolvedTodaySuccess = dailyCounters.published ?? dailyCounters.todaySuccess ?? snapshot.runTotals?.succeeded ?? 0;
    const resolvedTodayFailed = dailyCounters.failed ?? dailyCounters.todayFailed ?? snapshot.runTotals?.failed ?? 0;
    const resolvedTodayRetries = dailyCounters.preDispatchRetries ?? dailyCounters.todayPreDispatchRetries ?? 0;
    const panelView = {
      eta,
      running,
      cycleState: snapshot.cycle?.state,
      preparing: Boolean(this.isPreparing),
      startedAt: Date.parse(snapshot.cycle?.startedAt || ''),
      publishingAt: publishingAtMs,
      active: getVisibleAccounts(state, { all: false }).length,
      stoppedStatus: this._tpl('dashboard.states.stopped', 'متوقف'),
      queueTotal: countersUnavailable ? null : Number(snapshot.claimablePending ?? snapshot.counts?.pending ?? 0),
      succeeded: countersUnavailable ? null : Number(resolvedTodaySuccess),
      failed: countersUnavailable ? null : Number(resolvedTodayFailed),
      todaySuccess: countersUnavailable ? null : Number(resolvedTodaySuccess),
      todayFailed: countersUnavailable ? null : Number(resolvedTodayFailed),
      todayPreDispatchRetries: countersUnavailable ? null : Number(resolvedTodayRetries),
      mode: 'rich',
      accounts: formatAccountTable(state, { now: this.clock(), refreshingIds: this.accountRefreshJob?.pending, mode: 'rich', templateRegistry: this.templateRegistry })
    };
    this.normalizedPanelSnapshot = snapshot;
    this.normalizedPanelSignature = signature;
    if (this.dashboardDelivery?.owner) {
      this.pendingPanelDeliveries ||= new Set();
      this.pendingPanelDeliveries.add(String(this.dashboardDelivery.owner.chatId));
    }
    this.fastNavigation.panelView = panelView;
    this.fastNavigation.html = this.renderPanelView(panelView);
    this.fastNavigation.snapshot = { ...(this.fastNavigation.snapshot || {}), cycle: snapshot.cycle };
    this.fastNavigation.accountsHtml = formatAccountTable(state, { now: this.clock(), all: true, refreshingIds: this.accountRefreshJob?.pending, mode: 'rich', templateRegistry: this.templateRegistry });
    this.fastNavigation.accountIds = state.accounts.map(account => account.id);
    this.fastNavigation.validUntil = Date.now() + (this.normalizedDashboardIntervalMs || 1000);
    this.syncPanelClock();
    if (options.skipRefreshPanels) return;
    if (options.polling === true) {
      // A projection update is accepted even when Telegram delivery is still
      // pending or rejected. panel() records the retry gate; callers must not
      // mistake a failed edit for a failed database projection.
      await this.refreshPanels(!this.isDashboardActive()).catch(error => this._logWarn('panel_refresh_after_projection_failed', 'applyNormalizedDashboardSnapshot', error));
    } else if (!fromLoop) {
      // Explicit projection/event paths retain their forced delivery semantics.
      await this.refreshPanels(true).catch(error => this._logWarn('panel_refresh_after_projection_failed', 'applyNormalizedDashboardSnapshot', error));
    }
  }
  normalizedProjectionState(snapshot) {
    const quota = {};
    for (const account of snapshot.accounts || []) {
      quota[snapshot.quota?.day || ''] ||= {};
      quota[snapshot.quota?.day || ''][account.id] = Number(account.quota_used || 0);
    }
    const accounts = (snapshot.accounts || []).map((account, index) => ({
      id: account.id, username: account.username, enabled: account.enabled, status: account.status,
      failures: account.failures, checkGeneration: account.check_generation,
      userId: account.user_id ?? account.userId,
      needsOwnerCaptcha: account.needs_owner_captcha === true || account.needsOwnerCaptcha === true,
      ...(account.banned != null ? { banned: Boolean(account.banned) } : {}),
      ...(account.suspended != null ? { suspended: Boolean(account.suspended) } : {}),
      ...(account.captcha != null ? { captcha: Boolean(account.captcha) } : {}),
      ...(account.challenge != null ? { challenge: Boolean(account.challenge) } : {}),
      ...(account.locked != null ? { locked: Boolean(account.locked) } : {}),
      ...(account.accountFailure != null ? { accountFailure: account.accountFailure } : {}),
      cookieFile: account.cookie_file, quota: account.quota_limit ?? null
    }));
    // Only persisted, account-bound observations may supply display evidence.
    // A sampling timestamp or list position is not proof of a route or session.
    const vpnSlots = structuredClone(snapshot.vpnSlots || {});
    const accountChecks = structuredClone(snapshot.accountChecks || {});
    const burnedSubnets = structuredClone(snapshot.burnedSubnets ?? snapshot.burned_subnets ?? this._burnedSubnets ?? []);
    return { accounts, settings: { dailyQuota: snapshot.settings?.dailyQuota ?? snapshot.quota?.dailyQuota }, posting: { quota }, vpnSlots, burnedSubnets, telegramUi: { accountChecks } };
  }
  async fastNavigate(name,request,raw) {
    const nav=this.fastNavigation,id=this.identity(raw);
    // Telegram updates use committed small projections; local callers retain the
    // in-memory path used by isolated render tests and non-Telegram helpers.
    if (Number.isSafeInteger(request?.updateId)) {
      const ownerRevision=nav.ownerRevision || 0;
      const [settings,telegramUi]=await Promise.all([this.bot.store.section('settings'),this.bot.store.section('telegramUi')]);
      nav.mergeUi({settings,telegramUi},ownerRevision);
    }
    const u=nav.user(id.key);
    // Legacy credential drafts retain their established cleanup lifecycle.
    if(u.draft){await nav.flush();return this[name](request,raw);}
    if(name==='back') {
      const backPage = u.page;
      const backPrompt = u.prompt;
      if(backPage==='account'){await nav.flush();return this.back(request,raw);}
      name=backPage==='accounts'?'menu':backPage==='delay'&&backPrompt?'delayMenu':backPage==='schedule'&&backPrompt?'scheduleMenu':'menu';
    }
    if (name === 'navControl') {
      const navAct = request.parsed?.action;
      if (navAct === 'main' && request.parsed?.value === 'back') {
        name = 'menu';
      } else {
        const resolved = await this._resolveValidNavControlTarget(id, request, raw);
        if (!resolved?.ok) {
          if (resolved?.stale) return this.stalePanel(request, raw, this._tpl('notices.defaultPanelLabel', 'بدء العمل'));
          return this.unknownCallback(request, raw);
        }
        name = resolved.targetName;
      }
    }
    await this.flows?.cleanup?.(id);
    const activeNav = require('./telegram').navigationContext.getStore();
    if (activeNav && !activeNav.isCurrent()) return { superseded: true };
    const page={menu:'main',work:'main',settings:'settings',accounts:'accounts',delayMenu:'delay',scheduleMenu:'schedule',quotaMenu:'quota'}[name];
    if(!page){
      const snapshot = nav.snapshotUser(id.key);
      if(['accountsBrowse','accountToggleMenu'].includes(name)){
        nav.patch(id,{page:'accounts',prompt:null,promptMessageId:null,draft:null,flowToken:null,confirmMessage:null,confirmAt:null});
      }else if(u.prompt!=null||u.promptMessageId!=null||u.draft!=null||u.flowToken!=null||u.confirmMessage!=null||u.confirmAt!=null){
        nav.patch(id,{prompt:null,promptMessageId:null,draft:null,flowToken:null,confirmMessage:null,confirmAt:null});
      }
      try {
        const result = await this[name](request,raw);
        if (result?.superseded) nav.restoreUser(id.key, snapshot);
        return result;
      } catch (err) {
        nav.restoreUser(id.key, snapshot);
        throw err;
      }
    }
    const nextPatch = {page,prompt:name==='quotaMenu'?'quota':null,promptMessageId:null,draft:null,flowToken:null,confirmMessage:null,confirmAt:null};
    if(name==='accounts'){
      const sent = await this.openAccountsPanel(id);
      if (!sent?.superseded) nav.patch(id, nextPatch);
      return sent;
    }
    if(name==='work'){
      const sent = await this.openWorkPanel(id,request);
      if (!sent?.superseded) {
        nav.patch(id, nextPatch);
        this.evaluateDashboardPolling();
      }
      return sent;
    }
    if(['delayMenu','scheduleMenu','quotaMenu'].includes(name)) {
      const s=nav.settings;
      let sent;
      if(name==='scheduleMenu')sent=await this.bot.transport.sendMessage(id.chat,this.scheduleText(s),{parse_mode:'HTML',reply_markup:this.scheduleKeyboard(s.schedule?.enabled),_navigation:true});
      else if(name==='delayMenu')sent=await this.bot.transport.sendMessage(id.chat,`⏱️ <b>إعدادات التأخير الزمني بين المنشورات:</b>\n\n• <b>الحد الأدنى:</b> ${Number.isSafeInteger(s.delayMinSeconds)?formatDuration(s.delayMinSeconds):'لا يوجد'}\n• <b>الحد الأعلى:</b> ${Number.isSafeInteger(s.delayMaxSeconds)?formatDuration(s.delayMaxSeconds):'لا يوجد'}\n\nاختر الحد لتعديل توقيته:`,{parse_mode:'HTML',reply_markup:{inline_keyboard:[[{text:'أدنى',callback_data:'delay:set_min:prompt',...(this.inlineStyles?{style:'primary'}:{})},{text:'أعلى',callback_data:'delay:set_max:prompt',...(this.inlineStyles?{style:'danger'}:{})}]]},_navigation:true});
      else sent=await this.bot.transport.sendMessage(id.chat,`📊 <b>إعدادات الحصة اليومية:</b>\n\nالحصة الحالية: <b>${s.dailyQuota?`${s.dailyQuota} منشور`:'غير محددة'}</b> لكل حساب.\n\nأرسل الحصة اليومية الجديدة رقماً صحيحاً أكبر من صفر (مثال: 10)، أو اضغط أي زر في القائمة للإلغاء:`,{parse_mode:'HTML',reply_markup:this.settingsMenus[s.schedule?.enabled?1:0].reply_markup,_navigation:true});
      if (!sent?.superseded) {
        nav.patch(id, nextPatch);
        this._retireTransitionalBubble(id.chat, sent);
      }
      return sent;
    }
    const payload=name==='settings'?this.settingsMenus[nav.settings.schedule?.enabled?1:0]:this.staticMenus[page];
    // ReplyKeyboardMarkup cannot be changed by editMessageText: one send is necessary.
    const sent=await this.bot.transport.sendMessage(id.chat,payload.text,{reply_markup:payload.reply_markup,_navigation:true});
    if (!sent?.superseded) {
      nav.patch(id, nextPatch);
      this._retireTransitionalBubble(id.chat, sent);
    }
    return sent;
  }
  // Panel ownership is independent of page/input navigation. History is immutable.
  /** Reserve authorized arrival order without retiring the last delivered owner. */
  async acceptDashboardIntent(id, epoch, panel = null) {
    this.dashboardDelivery ||= { epoch: 0, owner: null };
    if (!this._isAuthorizedPanelTarget(id) || epoch <= Math.max(this.dashboardDelivery.epoch || 0, this.dashboardAcceptedEpoch || 0)) return null;
    this.dashboardAcceptedEpoch = epoch;
    this.dashboardIntentSequence = Math.max(this.dashboardIntentSequence || 0, epoch);
    const current = () => !this.destroyed && this.dashboardAcceptedEpoch === epoch;
    const owner = panel ? { ...panel, chatId: id.chat, userId: id.user, deliveryEpoch: epoch } : null;
    let committed;
    if (this.bot.store.saveDashboardDelivery) {
      committed = await this.bot.store.saveDashboardDelivery({ epoch, owner }, current, { adopt: Boolean(panel) });
    } else await this.bot.store.update(state => {
      const root = state.telegramUi ||= {};
      if (!current() || (root.dashboardDelivery?.epoch || 0) >= epoch) return state;
      committed = { epoch, owner: panel ? owner : root.dashboardDelivery?.owner || null };
      root.dashboardDelivery = structuredClone(committed);
      return state;
    });
    if (!committed || !current()) return null;
    this.setDashboardDelivery(committed);
    if (panel) { this.dashboardManualDeliveryEpoch = epoch; this.requestDashboardDelivery(); }
    return epoch;
  }
  /** Retire only local retry intent when ownership changes, never transport cooldowns. */
  setDashboardDelivery(delivery) {
    const previous = this.dashboardDelivery?.owner;
    const next = delivery?.owner;
    if (previous?.deliveryEpoch !== next?.deliveryEpoch || !this.samePanel(previous, next)) {
      this.pendingPanelDeliveries?.clear();
      this.dashboardRetryAt = 0;
      this.dashboardRetryAttempts = 0;
    }
    this.dashboardDelivery = structuredClone(delivery);
  }
  /** Only the committed global owner may consume the dashboard delivery lane. */
  isLiveDashboard(chat, panel) {
    const owner = this.dashboardDelivery?.owner;
    return Boolean(owner && String(owner.chatId) === String(chat) && this.samePanel(owner, panel));
  }
  /** Wake the one sampler for manual intent or a retained final delivery. */
  requestDashboardDelivery() {
    const owner = this.dashboardDelivery?.owner;
    if (owner) { this.pendingPanelDeliveries ||= new Set(); this.pendingPanelDeliveries.add(String(owner.chatId)); }
    this.startNormalizedDashboardLoop();
  }
  panelEpoch(chat, kind = 'dashboard') { return this.panelEpochs?.get(`${chat}:${kind}`) || 0; }
  nextPanelEpoch(chat, kind = 'dashboard') {
    this.panelEpochs ||= new Map();
    const epoch = this.panelEpoch(chat, kind) + 1;
    this.panelEpochs.set(`${chat}:${kind}`, epoch);
    return epoch;
  }
  currentPanel(chat, kind = 'dashboard', root) {
    const registry = root ? root.interfacePanelsByChatId : this.fastNavigation?.interfacePanelsByChatId;
    if (registry?.[String(chat)] && Object.hasOwn(registry[String(chat)], kind)) return registry[String(chat)][kind];
    if (!root && this.interfacePanelOwners?.has(`${chat}:${kind}`)) return this.interfacePanelOwners.get(`${chat}:${kind}`);
    // Legacy aliases describe dashboards only; they never authorize accounts.
    return kind === 'dashboard' ? (root ? root.activePanelsByChatId?.[String(chat)] || root.dashboards?.[String(chat)] : this.fastNavigation?.panels?.[String(chat)] || this.panelOwners?.get(String(chat))) : null;
  }
  samePanel(a, b) { return !a && !b || Boolean(a && b && a.messageId === b.messageId && a.generation === b.generation); }
  ownsPanel(chat, panel, _epoch, kind = panel?.kind || 'dashboard') {
    const current = this.currentPanel(chat, kind);
    return !this.destroyed && Boolean(panel?.messageId) && !panel.retired && !current?.retired && this.samePanel(current, panel);
  }
  canEditPanel(chat, panel, kind = panel?.kind || 'dashboard') {
    return this.ownsPanel(chat, panel, undefined, kind) && (kind !== 'dashboard' || this.isLiveDashboard(chat, panel)) && !this.panelHandovers?.has(`${chat}:${kind}`);
  }
  async savePanel(id, panel, isCurrent = () => true, options = {}) {
    const kind = options.kind || panel.kind || 'dashboard';
    const validMessage = value => Number.isSafeInteger(value?.messageId) && value.messageId > 0;
    if (!['dashboard', 'accounts'].includes(kind) || !validMessage(panel)) return false;
    const expected = structuredClone(Object.hasOwn(options, 'expected') ? options.expected : this.currentPanel(id.chat, kind) || null);
    if (expected !== null && !validMessage(expected)) return false;
    panel = structuredClone(panel);
    const opts = { kind, expected, ...(options.deliveryIntent != null ? { deliveryIntent: options.deliveryIntent } : {}) };
    let saved = false;
    const apply = state => {
      const root = state.telegramUi ||= {};
      if (!isCurrent() || !this.samePanel(this.currentPanel(id.chat, kind, root), expected)) return false;
      if (opts.deliveryIntent != null && root.dashboardDelivery?.epoch !== opts.deliveryIntent) return false;
      if (opts.deliveryIntent != null) root.dashboardDelivery = { epoch: opts.deliveryIntent, owner: { ...panel, deliveryEpoch: opts.deliveryIntent } };
      root.interfacePanelsByChatId ||= {};
      root.interfacePanelsByChatId[String(id.chat)] ||= {};
      root.interfacePanelsByChatId[String(id.chat)][kind] = { ...panel };
      if (kind === 'dashboard') {
        root.users ||= {}; root.dashboards ||= {}; root.activePanelsByChatId ||= {};
        root.users[id.key] ||= { chatId: id.chat, userId: id.user, page: 'main' };
        for (const u of Object.values(root.users)) if (String(u.chatId) === String(id.chat)) u.panel = { ...panel };
        root.activePanelsByChatId[String(id.chat)] = { ...panel };
        root.dashboards[String(id.chat)] = { ...panel };
      }
      return true;
    };
    if (typeof this.bot.store.saveUiPanel === 'function') saved = await this.bot.store.saveUiPanel(id, panel, isCurrent, opts);
    else {
      let headerTransaction = false;
      if (this.bot.store.importTransaction) await this.bot.store.importTransaction(async repo => {
        if (typeof repo.header !== 'function' || typeof repo.saveHeader !== 'function') return;
        headerTransaction = true;
        const state = await repo.header();
        if (!apply(state) || !isCurrent()) return;
        await repo.saveHeader(state); saved = true;
      }, { uiOnly: true });
      if (!headerTransaction) await this.bot.store.update(state => { saved = apply(state); return state; });
    }
    const curAfter = this.currentPanel(id.chat, kind);
    const sameCommitted = Boolean(saved && this.samePanel(curAfter, panel));
    const deliveryStillCurrent = opts.deliveryIntent == null || this.dashboardAcceptedEpoch === opts.deliveryIntent;
    if (!saved || this.destroyed || !deliveryStillCurrent || (!isCurrent() && !sameCommitted)) return false;
    if (opts.deliveryIntent != null) this.setDashboardDelivery({ epoch: opts.deliveryIntent, owner: { ...panel, deliveryEpoch: opts.deliveryIntent } });
    this.interfacePanelOwners ||= new Map(); this.interfacePanelOwners.set(`${id.chat}:${kind}`, panel);
    const nav = this.fastNavigation;
    if (nav) { nav.ownerRevision = (nav.ownerRevision || 0) + 1; nav.interfacePanelsByChatId[String(id.chat)] ||= {}; nav.interfacePanelsByChatId[String(id.chat)][kind] = panel; }
    if (kind === 'dashboard') {
      this.panelOwners ||= new Map(); this.panelOwners.set(String(id.chat), panel);
      if (nav) {
        nav.panels[String(id.chat)] = panel; nav.panelPatches.delete(String(id.chat));
        for (const [key, u] of Object.entries(nav.users)) if (String(u.chatId) === String(id.chat)) {
          nav.users[key] = { ...u, panel };
          // Navigation patches must never become panel writers.
          if (nav.pending.has(key)) { const { panel: _panel, ...patch } = nav.pending.get(key); nav.pending.set(key, patch); }
        }
      }
    }
    return true;
  }
  async publishPanel(id, kind, render) {
    this.panelOpenLocks ||= new Map(); this.panelHandovers ||= new Set();
    const navigation = require('./telegram').navigationContext.getStore();
    const navVersion = navigation?.version;
    let deliveryIntent = kind === 'dashboard' ? navigation?.dashboardIntent : null;
    if (kind === 'dashboard' && deliveryIntent == null) {
      this.dashboardIntentSequence = Math.max(Date.now(), (this.dashboardIntentSequence || 0) + 1);
      deliveryIntent = await this.acceptDashboardIntent(id, this.dashboardIntentSequence);
      if (deliveryIntent == null) return { superseded: true };
    }
    const intentCurrent = () => deliveryIntent == null || this.dashboardAcceptedEpoch === deliveryIntent;
    const isNavCurrent = () => !navigation || (navigation.isCurrent() && (navVersion == null || this.navigationVersion?.get(navigation.key) === navVersion));
    const key = `${id.chat}:${kind}`, previous = this.panelOpenLocks.get(key) || Promise.resolve();
    const task = previous.catch(() => {}).then(() => require('./telegram').navigationContext.run(null, async () => {
      if (this.destroyed || !isNavCurrent()) return { superseded: true };
      if (!this.fastNavigation) {
        const observed = this.currentPanel(id.chat, kind);
        const root = this.bot.store.section ? await this.bot.store.section('telegramUi') : (await this.bot.store.load()).telegramUi;
        if (this.samePanel(this.currentPanel(id.chat, kind), observed)) {
          this.interfacePanelOwners ||= new Map(); this.interfacePanelOwners.set(key, this.currentPanel(id.chat, kind, root) || null);
        }
      }
      if (this.destroyed || !isNavCurrent()) return { superseded: true };
      const current = this.currentPanel(id.chat, kind) || null;
      this.panelHandovers.add(key);
      try {
        // Pause *before* draining, closing the gap between drain and adoption.
        if (current?.messageId) await this.bot.transport.waitForMessageEdits?.(id.chat, current.messageId);
        if (this.destroyed || !isNavCurrent()) return { superseded: true };
        const generation = token(), epoch = this.nextPanelEpoch(id.chat, kind);
        const { text, extra = {}, view, accountIds, discreteSignature } = await render(generation);
        if (this.destroyed || !isNavCurrent()) return { superseded: true };
        navigation?.onSend?.();
        const sent = await this.bot.transport.sendMessage(id.chat, text, { ...extra, _navigation: true, _isCurrent: () => !this.destroyed && isNavCurrent() && intentCurrent() && this.samePanel(this.currentPanel(id.chat, kind), current) });
        if (sent?.superseded) return sent;
        const messageId = sent?.message_id ?? sent?.result?.message_id;
        if (!Number.isSafeInteger(messageId) || messageId <= 0) throw Object.assign(new Error('Telegram panel receipt missing'), { ambiguous: true, code: 'TELEGRAM_INVALID_RESPONSE' });
        const panel = { messageId, token: generation, generation, epoch, kind, view, accountIds, chatId: id.chat, userId: id.user, signature: JSON.stringify({ text, markup: extra.reply_markup }), ...(discreteSignature != null ? { discreteSignature } : {}), updatedAt: Date.now() };
        const saved = await this.savePanel(id, panel, () => !this.destroyed && isNavCurrent() && intentCurrent() && this.samePanel(this.currentPanel(id.chat, kind), current), { kind, expected: current, ...(deliveryIntent != null ? { deliveryIntent } : {}) });
        if (saved && kind === 'dashboard') this.requestDashboardDelivery();
        return saved ? sent : { ...sent, superseded: true };
      } finally { this.panelHandovers.delete(key); }
    }));
    this.panelOpenLocks.set(key, task);
    try { return await task; } finally { if (this.panelOpenLocks.get(key) === task) this.panelOpenLocks.delete(key); }
  }
  async ensurePanelRender(kind) {
    const nav = this.fastNavigation;
    if (nav) {
      if (kind === 'dashboard' && this.normalizedDashboardReader && !this.normalizedPanelSnapshot) {
        await this.readFreshDashboard().catch(err => this._logWarn('dashboard_seed_on_open_failed', 'ensurePanelRender', err));
      }
      const cached = kind === 'dashboard' ? nav.html : nav.accountsHtml;
      if (!cached) await nav.refresh();
      if (!(kind === 'dashboard' ? nav.html : nav.accountsHtml)) throw new Error('Committed panel projection unavailable');
      // A dirty committed render remains a table, never a placeholder.
      if (nav.dirty || nav.validUntil <= Date.now()) nav.refresh();
      return;
    }
    if (this.normalizedDashboardReader) {
      const snapshot = await this.readDashboardSnapshot();
      return this.normalizedProjectionState(snapshot);
    }
    if (typeof this.bot.store.getDashboardSnapshot === 'function') {
      return this.normalizedProjectionState(await this.bot.store.getDashboardSnapshot({ now: new Date(this.clock()).toISOString() }));
    }
    return this.bot.store.load();
  }
  async openWorkPanel(id) {
    let lastDiscreteSignature = null;
    const sent = await this.publishPanel(id, 'dashboard', async generation => {
      const state = await this.ensurePanelRender('dashboard'), nav = this.fastNavigation;
      let view = null;
      let text;
      if (nav) {
        if (nav.panelView) {
          const liveCycle = nav.snapshot?.cycle;
          let accountsHtml = nav.panelView.accounts;
          if (this.normalizedPanelSnapshot) {
            const projection = this.normalizedProjectionState(this.normalizedPanelSnapshot);
            accountsHtml = formatAccountTable(projection, { now: this.clock(), refreshingIds: this.accountRefreshJob?.pending, mode: 'rich', templateRegistry: this.templateRegistry });
          } else if (nav.lastObservedState) {
            accountsHtml = formatAccountTable(nav.lastObservedState, { now: this.clock(), refreshingIds: this.accountRefreshJob?.pending, mode: 'rich', templateRegistry: this.templateRegistry });
          }
          view = {
            ...nav.panelView,
            mode: 'rich',
            preparing: Boolean(this.isPreparing),
            accounts: accountsHtml,
            ...(liveCycle ? { cycleState: liveCycle.state, running: ['running', 'stopping'].includes(liveCycle.state), startedAt: Date.parse(liveCycle.startedAt || '') } : {})
          };
          text = this.renderPanelView(view);
        } else {
          text = nav.html;
        }
      } else {
        text = await this.render(state, { onView: v => { view = v; } });
      }
      const cycleState = nav?.snapshot?.cycle?.state || state?.cycle?.state;
      this.evaluateDashboardPolling();
      const effectiveState = this.isPreparing && !['running', 'stopping'].includes(cycleState) ? 'preparing' : (cycleState || 'stopped');
      const markup = this.controls(effectiveState, generation);
      const discreteSignature = view ? this._buildDiscretePanelSignature(view, markup) : null;
      lastDiscreteSignature = discreteSignature;
      return { text, view: 'table', discreteSignature, extra: { rich_message: { html: text }, reply_markup: markup } };
    });
    if (sent && !sent.superseded) {
      if (lastDiscreteSignature != null) this.panelLastDiscreteSignature.set(String(id.chat), lastDiscreteSignature);
      this.panelLastEdit.set(String(id.chat), Date.now());
      if (typeof this._getVpnManager()?.acquireReadRoute === 'function') {
        void this.ensureEnabledAccountIpProbes(null, { reason: 'open_work_panel' }).catch(() => {});
      }
    }
    return sent;
  }
  async openAccountsPanel(id) {
    let pendingPatch = null;
    const sent = await this.publishPanel(id, 'accounts', async () => {
      const state = await this.ensurePanelRender('accounts'), nav = this.fastNavigation;
      const text = nav?.accountsHtml || formatAccountTable(state, { now: this.clock(), all: true, mode: 'rich', templateRegistry: this.templateRegistry });
      pendingPatch = { page: 'accounts', accountId: null, selectionIds: nav?.accountIds || (state.accounts || []).map(a => a.id), selectionMessage: null };
      return { text, view: 'table', extra: { rich_message: { html: text }, reply_markup: this.accountsMenu || this.bot.transport.keyboard('accounts', [['الحسابات', 'تفعيل / إلغاء تفعيل', 'رجوع']]) } };
    });
    if (sent && !sent.superseded && pendingPatch) {
      const nav = this.fastNavigation;
      if (nav) nav.patch(id, pendingPatch); else await this.flows.set(id, pendingPatch);
    }
    return sent;
  }
  trackNavigationDelivery(task){if(!task)return;this.deliveryTasks ||=new Set();this.deliveryTasks.add(task);task.catch(e=>this._logWarn('navigation_refresh_delivery_failed','cache',e)).finally(()=>this.deliveryTasks.delete(task));}
  trackControlTask(task) {
    if (!task || typeof task.then !== 'function') return task;
    this.controlTasks ||= new Set();
    const tracked = Promise.resolve(task).finally(() => {
      this.controlTasks?.delete(tracked);
    });
    this.controlTasks.add(tracked);
    return tracked;
  }
  hasPendingPanelDelivery() {
    return Boolean(this.pendingPanelDeliveries?.size);
  }
  clearCoalescedPanelTimer(key) {
    if (!this.coalescedPanelTimers) return;
    const chatKey = String(key);
    const entry = this.coalescedPanelTimers.get(chatKey);
    if (entry) {
      clearTimeout(entry.timer || entry);
      this.coalescedPanelTimers.delete(chatKey);
    }
  }
  clearPanelRetryTimer(key) {
    this.clearCoalescedPanelTimer(key);
    if (!this.panelRetryTimers) return;
    const chatKey = String(key);
    const timer = this.panelRetryTimers.get(chatKey);
    if (timer) {
      clearTimeout(timer);
      this.panelRetryTimers.delete(chatKey);
    }
  }
  _getVpnManager() {
    return this.vpnManager || this.bot?.vpnManager || null;
  }
  _invalidateSnapshotAfterAccountMutation() {
    this._localInvalidationSeq = (this._localInvalidationSeq || 0) + 1;
    this._lastMutationInvalidationPerf = performance.now();
    this.normalizedPanelSnapshot = null;
    this.normalizedPanelSignature = null;
    if (this.fastNavigation) {
      this.fastNavigation.dirty = true;
      this.fastNavigation.validUntil = 0;
    }
  }
  _clearFastNavigationBuildTimer() {
    if (this.fastNavigation?.buildTimer) {
      clearTimeout(this.fastNavigation.buildTimer);
      this.fastNavigation.buildTimer = null;
      this.fastNavigation.nextBuild = null;
    }
  }
  _scheduleCoalescedFlush(id, key, delayMs) {
    const chatKey = String(key);
    if (this.destroyed || !this.isLiveDashboard(id?.chat ?? chatKey, this.currentPanel(id?.chat ?? chatKey))) return;
    const waitMs = Math.max(10, Number(delayMs) || 0);
    const dueAt = Date.now() + waitMs;
    this.coalescedPanelTimers ||= new Map();
    const existing = this.coalescedPanelTimers.get(chatKey);
    if (existing && Math.abs(existing.dueAt - dueAt) <= 5) return;
    if (existing) {
      clearTimeout(existing.timer || existing);
      this.coalescedPanelTimers.delete(chatKey);
    }
    const timer = setTimeout(async () => {
      const cur = this.coalescedPanelTimers?.get(chatKey);
      if (cur?.timer === timer) this.coalescedPanelTimers.delete(chatKey);
      if (this.destroyed) return;
      const flushNow = Date.now();
      const activeBlockedUntil = Math.max(
        this.panelBlockedUntil?.get(chatKey) || 0,
        this._getEditCooldownDeadline?.(chatKey, flushNow) || 0,
        this.dashboardRetryAt || 0
      );
      if (activeBlockedUntil > flushNow) {
        this.pendingPanelDeliveries ||= new Set();
        this.pendingPanelDeliveries.add(chatKey);
        this._scheduleCoalescedFlush(id, chatKey, (activeBlockedUntil - flushNow) + 15);
        return;
      }
      const hadForce = Boolean(this._pendingCoalescedForce?.delete(chatKey));
      try {
        if (this.normalizedDashboardReader && (!this.normalizedPanelSnapshot || hadForce) && (this.isDashboardActive() || hadForce)) {
          const minReadAtPerf = this._lastMutationInvalidationPerf || 0;
          const snap = await this.readDashboardSnapshot({ minReadAtPerf }).catch(() => null);
          if (snap) await this.applyNormalizedDashboardSnapshot(snap, { skipRefreshPanels: true });
        } else if (this.fastNavigation?.dirty) {
          this._clearFastNavigationBuildTimer();
          this.fastNavigation._suppressBuildPanelRefresh = true;
          try {
            for (let i = 0; i < 3 && this.fastNavigation?.dirty; i++) {
              this.fastNavigation.eventBuild = false;
              await this.fastNavigation.refresh?.();
            }
          } finally {
            if (this.fastNavigation) this.fastNavigation._suppressBuildPanelRefresh = false;
          }
        }
        await this.panel(id, true);
        if (hadForce && this.pendingPanelDeliveries?.has(chatKey) && !this.destroyed) {
          this._pendingCoalescedForce ||= new Set();
          this._pendingCoalescedForce.add(chatKey);
        }
      } catch (err) {
        if (hadForce && this.pendingPanelDeliveries?.has(chatKey) && !this.destroyed) {
          this._pendingCoalescedForce ||= new Set();
          this._pendingCoalescedForce.add(chatKey);
        }
        if (!this._isLocalBudgetError(err)) {
          this._logWarn('coalesced_panel_flush_failed', 'coalesce', err, { chatId: id?.chat ?? chatKey });
        }
      }
    }, waitMs);
    timer.unref?.();
    this.coalescedPanelTimers.set(chatKey, { timer, dueAt });
  }
  async requestCoalescedPanelRefresh({ immediate = false, bypassCacheInvalidate = false, minReadAtPerf = 0, reason = 'mutation' } = {}) {
    if (this.destroyed) return Promise.resolve();
    if (!bypassCacheInvalidate) this._invalidateSnapshotAfterAccountMutation();
    const targetPerf = Math.max(Number(minReadAtPerf) || 0, this._lastMutationInvalidationPerf || 0);
    const root = this.fastNavigation
      ? { telegramUi: { users: this.fastNavigation.users, activePanelsByChatId: this.fastNavigation.panels } }
      : (this.bot?.store?.section ? { telegramUi: await this.bot.store.section('telegramUi') } : await this.bot.store.load());
    const targets = this._collectPanelTargetsFromRoot(root);
    const results = [];
    for (const target of targets) {
      const id = target.identity;
      const key = String(id.chat);
      const current = this.currentPanel(id.chat);
      if (!current?.messageId) continue;
      const now = Date.now();
      const lastEditAt = this.panelLastEdit.get(key) || 0;
      const blockedUntil = Math.max(this.panelBlockedUntil.get(key) || 0, this._getEditCooldownDeadline(key, now), this.dashboardRetryAt || 0);
      const busy = this._isPanelEditBusy(id.chat, current.messageId);
      const budgetReadyAt = (!immediate && lastEditAt > 0 && this.chatEditBudgetMs > 0) ? (lastEditAt + this.chatEditBudgetMs) : 0;
      const dueAt = Math.max(blockedUntil, budgetReadyAt);
      if (!busy && dueAt <= now) {
        if (this.normalizedDashboardReader && (!this.normalizedPanelSnapshot || targetPerf > 0)) {
          const snap = await this.readDashboardSnapshot({ minReadAtPerf: targetPerf }).catch(() => null);
          if (snap) await this.applyNormalizedDashboardSnapshot(snap, { skipRefreshPanels: true });
        } else if (this.fastNavigation?.dirty) {
          this._clearFastNavigationBuildTimer();
          this.fastNavigation._suppressBuildPanelRefresh = true;
          try {
            for (let i = 0; i < 3 && this.fastNavigation?.dirty; i++) {
              this.fastNavigation.eventBuild = false;
              await this.fastNavigation.refresh?.();
            }
          } finally {
            if (this.fastNavigation) this.fastNavigation._suppressBuildPanelRefresh = false;
          }
        }
        results.push(this.panel(id, true).catch(err => {
          if (!this._isLocalBudgetError(err)) {
            this._logWarn('panel_refresh_task_rejected', `requestCoalescedPanelRefresh:${reason}`, err);
          }
        }));
      } else {
        this._clearFastNavigationBuildTimer();
        this.pendingPanelDeliveries ||= new Set();
        this.pendingPanelDeliveries.add(key);
        this._pendingCoalescedForce ||= new Set();
        this._pendingCoalescedForce.add(key);
        this._scheduleCoalescedFlush(id, key, Math.max(10, dueAt - now) + (blockedUntil > now ? 15 : 0));
      }
    }
    return Promise.all(results);
  }
  cancelAccountIpProbe(accountId, reason = 'cancelled') {
    if (!accountId) return;
    if (Array.isArray(this._ipProbeQueue)) {
      this._ipProbeQueue = this._ipProbeQueue.filter(item => item.accountId !== accountId);
    }
    const active = this._ipProbeInFlight?.get(accountId);
    if (active) {
      try { active.controller?.abort(Object.assign(new Error(reason), { code: 'IP_PROBE_CANCELLED' })); } catch {}
    }
  }
  _clearIpProbeBackoff(accountId) {
    if (!accountId || !this._ipProbeBackoff) return;
    const prefix = `${accountId}:`;
    for (const k of [...this._ipProbeBackoff.keys()]) {
      if (k.startsWith(prefix)) this._ipProbeBackoff.delete(k);
    }
  }
  scheduleAccountIpProbe({ accountId, slot, checkGeneration = null, bypassBackoff = false, force = false, reason = 'auto_probe' } = {}) {
    if (!this.enableAutoIpProbe || this.destroyed || !accountId || !Number.isInteger(slot) || slot < 0 || slot >= 5) return null;
    if (typeof this._getVpnManager()?.acquireReadRoute !== 'function') return null;
    const probeKey = `${accountId}:${slot}:${checkGeneration ?? 'null'}`;
    const existing = this._ipProbeInFlight?.get(accountId);
    if (existing) {
      if (existing.key === probeKey) return existing.promise;
      this.cancelAccountIpProbe(accountId, 'ownership_or_generation_changed');
    }
    const alreadyQueued = this._ipProbeQueue?.find(q => q.accountId === accountId);
    if (alreadyQueued) {
      if (alreadyQueued.key === probeKey) return alreadyQueued.promise;
      this._ipProbeQueue = this._ipProbeQueue.filter(q => q.accountId !== accountId);
    }
    const backoff = this._ipProbeBackoff?.get(probeKey);
    if (!bypassBackoff && backoff && backoff.nextRetryAt > Date.now()) {
      return null;
    }
    let resolveFn;
    const promise = new Promise(resolve => { resolveFn = resolve; });
    this._ipProbeQueue ||= [];
    this._ipProbeQueue.push({ accountId, slot, checkGeneration, key: probeKey, force: Boolean(force), reason, resolve: resolveFn, promise });
    this._drainIpProbeQueue();
    return promise;
  }
  async ensureEnabledAccountIpProbes(stateArg = null, { reason = 'panel_discovery', bypassBackoff = false, force = false, maxAgeMs = 0 } = {}) {
    if (!this.enableAutoIpProbe || this.destroyed || typeof this._getVpnManager()?.acquireReadRoute !== 'function') return;
    let state = stateArg;
    if (!state || !Array.isArray(state.accounts)) {
      if (this.normalizedPanelSnapshot) {
        state = this.normalizedProjectionState(this.normalizedPanelSnapshot);
      } else if (this.fastNavigation?.lastObservedState) {
        state = this.fastNavigation.lastObservedState;
      } else if (this.bot?.store) {
        const [accounts, vpnSlots, telegramUi] = this.bot.store.section
          ? await Promise.all([this.bot.store.section('accounts'), this.bot.store.section('vpnSlots'), this.bot.store.section('telegramUi')])
          : await this.bot.store.load().then(s => [s.accounts || [], s.vpnSlots || {}, s.telegramUi || {}]);
        state = { accounts, vpnSlots, burnedSubnets: this._burnedSubnets || [], telegramUi };
      }
    }
    if (!state || !Array.isArray(state.accounts)) return;
    const checkState = {
      ...state,
      burnedSubnets: Array.isArray(state.burnedSubnets) ? state.burnedSubnets : (this._burnedSubnets || [])
    };
    const slots = checkState.vpnSlots || {};
    const eligibleEnabled = new Map();
    const isDisabledOrIsolated = s => {
      const trimmed = String(s || '').trim().toLowerCase();
      return trimmed === 'معزول (3 إخفاقات)' || ['غير مفعل', 'غير نشط', 'خامل', 'disabled', 'inactive'].includes(trimmed);
    };
    for (const acc of checkState.accounts) {
      if (!acc || !acc.id || acc.enabled === false) continue;
      if (acc.needsOwnerCaptcha || isBannedStatus(acc.status) || isCaptchaStatus(acc.status) || isDisabledOrIsolated(acc.status)) continue;
      const slot = Object.hasOwn(slots, acc.id) ? Number(slots[acc.id]) : null;
      if (!Number.isInteger(slot) || slot < 0 || slot >= 5) continue;
      eligibleEnabled.set(acc.id, { acc, slot, checkGeneration: acc.checkGeneration ?? null });
    }
    for (const [id, flight] of this._ipProbeInFlight?.entries() || []) {
      const target = eligibleEnabled.get(id);
      if (!target || target.slot !== flight.slot || target.checkGeneration !== flight.checkGeneration) {
        this.cancelAccountIpProbe(id, 'ownership_or_generation_changed');
      }
    }
    const nowMs = new Date(this.clock()).getTime();
    for (const [id, { acc, slot, checkGeneration }] of eligibleEnabled.entries()) {
      const displayed = getAccountIpDisplay(acc, checkState, { now: nowMs });
      const vpnObs = checkState.telegramUi?.accountChecks?.[id]?.vpn;
      const checkedMs = vpnObs?.checkedAt ? Date.parse(vpnObs.checkedAt) : NaN;
      const staleByAge = maxAgeMs > 0 && (!Number.isFinite(checkedMs) || (nowMs - checkedMs) >= maxAgeMs);
      if (displayed === '-' || staleByAge) {
        this.scheduleAccountIpProbe({ accountId: id, slot, checkGeneration, bypassBackoff, force: Boolean(force), reason });
      }
    }
  }
  _drainIpProbeQueue() {
    while (this._ipProbeActiveCount < this.maxIpProbeConcurrency && this._ipProbeQueue?.length > 0 && !this.destroyed) {
      const item = this._ipProbeQueue.shift();
      this._ipProbeActiveCount++;
      const controller = new AbortController();
      const timeoutTimer = setTimeout(() => {
        try { controller.abort(Object.assign(new Error('VPN_PROBE_TIMEOUT'), { code: 'VPN_PROBE_TIMEOUT' })); } catch {}
      }, this.ipProbeTimeoutMs);
      timeoutTimer.unref?.();
      const runProbe = async () => {
        try {
          const [accounts, vpnSlots] = this.bot?.store?.section
            ? await Promise.all([this.bot.store.section('accounts'), this.bot.store.section('vpnSlots')])
            : (this.bot?.store ? await this.bot.store.load().then(s => [s.accounts || [], s.vpnSlots || {}]) : [[], {}]);
          const acc = (accounts || []).find(a => a.id === item.accountId);
          const liveSlot = Object.hasOwn(vpnSlots || {}, item.accountId) ? Number(vpnSlots[item.accountId]) : null;
          const accStatusTrim = String(acc?.status || '').trim().toLowerCase();
          const isDisabledOrIsolated = accStatusTrim === 'معزول (3 إخفاقات)' || ['غير مفعل', 'غير نشط', 'خامل', 'disabled', 'inactive'].includes(accStatusTrim);
          if (!acc || acc.enabled === false || isBannedStatus(acc.status) || isCaptchaStatus(acc.status) || acc.needsOwnerCaptcha || isDisabledOrIsolated || liveSlot !== item.slot || (acc.checkGeneration ?? null) !== item.checkGeneration) {
            return { cancelled: true, reason: 'ownership_changed_before_probe' };
          }
          const capturedAcc = { ...acc };
          const observationOrder = this.beginAccountObservation();
          const vpnMgr = this._getVpnManager();
          if (typeof vpnMgr?.acquireReadRoute !== 'function') {
            return { cancelled: true, reason: 'vpn_manager_unavailable' };
          }
          let route = null;
          let probeErr = null;
          try {
            const probeWaitTimeoutMs = this.ipProbeTimeoutMs >= 5000
              ? Math.max(15_000, this.ipProbeTimeoutMs + 7000)
              : this.ipProbeTimeoutMs + 1500;
            route = await vpnMgr.acquireReadRoute(item.accountId, {
              allowFallback: false,
              persist: true,
              force: Boolean(item.force),
              expectedSlot: item.slot,
              expectedCheckGeneration: item.checkGeneration,
              timeoutMs: this.ipProbeTimeoutMs,
              waitTimeoutMs: probeWaitTimeoutMs,
              signal: controller.signal
            });
          } catch (err) {
            probeErr = err;
          }
          if (controller.signal.aborted || route?.cancelled || this.destroyed) {
            try { route?.release?.(); } catch {}
            return { cancelled: true, reason: route?.reason || 'aborted' };
          }
          try {
            const rawIp = route?.exitIp || route?.ip || null;
            const validIp = !probeErr && route?.healthy !== false && isPublicIp(rawIp) ? rawIp : null;
            const burnedSet = new Set((this._burnedSubnets || []).map(b => {
              const s = typeof b === 'string' ? b : b?.subnet;
              const p = typeof s === 'string' ? s.split('/')[0].trim().split('.') : [];
              return p.length >= 3 ? `${Number(p[0])}.${Number(p[1])}.${Number(p[2])}.0/24` : null;
            }).filter(Boolean));
            const ipParts = validIp ? validIp.split('.') : [];
            const subnet = ipParts.length === 4 ? `${Number(ipParts[0])}.${Number(ipParts[1])}.${Number(ipParts[2])}.0/24` : null;
            const isBurned = Boolean(subnet && burnedSet.has(subnet));
            const exitIp = validIp && !isBurned ? validIp : null;
            const healthy = Boolean(exitIp && route?.healthy !== false);
            const resolvedSlot = Number.isInteger(route?.slot) ? route.slot : item.slot;
            if (resolvedSlot !== item.slot) {
              return { cancelled: true, reason: 'slot_mismatch' };
            }
            if (healthy) {
              this._clearIpProbeBackoff(item.accountId);
              const probeDonePerf = performance.now();
              if (route?.persisted === true) {
                this._invalidateSnapshotAfterAccountMutation();
                if (this.normalizedDashboardReader) {
                  const snap = await this.readDashboardSnapshot({ minReadAtPerf: probeDonePerf }).catch(() => null);
                  if (snap) await this.applyNormalizedDashboardSnapshot(snap, { skipRefreshPanels: true });
                } else {
                  await this.bot?.store?.load?.().catch(() => {});
                  this.fastNavigation?.refresh?.();
                }
              } else {
                const resolvedGen = route?.checkGeneration || capturedAcc.checkGeneration || crypto.randomUUID();
                await this.recordAccountCheck(item.accountId, {
                  isolated: true,
                  vpnHealthy: true,
                  exitIp,
                  slot: resolvedSlot,
                  checkGeneration: resolvedGen,
                  observationOrder
                }, {
                  source: 'vpn-health',
                  expectedAccount: capturedAcc,
                  expectedSlot: item.slot,
                  signal: controller.signal
                }).catch(err => this._logWarn('auto_probe_persist_failed', 'ip_probe', err, { accountId: item.accountId }));
              }
              await this.requestCoalescedPanelRefresh({ minReadAtPerf: probeDonePerf, reason: `auto_probe_ok:${item.reason}` }).catch(() => {});
              return { healthy: true, exitIp, slot: resolvedSlot };
            }
            const errCode = isBurned ? 'VPN_SUBNET_BLACKLISTED' : (probeErr?.code || probeErr?.errorCode || route?.errorCode || 'VPN_NOT_READY');
            const errReason = isBurned ? 'subnet_blacklisted' : (probeErr?.reason || route?.reason || 'vpn_route_not_ready');
            const prevBackoff = this._ipProbeBackoff?.get(item.key);
            const failures = (prevBackoff?.failures || 0) + 1;
            const backoffMs = Math.min(this.ipProbeRetryMaxMs, this.ipProbeRetryBaseMs * (2 ** Math.min(failures - 1, 4)));
            this._ipProbeBackoff?.set(item.key, { failures, nextRetryAt: Date.now() + backoffMs, reason: errReason });
            this._logWarn('auto_ip_probe_failed', 'ip_probe', probeErr || Object.assign(new Error(errReason), { code: errCode }), {
              accountId: item.accountId,
              slot: item.slot,
              failures,
              retryMs: backoffMs
            });
            if (route?.persisted !== true) {
              await this.recordAccountCheck(item.accountId, {
                isolated: false,
                vpnHealthy: false,
                slot: item.slot,
                transientError: true,
                errorCode: errCode,
                reason: errReason,
                observationOrder
              }, {
                source: 'vpn-health',
                expectedAccount: capturedAcc,
                expectedSlot: item.slot,
                signal: controller.signal
              }).catch(() => {});
            } else {
              this._invalidateSnapshotAfterAccountMutation();
            }
            return { healthy: false, exitIp: null, slot: item.slot, reason: errReason, errorCode: errCode };
          } finally {
            try { route?.release?.(); } catch {}
          }
        } catch (err) {
          return { healthy: false, errorCode: extractErrorCode(err), reason: 'probe_exception' };
        } finally {
          clearTimeout(timeoutTimer);
          const curFlight = this._ipProbeInFlight?.get(item.accountId);
          if (curFlight?.controller === controller) this._ipProbeInFlight.delete(item.accountId);
          this._ipProbeActiveCount = Math.max(0, this._ipProbeActiveCount - 1);
          item.resolve?.();
          this._drainIpProbeQueue();
        }
      };
      this._ipProbeInFlight.set(item.accountId, {
        key: item.key,
        slot: item.slot,
        checkGeneration: item.checkGeneration,
        controller,
        promise: runProbe()
      });
    }
  }
  schedulePanelRetry(id, key, delayMs, opts = {}) {
    if (this.destroyed || !this.isLiveDashboard(id?.chat ?? key, this.currentPanel(id?.chat ?? key))) return;
    const chatKey = String(key);
    const retryMs = Math.max(1, Number(delayMs) || 0);
    const now = Date.now();
    const targetAt = Number.isFinite(opts?.blockedUntilAt)
      ? Math.max(now + 1, Math.trunc(opts.blockedUntilAt))
      : (now + retryMs);
    this.dashboardRetryAt = Math.max(this.dashboardRetryAt || 0, targetAt);
    this.requestDashboardDelivery();
    const cooldownAt = Math.max(
      this.panelBlockedUntil?.get(chatKey) || 0,
      this._getEditCooldownDeadline?.(chatKey, now) || 0,
      this.dashboardRetryAt || 0
    );
    const hasPendingIntent = Boolean(this.pendingPanelDeliveries?.has(chatKey) || this._pendingCoalescedForce?.has(chatKey));
    const fastLoopActive = Boolean(this.normalizedDashboardLoop?.running && (this.normalizedDashboardIntervalMs || 1000) < 500);
    if (!fastLoopActive && retryMs <= 60_000 && hasPendingIntent && !opts?.isTransientRetry && (cooldownAt > now || opts?.fromBlockedBounce)) {
      this._scheduleCoalescedFlush(id, chatKey, Math.max(retryMs, cooldownAt - now) + 15);
    }
  }
  async _acknowledgeWithNotice(id, request, raw, text, alert = false, { allowNotice = true, replyMarkup = null } = {}) {
    const callbackId = raw?.callback_query?.id;
    let res = null;
    if (request?.acknowledge) {
      res = await request.acknowledge(text, alert);
    } else if (callbackId && this.bot?.transport?.acknowledgeCallback) {
      try {
        res = await this.bot.transport.acknowledgeCallback(callbackId, text, alert);
      } catch {
        res = null;
      }
    }
    if (allowNotice && res === null && text && alert && !this.destroyed && id?.chat != null && (request?.admission?.ackSent || request?.secondaryAckFailed || !callbackId || replyMarkup)) {
      const noticeText = text.startsWith('⚠️') || text.startsWith('✅') ? text : `⚠️ ${text}`;
      const markup = replyMarkup || undefined;
      const sent = (!markup && this.flows?.notice)
        ? await this.flows.notice(id, noticeText).catch(() => null)
        : await this.bot?.transport?.sendMessage?.(id.chat, noticeText, { _background: true, ...(markup ? { reply_markup: markup } : {}) }).catch(() => null);
      const sentMsgId = sent?.message_id ?? sent?.result?.message_id;
      if (Number.isSafeInteger(sentMsgId) && sentMsgId > 0 && this.transientNotices) {
        await this.transientNotices.track(id.chat, sentMsgId).catch(() => {});
      }
    }
    return res;
  }
  async _clearPromptState(id) {
    if (this.fastNavigation) {
      const u = this.fastNavigation.user(id.key);
      if (u?.prompt != null || u?.promptMessageId != null || u?.draft != null || u?.flowToken != null || u?.confirmMessage != null || u?.confirmAt != null) {
        this.fastNavigation.patch(id, { prompt: null, promptMessageId: null, draft: null, flowToken: null, confirmMessage: null, confirmAt: null });
      }
      return;
    }
    if (this.flows?.user && this.flows?.set) {
      const u = await this.flows.user(id);
      if (u?.prompt != null || u?.promptMessageId != null || u?.draft != null || u?.flowToken != null || u?.confirmMessage != null || u?.confirmAt != null) {
        await this.flows.set(id, { prompt: null, promptMessageId: null, draft: null, flowToken: null, confirmMessage: null, confirmAt: null });
      }
    }
  }
  _logWarn(event, operation, err, extra = {}) {
    logStructured(this.bot?.logger, {
      level: 'warn',
      component: 'telegram_ui',
      event,
      operation,
      result: 'suppressed',
      errorCode: extractErrorCode(err),
      sanitizedError: sanitizeError(err),
      ...extra
    });
  }
  _logError(event, operation, err, extra = {}) {
    logStructured(this.bot?.logger, {
      level: 'error',
      component: 'telegram_ui',
      event,
      operation,
      result: 'failed',
      errorCode: extractErrorCode(err),
      sanitizedError: sanitizeError(err),
      ...extra
    });
  }
  _isLocalBudgetError(error) {
    return Boolean(error?.localBudget || ['TELEGRAM_QUEUE_TIMEOUT', 'TELEGRAM_QUEUE_FULL', 'TELEGRAM_LOCAL_BUDGET_DEFERRED'].includes(error?.code));
  }
  _getTelegramControlSources() {
    return [...new Set([this.bot?.transport, this.bot?.transport?.api, this.bot?.transport?._api, this.bot?.telegram, this.bot?.api].filter(Boolean))];
  }
  _isPanelEditBusy(chatId, messageId) {
    const chatKey = String(chatId);
    const editKey = messageId != null ? `${chatKey}:${messageId}` : null;
    if (editKey && this._inFlightPanelEdits?.has(editKey)) return true;
    for (const source of this._getTelegramControlSources()) {
      if (messageId != null && typeof source.hasPendingEdit === 'function' && source.hasPendingEdit(chatId, messageId)) {
        return true;
      }
      if (typeof source.isChatEditBusy === 'function' && source.isChatEditBusy(chatId)) {
        return true;
      }
    }
    return false;
  }
  _getEditCooldownDeadline(chatKey, now = Date.now()) {
    let deadline = this.panelBlockedUntil?.get(chatKey) || 0;
    for (const source of this._getTelegramControlSources()) {
      if (typeof source.getEditCooldownDeadline === 'function') {
        const value = Number(source.getEditCooldownDeadline(chatKey, 'editMessageText')) || 0;
        if (value > deadline) deadline = value;
      }
      if (typeof source.cooldowns?.deadline === 'function') {
        const value = Number(source.cooldowns.deadline(chatKey, 'editMessageText')) || 0;
        if (value > deadline) deadline = value;
      }
    }
    return deadline > now ? deadline : 0;
  }
  _isAuthorizedPanelTarget(id) {
    if (!this.bot?.auth) return false;
    if (this.bot.auth.chats?.has('__bot_unconfigured__')) return false;
    const chat = id.chat != null ? id.chat : id.chatId;
    if (this.bot.auth.isChatAllowed && !this.bot.auth.isChatAllowed(chat)) return false;
    const user = id.user != null ? id.user : id.userId;
    if (user != null && this.bot.auth.isAllowed && !this.bot.auth.isAllowed({ userId: user, chatId: chat })) return false;
    return true;
  }
  _collectPanelTargetsFromRoot(s = {}) {
    const seen = new Set();
    const targets = [];
    const activePanels = s.telegramUi?.activePanelsByChatId || {};
    const dashboards = s.telegramUi?.dashboards || {};
    const users = s.telegramUi?.users || {};
    const addTarget = (identity, panel) => {
      if (panel?.messageId == null) return;
      const chatKey = String(identity.chat);
      if (seen.has(chatKey) || !this._isAuthorizedPanelTarget(identity) || !this.isLiveDashboard(identity.chat, panel)) return;
      seen.add(chatKey);
      targets.push({ chatKey, chat: identity.chat, user: identity.user, messageId: panel.messageId, identity });
    };
    for (const [chatId, p] of Object.entries(activePanels)) {
      const realChat = p?.chatId != null ? p.chatId : chatId;
      const realUser = p?.userId != null ? p.userId : realChat;
      addTarget({ key: `${realChat}:${realUser}`, chat: realChat, user: realUser }, p);
    }
    for (const [chatId, p] of Object.entries(dashboards)) {
      const realChat = p?.chatId != null ? p.chatId : chatId;
      const realUser = p?.userId != null ? p.userId : realChat;
      addTarget({ key: `${realChat}:${realUser}`, chat: realChat, user: realUser }, p);
    }
    for (const [key, u] of Object.entries(users)) {
      const realChat = u?.chatId != null ? u.chatId : key.split(':')[0];
      addTarget({ key, chat: realChat, user: u?.userId ?? realChat }, u?.panel);
    }
    return targets;
  }
  _collectSyncActivePanelTargets() {
    if (this.fastNavigation) {
      return this._collectPanelTargetsFromRoot({
        telegramUi: { users: this.fastNavigation.users, activePanelsByChatId: this.fastNavigation.panels }
      });
    }
    if (!this.interfacePanelOwners?.size) return [];
    const activePanelsByChatId = {};
    for (const [ownerKey, p] of this.interfacePanelOwners.entries()) {
      if (p?.messageId == null) continue;
      const sep = ownerKey.lastIndexOf(':');
      const chatId = p.chatId != null ? p.chatId : (sep > 0 ? ownerKey.slice(0, sep) : ownerKey);
      const kind = sep > 0 ? ownerKey.slice(sep + 1) : p.kind;
      if (kind === 'dashboard' || !activePanelsByChatId[String(chatId)]) {
        activePanelsByChatId[String(chatId)] = { ...p, chatId };
      }
    }
    return this._collectPanelTargetsFromRoot({ telegramUi: { activePanelsByChatId } });
  }
  getActivePanelChatIds() {
    return this._collectSyncActivePanelTargets().map(target => target.chatKey);
  }
  isEditDeliveryBusy() {
    const targets = this._collectSyncActivePanelTargets();
    if (!targets.length) return false;
    return targets.every(target =>
      this.panelLocks?.has(target.chatKey) ||
      this._isPanelEditBusy(target.chat, target.messageId)
    );
  }
  isDashboardPanelCoolingDown(now = Date.now()) {
    const targets = this._collectSyncActivePanelTargets();
    if (!targets.length) return false;
    return targets.every(target => this._getEditCooldownDeadline(target.chatKey, now) > now);
  }
  _buildDiscretePanelSignature(view, markup, now = +new Date(this.clock())) {
    if (!view) return JSON.stringify({ markup });
    const running = Boolean(view.running);
    const hasValidBounds = !view.eta?.bounds || (
      Number.isFinite(view.eta.bounds.minSeconds) &&
      Number.isFinite(view.eta.bounds.maxSeconds) &&
      view.eta.bounds.minSeconds <= view.eta.bounds.maxSeconds
    );
    const hasNextAt = hasScheduledPost(view, now);
    const etaReliable = Boolean(
      running &&
      view.eta &&
      !view.eta.reason &&
      Number.isFinite(view.eta.seconds) &&
      view.eta.seconds != null &&
      Number.isFinite(view.eta.finishAt) &&
      view.eta.finishAt >= now &&
      hasValidBounds
    );
    return JSON.stringify({
      cycleState: view.cycleState || (running ? 'running' : 'stopped'),
      running,
      preparing: Boolean(view.preparing && !running),
      queueTotal: view.queueTotal ?? null,
      succeeded: view.succeeded ?? null,
      failed: view.failed ?? null,
      todaySuccess: view.todaySuccess,
      todayFailed: view.todayFailed,
      todayPreDispatchRetries: view.todayPreDispatchRetries,
      active: view.active ?? null,
      isPublishing: running && Number.isFinite(view.publishingAt),
      hasNextAt,
      etaReliable,
      etaReason: view.eta?.reason || null,
      accounts: view.accounts || '',
      markup
    });
  }
  _getBackgroundClockEditIntervalMs(key, now = Date.now()) {
    const base = Number.isFinite(this.backgroundClockEditIntervalMs) ? Math.max(0, this.backgroundClockEditIntervalMs) : 30000;
    if (base === 0) return 0;
    const maxInterval = Math.max(base, 60000);
    const activePanelCount = this.getActivePanelChatIds().length;
    const hasRecentBackoff = Boolean(
      (this.lastTelegram429At && now - this.lastTelegram429At < 5 * 60 * 1000) ||
      (this.panelTransientRetryCounts?.get(String(key)) || 0) > 0 ||
      Array.from(this.panelBlockedUntil?.values?.() || []).some(until => until > now - 5 * 60 * 1000)
    );
    let multiplier = 1;
    if (hasRecentBackoff) multiplier = 2;
    else if (activePanelCount >= 3) multiplier = 2;
    else if (activePanelCount >= 2) multiplier = 1.5;
    return Math.min(maxInterval, Math.round(base * multiplier));
  }
  startTicker() {
    // The clock is useful only while publishing; stopped panels are event-driven.
    this.tickerEnabled = true;
    this.syncPanelClock();
  }
  syncPanelClock() {
    const running = ['running','stopping'].includes(this.fastNavigation?.snapshot?.cycle?.state);
    if (!running || !this.tickerEnabled || this.destroyed || this.normalizedDashboardReader) {
      if (this.ticker) clearInterval(this.ticker);
      this.ticker = null;
      return;
    }
    if (this.ticker) return;
    const tickIntervalMs = boundUiInterval(this.uiRefreshIntervalMs, DEFAULT_UI_REFRESH_INTERVAL_MS);
    this.ticker = setInterval(() => {
      if (this.destroyed) {
        if (this.ticker) { clearInterval(this.ticker); this.ticker = null; }
        return;
      }
      if (this.fastNavigation?.panelView) {
        this.fastNavigation.html = this.renderPanelView(this.fastNavigation.panelView);
      }
      this.refreshPanels().catch(error => {
        if (this.destroyed || /store is closed/i.test(error?.message || '')) return;
        logStructured(this.bot?.logger, {
          level: 'error',
          component: 'telegram_ui',
          event: 'panel_refresh_ticker_failed',
          operation: 'refreshPanels',
          result: 'failed',
          errorCode: extractErrorCode(error),
          sanitizedError: sanitizeError(error)
        });
      });
    }, tickIntervalMs);
    this.ticker.unref?.();
  }
  // Request admission is separate from bounded read-only network work. Mutation
  // and confirmation actions retain their existing serial transaction lane.
  beginAccountObservation() {
    this.observationOrder = Math.max(Date.now(), (this.observationOrder || 0) + 1);
    return this.observationOrder;
  }
  enqueueAccountCheck(request, raw) {
    this.accountCheckTasks ||= new Map();
    this.accountCheckQueue ||= [];
    const key = `${this.identity(raw).chat}:${raw.callback_query?.message?.message_id}:${request.parsed.action}:${request.parsed.value}`;
    if (this.accountCheckTasks.has(key)) return { admitted:true, alreadyRunning:true };
    if(this.accountCheckTasks.size>=20){this.trackNavigationDelivery(this.bot.transport.sendMessage(this.identity(raw).chat,'الفحوص مشغولة حالياً؛ حاول مجدداً بعد اكتمال الفحوص الحالية.',{_background:true}));return {admitted:false,busy:true};}
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 60000);
    timeout.unref?.();
    let settle;
    const task = new Promise(resolve => { settle=resolve; });
    this.accountCheckTasks.set(key, { task, controller });
    this.evaluateDashboardPolling();
    const run = async () => {
      try {
        if (controller.signal.aborted || this.destroyed) return;
        await this.accountManage({ ...request, checkSignal: controller.signal }, raw);
      } catch (error) {
        this._logError('account_check_task_failed', 'background', error);
      } finally {
        clearTimeout(timeout);
        this.accountCheckTasks.delete(key);
        this.evaluateDashboardPolling();
        if (!this.destroyed) {
          const finishRefresh = (this.normalizedDashboardReader
            ? this.readFreshDashboard().catch(() => {})
            : Promise.resolve()
          ).then(() => this.refreshPanels(true).catch(() => {}));
          this.trackNavigationDelivery(finishRefresh);
        }
        settle();
      }
    };
    this.accountCheckQueue.push(run);
    this.pumpAccountChecks();
    return { admitted:true, checking:request.parsed.action };
  }
  pumpAccountChecks() {
    while ((this.accountChecksActive || 0) < 5 && this.accountCheckQueue?.length) {
      const run=this.accountCheckQueue.shift();
      this.accountChecksActive=(this.accountChecksActive || 0)+1;
      void require('./telegram').navigationContext.run(null,run).finally(() => {
        this.accountChecksActive--;this.pumpAccountChecks();
      });
    }
  }
  _recordReceiptMemory(receiptKey) {
    if (!receiptKey) return true;
    this._processedCallbackReceipts ||= new Set();
    if (this._processedCallbackReceipts.has(receiptKey)) return false;
    this._processedCallbackReceipts.add(receiptKey);
    if (this._processedCallbackReceipts.size > 4096) {
      const oldest = this._processedCallbackReceipts.values().next().value;
      if (oldest !== undefined) this._processedCallbackReceipts.delete(oldest);
    }
    return true;
  }
  async _claimDurableReceipt(receiptKey, ownerKey, actionName) {
    if (!receiptKey) return true;
    const nowMs = Date.now();
    let claimed = true;
    if (typeof this.bot?.store?.claimNavigationReceipt === 'function') {
      claimed = await this.bot.store.claimNavigationReceipt(receiptKey, ownerKey, actionName, nowMs);
    } else if (typeof this.bot?.store?.importTransaction === 'function') {
      claimed = await this.bot.store.importTransaction(async repo => {
        if (typeof repo?.execute !== 'function') return this._recordReceiptMemory(receiptKey);
        const res = await repo.execute(
          'INSERT INTO telegram_navigation_receipts(id,owner,action,received) VALUES($1,$2,$3,$4) ON CONFLICT(id) DO NOTHING',
          [receiptKey, ownerKey, actionName, nowMs]
        );
        return res?.changes === 1 || res?.rowCount === 1;
      }, { uiOnly: true });
    } else {
      claimed = this._recordReceiptMemory(receiptKey);
    }
    if (claimed) this._recordReceiptMemory(receiptKey);
    return Boolean(claimed);
  }
  async _failClosedCallback(request, raw, failure = {}) {
    let id = null;
    try { id = this.identity(raw); } catch {}
    const incompatible = Boolean(failure.incompatibleVersion || failure.incompatibleAction || failure.invalidSchema);
    const replayed = Boolean(failure.replayed);
    const text = replayed
      ? this._tpl('notices.unknownCallback', 'هذا الزر قديم. اختر من القائمة الحالية.')
      : incompatible
        ? this._tpl('notices.incompatibleCallback', 'هذا الزر غير متوافق أو قديم. اضغط تحديث لعرض اللوحة الحالية.')
        : this._tpl('notices.unknownCallback', 'هذا الزر قديم. اختر من القائمة الحالية.');
    if (id && this._isAuthorizedPanelTarget(id)) {
      if (raw?.callback_query?.id) {
        await this._acknowledgeWithNotice(id, request, raw, text, true, { allowNotice: false }).catch(() => null);
      }
      await this.bot?.transport?.sendMessage?.(id.chat, text, {
        _background: true,
        reply_markup: this.refreshNoticeKeyboard()
      }).catch(() => null);
    }
    return {
      ok: false,
      stale: true,
      rejected: true,
      ...(replayed ? { replayed: true } : {}),
      ...(incompatible ? { incompatible: true } : {}),
      reason: failure.reason || 'callback_rejected'
    };
  }
  async _verifyAnyPanelCallback(identity, suppliedToken, raw, preferredKinds = ['dashboard', 'accounts']) {
    if (!identity || typeof suppliedToken !== 'string' || !suppliedToken) return null;
    const messageId = raw?.callback_query?.message?.message_id;
    const root = this.bot.store.section ? await this.bot.store.section('telegramUi') : (await this.bot.store.load()).telegramUi;
    for (const kind of preferredKinds) {
      const current = this.currentPanel(identity.chat, kind, root);
      const memCurrent = this.currentPanel(identity.chat, kind);
      const candidate = current || memCurrent;
      if (!candidate || candidate.retired) continue;
      if (candidate.chatId != null && String(candidate.chatId) !== String(identity.chat)) continue;
      if (messageId != null && candidate.messageId !== messageId) continue;
      if (!this.ownsPanel(identity.chat, candidate, undefined, kind) && !(current && !memCurrent)) continue;
      const tokenMatches = candidate.token === suppliedToken
        || candidate.generation === suppliedToken
        || (kind === 'dashboard' && candidate.stopToken === suppliedToken);
      if (tokenMatches) {
        return { kind, panel: { ...candidate } };
      }
    }
    return null;
  }
  async _resolveValidNavControlTarget(id, request, raw) {
    const parsed = request?.parsed || {};
    const action = parsed.action;
    const value = parsed.value;
    if (action === 'main' && value === 'back') {
      return { ok: true, targetName: 'menu' };
    }
    if (!SAFE_NAV_ACTIONS.has(action)) {
      return { ok: false, stale: false, reason: 'unknown_nav_action' };
    }
    if (action === 'refresh') {
      if (value === 'v1' || value == null || value === '') {
        return { ok: true, targetName: 'refreshNotice' };
      }
      const matched = await this._verifyAnyPanelCallback(id, String(value), raw, ['dashboard', 'accounts']);
      if (!matched) return { ok: false, stale: true, reason: 'stale_nav_token' };
      return { ok: true, targetName: matched.kind === 'accounts' ? 'accountsBrowse' : 'work' };
    }
    const targetMap = {
      menu: 'menu',
      work: 'work',
      settings: 'settings',
      accounts: 'accounts',
      back: 'menu',
      delay: 'delayMenu',
      schedule: 'scheduleMenu',
      quota: 'quotaMenu',
      browse: 'accountsBrowse',
      toggle: 'accountToggleMenu'
    };
    const targetName = targetMap[action];
    if (!targetName) return { ok: false, stale: false, reason: 'unknown_nav_action' };
    if (raw?.callback_query && value != null && value !== '' && value !== 'v1') {
      const matched = await this._verifyAnyPanelCallback(id, String(value), raw, ['dashboard', 'accounts']);
      if (!matched) return { ok: false, stale: true, reason: 'stale_nav_token' };
    } else if (raw?.callback_query && value !== 'v1') {
      return { ok: false, stale: true, reason: 'missing_nav_token' };
    }
    return { ok: true, targetName };
  }
  actions(extraActions = {}) {
    const a = {};
    const uiNames = ['menu', 'work', 'settings', 'accounts', 'scheduleMenu', 'delayMenu', 'quotaMenu', 'exportLinks', 'back', 'input', 'cycleControl', 'document', 'flowControl', 'accountControl', 'unknownCallback', 'navControl', 'accountToggleMenu', 'accountToggle', 'accountsBrowse', 'accountManage', 'delayControl', 'scheduleControl'];
    for (const actionSlotName of new Set([...uiNames, ...Object.keys(extraActions)])) {
      a[actionSlotName] = async (request = {}, raw) => {
        let name = actionSlotName;
        const isCallback = Boolean(raw?.callback_query || request?.source === 'callback');
        if (isCallback) {
          const parsedV1 = parseVersionedCallbackPayload({ ...request, action: name }, raw);
          if (!parsedV1.ok) {
            return this._failClosedCallback(request, raw, parsedV1);
          }
          if (parsedV1.handlerName && (name === 'unknownCallback' || parsedV1.handlerName !== name)) {
            name = parsedV1.handlerName;
          }
          request = { ...request, parsed: parsedV1.parsed };
          let cbIdentity = null;
          try { cbIdentity = this.identity(raw); } catch {}
          if (!cbIdentity || !this._isAuthorizedPanelTarget(cbIdentity)) {
            return this._failClosedCallback(request, raw, { reason: 'unauthorized_callback_owner' });
          }
          if (parsedV1.expectedChatId != null && String(parsedV1.expectedChatId) !== String(cbIdentity.chat)) {
            return this._failClosedCallback(request, raw, { stale: true, reason: 'callback_chat_mismatch' });
          }
          if (parsedV1.expectedUserId != null && String(parsedV1.expectedUserId) !== String(cbIdentity.user)) {
            return this._failClosedCallback(request, raw, { stale: true, reason: 'callback_user_mismatch' });
          }
        }
        const invoke = uiNames.includes(name) ? (req, r) => this[name](req, r) : extraActions[name];
        if (typeof invoke !== 'function') return undefined;
        if (request && typeof request === 'object' && request.entryStopGeneration == null) {
          request.entryStopGeneration = this.stopGeneration || 0;
        }
        const identity=this.identity(raw),key=identity.key;
        if (isCallback) {
          const cbId = raw?.callback_query?.id != null ? String(raw.callback_query.id) : null;
          if (cbId && (cbId !== 'cb_1' || Number.isSafeInteger(request.updateId))) {
            const cbClaimed = await this._claimDurableReceipt(`cb:${cbId}`, key, name);
            if (!cbClaimed) return this._failClosedCallback(request, raw, { replayed: true, reason: 'callback_replayed' });
          }
        }
        if (name === 'work' || (name === 'cycleControl' && request.parsed?.action === 'refresh')) {
          this.dashboardIntentSequence = Math.max(Date.now(), (this.dashboardIntentSequence || 0) + 1);
          request.dashboardArrival = this.dashboardIntentSequence;
        }
        const knownCommands = ['menu','work','settings','accounts','scheduleMenu','delayMenu','quotaMenu','back','exportLinks','accountsBrowse','accountToggleMenu','accountAdd','accountRemove','accountUsername','accountToggle','accountsCsv','cookie','cookieVerify','delay','quota','schedule','report','status'];
        const deleteIncomingCommand = request.source === 'message' && !raw.message?.document && Number.isSafeInteger(request.incomingMessageId) && name !== 'document' &&
          (knownCommands.includes(name) || Boolean(request.command));
        const retireIncomingCommand = () => {
          if (!deleteIncomingCommand) return;
          this.bot.transport.deleteMessage(identity.chat, request.incomingMessageId, { strict: true }).catch(err => {
            this._logWarn('incoming_command_delete_failed', 'deleteMessage', err);
          });
        };
        const backgroundCheck = ['accountManage', 'accountControl'].includes(name) && ['check_session','check_vpn'].includes(request.parsed?.action) && request.deferNavigation;
        if(backgroundCheck) {
          if(Number.isSafeInteger(request.updateId)) {
            const claimed = await this._claimDurableReceipt('u:'+request.updateId, key, 'account-check');
            if(!claimed)return isCallback ? this._failClosedCallback(request, raw, { replayed: true, reason: 'update_replayed' }) : {replayed:true};
          }
          const admitted = this.enqueueAccountCheck(request,raw);
          retireIncomingCommand();
          return admitted;
        }
        // Freeze request-time day/cutoff before any per-user queue wait.
        if (name === 'exportLinks') request.exportAt = new Date(this.clock());
        // Receipt claims precede UI side effects; a crash/unknown send is never replayed.
        const receipt=Number.isSafeInteger(request.updateId)?'u:'+request.updateId:null;
        if(receipt&&(isCallback || ['menu','work','settings','accounts','back','scheduleMenu','delayMenu','quotaMenu','navControl','exportLinks','accountsBrowse','accountToggleMenu'].includes(name))){
          const claimed = await this._claimDurableReceipt(receipt, key, name);
          if(!claimed)return isCallback ? this._failClosedCallback(request, raw, { replayed: true, reason: 'update_replayed' }) : {replayed:true};
        }
        if (name === 'cycleControl' && request.parsed?.action === 'refresh') {
          const target = await this.callbackPanel(identity, request, raw, 'dashboard');
          if (!target) return this.stalePanel(request, raw, this._tpl('notices.defaultPanelLabel', 'بدء العمل'));
          request.dashboardIntent = await this.acceptDashboardIntent(identity, request.dashboardArrival, target);
          if (request.dashboardIntent == null) return { superseded: true };
        }
        if (name === 'work') {
          request.dashboardIntent = await this.acceptDashboardIntent(identity, request.dashboardArrival);
          if (request.dashboardIntent == null) return { superseded: true };
        }
        const navigation=['menu','work','settings','accounts','scheduleMenu','delayMenu','quotaMenu','back','navControl','accountsBrowse','accountToggleMenu'].includes(name)||(name==='accountManage'&&['select','list'].includes(request.parsed?.action));
        const explicitNavigation=navigation&&Number.isSafeInteger(request.updateId),chatKey=String(identity.chat);
        this.explicitNavigationLocks ||=new Map();
        this.navigationVersion ||= new Map();
        let version=navigation&&!explicitNavigation ? (this.navigationVersion.get(key)||0)+1 : null;
        if(version!=null)this.navigationVersion.set(key,version);
        let releasePreparation;
        const prepared=new Promise(resolve=>{releasePreparation=()=>resolve({deliveryPending:true});});
        const trackedNavigation=['menu','work','settings','accounts','scheduleMenu','delayMenu','quotaMenu','accountsBrowse','accountToggleMenu'].includes(name)||(name==='accountManage'&&['select','list'].includes(request.parsed?.action));
        this.navigationTasks ||= new Map();
        const navKey=key+':'+name;
        const enqueued=Date.now();let acquired,completion,completionError;
        const priorityStop = name === 'cycleControl' && request.parsed?.action === 'stop';
        const actionPrevious=this.actionLocks.get(key)||Promise.resolve();
        // Distinct authorized Telegram requests each deserve a real receipt.
        // Serialize their full delivery per chat; don't coalesce them as timers.
        const previous = priorityStop ? Promise.resolve() : explicitNavigation
          ? Promise.allSettled([actionPrevious,this.explicitNavigationLocks.get(chatKey)||Promise.resolve()]) : actionPrevious;
        const task = previous.catch(() => {}).then(async () => {acquired=Date.now();
          if(explicitNavigation){version=(this.navigationVersion.get(key)||0)+1;this.navigationVersion.set(key,version);}
          if(navigation)logStructured(this.bot.logger,{component:'telegram_ui',event:'telegram_action_started',action:name,
            updateId:request.updateId,incomingMessageId:request.incomingMessageId,navigationVersion:version,queueWaitMs:acquired-enqueued});
          if(!navigation)await this.fastNavigation?.flush();
          if(navigation && this.navigationVersion.get(key)!==version)return {superseded:true};
          const useFastNav=this.fastNavigation&&(['menu','work','settings','back','navControl','delayMenu','scheduleMenu','quotaMenu','accounts','accountsBrowse','accountToggleMenu'].includes(name)||(name==='accountManage'&&['select','list'].includes(request.parsed?.action)));
          return require('./telegram').navigationContext.run(navigation?{key,version,action:name,updateId:request.updateId,incomingMessageId:request.incomingMessageId,isCurrent:()=>this.navigationVersion.get(key)===version,dashboardIntent:request.dashboardIntent,onSend:releasePreparation,receivedAt:request.receivedAt||enqueued,handlerQueueMs:acquired-enqueued}:null,()=>useFastNav?this.fastNavigate(name,request,raw):invoke(request,raw));
        }).catch(async error => {
          // Keep runner-only command error/retry semantics with its existing owner.
          if (!uiNames.includes(name)) throw error;
          if(navigation&&this.navigationVersion.get(key)!==version)return {superseded:true};
          if (isConflict409(error)) {
            this.bot.logger?.error?.(JSON.stringify({ event: 'telegram_ui_conflict_409', action: name, message: sanitizeError(error) }));
            return;
          }
          if (this._isLocalBudgetError(error) || error?.localCooldown || error?.ambiguous || error?.telegramCode || ['TELEGRAM_TIMEOUT', 'TELEGRAM_INVALID_RESPONSE', 'ECONNRESET', 'ETIMEDOUT', 'EPIPE', 'ENOTFOUND', 'EAI_AGAIN'].includes(error?.code)) throw error;
          const importing=name==='document'||(name==='flowControl'&&['imports','importcancel'].includes(request.parsed?.action));
          return this.bot.transport.sendMessage(this.identity(raw).chat, this._tpl('notices.actionFailed', 'تعذر تنفيذ الإجراء. لم يبدأ النشر. حاول مجدداً أو اضغط رجوع.'), importing||navigation||name==='exportLinks' ? {} : { reply_markup: this.bot.transport.keyboard('waiting') });
        });
        if (priorityStop) {
          return task.then(result => {
            if (!result?.superseded) retireIncomingCommand();
            return result;
          });
        }
        const lockTask=navigation&&request.deferNavigation?Promise.race([task,prepared]):task;
        this.actionLocks.set(key, lockTask);
        const tracked=task.then(async result=>{
          completion=result;
          return result;
        },error=>{completionError=error;throw error;}).finally(() => {
          if (!completionError && !completion?.superseded) {
            retireIncomingCommand();
          }
          releasePreparation?.();
          if (this.actionLocks.get(key) === lockTask) this.actionLocks.delete(key);
          if(this.navigationTasks.get(navKey)===tracked)this.navigationTasks.delete(navKey);
          if(this.explicitNavigationLocks.get(chatKey)===tracked)this.explicitNavigationLocks.delete(chatKey);
          if(navigation||Date.now()-(this.lastLatencyLog||0)>30000){
            this.lastLatencyLog=Date.now();
            const responseMessageId=completion?.message_id??completion?.result?.message_id;
            logStructured(this.bot.logger,{component:'telegram_ui',event:'telegram_action_latency',action:name,
              updateId:request.updateId,incomingMessageId:request.incomingMessageId,navigationVersion:version,
              outcome:completionError?'failed':completion?.superseded?'superseded':completion?.unchanged?'unchanged':responseMessageId!=null?'delivered':'completed',
              errorCode:completionError?.code,responseMessageId,
              receivedToCompletionMs:Date.now()-(request.receivedAt||enqueued),queueWaitMs:(acquired||Date.now())-enqueued,handlerMs:Date.now()-(acquired||Date.now())});
          }
        });
        if(explicitNavigation)this.explicitNavigationLocks.set(chatKey,tracked);
        if(trackedNavigation)this.navigationTasks.set(navKey,tracked);
        if(navigation&&request.deferNavigation){
          this.deliveryTasks ||= new Set();this.deliveryTasks.add(tracked);
          tracked.catch(error=>this._logWarn('navigation_delivery_failed','navigation',error)).finally(()=>this.deliveryTasks.delete(tracked));
          // Admission is only reported after the handler has crossed the actual
          // transport boundary. A rejected handler before send must remain a
          // definitive failure, never be masked by the preparation race.
          return lockTask.then(res => ({ admitted: true, ...(res?.deliveryPending ? { deliveryPending: true } : {}) }));
        }
        return tracked;
      };
    }
    return a;
  }
  identity(raw) {
    const m = raw.callback_query?.message || raw.message;
    const chat = m?.chat?.id; const user = raw.callback_query?.from?.id ?? raw.message?.from?.id;
    if (chat == null || user == null) throw new Error('Missing Telegram identity');
    return { chat, user, key: `${chat}:${user}` };
  }
  async page(id, page, prompt = null) {
    await this.flows.set(id,{page,prompt});
  }
  _retireTransitionalBubble(chatId, sent) {
    const sentMessageId = sent?.message_id ?? sent?.result?.message_id;
    if (!Number.isSafeInteger(sentMessageId) || sentMessageId <= 0) return;
    const key = String(chatId);
    const prev = this.transitionalBubbles.get(key);
    // A successful API send does not prove Android has adopted a replacement
    // ReplyKeyboardMarkup. Preserve prior carriers until visual acceptance.
    // Track the latest carrier only; never delete a keyboard-bearing message here.
    this.transitionalBubbles.set(key, {
      messageId: sentMessageId,
      generation: (prev?.generation || 0) + 1,
      timestamp: Date.now()
    });
  }
  async show(id, page, text, prompt = null) {
    await this.page(id, page, prompt);
    const sent = await this.bot.transport.sendMessage(id.chat, text, { reply_markup: this.bot.transport.keyboard(prompt ? 'input' : page) });
    this._retireTransitionalBubble(id.chat, sent);
    return sent;
  }
  async menu(_, raw) { const id = this.identity(raw); await this.flows.cleanup(id); return this.show(id, 'main', 'القائمة الرئيسية'); }
  async document(request, raw) { return this.flows.document(request, raw); }
  async flowControl(request, raw) { return this.flows.flowControl(request, raw); }
  async refreshNotice(_, raw) {
    const id = this.identity(raw);
    await this.flows?.cleanup?.(id);
    if (this.fastNavigation) {
      const sent = await this.openWorkPanel(id);
      if (!sent?.superseded) {
        this.fastNavigation.patch(id, { page: 'main', prompt: null, promptMessageId: null, draft: null, flowToken: null, confirmMessage: null, confirmAt: null });
        this.evaluateDashboardPolling();
      }
      return sent;
    }
    await this.page(id, 'main');
    return this.openWorkPanel(id);
  }
  async unknownCallback(request, raw) {
    const id = this.identity(raw);
    if (!this._isAuthorizedPanelTarget(id)) return { stale: true, rejected: true };
    const text = this._tpl('notices.unknownCallback', 'هذا الزر قديم. اختر من القائمة الحالية.');
    if (raw?.callback_query?.id) {
      await this._acknowledgeWithNotice(id, request, raw, text, true, { allowNotice: false }).catch(() => null);
    }
    return this.bot.transport.sendMessage(id.chat, text, {
      reply_markup: this.refreshNoticeKeyboard()
    });
  }
  async navControl(request, raw) {
    const id = this.identity(raw);
    if (!this._isAuthorizedPanelTarget(id)) return { stale: true, rejected: true };
    const parsedV1 = parseVersionedCallbackPayload(request, raw);
    if (!parsedV1.ok) return this._failClosedCallback(request, raw, parsedV1);
    const normalizedRequest = { ...request, parsed: parsedV1.parsed };
    const resolved = await this._resolveValidNavControlTarget(id, normalizedRequest, raw);
    if (!resolved?.ok) {
      if (resolved?.stale) return this.stalePanel(normalizedRequest, raw, this._tpl('notices.defaultPanelLabel', 'بدء العمل'));
      return this.unknownCallback(normalizedRequest, raw);
    }
    if (resolved.targetName === 'refreshNotice') {
      return this.refreshNotice(normalizedRequest, raw);
    }
    if (resolved.targetName === 'menu') return this.menu(normalizedRequest, raw);
    if (typeof this[resolved.targetName] === 'function') {
      return this[resolved.targetName](normalizedRequest, raw);
    }
    return this.unknownCallback(normalizedRequest, raw);
  }

  scheduleKeyboard(isEnabled) {
    return {
      inline_keyboard: [
        [
          isEnabled
            ? { text: 'تعطيل الجدولة', callback_data: 'schedule_btn:toggle:disable', ...(this.inlineStyles ? { style: 'danger' } : {}) }
            : { text: 'تفعيل الجدولة', callback_data: 'schedule_btn:toggle:enable', ...(this.inlineStyles ? { style: 'success' } : {}) },
          { text: 'تحديد الموعد', callback_data: 'schedule_btn:set_time:prompt', ...(this.inlineStyles ? { style: 'primary' } : {}) }
        ]
      ]
    };
  }

  scheduleText(s) {
    const isEnabled = s.schedule?.enabled === true;
    const hour = s.schedule?.hour ?? 9;
    const minute = s.schedule?.minute ?? 0;
    const timeStr = `${String(hour).padStart(2, '0')}:${String(minute).padStart(2, '0')}`;
    const statusStr = isEnabled ? '🟢 مفعلة' : '🔴 معطلة';
    return `📅 <b>إعدادات الجدولة اليومية:</b>\n\n` +
      `• <b>الموعد الحالي:</b> ${timeStr} (بتوقيت مكة)\n` +
      `• <b>الحالة:</b> ${statusStr}\n\n` +
      `اختر الإجراء المطلوب:`;
  }

  async scheduleMenu(_, raw) {
    const id = this.identity(raw);
    await this.flows.cleanup(id);
    await this.flows.set(id, { page: 'schedule', prompt: null, promptMessageId: null });
    const s = await this.bot.settings.get();
    const text = this.scheduleText(s);
    const markup = this.scheduleKeyboard(s.schedule?.enabled === true);
    return this.bot.transport.sendMessage(id.chat, text, { parse_mode: 'HTML', reply_markup: markup });
  }

  async scheduleControl(request, raw) {
    const id = this.identity(raw);
    const parsed = request.parsed || {};
    const messageId = raw.callback_query?.message?.message_id;
    const callbackId = raw.callback_query?.id;
    const acknowledge = (text, alert = false) => request.acknowledge ? request.acknowledge(text, alert) : callbackId ? this.bot.transport.acknowledgeCallback(callbackId, text, alert) : Promise.resolve();

    if (parsed.action === 'toggle') {
      const enable = parsed.value === 'enable';
      await this.bot.settings.setSchedule({ enabled: enable });
      const s = await this.bot.settings.get();
      if (messageId) {
        await this.bot.transport.editMessageText(id.chat, messageId, this.scheduleText(s), { parse_mode: 'HTML', reply_markup: this.scheduleKeyboard(s.schedule?.enabled === true) }).catch(err => this._logWarn('telegram_ui_edit_message_suppressed', 'scheduleControl.toggle', err));
      }
      await acknowledge(enable ? 'تم تفعيل الجدولة' : 'تم تعطيل الجدولة');
      return { scheduleToggled: enable };
    }

    if (parsed.action === 'set_time') {
      await this.flows.set(id, { prompt: 'schedule', promptMessageId: messageId, page: 'schedule' });
      if (messageId) {
        await this.bot.transport.editMessageText(id.chat, messageId, 'أدخل موعد النشر اليومي بتوقيت مكة بصيغة 24 ساعة (مثال: 09:30 أو 21:00):', { reply_markup: { inline_keyboard: [] } }).catch(err => this._logWarn('telegram_ui_edit_message_suppressed', 'scheduleControl.set_time', err));
      }
      await acknowledge();
      return { prompt: 'schedule' };
    }

    await acknowledge();
    return {};
  }

  async delayMenu(_, raw) {
    const id = this.identity(raw);
    await this.flows.cleanup(id);
    await this.flows.set(id, { page: 'delay', prompt: null, promptMessageId: null });
    const s = await this.bot.settings.get();
    const minStr = Number.isSafeInteger(s.delayMinSeconds) ? formatDuration(s.delayMinSeconds) : 'لا يوجد';
    const maxStr = Number.isSafeInteger(s.delayMaxSeconds) ? formatDuration(s.delayMaxSeconds) : 'لا يوجد';
    const text = `⏱️ <b>إعدادات التأخير الزمني بين المنشورات:</b>\n\n` +
      `• <b>الحد الأدنى:</b> ${minStr}\n` +
      `• <b>الحد الأعلى:</b> ${maxStr}\n\n` +
      `اختر الحد لتعديل توقيته:`;
    const markup = {
      inline_keyboard: [[
        { text: 'أدنى', callback_data: 'delay:set_min:prompt', ...(this.inlineStyles ? { style: 'primary' } : {}) },
        { text: 'أعلى', callback_data: 'delay:set_max:prompt', ...(this.inlineStyles ? { style: 'danger' } : {}) }
      ]]
    };
    return this.bot.transport.sendMessage(id.chat, text, { parse_mode: 'HTML', reply_markup: markup });
  }

  async delayControl(request, raw) {
    const id = this.identity(raw);
    const parsed = request.parsed || {};
    const messageId = raw.callback_query?.message?.message_id;
    const callbackId = raw.callback_query?.id;
    const acknowledge = (text, alert = false) => request.acknowledge ? request.acknowledge(text, alert) : callbackId ? this.bot.transport.acknowledgeCallback(callbackId, text, alert) : Promise.resolve();

    if (parsed.action === 'set_min') {
      await this.flows.set(id, { prompt: 'delayMin', promptMessageId: messageId, page: 'delay' });
      if (messageId) {
        await this.bot.transport.editMessageText(id.chat, messageId, 'أدخل الحد الأدنى للمدة بصيغة دقائق:ثوانٍ (مثال: 0:45 أو 1:30) حتى 60:00:', { reply_markup: { inline_keyboard: [] } }).catch(err => this._logWarn('telegram_ui_edit_message_suppressed', 'delayControl.set_min', err));
      }
      await acknowledge();
      return { prompt: 'delayMin' };
    }

    if (parsed.action === 'set_max') {
      await this.flows.set(id, { prompt: 'delayMax', promptMessageId: messageId, page: 'delay' });
      if (messageId) {
        await this.bot.transport.editMessageText(id.chat, messageId, 'أدخل الحد الأعلى للمدة بصيغة دقائق:ثوانٍ (مثال: 2:00 أو 3:30) حتى 60:00:', { reply_markup: { inline_keyboard: [] } }).catch(err => this._logWarn('telegram_ui_edit_message_suppressed', 'delayControl.set_max', err));
      }
      await acknowledge();
      return { prompt: 'delayMax' };
    }

    await acknowledge();
    return {};
  }

  async getSettingsKeyboard() {
    const s = this.bot.store.section ? await this.bot.store.section('settings') : await this.bot.settings.get();
    const isScheduleEnabled = s.schedule?.enabled === true;
    const scheduleStyle = isScheduleEnabled ? 'success' : 'danger';
    return this.bot.transport.keyboard('settings', null, {
      styles: {
        'الجدولة': scheduleStyle
      }
    });
  }

  async quotaMenu(_, raw) {
    const id = this.identity(raw);
    await this.flows.cleanup(id);
    await this.flows.set(id, { page: 'quota', prompt: 'quota' });
    const s = await this.bot.settings.get();
    const quotaStr = s.dailyQuota ? `${s.dailyQuota} منشور` : 'غير محددة';
    const text = `📊 <b>إعدادات الحصة اليومية:</b>\n\n` +
      `الحصة الحالية: <b>${quotaStr}</b> لكل حساب.\n\n` +
      `أرسل الحصة اليومية الجديدة رقماً صحيحاً أكبر من صفر (مثال: 10)، أو اضغط أي زر في القائمة للإلغاء:`;
    const keyboardObj = await this.getSettingsKeyboard();
    return this.bot.transport.sendMessage(id.chat, text, { parse_mode: 'HTML', reply_markup: keyboardObj });
  }

  async back(_, raw) {
    const id = this.identity(raw);
    const u = await this.flows.user(id);
    await this.flows.cleanup(id);
    if (u.page === 'account' && u.prompt) {
      return this.flows.account(id);
    }
    if (u.page === 'account') {
      await this.flows.set(id, { accountId: null, page: 'accounts', prompt: null });
      return this.flows.accounts(id);
    }
    if (u.page === 'delay' && u.prompt) {
      await this.flows.set(id, { prompt: null, promptMessageId: null, page: 'delay' });
      return this.delayMenu(_, raw);
    }
    if (u.page === 'schedule' && u.prompt) {
      await this.flows.set(id, { prompt: null, promptMessageId: null, page: 'schedule' });
      return this.scheduleMenu(_, raw);
    }
    if (u.page === 'accounts') return this.menu(_, raw);
    return this.menu(_, raw);
  }

  async input(_, raw) {
    const id = this.identity(raw);
    const text = String(raw.message?.text || raw.message?.caption || '').trim();
    const cleanText = text.replace(/[\uFEFF\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, '')
      .replace(/^(?:(?:🚀|📊|➕|📝|⚙️?|🔙|↩️?)\s*)+/u, '')
      .replace(/(?:\s*(?:🚀|📊|➕|📝|⚙️?|🔙|↩️?))+$/u, '').trim();
    // X status links use the dedicated atomic input path and temporary notice.
    if(this.links && !/https?:\/\/(?:x\.com|twitter\.com)\/(?:[A-Za-z0-9_]{1,15}\/status|i\/web\/status)\/\d+/i.test(text)){const result=await this.links.recordManual(text);if(result)return this.flows.notice(id,`حُفظت ${result.added} روابط في سجل اليوم؛ مكررة ${result.duplicates}. دون نشر أو خصم كوتا.`);}
    const u = await this.flows.user(id);

    const menuButtons = ['بدء العمل', 'الإعدادات', 'إدارة الحسابات', 'التأخير', 'الجدولة', 'الحصص', 'رجوع', 'إلغاء', 'الرئيسية', 'تفعيل / إلغاء تفعيل', 'الحسابات'];
    if (menuButtons.includes(cleanText) && u.prompt) {
      await this.flows.set(id, { prompt: null, promptMessageId: null });
      if (cleanText === 'الرئيسية' || cleanText === 'القائمة الرئيسية') {
        return this.menu(_, raw);
      }
      if (cleanText === 'رجوع' || cleanText === 'إلغاء') {
        return this.back(_, raw);
      }
    }

    if ((cleanText === 'رجوع' || cleanText === 'إلغاء') && ['delay', 'quota', 'schedule'].includes(u.page)) {
      await this.flows.cleanup(id);
      return ['delay', 'quota', 'schedule'].includes(u.page) ? this.menu(_, raw) : this.settings(_, raw);
    }

    const flow = await this.flows.input(id, text, { raw });
    if (flow !== null) return flow;

    try {
      if (['الحد الأدنى', 'أدنى'].includes(cleanText)) {
        await this.flows.set(id, { prompt: 'delayMin', page: 'delay' });
        return this.bot.transport.sendMessage(id.chat, 'أدخل الحد الأدنى للمدة بصيغة دقائق:ثوانٍ مثل 0:45 أو 1:30 (الحد الأقصى 60:00):', { reply_markup: this.bot.transport.keyboard('input') });
      }
      if (['الحد الأعلى', 'أعلى'].includes(cleanText)) {
        await this.flows.set(id, { prompt: 'delayMax', page: 'delay' });
        return this.bot.transport.sendMessage(id.chat, 'أدخل الحد الأعلى للمدة بصيغة دقائق:ثوانٍ مثل 2:00 أو 3:30 (الحد الأقصى 60:00):', { reply_markup: this.bot.transport.keyboard('input') });
      }
      if (u.prompt === 'delayMinPrompt' || u.prompt === 'delayMin') {
        const seconds = parseDuration(text);
        const s = await this.bot.settings.get();
        if (Number.isSafeInteger(s.delayMaxSeconds) && seconds > s.delayMaxSeconds) {
          throw new Error(`الحد الأدنى (${formatDuration(seconds)}) لا يمكن أن يتجاوز الحد الأعلى (${formatDuration(s.delayMaxSeconds)}).`);
        }
        await this.bot.settings.setDelayRange({ minSeconds: seconds, maxSeconds: s.delayMaxSeconds ?? seconds });
        if (u.promptMessageId) {
          await this.bot.transport.deleteMessage(id.chat, u.promptMessageId).catch(err => this._logWarn('telegram_ui_delete_message_suppressed', 'input.delayMin', err));
        }
        await this.flows.set(id, { prompt: null, promptMessageId: null, page: 'delay' });
        return this.bot.transport.sendMessage(id.chat, `✅ تم وضع الحد الأدنى: ${formatDuration(seconds)}`);
      }
      if (u.prompt === 'delayMaxPrompt' || u.prompt === 'delayMax') {
        const seconds = parseDuration(text);
        const s = await this.bot.settings.get();
        if (Number.isSafeInteger(s.delayMinSeconds) && seconds < s.delayMinSeconds) {
          throw new Error(`الحد الأعلى (${formatDuration(seconds)}) لا يمكن أن يقل عن الحد الأدنى (${formatDuration(s.delayMinSeconds)}).`);
        }
        await this.bot.settings.setDelayRange({ minSeconds: s.delayMinSeconds ?? Math.min(15, seconds), maxSeconds: seconds });
        if (u.promptMessageId) {
          await this.bot.transport.deleteMessage(id.chat, u.promptMessageId).catch(err => this._logWarn('telegram_ui_delete_message_suppressed', 'input.delayMax', err));
        }
        await this.flows.set(id, { prompt: null, promptMessageId: null, page: 'delay' });
        return this.bot.transport.sendMessage(id.chat, `✅ تم وضع الحد الأعلى: ${formatDuration(seconds)}`);
      }
      if (u.prompt === 'quotaPrompt' || u.prompt === 'quota') {
        if (!/^\d+$/.test(text) || !Number.isSafeInteger(+text) || +text < 1) {
          throw new Error('أدخل حصة صحيحة أكبر من صفر، مثل 10.');
        }
        await this.bot.settings.setQuota(+text);
        await this.flows.set(id, { prompt: null, page: 'quota' });
        return this.bot.transport.sendMessage(id.chat, `✅ تم حفظ الحصة اليومية: ${+text} منشور لكل حساب.`);
      }
      if (text === 'تحديد الموعد') {
        await this.flows.set(id, { prompt: 'schedule', page: 'schedule' });
        return this.bot.transport.sendMessage(id.chat, 'أدخل موعد مكة بصيغة 24 ساعة (مثال: 09:30 أو 21:00):');
      }
      if (text === 'تعطيل الجدولة') {
        await this.bot.settings.setSchedule({ enabled: false });
        await this.flows.set(id, { prompt: null, page: 'schedule' });
        return this.bot.transport.sendMessage(id.chat, '✅ تم تعطيل الجدولة.');
      }
      if (text === 'تفعيل الجدولة') {
        await this.bot.settings.setSchedule({ enabled: true });
        await this.flows.set(id, { prompt: null, page: 'schedule' });
        return this.bot.transport.sendMessage(id.chat, '✅ تم تفعيل الجدولة بتوقيت مكة.');
      }
      if (u.prompt === 'scheduleTimePrompt' || u.prompt === 'schedule') {
        const m = /^(\d{1,2}):(\d{2})$/.exec(text);
        if (!m || +m[1] > 23 || +m[2] > 59) throw new Error('أدخل موعداً صحيحاً بصيغة 24 ساعة مثل 09:30.');
        await this.bot.settings.setSchedule({ enabled: true, hour: +m[1], minute: +m[2] });
        if (u.promptMessageId) {
          await this.bot.transport.deleteMessage(id.chat, u.promptMessageId).catch(err => this._logWarn('telegram_ui_delete_message_suppressed', 'input.schedule', err));
        }
        await this.flows.set(id, { prompt: null, promptMessageId: null, page: 'schedule' });
        const timeStr = `${String(+m[1]).padStart(2, '0')}:${String(+m[2]).padStart(2, '0')}`;
        return this.bot.transport.sendMessage(id.chat, `✅ تم تحديد موعد الجدولة: ${timeStr} بتوقيت مكة (الحالة: 🟢 مفعلة)`);
      }
      return this.bot.transport.sendMessage(id.chat, 'اختر من الأزرار الحالية أو اضغط رجوع.', { reply_markup: this.bot.transport.keyboard(u.page || 'main') });
    } catch (error) {
      const message = /[\u0600-\u06ff]/.test(error.message || '') ? error.message : 'قيمة غير صحيحة: استخدم دقائق:ثوانٍ حتى 60:00، والثواني 0–59، والحد الأعلى لا يقل عن الأدنى. مثال 0:4.';
      return this.bot.transport.sendMessage(id.chat, message, { reply_markup: this.bot.transport.keyboard('waiting') });
    }
  }
  async restore(options = {}) {
    const uiOnly = Boolean(options?.uiOnly || this.bot?.store?.role === 'ui');
    await this.transientNotices?.recover();
    let snapshot; let stopping = false; let pendingReport;
    await this.bot.store.update(s => {
      snapshot = undefined;
      stopping = false;
      pendingReport = null;
      s.telegramUi ||= {}; s.telegramUi.dashboards ||= {}; s.telegramUi.activePanelsByChatId ||= {};
      // A prior process cannot still own an outbound request. Keep its uncertain
      // delivery fenced, but do not mistake it for an active transport forever.
      delete s.linkExportLease;
      for (const entry of s.linkOutbox || []) if (entry.status === 'sending') entry.status = 'ambiguous';
      const accountIds = new Set((s.accounts || []).map(account => account.id));
      for (const id of Object.keys(s.telegramUi.accountChecks || {})) {
        if (!accountIds.has(id)) delete s.telegramUi.accountChecks[id];
        else if (s.telegramUi.accountChecks[id]?.vpn && !require('./publicIp').isPublicIp(s.telegramUi.accountChecks[id].vpn.ip)) s.telegramUi.accountChecks[id].vpn.ip = null;
      }
      for (const account of s.accounts || []) if (!require('./publicIp').isPublicIp(account.exitIp)) delete account.exitIp;
      for (const u of Object.values(s.telegramUi.users || {})) {
        if (u.panel?.messageId != null && u.chatId != null) {
          const key = String(u.chatId); const old = s.telegramUi.dashboards[key] || s.telegramUi.activePanelsByChatId[key];
          if (!old) {
            const rec = { ...u.panel, chatId: u.chatId };
            s.telegramUi.dashboards[key] = rec;
            s.telegramUi.activePanelsByChatId[key] = rec;
          }
        }
        // Retired upload screens cannot resume or commit an old confirmation.
        // Keep draft resources for ownership-aware cleanup on next navigation.
        if (['cookies','csv','username','cookieConfirm','csvConfirm'].includes(u.prompt)) {
          u.prompt = null; u.flowToken = null; u.confirmMessage = null; u.confirmAt = null;
        }
        if (['cookies','posts'].includes(u.page)) u.page = 'main';
      }
      const isValidPanelToken = value => typeof value === 'string' && value.trim().length > 0;
      const syncPanelRecord = (key, rawPanel = {}, fallbackPanel = null, kind = 'dashboard') => {
        const persistedToken = [rawPanel.token, fallbackPanel?.token, rawPanel.generation, fallbackPanel?.generation].find(isValidPanelToken) || token();
        const persistedGeneration = [rawPanel.generation, fallbackPanel?.generation, rawPanel.token, fallbackPanel?.token, persistedToken].find(isValidPanelToken) || persistedToken;
        const numericKey = /^-?\d+$/.test(key) ? Number(key) : key;
        const chatId = rawPanel.chatId ?? fallbackPanel?.chatId ?? (Number.isSafeInteger(numericKey) ? numericKey : key);
        return {
          ...fallbackPanel,
          ...rawPanel,
          kind,
          chatId,
          token: persistedToken,
          generation: persistedGeneration,
          schemaVersion: Number.isInteger(rawPanel.schemaVersion) ? rawPanel.schemaVersion : (fallbackPanel?.schemaVersion ?? CALLBACK_SCHEMA_VERSION),
          signature: null
        };
      };
      s.telegramUi.interfacePanelsByChatId ||= {};
      for (const [key, entry] of Object.entries(s.telegramUi.interfacePanelsByChatId)) {
        if (!entry || typeof entry !== 'object') continue;
        if (entry.dashboard && !s.telegramUi.dashboards[key]) {
          s.telegramUi.dashboards[key] = { ...entry.dashboard };
        }
        if (entry.accounts) {
          entry.accounts = syncPanelRecord(key, entry.accounts, null, 'accounts');
        }
      }
      for (const [key, dashboard] of Object.entries(s.telegramUi.dashboards)) {
        const existingInterface = s.telegramUi.interfacePanelsByChatId?.[key]?.dashboard || null;
        const existingActive = s.telegramUi.activePanelsByChatId?.[key] || null;
        const preserved = syncPanelRecord(key, dashboard, existingInterface || existingActive, 'dashboard');
        s.telegramUi.dashboards[key] = { ...preserved };
        s.telegramUi.activePanelsByChatId[key] = { ...(existingActive || {}), ...preserved };
        s.telegramUi.interfacePanelsByChatId[key] ||= {};
        s.telegramUi.interfacePanelsByChatId[key].dashboard = { ...(existingInterface || {}), ...preserved, kind: 'dashboard' };
        if (s.telegramUi.dashboardDelivery?.owner && String(s.telegramUi.dashboardDelivery.owner.chatId ?? key) === key && s.telegramUi.dashboardDelivery.owner.messageId === preserved.messageId) {
          s.telegramUi.dashboardDelivery.owner = {
            ...s.telegramUi.dashboardDelivery.owner,
            token: preserved.token,
            generation: preserved.generation
          };
        }
        for (const u of Object.values(s.telegramUi.users || {})) if (String(u.chatId) === key) u.panel = { ...preserved };
      }
      if (uiOnly) return s;
      const restoreAt = this.clock();
      for (const item of [...(s.items || [])]) if (item.state === 'processing' || item.state === 'dispatch_started') {
        recoverInFlightItemSafe(s, item, { targetOutcome: 'ambiguous', reason: 'restart', at: restoreAt });
      }
      if (['running', 'stopping'].includes(s.cycle?.state)) {
        const run = s.telegramUi.run;
        let valid = Boolean(
          run &&
          typeof run.runId === 'string' &&
          run.runId &&
          run.runId === s.cycle.runId &&
          Array.isArray(run.itemIds) &&
          run.itemIds.length &&
          Array.isArray(run.accountIds) &&
          run.accountIds.length
        );
        if (valid) {
          const sItemIds = new Set((s.items || []).map(x => x.id));
          const sAccountIds = new Set((s.accounts || []).map(x => x.id));
          valid = run.itemIds.every(id => sItemIds.has(id)) && run.accountIds.every(id => sAccountIds.has(id));
        }
        const unsafe = (s.items || []).some(x => ['processing', 'dispatch_started'].includes(x.state));
        stopping = s.cycle.state === 'stopping';
        if (valid && !unsafe && !stopping) snapshot = structuredClone(run);
        else {
          if (valid && stopping) snapshot = structuredClone(run);
          if (run?.runId) s.telegramUi.pendingReport = { ...structuredClone(run), endedAt: run.endedAt || new Date(this.clock()).toISOString() };
          s.cycle = { ...s.cycle, state: 'stopped', runId: null, reason: unsafe ? 'توجد محاولة غير محسومة' : 'توقفت الدورة بعد إعادة التشغيل' };
        }
      }
      pendingReport = structuredClone(s.telegramUi.pendingReport || null);
      return s;
    });
    if (uiOnly) return {};
    if (pendingReport && this.onCycleFinished) await this.onCycleFinished(pendingReport);
    if (stopping && snapshot) {
      if (this.onCycleFinished && pendingReport?.runId !== snapshot.runId) await this.onCycleFinished(snapshot);
      return {};
    }
    if (snapshot) {
      const state = await this.bot.store.load();
      const protectedTexts = protectedTextKeys(state.items || []);
      const snapshotItemIds = new Set(snapshot.itemIds);
      const hasPending = (state.items || []).some(x => snapshotItemIds.has(x.id) && isClaimableInState(x, state, protectedTexts));
      const quotaAvailable = snapshot.accountIds.some(id => { const account = (state.accounts || []).find(a => a.id === id); return account && accountCapacity(state, account, this.clock()).remaining > 0; });
      if (hasPending && quotaAvailable) {
        const ready = await this.readiness(state, { itemIds: snapshot.itemIds, accountIds: snapshot.accountIds });
        if (ready.reasons.length) {
          await this.bot.store.update(s => {
            if (s.cycle?.runId === snapshot.runId) { s.telegramUi.pendingReport = { ...structuredClone(snapshot), endedAt: snapshot.endedAt || new Date(this.clock()).toISOString() }; s.cycle = { ...s.cycle, state: 'stopped', runId: null, reason: ready.reasons.join('، ') }; }
            return s;
          });
          if (this.onCycleFinished) await this.onCycleFinished(snapshot);
          return {};
        }
      }
      return { resume: snapshot };
    }
    return {};
  }
  async stopTicker() { this.tickerEnabled=false; if (this.ticker) { clearInterval(this.ticker); this.ticker = null; } if (this.refreshTask) await this.refreshTask.catch(err => this._logWarn('refresh_task_drain_failed', 'stopTicker', err)); await Promise.allSettled([...this.panelLocks.values()]); }
  async destroy() {
    this.destroyed = true;
    this.isPreparing = false;
    this.pendingStartCommand = null;
    this.preparingGeneration = (this.preparingGeneration || 0) + 1;
    if (this._unsubscribeSettings) {
      try { this._unsubscribeSettings(); } catch {}
      this._unsubscribeSettings = null;
    }
    if (this._unsubscribeTemplates) {
      try { this._unsubscribeTemplates(); } catch {}
      this._unsubscribeTemplates = null;
    }
    if (this._templateRerenderTimer) {
      clearTimeout(this._templateRerenderTimer);
      this._templateRerenderTimer = null;
    }
    if (this._pendingTemplateRerenderSettle) {
      try { this._pendingTemplateRerenderSettle({ skipped: true, reason: 'destroyed' }); } catch {}
      this._pendingTemplateRerenderSettle = null;
      this._pendingTemplateRerenderPromise = null;
    }
    if (this.panelRetryTimers) {
      for (const timer of this.panelRetryTimers.values()) clearTimeout(timer);
      this.panelRetryTimers.clear();
    }
    if (this.coalescedPanelTimers) {
      for (const entry of this.coalescedPanelTimers.values()) clearTimeout(entry?.timer || entry);
      this.coalescedPanelTimers.clear();
    }
    this._pendingCoalescedForce?.clear();
    this._ipProbeQueue = [];
    for (const entry of this._ipProbeInFlight?.values() || []) {
      try { entry.controller?.abort(); } catch {}
    }
    this._ipProbeInFlight?.clear();
    this.pendingPanelDeliveries?.clear();
    this.panelTransientRetryCounts?.clear();
    for (const job of this.accountCheckTasks?.values() || []) job.controller.abort();
    await Promise.allSettled([...this.accountCheckTasks?.values() || []].map(job => job.task));
    this.cancelPendingStarts();
    await this.stopNormalizedDashboardLoop();
    await this.normalizedDashboardReader?.close?.();
    const job = this.accountRefreshJob; job?.controller.abort();
    await job?.task;
    if (this._inFlightTemplateRerender) {
      await this._inFlightTemplateRerender.catch(() => {});
    }
    if (this.controlTasks?.size) {
      await Promise.allSettled([...this.controlTasks]);
    }
    if (this.deliveryTasks?.size) {
      await Promise.allSettled([...this.deliveryTasks]);
    }
    await this.stopTicker();
    await this.fastNavigation?.flush?.().catch(err => this._logWarn('fast_navigation_flush_failed', 'destroy', err));
    await this.fastNavigation?.close?.();
    await this.bot?.transport?.api?.cooldowns?.flush?.().catch(err => this._logWarn('cooldowns_flush_failed', 'destroy', err));
    await this.transientNotices?.close();
  }
  startAccountRefresh(opts = {}) {
    if (this.destroyed || !this.isolatedVerifier?.verify) return;
    if (this.accountRefreshJob) { this.accountRefreshJob.nudge(); return this.accountRefreshJob; }
    const job = require('./accountRefresh').createAccountRefresh(this, { retryMs: this.accountRefreshRetryMs, ...opts });
    this.accountRefreshJob = job;
    this.evaluateDashboardPolling();
    job.task = job.run().catch(err => this._logError('account_refresh_job_failed', 'startAccountRefresh', err)).finally(async () => {
      if (this.accountRefreshJob === job) this.accountRefreshJob = null;
      this.evaluateDashboardPolling();
      if (!this.destroyed) {
        await this.readFreshDashboard().catch(() => {});
        await this.refreshPanels(true).catch(() => {});
      }
    });
    return job;
  }
  controls(state, t) {
    const active = ['running', 'stopping'].includes(state) || Boolean(this.isPreparing);
    const stopBtnText = this._tpl('dashboard.buttons.stop', '🔴 إيقاف');
    const startBtnText = this._tpl('dashboard.buttons.start', '🟢 تشغيل');
    const refreshingBtnText = this._tpl('dashboard.buttons.refreshing', '⏳ جاري التحديث');
    const refreshBtnText = this._tpl('dashboard.buttons.refresh', '🔄 تحديث');
    return {
      inline_keyboard: [[
        { text: active ? stopBtnText : startBtnText, callback_data: `cycle:${active ? 'stop' : 'start'}:${t}`, ...(this.inlineStyles ? { style: active ? 'danger' : 'success' } : {}) },
        { text: this.accountRefreshJob ? refreshingBtnText : refreshBtnText, callback_data: `cycle:refresh:${t}`, ...(this.inlineStyles ? { style: 'primary' } : {}) }
      ]]
    };
  }
  async readiness(state, scope = {}) {
    if (scope.signal?.aborted) return { reasons: ['تم إلغاء فحص الجاهزية'], ids: [] };
    const reasons = [];
    const accountIds = scope.accountIds ? new Set(scope.accountIds) : null;
    const itemIds = scope.itemIds ? new Set(scope.itemIds) : null;
    const accounts = (state.accounts || []).filter(a => (!accountIds || accountIds.has(a.id)) && eligible(a));
    const accessible = [];
    for (const a of accounts) {
      if (scope.signal?.aborted) return { reasons: ['تم إلغاء فحص الجاهزية'], ids: [], aborted: true };
      try {
        await fs.access(resolveLegacyCookiePath(a.cookieFile));
        accessible.push(a);
      } catch (err) {
        this._logWarn('cookie_file_inaccessible', 'readiness', err, { accountId: a.id });
      }
    }
    if (!accessible.length) reasons.push('لا يوجد حساب مفعل باسم مستخدم وملف جلسة قابل للقراءة');
    const activeAccounts = (state.accounts || []).filter(a => a.enabled !== false && !['محظور', 'كابتشا', 'معزول (3 إخفاقات)', 'غير مفعل'].includes(a.status));
    if (activeAccounts.length > MAX_ACTIVE_ACCOUNTS) reasons.push('الحد الأقصى للحسابات المفعلة في نفس الوقت هو 5 حسابات');
    if (cycleRunning(state) && (state.items || []).some(x => ['processing', 'dispatch_started'].includes(x.state))) reasons.push('توجد محاولة سابقة قيد التنفيذ');
    const protectedTexts = protectedTextKeys(state.items || []);
    const pending = (state.items || []).filter(x => (!itemIds || itemIds.has(x.id)) && isClaimableInState(x, state, protectedTexts) && validText(x.payload?.text));
    const pinned = pending.filter(x => x.payload?.account);
    if (pinned.some(x => !accessible.some(a => a.id === x.payload.account))) reasons.push('يوجد منشور مرتبط بحساب غير مؤهل');
    if (!pending.length) reasons.push('لا توجد منشورات صالحة في الانتظار');
    const explicitMin = state.settings?.delayMinSeconds;
    const explicitMax = state.settings?.delayMaxSeconds;
    if ((explicitMin != null && explicitMax == null) || (explicitMin == null && explicitMax != null) || explicitMin === null || explicitMax === null) {
      reasons.push('يجب تحديد الحد الأدنى والحد الأعلى للتأخير قبل بدء العمل');
    }
    const settings = { ...DEFAULT_SETTINGS, ...(state.settings || {}) };
    if (!validSettings(settings)) reasons.push('التأخير أو الحصة غير صالحين');
    if (typeof this.launch !== 'function') reasons.push('مشغل الدورة غير متاح');
    const quota = quotaAdmission(state, { accounts: accessible, items: pending, now: this.clock() });
    if (quota.exhausted) return { reasons: [...reasons, quota.message], ids: accessible.map(a => a.id), quota };
    if (!pending.length) return { reasons, ids: accessible.map(a => a.id) };
    let ids = accessible.map(a => a.id);
    if (reasons.length) return { reasons, ids };
    try {
      const vpnMgr = this.vpnManager || this.bot?.vpnManager;
      if (typeof vpnMgr?.reconcile === 'function') {
        const activeIds = (state.accounts || []).filter(a => a.enabled !== false).map(a => a.id);
        await vpnMgr.reconcile({ accountIds: activeIds, dryRun: false, signal: scope.signal }).catch(() => {});
      }
      if (scope.signal?.aborted) return { reasons: ['تم إلغاء فحص الجاهزية'], ids: [], aborted: true };
      const r = await this.runtimeReady({ ...scope, accountIds: ids, signal: scope.signal }, { state });
      if (Array.isArray(r?.ids)) ids = ids.filter(id => r.ids.includes(id));
      if (!ids.length) reasons.push('لا يوجد حساب جاهز عبر اتصال VPN معزول'); if (r?.ready !== true) reasons.push(...(Array.isArray(r?.reasons) && r.reasons.length ? r.reasons.filter(x => typeof x === 'string' && /[\u0600-\u06ff]/.test(x)) : ['مكونات النشر الفعلي غير جاهزة'])); if (r?.ready !== true && !reasons.length) reasons.push('مكونات النشر الفعلي غير جاهزة'); }
    catch (err) {
      this._logError('runtime_readiness_check_failed', 'readiness', err);
      reasons.push('تعذر التحقق من جاهزية التشغيل');
    }
    return { reasons, ids };
  }
  async countVisibleQueue(items,state,protectedTexts) {
    let count=0;
    for(let i=0;i<items.length;i++) {
      if(isClaimableInState(items[i],state,protectedTexts))count++;
      if(i%2048===2047)await new Promise(resolve=>setImmediate(resolve));
    }
    return count;
  }
  async render(state, {onView}={}) {
    const renderStarted=performance.now();
    const now=this.clock(),items=state.items||[],running=cycleRunning(state);
    const protectedTexts=protectedTextKeys(items),todayTotals=getTodayDashboardTotals(state,{now});
    const eta=running?estimateCycle(state,{now,eligible:a=>evaluateForecastAccount(state,a).allowed}):{seconds:null,nextAt:null,finishAt:null};
    const view={eta,running,cycleState:state.cycle?.state,preparing:Boolean(this.isPreparing),startedAt:Date.parse(state.cycle?.startedAt||''),publishingAt:Date.parse(state.posting?.publishingAt||''),
      active:getVisibleAccounts(state,{all:false}).length,
      stoppedStatus:this._tpl('dashboard.states.stopped','متوقف'),
      queueTotal:await this.countVisibleQueue(items,state,protectedTexts),
      succeeded:todayTotals.todaySuccess,failed:todayTotals.todayFailed,
      todaySuccess:todayTotals.todaySuccess,todayFailed:todayTotals.todayFailed,todayPreDispatchRetries:todayTotals.todayPreDispatchRetries,
      mode:'rich',
      accounts:formatAccountTable(state,{now,refreshingIds:this.accountRefreshJob?.pending,mode:'rich',templateRegistry:this.templateRegistry})};
    onView?.(view);
    logStructured(this.bot.logger,{component:'telegram_ui',event:'telegram_render_timing',durationMs:Math.round(performance.now()-renderStarted),itemCount:items.length});
    return this.renderPanelView(view);
  }
  renderPanelView(view) {
    const now=+new Date(this.clock()),{eta}=view;
    const running = Boolean(
      view?.cycleState === 'running'
      || view?.cycleState === 'stopping'
      || (view?.cycleState == null && view?.running)
    );
    const isPreparingView=Boolean((view?.preparing || view?.cycleState === 'preparing') && !running);
    const elapsed=Number.isFinite(view.startedAt)?Math.max(0,(now-view.startedAt)/1000):0;
    const stoppedText = this._tpl('dashboard.states.stopped', 'متوقف');
    const stoppingText = this._tpl('dashboard.states.stopping', 'جاري الإيقاف');
    const preparingText = this._tpl('dashboard.states.preparing', 'جاري تجهيز الحسابات');
    const elapsedText = formatElapsedHms(elapsed);
    const runningText = this._tplFormat('dashboard.states.running', { elapsed: elapsedText }, `يعمل منذ (${elapsedText})`);
    const status=view.cycleState === 'stopping'
      ? stoppingText
      : running
        ? runningText
        : isPreparingView
          ? preparingText
          : stoppedText;
    const unavailableText = this._tpl('dashboard.values.unavailable', 'غير متاح');
    const missingNumber = this._tpl('dashboard.values.missingNumber', '--');
    const countdown=hasScheduledPost(view, now)?durationText((eta.nextAt-now)/1000):unavailableText;
    const publishingSec = Math.max(0,Math.floor((now-view.publishingAt)/1000));
    const nextLine=running&&Number.isFinite(view.publishingAt)?this._tplFormat('dashboard.values.publishingNow', { seconds: publishingSec }, `جاري النشر الآن... (${publishingSec} ث)`):countdown;
    const hasValidBounds = !eta?.bounds || (
      Number.isFinite(eta.bounds.minSeconds) &&
      Number.isFinite(eta.bounds.maxSeconds) &&
      eta.bounds.minSeconds <= eta.bounds.maxSeconds
    );
    const reliable = Boolean(
      running &&
      eta &&
      !eta.reason &&
      Number.isFinite(eta.seconds) &&
      eta.seconds != null &&
      Number.isFinite(eta.finishAt) &&
      eta.finishAt >= now &&
      hasValidBounds
    );
    const finish = reliable ? formatElapsedHms(Math.max(0, Math.round((eta.finishAt - now) / 1000))) : missingNumber;
    const rows = [
      [status, this._tpl('dashboard.labels.status', 'حالة العمل')],
      [view.queueTotal == null ? missingNumber : String(view.queueTotal), this._tpl('dashboard.labels.queueTotal', 'المنشورات في الطابور')]
    ];
    if (view.todayPreDispatchRetries !== undefined || view.todaySuccess !== undefined) {
      rows.push(
        [view.todaySuccess === null ? missingNumber : String(view.todaySuccess ?? view.succeeded ?? 0), this._tpl('dashboard.labels.todaySuccess', 'نجاح اليوم')],
        [view.todayFailed === null ? missingNumber : String(view.todayFailed ?? view.failed ?? 0), this._tpl('dashboard.labels.todayFailed', 'فشل إرسال مؤكد اليوم')],
        [view.todayPreDispatchRetries === null ? missingNumber : String(view.todayPreDispatchRetries ?? 0), this._tpl('dashboard.labels.todayPreDispatchRetries', 'محاولات قبل الإرسال/إعادة المحاولة اليوم')]
      );
    } else {
      rows.push(
        [String(view.failed ?? 0), this._tpl('dashboard.labels.failed', 'المحاولات الفاشلة')],
        [String(view.succeeded ?? 0), this._tpl('dashboard.labels.succeeded', 'المنشورات الناجحة')]
      );
    }
    rows.push(
      [this._tplFormat('dashboard.values.activeAccountsFormat', { active: view.active, max: MAX_ACTIVE_ACCOUNTS }, `${view.active}/${MAX_ACTIVE_ACCOUNTS}`), this._tpl('dashboard.labels.activeAccounts', 'الحسابات الفعالة')],
      [nextLine, this._tpl('dashboard.labels.nextPost', 'المنشور التالي بعد')],
      [finish, this._tpl('dashboard.labels.estimatedFinish', 'الوقت المتوقع للانتهاء')]
    );
    const headersRaw = this._tpl('dashboard.headers', ['القيمة', 'البند']);
    const headers = Array.isArray(headersRaw) && headersRaw.length === 2 ? headersRaw : ['القيمة', 'البند'];
    const caption = this._tpl('dashboard.caption', 'لوحة التحكم والتشغيل');
    const table = view?.mode === 'box'
      ? preTable(headers, rows, caption)
      : richTable(headers, rows, caption);
    const accountsSection = typeof view?.accounts === 'string' && view.accounts.trim() ? view.accounts : null;
    return accountsSection ? [table, accountsSection].join('\n\n') : table;
  }

  async panel(id, force = false, fresh = false) {
    if(fresh)return this.openWorkPanel(id);
    const key=String(id.chat), observed=this.currentPanel(id.chat);
    const root=this.fastNavigation?null:(!force && this.normalizedDashboardReader)?null:(this.bot.store.section?await this.bot.store.section('telegramUi'):(await this.bot.store.load()).telegramUi);
    const nowCurrent=this.currentPanel(id.chat);
    const current=this.currentPanel(id.chat,'dashboard',root || (this.fastNavigation ? undefined : {}));
    const sameOwner=(a,b)=>this.samePanel(a,b)&&(a?.token??null)===(b?.token??null);
    if(observed&&!sameOwner(nowCurrent,observed))return;
    if(!this.fastNavigation){
      if(observed&&!sameOwner(nowCurrent,current))return;
      if(!observed&&nowCurrent&&!sameOwner(nowCurrent,current))return;
      if(current&&!nowCurrent){this.interfacePanelOwners ||=new Map();this.interfacePanelOwners.set(`${id.chat}:dashboard`,current);}
    }
    if(!current?.messageId){this.pendingPanelDeliveries?.delete(key);this.clearPanelRetryTimer(key);this.panelTransientRetryCounts?.delete(key);return;}
    if(!force && this._isPanelEditBusy(id.chat, current.messageId)) return { droppedBusy: true };
    const deliveryEpoch = this.dashboardDelivery?.owner?.deliveryEpoch;
    const owns=()=>this.canEditPanel(id.chat,current) && this.dashboardDelivery?.owner?.deliveryEpoch === deliveryEpoch;
    const operation=(this.panelLocks.get(key)||Promise.resolve()).catch(()=>{}).then(()=>require('./telegram').navigationContext.run(null,async()=>{
      const now=Date.now(),nav=this.fastNavigation;
      const blockedUntil=Math.max(this.panelBlockedUntil.get(key)||0, this._getEditCooldownDeadline(key, now), this.dashboardRetryAt || 0);
      if(blockedUntil>now){
        if(force||this.pendingPanelDeliveries?.has(key)){
          this.pendingPanelDeliveries ||= new Set();
          this.pendingPanelDeliveries.add(key);
          if(!this.panelRetryTimers?.has(key))this.schedulePanelRetry(id,key,blockedUntil-now,{blockedUntilAt:blockedUntil,fromBlockedBounce:true});
        }
        return;
      }
      if(!force && this._getEditCooldownDeadline(key, now) > now) return;
      if(!force && this._isPanelEditBusy(id.chat, current.messageId)) return { droppedBusy: true };
      const effectiveIntervalCap = Math.min(
        Number.isFinite(this.normalizedDashboardIntervalMs) ? this.normalizedDashboardIntervalMs : 1000,
        Number.isFinite(this.uiRefreshIntervalMs) ? this.uiRefreshIntervalMs : 1000
      );
      const minEditIntervalMs = Math.min(950, Math.max(0, effectiveIntervalCap - 50));
      if(!force&&now-(this.panelLastEdit.get(key)||0)<minEditIntervalMs)return;
      const isActive = this.isDashboardActive();
      if(!force && !isActive && !this.pendingPanelDeliveries?.has(key) && nav && Object.values(nav.users).some(u=>String(u.chatId)===key&&u.page!=='main'))return;
      if(!owns()){if(this.dashboardDelivery?.owner?.deliveryEpoch === deliveryEpoch){this.pendingPanelDeliveries?.delete(key);this.clearPanelRetryTimer(key);this.panelTransientRetryCounts?.delete(key);}return;}
      if(!force && this.normalizedDashboardReader && (!nav?.panelView || !(nav?.snapshot?.cycle || this.normalizedPanelSnapshot?.cycle))) return;
      if(nav?.dirty){if(force){this.pendingPanelDeliveries ||= new Set();this.pendingPanelDeliveries.add(key);}if(this.normalizedDashboardReader)nav.refresh();if(!nav.panelView)return;}
      let view = null;
      let text;
      const preRenderInvalidationSeq = this._localInvalidationSeq || 0;
      const directLiveState = (!this.normalizedDashboardReader && force && nav?.dirty && this.bot?.store)
        ? await this.bot.store.load()
        : null;
      if (nav?.panelView && !directLiveState) {
        const liveCycle = nav.snapshot?.cycle;
        view = {
          ...nav.panelView,
          mode: 'rich',
          preparing: Boolean(this.isPreparing),
          ...(liveCycle ? {
            cycleState: liveCycle.state,
            running: ['running', 'stopping'].includes(liveCycle.state),
            startedAt: Date.parse(liveCycle.startedAt || '')
          } : {})
        };
        if (this.normalizedPanelSnapshot) {
          // Refresh's accepted target set is local UI state, not a DB mutation.
          // Overlay it immediately; don't wait for the next changed SQL signature.
          const projection = this.normalizedProjectionState(this.normalizedPanelSnapshot);
          view.accounts = formatAccountTable(projection, { now: this.clock(), refreshingIds: this.accountRefreshJob?.pending, mode: 'rich', templateRegistry: this.templateRegistry });
        } else if (nav.lastObservedState) {
          view.accounts = formatAccountTable(nav.lastObservedState, { now: this.clock(), refreshingIds: this.accountRefreshJob?.pending, mode: 'rich', templateRegistry: this.templateRegistry });
        }
        text = this.renderPanelView(view);
      } else {
        const renderState = directLiveState || await this.bot.store.load();
        text = await this.render(renderState, { onView: v => { view = v; } });
        if (directLiveState && nav) {
          nav.lastObservedState = {
            cycle: directLiveState.cycle ? structuredClone(directLiveState.cycle) : directLiveState.cycle,
            accounts: directLiveState.accounts ? structuredClone(directLiveState.accounts) : [],
            settings: directLiveState.settings ? structuredClone(directLiveState.settings) : directLiveState.settings,
            posting: directLiveState.posting ? { quota: structuredClone(directLiveState.posting.quota || {}), cooling: structuredClone(directLiveState.posting.cooling || {}) } : {},
            vpnSlots: directLiveState.vpnSlots ? structuredClone(directLiveState.vpnSlots) : {},
            burnedSubnets: Array.isArray(directLiveState.burnedSubnets) ? structuredClone(directLiveState.burnedSubnets) : (this._burnedSubnets || []),
            telegramUi: { accountChecks: directLiveState.telegramUi?.accountChecks ? structuredClone(directLiveState.telegramUi.accountChecks) : {} }
          };
          nav.snapshot = { cycle: directLiveState.cycle };
          nav.panelView = view ? { ...view } : nav.panelView;
          nav.dirty = false;
        }
      }
      const state = directLiveState?.cycle || nav?.snapshot?.cycle || (nav?.panelView ? (this.normalizedPanelSnapshot?.cycle || { state: nav.panelView.running ? 'running' : 'stopped' }) : (await this.bot.store.load()).cycle);
      const effectiveState = this.isPreparing && !['running', 'stopping'].includes(state?.state) ? 'preparing' : (state?.state || 'stopped');
      const markup=this.controls(effectiveState,current.token),signature=JSON.stringify({text,markup});
      if(this.currentPanel(id.chat)?.signature===signature && this.dashboardManualDeliveryEpoch !== deliveryEpoch){
        if ((this._localInvalidationSeq || 0) !== preRenderInvalidationSeq || this._pendingCoalescedForce?.has(key)) {
          this.pendingPanelDeliveries ||= new Set();
          this.pendingPanelDeliveries.add(key);
          this._pendingCoalescedForce ||= new Set();
          this._pendingCoalescedForce.add(key);
          this._scheduleCoalescedFlush(id, key, Math.max(10, this.chatEditBudgetMs || 0));
          return;
        }
        this.pendingPanelDeliveries?.delete(key);this.clearPanelRetryTimer(key);this.panelTransientRetryCounts?.delete(key);return;
      }
      const discreteSignature = view ? this._buildDiscretePanelSignature(view, markup, +new Date(this.clock())) : signature;
      const latestPanel = this.currentPanel(id.chat);
      const prevDiscrete = latestPanel?.discreteSignature ?? current.discreteSignature ?? this.panelLastDiscreteSignature?.get(key) ?? null;
      const isDiscreteChange = prevDiscrete == null || discreteSignature !== prevDiscrete;
      const useClockThrottle = this._explicitBackgroundClockInterval || Boolean(this.normalizedDashboardReader || this.normalizedPanelSnapshot);
      if (!force && !isDiscreteChange && useClockThrottle) {
        const lastClockEditAt = this.panelLastEdit.get(key) ?? latestPanel?.updatedAt ?? current.updatedAt ?? 0;
        const clockIntervalMs = this._getBackgroundClockEditIntervalMs(key, now);
        if (now - lastClockEditAt < clockIntervalMs) return;
      }
      const editKey = `${key}:${current.messageId}`;
      this._inFlightPanelEdits ||= new Set();
      try{
        this._inFlightPanelEdits.add(editKey);
        const preEditMutationGen = this.bot?.store?.mutationGeneration ?? 0;
        const preEditInvalidationSeq = this._localInvalidationSeq || 0;
        const sent=await this.bot.transport.editMessageText(id.chat,current.messageId,text,{rich_message:{html:text},reply_markup:markup,_background:!force,_controlPriority:true,_ownerPriority:Boolean(force),_isCurrent:owns});
        if(sent?.superseded || !owns()){if(this.dashboardDelivery?.owner?.deliveryEpoch === deliveryEpoch){this.pendingPanelDeliveries?.delete(key);this.clearPanelRetryTimer(key);this.panelTransientRetryCounts?.delete(key);}return;}
        const mutatedDuringEdit = (this.bot?.store?.mutationGeneration ?? 0) !== preEditMutationGen || (this._localInvalidationSeq || 0) !== preEditInvalidationSeq || Boolean(this._pendingCoalescedForce?.has(key));
        this.panelLastEdit.set(key,Date.now());
        this.panelLastDiscreteSignature?.set(key, discreteSignature);
        if (this.dashboardManualDeliveryEpoch === deliveryEpoch) this.dashboardManualDeliveryEpoch = null;
        this._panelLastDbPersistAt ||= new Map();
        const postEditPanel = this.currentPanel(id.chat);
        const lastDbPersistAt = this._panelLastDbPersistAt.get(key) ?? current.updatedAt ?? 0;
        const ownershipUnchanged = Boolean(
          postEditPanel &&
          postEditPanel.messageId === current.messageId &&
          (postEditPanel.generation ?? null) === (current.generation ?? null) &&
          (postEditPanel.token ?? null) === (current.token ?? null)
        );
        const skipClockOnlySave = !force && !isDiscreteChange && ownershipUnchanged && (now - lastDbPersistAt < 60_000);
        if (!skipClockOnlySave) {
          await this.savePanel(id,{...current,signature,discreteSignature,updatedAt:now},owns,{kind:'dashboard',expected:current});
          this._panelLastDbPersistAt.set(key, now);
        }
        if (mutatedDuringEdit && !this.destroyed) {
          this.pendingPanelDeliveries ||= new Set();
          this.pendingPanelDeliveries.add(key);
          this._pendingCoalescedForce ||= new Set();
          this._pendingCoalescedForce.add(key);
          this._scheduleCoalescedFlush(id, key, Math.max(10, this.chatEditBudgetMs || 0));
        } else {
          this.pendingPanelDeliveries?.delete(key);
          this.clearPanelRetryTimer(key);
          this.panelTransientRetryCounts?.delete(key);
          this.dashboardRetryAt = 0;
          this.dashboardRetryAttempts = 0;
        }
        if (typeof this._getVpnManager()?.acquireReadRoute === 'function' && view?.accounts && String(view.accounts).includes('>-<')) {
          void this.ensureEnabledAccountIpProbes(null, { reason: 'panel_missing_ip' }).catch(() => {});
        }
      }catch(error){
        if(!owns()){if(this.dashboardDelivery?.owner?.deliveryEpoch === deliveryEpoch){this.pendingPanelDeliveries?.delete(key);this.clearPanelRetryTimer(key);this.panelTransientRetryCounts?.delete(key);}return;}
        if(this._isLocalBudgetError(error)){
          this.panelTransientRetryCounts?.delete(key);
          this._logWarn('panel_edit_deferred_local_budget', 'panel', error, { chatId: id.chat, force });
          if (force && !this.destroyed) {
            const retryMs = Math.max(100, (Number(error.retryAfter) || 2) * 1000);
            this.pendingPanelDeliveries ||= new Set();
            this.pendingPanelDeliveries.add(key);
            this._pendingCoalescedForce ||= new Set();
            this._pendingCoalescedForce.add(key);
            this._scheduleCoalescedFlush(id, key, retryMs);
          }
          return;
        }
        if(error.telegramCode===429){
          this.lastTelegram429At = Date.now();
          this.panelTransientRetryCounts?.delete(key);
          const now429 = Date.now();
          const retryMs=Math.max(1,(Number(error.retryAfter)||30)*1000);
          const blockedUntilAt=Math.max(
            this.panelBlockedUntil.get(key)||0,
            this._getEditCooldownDeadline(key, now429),
            now429+retryMs
          );
          this.panelBlockedUntil.set(key,blockedUntilAt);
          this.pendingPanelDeliveries ||= new Set();
          this.pendingPanelDeliveries.add(key);
          this.schedulePanelRetry(id,key,Math.max(1,blockedUntilAt-now429),{blockedUntilAt});
        }else if(error.telegramCode===400&&/message is not modified/i.test(error.description||error.message)){
          this.pendingPanelDeliveries?.delete(key);
          this.clearPanelRetryTimer(key);
          this.panelTransientRetryCounts?.delete(key);
          this.panelLastEdit.set(key,now);
          return;
        }else if(error.telegramCode===400&&/message to edit not found|message can't be edited/i.test(error.description||error.message)){
          this.pendingPanelDeliveries?.delete(key);
          this.clearPanelRetryTimer(key);
          this.panelTransientRetryCounts?.delete(key);
          return;
        }else if(Number.isFinite(error.telegramCode)&&error.telegramCode>=400&&error.telegramCode<500&&error.telegramCode!==408){
          this.pendingPanelDeliveries?.delete(key);
          this.clearPanelRetryTimer(key);
          this.panelTransientRetryCounts?.delete(key);
        }else{
          const attempts=(this.panelTransientRetryCounts?.get(key)||0)+1;
          if(!this.destroyed){
            this.panelTransientRetryCounts ||= new Map();
            this.panelTransientRetryCounts.set(key,attempts);
            const retryMs = [15000, 30000, 60000][Math.min(attempts - 1, 2)];
            this.pendingPanelDeliveries ||= new Set();
            this.pendingPanelDeliveries.add(key);
            this.schedulePanelRetry(id,key,retryMs,{isTransientRetry:true});
          }else{
            this.pendingPanelDeliveries?.delete(key);
            this.clearPanelRetryTimer(key);
            this.panelTransientRetryCounts?.delete(key);
          }
        }
        throw error;
      }finally{
        this._inFlightPanelEdits.delete(editKey);
      }
    }));
    this.panelLocks.set(key,operation);try{return await operation;}finally{if(this.panelLocks.get(key)===operation)this.panelLocks.delete(key);}
  }
  async work(request, raw) {
    const id = this.identity(raw); await this.flows.cleanup(id); await this.page(id, 'main');
    return this.openWorkPanel(id,request||{});
  }
  async exportLinks(request, raw) {
    const id=this.identity(raw);
    await this._clearPromptState(id);
    if (!this.exportTodayLinks) return this.flows.notice(id,'تصدير الروابط غير متاح الآن. حاول لاحقاً.');
    return this.exportTodayLinks({chatId:id.chat,at:request?.exportAt ?? this.clock()});
  }
  async settings(_, raw) {
    const id = this.identity(raw);
    await this.flows.cleanup(id);
    await this.page(id, 'settings', null);
    const keyboardObj = await this.getSettingsKeyboard();
    const sent = await this.bot.transport.sendMessage(id.chat, 'الإعدادات', { reply_markup: keyboardObj });
    this._retireTransitionalBubble(id.chat, sent);
    return sent;
  }
  async accounts(_, raw) { const id = this.identity(raw); await this.flows.cleanup(id); return this.flows.accounts(id); }
  refreshPanels(force = false) {
    if (this.destroyed) return Promise.resolve();
    if (!force && this.fastNavigation && !this.isDashboardActive() && !this.hasPendingPanelDelivery()) return Promise.resolve();
    if (force) this.pendingForcedRefresh = true;
    if (this.refreshTask) return this.refreshTask;
    const execute = async () => {
      do {
        const isForced = this.pendingForcedRefresh;
        this.pendingForcedRefresh = false;
        await this._executeRefreshPanels(isForced);
      } while (this.pendingForcedRefresh);
    };
    const tracked = execute().finally(() => { if (this.refreshTask === tracked) this.refreshTask = null; });
    this.refreshTask = tracked;
    tracked.then(() => {
      if (!this.isDashboardActive() && !this.hasPendingPanelDelivery()) this.normalizedDashboardLoop?._stopIdle?.();
    }, () => {});
    this.onPanelTask?.(tracked);
    return tracked;
  }
  async _executeRefreshPanels(force = false) {
    const s = this.fastNavigation ? {telegramUi:{users:this.fastNavigation.users,activePanelsByChatId:this.fastNavigation.panels}} : this.bot.store.section ? {telegramUi:await this.bot.store.section('telegramUi')} : await this.bot.store.load();
    const tasks = this._collectPanelTargetsFromRoot(s).map(target => this.panel(target.identity, force));
    if (force) {
      await Promise.all(tasks);
    } else {
      const outcomes = await Promise.allSettled(tasks);
      for (const o of outcomes) {
        if (o.status === 'rejected' && !this._isLocalBudgetError(o.reason)) {
          this._logWarn('panel_refresh_task_rejected', 'refreshPanels', o.reason);
        }
      }
    }
  }
  async _preflightActivation(accountId) {
    const accounts = this.bot.store.section ? await this.bot.store.section('accounts') : (await this.bot.store.load()).accounts || [];
    const telegramUi = this.bot.store.section ? await this.bot.store.section('telegramUi') : (await this.bot.store.load()).telegramUi;
    const state = { accounts, telegramUi };
    const account = (state.accounts || []).find(a => a.id === accountId);
    if (!account) return { allowed: false, reason: 'account_not_found' };
    let policy = evaluateAccountUse(state, account, { requireOwnerEnabled: false });
    if (policy.allowed) return policy;
    if (['banned', 'captcha', 'account_restricted'].includes(policy.reason)) return policy;
    // Per Rule 5 in AGENTS.md:
    // Any account with enabled !== false and a valid cookie file is allowed immediately.
    if (account.cookieFile && !isBannedStatus(account.status) && !isCaptchaStatus(account.status) && !account.needsOwnerCaptcha) {
      return { allowed: true, reason: null };
    }
    return policy;
  }

  async recordAccountCheck(accountId, result = {}, { session = false, source = 'x-session', expectedAccount, expectedSlot = null, refresh = false, signal, onApplied, isCurrent = () => true } = {}) {
    if (!['x-session', 'vpn-health'].includes(source)) throw new TypeError('Unknown account check source');
    const checkedAt = new Date(this.clock()).toISOString();
    const observationOrder = Number.isFinite(result.observationOrder) ? result.observationOrder : this.beginAccountObservation();
    const isolated = result.isolated === true;
    const healthy = isolated && result.vpnHealthy === true;
    const rawIp = result.exitIp || result.ip;
    const ip = healthy && require('./publicIp').isPublicIp(rawIp) ? rawIp : null;
    const structuredFailure = String(result.accountFailure || result.state || '').trim().toLowerCase();
    const explicitAccountFailure = String(result.accountFailure || '').trim().toLowerCase();
    const confirmedSuspension = result.suspended === true || result.banned === true || ['suspended_confirmed', 'suspended', 'banned'].includes(structuredFailure);
    const confirmedChallenge = !confirmedSuspension && explicitAccountFailure !== 'unknown' && isChallengeOrLockedResultSafe(result);
    const failure = confirmedSuspension ? 'banned' : confirmedChallenge ? 'captcha' : result.accountFailure || null;
    const isSecurityIsolation = failure === 'captcha' || failure === 'banned';
    const isTransientError = result.transientError === true
      || failure === 'rate_limit'
      || failure === 'network_proxy_error'
      || (!failure && result.retryable === true && result.reason === 'identity_read_unavailable');
    const effectiveSession = session || isSecurityIsolation || isTransientError || Object.hasOwn(result, 'authenticated');
    let applied = false;
    let bannedIdleCleanup = null;
    try { await this.bot.store.update(s => {
      applied = false;
      bannedIdleCleanup = null;
      const account = s.accounts?.find(a => a.id === accountId);
      if (!account || signal?.aborted || !isCurrent(s)) return s;
      // Refresh must not invalidate a live claim/dispatch. Re-observe after it
      // settles; the publisher retains its own mandatory restriction gate.
      if (refresh && !isSecurityIsolation && (s.items || []).some(i => ['processing', 'dispatch_started'].includes(i.state) && (i.attempt?.accountId === accountId || i.accountId === accountId))) return s;
      if (expectedAccount) {
        if (refresh && ['checkGeneration', 'cookieFile', 'enabled', 'username', 'userId'].some(key => account[key] !== expectedAccount[key])) return s;
        if (isSecurityIsolation) {
          // Authoritative restrictions still require the captured credential
          // generation; a late check may not restrict replacement credentials.
          const cookieMismatch = expectedAccount.cookieFile != null && account.cookieFile != null && account.cookieFile !== expectedAccount.cookieFile;
          const userIdMismatch = expectedAccount.userId != null && account.userId != null && String(account.userId) !== String(expectedAccount.userId);
          const usernameMismatch = expectedAccount.username != null && account.username != null && String(account.username).toLowerCase() !== String(expectedAccount.username).toLowerCase();
          if (cookieMismatch || userIdMismatch || usernameMismatch || account.checkGeneration !== expectedAccount.checkGeneration) return s;
        } else if (['checkGeneration', 'cookieFile', 'enabled', 'username', 'userId'].some(key => account[key] !== expectedAccount[key])) {
          return s;
        }
      } else if (result.checkGeneration && account.checkGeneration && result.checkGeneration !== account.checkGeneration) {
        return s;
      }
      s.telegramUi ||= {}; s.telegramUi.accountChecks ||= {};
      const previousChecks=s.telegramUi.accountChecks[accountId];
      if(observationOrder < Math.max(previousChecks?.session?.observationOrder || 0, previousChecks?.vpn?.observationOrder || 0))return s;
      if(!isSecurityIsolation && Number.isInteger(result.slot) && s.vpnSlots?.[accountId] != null && s.vpnSlots[accountId] !== result.slot)return s;
      if(!isSecurityIsolation && Number.isInteger(expectedSlot) && s.vpnSlots?.[accountId] !== expectedSlot)return s;
      applied = true;
      if (!Object.hasOwn(s.telegramUi.accountChecks, accountId)) Object.defineProperty(s.telegramUi.accountChecks, accountId, { value: {}, enumerable: true, configurable: true, writable: true });
      const checks = s.telegramUi.accountChecks[accountId];
      // Rotate checkGeneration BEFORE stamping checks.vpn / checks.vpn.lastSuccess so
      // a fresh verified current-slot VPN observation is never left with a stale generation.
      if (effectiveSession && source === 'x-session') {
        if (failure === 'banned') {
          const hasInFlightAttempt = (s.items || []).some(i =>
            ['processing', 'dispatch_started'].includes(i.state) &&
            (i.attempt?.accountId === accountId || i.accountId === accountId)
          );
          account.enabled = false;
          account.status = 'محظور';
          delete account.needsOwnerCaptcha;
          delete account.captchaIncidentId;
          delete account.captchaDeliveredIncidentId;
          delete account.lastNotifiedCaptchaIncidentId;
          delete account.captchaDetectedAt;
          delete account.captchaCode;
          delete account.captchaReason;
          account.captchaDeliveredChats = [];
          const probeGeneration = account.checkGeneration ?? null;
          account.checkGeneration = crypto.randomUUID();
          if (!hasInFlightAttempt) {
            // No visible attempt permits retiring UI run membership, not releasing
            // the binding. Only the resource owner can verify its workers/readers drained.
            bannedIdleCleanup = { generation: account.checkGeneration, probeGeneration, run: this.activeRun };
            delete account.exitIp;
            if (s.cycle?.state === 'running' && s.telegramUi?.run && Array.isArray(s.telegramUi.run.accountIds)) {
              s.telegramUi.run.accountIds = s.telegramUi.run.accountIds.filter(id => id !== accountId);
              if (s.telegramUi.run.accountIds.length === 0 || (typeof s.telegramUi.run.cursor === 'number' && s.telegramUi.run.cursor >= s.telegramUi.run.accountIds.length)) {
                s.telegramUi.run.cursor = 0;
              }
            }
          }
        } else if (failure === 'captcha') {
          if (isConfirmedBanned(account)) {
            account.enabled = false;
            account.status = 'محظور';
            delete account.needsOwnerCaptcha;
          } else {
            // Scope receipt history to the newly detected incident, not this account.
            // Repeated checks of the same pending incident must not break owner CAS.
            // Preserve owner selection intent (account.enabled !== false stays true).
            const alreadyPending = account.needsOwnerCaptcha && account.captchaIncidentId && isCaptchaStatus(account.status);
            account.enabled = account.enabled !== false;
            account.status = 'كابتشا (مطلوب حل يدوي)';
            account.needsOwnerCaptcha = true;
            if (!alreadyPending) {
              account.captchaDetectedAt = Date.now();
              account.captchaIncidentId = crypto.randomUUID();
              account.captchaDeliveredIncidentId = account.captchaIncidentId;
              account.captchaDeliveredChats = [];
              delete account.lastNotifiedCaptchaIncidentId;
              account.checkGeneration = crypto.randomUUID();
            }
          }
        } else if (!isTransientError && (['auth_session_unverified','cookie_expired','auth_rejected','auth','unknown'].includes(failure) || (result.authenticated !== true && !failure))) {
          // Unverified session / cause uncertain: DO NOT default to 'محظور'!
          // Only preserve existing 'محظور' if it was already marked as such by an authoritative check.
          // ALSO preserve existing pending owner CAPTCHA workflow! A periodic unverified check
          // must never overwrite pending challenge status, incident metadata, or checkGeneration.
          const isPendingCaptcha = Boolean(account.needsOwnerCaptcha) || isCaptchaStatus(account.status);
          if (!isBannedStatus(account.status) && !isPendingCaptcha) {
            // Hold eligibility via status, not the owner's enable preference.
            account.unverifiedReason = failure || result.reason || 'auth_session_unverified';
            account.status = 'غير محقق (جلسة غير مؤكدة)';
            account.checkGeneration = crypto.randomUUID();
          }
        } else if (!isTransientError && result.authenticated === true && !failure) {
          delete account.lastError;
          delete account.lastErrorAt;
        }
      }
      const vpnEvidence = ['isolated', 'vpnHealthy', 'exitIp', 'ip'].some(key => Object.hasOwn(result, key));
      const effectiveSlot = Number.isInteger(result.slot) ? result.slot : (Number.isInteger(s.vpnSlots?.[accountId]) ? s.vpnSlots[accountId] : null);
      if (vpnEvidence) {
        const old=checks.vpn;
        const validBound=healthy&&ip&&Number.isInteger(effectiveSlot)&&(s.vpnSlots?.[accountId]===effectiveSlot || s.vpnSlots?.[accountId] == null);
        if (validBound && !account.checkGeneration) {
          account.checkGeneration = result.checkGeneration || crypto.randomUUID();
        }
        const retainLastSuccess = old?.lastSuccess &&
          old.lastSuccess.slot === effectiveSlot &&
          (!account.checkGeneration || old.lastSuccess.checkGeneration === account.checkGeneration)
          ? old.lastSuccess
          : (!old?.lastSuccess && old?.healthy && old?.isolated && require('./publicIp').isPublicIp(old.ip) && Number.isInteger(old.slot) && old.slot === effectiveSlot && (!account.checkGeneration || old.checkGeneration === account.checkGeneration) ? { ...old } : null);
        const lastSuccess=validBound ? {checkedAt,source,isolated:true,healthy:true,ip,slot:effectiveSlot,checkGeneration:account.checkGeneration || null,observationOrder}
          : retainLastSuccess;
        const vpnErrorCode = !validBound && (result.errorCode || result.code) ? String(result.errorCode || result.code) : null;
        const vpnReason = !validBound && result.reason ? String(result.reason) : null;
        // A partial/session failure describes this attempt only, never relabels
        // the retained IP with a new slot or a new observation timestamp.
        checks.vpn={checkedAt,source,isolated,healthy:validBound,ip:validBound?ip:null,
          slot:Number.isInteger(effectiveSlot)?effectiveSlot:null,checkGeneration:account.checkGeneration || null,
          ...(vpnErrorCode ? { errorCode: vpnErrorCode } : {}),
          ...(vpnReason ? { reason: vpnReason } : {}),
          observationOrder,lastSuccess};
      }
      else if (checks.vpn && !require('./publicIp').isPublicIp(checks.vpn.ip)) checks.vpn.ip = null;
      if (failure === 'banned') {
        if (checks.vpn) checks.vpn.checkGeneration = account.checkGeneration;
      }
      if (ip && !bannedIdleCleanup) {
        account.exitIp = ip;
        if (Number.isInteger(effectiveSlot) && effectiveSlot >= 0 && effectiveSlot < 5) {
          s.telegramUi ||= {};
          s.telegramUi.slotIps ||= {};
          s.telegramUi.slotIps[effectiveSlot] = ip;
        }
      } else if ((vpnEvidence && !healthy) || bannedIdleCleanup) {
        delete account.exitIp;
      }
      if (isTransientError) {
        const errMsg = String(result.lastError || result.error || result.reason || 'transient_error');
        account.lastError = errMsg;
        account.lastErrorAt = checkedAt;
        checks.lastError = errMsg;
      }
      if (effectiveSession && healthy && ip && result.authenticated === true && !failure && !isTransientError) {
        if (!account.needsOwnerCaptcha && !isCaptchaStatus(account.status) && !isBannedStatus(account.status)) {
          account.status = account.enabled === false ? 'غير مفعل' : 'مفعل';
          delete account.unverifiedReason;
          if (!account.username && /^[A-Za-z0-9_]{1,15}$/.test(result.username || '')) account.username = result.username;
          if (!account.userId && result.userId != null && /^\d+$/.test(String(result.userId))) account.userId = String(result.userId);
        }
      }
      onApplied?.(structuredClone(account));
      if (effectiveSession && !isTransientError) checks.session = {
        checkedAt, source, isolated, healthy, observationOrder,
        authenticated: isolated && result.authenticated === true,
        username: /^[A-Za-z0-9_]{1,15}$/.test(result.username || '') ? result.username : null,
        userId: result.userId != null ? String(result.userId) : null,
        cookieFile: account.cookieFile || null,
        checkGeneration: account.checkGeneration || null,
        state: result.state || null,
        accountFailure: result.accountFailure || null,
        reason: result.reason || null,
        ...Object.fromEntries(['challenge', 'locked', 'captcha', 'suspended', 'banned'].map(flag => [flag, isolated && result[flag] === true]))
      };
      return s;
    }); } catch { throw Object.assign(new Error('Account check persistence failed'), { code: 'ACCOUNT_CHECK_PERSIST_FAILED' }); }
    if (applied) {
      this._invalidateSnapshotAfterAccountMutation();
    }
    if (bannedIdleCleanup) {
      // The transaction committed the restriction; its async completion may
      // arrive after the same ID and slot have been adopted by another account.
      const accounts = this.bot.store.section ? await this.bot.store.section('accounts') : (await this.bot.store.load()).accounts;
      const current = accounts?.find(a => a.id === accountId);
      if (current?.checkGeneration !== bannedIdleCleanup.generation || !isConfirmedBanned(current)) return false;
      const run = bannedIdleCleanup.run;
      if (run === this.activeRun && Array.isArray(run?.accountIds)) {
        const idx = run.accountIds.indexOf(accountId);
        if (idx !== -1) run.accountIds.splice(idx, 1);
        if (typeof run.cursor === 'number' && run.cursor >= run.accountIds.length) run.cursor = 0;
      }
      const probes = [this._ipProbeInFlight?.get(accountId), this._ipProbeQueue?.find(p => p.accountId === accountId)];
      if (probes.every(p => !p || (p.checkGeneration ?? null) === bannedIdleCleanup.probeGeneration)) {
        this.cancelAccountIpProbe?.(accountId, 'banned');
        this._clearIpProbeBackoff?.(accountId);
      }
      // Neither release(accountId) nor an ID-only drain carries the original
      // binding across IPC. Leave the reservation for owner-side cleanup.
      void this.requestCoalescedPanelRefresh?.({ immediate: true, reason: 'recordAccountCheck.banned' })?.catch?.(() => {});
    }
    if (applied && effectiveSession && source === 'x-session' && !confirmedSuspension && confirmedChallenge) {
      // Background checks are also responsible for alerting the owner. Repeated
      // checks reuse the incident ID and per-chat delivered receipt state.
      const fresh = await this.bot.store.load();
      const challenged = fresh.accounts?.find(a => a.id === accountId);
      if (challenged?.needsOwnerCaptcha) {
        await this.sendIsolationAlert({ account: challenged, reason: 'captcha' })
          .catch(err => this._logError('captcha_alert_failed', 'recordAccountCheck', err, { accountId }));
      }
    }
    return applied;
  }
  async sendStartupFailureNotice(id, result) {
    const failures = result?.failures || [];
    // Hash opaque revisions: cookie paths/revisions are not diagnostic output.
    const keys = failures.map(f => crypto.createHash('sha256').update(JSON.stringify([
      id.chat, f.accountId, f.accountRevision, f.code, f.accountFailure
    ])).digest('hex')).sort();
    this.startupFailureNotices ||= new Map();
    const key = keys.length ? keys.join(':') : null;
    const duplicate = key && this.startupFailureNotices.has(key);
    logStructured(this.bot?.logger, { component: 'telegram_ui', event: 'cycle_start_failure_notice',
      operation: 'cycleControl.start', result: duplicate ? 'suppressed' : 'sending',
      details: { failureCount: failures.length } });
    if (duplicate) return this.startupFailureNotices.get(key);
    const errorMsg = result?.reasons?.length ? result.reasons.join('، ') : 'تعذر بدء الدورة. يرجى مراجعة إعدادات الحسابات والمنشورات.';
    const task = Promise.resolve().then(() => this.bot.transport.sendMessage(id.chat, `⚠️ لا يمكن بدء دورة النشر:\n• ${errorMsg}`, {
      reply_markup: this.bot.transport.keyboard('main')
    }));
    // A rejected send may already be accepted by Telegram (e.g. ETIMEDOUT).
    // Retain its receipt promise: identical retries must not send again.
    if (key) this.startupFailureNotices.set(key, task);
    return task;
  }
  hydratePendingStartCommand({ commandId = null, chatId = null, commandState = 'claimed', prepGen = null, taskGeneration = null, entryStopGeneration = null, expiresAt = null } = {}) {
    this.pendingStartCommand = {
      commandId,
      chatId,
      commandState,
      prepGen: prepGen ?? this.preparingGeneration,
      taskGeneration: taskGeneration ?? this.controlTaskGeneration,
      entryStopGeneration: entryStopGeneration ?? (this.stopGeneration || 0),
      expiresAt,
      startedAt: Date.now()
    };
    this.isPreparing = true;
    this.evaluateDashboardPolling();
    return this.pendingStartCommand;
  }
  async sendStartInFlightNotice(id, result = {}) {
    if (!id?.chat) return null;
    this._notifiedPendingStartIds ||= new Set();
    const dedupKey = result?.commandId
      ? `${id.chat}:${result.commandId}:${result.outcome || 'in_flight'}`
      : `${id.chat}:in_flight:${this.preparingGeneration}`;
    if (this._notifiedPendingStartIds.has(dedupKey)) return null;
    this._notifiedPendingStartIds.add(dedupKey);
    if (this._notifiedPendingStartIds.size > 100) {
      const oldest = this._notifiedPendingStartIds.values().next().value;
      this._notifiedPendingStartIds.delete(oldest);
    }
    const text = result?.outcome === 'engine_unreachable' && result?.commandPersisted
      ? '⏳ تم تسجيل طلب بدء الدورة، لكن محرك النشر لم يستلمه بعد. سيتم تحديث اللوحة تلقائياً فور استجابة المحرك، أو يمكنك الضغط على «🔴 إيقاف» لإلغاء الطلب.'
      : '⏳ جارٍ تجهيز دورة النشر في المحرك وتستغرق العملية وقتاً أطول من المعتاد. سيتم تحديث اللوحة تلقائياً فور اكتمال البدء، أو يمكنك الضغط على «🔴 إيقاف» للإلغاء.';
    logStructured(this.bot?.logger, {
      component: 'telegram_ui',
      event: 'cycle_start_in_flight_notice',
      operation: 'cycleControl.start',
      result: 'sending',
      details: { outcome: result?.outcome || 'outcome_unknown_in_flight', commandId: result?.commandId || null, commandState: result?.commandState || null }
    });
    return this.bot.transport.sendMessage(id.chat, text, {
      reply_markup: this.bot.transport.keyboard('main')
    });
  }
  async settlePendingStartCommand(commandId, outcome = {}) {
    const pending = this.pendingStartCommand;
    if (!pending) return false;
    if (commandId && pending.commandId && pending.commandId !== commandId) return false;
    this.pendingStartCommand = null;
    if (this.preparingGeneration === pending.prepGen || !this.controlFlights?.size) {
      this.isPreparing = false;
    }
    const stillSameStopGen = pending.entryStopGeneration === (this.stopGeneration || 0);
    const shouldNotifyFailure = Boolean(
      stillSameStopGen &&
      pending.chatId &&
      !this.destroyed &&
      (outcome?.outcome === 'durably_rejected' || (outcome?.outcome === 'engine_unreachable' && !outcome?.commandPersisted))
    );
    if (shouldNotifyFailure) {
      await this.sendStartupFailureNotice({ chat: pending.chatId }, outcome)
        .catch(err => this._logWarn('cycle_start_rejected_notice_failed', 'settlePendingStartCommand', err));
    }
    this.evaluateDashboardPolling();
    if (!this.destroyed) {
      await this.readFreshDashboard().catch(err => this._logWarn('dashboard_read_failed', 'settlePendingStartCommand', err));
      await this.refreshPanels(true).catch(err => this._logWarn('panel_refresh_failed', 'settlePendingStartCommand', err));
    }
    return true;
  }
  async rejectQuota(quota, id) {
    return { started: false, reasons: [quota.message], reason: quota.reason };
  }
  async begin(source, id, suppliedToken, { maxItems, stopAfterSuccess = false, occurrence, taskId, taskGeneration, entryStopGeneration: initialStopGeneration, preparingGeneration: initialPrepGen, panel: expectedPanel } = {}) {
    const startGeneration = this.startGeneration || 0;
    const taskGen = taskGeneration ?? (this.controlTaskGeneration || 0);
    const entryStopGeneration = initialStopGeneration ?? (this.stopGeneration || 0);
    if (this.destroyed || entryStopGeneration !== (this.stopGeneration || 0) || (initialPrepGen != null && initialPrepGen !== (this.preparingGeneration || 0))) {
      return { started: false, cancelled: true };
    }
    const activeStart = this.activeStartFlight;
    if (activeStart && !activeStart.controller.signal.aborted && activeStart.startGeneration === startGeneration && activeStart.stopGeneration === entryStopGeneration && !this.job) {
      return activeStart.promise;
    }
    this.startTicker();
    const beginStartedAt = Date.now();
    const scheduledPrepStartedMs = new Date(this.clock()).getTime();
    const abortController = new AbortController();
    this.pendingStartAbortController = abortController;
    this.pendingStartAbortControllers ||= new Set();
    this.pendingStartAbortControllers.add(abortController);
    const signal = abortController.signal;
    const activeFlight = { source, promise: null, controller: abortController, startGeneration, stopGeneration: entryStopGeneration, settled: false };
    this.activeStartFlight = activeFlight;

    const isCancelled = () => Boolean(
      this.destroyed ||
      (expectedPanel && !this.ownsPanel(id.chat, expectedPanel)) ||
      signal.aborted ||
      startGeneration !== (this.startGeneration || 0) ||
      taskGen !== (this.controlTaskGeneration || 0) ||
      entryStopGeneration !== (this.stopGeneration || 0) ||
      (initialPrepGen != null && initialPrepGen !== (this.preparingGeneration || 0))
    );

    let prepGen = null;
    const runBegin = async () => {
    try {
      if (isCancelled()) return { started: false, cancelled: true };
      prepGen = initialPrepGen != null ? initialPrepGen : ++this.preparingGeneration;
      this.isPreparing = true;
      this.evaluateDashboardPolling();
      // Join refresh cleanup before opening any publisher session. Never race away
      // a verifier that still owns the account's single session lease.
      const refresh = this.accountRefreshJob;
      if (refresh) {
        try {
          if (refresh.cancel) await refresh.cancel();
          else { refresh.controller.abort(); await refresh.task; }
        } catch (error) {
          this._logError('account_refresh_cancel_failed', 'begin', error);
          return { started: false, reasons: ['تعذر إنهاء فحص الحسابات بأمان'] };
        }
      }
      if (isCancelled()) return { started: false, cancelled: true };
      const before = await this.bot.store.load();
      const dbLoadedAt = Date.now();
      const expectedOccurrence = source === 'scheduled' ? occurrence || scheduleOccurrence(before.settings, this.clock()) : null;
      if (source === 'scheduled' && expectedOccurrence && (!matchesScheduleOccurrence(before.settings, expectedOccurrence) || before.uiScheduleDay === expectedOccurrence.day)) {
        return { started: false };
      }
      // A durable completion report is an outstanding delivery obligation for every
      // start path. Never clear it as a side effect of admitting a new cycle.
      if (before.telegramUi?.pendingReport) return { started: false, reasons: ['يوجد تقرير سابق معلّق للتسليم'] };
      if (source === 'scheduled' && !expectedOccurrence) return { started: false };
      if (isCancelled()) return { started: false, cancelled: true };
      if (!this.normalizedDashboardReader && initialPrepGen == null) {
        this.trackNavigationDelivery(
          this.refreshPanels(true).catch(err => this._logWarn('panel_refresh_failed', 'begin.preparing', err))
        );
      }
      const ready = await this.readiness(before, { signal });
      if (isCancelled()) return { started: false, cancelled: true };
      const accountRevisions = new Map((before.accounts || []).map(account => [account.id,
        JSON.stringify(['cookieFile', 'enabled', 'needsOwnerCaptcha', 'checkGeneration'].map(key => account[key]))]));
      logStructured(this.bot?.logger, {
        level: 'info', component: 'telegram_ui', event: 'cycle_start_readiness_checked',
        operation: 'begin.readiness', result: ready.reasons.length ? 'blocked' : 'eligible',
        durationMs: Date.now() - dbLoadedAt,
        details: { source, initialStoreLoadMs: dbLoadedAt - beginStartedAt,
          eligibleAccounts: ready.ids?.length || 0, reasonCount: ready.reasons.length }
      });
      if (ready.quota?.exhausted) return this.rejectQuota(ready.quota, id);
      if (ready.reasons.length) { return { started: false, reasons: ready.reasons }; }

      const runId = token();
      let started = false; let snapshot; let snapshotCycle; let blockedQuota; let committedPanels;
      const persistenceStartedAt = Date.now();

      // Step 1: Worker pool preparation outside store.update
      let preparation = null;
      let exclusionRevisions = new Map();
      const preparer = typeof this.runtimeReady?.prepareCycle === 'function'
        ? this.runtimeReady.prepareCycle
        : (typeof this.prepareCycle === 'function' ? this.prepareCycle : null);
      if (typeof preparer === 'function') {
        try {
          if (isCancelled()) throw Object.assign(new Error('START_CANCELLED'), { code: 'START_CANCELLED' });
          preparation = await preparer({ state: before, snapshot: before, accountIds: ready.ids, vpnSlots: before.vpnSlots, runId, signal });
        } catch (err) {
          if (isCancelled() || err.code === 'START_CANCELLED') {
            return { started: false, cancelled: true };
          }
          this._logError('worker_preparation_exception', 'begin', err);
          preparation = { ready: false, reasons: ['تعذر تجهيز عمال النشر: ' + (err.message || 'خطأ غير متوقع')] };
        }
        if (isCancelled()) {
          if (typeof preparation?.discard === 'function') {
            await preparation.discard('interrupted').catch(() => {});
          }
          return { started: false, cancelled: true };
        }
        if (!preparation || preparation.ready === false) {
          if (typeof preparation?.discard === 'function') {
            await preparation.discard('preparation_failed').catch(() => {});
          }
          const reasons = preparation?.reasons?.length ? preparation.reasons : ['مكونات عمال النشر غير جاهزة'];
          return { started: false, reasons, failures: preparation?.failures };
        }
        if (preparation.excluded?.length) {
          const fresh = await this.bot.store.load();
          const safe = preparation.excluded.every(failure => {
            const account = fresh.accounts?.find(a => a.id === failure.accountId);
            const isCaptchaFailure = isChallengeOrLockedResultSafe({
              accountFailure: failure.accountFailure,
              state: failure.state,
              status: failure.status,
              challenge: failure.challenge,
              locked: failure.locked,
              captcha: failure.captcha
            });
            return ready.ids.includes(failure.accountId) && failure.cleanupVerified === true &&
              failure.accountRevision === accountRevisions.get(failure.accountId) &&
              (isCaptchaFailure
                ? account?.needsOwnerCaptcha === true && isCaptchaStatus(account.status)
                : failure.accountFailure === 'banned' && account?.enabled === false && isBannedStatus(account.status));
          });
          const expectedIds = ready.ids.filter(id => !preparation.excluded.some(f => f.accountId === id));
          // Reuse canonical readiness (pinned posts, quota and settings included),
          // rather than granting authority to an arbitrary partial receipt.
          const rechecked = safe ? await this.readiness(fresh, { signal, accountIds: ready.ids }) : null;
          if (!rechecked || rechecked.reasons.length || rechecked.ids.length !== expectedIds.length ||
              expectedIds.some(id => !rechecked.ids.includes(id))) {
            await preparation.discard?.('restriction_readiness_failed');
            return { started: false, reasons: rechecked?.reasons?.length ? rechecked.reasons : ['تغيرت جاهزية الحسابات أثناء التجهيز'], failures: preparation.failures };
          }
          exclusionRevisions = new Map(preparation.excluded.map(f => [f.accountId,
            JSON.stringify(fresh.accounts.find(a => a.id === f.accountId))]));
          ready.ids = rechecked.ids;
        }
        if (preparation.receipt?.workers) {
          const preparedAccountIds = new Set(preparation.receipt.workers.map(w => w.accountId));
          const missing = ready.ids.filter(id => !preparedAccountIds.has(id));
          if (missing.length > 0) {
            if (typeof preparation.discard === 'function') {
              await preparation.discard('partial_worker_preparation_forbidden').catch(() => {});
            }
            const reasons = [`فشل تجهيز العامل للحسابات: ${missing.join('، ')}`];
            return { started: false, reasons, failures: preparation.failures };
          }
        }
      } else if (ready.receipt || ready.prepareCycle) {
        preparation = ready;
      }

      await this.bot.store.update(s => {
        started = false;
        snapshot = undefined;
        snapshotCycle = undefined;
        blockedQuota = undefined;
        committedPanels = undefined;
        if (this.destroyed || isCancelled() || startGeneration !== (this.startGeneration || 0)) return s;
        const prepLagMs = new Date(this.clock()).getTime() - scheduledPrepStartedMs;
        if (source === 'scheduled' && (!matchesScheduleOccurrence(s.settings, expectedOccurrence) || !Number.isFinite(prepLagMs) || prepLagMs > MAX_SCHEDULE_PREP_LAG_MS || s.uiScheduleDay === expectedOccurrence.day || s.telegramUi?.pendingReport)) return s;
      if (['running', 'stopping'].includes(s.cycle?.state) || this.job || s.linkExportLease || s.telegramUi?.pendingReport || (s.linkOutbox || []).some(entry => entry && entry.status === 'sending')) return s;
      if (id) {
        const p = this.currentPanel(id.chat, 'dashboard', s.telegramUi);
        if (!p || (expectedPanel && !this.samePanel(p, expectedPanel)) || p.token !== suppliedToken) return s;
      }
      // Settle any stale in-flight items from an interrupted prior cycle
      const beginRecoverAt = this.clock();
      for (const item of [...(s.items || [])]) {
        if (item.state === 'processing' || item.state === 'dispatch_started') {
          recoverInFlightItemSafe(s, item, { targetOutcome: 'ambiguous', reason: 'pre_cycle_begin_recovery', at: beginRecoverAt });
        }
      }
      const settings = { ...DEFAULT_SETTINGS, ...(s.settings || {}) };
      const accounts = (s.accounts || []).filter(a => eligible(a) && ready.ids.includes(a.id) &&
        accountRevisions.get(a.id) === JSON.stringify(['cookieFile', 'enabled', 'needsOwnerCaptcha', 'checkGeneration'].map(key => a[key])));
      // Refuse partial stale prechecks rather than silently changing the run's
      // ready set after credentials, owner choices or restrictions changed.
      if (accounts.length !== ready.ids.length) return s;
      for (const [accountId, revision] of exclusionRevisions) {
        if (JSON.stringify(s.accounts?.find(a => a.id === accountId)) !== revision) return s;
      }

      // Step 2 (Sync CAS): Validate worker receipt, account revisions and slot bindings
      if (preparation && preparation.receipt) {
        if (preparation.ready !== true) return s;
        const receiptWorkers = preparation.receipt.workers || [];
        if (accounts.length !== receiptWorkers.length) return s;
        const accountsById = new Map(accounts.map(a => [a.id, a]));
        for (const worker of receiptWorkers) {
          const a = accountsById.get(worker.accountId);
          if (!a) return s;
          if (worker.accountRevision && worker.accountRevision !== accountRevisions.get(worker.accountId)) return s;
          if (worker.slot != null && s.vpnSlots && s.vpnSlots[worker.accountId] != null && s.vpnSlots[worker.accountId] !== worker.slot) return s;
        }
      }

      const protectedTexts = protectedTextKeys(s.items || []);
      const pending = (s.items || []).filter(x => isClaimableInState(x, s, protectedTexts) && validText(x.payload?.text));
      const items = Number.isSafeInteger(maxItems) && maxItems > 0 ? pending.slice(0, maxItems) : pending;
      if (!accounts.length || !items.length || !validSettings(settings)) return s;
      const quota = quotaAdmission(s, { accounts, items, now: this.clock() });
      if (quota.exhausted) { blockedQuota = quota; return s; }
      if (source === 'scheduled') {
        s.uiScheduleDay = expectedOccurrence.day;
      }
      s.cycle = { state: 'running', runId, startedAt: new Date(this.clock()).toISOString(), updatedAt: new Date(this.clock()).toISOString() };
      s.telegramUi ||= {}; s.telegramUi.run = {
        runId,
        source,
        startedAt: new Date(this.clock()).toISOString(),
        itemIds: items.map(x => x.id),
        accountIds: accounts.map(x => x.id),
        attemptLedger: [],
        stopAfterSuccess,
        receipt: preparation?.receipt || null
      };
      s.telegramUi.dashboards ||= {};
      s.telegramUi.activePanelsByChatId ||= {};
      // Interface tokens live with their confirmed message generation. Starting a
      // run is not a panel replacement; controlTaskGeneration fences operations.
      // Generic business snapshots have no CAS authority over typed UI owners.
      snapshot = structuredClone(s.telegramUi.run);
      snapshotCycle = structuredClone(s.cycle);
      committedPanels = structuredClone(s.telegramUi.activePanelsByChatId || {});
      started = true; return s;
    });
    logStructured(this.bot?.logger, {
      level: 'info', component: 'telegram_ui', event: 'cycle_start_state_transition',
      runId: started ? runId : null, operation: 'begin.persist',
      result: started ? 'accepted' : 'rejected',
      durationMs: Date.now() - persistenceStartedAt,
      details: { source }
    });

    // Step 3 (Post-CAS Branch):
    if (started) {
      if (typeof preparation?.commit === 'function') {
        try {
          preparation.commit(runId);
        } catch (err) {
          this._logError('preparation_commit_failed', 'begin', err);
        }
      }
      if (this.fastNavigation && committedPanels) {
        for (const [chatId, ap] of Object.entries(committedPanels)) {
          this.fastNavigation.panels[String(chatId)] = { ...ap };
          this.fastNavigation.interfacePanelsByChatId[String(chatId)] ||= {};
          this.fastNavigation.interfacePanelsByChatId[String(chatId)].dashboard = { ...ap };
          this.fastNavigation.ownerRevision = (this.fastNavigation.ownerRevision || 0) + 1;
          this.interfacePanelOwners?.set(`${chatId}:dashboard`, { ...ap });
          this.fastNavigation.panelPatches.delete(String(chatId));
          this.panelOwners?.set(String(chatId), { ...ap });
        }
      }
      if (this.fastNavigation) {
        this.fastNavigation.snapshot = {
          ...(this.fastNavigation.snapshot || {}),
          cycle: snapshotCycle || { state: 'running', runId }
        };
        if (this.fastNavigation.panelView) {
          this.fastNavigation.panelView = {
            ...this.fastNavigation.panelView,
            mode: 'rich',
            running: true,
            cycleState: snapshotCycle?.state || 'running',
            preparing: false,
            startedAt: Date.parse(snapshotCycle?.startedAt || '') || Date.now()
          };
        }
      }
      if (this.normalizedPanelSnapshot) {
        this.normalizedPanelSnapshot = {
          ...this.normalizedPanelSnapshot,
          cycle: snapshotCycle || { state: 'running', runId }
        };
      }
      if (prepGen != null && this.preparingGeneration === prepGen) {
        this.isPreparing = false;
      }
      this.resetQueueStall();
      this.evaluateDashboardPolling();
      this.attach(snapshot, preparation);
      logStructured(this.bot?.logger,{component:'telegram_ui',event:'cycle_started',
        runId,operation:'begin',result:'accepted',details:{source}});
      const panelStartedAt = Date.now();
      const panelTask=this.refreshPanels(true).catch(err => this._logWarn('panel_refresh_after_begin_failed', 'begin', err));
      this.onPanelTask?.(panelTask);
      logStructured(this.bot?.logger, {
        level: 'info', component: 'telegram_ui', event: 'cycle_start_panel_refresh_timing',
        runId, operation: 'begin.refreshPanels', result: 'enqueued',
        durationMs: Date.now() - panelStartedAt,
        details: { source }
      });
      return { started: true, runId };
    } else {
      if (typeof preparation?.discard === 'function') {
        try {
          await preparation.discard(isCancelled() ? 'cancelled' : 'cas_failed');
        } catch (err) {
          this._logError('preparation_discard_failed', 'begin', err);
        }
      }
      await this._finishAbortedPreparing(prepGen, { deferNavigation: Boolean(expectedPanel?.deferNavigation || initialPrepGen != null) });
      if (blockedQuota) return this.rejectQuota(blockedQuota, id);
      return { started: false, cancelled: isCancelled(), reasons: isCancelled() ? ['تم إلغاء الدورة'] : ['الدورة جارية أو الزر قديم أو تغيرت البيانات'] };
    }
  } finally {
    activeFlight.settled = true;
    this.pendingStartAbortControllers?.delete(abortController);
    if (this.pendingStartAbortController === abortController) {
      this.pendingStartAbortController = null;
    }
    if (this.activeStartFlight === activeFlight) {
      this.activeStartFlight = null;
    }
    if (prepGen != null && this.preparingGeneration === prepGen && this.isPreparing) {
      await this._finishAbortedPreparing(prepGen, { deferNavigation: Boolean(expectedPanel?.deferNavigation || initialPrepGen != null) });
    }
  }
  };
  activeFlight.promise = runBegin();
  if (activeFlight.settled && this.activeStartFlight === activeFlight) this.activeStartFlight = null;
  return activeFlight.promise;
}
  attach(snapshot, preparation = null) {
    if (this.job) return false;
    const runId = snapshot.runId;
    this.activeRun = snapshot;
    const task = Promise.resolve().then(() => this.launch(snapshot, { preparation })).then(async () => {
      await this.bot.store.update(s => {
        s.telegramUi ||= {};
        snapshot.endedAt ||= s.telegramUi.pendingReport?.runId === runId ? s.telegramUi.pendingReport.endedAt : new Date(this.clock()).toISOString();
        s.telegramUi.pendingReport = structuredClone(snapshot);
        if (s.cycle?.runId === runId) s.cycle = { ...s.cycle, state: 'stopped', runId: null, reason: s.cycle.state === 'stopping' ? 'تم إيقاف الدورة' : s.cycle.reason || 'انتهت الدورة' };
        return s;
      });
    }, async () => {
      await this.bot.store.update(s => {
        s.telegramUi ||= {};
        snapshot.endedAt ||= s.telegramUi.pendingReport?.runId === runId ? s.telegramUi.pendingReport.endedAt : new Date(this.clock()).toISOString();
        s.telegramUi.pendingReport = structuredClone(snapshot);
        if (s.cycle?.runId === runId) s.cycle = { ...s.cycle, state: 'error', runId: null, reason: 'تعذر إكمال الدورة' };
        return s;
      });
    }).finally(async () => {
      if (this.onCycleFinished) await this.onCycleFinished(snapshot).catch(err => this._logError('cycle_finished_callback_failed', 'attach', err, { runId: snapshot?.runId }));
      if (this.job === task) {
        this.job = null;
        this.activeRun = null;
      }
      if (this.fastNavigation?.snapshot?.cycle?.runId === runId && this.fastNavigation.snapshot.cycle.state !== 'stopped') {
        this.fastNavigation.snapshot = {
          ...this.fastNavigation.snapshot,
          cycle: { ...this.fastNavigation.snapshot.cycle, state: 'stopped', runId: null }
        };
      }
      if (this.normalizedDashboardReader && !this.destroyed) {
        await this.readFreshDashboard().catch(() => {});
      }
      this.evaluateDashboardPolling();
      await this.refreshPanels(true).catch(err => this._logWarn('panel_refresh_after_cycle_failed', 'attach', err, { runId: snapshot?.runId }));
    });
    this.job = task; return true;
  }
  async resume(snapshot) {
    const state = await this.bot.store.load();
    if (!snapshot?.runId || state.cycle?.state !== 'running' || state.cycle.runId !== snapshot.runId || state.telegramUi?.run?.runId !== snapshot.runId || (state.items || []).some(x => ['processing', 'dispatch_started'].includes(x.state))) return { started: false };
    this.startNormalizedDashboardLoop();
    const started = this.attach(structuredClone(state.telegramUi.run));
    return { started, runId: snapshot.runId };
  }
  async startScheduled(occurrence) { return this.begin('scheduled', undefined, undefined, { occurrence }); }
  cancelPendingStarts() {
    this.startGeneration = (this.startGeneration || 0) + 1;
    this.controlTaskGeneration = (this.controlTaskGeneration || 0) + 1;
    this.stopGeneration = (this.stopGeneration || 0) + 1;
    this.preparingGeneration = (this.preparingGeneration || 0) + 1;
    this.isPreparing = false;
    this.pendingStartCommand = null;
    this.activeStartFlight = null;
    if (this.pendingStartAbortControllers?.size) {
      for (const ctrl of this.pendingStartAbortControllers) {
        this.wasPendingStartAborted = true;
        try { ctrl.abort(); } catch {}
      }
      this.pendingStartAbortControllers.clear();
    }
    if (this.pendingStartAbortController) {
      this.wasPendingStartAborted = true;
      try { this.pendingStartAbortController.abort(); } catch {}
      this.pendingStartAbortController = null;
    }
    if (this.workerPool && typeof this.workerPool.fenceAdmission === 'function') {
      try { this.workerPool.fenceAdmission(); } catch {}
    }
    this.evaluateDashboardPolling();
  }
  accountCallback(namespace, action, accountId, owner) {
    const index = accountId === 'all' ? 'all' : (owner?.accountIds || []).indexOf(accountId);
    return `${namespace}:${action}:${owner?.generation || 'unbound'}:${index}`;
  }
  async openAccountsView(id, view, accounts, render) {
    return this.publishPanel(id, 'accounts', generation => ({ ...render(generation), view, accountIds: accounts.map(a => a.id) }));
  }
  async callbackPanel(id, request, raw, kind) {
    if (!this._isAuthorizedPanelTarget(id)) return null;
    const observed = this.currentPanel(id.chat, kind);
    const root = this.bot.store.section ? await this.bot.store.section('telegramUi') : (await this.bot.store.load()).telegramUi;
    const nowCurrent = this.currentPanel(id.chat, kind);
    const current = this.currentPanel(id.chat, kind, root);
    if (!this.dashboardDelivery && root?.dashboardDelivery) {
      this.dashboardDelivery = structuredClone(root.dashboardDelivery);
      this.dashboardIntentSequence = Math.max(this.dashboardIntentSequence || 0, root.dashboardDelivery.epoch || 0);
    }
    const sameOwner = (a, b) => this.samePanel(a, b) && (a?.token ?? null) === (b?.token ?? null);
    if (observed && (!sameOwner(nowCurrent, observed) || !sameOwner(nowCurrent, current))) return null;
    if (!observed && nowCurrent && !sameOwner(nowCurrent, current)) return null;
    if (current && !nowCurrent && !this.fastNavigation) {
      this.interfacePanelOwners ||= new Map();
      this.interfacePanelOwners.set(`${id.chat}:${kind}`, current);
    }
    const messageId = raw.callback_query?.message?.message_id;
    if (!current || current.retired || current.messageId !== messageId || !this.ownsPanel(id.chat, current, undefined, kind)) return null;
    if (current.chatId != null && String(current.chatId) !== String(id.chat)) return null;
    if (kind === 'dashboard') {
      if (typeof request.parsed?.value !== 'string' || !request.parsed.value) return null;
      if (current.token !== request.parsed.value && !(request.parsed?.action === 'stop' && current.stopToken === request.parsed.value)) return null;
    } else {
      const [generation, index, ...extra] = String(request.parsed?.value || '').split(':');
      if (extra.length || generation !== current.generation) return null;
      const value = index === 'all' ? 'all' : /^(0|[1-9][0-9]*)$/.test(index || '') ? current.accountIds?.[Number(index)] : null;
      if (value == null) return null;
      request.parsed = { ...request.parsed, value };
    }
    return { ...current };
  }
  async stalePanel(request, raw, label = null) {
    const resolvedLabel = label || this._tpl('notices.accountsPanelLabel', 'الحسابات');
    const text = this._tplFormat('notices.stalePanel', { label: resolvedLabel }, `هذا الزر قديم. افتح ${resolvedLabel} لعرض التحكم الحالي.`);
    let id = null;
    try { id = this.identity(raw); } catch {}
    await this._acknowledgeWithNotice(id, request, raw, text, true, {
      allowNotice: true,
      replyMarkup: this.refreshNoticeKeyboard()
    });
    return { stale: true };
  }
  editOwnedPanel(id, owner, text, extra = {}) {
    return require('./telegram').navigationContext.run(null, () => this.bot.transport.editMessageText(id.chat, owner.messageId, text, { ...extra, _isCurrent: () => this.canEditPanel(id.chat, owner) }));
  }
  async accountControl(request, raw) {
    const id = this.identity(raw);
    if (!this._isAuthorizedPanelTarget(id)) return { stale: true, rejected: true };
    const parsedV1 = parseVersionedCallbackPayload(request, raw);
    if (!parsedV1.ok) return this._failClosedCallback(request, raw, parsedV1);
    const parsed = parsedV1.parsed || request?.parsed || {};
    const action = parsed.action;
    if (!SAFE_ACC_ACTIONS.has(action)) {
      return this.unknownCallback(request, raw);
    }
    if (['list', 'browse', 'toggle_menu'].includes(action)) {
      const suppliedToken = String(parsed.value || '');
      const matched = await this._verifyAnyPanelCallback(id, suppliedToken, raw, ['accounts', 'dashboard']);
      if (!matched) return this.stalePanel(request, raw, this._tpl('notices.accountsPanelLabel', 'الحسابات'));
      return action === 'toggle_menu'
        ? this.accountToggleMenu({ ...request, parsed }, raw)
        : this.accountsBrowse({ ...request, parsed }, raw);
    }
    if (['toggle', 'all_disable'].includes(action)) {
      return this.accountToggle({ ...request, parsed: { ...parsed, namespace: 'acctoggle' } }, raw);
    }
    if (['select', 'details', 'check_session', 'check_vpn', 'refresh', 'enable', 'disable', 'delete'].includes(action)) {
      return this.accountManage({ ...request, parsed: { ...parsed, namespace: 'accmanage' } }, raw);
    }
    return this.unknownCallback(request, raw);
  }

  accountToggleKeyboard(accounts = [], owner) {
    const inline_keyboard = [];
    for (let i = 0; i < accounts.length; i += 2) {
      const pair = accounts.slice(i, i + 2);
      const row = pair.map(a => {
        const isBanned = isConfirmedBanned(a);
        const isCaptcha = !isBanned && (isCaptchaStatus(a.status) || Boolean(a.needsOwnerCaptcha));
        const isEnabled = a.enabled !== false && !isBanned && !isCaptcha && !isAccountInactive(a.status);
        const name = a.username ? `@${clean(a.username)}` : a.label || a.id;
        const text = name;
        const style = isBanned ? 'danger' : isEnabled ? 'success' : 'primary';
        return {
          text,
          callback_data: this.accountCallback('acctoggle', 'toggle', a.id, owner),
          ...(this.inlineStyles ? { style } : {})
        };
      });
      inline_keyboard.push(row);
    }
    inline_keyboard.push([
      {
        text: 'إلغاء تفعيل كل الحسابات',
        callback_data: this.accountCallback('acctoggle', 'all_disable', 'all', owner),
        ...(this.inlineStyles ? { style: 'danger' } : {})
      }
    ]);
    return { inline_keyboard };
  }

  async accountToggleMenu(_, raw) {
    const id = this.identity(raw);
    await this._clearPromptState(id);
    const accounts = this.bot.store.section ? await this.bot.store.section('accounts') : (await this.bot.store.load()).accounts || [];
    const text = 'اختر الحسابات التي تريد تفعيلها (الحد الأقصى 5):';
    return this.openAccountsView(id, 'toggle', accounts, generation => ({ text, extra: { reply_markup: this.accountToggleKeyboard(accounts, { generation, accountIds: accounts.map(a => a.id) }) } }));
  }

  async accountToggle(request = {}, raw = request) {
    let id;
    try {
      id = this.identity(raw || request);
    } catch {
      const fallbackChat = raw?.message?.chat?.id ?? raw?.chat?.id ?? request?.chatId ?? request?.chat ?? 0;
      const fallbackUser = raw?.message?.from?.id ?? raw?.from?.id ?? request?.userId ?? request?.user ?? fallbackChat;
      id = { chat: fallbackChat, user: fallbackUser, key: `${fallbackChat}:${fallbackUser}` };
    }
    const owner = raw?.callback_query ? await this.callbackPanel(id, request, raw, 'accounts') : null;
    if (raw?.callback_query && !owner) return this.stalePanel(request, raw);
    const owns = state => !owner || (this.ownsPanel(id.chat, owner) && (!state || this.samePanel(this.currentPanel(id.chat, 'accounts', state.telegramUi), owner)));
    let parsed = request?.parsed ? { ...request.parsed } : {};
    let explicitMode = null;

    if (!parsed.action) {
      let args = [];
      if (Array.isArray(request?.command?.args)) {
        args = request.command.args;
      } else if (Array.isArray(request?.args)) {
        args = request.args;
      } else if (Array.isArray(raw?.args)) {
        args = raw.args;
      } else {
        const rawText = String(request?.text ?? raw?.message?.text ?? raw?.text ?? '').trim();
        if (rawText) {
          const tokens = rawText.split(/\s+/).filter(Boolean);
          if (tokens[0] && tokens[0].startsWith('/account_toggle')) tokens.shift();
          args = tokens;
        }
      }
      const targetArg = args[0] ? String(args[0]).trim() : '';
      const modeArg = args[1] ? String(args[1]).trim().toLowerCase() : null;
      if (targetArg === 'all_disable' || (targetArg === 'all' && modeArg === 'off')) {
        parsed = { action: 'all_disable', value: 'all' };
      } else if (targetArg) {
        parsed = { action: 'toggle', value: targetArg };
        if (modeArg && ['on', 'off', 'enable', 'disable'].includes(modeArg)) {
          explicitMode = ['on', 'enable'].includes(modeArg) ? 'enable' : 'disable';
        } else if (modeArg) {
          if (this.bot?.transport?.sendMessage && id.chat) {
            await this.bot.transport.sendMessage(id.chat, 'استخدم /account_toggle account-id on أو off.');
          }
          return { invalidArgs: true };
        }
      } else if (request?.source === 'message' || request?.command || request?.text || raw?.message?.text) {
        if (this.bot?.transport?.sendMessage && id.chat) {
          await this.bot.transport.sendMessage(id.chat, 'استخدم /account_toggle account-id on أو off.');
        }
        return { invalidArgs: true };
      }
    }

    const callbackId = raw?.callback_query?.id;
    const messageId = raw?.callback_query?.message?.message_id;
    const isCommandInvocation = !callbackId && !messageId && Boolean(request?.command || request?.args || request?.text || raw?.message?.text);
    const acknowledge = async (text, alert = false) => {
      if (!request?.acknowledge && !callbackId && isCommandInvocation && text && this.bot?.transport?.sendMessage && id.chat) {
        return this.bot.transport.sendMessage(id.chat, text);
      }
      return this._acknowledgeWithNotice(id, request, raw, text, alert);
    };
    const vpnMgr = this.vpnManager || this.bot?.vpnManager;
    const updateOwned = mutator => this.bot.store.update(s => owns(s) ? mutator(s) : s);
    const mappingUpdate = mutator => typeof vpnMgr?.withMappingMutation === 'function'
      ? vpnMgr.withMappingMutation(s => owns(s) ? mutator(s) : s)
      : updateOwned(mutator);

    if (parsed.action === 'all_disable' || parsed.action === 'disable_all') {
      let releaseIds = [];
      await updateOwned(s => {
        releaseIds = [];
        for (const a of s.accounts || []) {
          a.enabled = false;
          a.checkGeneration = crypto.randomUUID();
          delete a.exitIp;
          if (isConfirmedBanned(a)) {
            a.status = 'محظور';
            delete a.needsOwnerCaptcha;
          } else if (a.needsOwnerCaptcha || isCaptchaStatus(a.status)) {
            if (!isCaptchaStatus(a.status)) {
              a.status = 'كابتشا (مطلوب حل يدوي)';
            }
          } else if (isUnverifiedStatus(a.status)) {
            // Keep the session-verification restriction visible while disabling.
            a.enabled = false;
          } else {
            a.status = 'غير مفعل';
          }
          releaseIds.push(a.id);
        }
        if (s.cycle?.state === 'running' && s.telegramUi?.run && Array.isArray(s.telegramUi.run.accountIds)) {
          s.telegramUi.run.accountIds = [];
          s.telegramUi.run.cursor = 0;
        }
        return s;
      });
      // Admission is fenced first; timeout/absence of acknowledgement retains ownership.
      const drain = this.drainWorkers || this.bot?.drainWorkers;
      if (typeof drain === 'function' && owns()) {
        await drain(releaseIds).catch(err => this._logError('drain_workers_failed', 'accountToggle.all_disable', err));
      }
      for (const accId of releaseIds) {
        this.cancelAccountIpProbe(accId, 'all_disabled');
        this._clearIpProbeBackoff(accId);
      }
      if (!owns()) return { stale: true };
      if (this.activeRun && Array.isArray(this.activeRun.accountIds)) {
        this.activeRun.accountIds.length = 0;
        this.activeRun.cursor = 0;
      }
      Promise.resolve(this.bot?.forensicLogger?.record({
        eventType: 'manual_toggle',
        details: { action: 'all_disable' }
      })).catch(err => this._logError('forensic_record_failed', 'accountToggle.all_disable', err));
      const updatedAccounts = this.bot.store.section ? await this.bot.store.section('accounts') : (await this.bot.store.load()).accounts || [];
      const markup = this.accountToggleKeyboard(updatedAccounts, owner);
      const panelRefreshPromise = this.requestCoalescedPanelRefresh({ immediate: true, reason: 'all_disable' }).catch(() => {});
      const ackPromise = acknowledge('تم إلغاء تفعيل جميع الحسابات', true);
      const editPromise = messageId
        ? this.editOwnedPanel(id, owner, 'اختر الحسابات التي تريد تفعيلها (الحد الأقصى 5):', { reply_markup: markup }).catch(err => this._logWarn('telegram_ui_edit_message_suppressed', 'accountToggle.all_disable', err))
        : Promise.resolve();
      await Promise.all([ackPromise, editPromise, panelRefreshPromise]);
      return { allDisabled: true };
    }

    if (parsed.action === 'toggle' && parsed.value) {
      const targetId = parsed.value;
      const accounts = this.bot.store.section ? await this.bot.store.section('accounts') : (await this.bot.store.load()).accounts || [];
      const account = accounts.find(a => a.id === targetId);
      if (!account) {
        await acknowledge('الحساب غير موجود', true);
        return { notFound: true };
      }

      const isBannedTarget = isConfirmedBanned(account);
      const isCaptchaTarget = Boolean(account.needsOwnerCaptcha) || isCaptchaStatus(account.status);
      const isCurrentlyActive = account.enabled !== false && !isBannedTarget && (
        isCaptchaTarget || (!isAccountInactive(account.status) && account.status !== 'معزول (3 إخفاقات)')
      );
      const shouldDisable = explicitMode ? explicitMode === 'disable' : isCurrentlyActive;

      if (shouldDisable) {
        await updateOwned(s => {
          const a = (s.accounts || []).find(acc => acc.id === targetId);
          if (a) {
            a.enabled = false;
            a.checkGeneration = crypto.randomUUID();
            delete a.exitIp;
            if (isConfirmedBanned(a)) {
              a.status = 'محظور';
              delete a.needsOwnerCaptcha;
            } else if (a.needsOwnerCaptcha || isCaptchaStatus(a.status)) {
              if (!isCaptchaStatus(a.status)) {
                a.status = 'كابتشا (مطلوب حل يدوي)';
              }
            } else if (isUnverifiedStatus(a.status)) {
              // Keep the session-verification restriction visible while disabling.
              a.enabled = false;
            } else {
              a.status = 'غير مفعل';
            }
          }
          if (s.cycle?.state === 'running' && s.telegramUi?.run && Array.isArray(s.telegramUi.run.accountIds)) {
            s.telegramUi.run.accountIds = s.telegramUi.run.accountIds.filter(id => id !== targetId);
            if (s.telegramUi.run.accountIds.length === 0 || (typeof s.telegramUi.run.cursor === 'number' && s.telegramUi.run.cursor >= s.telegramUi.run.accountIds.length)) {
              s.telegramUi.run.cursor = 0;
            }
          }
          return s;
        });
        const drain = this.drainWorkers || this.bot?.drainWorkers;
        if (typeof drain === 'function' && owns()) {
          await drain([targetId]).catch(err => this._logError('drain_workers_failed', 'accountToggle.disable', err));
        }
        this.cancelAccountIpProbe(targetId, 'disabled');
        this._clearIpProbeBackoff(targetId);
        if (!owns()) return { stale: true };
        if (this.activeRun && Array.isArray(this.activeRun.accountIds)) {
          const idx = this.activeRun.accountIds.indexOf(targetId);
          if (idx !== -1) this.activeRun.accountIds.splice(idx, 1);
          if (typeof this.activeRun.cursor === 'number' && this.activeRun.cursor >= this.activeRun.accountIds.length) {
            this.activeRun.cursor = 0;
          }
        }
        Promise.resolve(this.bot?.forensicLogger?.record({
          eventType: 'manual_toggle',
          accountId: targetId,
          username: account.username,
          details: { action: 'disable' }
        })).catch(err => this._logError('forensic_record_failed', 'accountToggle.disable', err, { accountId: targetId }));
        const updatedAccounts = this.bot.store.section ? await this.bot.store.section('accounts') : (await this.bot.store.load()).accounts || [];
        const markup = this.accountToggleKeyboard(Array.isArray(updatedAccounts) ? updatedAccounts : [], owner);
        const panelRefreshPromise = this.requestCoalescedPanelRefresh({ immediate: true, reason: 'accountToggle.disable' }).catch(() => {});
        const msg = isCommandInvocation ? 'تم تعطيل الحساب.' : `تم تعطيل الحساب @${account.username || account.label}`;
        const ackPromise = acknowledge(msg);
        const editPromise = messageId
          ? this.editOwnedPanel(id, owner, 'اختر الحسابات التي تريد تفعيلها (الحد الأقصى 5):', { reply_markup: markup }).catch(err => this._logWarn('telegram_ui_edit_message_suppressed', 'accountToggle.disable', err))
          : Promise.resolve();
        await Promise.all([ackPromise, editPromise, panelRefreshPromise]);
        return { toggled: false };
      } else {
        await awaitVpnRelease(this.bot?.store, targetId);
        if (!owns()) return { stale: true };
          const activation = await this._preflightActivation(targetId);
        if (!activation.allowed) {
          const text = activation.reason === 'banned' ? 'هذا الحساب محظور، لا يمكن تفعيله.'
            : activation.reason === 'captcha' || activation.reason === 'account_restricted' ? 'هذا الحساب يتطلب تدخلاً بشرياً؛ لا يمكن تفعيله.'
            : 'لا توجد نتيجة تحقق حديثة وموثوقة؛ لم يُفعّل الحساب.';
          await acknowledge(text, true);
          return { toggled: false, denied: activation.reason };
        }
        let outcome = {
          toggled: false,
          notFound: false,
          banned: false,
          captcha: false,
          unverified: false,
          limitExceeded: false
        };
        let assignedSlot = null;
        let assignedCheckGen = null;
        await mappingUpdate(s => {
          outcome = {
            toggled: false,
            notFound: false,
            banned: false,
            captcha: false,
            unverified: false,
            limitExceeded: false
          };
          const target = (s.accounts || []).find(acc => acc.id === targetId);
          if (!target) {
            outcome.notFound = true;
            return s;
          }
          const reservedSlot = reservedActivationSlot(s, targetId);
          if (reservedSlot == null) { outcome.limitExceeded = true; return s; }
          const activation = applyOwnerEnabled(s, targetId, true);
          if (!activation.applied) {
            if (activation.reason === 'active_account_limit') outcome.limitExceeded = true;
            else if (activation.reason === 'banned') outcome.banned = true;
            else if (activation.reason === 'captcha') outcome.captcha = true;
            else if (activation.reason === 'session_missing') outcome.unverified = true;
            else outcome.unverified = true;
            return s;
          }
          target.failures = 0;
          target.checkGeneration = crypto.randomUUID();
          delete target.exitIp;
          assignedCheckGen = target.checkGeneration;
          if (s.posting?.cooling?.[targetId]) {
            delete s.posting.cooling[targetId];
          }
          if (s.cycle?.state === 'running' && s.telegramUi?.run && Array.isArray(s.telegramUi.run.accountIds)) {
            if (!s.telegramUi.run.accountIds.includes(targetId)) {
              s.telegramUi.run.accountIds.push(targetId);
            }
          }
          s.vpnSlots ||= {};
          s.vpnSlots[targetId] = reservedSlot;
          assignedSlot = reservedSlot;
          outcome.toggled = true;
          return s;
        });

        if (outcome.notFound) {
          await acknowledge('الحساب غير موجود', true);
          return { notFound: true };
        }
        if (outcome.banned) {
          await acknowledge('هذا الحساب محظور، لا يمكن تفعيله.', true);
          return { banned: true };
        }
        if (outcome.captcha) {
          await acknowledge('هذا الحساب يتطلب حل التحدي الأمني (كابتشا) يدوياً عبر موقع X أولاً، ثم الضغط على "تم الحل" للتحقق.', true);
          return { captcha: true };
        }
        if (outcome.unverified) {
          await acknowledge('جلسة هذا الحساب غير مؤكدة؛ يرجى فحص الحساب عبر موقع X وتحديث الكوكيز قبل التفعيل.', true);
          return { unverified: true };
        }
        if (outcome.limitExceeded) {
          await acknowledge('تجاوزت الحد للحسابات المفعلة (الحد الأقصى 5)', true);
          return { limitExceeded: true };
        }

        if (this.activeRun && Array.isArray(this.activeRun.accountIds)) {
          if (!this.activeRun.accountIds.includes(targetId)) {
            this.activeRun.accountIds.push(targetId);
          }
        }
        Promise.resolve(this.bot?.forensicLogger?.record({
          eventType: 'manual_toggle',
          accountId: targetId,
          username: account.username,
          details: { action: 'enable' }
        })).catch(err => this._logError('forensic_record_failed', 'accountToggle.enable', err, { accountId: targetId }));
        const updatedAccounts = this.bot.store.section ? await this.bot.store.section('accounts') : (await this.bot.store.load()).accounts || [];
        const markup = this.accountToggleKeyboard(Array.isArray(updatedAccounts) ? updatedAccounts : [], owner);
        this.cancelAccountIpProbe(targetId, 'enabled_new_slot');
        this._clearIpProbeBackoff(targetId);
        if (Number.isInteger(assignedSlot)) {
          this.scheduleAccountIpProbe({ accountId: targetId, slot: assignedSlot, checkGeneration: assignedCheckGen, bypassBackoff: true, reason: 'toggle_enable' });
        }
        const panelRefreshPromise = this.requestCoalescedPanelRefresh({ immediate: true, reason: 'accountToggle.enable' }).catch(() => {});
        const msg = isCommandInvocation ? 'تم تفعيل الحساب.' : `تم تفعيل الحساب @${account.username || account.label}`;
        const ackPromise = acknowledge(msg);
        const editPromise = messageId
          ? this.editOwnedPanel(id, owner, 'اختر الحسابات التي تريد تفعيلها (الحد الأقصى 5):', { reply_markup: markup }).catch(err => this._logWarn('telegram_ui_edit_message_suppressed', 'accountToggle.enable', err))
          : Promise.resolve();
        await Promise.all([ackPromise, editPromise, panelRefreshPromise]);
        return { toggled: true };
      }
    }

    await acknowledge();
    return {};
  }

  accountBrowseKeyboard(accounts = [], owner) {
    const inline_keyboard = [];
    for (let i = 0; i < accounts.length; i += 2) {
      const pair = accounts.slice(i, i + 2);
      const row = pair.map(a => {
        const name = a.username ? `@${clean(a.username)}` : a.label || a.id;
        const isBanned = isConfirmedBanned(a);
        const isCaptcha = !isBanned && (isCaptchaStatus(a.status) || Boolean(a.needsOwnerCaptcha));
        const isEnabled = a.enabled !== false && !isBanned && !isCaptcha && !isAccountInactive(a.status);
        const style = isBanned ? 'danger' : isEnabled ? 'success' : 'primary';
        return {
          text: name,
          callback_data: this.accountCallback('accmanage', 'select', a.id, owner),
          ...(this.inlineStyles ? { style } : {})
        };
      });
      inline_keyboard.push(row);
    }
    return { inline_keyboard };
  }

  async accountsBrowse(_, raw) {
    const id = this.identity(raw);
    await this._clearPromptState(id);
    const accounts = this.bot.store.section ? await this.bot.store.section('accounts') : (await this.bot.store.load()).accounts || [];
    const text = accounts.length ? 'اختر الحساب لعرض إعداداته:' : 'لا توجد حسابات مسجلة في النظام حتى الآن. أرسل ملف Cookies بصيغة TXT/JSON لإضافة الحساب بعد التأكيد.';
    return this.openAccountsView(id, 'browse', accounts, generation => ({ text, extra: { reply_markup: this.accountBrowseKeyboard(accounts, { generation, accountIds: accounts.map(a => a.id) }) } }));
  }

  accountDetailText(account, checkObj = null) {
    const isBanned = isConfirmedBanned(account);
    const isCaptcha = !isBanned && (isCaptchaStatus(account.status) || Boolean(account.needsOwnerCaptcha));
    const isUnverified = !isBanned && !isCaptcha && account.enabled !== false && isUnverifiedStatus(account.status);
    const isEnabled = account.enabled !== false && !isBanned && !isCaptcha && !isAccountInactive(account.status);
    const statusLabel = isBanned
      ? `🚫 ${escapeHtml(account.status)}`
      : isCaptcha
      ? `🟠 محجوب بـ CAPTCHA (⚠️ كابتشا)`
      : isUnverified
      ? '⚠️ غير محقق (جلسة غير مؤكدة)'
      : isEnabled
      ? '🟢 مفعل'
      : '🔴 غير مفعل';
    const rawName = account.username ? `@${clean(account.username)}` : account.label || account.id;
    const name = escapeHtml(rawName);
    const safeLabel = escapeHtml(account.label || rawName);
    const vpn = checkObj?.vpn || null;
    const vpnFailed = Boolean(vpn && vpn.healthy === false);
    const exitIpText = vpnFailed ? 'غير متاح' : (account.exitIp || (vpn?.healthy && isPublicIp(vpn.ip) ? vpn.ip : null) || 'غير متوفر');
    const vpnLines = [];
    if (vpnFailed) {
      const reasonText = vpn.reason || vpn.errorCode || 'فشل الفحص';
      const checkedSuffix = vpn.checkedAt ? ` (${vpn.checkedAt})` : '';
      vpnLines.push(`• <b>حالة VPN:</b> ⚠️ غير متاح (${escapeHtml(reasonText)})${escapeHtml(checkedSuffix)}`);
      if (vpn.lastSuccess?.checkedAt) {
        const lsIp = isPublicIp(vpn.lastSuccess.ip) ? `${vpn.lastSuccess.ip} — ` : '';
        vpnLines.push(`• <b>آخر نجاح VPN:</b> ${escapeHtml(`${lsIp}${vpn.lastSuccess.checkedAt}`)}`);
      }
    } else if (vpn?.healthy === true && vpn?.checkedAt) {
      vpnLines.push(`• <b>آخر فحص VPN:</b> ${escapeHtml(vpn.checkedAt)}`);
    }
    const vpnExtra = vpnLines.length ? `${vpnLines.join('\n')}\n` : '';
    return `⚙️ <b>لوحة إعدادات وخيارات الحساب:</b> ${name}\n\n` +
      `• <b>الحالة:</b> ${statusLabel}\n` +
      `• <b>اسم الحساب:</b> ${safeLabel}\n` +
      `• <b>المعرف الرقمي:</b> ${escapeHtml(account.userId || 'غير متوفر')}\n` +
      `• <b>عنوان IP الخروج:</b> ${escapeHtml(exitIpText)}\n` +
      vpnExtra +
      `• <b>الكوتا اليومية:</b> ${account.quota ? `${escapeHtml(account.quota)} منشور` : 'افتراضي (حسب النظام)'}\n\n` +
      `اختر الإجراء المطلوب تنفيذه:`;
  }

  accountDetailKeyboard(account, owner) {
    const isBanned = isConfirmedBanned(account);
    const isCaptcha = !isBanned && (isCaptchaStatus(account.status) || Boolean(account.needsOwnerCaptcha));
    const isEnabled = account.enabled !== false && !isBanned && !isCaptcha && !isUnverifiedStatus(account.status) && !isAccountInactive(account.status);

    const toggleButton = isEnabled
      ? { text: 'تعطيل', callback_data: this.accountCallback('accmanage', 'disable', account.id, owner), ...(this.inlineStyles ? { style: 'danger' } : {}) }
      : { text: 'تفعيل', callback_data: this.accountCallback('accmanage', 'enable', account.id, owner), ...(this.inlineStyles ? { style: 'success' } : {}) };

    const firstRow = isCaptcha
      ? (account.enabled !== false
          ? [
              { text: '✅ تم الحل (فحص الاعتماد)', callback_data: this.accountCallback('accmanage', 'verify_captcha', account.id, owner), ...(this.inlineStyles ? { style: 'success' } : {}) },
              { text: 'تعطيل', callback_data: this.accountCallback('accmanage', 'disable', account.id, owner), ...(this.inlineStyles ? { style: 'danger' } : {}) },
              { text: 'حذف الحساب', callback_data: this.accountCallback('accmanage', 'delete_prompt', account.id, owner), ...(this.inlineStyles ? { style: 'danger' } : {}) }
            ]
          : [
              { text: '✅ تم الحل (فحص الاعتماد)', callback_data: this.accountCallback('accmanage', 'verify_captcha', account.id, owner), ...(this.inlineStyles ? { style: 'success' } : {}) },
              { text: 'حذف الحساب', callback_data: this.accountCallback('accmanage', 'delete_prompt', account.id, owner), ...(this.inlineStyles ? { style: 'danger' } : {}) }
            ])
      : [
          toggleButton,
          { text: 'حذف الحساب', callback_data: this.accountCallback('accmanage', 'delete_prompt', account.id, owner), ...(this.inlineStyles ? { style: 'danger' } : {}) }
        ];

    const inline_keyboard = [
      firstRow,
      [
        { text: 'فحص جلسة X', callback_data: this.accountCallback('accmanage', 'check_session', account.id, owner), ...(this.inlineStyles ? { style: 'primary' } : {}) },
        { text: 'فحص VPN وIP', callback_data: this.accountCallback('accmanage', 'check_vpn', account.id, owner), ...(this.inlineStyles ? { style: 'primary' } : {}) }
      ],
      [
        { text: 'رجوع', callback_data: this.accountCallback('accmanage', 'list', 'all', owner), ...(this.inlineStyles ? { style: 'primary' } : {}) }
      ]
    ];
    return { inline_keyboard };
  }

  async accountManage(request, raw) {
    const id = this.identity(raw);
    const owner = await this.callbackPanel(id, request, raw, 'accounts');
    if (!owner) return this.stalePanel(request, raw);
    const owns = state => this.ownsPanel(id.chat, owner) && (!state || this.samePanel(this.currentPanel(id.chat, 'accounts', state.telegramUi), owner));
    const parsed = request.parsed || {};
    const callbackId = raw.callback_query?.id;
    const messageId = raw.callback_query?.message?.message_id;
    const acknowledge = (text, alert = false) => this._acknowledgeWithNotice(id, request, raw, text, alert);
    const vpnMgr = this.vpnManager || this.bot?.vpnManager;
    const updateOwned = mutator => this.bot.store.update(s => owns(s) ? mutator(s) : s);
    const mappingUpdate = mutator => typeof vpnMgr?.withMappingMutation === 'function'
      ? vpnMgr.withMappingMutation(s => owns(s) ? mutator(s) : s)
      : updateOwned(mutator);
    const sendCheckResult = text => !owns() || this.destroyed ? Promise.resolve() : this.bot.transport.sendMessage(id.chat, text,{_background:true}).catch(err => {
      this._logWarn('account_check_result_delivery_failed', 'accountManage', err, { accountId: parsed.value });
    });
    if (parsed.action === 'list') {
      const accounts = this.bot.store.section ? await this.bot.store.section('accounts') : (await this.bot.store.load()).accounts || [];
      const text = accounts.length ? 'اختر الحساب لعرض إعداداته:' : 'لا توجد حسابات مسجلة في النظام.';
      const markup = this.accountBrowseKeyboard(accounts, owner);
      const ackPromise = acknowledge();
      const editPromise = messageId
        ? this.editOwnedPanel(id, owner, text, { reply_markup: markup }).catch(err => this._logWarn('telegram_ui_edit_message_suppressed', 'accountManage.list', err))
        : Promise.resolve();
      await Promise.all([ackPromise, editPromise]);
      return { view: 'list' };
    }

    if (parsed.action === 'select' && parsed.value) {
      const targetId = parsed.value;
      const [accounts, tgUi] = this.bot.store.section
        ? await Promise.all([this.bot.store.section('accounts'), this.bot.store.section('telegramUi')])
        : await this.bot.store.load().then(s => [s.accounts || [], s.telegramUi || {}]);
      const account = (accounts || []).find(a => a.id === targetId);
      if (!account) {
        await acknowledge('الحساب غير موجود', true);
        return { notFound: true };
      }
      const text = this.accountDetailText(account, tgUi?.accountChecks?.[targetId] || null);
      const markup = this.accountDetailKeyboard(account, owner);
      const ackPromise = acknowledge();
      const editPromise = messageId
        ? this.editOwnedPanel(id, owner, text, { parse_mode: 'HTML', reply_markup: markup }).catch(err => this._logWarn('telegram_ui_edit_message_suppressed', 'accountManage.select', err))
        : Promise.resolve();
      await Promise.all([ackPromise, editPromise]);
      return { view: 'detail', accountId: targetId };
    }

    if (parsed.action === 'enable' && parsed.value) {
      const targetId = parsed.value;
      if (!owns()) return { stale: true };
          const activation = await this._preflightActivation(targetId);
      if (!activation.allowed) {
        const text = activation.reason === 'banned' ? 'هذا الحساب محظور، لا يمكن تفعيله.'
          : activation.reason === 'captcha' || activation.reason === 'account_restricted' ? 'هذا الحساب يتطلب تدخلاً بشرياً؛ لا يمكن تفعيله.'
          : 'لا توجد نتيجة تحقق حديثة وموثوقة؛ لم يُفعّل الحساب.';
        await acknowledge(text, true);
        return { enabled: false, denied: activation.reason };
      }
      await awaitVpnRelease(this.bot?.store, targetId);
      const accounts = this.bot.store.section ? await this.bot.store.section('accounts') : (await this.bot.store.load()).accounts || [];
      const account = (accounts || []).find(a => a.id === targetId);
      if (!account) {
        await acknowledge('الحساب غير موجود', true);
        return { notFound: true };
      }

      let outcome = {
        enabled: false,
        notFound: false,
        banned: false,
        captcha: false,
        unverified: false,
        limitExceeded: false
      };
      let assignedSlot = null;
      let assignedCheckGen = null;
      await mappingUpdate(s => {
        outcome = {
          enabled: false,
          notFound: false,
          banned: false,
          captcha: false,
          unverified: false,
          limitExceeded: false
        };
        const target = (s.accounts || []).find(acc => acc.id === targetId);
        if (!target) {
          outcome.notFound = true;
          return s;
        }
        const reservedSlot = reservedActivationSlot(s, targetId);
        if (reservedSlot == null) { outcome.limitExceeded = true; return s; }
        const activation = applyOwnerEnabled(s, targetId, true);
        if (!activation.applied) {
          if (activation.reason === 'active_account_limit') outcome.limitExceeded = true;
          else if (activation.reason === 'banned') outcome.banned = true;
          else if (activation.reason === 'captcha') outcome.captcha = true;
          else if (activation.reason === 'session_missing') outcome.unverified = true;
          else outcome.unverified = true;
          return s;
        }
        target.failures = 0;
        target.checkGeneration = crypto.randomUUID();
        delete target.exitIp;
        assignedCheckGen = target.checkGeneration;
        if (s.posting?.cooling?.[targetId]) {
          delete s.posting.cooling[targetId];
        }
        if (s.cycle?.state === 'running' && s.telegramUi?.run && Array.isArray(s.telegramUi.run.accountIds)) {
          if (!s.telegramUi.run.accountIds.includes(targetId)) {
            s.telegramUi.run.accountIds.push(targetId);
          }
        }
        s.vpnSlots ||= {};
        s.vpnSlots[targetId] = reservedSlot;
        assignedSlot = reservedSlot;
        outcome.enabled = true;
        return s;
      });

      if (outcome.notFound) {
        await acknowledge('الحساب غير موجود', true);
        return { notFound: true };
      }
      if (outcome.banned) {
        await acknowledge('هذا الحساب محظور، لا يمكن تفعيله.', true);
        return { banned: true };
      }
      if (outcome.captcha) {
        await acknowledge('هذا الحساب يتطلب حل التحدي الأمني (كابتشا) يدوياً عبر موقع X أولاً، ثم الضغط على "تم الحل" للتحقق.', true);
        return { captcha: true };
      }
      if (outcome.unverified) {
        await acknowledge('جلسة هذا الحساب غير مؤكدة؛ يرجى فحص الحساب عبر موقع X وتحديث الكوكيز قبل التفعيل.', true);
        return { unverified: true };
      }
      if (outcome.limitExceeded) {
        await acknowledge('تجاوزت الحد للحسابات المفعلة (الحد الأقصى 5)', true);
        return { limitExceeded: true };
      }

      if (this.activeRun && Array.isArray(this.activeRun.accountIds)) {
        if (!this.activeRun.accountIds.includes(targetId)) {
          this.activeRun.accountIds.push(targetId);
        }
      }
      Promise.resolve(this.bot?.forensicLogger?.record({
        eventType: 'manual_toggle',
        accountId: targetId,
        username: account.username,
        details: { action: 'enable' }
      })).catch(err => this._logError('forensic_record_failed', 'accountManage.enable', err, { accountId: targetId }));
      this.cancelAccountIpProbe(targetId, 'enabled_new_slot');
      this._clearIpProbeBackoff(targetId);
      if (Number.isInteger(assignedSlot)) {
        this.scheduleAccountIpProbe({ accountId: targetId, slot: assignedSlot, checkGeneration: assignedCheckGen, bypassBackoff: true, reason: 'manage_enable' });
      }
      const panelRefreshPromise = this.requestCoalescedPanelRefresh({ immediate: true, reason: 'accountManage.enable' }).catch(() => {});
      const updatedAccounts = this.bot.store.section ? await this.bot.store.section('accounts') : (await this.bot.store.load()).accounts || [];
      const updatedAcc = (updatedAccounts || []).find(a => a.id === targetId);
      const ackPromise = acknowledge(`تم تفعيل الحساب @${account.username || account.label}`);
      const editPromise = (messageId && updatedAcc)
        ? this.editOwnedPanel(id, owner, this.accountDetailText(updatedAcc), { parse_mode: 'HTML', reply_markup: this.accountDetailKeyboard(updatedAcc, owner) })
        : Promise.resolve();
      await Promise.all([ackPromise, editPromise, panelRefreshPromise]);
      return { enabled: true };
    }

    if (parsed.action === 'disable' && parsed.value) {
      const targetId = parsed.value;
      const accounts = this.bot.store.section ? await this.bot.store.section('accounts') : (await this.bot.store.load()).accounts || [];
      const account = (accounts || []).find(a => a.id === targetId);
      if (!account) {
        await acknowledge('الحساب غير موجود', true);
        return { notFound: true };
      }
      await updateOwned(s => {
        const a = (s.accounts || []).find(acc => acc.id === targetId);
        if (a) {
          a.enabled = false;
          a.checkGeneration = crypto.randomUUID();
          delete a.exitIp;
          if (isConfirmedBanned(a)) {
            a.status = 'محظور';
            delete a.needsOwnerCaptcha;
          } else if (a.needsOwnerCaptcha || isCaptchaStatus(a.status)) {
            if (!isCaptchaStatus(a.status)) {
              a.status = 'كابتشا (مطلوب حل يدوي)';
            }
          } else {
            a.status = 'غير مفعل';
          }
        }
        if (s.cycle?.state === 'running' && s.telegramUi?.run && Array.isArray(s.telegramUi.run.accountIds)) {
          s.telegramUi.run.accountIds = s.telegramUi.run.accountIds.filter(id => id !== targetId);
          if (s.telegramUi.run.accountIds.length === 0 || (typeof s.telegramUi.run.cursor === 'number' && s.telegramUi.run.cursor >= s.telegramUi.run.accountIds.length)) {
            s.telegramUi.run.cursor = 0;
          }
        }
        return s;
      });
      const drain = this.drainWorkers || this.bot?.drainWorkers;
      if (typeof drain === 'function' && owns()) {
        await drain([targetId]).catch(err => this._logError('drain_workers_failed', 'accountManage.disable', err));
      }
      this.cancelAccountIpProbe(targetId, 'disabled');
      this._clearIpProbeBackoff(targetId);
      if (this.activeRun && Array.isArray(this.activeRun.accountIds)) {
        const idx = this.activeRun.accountIds.indexOf(targetId);
        if (idx !== -1) this.activeRun.accountIds.splice(idx, 1);
        if (typeof this.activeRun.cursor === 'number' && this.activeRun.cursor >= this.activeRun.accountIds.length) {
          this.activeRun.cursor = 0;
        }
      }
      if (!owns()) return { stale: true };
      Promise.resolve(this.bot?.forensicLogger?.record({
        eventType: 'manual_toggle',
        accountId: targetId,
        username: account.username,
        details: { action: 'disable' }
      })).catch(err => this._logError('forensic_record_failed', 'accountManage.disable', err, { accountId: targetId }));
      const panelRefreshPromise = this.requestCoalescedPanelRefresh({ immediate: true, reason: 'accountManage.disable' }).catch(() => {});
      const updatedAccounts = this.bot.store.section ? await this.bot.store.section('accounts') : (await this.bot.store.load()).accounts || [];
      const updatedAcc = (updatedAccounts || []).find(a => a.id === targetId);
      const ackPromise = acknowledge(`تم تعطيل الحساب @${account.username || account.label}`);
      const editPromise = (messageId && updatedAcc)
        ? this.editOwnedPanel(id, owner, this.accountDetailText(updatedAcc), { parse_mode: 'HTML', reply_markup: this.accountDetailKeyboard(updatedAcc, owner) })
        : Promise.resolve();
      await Promise.all([ackPromise, editPromise, panelRefreshPromise]);
      return { disabled: true };
    }

    if (parsed.action === 'verify_captcha' && parsed.value) {
      const targetId = parsed.value;
      const accounts = this.bot.store.section ? await this.bot.store.section('accounts') : (await this.bot.store.load()).accounts || [];
      const account = (accounts || []).find(a => a.id === targetId);
      if (!account) {
        await acknowledge('الحساب غير موجود', true);
        return { notFound: true };
      }

      // Atomic Rate limiting CAS within store.update: strictly at least 30 seconds between attempts
      let rateLimited = false;
      let remainingSec = 0;
      await updateOwned(s => {
        rateLimited = false;
        remainingSec = 0;
        const a = (s.accounts || []).find(acc => acc.id === targetId);
        if (!a) return s;
        const now = Date.now();
        if (a.lastCaptchaVerifyAt && (now - a.lastCaptchaVerifyAt) < 30_000) {
          rateLimited = true;
          remainingSec = Math.ceil((30_000 - (now - a.lastCaptchaVerifyAt)) / 1000);
          return s;
        }
        a.lastCaptchaVerifyAt = now;
        return s;
      });

      if (rateLimited) {
        await acknowledge(`يرجى الانتظار ${remainingSec} ثانية قبل إعادة التحقق.`, true);
        return { rateLimited: true };
      }

      // Capture baseline security snapshot for post-verification CAS
      const capturedIncidentId = account.captchaIncidentId;
      const capturedCheckGen = account.checkGeneration;
      const capturedCookieFile = account.cookieFile;
      const capturedUserId = account.userId ? String(account.userId) : null;
      const capturedUsername = account.username;

      await acknowledge('جاري فحص حالة الاعتماد لدى X (قراءة فقط)...');

      let verificationSuccess = false;
      let checkError = null;
      let verResult = null;

      try {
        if (this.isolatedVerifier && typeof this.isolatedVerifier.verify === 'function') {
          if (!owns()) return { stale: true };
          verResult = await this.isolatedVerifier.verify(account, { persistResult: false });
        } else if (this.bot.directXAdapter && typeof this.bot.directXAdapter.verifyAccount === 'function') {
          let proxy = account.proxy;
          let route;
          try {
            if (!proxy && this.bot.vpnManager?.acquireReadRoute) {
              route = await this.bot.vpnManager.acquireReadRoute(account.id);
              proxy = route.proxy;
            }
            if (!owns()) return { stale: true };
            verResult = await this.bot.directXAdapter.verifyAccount({ account, proxy });
          } finally {
            try { route?.release?.(); } catch {}
          }
        } else {
          // If neither verifier is available, we MUST NOT fall back to cached authenticated state!
          checkError = 'verifier_unavailable';
        }
      } catch (err) {
        checkError = err.message || 'verification_exception';
      }

      if (!owns()) return { stale: true };
      if (verResult) {
        const isAuth = verResult.authenticated === true;
        const expectedUser = (account.username || account.handle || '').replace(/^@/, '').toLowerCase();
        const actualUser = (verResult.username || '').replace(/^@/, '').toLowerCase();
        const usernameMatch = !expectedUser || (actualUser && actualUser === expectedUser);
        const expectedUserId = account.userId ? String(account.userId) : null;
        const actualUserId = verResult.userId ? String(verResult.userId) : null;
        const userIdMatch = !expectedUserId || (actualUserId && actualUserId === expectedUserId);
        const flagsClear = !verResult.challenge && !verResult.locked && !verResult.captcha &&
                           !verResult.suspended && !verResult.banned && !verResult.accountFailure;

        if (isAuth && usernameMatch && userIdMatch && flagsClear) {
          verificationSuccess = true;
        } else {
          checkError = verResult.accountFailure || verResult.reason || (!usernameMatch || !userIdMatch ? 'identity_mismatch' : 'challenge_still_active');
        }
      }

      if (verificationSuccess) {
        let staleOrPreempted = false;
        let preemptReason = null;

        await updateOwned(s => {
          staleOrPreempted = false;
          preemptReason = null;
          const a = (s.accounts || []).find(acc => acc.id === targetId);
          if (!a) {
            staleOrPreempted = true;
            preemptReason = 'account_not_found';
            return s;
          }

          // Strict Compare-And-Set: verify that NO security challenge, incident, credential, or generation changed!
          // Accept either needsOwnerCaptcha || isCaptchaStatus(a.status) so status label variants never deadlock verification.
          const incidentChanged = a.captchaIncidentId !== capturedIncidentId;
          const genChanged = a.checkGeneration !== capturedCheckGen;
          const cookieChanged = a.cookieFile !== capturedCookieFile;
          const currentUserId = a.userId ? String(a.userId) : null;
          const userChanged = currentUserId !== capturedUserId || a.username !== capturedUsername;
          const challengeClearedOrChanged = !a.needsOwnerCaptcha && !isCaptchaStatus(a.status);

          if (incidentChanged || genChanged || cookieChanged || userChanged || challengeClearedOrChanged) {
            staleOrPreempted = true;
            preemptReason = incidentChanged ? 'newer_incident_occurred' : (cookieChanged ? 'cookie_file_modified' : 'state_or_identity_changed');
            return s;
          }

          a.status = 'غير مفعل';
          a.enabled = false;
          a.needsOwnerCaptcha = false;
          a.captchaResolvedAt = Date.now();
          delete a.captchaIncidentId;
          delete a.captchaCode;
          delete a.captchaReason;
          // Per-chat receipts are scoped to ONE security incident and must not
          // suppress a later CAPTCHA on the same X account.
          delete a.captchaDeliveredChats;
          delete a.captchaDeliveredIncidentId;
          delete a.lastNotifiedCaptchaIncidentId;
          a.checkGeneration = crypto.randomUUID();
          return s;
        });

        if (staleOrPreempted) {
          await this.bot.transport.sendMessage(id.chat, `⚠️ تم إلغاء نتيجة التحقق للحساب @${account.username || account.label} لأن حادثاً أمنياً جديداً أو تعديلاً في بيانات الحساب قد طرأ أثناء الفحص (${preemptReason}). يرجى مراجعة حالة الحساب.`);
          return { verified: false, stale: true, reason: preemptReason };
        }

        if (this.notifiedCaptchaIncidents) {
          for (const key of this.notifiedCaptchaIncidents) {
            if (key.startsWith(`${targetId}_`)) this.notifiedCaptchaIncidents.delete(key);
          }
        }
        const updatedAccounts = this.bot.store.section ? await this.bot.store.section('accounts') : (await this.bot.store.load()).accounts || [];
        const updatedAcc = (updatedAccounts || []).find(a => a.id === targetId);
        if (messageId && updatedAcc) {
          const text = this.accountDetailText(updatedAcc);
          const markup = this.accountDetailKeyboard(updatedAcc, owner);
          await this.editOwnedPanel(id, owner, text, { parse_mode: 'HTML', reply_markup: markup }).catch(err => this._logWarn('account_panel_edit_suppressed', 'accountManage.verify_captcha', err, { accountId: targetId }));
        }
        await this.bot.transport.sendMessage(id.chat, `✅ نجح التحقق من حل الكابتشا للحساب @${account.username || account.label}!\n\nتم ضبط حالة الحساب إلى «غير مفعل». يمكنك الآن الضغط على «تفعيل» لتفعيله يدوياً عند الرغبة.`);
        return { verified: true, status: 'غير مفعل' };
      } else {
        await this.bot.transport.sendMessage(id.chat, `⚠️ لم يكتمل حل التحقق للحساب @${account.username || account.label} بعد.\n\nلا يزال الحساب مقيداً أو يطلب التحقق من X (${checkError || 'challenge_pending'}). يرجى التأكد من حل الكابتشا عبر الموقع الرسمي لـ X ثم إعادة المحاولة.`);
        return { verified: false, error: checkError };
      }
    }

    if (parsed.action === 'check_session' && parsed.value) {
      const targetId = parsed.value;
      const accounts = this.bot.store.section ? await this.bot.store.section('accounts') : (await this.bot.store.load()).accounts || [];
      const account = accounts.find(a => a.id === targetId);
      if (!account) {
        await acknowledge('الحساب غير موجود', true);
        return { notFound: true };
      }
      // A session check is an isolated, read-only verifier operation. Local
      // enabled/cookie flags are never evidence of authentication.
      await acknowledge('جاري فحص الجلسة عبر المسار المعزول (قراءة فقط)...');
      const captured = structuredClone(account);
      const observationOrder=this.beginAccountObservation();
      let result;
      let error;
      try {
        if (typeof this.isolatedVerifier?.verify !== 'function') {
          error = Object.assign(new Error('Session verifier unavailable'), { code: 'VERIFIER_UNAVAILABLE' });
        } else {
          if (!owns()) return { stale: true };
          result = await this.isolatedVerifier.verify(captured, { persistResult: false, signal:request.checkSignal });
        }
      } catch (err) {
        error = err;
      }
      if (!owns()) return { stale: true };
      if(request.checkSignal?.aborted){await sendCheckResult('⚠️ انتهت مهلة فحص الجلسة؛ النتيجة غير مؤكدة ولم يُغيّر التفعيل.');return {checked:'session',uncertain:true,reason:'timeout'};}
      if (error) {
        const code = error.code || 'verification_error';
        await this.recordAccountCheck(targetId, {
          isolated: false, vpnHealthy: false, authenticated: false,
          transientError: true, lastError: code, reason: code, observationOrder
        }, { session: true, source: 'x-session', isCurrent: owns, expectedAccount: captured }).catch(err => this._logWarn('account_check_persist_failed', 'accountManage.check_session', err, { accountId: targetId }));
        await sendCheckResult(`⚠️ تعذر التحقق من الجلسة (${code}). الحالة غير مؤكدة؛ لم يُغيّر التفعيل.`);
        return { checked: 'session', verified: false, uncertain: true, reason: code };
      }
      const isolated = result?.isolated === true;
      const healthy = isolated && result?.vpnHealthy === true;
      const auth = result?.authenticated === true;
      const accountFailure = result?.accountFailure || result?.state || result?.reason || null;
      const security = result?.suspended === true || result?.banned === true || result?.captcha === true || result?.challenge === true || result?.locked === true;
      const applied=await this.recordAccountCheck(targetId, { ...result, isolated, vpnHealthy: healthy, authenticated: auth, observationOrder }, {
        session: true, source: 'x-session', isCurrent: owns, expectedAccount: captured, signal:request.checkSignal
      });
      if(!applied)return {checked:'session',superseded:true};
      const checkedAt = new Date(this.clock()).toISOString();
      const isSuspendedOrBanned = result?.suspended === true || result?.banned === true ||
        ['banned', 'suspended', 'suspended_confirmed'].includes(String(accountFailure || '').toLowerCase()) ||
        ['banned', 'suspended', 'suspended_confirmed'].includes(String(result?.accountFailure || '').toLowerCase());
      const editAccountDetailPanel = async (opTag, accOverride = null) => {
        if (!messageId) return;
        const [freshAccounts, tgUi] = this.bot.store.section
          ? await Promise.all([this.bot.store.section('accounts'), this.bot.store.section('telegramUi')])
          : await this.bot.store.load().then(s => [s.accounts || [], s.telegramUi || {}]);
        const updated = accOverride || (freshAccounts || []).find(a => a.id === targetId);
        if (updated) {
          await this.editOwnedPanel(id, owner, this.accountDetailText(updated, tgUi?.accountChecks?.[targetId] || null), {
            parse_mode: 'HTML',
            reply_markup: this.accountDetailKeyboard(updated, owner)
          }).catch(err => this._logWarn('account_panel_edit_suppressed', opTag, err, { accountId: targetId }));
        }
      };
      if (isSuspendedOrBanned) {
        await sendCheckResult(`⛔ تعليق/حظر مثبت للحساب @${account.username || account.label}. المصدر: فحص X المعزول، ${checkedAt}.`);
        await editAccountDetailPanel('accountManage.check_session_banned');
        return { checked: 'session', verified: false, status: 'suspended_confirmed', checkedAt };
      }
      if (isChallengeOrLockedResultSafe(result)) {
        await sendCheckResult(`⚠️ الحساب يتطلب تدخلاً بشرياً أو تحدياً أمنياً (كابتشا). المصدر: فحص X المعزول، ${checkedAt}.`);
        await editAccountDetailPanel('accountManage.check_session_captcha');
        return { checked: 'session', verified: false, status: 'challenge_required', checkedAt };
      }
      if (auth && healthy && !security && result?.username && result?.userId != null) {
        await sendCheckResult(`✅ الجلسة موثقة وسليمة للحساب @${account.username || account.label}. المصدر: فحص X المعزول، ${checkedAt}.`);
        await editAccountDetailPanel('accountManage.check_session_ok');
        return { checked: 'session', verified: true, status: 'authenticated', checkedAt };
      }
      await sendCheckResult(`⚠️ لم تثبت صلاحية الجلسة (${accountFailure || 'unverified'}). يرجى تحديث ملف الكوكيز. المصدر: فحص X المعزول، ${checkedAt}. لم يُعتبر الحساب سليماً.`);
      await editAccountDetailPanel('accountManage.check_session_unverified');
      return { checked: 'session', verified: false, status: accountFailure || 'unverified', checkedAt };
    }

    if (parsed.action === 'check_vpn' && parsed.value) {
      const targetId = parsed.value;
      const accounts = this.bot.store.section ? await this.bot.store.section('accounts') : (await this.bot.store.load()).accounts || [];
      const account = accounts.find(a => a.id === targetId);
      if (!account) {
        await acknowledge('الحساب غير موجود', true);
        return { notFound: true };
      }
      const vpnMgr = this.vpnManager || this.bot?.vpnManager;
      if (typeof vpnMgr?.acquireReadRoute !== 'function') {
        await sendCheckResult('⚠️ مدير VPN المعزول غير متاح؛ لم يُستخدم اتصال مباشر.');
        return { checked: 'vpn', healthy: false, reason: 'vpn_manager_unavailable' };
      }
      await acknowledge('جاري فحص مسار VPN المخصص (قراءة فقط)...');
      const observationOrder=this.beginAccountObservation();
      let route;
      try {
        const stateSlots = this.bot.store.section ? await this.bot.store.section('vpnSlots') : (await this.bot.store.load()).vpnSlots || {};
        const hasDedicated = Boolean(stateSlots?.[targetId] != null);
        if (!owns()) return { stale: true };
          route = await vpnMgr.acquireReadRoute(targetId, { allowFallback: !hasDedicated, force: true, signal:request.checkSignal });
        if (!owns()) return { stale: true };
      if(request.checkSignal?.aborted){await sendCheckResult('⚠️ انتهت مهلة فحص VPN؛ لم تثبت نتيجة حديثة.');return {checked:'vpn',uncertain:true,reason:'timeout'};}
        const refreshDetailPanel = async () => {
          if (!messageId) return;
          const [freshAccounts, tgUi] = this.bot.store.section
            ? await Promise.all([this.bot.store.section('accounts'), this.bot.store.section('telegramUi')])
            : await this.bot.store.load().then(s => [s.accounts || [], s.telegramUi || {}]);
          const updated = (freshAccounts || []).find(a => a.id === targetId);
          if (updated) {
            await this.editOwnedPanel(id, owner, this.accountDetailText(updated, tgUi?.accountChecks?.[targetId] || null), {
              parse_mode: 'HTML',
              reply_markup: this.accountDetailKeyboard(updated, owner)
            }).catch(err => this._logWarn('account_panel_edit_suppressed', 'accountManage.check_vpn', err, { accountId: targetId }));
          }
        };
        const healthy = route?.healthy === true;
        const exitIp = isPublicIp(route?.exitIp || route?.ip) ? (route.exitIp || route.ip) : null;
        const slot = Number.isInteger(route?.slot) ? route.slot : null;
        const unhealthyReason = (!healthy || !exitIp || slot == null)
          ? (route?.reason || (!exitIp ? 'exit_ip_unavailable' : 'vpn_route_not_ready'))
          : null;
        const unhealthyErrorCode = (!healthy || !exitIp || slot == null) ? (route?.errorCode || route?.code || null) : null;
        const applied=await this.recordAccountCheck(targetId, { isolated: healthy && Boolean(exitIp), vpnHealthy: healthy && Boolean(exitIp), exitIp, slot, ...(unhealthyReason ? { reason: unhealthyReason } : {}), ...(unhealthyErrorCode ? { errorCode: unhealthyErrorCode } : {}), observationOrder }, { source: 'vpn-health', isCurrent: owns, expectedAccount: account, signal:request.checkSignal });
        if(!applied)return {checked:'vpn',superseded:true};
        if (!healthy || !exitIp || slot == null) {
          const reason = unhealthyReason || 'vpn_route_not_ready';
          await sendCheckResult(`⚠️ مسار VPN غير جاهز (${reason})؛ لم يُستخدم اتصال مباشر.`);
          await refreshDetailPanel();
          return { checked: 'vpn', healthy: false, reason, slot };
        }
        await sendCheckResult(`✅ مسار VPN سليم وموثق. المنفذ: ${slot}; Exit IP: ${exitIp}.`);
        await refreshDetailPanel();
        return { checked: 'vpn', healthy: true, exitIp, slot };
      } catch (err) {
        if (!owns()) return { stale: true };
        const reason = err?.code || 'vpn_check_failed';
        await this.recordAccountCheck(targetId, { isolated: false, vpnHealthy: false, slot: route?.slot ?? null, transientError: true, ...(err?.code ? { errorCode: err.code } : {}), reason, observationOrder }, { source: 'vpn-health', isCurrent: owns, expectedAccount: account }).catch(err => this._logWarn('account_check_persist_failed', 'accountManage.check_vpn', err, { accountId: targetId }));
        await sendCheckResult(`⚠️ تعذر فحص مسار VPN (${reason})؛ لم يُستخدم اتصال مباشر.`);
        return { checked: 'vpn', healthy: false, reason };
      } finally {
        try { route?.release?.(); } catch (err) { this._logWarn('vpn_route_release_failed', 'accountManage.check_vpn', err, { accountId: targetId }); }
      }
    }

    if (parsed.action === 'delete_prompt' && parsed.value) {
      const targetId = parsed.value;
      const accounts = this.bot.store.section ? await this.bot.store.section('accounts') : (await this.bot.store.load()).accounts || [];
      const account = (accounts || []).find(a => a.id === targetId);
      if (!account) {
        await acknowledge('الحساب غير موجود', true);
        return { notFound: true };
      }
      const name = escapeHtml(account.username ? `@${clean(account.username)}` : account.label || account.id);
      const text = `⚠️ <b>هل أنت متأكد من حذف الحساب ${name}؟</b>\n\nسيتم إزالة الحساب وملف الكوكيز الخاص به نهائياً من النظام.`;
      const markup = {
        inline_keyboard: [
          [{ text: '⚠️ تأكيد الحذف نهائياً', callback_data: this.accountCallback('accmanage', 'delete_confirm', account.id, owner), ...(this.inlineStyles ? { style: 'danger' } : {}) }],
          [{ text: '↩️ إلغاء والعودة', callback_data: this.accountCallback('accmanage', 'select', account.id, owner) }]
        ]
      };
      if (messageId) {
        await this.editOwnedPanel(id, owner, text, { parse_mode: 'HTML', reply_markup: markup }).catch(err => this._logWarn('telegram_ui_edit_message_suppressed', 'accountManage.delete_prompt', err));
      }
      await acknowledge();
      return { prompt: 'delete' };
    }

    if (parsed.action === 'delete_confirm' && parsed.value) {
      const targetId = parsed.value;
      const vpnMgr = this.vpnManager || this.bot?.vpnManager;
      if (this.activeRun && Array.isArray(this.activeRun.accountIds)) {
        const idx = this.activeRun.accountIds.indexOf(targetId);
        if (idx !== -1) this.activeRun.accountIds.splice(idx, 1);
        if (typeof this.activeRun.cursor === 'number' && this.activeRun.cursor >= this.activeRun.accountIds.length) {
          this.activeRun.cursor = 0;
        }
      }
      // Inventory removal is not a resource-owner drain receipt. Never queue an
      // unbound, ID-only release which could later target a replacement.
      Promise.resolve(this.bot?.forensicLogger?.record({
        eventType: 'manual_toggle',
        accountId: targetId,
        details: { action: 'delete' }
      })).catch(err => this._logError('forensic_record_failed', 'accountManage.delete_confirm', err, { accountId: targetId }));
      if (this.bot.accounts?.remove) {
        if (!owns()) return { stale: true };
          await this.bot.accounts.remove(targetId);
      } else {
        await updateOwned(s => {
          s.accounts = (s.accounts || []).filter(a => a.id !== targetId);
          return s;
        });
      }
      await updateOwned(s => {
        // Re-read ownership in this transaction: the same ID can have been recreated.
        if (!(s.accounts || []).some(a => a.id === targetId) && s.cycle?.state === 'running' && Array.isArray(s.telegramUi?.run?.accountIds)) {
          s.telegramUi.run.accountIds = s.telegramUi.run.accountIds.filter(id => id !== targetId);
          if (s.telegramUi.run.cursor >= s.telegramUi.run.accountIds.length) s.telegramUi.run.cursor = 0;
        }
        if (s.telegramUi?.users) {
          for (const u of Object.values(s.telegramUi.users)) {
            if (String(u?.chatId) === String(id.chat)) {
              u.selectionIds = null;
              if (u.accountId === targetId) u.accountId = null;
            }
          }
        }
        return s;
      });
      if (this.fastNavigation) {
        for (const [key, u] of Object.entries(this.fastNavigation.users || {})) {
          if (String(u?.chatId) === String(id.chat)) {
            this.fastNavigation.users[key] = { ...u, selectionIds: null, ...(u.accountId === targetId ? { accountId: null } : {}) };
          }
        }
        for (const [key, patch] of this.fastNavigation.pending || []) {
          if (String(patch?.chatId) === String(id.chat)) {
            this.fastNavigation.pending.set(key, { ...patch, selectionIds: null, ...(patch.accountId === targetId ? { accountId: null } : {}) });
          }
        }
      }
      this.refreshPanels(true).catch(() => {});
      const accounts = this.bot.store.section ? await this.bot.store.section('accounts') : (await this.bot.store.load()).accounts || [];
      const text = accounts.length ? 'اختر الحساب لعرض إعداداته:' : 'لا توجد حسابات مسجلة في النظام.';
      const markup = this.accountBrowseKeyboard(accounts, owner);
      const ackPromise = acknowledge('تم حذف الحساب بنجاح', true);
      const editPromise = messageId
        ? this.editOwnedPanel(id, owner, text, { reply_markup: markup }).catch(err => this._logWarn('telegram_ui_edit_message_suppressed', 'accountManage.delete_confirm', err))
        : Promise.resolve();
      await Promise.all([ackPromise, editPromise]);
      return { deleted: targetId };
    }

    await acknowledge();
    return {};
  }

  async cycleControl(request, raw) {
    const entryStopGeneration = request?.entryStopGeneration ?? (this.stopGeneration || 0);
    const deferNav = request?.deferNavigation === true;
    const id = this.identity(raw); const parsed = request.parsed || {};
    const latest = await this.callbackPanel(id, request, raw, 'dashboard');
    if (!latest) return this.stalePanel(request, raw, 'بدء العمل');
    const owns = () => this.ownsPanel(id.chat, latest);
    const refreshAcknowledged = parsed.action === 'refresh';
    if (refreshAcknowledged && !request?.admission?.ackSent) {
      this._acknowledgeWithNotice(id, request, raw, 'جاري التحديث...', false).catch(err => this._logWarn('callback_ack_failed', 'cycleControl.refresh_admission', err));
    }
    if (parsed.action === 'refresh' && request.dashboardIntent == null) {
      const epoch = request.dashboardArrival || (this.dashboardIntentSequence = Math.max(Date.now(), (this.dashboardIntentSequence || 0) + 1));
      if (await this.acceptDashboardIntent(id, epoch, latest) == null) return { superseded: true };
    }
    const acknowledge = (text, alert = false, opts = {}) => {
      if (!alert && (request?.admission?.ackSent || refreshAcknowledged)) return Promise.resolve(null);
      return this._acknowledgeWithNotice(id, request, raw, text, alert, opts);
    };
    if (parsed.action === 'start' && entryStopGeneration !== (this.stopGeneration || 0)) {
      acknowledge('تم إلغاء بدء الدورة.', false).catch(err => this._logWarn('callback_ack_failed', 'cycleControl.start_cancelled', err));
      return { started: false, cancelled: true };
    }

    // Single-Flight & Task Generation CAS
    this.controlFlights ||= new Map();
    const flightKey = `${id.chat}:${parsed.action}`;
    const activeFlight = this.controlFlights.get(flightKey);
    if (activeFlight && (parsed.action !== 'start' || activeFlight._stopGeneration === (this.stopGeneration || 0))) {
      if (parsed.action === 'stop') acknowledge('جاري الإيقاف...', true, { allowNotice: false }).catch(err => this._logWarn('callback_ack_failed', 'cycleControl.stop_flight', err));
      else if (parsed.action === 'refresh') acknowledge('جاري التحديث...', false).catch(err => this._logWarn('callback_ack_failed', 'cycleControl.refresh_flight', err));
      else acknowledge('جاري التجهيز...', false).catch(err => this._logWarn('callback_ack_failed', 'cycleControl.start_flight', err));
      if (deferNav && parsed.action === 'start') return { admitted: true, preparing: true };
      if (deferNav && parsed.action === 'refresh') return { admitted: true, refreshing: Boolean(this.accountRefreshJob) };
      return activeFlight;
    }

    if (parsed.action === 'refresh') {
      acknowledge('جاري التحديث...', false).catch(err => this._logWarn('callback_ack_failed', 'cycleControl.refresh', err));
      this._invalidateSnapshotAfterAccountMutation();
      if (deferNav) {
        const snapshotAccounts = this.normalizedPanelSnapshot ? this.normalizedProjectionState(this.normalizedPanelSnapshot).accounts : null;
        const memAccounts = this.fastNavigation?.lastObservedState?.accounts || snapshotAccounts || null;
        const preSeededIds = memAccounts
          ? memAccounts.filter(a => a && a.enabled !== false && a.cookieFile).map(a => a.id)
          : undefined;
        const job = this.startAccountRefresh(preSeededIds ? { preSeededIds } : {});
        if (typeof this._getVpnManager()?.acquireReadRoute === 'function') {
          void this.ensureEnabledAccountIpProbes(null, { bypassBackoff: true, maxAgeMs: 55_000, reason: 'manual_refresh' }).catch(() => {});
        }
        this.evaluateDashboardPolling();
        const refreshDelivery = Promise.resolve()
          .then(() => this.readFreshDashboard().catch(err => this._logWarn('dashboard_read_failed', 'cycleControl.refresh', err)))
          .then(() => this.refreshPanels(true).catch(err => this._logWarn('panel_refresh_failed', 'cycleControl.refresh', err)))
          .finally(() => {
            if (this.controlFlights.get(flightKey) === refreshDelivery) {
              this.controlFlights.delete(flightKey);
            }
          });
        refreshDelivery._stopGeneration = entryStopGeneration;
        this.controlFlights.set(flightKey, refreshDelivery);
        this.trackControlTask(refreshDelivery);
        this.trackNavigationDelivery(refreshDelivery);
        if (job?.task) this.trackControlTask(job.task);
        return { admitted: true, refreshing: Boolean(job) };
      }
      const flightPromise = (async () => {
        const snapshotAccounts = this.normalizedPanelSnapshot ? this.normalizedProjectionState(this.normalizedPanelSnapshot).accounts : null;
        const accounts = (this.fastNavigation?.lastObservedState?.accounts || snapshotAccounts || (await this.bot.store.section?.('accounts')) || (await this.bot.store.load()).accounts || []).filter(a => a && a.enabled !== false && a.cookieFile);
        if (!owns()) return { stale: true };
        const preSeededIds = accounts.map(a => a.id);
        const job = this.startAccountRefresh({ preSeededIds });
        if (typeof this._getVpnManager()?.acquireReadRoute === 'function') {
          void this.ensureEnabledAccountIpProbes(null, { bypassBackoff: true, maxAgeMs: 55_000, reason: 'manual_refresh' }).catch(() => {});
        }
        this.evaluateDashboardPolling();
        await this.readFreshDashboard().catch(err => this._logWarn('dashboard_read_failed', 'cycleControl.refresh', err));
        await this.refreshPanels(true).catch(err => this._logWarn('panel_refresh_failed', 'cycleControl.refresh', err));
        return { refreshing: Boolean(job), accountRefresh: Boolean(job), seeded: true };
      })().finally(() => {
        if (this.controlFlights.get(flightKey) === flightPromise) {
          this.controlFlights.delete(flightKey);
        }
      });
      flightPromise._stopGeneration = entryStopGeneration;
      this.controlFlights.set(flightKey, flightPromise);
      return flightPromise;
    }

    if (parsed.action === 'start') {
      if (entryStopGeneration !== (this.stopGeneration || 0)) {
        acknowledge('تم إلغاء بدء الدورة.', false).catch(err => this._logWarn('callback_ack_failed', 'cycleControl.start_cancelled', err));
        return { started: false, cancelled: true };
      }
      if (!owns()) return { stale: true };
      if (this.pendingStartCommand && this.pendingStartCommand.entryStopGeneration === entryStopGeneration) {
        acknowledge('جاري التجهيز...', false).catch(err => this._logWarn('callback_ack_failed', 'cycleControl.start_pending_dedup', err));
        return { admitted: true, preparing: true, deduplicated: true, commandId: this.pendingStartCommand.commandId || null };
      }
      const existingStart = this.activeStartFlight;
      if (existingStart && !existingStart.controller.signal.aborted && existingStart.startGeneration === (this.startGeneration || 0) && existingStart.stopGeneration === entryStopGeneration && !this.job) {
        acknowledge('جاري التجهيز...', false).catch(err => this._logWarn('callback_ack_failed', 'cycleControl.start_attach', err));
        const attachedFlight = existingStart.promise.finally(() => {
          if (this.controlFlights.get(flightKey) === attachedFlight) {
            this.controlFlights.delete(flightKey);
          }
        });
        attachedFlight._stopGeneration = entryStopGeneration;
        this.controlFlights.set(flightKey, attachedFlight);
        if (deferNav) {
          this.trackControlTask(attachedFlight);
          return { admitted: true, preparing: true };
        }
        return attachedFlight;
      }
      const taskId = crypto.randomUUID();
      const taskGeneration = ++this.controlTaskGeneration;
      const prepGen = ++this.preparingGeneration;
      this.isPreparing = true;
      this.evaluateDashboardPolling();

      acknowledge('جاري التجهيز...', false).catch(err => this._logWarn('callback_ack_failed', 'cycleControl.start_preparing', err));
      this.trackNavigationDelivery(
        this.refreshPanels(true).catch(err => this._logWarn('panel_refresh_failed', 'cycleControl.start_preparing', err))
      );

      const startController = new AbortController();
      this.pendingStartAbortController = startController;
      this.pendingStartAbortControllers ||= new Set();
      this.pendingStartAbortControllers.add(startController);

      const executeStart = async () => {
        let keepPreparing = false;
        try {
          if (taskGeneration !== this.controlTaskGeneration || entryStopGeneration !== (this.stopGeneration || 0) || prepGen !== this.preparingGeneration || startController.signal.aborted) {
            return { started: false, cancelled: true };
          }
          if (!owns()) return { stale: true };
          const res = typeof this.runnerStart === 'function'
            ? await this.runnerStart({ source: 'manual', id, value: parsed.value, taskId, taskGeneration, callbackPanel: latest, entryStopGeneration, preparingGeneration: prepGen, signal: startController.signal })
            : await this.begin('manual', id, parsed.value, { taskId, taskGeneration, entryStopGeneration, preparingGeneration: prepGen, panel: latest });

          if (entryStopGeneration !== (this.stopGeneration || 0) || startController.signal.aborted || res?.cancelled) {
            return { started: false, cancelled: true, ...(res?.commandId ? { commandId: res.commandId } : {}) };
          }

          keepPreparing = Boolean(
            res?.inFlight ||
            res?.outcome === 'outcome_unknown_in_flight' ||
            (res?.outcome === 'engine_unreachable' && res?.commandPersisted)
          );

          if (keepPreparing) {
            this.hydratePendingStartCommand({
              commandId: res?.commandId || null,
              chatId: id.chat,
              commandState: res?.commandState || 'unknown',
              prepGen,
              taskGeneration,
              entryStopGeneration,
              expiresAt: res?.expiresAt || null
            });
            const noticeTask = this.sendStartInFlightNotice(id, res)
              .catch(err => this._logWarn('cycle_start_in_flight_notice_failed', 'cycleControl.start', err));
            if (deferNav) this.trackControlTask(noticeTask);
            else await noticeTask;
          } else if (res?.outcome === 'already_running' || res?.alreadyRunning) {
            this.pendingStartCommand = null;
          } else if (!res?.started) {
            this.pendingStartCommand = null;
            if (!res?.cancelled) {
              const noticeTask = this.sendStartupFailureNotice(id, res)
                .catch(err => this._logWarn('cycle_start_rejected_notice_failed', 'cycleControl.start', err));
              if (deferNav) this.trackControlTask(noticeTask);
              else await noticeTask;
            }
          } else {
            this.pendingStartCommand = null;
          }
          return res;
        } finally {
          this.pendingStartAbortControllers?.delete(startController);
          if (this.pendingStartAbortController === startController) {
            this.pendingStartAbortController = null;
          }
          const ownedPrep = this.preparingGeneration === prepGen;
          if (ownedPrep && !keepPreparing) {
            this.isPreparing = false;
          }
          this.evaluateDashboardPolling();
          if (!this.destroyed && (ownedPrep || (entryStopGeneration === (this.stopGeneration || 0) && taskGeneration === this.controlTaskGeneration))) {
            if (deferNav) {
              const finalRefresh = Promise.resolve()
                .then(() => this.readFreshDashboard().catch(err => this._logWarn('dashboard_read_failed', 'cycleControl.start', err)))
                .then(() => this.refreshPanels(true).catch(err => this._logWarn('panel_refresh_failed', 'cycleControl.start', err)));
              this.trackControlTask(finalRefresh);
              this.trackNavigationDelivery(finalRefresh);
            } else {
              await this.readFreshDashboard().catch(err => this._logWarn('dashboard_read_failed', 'cycleControl.start', err));
              await this.refreshPanels(true).catch(err => this._logWarn('panel_refresh_failed', 'cycleControl.start', err));
            }
          }
        }
      };

      const flightPromise = executeStart().finally(() => {
        if (this.controlFlights.get(flightKey) === flightPromise) {
          this.controlFlights.delete(flightKey);
        }
      });
      flightPromise._stopGeneration = entryStopGeneration;
      this.controlFlights.set(flightKey, flightPromise);
      if (deferNav) {
        this.trackControlTask(flightPromise);
        return { admitted: true, preparing: true };
      }
      return flightPromise;
    }

    if (parsed.action === 'stop') {
      if (!owns()) return { stale: true };
      const flightPromise = (async () => {
        const wasPendingStart = Boolean(this.controlFlights?.has(`${id.chat}:start`) || this.pendingStartCommand || this.pendingStartAbortController || this.isPreparing || this.wasPendingStartAborted);
        this.controlFlights?.delete(`${id.chat}:start`);
        // Priority Stop: abort pending starts immediately and fence worker admission
        this.controlTaskGeneration = (this.controlTaskGeneration || 0) + 1;
        this.cancelPendingStarts();
        this.pendingStartAbortController?.abort();
        this.workerPool?.fenceAdmission();
        const activeStopGen = this.stopGeneration || 0;
        this.onCycleStop?.(null, id, { stopGeneration: activeStopGen });

        acknowledge('جاري الإيقاف...', true, { allowNotice: false }).catch(err => this._logWarn('callback_ack_failed', 'cycleControl.stop', err));
        const stopPromise = owns() ? this.stop(parsed.value, id, latest, { wasPendingStart, deferRefresh: deferNav, stopDispatched: true, stopGeneration: activeStopGen }) : Promise.resolve({ stale: true });
        const res = await stopPromise;
        if (res && (res.stopped !== undefined || res.stale)) return res;
        return { stopped: true, pendingStartAborted: wasPendingStart };
      })().finally(() => {
        if (this.controlFlights.get(flightKey) === flightPromise) {
          this.controlFlights.delete(flightKey);
        }
      });
      flightPromise._stopGeneration = entryStopGeneration;
      this.controlFlights.set(flightKey, flightPromise);
      return flightPromise;
    }
  }
  async stop(expectedToken, id, expectedPanel, options = {}) {
    if (id) {
      const root = this.bot.store.section ? await this.bot.store.section('telegramUi') : (await this.bot.store.load()).telegramUi;
      const current = this.currentPanel(id.chat, 'dashboard', root);
      if (!current || (expectedPanel && !this.samePanel(current, expectedPanel)) || (current.token !== expectedToken && current.stopToken !== expectedToken)) return { stale: true };
      expectedPanel ||= { ...current };
    }
    const chatKey = id?.chat != null ? String(id.chat) : '';
    const hasFlight = chatKey ? this.controlFlights?.has(`${chatKey}:start`) : Array.from(this.controlFlights?.keys() || []).some(k => k.endsWith(':start'));
    const wasPendingStart = Boolean(options?.wasPendingStart || hasFlight || this.pendingStartCommand || this.pendingStartAbortController || this.isPreparing || this.wasPendingStartAborted);
    this.wasPendingStartAborted = false;
    this.controlTaskGeneration = (this.controlTaskGeneration || 0) + 1;
    this.cancelPendingStarts();
    this.pendingStartAbortController?.abort();
    this.workerPool?.fenceAdmission();
    const activeStopGen = options?.stopGeneration ?? (this.stopGeneration || 0);
    if (!options?.stopDispatched) {
      this.onCycleStop?.(null, id, { stopGeneration: activeStopGen });
    }
    let accepted = false; let snapshot; let committedCycle;
    await this.bot.store.update(s => {
      accepted = false;
      snapshot = undefined;
      committedCycle = undefined;
      if (id) {
        const p = this.currentPanel(id.chat, 'dashboard', s.telegramUi);
        if (!this.samePanel(p, expectedPanel) || (p?.token !== expectedToken && p?.stopToken !== expectedToken)) return s;
      }
      this.cancelPendingStarts();
      if (s.cycle?.state === 'running') {
        s.cycle.state = 'stopping';
        committedCycle = structuredClone(s.cycle);
        snapshot = structuredClone(s.telegramUi.run);
        accepted = true;
      }
      return s;
    });
    if (this.fastNavigation && committedCycle) {
      this.fastNavigation.snapshot = { ...(this.fastNavigation.snapshot || {}), cycle: committedCycle };
    }
    if (this.normalizedPanelSnapshot && committedCycle) {
      this.normalizedPanelSnapshot = { ...this.normalizedPanelSnapshot, cycle: committedCycle };
    }
    this._invalidateSnapshotAfterAccountMutation();
    // Cancellation precedes panel teardown; Telegram I/O cannot hold dispatch.
    if (!options?.stopDispatched && (accepted || wasPendingStart) && snapshot) {
      this.onCycleStop?.(snapshot, id, { stopGeneration: activeStopGen });
    }
    if (!id) {
      if (this.ticker) { clearInterval(this.ticker); this.ticker = null; }
      this.stopTicker().catch(err => this._logError('stop_ticker_failed', 'stop', err));
    }
    if (options?.deferRefresh) {
      this.requestDashboardDelivery();
      const stopRefresh = this.refreshPanels(true).catch(err => this._logWarn('panel_refresh_failed', 'stop', err));
      this.trackControlTask(stopRefresh);
      this.trackNavigationDelivery(stopRefresh);
    } else {
      this.requestDashboardDelivery();
      await this.refreshPanels(true).catch(err => this._logWarn('panel_refresh_failed', 'stop', err));
    }
    if (!accepted && !wasPendingStart) return { stopped: false };
    return { stopped: true, pendingStartAborted: wasPendingStart };
  }

  async sendIsolationAlert({ account, reason, failures = 3, otherActiveCount = 0 }) {
    if (!account) return null;
    const username = account.username || account.label || account.id;
    let diagnosticReason = reason;
    if (account.status === 'محظور' || String(reason).includes('banned')) {
      diagnosticReason = ISOLATION_REASONS.BANNED;
    } else if (account.status === 'كابتشا' || String(reason).includes('captcha') || account.needsOwnerCaptcha) {
      diagnosticReason = ISOLATION_REASONS.CAPTCHA;
    } else if (String(reason).includes('cookie') || String(reason).includes('session')) {
      diagnosticReason = ISOLATION_REASONS.COOKIE_REJECTED;
    } else if (failures >= 3 || account.status === 'معزول (3 إخفاقات)') {
      diagnosticReason = ISOLATION_REASONS.STRIKES_EXCEEDED;
    }

    let incidentId = null;
    const configuredChats = Array.from(this.bot?.auth?.chats || []).map(String);
    let prevDelivered = new Set();
    let pendingChats = configuredChats.length > 0 ? [...configuredChats] : null;

    if (diagnosticReason === ISOLATION_REASONS.CAPTCHA) {
      incidentId = account.captchaIncidentId || `${account.id || username}_${account.captchaDetectedAt || 'current'}`;
      this.notifiedCaptchaIncidents ||= new Set();
      this.inFlightAlerts ||= new Set();

      // Suppress if already successfully notified to all chats or currently in-flight
      if (this.notifiedCaptchaIncidents.has(incidentId) || account.lastNotifiedCaptchaIncidentId === incidentId) {
        return null;
      }
      if (this.inFlightAlerts.has(incidentId)) {
        return null;
      }

      // Inspect the CURRENT persisted incident, not a stale account object passed by the runner.
      const latest = await this.bot?.store?.load?.();
      // Another callback may have acquired the incident while this awaited SQLite.
      // Recheck before claiming it; the check and add below have no await between them.
      if (this.inFlightAlerts.has(incidentId)) return null;
      const live = latest?.accounts?.find(a => a.id === account.id);
      if (live && live.captchaIncidentId !== incidentId) return null;
      // Never use deliveries from incident A to suppress a new incident B.
      if (live?.captchaDeliveredIncidentId === incidentId && Array.isArray(live.captchaDeliveredChats)) {
        prevDelivered = new Set(live.captchaDeliveredChats.map(String));
      } else if (!live && account.captchaDeliveredIncidentId === incidentId && Array.isArray(account.captchaDeliveredChats)) {
        prevDelivered = new Set(account.captchaDeliveredChats.map(String));
      }
      if (configuredChats.length > 0) {
        pendingChats = configuredChats.filter(c => !prevDelivered.has(c));
        if (pendingChats.length === 0) {
          this.notifiedCaptchaIncidents.add(incidentId);
          return null;
        }
      }

      this.inFlightAlerts.add(incidentId);
    }

    const message = buildIsolationMessage({ username, reason: diagnosticReason, otherActiveCount });
    // Keep incident in-flight until its confirmed receipts are durably stored.
    try {
    let notifyResult = null;
    let notifyError = null;

    const isCritical = diagnosticReason === ISOLATION_REASONS.CAPTCHA || diagnosticReason === ISOLATION_REASONS.BANNED;
    const alertCategory = diagnosticReason === ISOLATION_REASONS.CAPTCHA
      ? 'captcha'
      : diagnosticReason === ISOLATION_REASONS.BANNED
        ? 'banned'
        : diagnosticReason === ISOLATION_REASONS.COOKIE_REJECTED
          ? 'cookie_rejected'
          : 'strikes';
    const notificationKey = incidentId || `isolation:${account.id || username}:${diagnosticReason}`;
    try {
      if (this.notify) {
        notifyResult = await this.notify(message, {
          ...(pendingChats ? { targetChatIds: pendingChats } : {}),
          critical: isCritical,
          category: alertCategory,
          notificationKey
        });
      }
    } catch (err) {
      notifyError = err;
    }

    if (notifyError) {
      this._logError('isolation_alert_send_failed', 'sendIsolationAlert', notifyError, {
        accountId: account.id || null,
        reason: diagnosticReason,
        incidentId: incidentId || null
      });
      return null;
    }

    // Verify actual delivery success before marking state delivered!
    // Require verified Telegram Bot API response with ok:true and valid message_id per chat.
    const confirmedChatIds = [];
    if (Array.isArray(notifyResult)) {
      for (let i = 0; i < notifyResult.length; i++) {
        const item = notifyResult[i];
        if (item && item.status === 'fulfilled') {
          const val = item.value;
          const hasReceipt = val && typeof val === 'object' && (val.ok === true || val.message_id != null || val.result?.message_id != null);
          const messageId = val?.message_id ?? val?.result?.message_id;
          if (hasReceipt && (typeof messageId === 'number' || typeof messageId === 'string')) {
            const chatId = String(val.chat_id || val.result?.chat?.id || item.chat_id || (pendingChats && pendingChats[i]) || `chat_${i}`);
            confirmedChatIds.push(chatId);
          }
        }
      }
    } else if (notifyResult && typeof notifyResult === 'object') {
      const hasReceipt = (notifyResult.ok === true || notifyResult.message_id != null || notifyResult.result?.message_id != null);
      const messageId = notifyResult.message_id ?? notifyResult.result?.message_id;
      if (hasReceipt && (typeof messageId === 'number' || typeof messageId === 'string')) {
        const chatId = String(notifyResult.chat_id || notifyResult.result?.chat?.id || (pendingChats && pendingChats[0]) || 'default');
        confirmedChatIds.push(chatId);
      }
    }

    if (confirmedChatIds.length === 0) {
      return null; // Delivery was not acknowledged by Telegram API; do not mark as sent to allow retry
    }

    if (diagnosticReason === ISOLATION_REASONS.CAPTCHA && incidentId) {
      const newDelivered = Array.from(new Set([...prevDelivered, ...confirmedChatIds]));
      const allComplete = configuredChats.length > 0
        ? configuredChats.every(c => newDelivered.includes(c))
        : true;

      if (this.bot?.store?.update) {
        try {
          await this.bot.store.update(s => {
            const a = (s.accounts || []).find(acc => acc.id === account.id);
            // A newer security incident may have arrived while Telegram was responding.
            if (a && a.captchaIncidentId === incidentId) {
              const previous = a.captchaDeliveredIncidentId === incidentId && Array.isArray(a.captchaDeliveredChats)
                ? a.captchaDeliveredChats.map(String) : [];
              a.captchaDeliveredIncidentId = incidentId;
              a.captchaDeliveredChats = Array.from(new Set([...previous, ...confirmedChatIds]));
              a.lastCaptchaAlertAt = Date.now();
              // Production supplies the authorized chat list. A supplied one-chat
              // verifier in isolated tests may have no auth configuration.
              if ((configuredChats.length === 0 && a.captchaDeliveredChats.length > 0) ||
                  (configuredChats.length > 0 && configuredChats.every(c => a.captchaDeliveredChats.includes(c)))) {
                a.lastNotifiedCaptchaIncidentId = incidentId;
              }
            }
            return s;
          });
        } catch (err) {
          this._logError('captcha_delivery_receipt_persist_failed', 'sendIsolationAlert', err, {
            accountId: account.id || null,
            incidentId: incidentId || null
          });
        }
      }

      // Check persisted state before caching completion: do not silence incident B.
      const after = await this.bot?.store?.load?.();
      const current = after?.accounts?.find(a => a.id === account.id);
      if ((current?.captchaIncidentId === incidentId && current.lastNotifiedCaptchaIncidentId === incidentId) ||
          (!current && configuredChats.length === 0 && allComplete)) {
        this.notifiedCaptchaIncidents.add(incidentId);
      }
    }

    return message;
    } finally {
      if (incidentId) this.inFlightAlerts?.delete(incidentId);
    }
  }

  shouldNotifyStrike(strikeNumber) {
    return Number.isInteger(strikeNumber) && strikeNumber >= 3;
  }

  async notifyStrike({ account, strikeNumber, reason, otherActiveCount = 0 }) {
    if (!this.shouldNotifyStrike(strikeNumber)) {
      return { notified: false, suppressed: true, strikeNumber };
    }
    const message = await this.sendIsolationAlert({
      account,
      reason: reason || ISOLATION_REASONS.STRIKES_EXCEEDED,
      failures: strikeNumber,
      otherActiveCount
    });
    if (!message) {
      return { notified: false, suppressed: true, strikeNumber };
    }
    return { notified: true, message, strikeNumber };
  }

  async sendQueueStallAlert() {
    if (this.stallAlertSent) {
      return { notified: false, throttled: true };
    }
    const alertText = 'جميع الحسابات غير مؤهلة أو في فترة انتظار؛ توقفت الدورة وبقيت المنشورات في الانتظار.';
    if (!this.notify) {
      return { notified: false, suppressed: true, text: alertText };
    }
    const result = await this.notify(alertText);
    if (isNotifyResultSuppressed(result)) {
      return { notified: false, suppressed: true, text: alertText };
    }
    return { notified: true, text: alertText };
  }

  resetQueueStall() {
    this.stallAlertSent = false;
  }

  async handle409Conflict(error, { retryFn, maxRetries = 3, initialBackoffMs = 1000, sleepFn = (ms => new Promise(res => setTimeout(res, ms))) } = {}) {
    if (!isConflict409(error)) throw error;
    this.bot.logger?.error?.(JSON.stringify({ event: 'telegram_ui_conflict_detected', message: sanitizeError(error) }));
    if (typeof retryFn !== 'function') return { handled: true, retried: false };
    for (let attempt = 1; attempt <= maxRetries; attempt++) {
      const backoff = initialBackoffMs * Math.pow(2, attempt - 1);
      await sleepFn(backoff);
      try {
        const result = await retryFn();
        return { handled: true, retried: true, attempts: attempt, result };
      } catch (retryErr) {
        if (!isConflict409(retryErr) || attempt === maxRetries) throw retryErr;
      }
    }
  }
}
module.exports = {
  reservedActivationSlot,
  TelegramUi,
  formatRiyadhClock,
  MAX_ACTIVE_ACCOUNTS,
  ISOLATION_REASONS,
  CALLBACK_SCHEMA_VERSION,
  parseVersionedCallbackPayload,
  LEGACY_CALLBACK_MATRIX,
  LEGACY_CALLBACK_SUNSET_MS,
  isCaptchaStatus,
  formatIsolationReason,
  buildIsolationMessage,
  trackVpnRelease,
  awaitVpnRelease
};

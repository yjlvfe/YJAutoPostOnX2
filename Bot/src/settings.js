'use strict';

const VALID_PUBLISH_MODES = Object.freeze(['direct_x', 'owner_assisted', 'dry_run']);
const MIN_UI_INTERVAL_MS = 1000;
const MAX_UI_INTERVAL_MS = 60000;
const DEFAULT_UI_REFRESH_INTERVAL_MS = 1000;
const DEFAULT_NORMALIZED_DASHBOARD_INTERVAL_MS = 6000;
const DEFAULT_SETTINGS = Object.freeze({
  delayMs: 0,
  delayMinSeconds: 15,
  delayMaxSeconds: 30,
  dailyQuota: null,
  publishMode: 'direct_x',
  schedule: { enabled: false, hour: 9, minute: 0 },
  uiRefreshIntervalMs: DEFAULT_UI_REFRESH_INTERVAL_MS,
  normalizedDashboardIntervalMs: DEFAULT_NORMALIZED_DASHBOARD_INTERVAL_MS
});

function boundUiInterval(value, fallback) {
  if (value === undefined || value === null || value === '') return fallback;
  const num = Number(value);
  if (!Number.isFinite(num)) return fallback;
  return Math.min(MAX_UI_INTERVAL_MS, Math.max(MIN_UI_INTERVAL_MS, Math.round(num)));
}

function validateUiIntervalPatch(value, name) {
  if (value === undefined || value === null || value === '') return undefined;
  if (typeof value === 'boolean' || (typeof value !== 'number' && (typeof value !== 'string' || !value.trim()))) {
    throw new TypeError(`${name} must be a finite number`);
  }
  const num = Number(value);
  if (!Number.isFinite(num)) throw new TypeError(`${name} must be a finite number`);
  return Math.min(MAX_UI_INTERVAL_MS, Math.max(MIN_UI_INTERVAL_MS, Math.round(num)));
}

function normalizePublishMode(value, fallback = 'direct_x') {
  if (value === undefined || value === null || value === '') return fallback;
  const mode = String(value).trim().toLowerCase();
  if (!VALID_PUBLISH_MODES.includes(mode)) {
    throw new Error(`publishMode must be one of: ${VALID_PUBLISH_MODES.join(', ')}`);
  }
  return mode;
}

function normalizeSettings(settings = {}) {
  const base = { ...DEFAULT_SETTINGS, ...(settings || {}) };
  const publishMode = VALID_PUBLISH_MODES.includes(base.publishMode) ? base.publishMode : 'direct_x';
  return {
    ...base,
    ...normalizedRange(settings),
    publishMode,
    schedule: normalizeSchedule(settings?.schedule),
    uiRefreshIntervalMs: boundUiInterval(settings?.uiRefreshIntervalMs, DEFAULT_UI_REFRESH_INTERVAL_MS),
    normalizedDashboardIntervalMs: boundUiInterval(
      settings?.normalizedDashboardIntervalMs ?? settings?.uiRefreshIntervalMs,
      DEFAULT_NORMALIZED_DASHBOARD_INTERVAL_MS
    )
  };
}

function parseDuration(value) {
  if (typeof value !== 'string' || !/^\d{1,2}:\d{1,2}$/.test(value)) throw new Error('Duration must be M:S');
  const [minutes, seconds] = value.split(':').map(Number);
  if (minutes > 60 || seconds > 59 || (minutes === 60 && seconds !== 0)) throw new RangeError('Duration must be between 0:00 and 60:00');
  return minutes * 60 + seconds;
}

function formatDuration(value) {
  const seconds = integer(value, 'duration', { max: 3600 });
  return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')}`;
}

function normalizedRange(settings = {}) {
  const legacy = settings.delayMs === undefined ? null : Math.min(3600, Math.max(0, Math.ceil((Number(settings.delayMs) || 0) / 1000)));
  const min = integer(settings.delayMinSeconds ?? legacy ?? 15, 'delayMinSeconds', { max: 3600 });
  const max = integer(settings.delayMaxSeconds ?? legacy ?? 30, 'delayMaxSeconds', { max: 3600 });
  if (max < min) throw new RangeError('delayMaxSeconds must be greater than or equal to delayMinSeconds');
  return { delayMinSeconds: min, delayMaxSeconds: max };
}

function integer(value, name, { min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
  const number = Number(value);
  if ((typeof value !== 'number' && (typeof value !== 'string' || !/^\d+$/.test(value))) || !Number.isSafeInteger(number) || number < min || number > max) throw new Error(`${name} must be an integer between ${min} and ${max}`);
  return number;
}

function normalizeSchedule(schedule = {}) {
  return {
    enabled: schedule.enabled === true,
    hour: integer(schedule.hour ?? 9, 'schedule hour', { min: 0, max: 23 }),
    minute: integer(schedule.minute ?? 0, 'schedule minute', { min: 0, max: 59 })
  };
}

class SettingsManager {
  constructor(store, { onChange } = {}) {
    if (!store) throw new TypeError('SettingsManager requires a store');
    this.store = store;
    this.onChange = typeof onChange === 'function' ? onChange : null;
    this._mutationListeners = new Set();
    this._storeUnsubscribe = null;
    this._inUpdateDepth = 0;
    this._storeNotifiedInUpdate = false;
  }

  _emitMutation(settings, reason = 'mutation') {
    const normalized = normalizeSettings(settings || {});
    this.cache = structuredClone(normalized);
    for (const listener of [...this._mutationListeners]) {
      try { listener(structuredClone(normalized), { reason }); } catch {}
    }
  }

  onMutation(listener, { emitInitial = false } = {}) {
    if (typeof listener !== 'function') throw new TypeError('SettingsManager.onMutation requires a listener function');
    this._mutationListeners.add(listener);
    if (!this._storeUnsubscribe && typeof this.store?.onMutation === 'function') {
      this._storeUnsubscribe = this.store.onMutation(state => {
        if (this._inUpdateDepth > 0) this._storeNotifiedInUpdate = true;
        this._emitMutation(state?.settings || {}, 'mutation');
      });
    }
    if (emitInitial) {
      Promise.resolve().then(() => this.get()).then(settings => {
        if (this._mutationListeners.has(listener)) {
          this.cache = structuredClone(settings);
          try { listener(structuredClone(settings), { reason: 'initial' }); } catch {}
        }
      }).catch(() => {});
    }
    return () => {
      this._mutationListeners.delete(listener);
      if (this._mutationListeners.size === 0 && this._storeUnsubscribe) {
        try { this._storeUnsubscribe(); } catch {}
        this._storeUnsubscribe = null;
      }
    };
  }

  close() {
    if (this._storeUnsubscribe) {
      try { this._storeUnsubscribe(); } catch {}
      this._storeUnsubscribe = null;
    }
    this._mutationListeners.clear();
  }

  async get() {
    return normalizeSettings(this.store.section ? await this.store.section('settings') : (await this.store.load()).settings);
  }

  async update(patch = {}) {
    this._inUpdateDepth += 1;
    this._storeNotifiedInUpdate = false;
    try {
      const state = await this.store.update(state => {
        const current = normalizeSettings(state.settings);
        const legacyMs = patch.delayMs === undefined ? current.delayMs : integer(patch.delayMs, 'delayMs', { max: 3600000 });
        const legacySeconds = patch.delayMs === undefined ? null : Math.ceil(legacyMs / 1000);
        const range = normalizedRange({
          delayMinSeconds: patch.delayMinSeconds ?? legacySeconds ?? current.delayMinSeconds,
          delayMaxSeconds: patch.delayMaxSeconds ?? legacySeconds ?? current.delayMaxSeconds
        });
        const publishMode = patch.publishMode === undefined || patch.publishMode === null || patch.publishMode === ''
          ? current.publishMode
          : normalizePublishMode(patch.publishMode, current.publishMode);
        const nextUiRefreshInterval = validateUiIntervalPatch(patch.uiRefreshIntervalMs, 'uiRefreshIntervalMs');
        const nextNormalizedInterval = validateUiIntervalPatch(patch.normalizedDashboardIntervalMs, 'normalizedDashboardIntervalMs');
        const uiRefreshIntervalMs = nextUiRefreshInterval ?? current.uiRefreshIntervalMs;
        const normalizedDashboardIntervalMs = nextNormalizedInterval ?? (
          nextUiRefreshInterval !== undefined && patch.normalizedDashboardIntervalMs === undefined && state.settings?.normalizedDashboardIntervalMs === undefined
            ? nextUiRefreshInterval
            : current.normalizedDashboardIntervalMs
        );
        state.settings = {
          delayMs: legacyMs,
          ...range,
          dailyQuota: patch.dailyQuota === undefined || patch.dailyQuota === null || patch.dailyQuota === '' ? current.dailyQuota : integer(patch.dailyQuota, 'dailyQuota', { min: 1 }),
          publishMode,
          scheduleRevision: patch.schedule ? require('node:crypto').randomUUID() : (current.scheduleRevision || 0),
          schedule: normalizeSchedule({ ...current.schedule, ...(patch.schedule || {}) }),
          uiRefreshIntervalMs,
          normalizedDashboardIntervalMs
        };
        return state;
      });
      const snapshot = normalizeSettings(state.settings);
      if (!this._storeNotifiedInUpdate) {
        this._emitMutation(snapshot);
      }
      if (this.onChange) await this.onChange(structuredClone(snapshot));
      return structuredClone(snapshot);
    } finally {
      this._inUpdateDepth = Math.max(0, this._inUpdateDepth - 1);
      if (this._inUpdateDepth === 0) this._storeNotifiedInUpdate = false;
    }
  }

  async updateSettings(patch = {}) { return this.update(patch); }
  async setPublishMode(publishMode) { return this.update({ publishMode }); }
  async setDelay(value) { return this.update({ delayMs: value }); }
  async setDelayRange({ minSeconds, maxSeconds }) {
    if (minSeconds === undefined || maxSeconds === undefined || minSeconds === null || maxSeconds === null) throw new Error('Both delay bounds are required');
    return this.update({ delayMinSeconds: minSeconds, delayMaxSeconds: maxSeconds });
  }
  async setQuota(value) { return this.update({ dailyQuota: value }); }
  async setSchedule(schedule) { return this.update({ schedule }); }
  async setUiIntervals({ uiRefreshIntervalMs, normalizedDashboardIntervalMs } = {}) {
    const patch = {};
    if (uiRefreshIntervalMs !== undefined) patch.uiRefreshIntervalMs = uiRefreshIntervalMs;
    if (normalizedDashboardIntervalMs !== undefined) patch.normalizedDashboardIntervalMs = normalizedDashboardIntervalMs;
    return this.update(patch);
  }
}

function formatReport({ status, accounts = [], settings } = {}) {
  const lines = [
    'تقرير التشغيل',
    `الدورة: ${{ running: 'تعمل', stopping: 'جارٍ الإيقاف', stopped: 'متوقفة', failed: 'تعذّر التشغيل' }[status?.cycleState] || 'متوقفة'}`,
    `الطابور: ${status?.queueLength ?? 0}`,
    `ناجحة: ${status?.counts?.successful ?? ((status?.counts?.published ?? 0) + (status?.counts?.done ?? 0))}`,
    `فاشلة: ${status?.counts?.failed ?? 0}`,
    `الحسابات: ${accounts.length}`,
    ...(status?.operational?.vpnAccounts ? [`VPN: ${status.operational.vpnAccounts.filter(entry => entry.healthy).length}/${status.operational.vpnAccounts.length} اتصالات سليمة`] : []),
    `التأخير: ${formatDuration(settings?.delayMinSeconds ?? 15)} – ${formatDuration(settings?.delayMaxSeconds ?? 30)} (الحد الآمن الفعلي 0:15)`,
    `الحصة اليومية: ${settings?.dailyQuota ?? 'غير محددة'}`,
    `الجدولة: ${settings?.schedule?.enabled ? `${settings.schedule.hour}:${String(settings.schedule.minute).padStart(2, '0')}` : 'متوقفة'}`
  ];
  return lines.join('\n');
}

module.exports = {
  SettingsManager,
  DEFAULT_SETTINGS,
  VALID_PUBLISH_MODES,
  MIN_UI_INTERVAL_MS,
  MAX_UI_INTERVAL_MS,
  DEFAULT_UI_REFRESH_INTERVAL_MS,
  DEFAULT_NORMALIZED_DASHBOARD_INTERVAL_MS,
  boundUiInterval,
  normalizePublishMode,
  normalizeSettings,
  normalizeSchedule,
  normalizedRange,
  parseDuration,
  formatDuration,
  formatReport
};

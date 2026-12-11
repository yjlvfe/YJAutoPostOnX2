'use strict';

const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const crypto = require('node:crypto');
const { logStructured, sanitizeError, extractErrorCode } = require('./structuredLogger');

const DEFAULT_TEMPLATE_PATH = path.resolve(__dirname, '..', 'templates', 'ar.json');
const MAX_TEMPLATE_BYTES = 256 * 1024;
const MAX_TEMPLATE_STRING_LEN = 500;
const SUPPORTED_SCHEMA_VERSION = 1;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const UNSAFE_CONTENT_RE = /(?:\0|<\s*script\b|javascript:|on(?:error|load|click|mouseover)\s*=|\$\{)/i;

const DEFAULT_AR_TEMPLATES = deepFreeze({
  schemaVersion: 1,
  locale: 'ar',
  updatedAt: '2026-11-16T00:00:00Z',
  dashboard: {
    caption: 'لوحة التحكم والتشغيل',
    headers: ['القيمة', 'البند'],
    states: {
      stopped: 'متوقف',
      stopping: 'جاري الإيقاف',
      running: 'يعمل منذ ({elapsed})',
      preparing: 'جاري تجهيز الحسابات'
    },
    labels: {
      status: 'حالة العمل',
      queueTotal: 'المنشورات في الطابور',
      todaySuccess: 'نجاح اليوم',
      todayFailed: 'فشل إرسال مؤكد اليوم',
      todayPreDispatchRetries: 'محاولات قبل الإرسال/إعادة المحاولة اليوم',
      failed: 'المحاولات الفاشلة',
      succeeded: 'المنشورات الناجحة',
      activeAccounts: 'الحسابات الفعالة',
      nextPost: 'المنشور التالي بعد',
      estimatedFinish: 'الوقت المتوقع للانتهاء'
    },
    values: {
      unavailable: 'غير متاح',
      publishingNow: 'جاري النشر الآن... ({seconds} ث)',
      missingNumber: '--',
      activeAccountsFormat: '{active}/{max}'
    },
    buttons: {
      start: '🟢 تشغيل',
      stop: '🔴 إيقاف',
      refresh: '🔄 تحديث',
      refreshing: '⏳ جاري التحديث'
    }
  },
  accountTable: {
    caption: 'إدارة الحسابات المفعلة',
    headers: ['#', 'الحساب (@)', 'الكوتا', 'Exit IP', 'الحالة'],
    emptyMessage: 'لا توجد حسابات مضافة.',
    unverifiedUsername: 'غير متحقق',
    statuses: {
      banned: 'محظور',
      captcha: 'كابتشا',
      disabled: 'غير مفعل',
      enabled: 'مفعل',
      refreshing: 'جاري التحديث'
    }
  },
  notices: {
    stalePanel: 'هذا الزر قديم. افتح {label} لعرض التحكم الحالي.',
    staleRefreshButton: '🔄 تحديث اللوحة',
    unknownCallback: 'هذا الزر قديم. اختر من القائمة الحالية.',
    incompatibleCallback: 'هذا الزر غير متوافق مع الإصدار الحالي. اضغط تحديث لعرض اللوحة الحالية.',
    defaultPanelLabel: 'بدء العمل',
    accountsPanelLabel: 'الحسابات',
    busyChecks: 'الفحوص مشغولة حالياً؛ حاول مجدداً بعد اكتمال الفحوص الحالية.',
    preparingToast: 'جاري التجهيز...',
    refreshingToast: 'جاري التحديث...',
    stoppingToast: 'جاري الإيقاف...',
    startCancelled: 'تم إلغاء بدء الدورة.',
    actionFailed: 'تعذر تنفيذ الإجراء. لم يبدأ النشر. حاول مجدداً أو اضغط رجوع.'
  },
  menus: {
    main: 'القائمة الرئيسية',
    settings: 'الإعدادات',
    accountsBrowse: 'اختر الحساب لعرض إعداداته:',
    accountsToggle: 'اختر الحسابات التي تريد تفعيلها (الحد الأقصى 5):',
    accountsEmpty: 'لا توجد حسابات مسجلة في النظام حتى الآن. أرسل ملف Cookies بصيغة TXT/JSON لإضافة الحساب بعد التأكيد.',
    exportEmpty: 'لا توجد روابط منشورات مؤكدة مسجلة لليوم حتى الآن.'
  }
});

function deepFreeze(value) {
  if (!value || typeof value !== 'object') return value;
  Object.freeze(value);
  for (const key of Object.keys(value)) {
    deepFreeze(value[key]);
  }
  return value;
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function assertNoForbiddenKeys(obj, seen = new Set()) {
  if (!obj || typeof obj !== 'object') return;
  if (seen.has(obj)) throw Object.assign(new Error('Cyclic template structure'), { code: 'TEMPLATE_SCHEMA_INVALID' });
  seen.add(obj);
  if (Array.isArray(obj)) {
    for (const item of obj) assertNoForbiddenKeys(item, seen);
    return;
  }
  for (const key of Object.keys(obj)) {
    if (FORBIDDEN_KEYS.has(key)) {
      throw Object.assign(new Error(`Forbidden key in template: ${key}`), { code: 'TEMPLATE_FORBIDDEN_KEY' });
    }
    assertNoForbiddenKeys(obj[key], seen);
  }
}

function assertSafeString(value, fieldPath, { requiredTokens = [] } = {}) {
  if (typeof value !== 'string' || !value.trim()) {
    throw Object.assign(new Error(`Template field ${fieldPath} must be a non-empty string`), { code: 'TEMPLATE_SCHEMA_INVALID' });
  }
  if (value.length > MAX_TEMPLATE_STRING_LEN) {
    throw Object.assign(new Error(`Template field ${fieldPath} exceeds max length ${MAX_TEMPLATE_STRING_LEN}`), { code: 'TEMPLATE_SCHEMA_INVALID' });
  }
  if (UNSAFE_CONTENT_RE.test(value)) {
    throw Object.assign(new Error(`Template field ${fieldPath} contains unsafe content`), { code: 'TEMPLATE_UNSAFE_CONTENT' });
  }
  for (const token of requiredTokens) {
    if (!value.includes(token)) {
      throw Object.assign(new Error(`Template field ${fieldPath} missing required placeholder ${token}`), { code: 'TEMPLATE_SCHEMA_INVALID' });
    }
  }
  return value;
}

function assertStringArray(arr, expectedLen, fieldPath) {
  if (!Array.isArray(arr) || arr.length !== expectedLen) {
    throw Object.assign(new Error(`Template field ${fieldPath} must be an array of length ${expectedLen}`), { code: 'TEMPLATE_SCHEMA_INVALID' });
  }
  return arr.map((item, idx) => assertSafeString(item, `${fieldPath}[${idx}]`));
}

/**
 * Validates raw parsed template JSON strictly without executing any code.
 */
function validateTemplateSchema(raw) {
  if (!isPlainObject(raw)) {
    throw Object.assign(new Error('Template root must be a plain JSON object'), { code: 'TEMPLATE_SCHEMA_INVALID' });
  }
  assertNoForbiddenKeys(raw);

  if (raw.schemaVersion !== SUPPORTED_SCHEMA_VERSION) {
    throw Object.assign(
      new Error(`Unsupported template schemaVersion: ${String(raw.schemaVersion)}`),
      { code: 'TEMPLATE_VERSION_MISMATCH' }
    );
  }
  const locale = assertSafeString(raw.locale, 'locale');
  const updatedAt = raw.updatedAt == null ? '' : assertSafeString(raw.updatedAt, 'updatedAt');

  const allowedTopKeys = new Set(['schemaVersion', 'locale', 'updatedAt', 'dashboard', 'accountTable', 'notices', 'menus']);
  for (const key of Object.keys(raw)) {
    if (!allowedTopKeys.has(key)) {
      throw Object.assign(new Error(`Unexpected top-level template key: ${key}`), { code: 'TEMPLATE_SCHEMA_INVALID' });
    }
  }

  const d = raw.dashboard;
  if (!isPlainObject(d) || !isPlainObject(d.states) || !isPlainObject(d.labels) || !isPlainObject(d.values) || !isPlainObject(d.buttons)) {
    throw Object.assign(new Error('Template dashboard section is invalid'), { code: 'TEMPLATE_SCHEMA_INVALID' });
  }
  const validatedDashboard = {
    caption: assertSafeString(d.caption, 'dashboard.caption'),
    headers: assertStringArray(d.headers, 2, 'dashboard.headers'),
    states: {
      stopped: assertSafeString(d.states.stopped, 'dashboard.states.stopped'),
      stopping: assertSafeString(d.states.stopping, 'dashboard.states.stopping'),
      running: assertSafeString(d.states.running, 'dashboard.states.running', { requiredTokens: ['{elapsed}'] }),
      preparing: assertSafeString(d.states.preparing, 'dashboard.states.preparing')
    },
    labels: {
      status: assertSafeString(d.labels.status, 'dashboard.labels.status'),
      queueTotal: assertSafeString(d.labels.queueTotal, 'dashboard.labels.queueTotal'),
      todaySuccess: assertSafeString(d.labels.todaySuccess, 'dashboard.labels.todaySuccess'),
      todayFailed: assertSafeString(d.labels.todayFailed, 'dashboard.labels.todayFailed'),
      todayPreDispatchRetries: assertSafeString(d.labels.todayPreDispatchRetries, 'dashboard.labels.todayPreDispatchRetries'),
      failed: assertSafeString(d.labels.failed, 'dashboard.labels.failed'),
      succeeded: assertSafeString(d.labels.succeeded, 'dashboard.labels.succeeded'),
      activeAccounts: assertSafeString(d.labels.activeAccounts, 'dashboard.labels.activeAccounts'),
      nextPost: assertSafeString(d.labels.nextPost, 'dashboard.labels.nextPost'),
      estimatedFinish: assertSafeString(d.labels.estimatedFinish, 'dashboard.labels.estimatedFinish')
    },
    values: {
      unavailable: assertSafeString(d.values.unavailable, 'dashboard.values.unavailable'),
      publishingNow: assertSafeString(d.values.publishingNow, 'dashboard.values.publishingNow', { requiredTokens: ['{seconds}'] }),
      missingNumber: assertSafeString(d.values.missingNumber, 'dashboard.values.missingNumber'),
      activeAccountsFormat: assertSafeString(d.values.activeAccountsFormat, 'dashboard.values.activeAccountsFormat', { requiredTokens: ['{active}', '{max}'] })
    },
    buttons: {
      start: assertSafeString(d.buttons.start, 'dashboard.buttons.start'),
      stop: assertSafeString(d.buttons.stop, 'dashboard.buttons.stop'),
      refresh: assertSafeString(d.buttons.refresh, 'dashboard.buttons.refresh'),
      refreshing: assertSafeString(d.buttons.refreshing, 'dashboard.buttons.refreshing')
    }
  };

  const at = raw.accountTable;
  if (!isPlainObject(at) || !isPlainObject(at.statuses)) {
    throw Object.assign(new Error('Template accountTable section is invalid'), { code: 'TEMPLATE_SCHEMA_INVALID' });
  }
  const validatedAccountTable = {
    caption: assertSafeString(at.caption, 'accountTable.caption'),
    headers: assertStringArray(at.headers, 5, 'accountTable.headers'),
    emptyMessage: assertSafeString(at.emptyMessage, 'accountTable.emptyMessage'),
    unverifiedUsername: assertSafeString(at.unverifiedUsername, 'accountTable.unverifiedUsername'),
    statuses: {
      banned: assertSafeString(at.statuses.banned, 'accountTable.statuses.banned'),
      captcha: assertSafeString(at.statuses.captcha, 'accountTable.statuses.captcha'),
      disabled: assertSafeString(at.statuses.disabled, 'accountTable.statuses.disabled'),
      enabled: assertSafeString(at.statuses.enabled, 'accountTable.statuses.enabled'),
      refreshing: assertSafeString(at.statuses.refreshing, 'accountTable.statuses.refreshing')
    }
  };

  const n = raw.notices;
  if (!isPlainObject(n)) {
    throw Object.assign(new Error('Template notices section is invalid'), { code: 'TEMPLATE_SCHEMA_INVALID' });
  }
  const validatedNotices = {
    stalePanel: assertSafeString(n.stalePanel, 'notices.stalePanel', { requiredTokens: ['{label}'] }),
    staleRefreshButton: assertSafeString(n.staleRefreshButton, 'notices.staleRefreshButton'),
    unknownCallback: assertSafeString(n.unknownCallback, 'notices.unknownCallback'),
    incompatibleCallback: assertSafeString(n.incompatibleCallback, 'notices.incompatibleCallback'),
    defaultPanelLabel: assertSafeString(n.defaultPanelLabel, 'notices.defaultPanelLabel'),
    accountsPanelLabel: assertSafeString(n.accountsPanelLabel, 'notices.accountsPanelLabel'),
    busyChecks: assertSafeString(n.busyChecks, 'notices.busyChecks'),
    preparingToast: assertSafeString(n.preparingToast, 'notices.preparingToast'),
    refreshingToast: assertSafeString(n.refreshingToast, 'notices.refreshingToast'),
    stoppingToast: assertSafeString(n.stoppingToast, 'notices.stoppingToast'),
    startCancelled: assertSafeString(n.startCancelled, 'notices.startCancelled'),
    actionFailed: assertSafeString(n.actionFailed, 'notices.actionFailed')
  };

  const m = raw.menus;
  if (!isPlainObject(m)) {
    throw Object.assign(new Error('Template menus section is invalid'), { code: 'TEMPLATE_SCHEMA_INVALID' });
  }
  const validatedMenus = {
    main: assertSafeString(m.main, 'menus.main'),
    settings: assertSafeString(m.settings, 'menus.settings'),
    accountsBrowse: assertSafeString(m.accountsBrowse, 'menus.accountsBrowse'),
    accountsToggle: assertSafeString(m.accountsToggle, 'menus.accountsToggle'),
    accountsEmpty: assertSafeString(m.accountsEmpty, 'menus.accountsEmpty'),
    exportEmpty: assertSafeString(m.exportEmpty, 'menus.exportEmpty')
  };

  return {
    schemaVersion: SUPPORTED_SCHEMA_VERSION,
    locale,
    ...(updatedAt ? { updatedAt } : {}),
    dashboard: validatedDashboard,
    accountTable: validatedAccountTable,
    notices: validatedNotices,
    menus: validatedMenus
  };
}

function formatTemplate(templateStr, vars = {}) {
  return String(templateStr || '').replace(/\{([A-Za-z0-9_]+)\}/g, (match, key) => (
    Object.hasOwn(vars, key) && vars[key] !== undefined && vars[key] !== null ? String(vars[key]) : match
  ));
}

function parseTemplateText(rawText) {
  if (typeof rawText !== 'string' || !rawText.trim()) {
    throw Object.assign(new Error('Template file is empty'), { code: 'TEMPLATE_EMPTY' });
  }
  if (Buffer.byteLength(rawText, 'utf8') > MAX_TEMPLATE_BYTES) {
    throw Object.assign(new Error('Template file exceeds max size'), { code: 'TEMPLATE_TOO_LARGE' });
  }
  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    throw Object.assign(new Error('Template file is not valid JSON'), { code: 'TEMPLATE_JSON_INVALID', cause: err });
  }
  const validated = validateTemplateSchema(parsed);
  const hash = crypto.createHash('sha256').update(rawText, 'utf8').digest('hex');
  return { templates: deepFreeze(validated), hash };
}

function resolveDefaultTemplatePath() {
  const configured = typeof process.env.BOT_TEMPLATE_PATH === 'string' ? process.env.BOT_TEMPLATE_PATH.trim() : '';
  return configured ? path.resolve(configured) : DEFAULT_TEMPLATE_PATH;
}

class TemplateRegistry {
  constructor({ filePath = resolveDefaultTemplatePath(), logger = null, initialTemplates = DEFAULT_AR_TEMPLATES } = {}) {
    this.filePath = path.resolve(filePath);
    this.logger = logger;
    this._current = deepFreeze(validateTemplateSchema(structuredClone(initialTemplates)));
    this._hash = crypto.createHash('sha256').update(JSON.stringify(this._current)).digest('hex');
    this._version = 1;
    this._listeners = new Set();
    this._reloadFlight = null;
    this._reloadQueued = false;
    this._watcher = null;
    this._debounceTimer = null;
    this._sighupHandler = null;
    this._closed = false;
    this._lastError = null;
    this._loadInitialSync();
  }

  _loadInitialSync() {
    try {
      const stat = fs.statSync(this.filePath);
      if (stat.size > MAX_TEMPLATE_BYTES) {
        throw Object.assign(new Error('Template file exceeds max size'), { code: 'TEMPLATE_TOO_LARGE' });
      }
      const rawText = fs.readFileSync(this.filePath, 'utf8');
      const { templates, hash } = parseTemplateText(rawText);
      this._current = templates;
      this._hash = hash;
      this._lastError = null;
    } catch (err) {
      this._lastError = { code: extractErrorCode(err) || 'TEMPLATE_LOAD_FAILED', message: sanitizeError(err) };
      if (err?.code !== 'ENOENT') {
        logStructured(this.logger, {
          level: 'warn',
          component: 'template_registry',
          event: 'template_initial_load_fallback',
          operation: 'loadInitialSync',
          result: 'fallback',
          errorCode: this._lastError.code,
          sanitizedError: this._lastError.message
        });
      }
    }
  }

  getTemplates() {
    return this._current;
  }

  get(dotPath, fallback = '') {
    const parts = String(dotPath || '').split('.').filter(Boolean);
    let node = this._current;
    for (const part of parts) {
      if (!node || typeof node !== 'object' || !Object.hasOwn(node, part)) return fallback;
      node = node[part];
    }
    return node == null ? fallback : node;
  }

  format(dotPath, vars = {}, fallback = '') {
    const tpl = this.get(dotPath, fallback);
    if (typeof tpl !== 'string') return fallback;
    return formatTemplate(tpl, vars);
  }

  get version() {
    return this._version;
  }

  get hash() {
    return this._hash;
  }

  get lastError() {
    return this._lastError;
  }

  onReload(listener) {
    if (typeof listener !== 'function') throw new TypeError('onReload listener must be a function');
    this._listeners.add(listener);
    return () => this._listeners.delete(listener);
  }

  async reloadTemplates() {
    if (this._closed) {
      return { ok: false, reloaded: false, fallbackUsed: true, version: this._version, errorCode: 'TEMPLATE_REGISTRY_CLOSED' };
    }
    if (this._reloadFlight) {
      this._reloadQueued = true;
      return this._reloadFlight;
    }
    const runReload = async () => {
      let lastResult;
      do {
        this._reloadQueued = false;
        lastResult = await this._performReload();
      } while (this._reloadQueued && !this._closed);
      return lastResult;
    };
    this._reloadFlight = runReload().finally(() => {
      this._reloadFlight = null;
    });
    return this._reloadFlight;
  }

  async _performReload() {
    try {
      const stat = await fsp.stat(this.filePath);
      if (stat.size > MAX_TEMPLATE_BYTES) {
        throw Object.assign(new Error('Template file exceeds max size'), { code: 'TEMPLATE_TOO_LARGE' });
      }
      const rawText = await fsp.readFile(this.filePath, 'utf8');
      const { templates, hash } = parseTemplateText(rawText);
      if (hash === this._hash) {
        this._lastError = null;
        return { ok: true, reloaded: false, changed: false, version: this._version, hash: this._hash };
      }
      this._current = templates;
      this._hash = hash;
      this._version += 1;
      this._lastError = null;
      logStructured(this.logger, {
        level: 'info',
        component: 'template_registry',
        event: 'templates_reloaded',
        operation: 'reloadTemplates',
        result: 'applied',
        details: { version: this._version, hash: this._hash.slice(0, 12) }
      });
      const snapshot = { templates: this._current, version: this._version, hash: this._hash };
      for (const listener of [...this._listeners]) {
        try {
          await listener(snapshot);
        } catch (listenerErr) {
          logStructured(this.logger, {
            level: 'warn',
            component: 'template_registry',
            event: 'template_reload_listener_failed',
            operation: 'onReload',
            result: 'failed',
            errorCode: extractErrorCode(listenerErr),
            sanitizedError: sanitizeError(listenerErr)
          });
        }
      }
      return { ok: true, reloaded: true, changed: true, version: this._version, hash: this._hash };
    } catch (err) {
      const code = extractErrorCode(err) || err?.code || 'TEMPLATE_RELOAD_FAILED';
      const sanitized = sanitizeError(err);
      this._lastError = { code, message: sanitized };
      logStructured(this.logger, {
        level: 'error',
        component: 'template_registry',
        event: 'template_reload_rejected',
        operation: 'reloadTemplates',
        result: 'fallback_kept',
        errorCode: code,
        sanitizedError: sanitized,
        details: { version: this._version, hash: this._hash.slice(0, 12) }
      });
      return {
        ok: false,
        reloaded: false,
        changed: false,
        fallbackUsed: true,
        version: this._version,
        hash: this._hash,
        errorCode: code,
        error: sanitized
      };
    }
  }

  startWatch({ watchFile = true, sighup = true, debounceMs = 150 } = {}) {
    if (this._closed) return;
    const boundedDebounce = Math.max(20, Math.min(5000, Number(debounceMs) || 150));
    const scheduleReload = () => {
      if (this._closed) return;
      if (this._debounceTimer) clearTimeout(this._debounceTimer);
      this._debounceTimer = setTimeout(() => {
        this._debounceTimer = null;
        if (!this._closed) void this.reloadTemplates();
      }, boundedDebounce);
      this._debounceTimer.unref?.();
    };

    if (watchFile && !this._watcher) {
      const dir = path.dirname(this.filePath);
      const base = path.basename(this.filePath);
      try {
        if (fs.existsSync(dir)) {
          this._watcher = fs.watch(dir, { persistent: false }, (_eventType, filename) => {
            if (!filename || String(filename) === base) {
              scheduleReload();
            }
          });
          this._watcher.on?.('error', err => {
            logStructured(this.logger, {
              level: 'warn',
              component: 'template_registry',
              event: 'template_watch_error',
              operation: 'watch',
              result: 'suppressed',
              errorCode: extractErrorCode(err),
              sanitizedError: sanitizeError(err)
            });
          });
        }
      } catch (err) {
        logStructured(this.logger, {
          level: 'warn',
          component: 'template_registry',
          event: 'template_watch_start_failed',
          operation: 'startWatch',
          result: 'suppressed',
          errorCode: extractErrorCode(err),
          sanitizedError: sanitizeError(err)
        });
      }
    }

    if (sighup && !this._sighupHandler) {
      this._sighupHandler = () => {
        if (!this._closed) void this.reloadTemplates();
      };
      process.on('SIGHUP', this._sighupHandler);
    }
  }

  async close() {
    this._closed = true;
    if (this._debounceTimer) {
      clearTimeout(this._debounceTimer);
      this._debounceTimer = null;
    }
    if (this._watcher) {
      try { this._watcher.close(); } catch {}
      this._watcher = null;
    }
    if (this._sighupHandler) {
      process.removeListener('SIGHUP', this._sighupHandler);
      this._sighupHandler = null;
    }
    if (this._reloadFlight) {
      await this._reloadFlight.catch(() => {});
    }
    this._listeners.clear();
  }
}

let defaultRegistry = null;
function getDefaultTemplateRegistry() {
  const targetPath = resolveDefaultTemplatePath();
  if (!defaultRegistry || defaultRegistry.filePath !== targetPath) {
    defaultRegistry = new TemplateRegistry({ filePath: targetPath });
  }
  return defaultRegistry;
}

module.exports = {
  TemplateRegistry,
  getDefaultTemplateRegistry,
  resolveDefaultTemplatePath,
  validateTemplateSchema,
  formatTemplate,
  DEFAULT_TEMPLATE_PATH,
  DEFAULT_AR_TEMPLATES,
  SUPPORTED_SCHEMA_VERSION
};

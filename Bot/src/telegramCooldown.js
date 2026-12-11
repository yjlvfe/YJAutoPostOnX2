'use strict';

const fs = require('node:fs');
const { randomUUID } = require('node:crypto');
const { logStructured } = require('./structuredLogger');
const READ_METHODS = new Set(['getUpdates', 'getMe', 'getFile']);
const UNKNOWN_SCOPE_CAP_MS = 60_000;

function normalizeMethod(method) {
  if (method === 'sendRichMessage') return 'sendMessage';
  return typeof method === 'string' && method ? method : 'unknown';
}

function extractBotId(token) {
  if (typeof token !== 'string') return null;
  const match = /^(\d+):/.exec(token);
  return match ? match[1] : null;
}

// Request identity belongs to the caller, never to Telegram's error envelope.
// Keep payloads, URLs, credentials and document contents out of this evidence.
async function observeRequest(method, params, logger, execute, navigation, context = {}) {
  const attemptAt = Date.now();
  const createdAt = Number.isFinite(context?.createdAt)
    ? context.createdAt
    : (Number.isFinite(navigation?.createdAt) ? navigation.createdAt : attemptAt);
  const canonicalMethod = normalizeMethod(method);
  const rawBotId = context?.botId ?? navigation?.botId ?? null;
  const rawChat = params?.chat_id ?? context?.chatId ?? navigation?.chatId;
  const evidence = Object.freeze({
    requestId: randomUUID(),
    botId: rawBotId == null ? null : String(rawBotId),
    method,
    canonicalMethod,
    chatId: rawChat == null ? null : String(rawChat),
    generation: context?.generation ?? navigation?.generation ?? navigation?.version ?? null,
    createdAt,
    attemptAt,
    requestStartedAt: new Date(attemptAt).toISOString(),
    requestStartedAtMs: attemptAt,
    updateId: navigation?.updateId ?? null,
    incomingMessageId: navigation?.incomingMessageId ?? null
  });
  logStructured(logger, { component: 'telegram_api', event: 'telegram_request_started', operation: method, ...evidence });
  try {
    const result = await execute(evidence);
    logStructured(logger, {
      component: 'telegram_api', event: 'telegram_request_finished', operation: method, ...evidence,
      result: 'accepted', durationMs: Date.now() - attemptAt,
      responseMessageId: result?.message_id ?? null,
      responseChatId: result?.chat?.id == null ? null : String(result.chat.id),
      updateCount: Array.isArray(result) ? result.length : undefined
    });
    return result;
  } catch (error) {
    // Preserve the public error object (callers may compare identity), but retain
    // this attempt's immutable origin even when the response contains no chat_id.
    error.requestEvidence = evidence;
    error.responseReceivedAtMs = Date.now();
    logStructured(logger, {
      level: 'warn', component: 'telegram_api', event: 'telegram_request_finished', operation: method, ...evidence,
      result: error.ambiguous ? 'unknown' : 'rejected', durationMs: error.responseReceivedAtMs - attemptAt,
      errorCode: error.telegramCode ?? error.code, retryAfter: error.retryAfter,
      retryUntil: Number.isFinite(error.retryAfter) ? error.responseReceivedAtMs + Math.max(1, error.retryAfter) * 1000 : undefined
    });
    throw error;
  }
}

class TelegramCooldownStore {
  constructor({ file, store, pgStore, pool, logger, classify } = {}) {
    this.file = file || null;
    this.store = store || pgStore || null;
    this.pool = pool || null;
    this.logger = logger;
    this.classify = classify;
    this.entries = new Map();
    this._persistChain = Promise.resolve();
    this._persistInFlight = false;
    this._persistQueued = false;
    if (this.file && !this.store && !this.pool) {
      this._loadFromFileSync();
    }
  }

  _hasPgBackend() {
    return Boolean(
      (this.store && typeof this.store.loadTelegramCooldowns === 'function' && typeof this.store.saveTelegramCooldowns === 'function') ||
      (this.pool && typeof this.pool.query === 'function')
    );
  }

  _loadFromFileSync() {
    if (!this.file) return 0;
    let count = 0;
    try {
      const saved = JSON.parse(fs.readFileSync(this.file, 'utf8'));
      if ((saved.version === 2 || saved.version === 3) && Array.isArray(saved.entries)) {
        for (const entry of saved.entries) {
          this.restore(entry);
          count += 1;
        }
      } else {
        // Legacy snapshots lack origin. Preserve their deadlines, not a new
        // now+retry_after duration; production repair requires separate evidence.
        for (const [chatId, until] of Object.entries(saved.chats || {})) {
          this.restore({ scope: 'chat', chatId, until,
            long: !Array.isArray(saved.longChats) || saved.longChats.includes(chatId),
            scopeEvidence: 'legacy_chat_snapshot_without_request_origin' });
          count += 1;
        }
      }
    } catch (error) {
      if (error.code !== 'ENOENT') this.storageWarning(error);
    }
    return count;
  }

  async attachStore(storeOrPool, { load = true, clearFileFallback = true } = {}) {
    if (!storeOrPool) return { loaded: 0, backend: this._hasPgBackend() ? 'postgres' : 'file' };
    if (typeof storeOrPool.loadTelegramCooldowns === 'function' && typeof storeOrPool.saveTelegramCooldowns === 'function') {
      this.store = storeOrPool;
    } else if (typeof storeOrPool.query === 'function') {
      this.pool = storeOrPool;
    } else if (storeOrPool.pool && typeof storeOrPool.pool.query === 'function') {
      this.store = storeOrPool;
      this.pool = storeOrPool.pool;
    }
    if (clearFileFallback && this._hasPgBackend()) {
      this.file = null;
    }
    if (load) return this.load();
    return { loaded: 0, backend: this._hasPgBackend() ? 'postgres' : 'file' };
  }

  async init() {
    return this.load();
  }

  async load() {
    if (this.store && typeof this.store.loadTelegramCooldowns === 'function') {
      try {
        const rows = await this.store.loadTelegramCooldowns({ now: Date.now() });
        let loaded = 0;
        for (const entry of rows || []) {
          this.restore(entry);
          loaded += 1;
        }
        return { loaded, backend: 'postgres' };
      } catch (error) {
        this.storageWarning(error);
        return { loaded: 0, backend: 'postgres', error };
      }
    }
    if (this.pool && typeof this.pool.query === 'function') {
      try {
        const now = Date.now();
        const res = await this.pool.query(
          'SELECT payload_json FROM telegram_cooldowns WHERE until_ms > $1',
          [now]
        );
        let loaded = 0;
        for (const row of res.rows || []) {
          const parsed = typeof row.payload_json === 'string' ? JSON.parse(row.payload_json) : row.payload_json;
          if (parsed) {
            this.restore(parsed);
            loaded += 1;
          }
        }
        return { loaded, backend: 'postgres' };
      } catch (error) {
        this.storageWarning(error);
        return { loaded: 0, backend: 'postgres', error };
      }
    }
    return { loaded: this._loadFromFileSync(), backend: this.file ? 'file' : 'memory' };
  }

  identity(entry) {
    const canonical = normalizeMethod(entry.canonicalMethod || entry.method);
    if (entry.scope === 'chat') return `chat:${entry.chatId}:${canonical}`;
    if (entry.scope === 'bot') return 'bot';
    return `unknown:${canonical}`;
  }

  restore(entry) {
    if (!entry || !['chat', 'bot', 'unknown'].includes(entry.scope)
      || !Number.isFinite(entry.until)
      || (entry.scope === 'chat' && entry.chatId == null)
      || (entry.scope === 'unknown' && typeof entry.method !== 'string')) return;
    const now = Date.now();
    const canonicalMethod = normalizeMethod(entry.canonicalMethod || entry.method);
    let until = entry.until;
    let rawUntil = Number.isFinite(entry.rawUntil) ? entry.rawUntil : undefined;
    if (entry.scope === 'unknown') {
      rawUntil = Number.isFinite(entry.rawUntil) ? entry.rawUntil : entry.until;
      const parsedStart = typeof entry.requestStartedAt === 'string' ? Date.parse(entry.requestStartedAt) : NaN;
      const capAnchor = Number.isFinite(entry.observedAt) ? entry.observedAt : (Number.isFinite(parsedStart) ? parsedStart : now);
      until = Math.min(entry.until, capAnchor + UNKNOWN_SCOPE_CAP_MS);
    }
    if (until <= now) return;
    const safe = {
      scope: entry.scope,
      ...(entry.chatId == null ? {} : { chatId: String(entry.chatId) }),
      ...(entry.botId == null ? {} : { botId: String(entry.botId) }),
      until,
      ...(rawUntil != null && rawUntil !== until ? { rawUntil } : {}),
      long: entry.scope !== 'unknown' && Boolean(entry.long || until - now > 60000),
      method: entry.method,
      canonicalMethod,
      requestId: entry.requestId,
      requestStartedAt: entry.requestStartedAt,
      observedAt: entry.observedAt,
      retryAfter: entry.retryAfter,
      scopeEvidence: entry.scopeEvidence || 'unspecified',
      ...(Array.isArray(entry.excludedChatIds) ? { excludedChatIds: entry.excludedChatIds.map(String) } : {})
    };
    const key = this.identity(safe), previous = this.entries.get(key);
    if (!previous || safe.until > previous.until) this.entries.set(key, safe);
  }

  storageWarning(error) {
    logStructured(this.logger, { level: 'warn', component: 'telegram_api', event: 'telegram_cooldown_storage_failed',
      errorCode: error.code || 'COOLDOWN_STORAGE_ERROR', sanitizedError: 'Telegram cooldown storage unavailable' });
  }

  persist() {
    if (this._hasPgBackend()) {
      return this._schedulePgPersist();
    }
    if (!this.file) return;
    const temporary = `${this.file}.${process.pid}.tmp`;
    try {
      const now = Date.now();
      const entries = [...this.entries.values()].filter(entry => entry.until > now);
      const chats = {};
      const longSet = new Set();
      for (const entry of entries) {
        if (entry.scope !== 'chat') continue;
        chats[entry.chatId] = Math.max(chats[entry.chatId] || 0, entry.until);
        if (entry.long) longSet.add(entry.chatId);
      }
      const longChats = [...longSet];
      fs.writeFileSync(temporary, JSON.stringify({ version: 2, chats, longChats, entries }) + '\n', { mode: 0o600 });
      fs.renameSync(temporary, this.file);
    } catch (error) {
      try { fs.unlinkSync(temporary); } catch {}
      this.storageWarning(error);
    }
  }

  _schedulePgPersist() {
    if (this._persistInFlight) {
      this._persistQueued = true;
      return this._persistChain;
    }
    const run = async () => {
      do {
        this._persistQueued = false;
        await this._flushPgNow();
      } while (this._persistQueued);
    };
    this._persistInFlight = true;
    this._persistChain = run().catch(error => {
      this.storageWarning(error);
    }).finally(() => {
      this._persistInFlight = false;
    });
    return this._persistChain;
  }

  async _flushPgNow() {
    const now = Date.now();
    const activeEntries = [];
    for (const [key, entry] of this.entries.entries()) {
      if (entry.until > now) {
        activeEntries.push({ ...entry, key });
      } else {
        this.entries.delete(key);
      }
    }
    if (this.store && typeof this.store.saveTelegramCooldowns === 'function') {
      await this.store.saveTelegramCooldowns(activeEntries, { now, replace: true });
      return;
    }
    if (this.pool && typeof this.pool.query === 'function') {
      const client = await this.pool.connect();
      try {
        await client.query('BEGIN');
        await client.query('DELETE FROM telegram_cooldowns WHERE until_ms <= $1', [now]);
        const keys = activeEntries.map(e => e.key);
        if (keys.length > 0) {
          await client.query('DELETE FROM telegram_cooldowns WHERE NOT (cooldown_key = ANY($1::text[]))', [keys]);
        } else {
          await client.query('DELETE FROM telegram_cooldowns');
        }
        const updatedAt = new Date(now).toISOString();
        for (const entry of activeEntries) {
          const excludedJson = JSON.stringify(Array.isArray(entry.excludedChatIds) ? entry.excludedChatIds : []);
          await client.query(
            `INSERT INTO telegram_cooldowns(
               cooldown_key, scope, chat_id, bot_id, method, canonical_method,
               until_ms, raw_until_ms, is_long, request_id, request_started_at,
               observed_at_ms, retry_after, scope_evidence, excluded_chat_ids_json,
               payload_json, updated_at
             )
             VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
             ON CONFLICT(cooldown_key) DO UPDATE SET
               scope = EXCLUDED.scope,
               chat_id = EXCLUDED.chat_id,
               bot_id = EXCLUDED.bot_id,
               method = EXCLUDED.method,
               canonical_method = EXCLUDED.canonical_method,
               until_ms = GREATEST(telegram_cooldowns.until_ms, EXCLUDED.until_ms),
               raw_until_ms = COALESCE(EXCLUDED.raw_until_ms, telegram_cooldowns.raw_until_ms),
               is_long = telegram_cooldowns.is_long OR EXCLUDED.is_long,
               request_id = EXCLUDED.request_id,
               request_started_at = EXCLUDED.request_started_at,
               observed_at_ms = EXCLUDED.observed_at_ms,
               retry_after = EXCLUDED.retry_after,
               scope_evidence = EXCLUDED.scope_evidence,
               excluded_chat_ids_json = EXCLUDED.excluded_chat_ids_json,
               payload_json = EXCLUDED.payload_json,
               updated_at = EXCLUDED.updated_at`,
            [
              entry.key,
              entry.scope,
              entry.chatId ?? null,
              entry.botId ?? null,
              entry.method || 'unknown',
              entry.canonicalMethod || normalizeMethod(entry.method),
              Math.trunc(Number(entry.until)),
              Number.isFinite(Number(entry.rawUntil)) ? Math.trunc(Number(entry.rawUntil)) : null,
              Boolean(entry.long),
              entry.requestId ?? null,
              entry.requestStartedAt ?? null,
              Number.isFinite(Number(entry.observedAt)) ? Math.trunc(Number(entry.observedAt)) : null,
              Number.isFinite(Number(entry.retryAfter)) ? Number(entry.retryAfter) : null,
              entry.scopeEvidence || 'unspecified',
              excludedJson,
              JSON.stringify(entry),
              updatedAt
            ]
          );
        }
        await client.query('COMMIT');
      } catch (err) {
        try { await client.query('ROLLBACK'); } catch {}
        throw err;
      } finally {
        client.release();
      }
    }
  }

  async flush() {
    if (this._hasPgBackend()) {
      await this._persistChain;
      if (this._persistQueued) await this._schedulePgPersist();
    }
  }

  async close() {
    await this.flush();
  }

  record(error, origin) {
    if (!error || error.localCooldown || error.localBudget || error.telegramCode !== 429 || !Number.isFinite(error.retryAfter) || error.retryAfter < 0) return;
    const evidence = error.requestEvidence || origin || {};
    // Telegram supplies retry_after, not a documented chat/bot scope indicator.
    // A trusted policy may provide proven bot scope; never invent it from text.
    const proven = this.classify?.({ error, request: evidence });
    const scope = proven?.scope === 'bot' ? 'bot' : evidence.chatId != null ? 'chat' : 'unknown';
    const observedAt = error.responseReceivedAtMs ?? Date.now();
    const rawUntil = observedAt + Math.max(1, error.retryAfter) * 1000;
    const until = scope === 'unknown' ? Math.min(rawUntil, observedAt + UNKNOWN_SCOPE_CAP_MS) : rawUntil;
    const method = evidence.method || 'unknown';
    const entry = {
      scope,
      ...(scope === 'chat' ? { chatId: String(evidence.chatId) } : {}),
      ...(evidence.botId == null ? {} : { botId: String(evidence.botId) }),
      until,
      ...(scope === 'unknown' && rawUntil !== until ? { rawUntil } : {}),
      long: scope !== 'unknown' && error.retryAfter > 60,
      method,
      canonicalMethod: normalizeMethod(evidence.canonicalMethod || method),
      requestId: evidence.requestId,
      requestStartedAt: evidence.requestStartedAt,
      observedAt,
      retryAfter: error.retryAfter,
      scopeEvidence: scope === 'bot' ? (proven.evidence || 'trusted_bot_scope_policy')
        : scope === 'chat' ? 'original_request_destination;server_scope_unspecified'
          : 'original_request_without_chat;method_scope_quarantined;server_scope_unknown'
    };
    this.restore(entry);
    this.persist();
    logStructured(this.logger, { level: 'warn', component: 'telegram_api', event: 'telegram_cooldown_recorded',
      operation: entry.method, ...entry, responseScopeKnown: scope === 'bot' });
  }

  markHealthy(chatId, method) {
    if (chatId == null) return false;
    const canonical = method ? normalizeMethod(method) : null;
    if (canonical && READ_METHODS.has(canonical)) return false;
    const chatKey = String(chatId);
    const now = Date.now();
    let changed = false;
    for (const entry of this.entries.values()) {
      if (entry.scope !== 'unknown' || entry.until <= now) continue;
      if (canonical && normalizeMethod(entry.canonicalMethod || entry.method) !== canonical) continue;
      if (!Array.isArray(entry.excludedChatIds)) entry.excludedChatIds = [];
      if (!entry.excludedChatIds.includes(chatKey)) {
        entry.excludedChatIds.push(chatKey);
        changed = true;
      }
    }
    if (changed) this.persist();
    return changed;
  }

  matches(entry, chatId, method) {
    if (entry.until <= Date.now()) return false;
    const canonical = method ? normalizeMethod(method) : null;
    if (entry.scope === 'chat') {
      return chatId != null && entry.chatId === String(chatId) && (!canonical || !READ_METHODS.has(canonical));
    }
    if (entry.scope === 'bot') {
      return !canonical || !READ_METHODS.has(canonical) || normalizeMethod(entry.canonicalMethod || entry.method) === canonical;
    }
    // Quarantine destination-less 429s: never block READ_METHODS or chats proven healthy.
    if (!canonical || READ_METHODS.has(canonical)) return false;
    if (normalizeMethod(entry.canonicalMethod || entry.method) !== canonical) return false;
    if (chatId != null && entry.excludedChatIds?.includes(String(chatId))) return false;
    return true;
  }

  active(chatId, method) {
    return [...this.entries.values()].filter(entry => this.matches(entry, chatId, method));
  }

  deadline(chatId, method) {
    return Math.max(0, ...this.active(chatId, method).map(entry => entry.until));
  }

  longError(chatId, method, includeShort = false) {
    const scopeRank = scope => (scope === 'chat' ? 0 : scope === 'bot' ? 1 : 2);
    const entry = this.active(chatId, method)
      .filter(entry => includeShort || entry.long || entry.scope !== 'chat')
      .sort((a, b) => (scopeRank(a.scope) - scopeRank(b.scope)) || (b.until - a.until))[0];
    if (!entry) return null;
    const retryAfter = Math.max(1, Math.ceil((entry.until - Date.now()) / 1000));
    return Object.assign(new Error(`Too Many Requests: retry after ${retryAfter}`), {
      code: 'TELEGRAM_API_ERROR', statusCode: 429, telegramCode: 429, retryAfter,
      ambiguous: false, localCooldown: true, cooldownScope: entry.scope,
      cooldownUntil: entry.until, scopeEvidence: entry.scopeEvidence,
      originRequestId: entry.requestId, originMethod: entry.method,
      canonicalMethod: entry.canonicalMethod || normalizeMethod(entry.method)
    });
  }
}

TelegramCooldownStore.UNKNOWN_SCOPE_CAP_MS = UNKNOWN_SCOPE_CAP_MS;

module.exports = {
  TelegramCooldownStore,
  observeRequest,
  normalizeMethod,
  extractBotId,
  UNKNOWN_SCOPE_CAP_MS,
  READ_METHODS
};

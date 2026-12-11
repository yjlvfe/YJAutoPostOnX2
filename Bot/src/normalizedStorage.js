'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const SCHEMA_VERSION = 2;
const { isClaimable, isProvenPreDispatch, MAX_PRE_DISPATCH_RETRIES } = require('./queue');
const { accountCapacity, riyadhDay } = require('./quota');
const { evaluateAccountUse } = require('./accounts');

function claimable(item) { return isClaimable(item) ? 1 : 0; }
const DB_NAMES = Object.freeze({ publishing: 'publishing.sqlite', telegram: 'telegram.sqlite', monitoring: 'monitoring.sqlite' });

function json(value) {
  const encoded = JSON.stringify(value == null ? null : value);
  if (encoded === undefined) throw new TypeError('Value is not JSON serializable');
  return encoded;
}

function parse(value, fallback = null) {
  if (value == null || value === '') return fallback;
  try { return JSON.parse(value); } catch { return fallback; }
}

function sha256(value) {
  const crypto = require('node:crypto');
  return crypto.createHash('sha256').update(value).digest('hex');
}

function textKey(value) {
  return typeof value === 'string' ? value.normalize('NFKC').trim().replace(/\s+/gu, ' ').toLowerCase() : '';
}

function configure(db, { readOnly = false } = {}) {
  db.exec('PRAGMA busy_timeout=30000; PRAGMA foreign_keys=ON;');
  if (!readOnly) db.exec('PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA wal_autocheckpoint=1000;');
  else db.exec('PRAGMA query_only=ON;');
}

function transaction(db, fn, { immediate = true } = {}) {
  db.exec(immediate ? 'BEGIN IMMEDIATE' : 'BEGIN');
  try {
    const result = fn();
    if (result && typeof result.then === 'function') throw new TypeError('NORMALIZED_SQLITE_ASYNC_TRANSACTION');
    db.exec('COMMIT');
    return result;
  } catch (error) {
    try { db.exec('ROLLBACK'); } catch {}
    throw error;
  }
}

function createPublishingSchema(db) {
  db.exec(`
    PRAGMA user_version=${SCHEMA_VERSION};
    CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS legacy_state(
      id INTEGER PRIMARY KEY CHECK(id=1), source_revision INTEGER NOT NULL,
      source_digest TEXT NOT NULL, json TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS posts(
      id TEXT PRIMARY KEY,
      position INTEGER NOT NULL,
      content_hash TEXT,
      text TEXT,
      text_key TEXT,
      payload_json TEXT NOT NULL,
      state TEXT NOT NULL,
      created_at TEXT,
      reason TEXT,
      published_at TEXT,
      url TEXT,
      tweet_id TEXT,
      account_id TEXT,
      account_username TEXT,
      claimed_at TEXT,
      pre_dispatch_retries INTEGER NOT NULL DEFAULT 0,
      claimable INTEGER NOT NULL DEFAULT 0,
      attempt_json TEXT,
      archived_attempt_json TEXT,
      archived_attempts_json TEXT,
      outcome_json TEXT,
      result_json TEXT,
      recovery_history_json TEXT,
      failure_diagnostic_json TEXT,
      owner_assisted_package_json TEXT,
      source_json TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS posts_claimable_position ON posts(claimable, state, position, id);
    CREATE INDEX IF NOT EXISTS posts_state_position ON posts(state, position, id);
    CREATE INDEX IF NOT EXISTS posts_state_account ON posts(state, account_id, position);
    CREATE INDEX IF NOT EXISTS posts_content_hash ON posts(content_hash);
    CREATE INDEX IF NOT EXISTS posts_text_key_state_position ON posts(text_key, state, position);
    CREATE INDEX IF NOT EXISTS posts_tweet_id ON posts(tweet_id);
    CREATE TABLE IF NOT EXISTS accounts(
      id TEXT PRIMARY KEY,
      position INTEGER NOT NULL,
      label TEXT,
      username TEXT,
      user_id TEXT,
      enabled INTEGER NOT NULL,
      cookie_file TEXT,
      verified_at TEXT,
      vpn_resource TEXT,
      quota_json TEXT,
      delay_ms REAL,
      exit_ip TEXT,
      status TEXT,
      check_generation TEXT,
      failures INTEGER NOT NULL DEFAULT 0,
      source_json TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS accounts_enabled_position ON accounts(enabled, position);
    CREATE TABLE IF NOT EXISTS quota(
      day TEXT NOT NULL,
      account_id TEXT NOT NULL,
      used INTEGER NOT NULL DEFAULT 0,
      source_json TEXT,
      PRIMARY KEY(day, account_id)
    );
    CREATE INDEX IF NOT EXISTS quota_account_day ON quota(account_id, day);
    CREATE TABLE IF NOT EXISTS cycle_state(
      id INTEGER PRIMARY KEY CHECK(id=1), state TEXT NOT NULL, run_id TEXT,
      started_at TEXT, updated_at TEXT, reason TEXT, source_json TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS settings(
      key TEXT PRIMARY KEY, value_json TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS reservations(
      post_id TEXT PRIMARY KEY,
      token TEXT NOT NULL UNIQUE,
      run_id TEXT NOT NULL,
      account_id TEXT NOT NULL,
      phase TEXT NOT NULL,
      claimed_at TEXT NOT NULL,
      dispatch_started_at TEXT,
      source_json TEXT,
      FOREIGN KEY(post_id) REFERENCES posts(id),
      FOREIGN KEY(account_id) REFERENCES accounts(id)
    );
    CREATE INDEX IF NOT EXISTS reservations_account_phase ON reservations(account_id, phase);
    CREATE TABLE IF NOT EXISTS idempotency_fences(
      fence_key TEXT PRIMARY KEY, fence_type TEXT NOT NULL, post_id TEXT,
      created_at TEXT NOT NULL, source_json TEXT
    );
    CREATE INDEX IF NOT EXISTS idempotency_fences_post ON idempotency_fences(post_id);
    CREATE TABLE IF NOT EXISTS ambiguous_fences(
      content_key TEXT PRIMARY KEY, created_at TEXT NOT NULL, source_json TEXT
    );
    CREATE TABLE IF NOT EXISTS outbox(
      id TEXT PRIMARY KEY, sequence_no INTEGER NOT NULL, dedupe_key TEXT NOT NULL UNIQUE, kind TEXT NOT NULL,
      status TEXT NOT NULL, payload_json TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
      next_attempt_at TEXT, created_at TEXT NOT NULL, delivered_at TEXT, source_json TEXT
    );
    CREATE INDEX IF NOT EXISTS outbox_sequence ON outbox(sequence_no);
    CREATE UNIQUE INDEX IF NOT EXISTS outbox_sequence_unique ON outbox(sequence_no);
    CREATE INDEX IF NOT EXISTS outbox_delivery ON outbox(status, next_attempt_at, created_at);
    CREATE TABLE IF NOT EXISTS link_deliveries(
      delivery_id TEXT PRIMARY KEY, outbox_id TEXT, run_id TEXT, day TEXT, kind TEXT,
      chat_id TEXT, item_ids_json TEXT NOT NULL, content_hash TEXT, attempted INTEGER NOT NULL DEFAULT 0,
      ok INTEGER NOT NULL DEFAULT 0, message_id INTEGER, attempted_at TEXT, delivered_at TEXT,
      source_json TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS link_deliveries_lookup ON link_deliveries(day, chat_id, run_id, ok);
    CREATE TABLE IF NOT EXISTS link_terminal_events(
      event_id TEXT PRIMARY KEY, sequence_no INTEGER NOT NULL, run_id TEXT NOT NULL, chat_id TEXT NOT NULL, day TEXT,
      reconciled INTEGER NOT NULL DEFAULT 0, suppressed INTEGER NOT NULL DEFAULT 0,
      reason TEXT, content_hash TEXT, source_json TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS link_terminal_identity ON link_terminal_events(run_id, chat_id, sequence_no);
    CREATE TABLE IF NOT EXISTS manual_links(
      id TEXT PRIMARY KEY, url TEXT NOT NULL, state TEXT, published_at TEXT, source TEXT,
      source_json TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS forensic_outbox(
      id TEXT PRIMARY KEY, event_time TEXT, event_type TEXT, payload_json TEXT NOT NULL,
      source_json TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS forensic_outbox_time ON forensic_outbox(event_time, id);
    CREATE TABLE IF NOT EXISTS operational_state(
      key TEXT PRIMARY KEY, value_json TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS audit_events(
      id TEXT PRIMARY KEY, event_time TEXT, event_type TEXT, post_id TEXT, account_id TEXT,
      payload_json TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS audit_events_time ON audit_events(event_time, id);
  `);
}

function createTelegramSchema(db) {
  db.exec(`
    PRAGMA user_version=${SCHEMA_VERSION};
    CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS updates(
      update_id INTEGER PRIMARY KEY, received_at TEXT NOT NULL, processed_at TEXT,
      action TEXT, status TEXT NOT NULL, payload_json TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS updates_status_time ON updates(status, received_at);
    CREATE TABLE IF NOT EXISTS users(user_key TEXT PRIMARY KEY, chat_id TEXT, user_id TEXT, payload_json TEXT NOT NULL, updated_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS panels(chat_id TEXT PRIMARY KEY, message_id INTEGER, signature TEXT, payload_json TEXT NOT NULL, updated_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS navigation_receipts(id TEXT PRIMARY KEY, owner TEXT NOT NULL, action TEXT NOT NULL, received INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS admin_events(id TEXT PRIMARY KEY, event_time TEXT NOT NULL, event_type TEXT NOT NULL, payload_json TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS legacy_projection(key TEXT PRIMARY KEY, value_json TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS legacy_auxiliary_rows(
      table_name TEXT NOT NULL, row_key TEXT NOT NULL, row_json TEXT NOT NULL,
      PRIMARY KEY(table_name, row_key)
    );
    CREATE TABLE IF NOT EXISTS telegram_navigation_receipts(
      id TEXT PRIMARY KEY, owner TEXT NOT NULL, action TEXT NOT NULL, received INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS file_import_jobs(
      id TEXT PRIMARY KEY, owner TEXT NOT NULL, kind TEXT NOT NULL, status TEXT NOT NULL,
      doc TEXT NOT NULL, chat TEXT NOT NULL, user TEXT NOT NULL, file TEXT, digest TEXT,
      checkpoint INTEGER NOT NULL DEFAULT 0, fields TEXT, received INTEGER NOT NULL DEFAULT 0,
      added INTEGER NOT NULL DEFAULT 0, duplicates INTEGER NOT NULL DEFAULT 0, rejected INTEGER NOT NULL DEFAULT 0,
      reasons TEXT NOT NULL DEFAULT '{}', username TEXT, userid TEXT, cookiefile TEXT, credential TEXT,
      notified INTEGER NOT NULL DEFAULT 0, error TEXT, target_id TEXT, previous_cookie TEXT, batch TEXT,
      content_hash TEXT, identity_proof TEXT, staging_owned INTEGER NOT NULL DEFAULT 0,
      UNIQUE(owner,kind,digest)
    );
    CREATE TABLE IF NOT EXISTS account_import_batches(
      id TEXT PRIMARY KEY, owner TEXT NOT NULL, chat TEXT NOT NULL, user TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'open', revision INTEGER NOT NULL DEFAULT 0, touched INTEGER NOT NULL,
      prompt_id INTEGER, prompt_revision INTEGER NOT NULL DEFAULT -1, prompt_token TEXT,
      prompt_state TEXT NOT NULL DEFAULT 'pending', displayed TEXT NOT NULL DEFAULT '[]',
      result TEXT, result_state TEXT NOT NULL DEFAULT 'pending', result_id INTEGER, retired INTEGER NOT NULL DEFAULT 0,
      prompt_attempts INTEGER NOT NULL DEFAULT 0, collecting INTEGER NOT NULL DEFAULT 0, prompt_signature TEXT
    );
    CREATE TABLE IF NOT EXISTS account_import_groups(token TEXT, job TEXT, PRIMARY KEY(token,job));
    CREATE TABLE IF NOT EXISTS text_upload_inbox(
      id TEXT PRIMARY KEY, owner TEXT, chat TEXT, user TEXT, doc TEXT,
      status TEXT NOT NULL DEFAULT 'receiving', batch TEXT, attempts INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS import_seen(h TEXT PRIMARY KEY, t TEXT);
    CREATE TABLE IF NOT EXISTS import_protected(t TEXT PRIMARY KEY);
    CREATE TABLE IF NOT EXISTS protected_state_checks(
      id TEXT PRIMARY KEY, captured_at TEXT NOT NULL, before_json TEXT NOT NULL, after_json TEXT, changed_json TEXT
    );
  `);
}

function createMonitoringSchema(db) {
  db.exec(`
    PRAGMA user_version=${SCHEMA_VERSION};
    CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS metrics(
      id INTEGER PRIMARY KEY AUTOINCREMENT, observed_at TEXT NOT NULL, kind TEXT NOT NULL,
      value REAL, payload_json TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS metrics_kind_time ON metrics(kind, observed_at);
    CREATE TABLE IF NOT EXISTS diagnostics(
      id TEXT PRIMARY KEY, observed_at TEXT NOT NULL, level TEXT, component TEXT,
      event TEXT, payload_json TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS diagnostics_time ON diagnostics(observed_at, id);
  `);
}

function openDatabase(file, { readOnly = false } = {}) {
  const db = new DatabaseSync(file, readOnly ? { readOnly: true } : {});
  configure(db, { readOnly });
  return db;
}

function stateRow(db) {
  const row = db.prepare('SELECT json, revision FROM state WHERE id=1').get();
  if (!row) throw new Error('STATE_ROW_MISSING');
  const state = parse(row.json);
  if (!state || typeof state !== 'object') throw new Error('STATE_JSON_INVALID');
  return { state, revision: row.revision, bytes: Buffer.byteLength(row.json), digest: sha256(row.json) };
}

function upsertMeta(db, key, value) {
  db.prepare('INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value').run(key, String(value));
}

const SENSITIVE_AUXILIARY_FIELDS = new Set(['credential', 'previous_cookie']);
function redactedAuxiliaryRow(row) {
  return Object.fromEntries(Object.entries(row || {}).filter(([key]) => !SENSITIVE_AUXILIARY_FIELDS.has(key)));
}

function readAuxiliaryStateTables(db) {
  const names = ['telegram_navigation_receipts', 'file_import_jobs', 'account_import_batches', 'account_import_groups', 'text_upload_inbox', 'import_seen', 'import_protected', 'protected_state_checks'];
  const result = {};
  for (const name of names) {
    const exists = db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(name);
    result[name] = exists ? db.prepare(`SELECT * FROM "${name}"`).all() : [];
  }
  return result;
}

function migrateStateObject(state, revision, sourceDigest, outputDir, auxiliary = {}) {
  const auxiliaryRows = auxiliary || {};
  // Refuse the entire installation before moving any database. A collision on
  // database two must not leave database one installed from another snapshot.
  for (const name of Object.values(DB_NAMES)) {
    const destination = path.join(outputDir, name);
    if (fs.existsSync(destination)) throw new Error(`REFUSING_TO_OVERWRITE_${destination}`);
  }
  fs.mkdirSync(outputDir, { recursive: true, mode: 0o700 });
  fs.chmodSync(outputDir, 0o700);
  const tempDir = path.join(outputDir, `.migration-${process.pid}-${Date.now()}`);
  fs.mkdirSync(tempDir, { recursive: true, mode: 0o700 });
  const files = Object.fromEntries(Object.entries(DB_NAMES).map(([key, name]) => [key, path.join(tempDir, name)]));
  const publishing = openDatabase(files.publishing); const telegram = openDatabase(files.telegram); const monitoring = openDatabase(files.monitoring);
  try {
    createPublishingSchema(publishing); createTelegramSchema(telegram); createMonitoringSchema(monitoring);
    transaction(publishing, () => {
      upsertMeta(publishing, 'schema', SCHEMA_VERSION);
      upsertMeta(publishing, 'source_revision', revision);
      upsertMeta(publishing, 'source_digest', sourceDigest);
      upsertMeta(publishing, 'source_bytes', Buffer.byteLength(JSON.stringify(state)));
      publishing.prepare('INSERT INTO legacy_state(id,source_revision,source_digest,json) VALUES(1,?,?,?)').run(revision, sourceDigest, json(state));
      upsertMeta(publishing, 'authority', 'validated_candidate_only');
      upsertMeta(publishing, 'activation', 'not_active');
      upsertMeta(publishing, 'created_at', new Date().toISOString());
      upsertMeta(publishing, 'ambiguous_fence_count', (state.ambiguousFences || []).length);
      const post = publishing.prepare(`INSERT INTO posts(id,position,content_hash,text,text_key,payload_json,state,created_at,reason,published_at,url,tweet_id,account_id,account_username,claimed_at,pre_dispatch_retries,claimable,attempt_json,archived_attempt_json,archived_attempts_json,outcome_json,result_json,recovery_history_json,failure_diagnostic_json,owner_assisted_package_json,source_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`);
      (state.items || []).forEach((item, position) => post.run(
        String(item.id), position, item.contentHash || null, typeof item.payload?.text === 'string' ? item.payload.text : null,
        textKey(item.payload?.text), json(item.payload || {}), item.state || 'unknown', item.createdAt || null, item.reason || null,
        item.publishedAt || null, item.url || null, item.tweetId == null ? null : String(item.tweetId), item.accountId || null,
        item.accountUsername || null, item.claimedAt || null, Number.isSafeInteger(item.preDispatchRetries) ? item.preDispatchRetries : 0, claimable(item),
        item.attempt ? json(item.attempt) : null, item.archivedAttempt ? json(item.archivedAttempt) : null,
        Array.isArray(item.archivedAttempts) ? json(item.archivedAttempts) : null, item.outcome ? json(item.outcome) : null,
        item.result ? json(item.result) : null, Array.isArray(item.recoveryHistory) ? json(item.recoveryHistory) : null,
        item.failureDiagnostic ? json(item.failureDiagnostic) : null, item.ownerAssistedPackage ? json(item.ownerAssistedPackage) : null,
        json(item)
      ));
      const account = publishing.prepare(`INSERT INTO accounts(id,position,label,username,user_id,enabled,cookie_file,verified_at,vpn_resource,quota_json,delay_ms,exit_ip,status,check_generation,failures,source_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`);
      (state.accounts || []).forEach((item, position) => account.run(
        String(item.id), position, item.label || null, item.username || null, item.userId || null, item.enabled === false ? 0 : 1,
        item.cookieFile || null, item.verifiedAt || null, item.vpnResource || null, item.quota == null ? null : json(item.quota),
        item.delayMs == null ? null : item.delayMs, item.exitIp || null, item.status || null, item.checkGeneration || null,
        Number.isSafeInteger(item.failures) ? item.failures : 0, json(item)
      ));
      const quota = publishing.prepare('INSERT INTO quota(day,account_id,used,source_json) VALUES(?,?,?,?)');
      for (const [day, accounts] of Object.entries(state.posting?.quota || {})) for (const [accountId, used] of Object.entries(accounts || {})) quota.run(day, accountId, Number.isFinite(used) ? used : 0, json({ day, accountId, used }));
      const cycle = state.cycle || { state: 'stopped', runId: null };
      publishing.prepare('INSERT INTO cycle_state(id,state,run_id,started_at,updated_at,reason,source_json) VALUES(1,?,?,?,?,?,?)').run(cycle.state || 'stopped', cycle.runId || null, cycle.startedAt || null, cycle.updatedAt || null, cycle.reason || null, json(cycle));
      for (const [key, value] of Object.entries(state.settings || {})) publishing.prepare('INSERT INTO settings(key,value_json) VALUES(?,?)').run(key, json(value));
      for (const key of ['nextPostAt', 'cooling', 'attemptOutcomes']) if (Object.hasOwn(state.posting || {}, key)) publishing.prepare('INSERT INTO operational_state(key,value_json) VALUES(?,?)').run(key, json(state.posting[key]));
      publishing.prepare('INSERT INTO operational_state(key,value_json) VALUES(?,?)').run('accountChecks', json(state.telegramUi?.accountChecks || {}));
      for (const key of ['vpnSlots', 'burnedSubnets', 'slotIps', 'serverIp']) if (Object.hasOwn(state, key)) publishing.prepare('INSERT INTO operational_state(key,value_json) VALUES(?,?)').run(key, json(state[key]));
      const fences = publishing.prepare('INSERT INTO ambiguous_fences(content_key,created_at,source_json) VALUES(?,?,?)');
      for (const value of state.ambiguousFences || []) if (typeof value === 'string') fences.run(textKey(value), new Date().toISOString(), json({ value }));
      upsertMeta(publishing, 'ambiguous_fence_digest', sha256(json((state.ambiguousFences || []).map(textKey))));
      upsertMeta(publishing, 'ambiguous_fence_original_digest', sha256(json(state.ambiguousFences || [])));
      const outbox = publishing.prepare('INSERT INTO outbox(id,sequence_no,dedupe_key,kind,status,payload_json,attempts,next_attempt_at,created_at,delivered_at,source_json) VALUES(?,?,?,?,?,?,?,?,?,?,?)');
      for (const [sequence, row] of (state.linkOutbox || []).entries()) { const id = String(row.outboxId || row.id || `link:${row.runId}:${row.day}:${row.chatId}`); outbox.run(id, sequence, id, 'link', row.status || 'pending', json(row), Number.isSafeInteger(row.attempts) ? row.attempts : 0, row.nextAttemptAt || null, row.createdAt || new Date().toISOString(), row.deliveredAt || null, json(row)); }
      const audit = publishing.prepare('INSERT INTO audit_events(id,event_time,event_type,post_id,account_id,payload_json) VALUES(?,?,?,?,?,?)');
      for (const row of state.forensicLogs || []) audit.run(String(row.id), row.timestamp || null, row.eventType || null, row.itemId || row.queueItemId || null, row.accountId || null, json(row));
      const delivery = publishing.prepare('INSERT INTO link_deliveries(delivery_id,outbox_id,run_id,day,kind,chat_id,item_ids_json,content_hash,attempted,ok,message_id,attempted_at,delivered_at,source_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)');
      for (const [index, row] of (state.linkDeliveries || []).entries()) delivery.run(String(row.deliveryId || `legacy:${index}:${row.runId}:${row.chatId || ''}:${row.day || ''}:${row.attemptedAt || row.deliveredAt || ''}`), row.outboxId || null, row.runId || null, row.day || null, row.kind || 'document', row.chatId == null ? null : String(row.chatId), json(row.itemIds || []), row.contentHash || null, row.attempted === true ? 1 : 0, row.ok === true ? 1 : 0, row.messageId == null ? null : Number(row.messageId), row.attemptedAt || null, row.deliveredAt || null, json(row));
      const terminal = publishing.prepare('INSERT INTO link_terminal_events(event_id,sequence_no,run_id,chat_id,day,reconciled,suppressed,reason,content_hash,source_json) VALUES(?,?,?,?,?,?,?,?,?,?)');
      for (const [sequence, row] of (state.linkTerminalEvents || []).entries()) terminal.run(String(row.eventId || `legacy-terminal:${sequence}:${row.runId || ''}:${row.chatId || ''}`), sequence, String(row.runId || ''), String(row.chatId || ''), row.day || null, row.reconciled === true ? 1 : 0, row.suppressed === true ? 1 : 0, row.reason || null, row.contentHash || null, json(row));
      const manual = publishing.prepare('INSERT INTO manual_links(id,url,state,published_at,source,source_json) VALUES(?,?,?,?,?,?)');
      for (const row of state.manualLinks || []) manual.run(String(row.id), String(row.url), row.state || null, row.publishedAt || null, row.source || null, json(row));
      const forensicOutbox = publishing.prepare('INSERT INTO forensic_outbox(id,event_time,event_type,payload_json,source_json) VALUES(?,?,?,?,?)');
      for (const row of state.pendingForensicOutbox || []) forensicOutbox.run(String(row.id), row.timestamp || null, row.eventType || null, json(row), json(row));
      upsertMeta(publishing, 'legacy_projection_digest', sha256(json({ posting: state.posting || {}, vpnSlots: state.vpnSlots || {}, linkDeliveries: state.linkDeliveries || [], linkTerminalEvents: state.linkTerminalEvents || [], manualLinks: state.manualLinks || [], pendingForensicOutbox: state.pendingForensicOutbox || [] })));
    });
    transaction(telegram, () => {
      upsertMeta(telegram, 'schema', SCHEMA_VERSION); upsertMeta(telegram, 'source_revision', revision); upsertMeta(telegram, 'source_digest', sourceDigest);
      if (state.telegram) for (const [key, value] of Object.entries(state.telegram)) upsertMeta(telegram, `telegram.${key}`, json(value));
      const telegramNavigation = telegram.prepare('INSERT OR IGNORE INTO telegram_navigation_receipts(id,owner,action,received) VALUES(?,?,?,?)');
      for (const row of [...(state.telegramNavigationReceipts || []), ...(auxiliaryRows.telegram_navigation_receipts || [])]) telegramNavigation.run(String(row.id), String(row.owner || ''), String(row.action || ''), Number(row.received || 0));
      const auxiliary = telegram.prepare('INSERT INTO legacy_auxiliary_rows(table_name,row_key,row_json) VALUES(?,?,?)');
      const auxiliaryKeys = new Map();
      for (const [tableName, rows] of Object.entries(auxiliaryRows)) for (const row of rows || []) {
        const baseKey = String(row.id ?? row.h ?? (row.token != null && row.job != null ? `${row.token}:${row.job}` : row.token) ?? row.job ?? JSON.stringify(row));
        const n = auxiliaryKeys.get(`${tableName}:${baseKey}`) || 0;
        auxiliaryKeys.set(`${tableName}:${baseKey}`, n + 1);
        auxiliary.run(tableName, n ? `${baseKey}:${n}` : baseKey, json(row));
      }
      const importJob = telegram.prepare(`INSERT INTO file_import_jobs(id,owner,kind,status,doc,chat,user,file,digest,checkpoint,fields,received,added,duplicates,rejected,reasons,username,userid,cookiefile,credential,notified,error,target_id,previous_cookie,batch,content_hash,identity_proof,staging_owned) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`);
      for (const row of auxiliaryRows.file_import_jobs || []) importJob.run(row.id,row.owner,row.kind,row.status,row.doc,row.chat,row.user,row.file,row.digest,row.checkpoint,row.fields,row.received,row.added,row.duplicates,row.rejected,row.reasons,row.username,row.userid,row.cookiefile,row.credential,row.notified,row.error,row.target_id,row.previous_cookie,row.batch,row.content_hash,row.identity_proof,row.staging_owned);
      const importBatch = telegram.prepare(`INSERT INTO account_import_batches(id,owner,chat,user,status,revision,touched,prompt_id,prompt_revision,prompt_token,prompt_state,displayed,result,result_state,result_id,retired,prompt_attempts,collecting,prompt_signature) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`);
      for (const row of auxiliaryRows.account_import_batches || []) importBatch.run(row.id,row.owner,row.chat,row.user,row.status,row.revision,row.touched,row.prompt_id,row.prompt_revision,row.prompt_token,row.prompt_state,row.displayed,row.result,row.result_state,row.result_id,row.retired,row.prompt_attempts,row.collecting,row.prompt_signature);
      const importGroup = telegram.prepare('INSERT OR IGNORE INTO account_import_groups(token,job) VALUES(?,?)');
      for (const row of auxiliaryRows.account_import_groups || []) importGroup.run(row.token,row.job);
      const upload = telegram.prepare('INSERT INTO text_upload_inbox(id,owner,chat,user,doc,status,batch,attempts) VALUES(?,?,?,?,?,?,?,?)');
      for (const row of auxiliaryRows.text_upload_inbox || []) upload.run(row.id,row.owner,row.chat,row.user,row.doc,row.status,row.batch,row.attempts);
      const seen = telegram.prepare('INSERT OR IGNORE INTO import_seen(h,t) VALUES(?,?)');
      for (const row of auxiliaryRows.import_seen || []) seen.run(row.h,row.t);
      const protectedImport = telegram.prepare('INSERT OR IGNORE INTO import_protected(t) VALUES(?)');
      for (const row of auxiliaryRows.import_protected || []) protectedImport.run(row.t);
      const protectedCheck = telegram.prepare('INSERT INTO protected_state_checks(id,captured_at,before_json,after_json,changed_json) VALUES(?,?,?,?,?)');
      for (const row of auxiliaryRows.protected_state_checks || []) protectedCheck.run(row.id,row.captured_at,row.before_json,row.after_json,row.changed_json);
      const ui = state.telegramUi || {};
      telegram.prepare('INSERT INTO legacy_projection(key,value_json) VALUES(?,?)').run('telegramUi', json(ui));
      const users = telegram.prepare('INSERT INTO users(user_key,chat_id,user_id,payload_json,updated_at) VALUES(?,?,?,?,?)');
      for (const [key, value] of Object.entries(ui.users || {})) users.run(key, value.chatId == null ? null : String(value.chatId), value.userId == null ? null : String(value.userId), json(value), value.updatedAt ? new Date(value.updatedAt).toISOString() : new Date().toISOString());
      const panels = telegram.prepare('INSERT INTO panels(chat_id,message_id,signature,payload_json,updated_at) VALUES(?,?,?,?,?)');
      for (const [chatId, value] of Object.entries(ui.activePanelsByChatId || ui.dashboards || {})) panels.run(String(chatId), value.messageId || null, value.signature || null, json(value), value.updatedAt ? new Date(value.updatedAt).toISOString() : new Date().toISOString());
      for (const row of state.telegramNavigationReceipts || []) telegram.prepare('INSERT OR IGNORE INTO navigation_receipts(id,owner,action,received) VALUES(?,?,?,?)').run(row.id, row.owner, row.action, row.received);
    });
    transaction(monitoring, () => {
      upsertMeta(monitoring, 'schema', SCHEMA_VERSION); upsertMeta(monitoring, 'source_revision', revision); upsertMeta(monitoring, 'source_digest', sourceDigest);
      const diagnostic = monitoring.prepare('INSERT INTO diagnostics(id,observed_at,level,component,event,payload_json) VALUES(?,?,?,?,?,?)');
      for (const row of state.forensicLogs || []) diagnostic.run(String(row.id), row.timestamp || new Date().toISOString(), row.level || null, row.component || null, row.eventType || null, json(row));
    });
  } finally {
    publishing.close(); telegram.close(); monitoring.close();
  }
  for (const [key, file] of Object.entries(files)) {
    const destination = path.join(outputDir, DB_NAMES[key]);
    if (fs.existsSync(destination)) throw new Error(`REFUSING_TO_OVERWRITE_${destination}`);
    fs.renameSync(file, destination);
    for (const suffix of ['-wal', '-shm']) if (fs.existsSync(file + suffix)) fs.renameSync(file + suffix, destination + suffix);
  }
  fs.rmSync(tempDir, { recursive: true, force: true });
  return { outputDir, files: Object.values(DB_NAMES).map(name => path.join(outputDir, name)), sourceRevision: revision, sourceDigest };
}

function migrateFromStateFile(sourceFile, outputDir) {
  const source = openDatabase(sourceFile, { readOnly: true });
  let snapshot;
  try {
    source.exec('BEGIN');
    const row = stateRow(source);
    snapshot = { ...row, auxiliary: readAuxiliaryStateTables(source) };
  } finally {
    try { source.exec('ROLLBACK'); } finally { source.close(); }
  }
  return migrateStateObject(snapshot.state, snapshot.revision, snapshot.digest, outputDir, snapshot.auxiliary);
}

function getDashboardSnapshot(file, { day = null, now = new Date().toISOString() } = {}) {
  const db = openDatabase(file, { readOnly: true });
  try {
    db.exec('BEGIN');
    const cycle = db.prepare('SELECT state,run_id,started_at,updated_at,reason FROM cycle_state WHERE id=1').get() || { state: 'stopped', run_id: null };
    const counts = Object.fromEntries(db.prepare('SELECT state,count(*) AS count FROM posts GROUP BY state').all().map(row => [row.state, row.count]));
    const total = db.prepare('SELECT count(*) AS count FROM posts').get().count;
    const active = db.prepare("SELECT count(*) AS count FROM reservations WHERE phase IN ('claimed','dispatching')").get().count;
    const settings = Object.fromEntries(db.prepare('SELECT key,value_json FROM settings').all().map(row => [row.key, parse(row.value_json)]));
    const quotaDay = day || riyadhDay(new Date(now));
    const accounts = db.prepare(`SELECT a.id,a.username,a.enabled,a.exit_ip,a.vpn_resource,a.status,a.failures,a.check_generation,a.cookie_file,a.quota_json,COALESCE(q.used,0) AS quota_used FROM accounts a LEFT JOIN quota q ON q.account_id=a.id AND q.day=? ORDER BY a.position,a.id`).all(quotaDay).map(row => {
      const quota = parse(row.quota_json);
      const capacity = accountCapacity({ settings, posting: { quota: { [quotaDay]: { [row.id]: row.quota_used } } } }, { id: row.id, quota }, new Date(`${quotaDay}T12:00:00Z`));
      const { quota_json, ...account } = row;
      return { ...account, enabled: Boolean(row.enabled), quota_limit: quota, quotaRemaining: capacity.remaining };
    });
    const result = { cycle: { state: cycle.state, runId: cycle.run_id, startedAt: cycle.started_at, updatedAt: cycle.updated_at, reason: cycle.reason }, total, counts, active, accounts, quota: { day: quotaDay, dailyQuota: settings.dailyQuota }, vpnSlots: operationalValue(db, 'vpnSlots'), accountChecks: operationalValue(db, 'accountChecks'), observedAt: new Date(now).toISOString() };
    db.exec('ROLLBACK');
    return result;
  } catch (error) {
    try { db.exec('ROLLBACK'); } catch {}
    throw error;
  } finally { db.close(); }
}

function getPostsBatch(file, { state = 'pending', limit = 50, afterPosition = -1 } = {}) {
  if (!Number.isInteger(limit) || limit < 1 || limit > 50) throw new RangeError('BATCH_LIMIT_MUST_BE_1_TO_50');
  const db = openDatabase(file, { readOnly: true });
  try {
    return db.prepare(`SELECT id,position,content_hash,text,payload_json,state,created_at,reason,published_at,url,tweet_id,account_id,account_username,claimed_at,pre_dispatch_retries,attempt_json,result_json FROM posts WHERE state=? AND position>? ORDER BY position,id LIMIT ?`).all(state, afterPosition, limit).map(row => ({ ...row, payload: parse(row.payload_json, {}), attempt: parse(row.attempt_json), result: parse(row.result_json) }));
  } finally { db.close(); }
}

function postRecord(row) {
  const item = { ...parse(row.source_json, {}), id: row.id, state: row.state, payload: parse(row.payload_json, {}), preDispatchRetries: row.pre_dispatch_retries };
  for (const [key, column] of Object.entries({ attempt: 'attempt_json', archivedAttempt: 'archived_attempt_json', archivedAttempts: 'archived_attempts_json', ownerAssistedPackage: 'owner_assisted_package_json' })) {
    if (row[column] != null) item[key] = parse(row[column]); else delete item[key];
  }
  return item;
}
function operationalValue(db, key, fallback = {}) {
  return parse(db.prepare('SELECT value_json FROM operational_state WHERE key=?').get(key)?.value_json, fallback);
}

function claimNext(file, { runId, accountId, token, now = new Date().toISOString(), contentKey = null, postId = null } = {}) {
  if (!runId || !accountId || !token) throw new TypeError('runId, accountId and token are required');
  const db = openDatabase(file);
  try {
    return transaction(db, () => {
      const cycle = db.prepare('SELECT state,run_id FROM cycle_state WHERE id=1').get();
      if (cycle?.state !== 'running' || cycle.run_id !== runId) return null;
      const row = db.prepare('SELECT * FROM accounts WHERE id=?').get(accountId);
      if (!row || !row.enabled) return null;
      const account = { ...parse(row.source_json, {}), id: row.id, enabled: Boolean(row.enabled), status: row.status,
        cookieFile: row.cookie_file, checkGeneration: row.check_generation, username: row.username, userId: row.user_id,
        failures: row.failures, quota: parse(row.quota_json) };
      const settings = Object.fromEntries(db.prepare('SELECT key,value_json FROM settings').all().map(entry => [entry.key, parse(entry.value_json)]));
      const state = { settings, telegramUi: { accountChecks: operationalValue(db, 'accountChecks') } };
      if (!evaluateAccountUse(state, account, { nowMs: Date.parse(now), requireOwnerEnabled: true }).allowed || account.failures >= 3) return null;
      const day = riyadhDay(new Date(now));
      const used = db.prepare('SELECT used FROM quota WHERE day=? AND account_id=?').get(day, accountId)?.used || 0;
      const reserved = db.prepare('SELECT count(*) n FROM reservations WHERE account_id=?').get(accountId).n;
      const capacity = accountCapacity({ settings, posting: { quota: { [day]: { [accountId]: used } } } }, account, new Date(now));
      if (capacity.remaining <= reserved) return null;
      const post = db.prepare(`SELECT p.* FROM posts p WHERE p.claimable=1 AND p.state='pending' AND (? IS NULL OR p.id=?)
        AND (json_extract(p.payload_json,'$.account') IS NULL OR json_extract(p.payload_json,'$.account')='' OR json_extract(p.payload_json,'$.account')=?)
        AND NOT EXISTS(SELECT 1 FROM ambiguous_fences f WHERE f.content_key=COALESCE(NULLIF(p.text_key,''),p.content_hash,'post:'||p.id))
        AND NOT EXISTS(SELECT 1 FROM posts protected WHERE protected.text_key=p.text_key AND p.text_key<>'' AND protected.state<>'cancelled' AND protected.claimable=0)
        ORDER BY p.position,p.id LIMIT 1`).get(postId, postId, accountId);
      if (!post || !isClaimable(postRecord(post))) return null;
      if (contentKey && post.text !== contentKey) return null;
      const attempt = { phase: 'claimed', token, runId, accountId, startedAt: now,
        admission: { checkGeneration: account.checkGeneration, username: account.username, userId: account.userId, cookieFile: account.cookieFile, payloadDigest: sha256(json(stableValue(parse(post.payload_json)))) } };
      const changed = db.prepare("UPDATE posts SET state='processing',claimable=0,claimed_at=?,attempt_json=? WHERE id=? AND state='pending'").run(now, json(attempt), post.id);
      if (changed.changes !== 1) return null;
      db.prepare('INSERT INTO reservations(post_id,token,run_id,account_id,phase,claimed_at,source_json) VALUES(?,?,?,?,?,?,?)').run(post.id, token, runId, accountId, 'claimed', now, json(attempt));
      return { id: post.id, position: post.position, payload: parse(post.payload_json, {}), state: 'processing', attempt };
    });
  } finally { db.close(); }
}

function markDispatching(file, { postId, token, accountId, now = new Date().toISOString() } = {}) {
  if (!postId || !token || !accountId) throw new TypeError('postId, token and accountId are required');
  const db = openDatabase(file);
  try {
    return transaction(db, () => {
      const reservation = db.prepare('SELECT * FROM reservations WHERE post_id=? AND token=? AND account_id=?').get(postId, token, accountId);
      if (!reservation) throw Object.assign(new Error('CLAIM_TOKEN_MISMATCH'), { code: 'CLAIM_TOKEN_MISMATCH' });
      const post = db.prepare('SELECT * FROM posts WHERE id=?').get(postId);
      if (!post || post.state !== 'processing') throw Object.assign(new Error('POST_NOT_PROCESSING'), { code: 'POST_NOT_PROCESSING' });
      const previous = parse(post.attempt_json, {});
      const bound = parse(reservation.source_json, {}).admission;
      const cycle = db.prepare('SELECT state,run_id FROM cycle_state WHERE id=1').get();
      const row = db.prepare('SELECT * FROM accounts WHERE id=?').get(accountId);
      const account = row && { ...parse(row.source_json, {}), id: row.id, enabled: Boolean(row.enabled), status: row.status, cookieFile: row.cookie_file, checkGeneration: row.check_generation, username: row.username, userId: row.user_id, failures: row.failures, quota: parse(row.quota_json) };
      const settings = Object.fromEntries(db.prepare('SELECT key,value_json FROM settings').all().map(entry => [entry.key, parse(entry.value_json)]));
      const state = { settings, telegramUi: { accountChecks: operationalValue(db, 'accountChecks') } };
      const day = riyadhDay(new Date(now));
      const used = db.prepare('SELECT used FROM quota WHERE day=? AND account_id=?').get(day, accountId)?.used || 0;
      const remaining = account ? accountCapacity({ settings, posting: { quota: { [day]: { [accountId]: used } } } }, account, new Date(now)).remaining : 0;
      if (reservation.phase !== 'claimed' || reservation.dispatch_started_at || previous.phase !== 'claimed' ||
          previous.token !== token || previous.accountId !== accountId || previous.runId !== reservation.run_id ||
          cycle?.state !== 'running' || cycle.run_id !== reservation.run_id || !account || !bound ||
          !evaluateAccountUse(state, account, { nowMs: Date.parse(now), requireOwnerEnabled: true }).allowed || account.failures >= 3 || remaining <= 0 ||
          ['checkGeneration', 'username', 'userId', 'cookieFile'].some(key => bound[key] !== account[key]) ||
          bound.payloadDigest !== sha256(json(stableValue(parse(post.payload_json)))) || !isProvenPreDispatch(postRecord(post))) {
        throw Object.assign(new Error('DISPATCH_REJECTED'), { code: 'DISPATCH_REJECTED' });
      }
      const attempt = { ...previous, phase: 'dispatching', dispatchStartedAt: now };
      db.prepare("UPDATE posts SET attempt_json=? WHERE id=? AND state='processing'").run(json(attempt), postId);
      db.prepare("UPDATE reservations SET phase='dispatching', dispatch_started_at=?, source_json=? WHERE post_id=? AND token=?").run(now, json(attempt), postId, token);
      return { postId, phase: 'dispatching', token };
    });
  } finally { db.close(); }
}

function recoverInterruptedClaims(file, { now = new Date().toISOString(), reason = 'crash_recovery' } = {}) {
  const db = openDatabase(file);
  try {
    return transaction(db, () => {
      const rows = db.prepare(`SELECT p.*, r.post_id AS r_post_id, r.token AS r_token, r.phase AS r_phase, r.dispatch_started_at AS r_dispatch_started_at, r.claimed_at AS r_claimed_at FROM posts p LEFT JOIN reservations r ON r.post_id = p.id WHERE p.state IN ('processing', 'dispatch_started') OR r.post_id IS NOT NULL ORDER BY COALESCE(r.claimed_at, p.claimed_at, ''), p.position, p.id`).all();
      const recovered = { preDispatch: [], ambiguous: [] };
      const addFence = db.prepare('INSERT OR IGNORE INTO ambiguous_fences(content_key,created_at,source_json) VALUES(?,?,?)');
      for (const row of rows) {
        if (row.state !== 'processing' && row.state !== 'dispatch_started') {
          if (row.r_post_id != null) db.prepare('DELETE FROM reservations WHERE post_id=? AND token=?').run(row.r_post_id, row.r_token);
          continue;
        }
        const attempt = parse(row.attempt_json, {}) || {};
        const attemptToken = row.r_token || attempt.token || null;
        const hasDispatchEvidence = row.state !== 'processing' || !isProvenPreDispatch(postRecord(row)) || (row.r_post_id != null && (row.r_phase !== 'claimed' || Boolean(row.r_dispatch_started_at)));
        if (!hasDispatchEvidence) {
          db.prepare("UPDATE posts SET state='pending', claimable=CASE WHEN pre_dispatch_retries+1<? THEN 1 ELSE 0 END, claimed_at=NULL, archived_attempt_json=COALESCE(attempt_json, archived_attempt_json), attempt_json=NULL, pre_dispatch_retries=pre_dispatch_retries+1, reason=? WHERE id=? AND state='processing'").run(MAX_PRE_DISPATCH_RETRIES, reason, row.id);
          if (row.r_post_id != null) db.prepare('DELETE FROM reservations WHERE post_id=? AND token=?').run(row.r_post_id, row.r_token);
          recovered.preDispatch.push(row.id);
          continue;
        }
        const fence = textKey(row.text) || row.content_hash || `post:${row.id}`;
        addFence.run(fence, now, json({ postId: row.id, token: attemptToken, reason, recoveredAt: now }));
        db.prepare("UPDATE posts SET state='ambiguous', claimable=0, claimed_at=NULL, archived_attempt_json=COALESCE(attempt_json, archived_attempt_json), attempt_json=NULL, reason=?, result_json=? WHERE id=? AND state IN ('processing', 'dispatch_started')").run(reason, json({ reason, attemptToken, recoveredAt: now }), row.id);
        if (row.r_post_id != null) db.prepare('DELETE FROM reservations WHERE post_id=? AND token=?').run(row.r_post_id, row.r_token);
        recovered.ambiguous.push(row.id);
      }
      return recovered;
    });
  } finally { db.close(); }
}

function stableValue(value) {
  if (Array.isArray(value)) return value.map(stableValue);
  if (value && typeof value === 'object') return Object.fromEntries(Object.keys(value).sort().map(key => [key, stableValue(value[key])]));
  return value;
}

function completionSignature({ postId, token, accountId, outcome, url, tweetId, result, day, outbox }) {
  return json(stableValue({
    postId, token, accountId, outcome, url: url ?? null, tweetId: tweetId == null ? null : String(tweetId),
    result: result ?? null, day: day || null,
    outbox: outbox ? { id: outbox.id ?? null, dedupeKey: outbox.dedupeKey ?? null, kind: outbox.kind ?? null, payload: outbox.payload ?? null } : null
  }));
}

function completePublish(file, { postId, token, accountId, outcome = 'published', now = new Date().toISOString(), url = null, tweetId = null, result = null, day = riyadhDay(new Date(now)), outbox = null } = {}) {
  if (!postId || !token || !accountId) throw new TypeError('postId, token and accountId are required');
  const signature = completionSignature({ postId, token, accountId, outcome, url, tweetId, result, day, outbox });
  const fenceKey = `complete:${postId}:${token}`;
  const db = openDatabase(file);
  try {
    return transaction(db, () => {
      const existingFence = db.prepare('SELECT source_json FROM idempotency_fences WHERE fence_key=? AND fence_type=?').get(fenceKey, 'publication_completion');
      if (existingFence) {
        const record = parse(existingFence.source_json, null);
        if (!record || record.signature !== signature) throw Object.assign(new Error('IDEMPOTENCY_CONFLICT'), { code: 'IDEMPOTENCY_CONFLICT' });
        return record.returnValue;
      }
      const reservation = db.prepare('SELECT * FROM reservations WHERE post_id=? AND token=?').get(postId, token);
      if (!reservation || reservation.account_id !== accountId) throw Object.assign(new Error('CLAIM_TOKEN_MISMATCH'), { code: 'CLAIM_TOKEN_MISMATCH' });
      const account = db.prepare('SELECT id FROM accounts WHERE id=?').get(accountId);
      if (!account) throw Object.assign(new Error('ACCOUNT_NOT_FOUND'), { code: 'ACCOUNT_NOT_FOUND' });
      const post = db.prepare('SELECT * FROM posts WHERE id=?').get(postId);
      if (!post || post.state !== 'processing') throw Object.assign(new Error('POST_NOT_PROCESSING'), { code: 'POST_NOT_PROCESSING' });
      const nextState = outcome === 'published' ? 'published' : outcome === 'ambiguous' ? 'ambiguous' : 'failed';
      const nextResult = result == null ? null : json(result);
      const changed = db.prepare('UPDATE posts SET state=?,claimable=0,claimed_at=NULL,archived_attempt_json=COALESCE(attempt_json, archived_attempt_json),attempt_json=NULL,published_at=?,url=?,tweet_id=?,account_id=?,account_username=(SELECT username FROM accounts WHERE id=?),result_json=?,reason=? WHERE id=? AND state=\'processing\'').run(nextState, outcome === 'published' ? now : null, url, tweetId == null ? null : String(tweetId), accountId, accountId, nextResult, outcome === 'published' ? null : outcome, postId);
      if (changed.changes !== 1) throw new Error('POST_UPDATE_CONFLICT');
      db.prepare('DELETE FROM reservations WHERE post_id=? AND token=?').run(postId, token);
      if (outcome === 'published') db.prepare('INSERT INTO quota(day,account_id,used) VALUES(?,?,1) ON CONFLICT(day,account_id) DO UPDATE SET used=used+1').run(day, accountId);
      if (outcome === 'ambiguous') {
        const fence = post.text_key || post.content_hash || `post:${postId}`;
        db.prepare('INSERT OR IGNORE INTO ambiguous_fences(content_key,created_at,source_json) VALUES(?,?,?)').run(fence, now, json({ postId, token, reason: 'ambiguous_completion', createdAt: now }));
      }
      if (outbox) {
        const id = String(outbox.id || `post:${postId}:${nextState}`); const dedupe = String(outbox.dedupeKey || id);
        const sequence = db.prepare('SELECT COALESCE(MAX(sequence_no), -1) + 1 AS next_sequence FROM outbox').get().next_sequence;
        const payload = json(outbox.payload || { postId, outcome: nextState });
        const kind = outbox.kind || 'publication';
        const existing = db.prepare('SELECT id,dedupe_key,kind,payload_json FROM outbox WHERE id=? OR dedupe_key=?').all(id, dedupe);
        if (existing.length && (existing.length !== 1 || existing[0].id !== id || existing[0].dedupe_key !== dedupe || existing[0].kind !== kind || json(stableValue(parse(existing[0].payload_json))) !== json(stableValue(parse(payload))))) {
          throw Object.assign(new Error('OUTBOX_IDEMPOTENCY_CONFLICT'), { code: 'OUTBOX_IDEMPOTENCY_CONFLICT' });
        }
        if (!existing.length) db.prepare('INSERT INTO outbox(id,sequence_no,dedupe_key,kind,status,payload_json,created_at,source_json) VALUES(?,?,?,?,?,?,?,?)').run(id, sequence, dedupe, kind, 'pending', payload, now, json(outbox));
      }
      const returnValue = { postId, state: nextState, quotaIncremented: outcome === 'published' };
      db.prepare('INSERT INTO idempotency_fences(fence_key,fence_type,post_id,created_at,source_json) VALUES(?,?,?,?,?)').run(fenceKey, 'publication_completion', postId, now, json({ signature, returnValue }));
      return returnValue;
    });
  } finally { db.close(); }
}

module.exports = {
  SCHEMA_VERSION, DB_NAMES, openDatabase, transaction, createPublishingSchema, createTelegramSchema, createMonitoringSchema,
  migrateStateObject, migrateFromStateFile, getDashboardSnapshot, getPostsBatch, claimNext, markDispatching, recoverInterruptedClaims, completePublish, stateRow, parse, json
};

'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { performance } = require('node:perf_hooks');
const { Worker } = require('node:worker_threads');
let DatabaseSync;
try {
  ({ DatabaseSync } = require('node:sqlite'));
} catch (err) {
  throw new Error(`NODE_SQLITE_UNAVAILABLE: node:sqlite requires Node.js >= 22.5.0 (running on ${process.version}): ${err.message}`);
}

function secureFileMode(file, { missing = false } = {}) {
  let stat;
  try { stat = fs.lstatSync(file); }
  catch (error) { if (missing && error.code === 'ENOENT') return; throw error; }
  if (!stat.isFile()) throw new Error('SQLite path must be a regular file, not a symlink');
  // Never open/close live database, SHM or WAL descriptors outside SQLite:
  // close releases this process's POSIX locks, including other connections'.
  // The canonical parent is private; reject nonregular paths before chmod.
  if ((stat.mode & 0o777) !== 0o600) fs.chmodSync(file, 0o600);
}

function getProtectedProdDbPaths() {
  const dirs = [
    path.resolve(__dirname, '../data'),
  ];
  if (process.env.BOT_PRODUCTION_DATA_DIR) {
    dirs.push(path.resolve(process.env.BOT_PRODUCTION_DATA_DIR));
  }
  const paths = new Set();
  for (const dir of dirs) {
    const resolvedDir = path.resolve(dir);
    paths.add(path.join(resolvedDir, 'state.sqlite'));
    try {
      if (fs.existsSync(resolvedDir)) {
        paths.add(path.join(fs.realpathSync(resolvedDir), 'state.sqlite'));
      }
    } catch {}
  }
  return Array.from(paths);
}

function getCanonicalProdDbPath() {
  const paths = getProtectedProdDbPaths();
  return paths[0];
}

function resolveProductionDbPath() {
  return getCanonicalProdDbPath();
}

function isTestEnvironment() {
  return Boolean(
    process.env.NODE_ENV === 'test' ||
    process.env.NODE_TEST_CONTEXT ||
    process.env.npm_lifecycle_event === 'test' ||
    process.env.YJ_TEST_MODE === '1' ||
    process.execArgv.some(arg => typeof arg === 'string' && (arg.includes('test') || arg.includes('--test'))) ||
    process.argv.some(arg => typeof arg === 'string' && (arg.includes('test') || arg.includes('--test')))
  );
}

function isTargetingProd(filePath) {
  if (!filePath) return false;
  const protectedPaths = getProtectedProdDbPaths();
  try {
    const resolved = path.resolve(filePath);
    if (protectedPaths.includes(resolved)) return true;
    let targetStat = null;
    if (fs.existsSync(resolved)) {
      const real = fs.realpathSync(resolved);
      if (protectedPaths.includes(real)) return true;
      try { targetStat = fs.statSync(resolved); } catch {}
    }
    const dir = path.dirname(resolved);
    if (fs.existsSync(dir)) {
      const canonicalKey = path.join(fs.realpathSync(dir), path.basename(resolved));
      if (protectedPaths.includes(canonicalKey)) return true;
    }
    if (targetStat) {
      for (const prodPath of protectedPaths) {
        try {
          if (fs.existsSync(prodPath)) {
            const prodStat = fs.statSync(prodPath);
            if (prodStat.dev === targetStat.dev && prodStat.ino === targetStat.ino) {
              return true;
            }
          }
        } catch {}
      }
    }
  } catch {}
  return false;
}

function assertMutationAllowed(key) {
  if (isTestEnvironment()) {
    if (isTargetingProd(key)) {
      const err = new Error('PROD_DB_MUTATION_FORBIDDEN_IN_TEST (PRODUCTION_DB_MUTATION_FORBIDDEN): Tests are strictly forbidden from mutating the production database (state.sqlite). Use an isolated temporary database in a temporary test directory.');
      err.code = 'PROD_DB_MUTATION_FORBIDDEN_IN_TEST';
      throw err;
    }
  }
}

function isMutatorEnvelope(value, draft) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || value === draft) return false;
  const keys = Object.keys(value);
  if (keys.length !== 2 || !keys.includes('state') || !keys.includes('result')) return false;
  return value.state !== null && typeof value.state === 'object';
}

// Writers on one canonical path remain ordered. Reads do not use this queue:
// WAL gives them an independent snapshot, while the queue still fences all
// synchronous mutations and preserves their commit order.
const queues = new Map();
function serialize(key, fn) {
  const enqueuedAt = performance.now();
  const previous = queues.get(key) || Promise.resolve();
  const operation = previous.then(() => fn({ queueWaitMs: performance.now() - enqueuedAt }));
  const settled = operation.catch(() => {});
  queues.set(key, settled);
  settled.then(() => { if (queues.get(key) === settled) queues.delete(key); });
  return operation;
}

class SqliteStore {
  constructor(file, initial = {}, { legacyFile, readOnly = false } = {}) {
    this.file = path.resolve(file);
    this.initial = structuredClone(initial);
    this.legacyFile = legacyFile ? path.resolve(legacyFile) : null;
    this.readOnly = Boolean(readOnly);
    this.state = null;
    this.db = null;
    this.closed = false;
    this.lastSlowReadLog = 0;
    this.activeReaders = new Set();
    this.readerTasks = new Set();
    this.closePromise = null;
    this.mutationGeneration = 0;
    this.performanceMetrics = [];
    this.loadSequence = 0;
    this.publishedLoadSequence = 0;
    // Resolve aliases of the parent directory so different instances share a queue.
    const directory = path.dirname(this.file);
    if (!this.readOnly && (!isTestEnvironment() || !isTargetingProd(this.file))) {
      fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
      fs.chmodSync(directory, 0o700);
    }
    this.key = path.join(fs.existsSync(directory) ? fs.realpathSync(directory) : directory, path.basename(this.file));
  }

  _open() {
    if (this.closed) throw new Error('Store is closed');
    if (this.db) return;
    const isProtectedReadOnly = this.readOnly || (isTestEnvironment() && isTargetingProd(this.key));
    if (isProtectedReadOnly) {
      const stat = fs.lstatSync(this.key);
      if (!stat.isFile()) throw new Error('SQLite path must be a regular file, not a symlink');
      this.created = false;
      const db = new DatabaseSync(this.key, { readOnly: true });
      try {
        db.exec('PRAGMA busy_timeout=5000; PRAGMA query_only=ON;');
        this.db = db;
      } catch (error) { db.close(); throw error; }
      return;
    }
    // Refuse symlinks before chmod/SQLite open; the private canonical parent
    // is the trust boundary for subsequent SQLite-managed path operations.
    let fd;
    try {
      fd = fs.openSync(this.key, fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
      this.created = true;
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      this.created = false;
    }
    if (fd !== undefined) fs.closeSync(fd);
    secureFileMode(this.key);
    for (const suffix of ['-wal', '-shm']) secureFileMode(this.key + suffix, { missing: true });
    const db = new DatabaseSync(this.key);
    try {
      db.exec('PRAGMA busy_timeout=30000; PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA wal_autocheckpoint=1000;');
      for (const suffix of ['-wal', '-shm']) {
        secureFileMode(this.key + suffix, { missing: true });
      }
      this.db = db;
    } catch (error) { db.close(); throw error; }
  }

  _transaction(fn, { immediate = true } = {}) {
    // A plain SELECT must not reserve the database writer lock. Defer the
    // transaction for load(), but retain BEGIN IMMEDIATE for all mutations.
    const lockStarted = performance.now();
    this.db.exec(immediate ? 'BEGIN IMMEDIATE' : 'BEGIN');
    const sqliteLockMs = performance.now() - lockStarted;
    try {
      const bodyStarted = performance.now();
      const result = fn();
      const transactionBodyMs = performance.now() - bodyStarted;
      if (result && typeof result.then === 'function') {
        try { this.db.exec('ROLLBACK'); } catch {}
        const err = new TypeError('TRANSACTION_ASYNC_YIELD (ASYNC_TRANSACTION_FORBIDDEN): SQLite transaction must be synchronous; cannot hold locks across async Promise');
        err.code = 'ASYNC_TRANSACTION_FORBIDDEN';
        throw err;
      }
      const commitStarted = performance.now();
      this.db.exec('COMMIT');
      const sqliteCommitMs = performance.now() - commitStarted;
      this.lastTransactionMetrics = { sqliteLockMs, transactionBodyMs, sqliteCommitMs };
      return result;
    } catch (error) {
      try { this.db.exec('ROLLBACK'); } catch {} throw error;
    }
  }

  _recordPerformance(kind, metrics = {}) {
    const entry = { kind, ...metrics };
    this.performanceMetrics.push(entry);
    if (this.performanceMetrics.length > 128) this.performanceMetrics.shift();
    return entry;
  }

  _readRecord() {
    const version = this.db.prepare('PRAGMA user_version').get().user_version;
    if (version === 0) {
      // An existing uninitialized file may be a damaged former authority.
      // Never silently restore legacy state into it.
      if (!this.created) throw new Error('Existing SQLite store is uninitialized or corrupt');
      const objects = this.db.prepare("SELECT count(*) AS n FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").get().n;
      if (objects !== 0) throw new Error('Unrecognized SQLite store schema');
      let value = structuredClone(this.initial);
      if (this.legacyFile) {
        try { value = JSON.parse(fs.readFileSync(this.legacyFile, 'utf8')); }
        catch (error) { if (error.code !== 'ENOENT') throw error; }
      }
      const json = this._encode(value);
      this.db.exec('CREATE TABLE state (id INTEGER PRIMARY KEY CHECK (id = 1), json TEXT NOT NULL, revision INTEGER NOT NULL CHECK (revision >= 0)); PRAGMA user_version=1');
      this.db.prepare('INSERT INTO state (id, json, revision) VALUES (1, ?, 0)').run(json);
      return { data: JSON.parse(json), revision: 0 };
    }
    if (version !== 1) throw new Error('Unsupported SQLite store version');
    const rows = this.db.prepare('SELECT id, json, revision FROM state').all();
    if (rows.length !== 1 || rows[0].id !== 1 || !Number.isSafeInteger(rows[0].revision) || rows[0].revision < 0) throw new Error('Invalid SQLite store record');
    return { data: JSON.parse(rows[0].json), revision: rows[0].revision };
  }

  _readOrInitialize() {
    return this._readRecord().data;
  }

  _encode(value) {
    const json = JSON.stringify(value);
    if (json === undefined) throw new TypeError('State must be JSON serializable');
    return json;
  }

  _loadExisting() {
    return new Promise((resolve, reject) => {
      const worker = new Worker(path.join(__dirname, 'stateReader.js'), { workerData: { file: this.key } });
      this.activeReaders.add(worker);
      this.reader = worker;
      let state, snapshot, metrics, done = false, failure;
      const timeout = setTimeout(() => {
        failure = new Error('SQLite reader timed out');
        failure.code = 'SQLITE_READER_TIMEOUT';
        void worker.terminate();
      }, 30000);
      function assign(root, keys, value) {
        if (!keys.length) return value;
        let parent = root;
        for (let i = 0; i < keys.length - 1; i++) parent = parent[keys[i]];
        const last = keys.at(-1);
        if (Array.isArray(parent) || last !== '__proto__') {
          parent[last] = value;
        } else {
          // JSON keys such as __proto__ must remain own data properties.
          Object.defineProperty(parent, last, { value, enumerable: true, configurable: true, writable: true });
        }
        return root;
      }
      worker.on('message', message => {
        if (failure) return;
        try {
          if (message.error) {
            failure = Object.assign(new Error(message.error.message), { code: message.error.code, name: message.error.name });
            void worker.terminate();
          } else if (message.ready) {
            metrics = message.metrics || {};
            worker.postMessage('next');
          } else if (message.done) {
            done = true;
          } else {
            for (const entry of message.chunk || []) {
              let value = entry.container === 'array' ? new Array(entry.length) : entry.container === 'object' ? {} : entry.value;
              if (Object.prototype.hasOwnProperty.call(entry, 'text')) {
                let previous = state;
                if (entry.append) for (const key of entry.path) previous = previous[key];
                value = (entry.append ? previous : '') + entry.text;
                state = assign(state, entry.path, value);
                snapshot = assign(snapshot, entry.path, value); // Strings are immutable.
              } else if (entry.container) {
                const sVal = entry.container === 'array' ? new Array(entry.length) : {};
                state = assign(state, entry.path, value);
                snapshot = assign(snapshot, entry.path, sVal);
              } else if (value === null || typeof value !== 'object') {
                state = assign(state, entry.path, value);
                snapshot = assign(snapshot, entry.path, value);
              } else {
                state = assign(state, entry.path, value);
                snapshot = assign(snapshot, entry.path, structuredClone(value));
              }
            }
            // Let pending timers/navigation run between bounded IPC chunks.
            setImmediate(() => { if (!failure && !done) worker.postMessage('next'); });
          }
        } catch (error) { failure = error; void worker.terminate(); }
      });
      worker.on('error', error => { failure = error; });
      worker.on('exit', code => {
        clearTimeout(timeout);
        this.activeReaders.delete(worker);
        if (this.reader === worker) this.reader = null;
        if (failure) reject(failure);
        else if (!done || code !== 0) reject(new Error(`SQLite reader exited before completion (${code})`));
        else resolve({ state, snapshot, metrics });
      });
    });
  }

  async load() {
    const enqueuedAt = performance.now();
    this._open();
    const loadSequence = ++this.loadSequence;
    const mutationGeneration = this.mutationGeneration;
    const version = this.db.prepare('PRAGMA user_version').get().user_version;
    let state, snapshot, readerMetrics = {};
    // Only a newly-created empty file needs the writer queue for schema/state
    // initialization. Existing canonical reads use their own read-only WAL
    // connection and therefore never wait behind a full-state writer.
    if (this.created && version === 0) {
      ({ state, snapshot } = await serialize(this.key, () => {
        const startedAt = performance.now();
        const initialized = this._transaction(() => this._readOrInitialize(), { immediate: false });
        return { state: initialized, snapshot: structuredClone(initialized), readerMetrics: { initializeMs: performance.now() - startedAt } };
      }));
    } else {
      const readerTask = this._loadExisting();
      this.readerTasks.add(readerTask);
      try {
        ({ state, snapshot, metrics: readerMetrics } = await readerTask);
      } finally {
        this.readerTasks.delete(readerTask);
      }
    }
    // A later-started read may finish first. Do not let an older snapshot
    // overwrite a newer committed mirror, while each caller still receives the
    // exact snapshot it requested.
    if (mutationGeneration === this.mutationGeneration && loadSequence > this.publishedLoadSequence) {
      this.state = state;
      this.publishedLoadSequence = loadSequence;
    } else if (mutationGeneration !== this.mutationGeneration) {
      // A write committed while this snapshot was being assembled. The caller
      // still receives its valid read snapshot, but never let that older view
      // replace the mutation's authoritative in-process mirror.
      this.publishedLoadSequence = Math.max(this.publishedLoadSequence, loadSequence);
    }
    const doneAt = performance.now();
    const totalMs = doneAt - enqueuedAt;
    const metrics = {
      totalMs,
      queueWaitMs: 0,
      sqliteBeginMs: readerMetrics.beginMs || 0,
      sqlSelectMs: readerMetrics.selectMs || 0,
      jsonParseMs: readerMetrics.jsonParseMs || 0,
      sqliteCommitMs: readerMetrics.commitMs || 0,
      readerOpenMs: readerMetrics.openedMs || 0,
      ipcAndAssemblyMs: Math.max(0, totalMs - (readerMetrics.openedMs || 0) - (readerMetrics.beginMs || 0) - (readerMetrics.selectMs || 0) - (readerMetrics.jsonParseMs || 0) - (readerMetrics.commitMs || 0))
    };
    this.performanceMetrics.push(metrics);
    if (this.performanceMetrics.length > 128) this.performanceMetrics.shift();
    const nav=require('./telegram').navigationContext.getStore();
    if(nav){nav.databaseMs=(nav.databaseMs||0)+totalMs;nav.databaseCalls=(nav.databaseCalls||0)+1;}
    if (totalMs >= 250 && Date.now() - this.lastSlowReadLog >= 30_000) {
      this.lastSlowReadLog = Date.now();
      try {
        process.stderr.write(JSON.stringify({
          event: 'sqlite_slow_read',
          at: new Date().toISOString(),
          totalMs: Math.round(totalMs),
          queueWaitMs: 0,
          readAndCloneMs: Math.round(totalMs),
          sqliteBeginMs: Math.round(metrics.sqliteBeginMs),
          sqlSelectMs: Math.round(metrics.sqlSelectMs),
          jsonParseMs: Math.round(metrics.jsonParseMs),
          sqliteCommitMs: Math.round(metrics.sqliteCommitMs),
          ipcAndAssemblyMs: Math.round(metrics.ipcAndAssemblyMs)
        }) + '\n');
      } catch {
        // Logging must never change the transaction's success or stall reads.
      }
    }
    return snapshot;
  }

  onMutation(listener) { this.mutationListeners ||= new Set(); this.mutationListeners.add(listener); return ()=>this.mutationListeners.delete(listener); }
  _notifyMutation(state) { for(const listener of this.mutationListeners||[]) { try { listener(state); } catch {} } }
  async save(next) {
    assertMutationAllowed(this.key);
    const snapshot = structuredClone(next);
    const requestedAt = performance.now();
    return serialize(this.key, ({ queueWaitMs = 0 } = {}) => {
      this._open();
      const result = this._transaction(() => {
        const { revision } = this._readRecord();
        const json = this._encode(snapshot);
        const res = this.db.prepare('UPDATE state SET json = ?, revision = revision + 1 WHERE id = 1 AND revision = ?').run(json, revision);
        if (res.changes !== 1) {
          throw Object.assign(new Error(`Optimistic concurrency conflict at revision ${revision}`), { code: 'OPTIMISTIC_CONCURRENCY_CONFLICT' });
        }
        return JSON.parse(json);
      });
      const tx = this.lastTransactionMetrics || {};
      this.mutationGeneration++;
      this._recordPerformance('write', { totalMs: performance.now() - requestedAt, queueWaitMs, ...tx });
      this.state = structuredClone(result);
      this._notifyMutation(result);
      return structuredClone(result);
    });
  }

  async update(mutator) {
    assertMutationAllowed(this.key);
    if (this.readOnly) {
      const err = new Error('READ_ONLY_STORE: Cannot call update() on a read-only SqliteStore');
      err.code = 'READ_ONLY_STORE';
      throw err;
    }
    const requestedAt = performance.now();
    return serialize(this.key, async ({ queueWaitMs = 0 } = {}) => {
      this._open();
      let attempts = 0;
      while (attempts < 3) {
        attempts++;
        let envelope = false;
        let mutatorResult;
        try {
          const result = this._transaction(() => {
            const { data: current, revision } = this._readRecord();
            const draft = structuredClone(current);
            const rawNext = mutator(draft);
            if (rawNext && typeof rawNext.then === 'function') {
              return rawNext;
            }
            envelope = isMutatorEnvelope(rawNext, draft);
            let nextState = envelope ? rawNext.state : (rawNext === undefined ? draft : rawNext);
            // Validate the return payload before COMMIT: a rejected update
            // must not have durably changed state or notified projections.
            mutatorResult = envelope ? structuredClone(rawNext.result) : undefined;
            let json = this._encode(nextState);
            let res = this.db.prepare('UPDATE state SET json = ?, revision = revision + 1 WHERE id = 1 AND revision = ?').run(json, revision);
            if (res.changes !== 1) {
              if (attempts < 3) {
                attempts++;
                const { data: freshCurrent, revision: freshRevision } = this._readRecord();
                const freshDraft = structuredClone(freshCurrent);
                const freshRawNext = mutator(freshDraft);
                if (freshRawNext && typeof freshRawNext.then === 'function') {
                  return freshRawNext;
                }
                envelope = isMutatorEnvelope(freshRawNext, freshDraft);
                nextState = envelope ? freshRawNext.state : (freshRawNext === undefined ? freshDraft : freshRawNext);
                mutatorResult = envelope ? structuredClone(freshRawNext.result) : undefined;
                json = this._encode(nextState);
                res = this.db.prepare('UPDATE state SET json = ?, revision = revision + 1 WHERE id = 1 AND revision = ?').run(json, freshRevision);
              }
              if (res.changes !== 1) {
                throw Object.assign(new Error(`Optimistic concurrency conflict at revision ${revision}`), { code: 'OPTIMISTIC_CONCURRENCY_CONFLICT' });
              }
            }
            return JSON.parse(json);
          }, { immediate: true });
          this.state = structuredClone(result);
          this._notifyMutation(result);
          const returned = structuredClone(result);
          if (envelope) {
            if (!Object.prototype.hasOwnProperty.call(returned, 'state')) {
              Object.defineProperty(returned, 'state', {
                value: structuredClone(result),
                enumerable: false,
                configurable: true,
                writable: true,
              });
            }
            if (!Object.prototype.hasOwnProperty.call(returned, 'result')) {
              Object.defineProperty(returned, 'result', {
                value: structuredClone(mutatorResult),
                enumerable: false,
                configurable: true,
                writable: true,
              });
            }
          }
          const tx = this.lastTransactionMetrics || {};
          this.mutationGeneration++;
          this._recordPerformance('write', { totalMs: performance.now() - requestedAt, queueWaitMs, attempts, ...tx });
          return returned;
        } catch (err) {
          const isBusy = /(?:SQLITE_BUSY|SQLITE_LOCKED|database is locked|database is busy)/i.test(
            String(err?.code || '') + ' ' + String(err?.message || '')
          );
          if ((err.code === 'OPTIMISTIC_CONCURRENCY_CONFLICT' || isBusy) && attempts < 3) {
            if (isBusy) {
              await new Promise(resolve => setTimeout(resolve, 25 * attempts));
            }
            continue;
          }
          throw err;
        }
      }
    });
  }

  // Small UI projections avoid parsing/cloning the canonical queue on navigation.
  async section(name) {
    const started=performance.now(),nav=require('./telegram').navigationContext.getStore();
    if (!['telegramUi','settings','accounts','linkOutbox','linkReportState','cycle','vpnSlots','posting','items'].includes(name)) throw new Error('INVALID_SECTION');
    return serialize(this.key + ':telegram-ui', () => {
      this._open();
      const version=this.db.prepare('PRAGMA data_version').get().data_version;
      if(this.externalVersion!=null&&version!==this.externalVersion)this._notifyMutation(null);
      this.externalVersion=version;
      return this._transaction(() => {
        this._readRecordForImport();
        const value = this.db.prepare('SELECT json_extract(json, ?) AS value FROM state WHERE id=1').get('$.'+name).value;
        if(nav){nav.databaseMs=(nav.databaseMs||0)+performance.now()-started;nav.databaseCalls=(nav.databaseCalls||0)+1;}
        return value == null ? {} : JSON.parse(value);
      }, { immediate:false });
    });
  }
  async patchUiUser(key, patch) {
    const started=performance.now(),nav=require('./telegram').navigationContext.getStore();
    return this.importTransaction(db => {
      const root = JSON.parse(db.prepare("SELECT json_extract(json,'$.telegramUi') AS v FROM state WHERE id=1").get().v || '{}');
      root.users ||= {}; root.users[key] = { ...(root.users[key] || {}), ...patch };
      db.prepare("UPDATE state SET json=json_set(json,'$.telegramUi',json(?)),revision=revision+1 WHERE id=1").run(JSON.stringify(root));
      return root.users;
    },{uiOnly:true, _afterCommit:users=>{
      // Publish only after COMMIT, still inside the writer queue so a later
      // canonical mutation cannot be overwritten by this older UI mirror.
      if(this.navigationUi){this.navigationUi.users=users;for(const[k,p]of this.navigationUi.pending)this.navigationUi.users[k]={...(this.navigationUi.users[k]||{}),...p};}
    }}).then(()=>undefined).finally(()=>{if(nav){nav.databaseMs=(nav.databaseMs||0)+performance.now()-started;nav.databaseCalls=(nav.databaseCalls||0)+1;}});
  }
  async telegramProgress(next) {
    return this.importTransaction(db => { const saved=this.navigationUi?.persist(db); const result=db.prepare("UPDATE state SET json=json_set(json,'$.telegram',json(?)),revision=revision+1 WHERE id=1").run(JSON.stringify(next));return {result,saved}; },{uiOnly:true}).then(({result,saved})=>{this.navigationUi?.committed(saved);return result;});
  }

  // Import batches share the exact writer serialization/transaction boundary.
  // SQL JSON iteration avoids materializing the complete post queue in JS.
  async importTransaction(fn, { uiOnly = false, _afterCommit } = {}) {
    assertMutationAllowed(this.key);
    if (this.readOnly) throw new Error('READ_ONLY_STORE');
    // UI receipts/progress contain no business decisions. Their synchronous
    // transactions can run while a full-state worker is assembling a read.
    // JS transactions never yield, so they cannot overlap another writer.
    return serialize(uiOnly ? this.key + ':telegram-ui' : this.key, () => {
      this._open();
      const version=this.db.prepare('PRAGMA data_version').get().data_version;
      if(this.externalVersion!=null&&version!==this.externalVersion)this._notifyMutation(null);
      this.externalVersion=version;
      const changedBefore=this.db.prepare('SELECT total_changes() n').get().n;
      const result = this._transaction(() => { this._readRecordForImport(); return fn(this.db); });
      const changed=this.db.prepare('SELECT total_changes() n').get().n!==changedBefore;
      this.state = null;
      if(!uiOnly&&changed)this._notifyMutation(null);
      _afterCommit?.(result);
      return result;
    });
  }
  _readRecordForImport() {
    const version = this.db.prepare('PRAGMA user_version').get().user_version;
    if (version === 0) this._readRecord();
    else if (version !== 1) throw new Error('Unsupported SQLite store version');
  }

  async hasInFlightPostForAccount(accountId) {
    const state = await this.load();
    return (state.items || []).some(i => ['processing', 'dispatch_started'].includes(i.state) && (i.attempt?.accountId === accountId || i.accountId === accountId));
  }

  async claimNavigationReceipt(id, owner, action, received = Date.now()) {
    return this.importTransaction(db => {
      db.exec('CREATE TABLE IF NOT EXISTS telegram_navigation_receipts(id TEXT PRIMARY KEY,owner TEXT NOT NULL,action TEXT NOT NULL,received INTEGER NOT NULL)');
      return db.prepare('INSERT OR IGNORE INTO telegram_navigation_receipts VALUES(?,?,?,?)').run(String(id), String(owner), String(action), Number(received)).changes === 1;
    }, { uiOnly: true });
  }

  async saveUiPanel(id, panel, isCurrent = () => true) {
    let saved = false;
    await this.importTransaction(db => {
      if (!isCurrent()) return;
      const root = JSON.parse(db.prepare("SELECT json_extract(json,'$.telegramUi') v FROM state WHERE id=1").get().v || '{}');
      root.users ||= {}; root.dashboards ||= {}; root.activePanelsByChatId ||= {};
      root.users[id.key] ||= { chatId: id.chat, userId: id.user, page: 'main' };
      for (const u of Object.values(root.users)) if (String(u.chatId) === String(id.chat)) u.panel = { ...panel };
      root.activePanelsByChatId[String(id.chat)] = { ...panel }; root.dashboards[String(id.chat)] = { ...panel };
      db.prepare("UPDATE state SET json=json_set(json,'$.telegramUi',json(?)),revision=revision+1 WHERE id=1").run(JSON.stringify(root));
      saved = true;
    }, { uiOnly: true });
    return saved;
  }

  async flushUiNavigation(saved) {
    if (!saved?.users?.size && !saved?.panels?.size) return;
    return this.importTransaction(db => {
      const root = JSON.parse(db.prepare("SELECT json_extract(json,'$.telegramUi') v FROM state WHERE id=1").get().v || '{}');
      root.users ||= {};
      for (const [key, patch] of saved.users || []) root.users[key] = { ...root.users[key], ...patch };
      root.activePanelsByChatId ||= {}; root.dashboards ||= {};
      for (const [key, panel] of saved.panels || []) {
        root.activePanelsByChatId[key] = panel; root.dashboards[key] = panel;
      }
      db.prepare("UPDATE state SET json=json_set(json,'$.telegramUi',json(?)),revision=revision+1 WHERE id=1").run(JSON.stringify(root));
    }, { uiOnly: true });
  }

  async close() {
    await serialize(this.key + ':telegram-ui', () => {});
    return serialize(this.key, async () => {
      // Full-state readers own independent read-only connections. Let already
      // admitted reads finish before closing the canonical connection; this
      // keeps close/load ordering deterministic without reintroducing a read
      // queue for ordinary operation.
      if (this.readerTasks.size) await Promise.allSettled([...this.readerTasks]);
      if (this.db) {
        if (!this.readOnly && (!isTestEnvironment() || !isTargetingProd(this.key))) {
          try { this.db.exec('PRAGMA wal_checkpoint(PASSIVE)'); } catch {}
        }
        this.db.close();
      }
      this.db = null;
      this.closed = true;
    });
  }
}

module.exports = {
  SqliteStore,
  getCanonicalProdDbPath,
  getProtectedProdDbPaths,
  resolveProductionDbPath,
  isTestEnvironment,
  isTargetingProd,
  assertMutationAllowed
};

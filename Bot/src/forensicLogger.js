'use strict';

const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const crypto = require('node:crypto');
const { isDeepStrictEqual } = require('node:util');
const { withForensicMutex } = require('./forensicMutex');
const { logStructured, sanitizeError, sanitizeString, sanitizeValue, extractErrorCode } = require('./structuredLogger');

const SEVEN_DAYS_MS = 7 * 24 * 60 * 60 * 1000;
const BURNED_SUBNET_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days

function getProtectedProdDataDirs() {
  const candidates = [
    path.resolve(__dirname, '../data'),
  ];
  if (process.env.BOT_PRODUCTION_DATA_DIR) {
    candidates.push(path.resolve(process.env.BOT_PRODUCTION_DATA_DIR));
  }
  const dirs = new Set();
  for (const dir of candidates) {
    const resolved = path.resolve(dir);
    dirs.add(resolved);
    try {
      if (fs.existsSync(resolved)) {
        dirs.add(fs.realpathSync(resolved));
      }
    } catch {}
  }
  return Array.from(dirs);
}

function getCanonicalProdDataDir() {
  return getProtectedProdDataDirs()[0];
}

function isTestEnvironment() {
  return Boolean(
    process.env.NODE_ENV === 'test' ||
    process.env.NODE_TEST_CONTEXT ||
    process.env.npm_lifecycle_event?.startsWith('test') ||
    process.env.YJ_TEST_MODE === '1' ||
    process.execArgv.some(arg => typeof arg === 'string' && (arg.includes('test') || arg.includes('--test'))) ||
    process.argv.some(arg => typeof arg === 'string' && (arg.includes('test') || arg.includes('--test')))
  );
}

function isTargetingProdForensic(targetPath) {
  if (!targetPath) return false;
  const prodDirs = getProtectedProdDataDirs();
  try {
    const resolved = path.resolve(targetPath);
    const candidates = [resolved];
    if (fs.existsSync(resolved)) {
      try { candidates.push(fs.realpathSync(resolved)); } catch {}
    } else {
      const parent = path.dirname(resolved);
      if (fs.existsSync(parent)) {
        try { candidates.push(path.join(fs.realpathSync(parent), path.basename(resolved))); } catch {}
      }
    }
    for (const cand of candidates) {
      for (const prodDir of prodDirs) {
        if (cand === prodDir || cand.startsWith(prodDir + path.sep)) {
          return true;
        }
      }
    }
    if (fs.existsSync(resolved)) {
      const targetStat = fs.statSync(resolved);
      for (const prodDir of prodDirs) {
        for (const prodTarget of [prodDir, path.join(prodDir, 'logs', 'forensic.jsonl')]) {
          try {
            if (fs.existsSync(prodTarget)) {
              const pStat = fs.statSync(prodTarget);
              if (pStat.dev === targetStat.dev && pStat.ino === targetStat.ino) {
                return true;
              }
            }
          } catch {}
        }
      }
    }
  } catch {}
  return false;
}

function assertForensicMutationAllowed(...targets) {
  if (isTestEnvironment()) {
    for (const target of targets) {
      if (isTargetingProdForensic(target)) {
        const err = new Error('PROD_FORENSIC_MUTATION_FORBIDDEN_IN_TEST: Tests are strictly forbidden from mutating production forensic logs. Use an isolated temporary dataDir.');
        err.code = 'PROD_FORENSIC_MUTATION_FORBIDDEN_IN_TEST';
        throw err;
      }
    }
  }
}

async function fsyncDirectory(dirPath, { required = false } = {}) {
  let dirHandle;
  try {
    dirHandle = await fsp.open(dirPath, 'r');
    await dirHandle.sync();
  } catch (err) {
    if (required) throw err;
    // Optional durability for legacy non-outbox operations only.
  } finally {
    if (dirHandle) {
      try { await dirHandle.close(); } catch {}
    }
  }
}

// FileHandle.write may fulfill after writing only part of a UTF-8 payload.
async function writeAll(handle, content) {
  const bytes = Buffer.from(content, 'utf8');
  let offset = 0;
  while (offset < bytes.length) {
    const { bytesWritten } = await handle.write(bytes, offset, bytes.length - offset, null);
    if (!Number.isInteger(bytesWritten) || bytesWritten <= 0 || bytesWritten > bytes.length - offset) {
      throw Object.assign(new Error('FORENSIC_WRITE_NO_PROGRESS'), { code: 'FORENSIC_WRITE_NO_PROGRESS' });
    }
    offset += bytesWritten;
  }
}

function normalizeSubnet(ip) {
  if (!ip || typeof ip !== 'string') return null;
  const parts = ip.split('/')[0].trim().split('.');
  return parts.length >= 3 ? `${parts[0]}.${parts[1]}.${parts[2]}.0/24` : null;
}

function originalIsoTime(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d\d-\d\dT/.test(value)) return null;
  const time = Date.parse(value);
  return Number.isFinite(time) ? time : null;
}

// A repeated ID with divergent evidence has no single provable receipt.
function payloadConflict() { return Object.assign(new Error('FORENSIC_PAYLOAD_CONFLICT'), { code: 'FORENSIC_PAYLOAD_CONFLICT' }); }
// Only logger-assigned arrival metadata may differ on a retry; explicit evidence clocks must match.
function reconcileArrival(record, input, prior) {
  if (!Number.isFinite(prior.epoch) || typeof prior.timestamp !== 'string' || !Number.isFinite(Date.parse(prior.timestamp))) throw payloadConflict();
  return { ...record, timestamp: input.timestamp || prior.timestamp, epoch: Number.isFinite(input.epoch) ? record.epoch : prior.epoch };
}
function indexPayloads(events) {
  const byId = new Map();
  for (const e of events) {
    if (!e?.id) continue;
    if (!byId.has(e.id)) byId.set(e.id, e);
    else if (!isDeepStrictEqual(byId.get(e.id), e)) byId.set(e.id, null);
  }
  return byId;
}

class ForensicLogger {
  constructor({ store, dataDir, logFile, maxAgeMs = SEVEN_DAYS_MS, clock = Date.now } = {}) {
    this.store = store || null;
    this.dataDir = dataDir ? path.resolve(dataDir) : null;
    this.maxAgeMs = maxAgeMs;
    this.clock = clock;
    this.logFile = logFile ? path.resolve(logFile) : (dataDir ? path.join(dataDir, 'logs', 'forensic.jsonl') : null);
    if (this.logFile && (!isTestEnvironment() || (!isTargetingProdForensic(this.dataDir) && !isTargetingProdForensic(this.logFile)))) {
      const dir = path.dirname(this.logFile);
      try {
        if (!fs.existsSync(dir)) {
          fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
        }
      } catch {}
    }
  }

  _normalizeEvent(event, now = typeof this.clock === 'function' ? this.clock() : Date.now()) {
    if (!event || typeof event !== 'object' || Array.isArray(event)) {
      throw new TypeError('INVALID_FORENSIC_EVENT: event must be an object');
    }
    const nowDate = new Date(now);
    const timestamp = nowDate.toISOString();
    const exitIp = event.exitIp || null;
    const subnet = event.subnet || normalizeSubnet(exitIp);
    return {
      id: event.id || crypto.randomUUID(),
      timestamp: event.timestamp || timestamp,
      epoch: Number.isFinite(event.epoch) ? event.epoch : nowDate.getTime(),
      eventType: String(event.eventType || 'unknown'),
      accountId: event.accountId ? String(event.accountId) : null,
      username: event.username ? String(event.username) : null,
      slot: Number.isInteger(event.slot) ? event.slot : null,
      port: Number.isInteger(event.port) ? event.port : null,
      containerName: event.containerName || (Number.isInteger(event.slot) ? `yj_autopost_vpn_${event.slot + 1}` : null),
      exitIp,
      subnet,
      httpStatus: typeof event.httpStatus === 'number' ? event.httpStatus : null,
      xErrorCode: typeof event.xErrorCode === 'number' ? event.xErrorCode : null,
      xErrorMessage: event.xErrorMessage ? sanitizeString(String(event.xErrorMessage)).slice(0, 512) : null,
      endpoint: event.endpoint ? sanitizeString(String(event.endpoint)).slice(0, 256) : null,
      rawResponseSnippet: event.rawResponseSnippet ? sanitizeString(String(event.rawResponseSnippet)).slice(0, 1000) : null,
      details: event.details ? sanitizeValue(event.details) : null
    };
  }

  // Synchronous transaction hook. It deliberately performs no I/O and no store update.
  enqueue(state, event) {
    if (!state || typeof state !== 'object' || Array.isArray(state)) {
      throw new TypeError('INVALID_FORENSIC_STATE: state must be an object');
    }
    const now = typeof this.clock === 'function' ? this.clock() : Date.now();
    let record = this._normalizeEvent(event, now);
    const logs = Array.isArray(state.forensicLogs) ? state.forensicLogs : [];
    const pending = Array.isArray(state.pendingForensicOutbox) ? state.pendingForensicOutbox : [];
    const original = pending.find(e => e?.id === record.id) || logs.find(e => e?.id === record.id);
    if (original) record = reconcileArrival(record, event, original);
    for (const list of [logs, pending]) {
      if (list.some(item => item?.id === record.id && !isDeepStrictEqual(item, record))) throw payloadConflict();
    }
    if (!logs.some(item => item && item.id === record.id)) logs.push(record);
    if (!pending.some(item => item && item.id === record.id)) pending.push(record);
    const cutoff = now - this.maxAgeMs;
    state.forensicLogs = logs.filter(item => item && typeof item.epoch === 'number' && item.epoch >= cutoff);
    state.pendingForensicOutbox = pending; // malformed legacy entries remain quarantined, never silently dropped
    return record;
  }

  async record(event) {
    assertForensicMutationAllowed(this.dataDir, this.logFile);
    let record = this._normalizeEvent(event);
    const originalInput = { ...event, id: record.id };
    // Only a caller-assigned ID can be a replay. Keep its file check through
    // enqueue or fallback, in the same file -> store order as reconcile/ACK.
    const fencedReplay = Boolean(this.logFile && event.id);
    const persist = async () => {
      let fallback = false;
      let candidate;
      if (this.store && !this.store.closed) {
        const replay = fencedReplay && (await this._matchFilePayloads([record], originalInput)).existing.get(record.id);
        // Pin validated file clocks so enqueue rejects divergent store evidence.
        const input = replay ? { ...originalInput, epoch: replay.epoch, timestamp: replay.timestamp } : originalInput;
        try {
          await this.store.update(state => {
            candidate = this.enqueue(state, input);
            if (replay && !isDeepStrictEqual(candidate, replay)) throw payloadConflict();
            return { state, result: candidate };
          });
          record = candidate;
          return;
        } catch (err) {
          if (err?.code === 'FORENSIC_PAYLOAD_CONFLICT' || !this.logFile) throw err;
          fallback = true;
          if (!this.store?.closed && !/Store is closed/i.test(String(err?.message || ''))) {
            logStructured(null, { level: 'error', component: 'forensic_logger', event: 'forensic_logger_io_error', operation: 'store_update', result: 'failed', errorCode: extractErrorCode(err), sanitizedError: sanitizeError(err), target: 'store' });
          }
        }
      }
      if (this.logFile) {
        // If commit status is uncertain, use the exact transaction payload.
        if (candidate) record = candidate;
        try {
          const replayInput = candidate ? undefined : originalInput;
          const { existing } = fencedReplay
            ? await this._appendDeduplicatedLocked([record], replayInput)
            : await this._appendDeduplicated([record], replayInput);
          record = existing.get(record.id) || record;
        } catch (err) {
          logStructured(null, { level: 'error', component: 'forensic_logger', event: 'forensic_logger_io_error', operation: fallback ? 'file_append_fallback' : 'file_append', result: 'failed', errorCode: extractErrorCode(err), sanitizedError: sanitizeError(err), target: 'file' });
          throw err;
        }
      }
    };
    if (fencedReplay) await this._withLogLock(persist);
    else await persist();
    if (this.store && !this.store.closed && this.logFile) {
      try { await this.flushOutbox(); }
      catch (err) {
        logStructured(null, { level: 'error', component: 'forensic_logger', event: 'forensic_logger_io_error', operation: 'file_append', result: 'failed', errorCode: extractErrorCode(err), sanitizedError: sanitizeError(err), target: 'file' });
      }
    }
    return record;
  }

  async prune(now = typeof this.clock === 'function' ? this.clock() : Date.now()) {
    assertForensicMutationAllowed(this.dataDir, this.logFile);
    const cutoff = now - this.maxAgeMs;
    let prunedCount = 0;

    // Prune in store
    if (this.store && !this.store.closed) {
      try {
        let storePruned = 0;
        await this.store.update(state => {
          storePruned = 0;
          if (!Array.isArray(state.forensicLogs)) return state;
          const before = state.forensicLogs.length;
          state.forensicLogs = state.forensicLogs.filter(e => typeof e.epoch === 'number' && e.epoch >= cutoff);
          storePruned = before - state.forensicLogs.length;
          return state;
        });
        prunedCount += storePruned;
      } catch (err) {
        if (!this.store?.closed && !/Store is closed/i.test(String(err?.message || ''))) {
          logStructured(null, {
            level: 'error',
            component: 'forensic_logger',
            event: 'forensic_logger_io_error',
            operation: 'store_prune',
            result: 'failed',
            errorCode: extractErrorCode(err),
            sanitizedError: sanitizeError(err),
            target: 'store_prune'
          });
        }
      }
    }

    // Prune JSONL file under the same interprocess mutex as append/reconcile.
    if (this.logFile) {
      try {
        await this._withLogLock(async () => {
          const content = await fsp.readFile(this.logFile).catch(err => {
            if (err.code !== 'ENOENT') {
              logStructured(null, {
                level: 'warn',
                component: 'forensic_logger',
                event: 'forensic_log_read_failed',
                operation: 'prune_readFile',
                result: 'failed',
                errorCode: extractErrorCode(err),
                sanitizedError: sanitizeError(err)
              });
              throw err;
            }
            return null;
          });
          if (!content?.length) return;

          const retained = [];
          let filePruned = 0;
          for (let start = 0, next; start < content.length; start = next) {
            const lf = content.indexOf(0x0a, start);
            const end = lf < 0 ? content.length : lf;
            next = lf < 0 ? end : lf + 1;
            if (start === end) continue;
            try {
              const item = JSON.parse(content.toString('utf8', start, end));
              // Age is a decision about the original bytes, not a reason to rewrite them.
              // If two supplied clocks conflict, do not discard evidence still in either window.
              const epoch = originalIsoTime(item.epoch) ?? item.epoch;
              const timestamp = originalIsoTime(item.timestamp);
              if ((epoch != null && epoch >= cutoff) || (timestamp != null && timestamp >= cutoff)) retained.push(content.subarray(start, next));
              else filePruned++;
            } catch (parseErr) {
              filePruned++;
              logStructured(null, {
                level: 'warn',
                component: 'forensic_logger',
                event: 'corrupt_log_line_skipped',
                operation: 'prune_parse',
                result: 'skipped',
                suppressionReason: 'corrupt_json',
                errorCode: 'JSON_PARSE_ERROR',
                sanitizedError: sanitizeError(parseErr)
              });
            }
          }
          const dir = path.dirname(this.logFile);
          const tempPath = `${this.logFile}.${crypto.randomUUID()}.tmp`;
          const handle = await fsp.open(tempPath, 'wx', 0o600);
          try {
            try {
              await writeAll(handle, Buffer.concat(retained));
              await handle.sync();
            } finally {
              await handle.close();
            }
            await fsp.rename(tempPath, this.logFile);
          } catch (err) {
            await fsp.rm(tempPath, { force: true });
            throw err;
          }
          await fsyncDirectory(dir, { required: true });
          prunedCount += filePruned;
        });
      } catch (err) {
        logStructured(null, {
          level: 'error',
          component: 'forensic_logger',
          event: 'forensic_logger_io_error',
          operation: 'file_prune',
          result: 'failed',
          errorCode: extractErrorCode(err),
          sanitizedError: sanitizeError(err),
          target: 'file_prune'
        });
      }
    }

    return { prunedCount, cutoff };
  }

  async pruneBurnedSubnets(now = typeof this.clock === 'function' ? this.clock() : Date.now()) {
    assertForensicMutationAllowed(this.dataDir, this.logFile, this.store?.dataDir);
    if (!this.store || this.store.closed) return { prunedCount: 0 };
    const cutoff = now - BURNED_SUBNET_TTL_MS;
    let prunedCount = 0;
    try {
      await this.store.update(state => {
        if (!Array.isArray(state.burnedSubnets)) return state;
        const before = state.burnedSubnets.length;
        state.burnedSubnets = state.burnedSubnets.filter(entry => {
          // Legacy string entries (no timestamp) → keep forever until manually removed
          if (typeof entry === 'string') return true;
          // New format { subnet, burnedAt } → prune if older than TTL
          return typeof entry.burnedAt === 'number' && entry.burnedAt >= cutoff;
        });
        prunedCount = before - state.burnedSubnets.length;
        return state;
      });
    } catch (err) {
      if (!this.store?.closed && !/Store is closed/i.test(String(err?.message || ''))) {
        logStructured(null, {
          level: 'error',
          component: 'forensic_logger',
          event: 'prune_burned_subnets_failed',
          operation: 'pruneBurnedSubnets',
          result: 'failed',
          errorCode: extractErrorCode(err),
          sanitizedError: sanitizeError(err)
        });
      }
    }
    return { prunedCount, cutoff, ttlDays: 30 };
  }

  async query({ accountId, username, eventType, sinceEpoch, limit = 100 } = {}) {
    let logs = [];
    if (this.store && !this.store.closed) {
      const state = await this.store.load();
      logs = state.forensicLogs || [];
    } else if (this.logFile) {
      const content = await fsp.readFile(this.logFile, 'utf8').catch(err => {
        if (err.code !== 'ENOENT') {
          logStructured(null, {
            level: 'warn',
            component: 'forensic_logger',
            event: 'forensic_log_read_failed',
            operation: 'query_readFile',
            result: 'failed',
            errorCode: extractErrorCode(err),
            sanitizedError: sanitizeError(err)
          });
        }
        return '';
      });
      logs = content.split('\n').filter(Boolean).map(l => {
        try { return JSON.parse(l); } catch (parseErr) {
          logStructured(null, {
            level: 'warn',
            component: 'forensic_logger',
            event: 'corrupt_log_line_skipped',
            operation: 'query_parse',
            result: 'skipped',
            suppressionReason: 'corrupt_json',
            errorCode: 'JSON_PARSE_ERROR',
            sanitizedError: sanitizeError(parseErr)
          });
          return null;
        }
      }).filter(Boolean);
    }

    let filtered = logs;
    if (accountId) filtered = filtered.filter(l => l.accountId === accountId);
    if (username) filtered = filtered.filter(l => l.username === username);
    if (eventType) filtered = filtered.filter(l => l.eventType === eventType);
    if (sinceEpoch) filtered = filtered.filter(l => l.epoch >= sinceEpoch);

    return filtered.slice(-limit);
  }

  async _withLogLock(fn) {
    // Required PG admission and stable kernel fence through every awaited file I/O.
    // A lost PG session must not release the local writer fence; never unlink it.
    const previous=this.logLockTail || Promise.resolve();
    const task=previous.catch(()=>{}).then(()=>withForensicMutex(this.logFile,fn));
    this.logLockTail=task.catch(()=>{});
    return task;
  }

  async reconcile(now = typeof this.clock === 'function' ? this.clock() : Date.now()) {
    assertForensicMutationAllowed(this.dataDir, this.logFile);
    return this._withLogLock(async () => {
      const cutoff = now - this.maxAgeMs;
      const storeLogs = [];
      const pendingEvents = [];
      if (this.store) {
        try {
          const state = await this.store.load();
          if (Array.isArray(state.forensicLogs)) {
            storeLogs.push(...state.forensicLogs);
          }
          if (Array.isArray(state.pendingForensicOutbox)) {
            storeLogs.push(...state.pendingForensicOutbox);
            pendingEvents.push(...state.pendingForensicOutbox);
          }
        } catch (err) {
          logStructured(null, {
            level: 'error',
            component: 'forensic_logger',
            event: 'forensic_reconcile_store_error',
            operation: 'reconcile_load_store',
            result: 'failed',
            errorCode: extractErrorCode(err),
            sanitizedError: sanitizeError(err)
          });
          throw err; // Fail closed: never overwrite file or store if store.load() fails
        }
      }

      const fileLogs = [];
      if (this.logFile) {
        try {
          let content = '';
          try {
            content = await fsp.readFile(this.logFile, 'utf8');
          } catch (readErr) {
            if (readErr.code !== 'ENOENT') {
              logStructured(null, {
                level: 'warn',
                component: 'forensic_logger',
                event: 'forensic_log_read_failed',
                operation: 'reconcile_readFile',
                result: 'failed',
                errorCode: extractErrorCode(readErr),
                sanitizedError: sanitizeError(readErr)
              });
              throw readErr; // Fail closed: never overwrite store or file on non-ENOENT read error
            }
          }
          if (content) {
            for (const line of content.split('\n').filter(Boolean)) {
              try { fileLogs.push(JSON.parse(line)); } catch (parseErr) {
                logStructured(null, {
                  level: 'warn',
                  component: 'forensic_logger',
                  event: 'corrupt_log_line_skipped',
                  operation: 'reconcile_parse',
                  result: 'skipped',
                  suppressionReason: 'corrupt_json',
                  errorCode: 'JSON_PARSE_ERROR',
                  sanitizedError: sanitizeError(parseErr)
                });
              }
            }
          }
        } catch (err) {
          logStructured(null, {
            level: 'error',
            component: 'forensic_logger',
            event: 'forensic_reconcile_file_error',
            operation: 'reconcile_load_file',
            result: 'failed',
            errorCode: extractErrorCode(err),
            sanitizedError: sanitizeError(err)
          });
          throw err;
        }
      }

      const obligations = indexPayloads(pendingEvents);
      // Refuse to rewrite the evidence or its projection when the pending
      // identity has conflicting payloads; manual investigation owns this ID.
      for (const e of [...pendingEvents, ...fileLogs]) {
        if (obligations.has(e?.id) && !isDeepStrictEqual(obligations.get(e.id), e)) {
          throw Object.assign(new Error('FORENSIC_PAYLOAD_CONFLICT'), { code: 'FORENSIC_PAYLOAD_CONFLICT' });
        }
      }
      const map = new Map();
      for (const log of [...storeLogs, ...fileLogs]) {
        if (!log || !log.id) continue;
        if (typeof log.epoch === 'number' && log.epoch < cutoff) continue;
        map.set(log.id, log);
      }

      const reconciled = Array.from(map.values()).sort((a, b) => (a.epoch || 0) - (b.epoch || 0));

      // Pending is a delivery obligation, not a retention candidate. Preserve
      // even overdue/legacy raw events until they have a durable file copy.
      const reconciledIds = new Set(reconciled.map(e => e.id));
      for (const e of pendingEvents) {
        if (e?.id && !reconciledIds.has(e.id)) {
          reconciled.push(e);
          reconciledIds.add(e.id);
        }
      }
      // Phase 1: Durably write to JSONL file with temp file, fsync, atomic rename, and parent dir fsync FIRST
      let updatedFile = false;
      if (this.logFile) {
        try {
          const dir = path.dirname(this.logFile);
          if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
          const content = reconciled.map(r => JSON.stringify(r)).join('\n') + (reconciled.length ? '\n' : '');
          const tempPath = `${this.logFile}.${crypto.randomUUID()}.tmp`;
          const handle = await fsp.open(tempPath, 'w', 0o600);
          try {
            await writeAll(handle, content);
            await handle.sync();
          } finally {
            await handle.close();
          }
          await fsp.rename(tempPath, this.logFile);
          await fsyncDirectory(dir, { required: true });
          await fsyncDirectory(path.dirname(dir), { required: true });
          updatedFile = true;
        } catch (err) {
          logStructured(null, {
            level: 'error',
            component: 'forensic_logger',
            event: 'forensic_reconcile_file_write_error',
            operation: 'reconcile_write_file',
            result: 'failed',
            errorCode: extractErrorCode(err),
            sanitizedError: sanitizeError(err)
          });
          throw err; // Fail closed: do NOT acknowledge outbox if file write fails!
        }
      }

      // Phase 2: Acknowledge and clear ONLY the outbox items that were confirmed persisted
      let updatedStore = false;
      if (this.store && !this.store.closed) {
        try {
          const persisted = indexPayloads(updatedFile ? reconciled.filter(r => Number.isFinite(r?.epoch)) : []);
          await this.store.update(state => {
            // Re-read/merge at commit time: reconcile's earlier snapshot may be
            // stale because enqueue intentionally does not participate in the
            // file mutex. Never clobber a concurrently settled producer event.
            const merged = new Map();
            for (const entry of Array.isArray(state.forensicLogs) ? state.forensicLogs : []) {
              if (entry && entry.id) merged.set(entry.id, entry);
            }
            for (const entry of reconciled) {
              if (!entry || !entry.id) continue;
              // JSONL retains raw historical evidence. Do not undo an explicit
              // numeric projection repair with that original string epoch.
              if (!Number.isFinite(merged.get(entry.id)?.epoch) || Number.isFinite(entry.epoch)) {
                merged.set(entry.id, entry);
              }
            }
            state.forensicLogs = Array.from(merged.values())
              .filter(entry => typeof entry.epoch === 'number' && entry.epoch >= cutoff)
              .sort((a, b) => (a.epoch || 0) - (b.epoch || 0));
            if (Array.isArray(state.pendingForensicOutbox)) {
              // Only ACK the same snapshot still owed and durably written.
              state.pendingForensicOutbox = state.pendingForensicOutbox.filter(e =>
                !e?.id || !isDeepStrictEqual(obligations.get(e.id), e) || !isDeepStrictEqual(persisted.get(e.id), e));
            }
            return state;
          });
          updatedStore = true;
        } catch (err) {
          if (!this.store?.closed && !/Store is closed/i.test(String(err?.message || ''))) {
            logStructured(null, {
              level: 'error',
              component: 'forensic_logger',
              event: 'forensic_reconcile_store_write_error',
              operation: 'reconcile_write_store',
              result: 'failed',
              errorCode: extractErrorCode(err),
              sanitizedError: sanitizeError(err)
            });
            throw err;
          }
        }
      }

      return {
        reconciled: true,
        totalEntries: reconciled.length,
        storeEntries: storeLogs.length,
        fileEntries: fileLogs.length,
        updatedStore,
        updatedFile
      };
    });
  }

  // Caller holds the file fence. Return the original clocks for exact replays.
  async _matchFilePayloads(events, originalInput) {
    const wanted = indexPayloads(events);
    if ([...wanted.values()].some(e => !e)) throw payloadConflict();
    const content = await fsp.readFile(this.logFile, 'utf8').catch(err => {
      if (err.code !== 'ENOENT') throw err;
      return '';
    });
    const existing = new Map();
    for (const line of content.split('\n').filter(Boolean)) {
      let parsed; try { parsed = JSON.parse(line); } catch { continue; }
      const normalized = wanted.get(parsed?.id);
      if (!normalized) continue;
      const expected = existing.get(parsed.id) || (originalInput ? reconcileArrival(normalized, originalInput, parsed) : normalized);
      if (!isDeepStrictEqual(expected, parsed)) throw payloadConflict();
      existing.set(parsed.id, parsed);
    }
    return { wanted, existing, prefix: content.length && !content.endsWith('\n') ? '\n' : '' };
  }

  async _appendDeduplicated(events, originalInput) {
    if (!this.logFile || !Array.isArray(events) || events.length === 0) return { newlyAppended: 0 };
    return this._withLogLock(() => this._appendDeduplicatedLocked(events, originalInput));
  }

  async _appendDeduplicatedLocked(events, originalInput) {
    const { wanted, existing, prefix } = await this._matchFilePayloads(events, originalInput);
    const unique = [...wanted.values()].filter(e => !existing.has(e.id));
    const dir = path.dirname(this.logFile);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const handle = await fsp.open(this.logFile, unique.length ? 'a' : 'r', 0o600);
    try { if (unique.length) await writeAll(handle, prefix + unique.map(e => JSON.stringify(e)).join('\n') + '\n'); await handle.sync(); }
    finally { await handle.close(); }
    await fsyncDirectory(dir, { required: true });
    await fsyncDirectory(path.dirname(dir), { required: true });
    return { newlyAppended: unique.length, existing };
  }

  // Explicit operator/staging repair only. Never called by the pump or preflight.
  async repairHistoricalOutbox({ archiveFile, beforeCommitVerify } = {}) {
    if (typeof archiveFile !== 'string' || !path.isAbsolute(archiveFile) || path.resolve(archiveFile) === this.logFile) {
      throw new TypeError('FORENSIC_ARCHIVE_PATH_REQUIRED');
    }
    assertForensicMutationAllowed(this.dataDir, this.logFile, archiveFile);
    if (!this.store || this.store.closed) throw new Error('FORENSIC_STORE_REQUIRED');
    return this._withLogLock(async () => {
      const snapshot = await this.store.load();
      const pending = Array.isArray(snapshot.pendingForensicOutbox) ? snapshot.pendingForensicOutbox : [];
      const logs = Array.isArray(snapshot.forensicLogs) ? snapshot.forensicLogs : [];
      const rawJsonl = this.logFile ? await fsp.readFile(this.logFile, 'utf8').catch(err => { if (err.code === 'ENOENT') return ''; throw err; }) : '';
      const fileEvents = [];
      let corruptLines = 0;
      for (const line of rawJsonl.split('\n').filter(Boolean)) {
        try { fileEvents.push(JSON.parse(line)); } catch { corruptLines++; }
      }
      const original = { version: 1, forensicLogs: logs, pendingForensicOutbox: pending, rawJsonl };
      const archivedBytes = JSON.stringify(original, null, 2) + '\n';
      const archiveSha256 = crypto.createHash('sha256').update(archivedBytes).digest('hex');
      const archive = await fsp.open(archiveFile, 'wx', 0o600);
      try { await archive.writeFile(archivedBytes); await archive.sync(); }
      finally { await archive.close(); }
      await fsyncDirectory(path.dirname(archiveFile), { required: true });
      if (typeof beforeCommitVerify === 'function') {
        await beforeCommitVerify({ archiveFile, expectedSha256: archiveSha256 });
      }
      const verifiedBytes = await fsp.readFile(archiveFile);
      const actualSha256 = crypto.createHash('sha256').update(verifiedBytes).digest('hex');
      if (actualSha256 !== archiveSha256) {
        throw Object.assign(new Error(`FORENSIC_ARCHIVE_HASH_MISMATCH: expected=${archiveSha256} actual=${actualSha256}`), {
          code: 'FORENSIC_ARCHIVE_HASH_MISMATCH',
          exitCode: 12
        });
      }
      let verifiedParsed;
      try {
        verifiedParsed = JSON.parse(verifiedBytes.toString('utf8'));
      } catch {
        throw Object.assign(new Error('FORENSIC_ARCHIVE_INVALID_CONTENT'), {
          code: 'FORENSIC_ARCHIVE_INVALID_CONTENT',
          exitCode: 12
        });
      }
      if (!verifiedParsed || !Array.isArray(verifiedParsed.pendingForensicOutbox)) {
        throw Object.assign(new Error('FORENSIC_ARCHIVE_INVALID_CONTENT'), {
          code: 'FORENSIC_ARCHIVE_INVALID_CONTENT',
          exitCode: 12
        });
      }
      const expected = new Map(pending.filter(e => e && typeof e.id === 'string' && e.id).map(e => [e.id, JSON.stringify(e)]));
      let repaired = 0, quarantined = 0;
      await this.store.update(state => {
        repaired = 0; quarantined = 0; // transaction retries must not double count
        const projected = new Map((state.forensicLogs || []).filter(e => e?.id).map(e => [e.id, e]));
        state.pendingForensicOutbox = (state.pendingForensicOutbox || []).map(e => {
          if (!e || expected.get(e.id) !== JSON.stringify(e)) return e;
          let epoch = Number.isFinite(e.epoch) ? e.epoch : null;
          if (epoch === null) {
            const fromEpoch = originalIsoTime(e.epoch), fromTimestamp = originalIsoTime(e.timestamp);
            if (fromEpoch !== null && fromTimestamp !== null && fromEpoch !== fromTimestamp) { quarantined++; return e; }
            epoch = fromEpoch ?? fromTimestamp;
          }
          if (epoch === null || !Number.isFinite(epoch)) { quarantined++; return e; }
          const normalized = { ...e, epoch }; // ID and original timestamp are retained
          const projection = projected.get(e.id);
          if (!Number.isFinite(e.epoch) || !projection) repaired++;
          if (!projection || !Number.isFinite(projection.epoch)) projected.set(e.id, normalized);
          return normalized;
        });
        // Earlier versions may have ACKed the raw file without projecting it.
        // Recover only missing/invalid projections; never re-enqueue file events.
        const pendingIds = new Set((state.pendingForensicOutbox || []).filter(e => e?.id).map(e => e.id));
        const fileCandidates = new Map();
        const conflictingIds = new Set();
        for (const e of [...logs, ...fileEvents]) {
          if (!e || typeof e.id !== 'string' || !e.id) { quarantined++; continue; }
          if (fileCandidates.has(e.id) && JSON.stringify(fileCandidates.get(e.id)) !== JSON.stringify(e)) conflictingIds.add(e.id);
          else fileCandidates.set(e.id, e);
        }
        for (const [id, e] of fileCandidates) {
          if (pendingIds.has(id) || Number.isFinite(projected.get(id)?.epoch)) continue;
          if (conflictingIds.has(id)) { quarantined++; continue; }
          const fromEpoch = Number.isFinite(e.epoch) ? e.epoch : originalIsoTime(e.epoch);
          const fromTimestamp = originalIsoTime(e.timestamp);
          if (Number.isFinite(fromEpoch) && Number.isFinite(fromTimestamp) && fromEpoch !== fromTimestamp) { quarantined++; continue; }
          const epoch = Number.isFinite(fromEpoch) ? fromEpoch : fromTimestamp;
          if (!Number.isFinite(epoch)) { quarantined++; continue; }
          projected.set(id, { ...e, epoch }); repaired++;
        }
        quarantined += corruptLines;
        state.forensicLogs = [...projected.values()];
        return state;
      });
      return { repaired, quarantined, archiveFile, archiveSha256: crypto.createHash('sha256').update(archivedBytes).digest('hex') };
    });
  }

  async flushOutbox() {
    assertForensicMutationAllowed(this.dataDir, this.logFile);
    if (!this.store || this.store.closed || !this.logFile) return { flushed: 0, newlyAppended: 0 };
    return this._withLogLock(async () => {
      if (this.store.closed) return { flushed: 0, newlyAppended: 0 };
      let state;
      try {
        state = await this.store.load();
      } catch (err) {
        if (this.store?.closed || /Store is closed/i.test(String(err?.message || ''))) {
          return { flushed: 0, newlyAppended: 0 };
        }
        throw err;
      }
      const rawPending = state.pendingForensicOutbox || [];
      if (!Array.isArray(rawPending) || rawPending.length === 0) return { flushed: 0, newlyAppended: 0 };
      // Historical malformed events require the explicit archival repair path.
      const pending = rawPending.filter(e => e && typeof e.id === 'string' && e.id && Number.isFinite(e.epoch));
      let quarantined = rawPending.length - pending.length;
      if (!pending.length) return { flushed: 0, newlyAppended: 0, quarantined };

      const obligations = indexPayloads(pending);
      const fileEvents = [];
      let fileNeedsNewline = false;
      try {
        const content = await fsp.readFile(this.logFile, 'utf8');
        if (content.length > 0 && !content.endsWith('\n')) fileNeedsNewline = true;
        for (const line of content.split('\n').filter(Boolean)) {
          try {
            const parsed = JSON.parse(line);
            if (obligations.has(parsed?.id)) fileEvents.push(parsed);
          } catch {}
        }
      } catch (err) {
        if (err.code !== 'ENOENT') throw err;
      }

      const existing = indexPayloads(fileEvents);
      const deliverable = new Map([...obligations].filter(([id, e]) =>
        e && (!existing.has(id) || isDeepStrictEqual(existing.get(id), e))));
      const quarantinedIds = new Set(pending.filter(e => !deliverable.has(e.id)).map(e => e.id));
      quarantined += pending.filter(e => !deliverable.has(e.id)).length;
      if (!deliverable.size) return { flushed: 0, newlyAppended: 0, quarantined };
      const toAppend = [...deliverable.values()].filter(e => !existing.has(e.id));
      if (toAppend.length > 0) {
        const dir = path.dirname(this.logFile);
        if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
        const prefix = fileNeedsNewline ? '\n' : '';
        const lines = prefix + toAppend.map(e => JSON.stringify(e)).join('\n') + '\n';
        const fileHandle = await fsp.open(this.logFile, 'a', 0o600);
        try {
          await writeAll(fileHandle, lines);
          await fileHandle.sync();
        } finally {
          await fileHandle.close();
        }
      }

      // Re-establish both barriers even on append-before-ACK replay. Seeing an
      // ID in page cache alone never authorizes deleting its durable outbox row.
      const durableFile = await fsp.open(this.logFile, 'r');
      try { await durableFile.sync(); } finally { await durableFile.close(); }
      const logDir = path.dirname(this.logFile);
      await fsyncDirectory(logDir, { required: true });
      await fsyncDirectory(path.dirname(logDir), { required: true });
      if (this.store.closed) return { flushed: 0, newlyAppended: toAppend.length };
      let flushed = 0;
      let remaining = 0;
      try {
        await this.store.update(s => {
          const live = s.pendingForensicOutbox || [];
          s.pendingForensicOutbox = live.filter(e => !e?.id || !isDeepStrictEqual(deliverable.get(e.id), e));
          flushed = live.length - s.pendingForensicOutbox.length;
          remaining = s.pendingForensicOutbox.filter(
            e => e && typeof e.id === 'string' && e.id && Number.isFinite(e.epoch) && !quarantinedIds.has(e.id)
          ).length;
          return s;
        });
      } catch (err) {
        if (this.store?.closed || /Store is closed/i.test(String(err?.message || ''))) {
          return { flushed: 0, newlyAppended: toAppend.length };
        }
        throw err;
      }

      return { flushed, newlyAppended: toAppend.length, ...(remaining > 0 ? { remaining } : {}), ...(quarantined ? { quarantined } : {}) };
    });
  }
}

module.exports = { ForensicLogger, normalizeSubnet, SEVEN_DAYS_MS, BURNED_SUBNET_TTL_MS, getCanonicalProdDataDir, assertForensicMutationAllowed };

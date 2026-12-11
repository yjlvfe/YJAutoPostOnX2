'use strict';

// One short-lived, read-only worker per canonical load. No schema setup, file
// creation, chmod, checkpoints, or writer callbacks belong in this reader.
const fs = require('node:fs');
const { parentPort, workerData } = require('node:worker_threads');
const { performance } = require('node:perf_hooks');
const { DatabaseSync } = require('node:sqlite');
const BUDGET = 64 * 1024;
let db;
try {
  const workerStartedAt = performance.now();
  if (!fs.lstatSync(workerData.file).isFile()) throw new Error('SQLite path must be a regular file, not a symlink');
  const beforeOpen = performance.now();
  db = new DatabaseSync(workerData.file, { readOnly: true });
  db.exec('PRAGMA busy_timeout=5000; PRAGMA query_only=ON;');
  const openMs = performance.now() - beforeOpen;
  const beforeBegin = performance.now();
  db.exec('BEGIN');
  const beginMs = performance.now() - beforeBegin;
  const version = db.prepare('PRAGMA user_version').get().user_version;
  if (version === 0) throw new Error('Existing SQLite store is uninitialized or corrupt');
  if (version !== 1) throw new Error('Unsupported SQLite store version');
  const beforeSelect = performance.now();
  const rows = db.prepare('SELECT id, json, revision FROM state').all();
  const selectMs = performance.now() - beforeSelect;
  if (rows.length !== 1 || rows[0].id !== 1 || !Number.isSafeInteger(rows[0].revision) || rows[0].revision < 0) throw new Error('Invalid SQLite store record');
  const beforeParse = performance.now();
  const data = JSON.parse(rows[0].json);
  const jsonParseMs = performance.now() - beforeParse;
  const beforeCommit = performance.now();
  db.exec('COMMIT');
  const commitMs = performance.now() - beforeCommit;
  db.close(); db = null;

  // Bound both IPC deserialization and main-thread cloning. Sending the whole
  // decoded 30MB object in one message merely moves the event-loop stall to IPC.
  const sizes = new WeakMap();
  function size(value) {
    if (value === null || typeof value !== 'object') return typeof value === 'string' ? value.length * 2 + 16 : 16;
    let bytes = 32;
    for (const key of Object.keys(value)) bytes += key.length * 2 + size(value[key]);
    sizes.set(value, bytes);
    return bytes;
  }
  size(data);
  function cost(value) { return value !== null && typeof value === 'object' ? sizes.get(value) : (typeof value === 'string' ? value.length * 2 + 16 : 16); }
  function* chunks(value, path = []) {
    if (typeof value === 'string' && cost(value) > BUDGET) {
      for (let offset = 0; offset < value.length; offset += BUDGET / 2) {
        yield [{ path, text: value.slice(offset, offset + BUDGET / 2), append: offset > 0 }];
      }
      return;
    }
    if (value === null || typeof value !== 'object' || cost(value) <= BUDGET) {
      yield [{ path, value }]; return;
    }
    yield [{ path, container: Array.isArray(value) ? 'array' : 'object', length: Array.isArray(value) ? value.length : undefined }];
    let batch = [], bytes = 0;
    for (const key of Object.keys(value)) {
      const child = value[key], childCost = cost(child), childPath = [...path, key];
      if (childCost > BUDGET) {
        if (batch.length) { yield batch; batch = []; bytes = 0; }
        yield* chunks(child, childPath);
      } else {
        if (batch.length && (bytes + childCost > BUDGET || batch.length >= 128)) { yield batch; batch = []; bytes = 0; }
        batch.push({ path: childPath, value: child }); bytes += childCost;
      }
    }
    if (batch.length) yield batch;
  }
  const iterator = chunks(data);
  // Explicit demand provides backpressure and yields between bounded chunks.
  parentPort.on('message', () => {
    const next = iterator.next();
    if (next.done) { parentPort.postMessage({ done: true }); parentPort.close(); }
    else parentPort.postMessage({ chunk: next.value });
  });
  parentPort.postMessage({ ready: true, metrics: { workerStartupMs: performance.now() - workerStartedAt, openedMs: openMs, beginMs, selectMs, jsonParseMs, commitMs } });
} catch (error) {
  if (db) { try { db.close(); } catch {} }
  parentPort.postMessage({ error: { message: error.message, code: error.code, name: error.name } });
  parentPort.close();
}
